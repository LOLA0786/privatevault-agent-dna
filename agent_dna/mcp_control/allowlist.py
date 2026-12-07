"""A signed list of the MCP servers a project may run (ADR 0059).

AppSec approves each server by its exact files (``artifact.fingerprint``),
its version and the command that runs it, then signs the whole list with a
key of its own, not a developer's: Ed25519 + ML-DSA-65 in the bound envelope
every other piece of long-lived evidence carries (ADRs 0051, 0057). A
machine launches a server only under a list that verifies against the
issuer keys it trusts and has not expired (``agent_dna.mcp_control.launch``).

    {
      "spec": "pv-mcp-allowlist/0.1",
      "allowlist_id": "acme/client-x",          the project or account
      "revision": 4,                             +1 on every change
      "issuer": "appsec@acme.example",           named in the trust file
      "issued_at": "2026-12-07T10:00:00Z",
      "expires_at": "2027-01-06T10:00:00Z",
      "servers": [
        {
          "name": "notes",                       pv wrap --name, mcp.<name>.*
          "version": "1.0.0",
          "artifact": "/opt/pv-mcp/notes/1.0.0", the folder (or file) it runs from
          "digest": "sha256:...",                its fingerprint
          "entries": 12,
          "command": ["python3", "{artifact}/server.py"],
          "approved_by": "priya@acme.example",
          "approved_at": "2026-12-07T09:55:00Z"
        }
      ],
      "signature": { bound hybrid envelope over content_hash(doc) }
    }

``content_hash`` is the SHA-256 of the canonical JSON of every field except
``signature``, as for export manifests. The trust file names the keys a
machine accepts and who holds them:

    {"spec": "pv-mcp-trust/0.1",
     "issuers": [{"issuer": "appsec@acme.example",
                  "public_key": "<Ed25519, 64 hex>",
                  "pq_key_id": "<sha256 of the ML-DSA-65 public key>"}]}

With a ``pq_key_id`` there, a list signed with the Ed25519 key alone is
refused. Fields are checked exactly: an unknown or missing field is refused,
not ignored.
"""

from __future__ import annotations

import copy
import hashlib
import json
import posixpath
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from agent_dna.checkpoint import envelope_problem
from agent_dna.pq_signing import sign_evidence

from .artifact import fingerprint

SPEC = "pv-mcp-allowlist/0.1"
TRUST_SPEC = "pv-mcp-trust/0.1"
FIELDS = frozenset(
    {
        "spec",
        "allowlist_id",
        "revision",
        "issuer",
        "issued_at",
        "expires_at",
        "servers",
        "signature",
    }
)
SERVER_FIELDS = frozenset(
    {
        "name",
        "version",
        "artifact",
        "digest",
        "entries",
        "command",
        "approved_by",
        "approved_at",
    }
)
ARTIFACT_TOKEN = "{artifact}"
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")  # as pv wrap --name
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
HEX64 = re.compile(r"[0-9a-f]{64}")
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
MAX_FILE_BYTES = 1024 * 1024
MAX_SERVERS = 500
MAX_ARGS = 64
CLOCK_SKEW = timedelta(minutes=5)


class AllowlistError(ValueError):
    """A list or trust file that cannot be used as given."""


def utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _time(value: datetime) -> str:
    return value.astimezone(UTC).strftime(TIME_FORMAT)


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None


def _text(value: Any, limit: int = 200) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and "\x00" not in value


def _command_problem(command: Any) -> str | None:
    if not isinstance(command, list) or not 0 < len(command) <= MAX_ARGS:
        return f"command must be a list of 1 to {MAX_ARGS} strings"
    if not all(_text(arg, 4096) for arg in command):
        return "every command argument must be a non-empty string"
    if not any(ARTIFACT_TOKEN in arg for arg in command):
        return f"the command must run something from {ARTIFACT_TOKEN}"
    program = command[0]
    if not (program.startswith(f"{ARTIFACT_TOKEN}/") or posixpath.isabs(program)):
        return (
            f"the command's program {program!r} must be a full path (in "
            f"{ARTIFACT_TOKEN} or e.g. /usr/bin/python3): a bare name would be "
            "looked up on the developer's PATH"
        )
    return None


def _artifact_problem(artifact: Any) -> str | None:
    if not _text(artifact, 4096) or not posixpath.isabs(artifact):
        return "artifact must be an absolute path"
    if posixpath.normpath(artifact) != artifact.rstrip("/") or "/../" in f"{artifact}/":
        return "artifact must be a plain absolute path (no '..' or '.')"
    return None


def server_problem(entry: Any) -> str | None:  # noqa: C901 - field by field
    """Why a server entry is unusable, or None."""
    if not isinstance(entry, dict):
        return "a server entry must be an object"
    if set(entry) != SERVER_FIELDS:
        unknown = sorted(set(entry) - SERVER_FIELDS)
        missing = sorted(SERVER_FIELDS - set(entry))
        return f"server entry fields: unknown {unknown}, missing {missing}"
    if not isinstance(entry["name"], str) or not NAME_RE.fullmatch(entry["name"]):
        return f"server name {entry['name']!r} is not a pv wrap name"
    name = entry["name"]
    if not _text(entry["version"], 100):
        return f"{name}: version must be a short string"
    problem = _artifact_problem(entry["artifact"])
    if problem:
        return f"{name}: {problem}"
    if not isinstance(entry["digest"], str) or not DIGEST_RE.fullmatch(entry["digest"]):
        return f"{name}: digest must be sha256:<64 hex>"
    if (
        not isinstance(entry["entries"], int)
        or isinstance(entry["entries"], bool)
        or (entry["entries"] < 1)
    ):
        return f"{name}: entries must be a positive integer"
    problem = _command_problem(entry["command"])
    if problem:
        return f"{name}: {problem}"
    if not _text(entry["approved_by"]):
        return f"{name}: approved_by must name who approved it"
    if parse_time(entry["approved_at"]) is None:
        return f"{name}: approved_at must be a UTC time like 2026-12-07T10:00:00Z"
    return None


def allowlist_problem(  # noqa: C901 - field by field
    doc: Any, *, signed: bool = True
) -> str | None:
    """Why ``doc`` is not a well-formed allowlist, or None. ``signed=False``
    checks a draft: no times or signature yet."""
    if not isinstance(doc, dict):
        return "an allowlist must be a JSON object"
    required = FIELDS if signed else FIELDS - {"issued_at", "expires_at", "signature"}
    unknown = sorted(set(doc) - FIELDS)
    missing = sorted(required - set(doc))
    if unknown or missing:
        return f"allowlist fields: unknown {unknown}, missing {missing}"
    if doc["spec"] != SPEC:
        return f"spec must be {SPEC}"
    if not isinstance(doc["allowlist_id"], str) or not ID_RE.fullmatch(
        doc["allowlist_id"]
    ):
        return "allowlist_id must be 1-100 of A-Z a-z 0-9 . _ : / @ -"
    revision = doc["revision"]
    if not isinstance(revision, int) or isinstance(revision, bool) or revision < 0:
        return "revision must be a non-negative integer"
    if not _text(doc["issuer"]):
        return "issuer must name who signs the list"
    servers = doc["servers"]
    if not isinstance(servers, list) or len(servers) > MAX_SERVERS:
        return f"servers must be a list of at most {MAX_SERVERS}"
    names = set()
    for entry in servers:
        problem = server_problem(entry)
        if problem:
            return problem
        if entry["name"] in names:
            return f"server {entry['name']} is listed twice"
        names.add(entry["name"])
    if signed:
        issued, expires = parse_time(doc["issued_at"]), parse_time(doc["expires_at"])
        if issued is None or expires is None:
            return (
                "issued_at and expires_at must be UTC times like 2026-12-07T10:00:00Z"
            )
        if expires <= issued:
            return "expires_at must be after issued_at"
    return None


def content_hash(doc: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON of every field but ``signature``."""
    body = {key: value for key, value in doc.items() if key != "signature"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def new_allowlist(allowlist_id: str, issuer: str) -> dict[str, Any]:
    doc = {
        "spec": SPEC,
        "allowlist_id": allowlist_id,
        "revision": 0,
        "issuer": issuer,
        "servers": [],
    }
    problem = allowlist_problem(doc, signed=False)
    if problem:
        raise AllowlistError(problem)
    return doc


def _draft(doc: dict[str, Any]) -> dict[str, Any]:
    """A copy to change: next revision, and no longer signed or dated."""
    problem = allowlist_problem(doc, signed=False)
    if problem:
        raise AllowlistError(problem)
    draft = copy.deepcopy(doc)
    for key in ("signature", "issued_at", "expires_at"):
        draft.pop(key, None)
    draft["revision"] = doc["revision"] + 1
    return draft


def approve(
    doc: dict[str, Any],
    *,
    name: str,
    artifact: Path | str,
    version: str,
    command: list[str],
    approved_by: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """The list with ``name`` approved at the files ``artifact`` holds now,
    replacing an earlier approval of it. Unsigned until ``sign``."""
    path = Path(artifact).expanduser().resolve()
    found = fingerprint(path)
    entry = {
        "name": name,
        "version": version,
        "artifact": str(path),
        "digest": found.digest,
        "entries": found.entries,
        "command": list(command),
        "approved_by": approved_by,
        "approved_at": _time(now or utc_now()),
    }
    problem = server_problem(entry)
    if problem:
        raise AllowlistError(problem)
    draft = _draft(doc)
    draft["servers"] = sorted(
        [s for s in draft["servers"] if s["name"] != name] + [entry],
        key=lambda s: s["name"],
    )
    return draft


def revoke(doc: dict[str, Any], name: str) -> dict[str, Any]:
    """The list without ``name``. Unsigned until ``sign``."""
    if not any(s.get("name") == name for s in doc.get("servers", [])):
        raise AllowlistError(f"{name} is not on the list")
    draft = _draft(doc)
    draft["servers"] = [s for s in draft["servers"] if s["name"] != name]
    return draft


def sign(
    doc: dict[str, Any],
    signer: Any,
    *,
    valid_for: timedelta = timedelta(days=30),
    now: datetime | None = None,
) -> dict[str, Any]:
    """The list dated from ``now`` for ``valid_for`` and signed by ``signer``
    (a ReceiptSigner: hybrid when it holds an ML-DSA key)."""
    if valid_for <= timedelta(0):
        raise AllowlistError("a list must be valid for some time")
    issued = now or utc_now()
    signed = {key: value for key, value in doc.items() if key != "signature"}
    signed["issued_at"] = _time(issued)
    signed["expires_at"] = _time(issued + valid_for)
    problem = allowlist_problem({**signed, "signature": {}})
    if problem:
        raise AllowlistError(problem)
    signed["signature"] = sign_evidence(signer, content_hash(signed))
    return signed


@dataclass(frozen=True)
class TrustedIssuer:
    issuer: str
    public_key: str
    pq_key_id: str | None


def parse_trust(doc: Any) -> tuple[TrustedIssuer, ...]:
    if not isinstance(doc, dict) or set(doc) != {"spec", "issuers"}:
        raise AllowlistError('a trust file is {"spec": ..., "issuers": [...]}')
    if doc["spec"] != TRUST_SPEC:
        raise AllowlistError(f"trust file spec must be {TRUST_SPEC}")
    issuers = doc["issuers"]
    if not isinstance(issuers, list) or not issuers:
        raise AllowlistError("a trust file names at least one issuer")
    out = []
    for item in issuers:
        if (
            not isinstance(item, dict)
            or not {"issuer", "public_key"} <= set(item)
            or not (set(item) <= {"issuer", "public_key", "pq_key_id"})
        ):
            raise AllowlistError("each issuer has issuer, public_key and pq_key_id")
        key = item["public_key"]
        pq = item.get("pq_key_id")
        if (
            not _text(item["issuer"])
            or not isinstance(key, str)
            or not HEX64.fullmatch(key)
        ):
            raise AllowlistError("an issuer's public_key is 64 lowercase hex")
        if pq is not None:
            if not isinstance(pq, str) or not HEX64.fullmatch(pq.lower()):
                raise AllowlistError("an issuer's pq_key_id is 64 hex characters")
            pq = pq.lower()
        out.append(TrustedIssuer(item["issuer"], key, pq))
    return tuple(out)


@dataclass(frozen=True)
class AllowlistCheck:
    ok: bool
    code: str  # MCP_ALLOWLIST_OK or why not
    problem: str
    content_hash: str | None = None


def check(
    doc: Any, trust: tuple[TrustedIssuer, ...], *, now: datetime | None = None
) -> AllowlistCheck:
    """Is ``doc`` well formed, signed by a trusted issuer (both halves, when
    the trust file pins its ML-DSA key) and in force at ``now``?"""
    problem = allowlist_problem(doc)
    if problem:
        return AllowlistCheck(False, "MCP_ALLOWLIST_INVALID", problem)
    digest = content_hash(doc)
    envelope = doc["signature"]
    by_key = {issuer.public_key: issuer for issuer in trust}
    signer_key = envelope.get("public_key") if isinstance(envelope, dict) else None
    issuer = by_key.get(signer_key) if isinstance(signer_key, str) else None
    if issuer is None:
        return AllowlistCheck(
            False, "MCP_ALLOWLIST_SIGNATURE", "not signed by a trusted issuer", digest
        )
    pins = [issuer.pq_key_id] if issuer.pq_key_id else []
    problem = envelope_problem(envelope, digest, [issuer.public_key], pins)
    if problem is not None:
        return AllowlistCheck(False, "MCP_ALLOWLIST_SIGNATURE", problem, digest)
    if doc["issuer"] != issuer.issuer:
        return AllowlistCheck(
            False,
            "MCP_ALLOWLIST_SIGNATURE",
            f"names {doc['issuer']} as issuer but is signed by {issuer.issuer}'s key",
            digest,
        )
    moment = now or utc_now()
    issued, expires = parse_time(doc["issued_at"]), parse_time(doc["expires_at"])
    if issued is None or expires is None:  # allowlist_problem refused these already
        return AllowlistCheck(
            False, "MCP_ALLOWLIST_INVALID", "unreadable times", digest
        )
    if issued > moment + CLOCK_SKEW:
        return AllowlistCheck(
            False,
            "MCP_ALLOWLIST_NOT_YET_VALID",
            f"issued in the future ({doc['issued_at']})",
            digest,
        )
    if moment >= expires:
        return AllowlistCheck(
            False, "MCP_ALLOWLIST_EXPIRED", f"expired at {doc['expires_at']}", digest
        )
    return AllowlistCheck(True, "MCP_ALLOWLIST_OK", "", digest)


def server_entry(doc: dict[str, Any], name: str) -> dict[str, Any] | None:
    return next((s for s in doc.get("servers", []) if s.get("name") == name), None)


def load_json(path: Path | str) -> Any:
    """A JSON file of at most 1 MiB, or AllowlistError."""
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise AllowlistError(f"cannot read {path}: {exc.strerror}") from exc
    if len(data) > MAX_FILE_BYTES:
        raise AllowlistError(f"{path} is larger than 1 MiB")
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise AllowlistError(f"{path} is not JSON: {exc}") from exc
