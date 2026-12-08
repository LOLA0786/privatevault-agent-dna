"""What ``pv pin`` installed, checked against a fingerprint log (ADR 0061).

After npm installs a server, every package in its tree that came from the
public registry is looked up in the log, and nothing the log says is taken
on its word:

- the checkpoint must be signed by the log's pinned keys, both halves when
  its ML-DSA key is pinned;
- the entry must be proved, by its inclusion proof, to be in that tree;
- that tree must extend the last one this machine saw (a consistency
  proof), so the log cannot show this machine one history and someone else
  another without this machine refusing it.

Then the hash npm installed must be the hash the log recorded. A package
npm says came from a private registry, or from a scope named private, is
not looked up: its name would tell the log what this machine runs.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from agent_dna import merkle
from agent_dna.checkpoint import checkpoint_hash, signature_problem

from .fingerprint_log import LOG_SPEC, entry_hash, entry_problem, open_url

PUBLIC_NPM = ("registry.npmjs.org", "registry.yarnpkg.com")
MAX_ANSWER = 64 * 1024 * 1024
BATCH = 2000  # packages per lookup, as the log takes them
CHECKPOINT_V2 = "pv-checkpoint/2"


class LogCheckError(ValueError):
    """The log could not vouch for what was installed, or said otherwise."""


@dataclass(frozen=True)
class LogConfig:
    url: str
    public_key: str
    pq_key_id: str | None
    origin: str
    mirrors: tuple[str, ...] = ()  # registry hosts that serve the public packages
    private: tuple[str, ...] = ()  # scopes never looked up, e.g. @acme
    min_age_days: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        doc = asdict(self)
        doc["mirrors"], doc["private"] = list(self.mirrors), list(self.private)
        return doc

    @classmethod
    def from_dict(cls, doc: dict[str, Any]) -> LogConfig:
        return cls(
            url=str(doc["url"]).rstrip("/"),
            public_key=str(doc["public_key"]),
            pq_key_id=doc.get("pq_key_id"),
            origin=str(doc["origin"]),
            mirrors=tuple(doc.get("mirrors") or ()),
            private=tuple(doc.get("private") or ()),
            min_age_days=float(doc.get("min_age_days") or 0.0),
        )


@dataclass(frozen=True)
class Package:
    """One package npm installed, as its lockfile records it."""

    name: str
    version: str
    integrity: str
    resolved: str


@dataclass(frozen=True)
class Checked:
    name: str
    version: str
    status: str  # "match" or "skipped"
    reason: str = ""
    leaf_index: int | None = None
    published: str | None = None
    first_seen: str | None = None


@dataclass
class Report:
    origin: str
    tree_size: int = 0
    checkpoint_hash: str = ""
    checked: list[Checked] = field(default_factory=list)

    @property
    def matched(self) -> int:
        return sum(1 for c in self.checked if c.status == "match")

    @property
    def skipped(self) -> list[Checked]:
        return [c for c in self.checked if c.status == "skipped"]

    def summary(self) -> str:
        skipped = f", {len(self.skipped)} not looked up" if self.skipped else ""
        noun = "package matches" if self.matched == 1 else "packages match"
        return (
            f"{self.matched} {noun} log {self.origin} (tree {self.tree_size}){skipped}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "tree_size": self.tree_size,
            "checkpoint_hash": self.checkpoint_hash,
            "packages": {
                f"{c.name}@{c.version}": {
                    k: v
                    for k, v in asdict(c).items()
                    if k not in ("name", "version") and v not in (None, "")
                }
                for c in self.checked
            },
        }


def _answer(
    url: str, request: urllib.request.Request, timeout: float
) -> tuple[int, Any]:
    try:
        with open_url(request, timeout) as response:
            status, data = response.status, response.read(MAX_ANSWER + 1)
    except urllib.error.HTTPError as exc:
        status, data = exc.code, exc.read(MAX_ANSWER + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise LogCheckError(
            f"cannot reach the fingerprint log at {url}: {exc}"
        ) from exc
    if len(data) > MAX_ANSWER:
        raise LogCheckError(f"the log's answer from {url} is too large")
    try:
        return status, json.loads(data) if data else None
    except ValueError as exc:
        raise LogCheckError(f"the log at {url} did not answer JSON") from exc


def get_json(url: str, timeout: float = 30.0) -> tuple[int, Any]:
    """(status, JSON body) for a GET, over urllib: no dependency to install."""
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "pv-pin"}
    )
    return _answer(url, request, timeout)


def post_json(url: str, body: Any, timeout: float = 120.0) -> tuple[int, Any]:
    """(status, JSON body) for a POST of ``body`` as JSON."""
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "pv-pin",
        },
        method="POST",
    )
    return _answer(url, request, timeout)


def _age_days(published: str | None, now: float) -> float | None:
    if not published:
        return None
    try:
        when = datetime.fromisoformat(published.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (now - when.timestamp()) / 86400


class LogClient:
    """Lookups against one log, holding the newest tree this machine has
    seen in ``state_path``."""

    def __init__(
        self,
        config: LogConfig,
        state_path: Path,
        *,
        get: Callable[[str], tuple[int, Any]] = get_json,
        post: Callable[[str, Any], tuple[int, Any]] = post_json,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.state_path = Path(state_path)
        self.get = get
        self.post = post
        self.now = now

    # ---- the tree this machine holds ------------------------------------------

    def held(self) -> dict[str, Any] | None:
        try:
            doc = json.loads(self.state_path.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            raise LogCheckError(f"cannot read {self.state_path}: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("origin") != self.config.origin:
            return None  # another log's, or none: nothing held for this one
        size, root = doc.get("tree_size"), doc.get("root_hash")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise LogCheckError(f"{self.state_path} holds no tree size")
        if not isinstance(root, str) or len(root) != 64:
            raise LogCheckError(f"{self.state_path} holds no tree root")
        return doc

    def _hold(self, checkpoint: dict[str, Any]) -> None:
        doc = {
            "origin": self.config.origin,
            "tree_size": checkpoint["record_count"],
            "root_hash": checkpoint["root_hash"],
            "checkpoint_hash": checkpoint["checkpoint_hash"],
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.state_path.parent, prefix=".log-state.")
        with os.fdopen(fd, "w") as handle:
            handle.write(json.dumps(doc, indent=2) + "\n")
        os.replace(tmp, self.state_path)

    def verified_checkpoint(self, checkpoint: Any) -> dict[str, Any]:
        """``checkpoint``, if it is this log's, signed by its pinned keys,
        and the same tree as, or an extension of, the one held."""
        if not isinstance(checkpoint, dict) or checkpoint.get("spec") != CHECKPOINT_V2:
            raise LogCheckError("the log answered without a pv-checkpoint/2")
        if checkpoint.get("origin") != self.config.origin:
            raise LogCheckError(
                f"the checkpoint is for log {checkpoint.get('origin')!r}, not "
                f"{self.config.origin!r}"
            )
        if checkpoint_hash(checkpoint) != checkpoint.get("checkpoint_hash"):
            raise LogCheckError("the log's checkpoint does not match its own hash")
        pins = [self.config.pq_key_id] if self.config.pq_key_id else []
        problem = signature_problem(checkpoint, [self.config.public_key], pins)
        if problem is not None:
            raise LogCheckError(
                f"the log's checkpoint is not signed by its key: {problem}"
            )
        size, root = checkpoint.get("record_count"), str(checkpoint.get("root_hash"))
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise LogCheckError("the log's checkpoint has no tree size")
        held = self.held()
        if held is not None and held["tree_size"] > 0:
            old_size, old_root = int(held["tree_size"]), str(held["root_hash"])
            if size < old_size:
                raise LogCheckError(
                    f"the log answered with a tree of {size} entries, older than the "
                    f"{old_size} this machine has seen: it may be showing this machine "
                    "an old or different history"
                )
            if size == old_size and root != old_root:
                raise LogCheckError(
                    "the log's tree has the size this machine saw but a different "
                    "root: its history was rewritten"
                )
            if size > old_size:
                self._consistent(old_size, size, old_root, root)
        self._hold(checkpoint)
        return checkpoint

    def _consistent(
        self, first: int, second: int, first_root: str, second_root: str
    ) -> None:
        status, answer = self.get(
            f"{self.config.url}/v1/consistency?first={first}&second={second}"
        )
        if status != 200 or not isinstance(answer, dict):
            raise LogCheckError(f"the log gave no consistency proof ({status})")
        try:
            proof = [bytes.fromhex(str(p)) for p in answer.get("proof") or []]
            ok = merkle.verify_consistency(
                first,
                second,
                bytes.fromhex(first_root),
                bytes.fromhex(second_root),
                proof,
            )
        except ValueError:
            ok = False
        if not ok:
            raise LogCheckError(
                f"the log's tree of {second} entries does not extend the tree of "
                f"{first} this machine saw: its history was rewritten"
            )

    # ---- lookups ---------------------------------------------------------------

    def identity(self) -> dict[str, Any]:
        status, doc = self.get(f"{self.config.url}/")
        if status != 200 or not isinstance(doc, dict) or doc.get("spec") != LOG_SPEC:
            raise LogCheckError(
                f"{self.config.url} is not a fingerprint log ({status})"
            )
        return doc

    def _lookable(self, package: Package) -> str | None:
        """Why ``package`` is not looked up, or None."""
        host = urllib.parse.urlsplit(package.resolved).netloc
        if host not in PUBLIC_NPM and host not in self.config.mirrors:
            return "not from the public registry"
        scope = package.name.split("/", 1)[0] if package.name.startswith("@") else ""
        if scope and scope in self.config.private:
            return f"{scope} is a private scope"
        if not package.integrity.startswith(("sha512-", "sha1-")):
            return "npm recorded no hash for it"
        return None

    def _proved(
        self, package: Package, item: dict[str, Any], checkpoint: dict[str, Any]
    ) -> tuple[dict[str, Any], int]:
        """The entry in ``item``, if it is ``package``'s and its inclusion
        proof places it in ``checkpoint``'s tree."""
        entry: Any = item.get("entry")  # checked by entry_problem before use
        problem = entry_problem(entry)
        if problem or (entry["package"], entry["version"]) != (
            package.name,
            package.version,
        ):
            raise LogCheckError(
                f"{package.name}@{package.version}: the log answered with another "
                f"entry ({problem or 'a different package'})"
            )
        index: Any = item.get("leaf_index")
        try:
            proof = [bytes.fromhex(str(p)) for p in item.get("proof") or []]
            proved = isinstance(index, int) and merkle.verify_inclusion(
                merkle.leaf_hash(entry_hash(entry)),
                index,
                checkpoint["record_count"],
                proof,
                bytes.fromhex(checkpoint["root_hash"]),
            )
        except ValueError:
            proved = False
        if not proved:
            raise LogCheckError(
                f"{package.name}@{package.version}: the log's inclusion proof fails"
            )
        return entry, int(index)

    def _entries(
        self, packages: list[Package]
    ) -> list[tuple[Package, dict[str, Any], int]]:
        """The log's entry for each package, all proved against one signed
        checkpoint per request."""
        out = []
        unknown = []
        for start in range(0, len(packages), BATCH):
            chunk = packages[start : start + BATCH]
            specs = [f"{p.name}@{p.version}" for p in chunk]
            status, answer = self.post(f"{self.config.url}/v1/npm", {"packages": specs})
            if status != 200 or not isinstance(answer, dict):
                detail = answer.get("detail") if isinstance(answer, dict) else answer
                raise LogCheckError(f"the log said {status}: {detail}")
            checkpoint = self.verified_checkpoint(answer.get("checkpoint"))
            items = answer.get("entries")
            if not isinstance(items, list) or len(items) != len(chunk):
                raise LogCheckError("the log did not answer for every package asked")
            for package, item in zip(chunk, items, strict=True):
                if not isinstance(item, dict):
                    raise LogCheckError("the log answered with something else")
                if "error" in item:
                    if item.get("status") != 404:
                        raise LogCheckError(
                            f"{package.name}@{package.version}: the log could not "
                            f"look it up: {item.get('error')}"
                        )
                    unknown.append(f"{package.name}@{package.version}")
                    continue
                out.append((package, *self._proved(package, item, checkpoint)))
        if unknown:
            raise LogCheckError(
                "the log finds no such version in the public registry: "
                + ", ".join(unknown)
                + "; if a package is private, name its scope with pv pin log --private"
            )
        return out

    def check_npm(self, packages: Iterable[Package]) -> Report:
        """Every package's hash against the log's; LogCheckError naming each
        one that differs or is too new, else the report."""
        report = Report(origin=self.config.origin)
        differ, young = [], []
        now = self.now()
        lookable = []
        for package in packages:
            reason = self._lookable(package)
            if reason:
                report.checked.append(
                    Checked(package.name, package.version, "skipped", reason)
                )
            else:
                lookable.append(package)
        for package, entry, index in self._entries(lookable) if lookable else []:
            algorithm = package.integrity.split("-", 1)[0]
            logged = entry["integrity"] if algorithm == "sha512" else entry["sha1"]
            if package.integrity != logged:
                differ.append(
                    f"{package.name}@{package.version}: npm installed {package.integrity[:27]}…, "
                    f"the log recorded {logged[:27]}… (first seen {entry['first_seen']})"
                )
                continue
            age = _age_days(entry["published"] or entry["first_seen"], now)
            if self.config.min_age_days and (
                age is None or age < self.config.min_age_days
            ):
                young.append(
                    f"{package.name}@{package.version}: published "
                    f"{'at an unknown time' if age is None else f'{age * 24:.0f} hours ago'}"
                )
            report.checked.append(
                Checked(
                    package.name,
                    package.version,
                    "match",
                    leaf_index=index,
                    published=entry["published"],
                    first_seen=entry["first_seen"],
                )
            )
        if differ:
            raise LogCheckError(
                "npm installed different bytes than the fingerprint log recorded "
                "for the same version, so this is not the package everyone else "
                "gets:\n  " + "\n  ".join(differ)
            )
        if young:
            raise LogCheckError(
                f"too new: pins wait until every package is {self.config.min_age_days:g} "
                "days old (pv pin log --min-age):\n  " + "\n  ".join(young)
            )
        held = self.held()
        if held is not None:
            report.tree_size = int(held["tree_size"])
            report.checkpoint_hash = str(held["checkpoint_hash"])
        return report
