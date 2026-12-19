"""May this MCP server start here, now? (ADR 0059)

``check_launch`` answers for ``pv wrap --allowlist``: the list must verify
against the trust file (issuer, signature, expiry), name the server, and the
server's files on disk must have the fingerprint it was approved with. Only
then does the approved command run, never one the developer typed.
``launch_record`` turns the answer, allowed or not, into the action and
result the recorder seals and signs, so every launch decision is evidence:

    capability   mcp-launch.<name>   (tools are mcp.<name>.<tool>: no clash)
    decision     allow | block
    reason       "<CODE>: <what was found>"
    policy_id    mcp-allowlist:<allowlist_id>@<revision>
    evidence     allowlist, approved_digest, found_digest, version,
                 program, device: one item each, the value in its summary

An approved command names its program by full path (inside the artifact, or
an interpreter such as /usr/bin/python3): a bare name would be found on the
developer's PATH, which could hold another program. The program's own
fingerprint goes in the record, so the evidence says what ran.
"""

from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from agent_dna.advisory import Severity
from agent_dna.decision import Decision, DecisionResult
from agent_dna.evidence import EvidenceItem, EvidenceReport
from agent_dna.trace import AgentAction

from .allowlist import (
    ARTIFACT_TOKEN,
    AllowlistError,
    check,
    load_json,
    parse_trust,
    server_entry,
)
from .artifact import ArtifactError, fingerprint

LAUNCH_PREFIX = "mcp-launch."
TRIGGER = "mcp_allowlist"
APPROVED = "MCP_LAUNCH_APPROVED"
LIST_REFUSALS = frozenset(
    {
        "MCP_ALLOWLIST_INVALID",
        "MCP_ALLOWLIST_SIGNATURE",
        "MCP_ALLOWLIST_NOT_YET_VALID",
        "MCP_ALLOWLIST_EXPIRED",
    }
)
# Variables that change which code a server runs. With an allowlist they are
# never passed to it, whatever --pass-env says.
CODE_LOADING_VARS = frozenset(
    {
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "PYTHONINSPECT",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PERL5LIB",
        "PERL5OPT",
        "RUBYLIB",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "BASH_ENV",
        "ENV",
    }
)


@dataclass(frozen=True)
class LaunchVerdict:
    allowed: bool
    code: str
    message: str
    server: str
    version: str | None = None
    allowlist_id: str | None = None
    revision: int | None = None
    allowlist_hash: str | None = None
    issuer: str | None = None
    expires_at: str | None = None
    approved_digest: str | None = None
    found_digest: str | None = None
    artifact: str | None = None
    command: tuple[str, ...] = ()
    program: str | None = None  # "<path> sha256:..." of what runs first


def _refuse(name: str, code: str, message: str, **known: Any) -> LaunchVerdict:
    return LaunchVerdict(False, code, message, name, **known)


def resolve_command(entry: dict[str, Any]) -> tuple[str, ...]:
    """The approved argv with {artifact} filled in. AllowlistError when its
    program is not named by full path."""
    argv = [arg.replace(ARTIFACT_TOKEN, entry["artifact"]) for arg in entry["command"]]
    if not os.path.isabs(argv[0]):
        raise AllowlistError(
            f"{entry['name']}: the command's program {entry['command'][0]!r} is not a "
            "full path; a bare name would be looked up on the developer's PATH"
        )
    return tuple(argv)


def check_launch(
    name: str,
    allowlist_path: Path | str,
    trust_path: Path | str,
    *,
    now: datetime | None = None,
) -> LaunchVerdict:
    """Allowed only for a listed server whose files match their approval,
    under a list signed by a trusted issuer and in force at ``now``."""
    try:
        doc = load_json(allowlist_path)
        trust = parse_trust(load_json(trust_path))
    except AllowlistError as exc:
        return _refuse(name, "MCP_ALLOWLIST_INVALID", str(exc))
    result = check(doc, trust, now=now)
    listed = (
        {
            "allowlist_id": doc.get("allowlist_id"),
            "revision": doc.get("revision"),
            "allowlist_hash": result.content_hash,
            "issuer": doc.get("issuer"),
            "expires_at": doc.get("expires_at"),
        }
        if isinstance(doc, dict) and result.content_hash
        else {}
    )
    if not result.ok:
        return _refuse(name, result.code, f"the allowlist: {result.problem}", **listed)
    entry = server_entry(doc, name)
    if entry is None:
        return _refuse(
            name,
            "MCP_NOT_ALLOWLISTED",
            f"{name} is not on allowlist {doc['allowlist_id']} revision {doc['revision']}",
            **listed,
        )
    approved = {
        **listed,
        "version": entry["version"],
        "approved_digest": entry["digest"],
        "artifact": entry["artifact"],
    }
    try:
        found = fingerprint(entry["artifact"])
    except ArtifactError as exc:
        return _refuse(name, "MCP_ARTIFACT_UNREADABLE", str(exc), **approved)
    if found.digest != entry["digest"]:
        return _refuse(
            name,
            "MCP_ARTIFACT_CHANGED",
            f"the files of {name} changed since they were approved: approved "
            f"{entry['digest']}, found {found.digest}",
            found_digest=found.digest,
            **approved,
        )
    try:
        command = resolve_command(entry)
        program_path = os.path.realpath(command[0])
        program = f"{program_path} {fingerprint(program_path).digest}"
    except (AllowlistError, ArtifactError) as exc:
        return _refuse(
            name,
            "MCP_COMMAND_UNUSABLE",
            str(exc),
            found_digest=found.digest,
            **approved,
        )
    return LaunchVerdict(
        True,
        APPROVED,
        f"{name} {entry['version']} matches its approval ({entry['digest']})",
        name,
        found_digest=found.digest,
        command=command,
        program=program,
        **approved,
    )


def launch_record(
    verdict: LaunchVerdict, agent_id: str, *, device: str | None = None
) -> tuple[AgentAction, DecisionResult]:
    """The action and result to seal for this launch decision."""
    host = device or socket.gethostname()
    capability = f"{LAUNCH_PREFIX}{verdict.server}"
    facts = {
        "allowlist": (
            f"{verdict.allowlist_id} revision {verdict.revision} "
            f"sha256:{verdict.allowlist_hash} by {verdict.issuer}, "
            f"expires {verdict.expires_at}"
            if verdict.allowlist_hash
            else None
        ),
        "approved_digest": verdict.approved_digest,
        "found_digest": verdict.found_digest,
        "version": verdict.version,
        "program": verdict.program,
        "device": host,
    }
    good = {
        "allowlist": verdict.code not in LIST_REFUSALS,
        "found_digest": verdict.found_digest == verdict.approved_digest,
    }
    items = [
        EvidenceItem(
            name=key,
            score=1.0 if good.get(key, True) else 0.0,
            confidence=1.0,
            summary=value,
        )
        for key, value in facts.items()
        if value is not None
    ]
    action = AgentAction(
        agent_id=agent_id,
        capability=capability,
        timestamp=time.time(),
        arguments={key: value for key, value in facts.items() if value is not None}
        | {"code": verdict.code},
        outcome="ok" if verdict.allowed else "blocked",
    )
    result = DecisionResult(
        decision=Decision.ALLOW if verdict.allowed else Decision.BLOCK,
        triggered_by=TRIGGER,
        reason=f"{verdict.code}: {verdict.message}",
        capability=capability,
        agent_id=agent_id,
        drift_score=0.0,
        severity=Severity.INFO if verdict.allowed else Severity.CRITICAL,
        evidence=EvidenceReport(items=items),
        policy_id=(
            f"mcp-allowlist:{verdict.allowlist_id}@{verdict.revision}"
            if verdict.allowlist_id is not None
            else None
        ),
    )
    return action, result
