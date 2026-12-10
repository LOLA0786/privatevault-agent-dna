#!/usr/bin/env python3
"""PrivateVault check of a subagent's answer (PostToolUse hook, ADR 0063).

When a subagent finishes, its answer is a message back to the agent that
handed it the work. This hook decides it as ``channel.write`` to the same
``subagent.<type>`` channel the hand-off used, with the answer as the body,
so it is held to that channel's format and sealed in the ledger like the
hand-off was.

The subagent has already run, so nothing here can stop it. An answer the
channel refuses or holds is flagged to Claude ("decision": "block") with the
reason, so Claude does not act on it. When PrivateVault cannot be asked, the
answer is flagged too, or only noted to you with PV_FAIL_OPEN=1.

Settings: the same as pv_pretool.py (PV_ENFORCE_URL, PV_API_KEY, PV_AGENT_ID,
PV_FAIL_OPEN, PV_TIMEOUT_S). Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pv_pretool  # noqa: E402  (beside this file; standard library only)

CHECKED_TOOLS = pv_pretool.SUBAGENT_TOOLS


def answer_payload(event: dict[str, Any]) -> dict[str, Any]:
    """The decide request for a subagent's answer."""
    tool_name = str(event.get("tool_name", ""))
    tool_input = event.get("tool_input") or {}
    use = str(event.get("tool_use_id") or "")
    return {
        "agent_id": os.environ.get("PV_AGENT_ID", "claude-code"),
        "capability": pv_pretool.CHANNEL_WRITE,
        "timestamp": time.time(),
        "request_id": f"{use}:answer" if use else None,
        "arguments": {
            "channel": pv_pretool.subagent_channel(tool_name, tool_input),
            "body": pv_pretool.nfc(
                {"answer": event.get("tool_response"), "in_reply_to": use}
            ),
        },
        "context": {
            "source": "claude-code",
            "tool_name": tool_name,
            "direction": "answer",
            "session_id": event.get("session_id"),
        },
    }


def flag(event: dict[str, Any]) -> str | None:
    """Why this answer should not be acted on, or None when it may be."""
    payload = answer_payload(event)
    if payload["request_id"] is None:
        del payload["request_id"]
    size = len(pv_pretool._canonical(payload["arguments"]["body"]))
    if size > pv_pretool.MAX_INPUT_BYTES:
        return (
            f"PrivateVault refused this subagent's answer: it is {size} bytes, over "
            f"the {pv_pretool.MAX_INPUT_BYTES}-byte limit it can check whole"
        )
    status, body = pv_pretool.decide(payload)
    decision, reason = pv_pretool.verdict(status, body)
    if decision is None:
        return None
    if status is None and os.environ.get("PV_FAIL_OPEN", "") == "1":
        return None
    return (
        f"{reason}. This was the subagent's answer on its way back; do not act on it."
    )


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        event = {}
    if not isinstance(event, dict) or event.get("tool_name") not in CHECKED_TOOLS:
        return 0
    reason = flag(event)
    if reason is not None:
        json.dump({"decision": "block", "reason": reason}, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
