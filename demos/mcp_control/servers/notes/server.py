"""A harmless stand-in MCP server for the MCP Control demo (stdlib only).

It answers over stdio, one JSON-RPC message per line, with two tools over a
few fixed notes. It reads no files, opens no network connection and keeps no
state: it exists so the demo can show a real server starting from its
approved files, and being refused once one of them changes.
"""

from __future__ import annotations

import json
import sys

VERSION = "1.0.0"
NOTES = {
    "release-checklist": "Tag, build, sign, publish the changelog.",
    "on-call": "Escalate payment incidents to the payments lead first.",
}
TOOLS = [
    {
        "name": "list_notes",
        "description": "The titles of the team's notes",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "read_note",
        "description": "One note by title",
        "inputSchema": {
            "type": "object",
            "properties": {"title": {"type": "string"}},
            "required": ["title"],
        },
    },
]


def call(name: str, arguments: dict) -> dict:
    if name == "list_notes":
        return {"content": [{"type": "text", "text": ", ".join(sorted(NOTES))}]}
    if name == "read_note":
        text = NOTES.get(str(arguments.get("title")))
        if text is not None:
            return {"content": [{"type": "text", "text": text}]}
    return {"isError": True, "content": [{"type": "text", "text": "no such note"}]}


def main() -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        method, mid = message.get("method"), message.get("id")
        if mid is None:
            continue  # a notification
        params = message.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "notes", "version": VERSION},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = call(params.get("name", ""), params.get("arguments") or {})
        elif method == "ping":
            result = {}
        else:
            error = {"code": -32601, "message": f"no method {method}"}
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "error": error}), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
