"""A stand-in memory MCP server (stdio, newline JSON-RPC, stdlib only).

Used by tests/test_stores.py as a store several agents share, behind
``pv wrap --store``. It keeps what it is told in a file, answers recall from
it, appends every tools/call it receives to the file named by ``--log``, and
has a third tool, ``forget``, that a store must not run unless declared.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

TOOLS = [
    {
        "name": "remember",
        "description": "Keep a note",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
    },
    {
        "name": "recall",
        "description": "Notes that mention a word",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
    },
    {
        "name": "forget",
        "description": "Drop every note",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def main() -> None:
    args = sys.argv[1:]
    log = Path(args[args.index("--log") + 1])
    notes = log.with_suffix(".notes")
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        if "id" not in message:
            continue
        method = message.get("method")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-memory", "version": "1.0"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = message["params"]["name"]
            arguments = message["params"].get("arguments", {})
            with log.open("a") as out:
                out.write(json.dumps({"name": name, "arguments": arguments}) + "\n")
            kept = notes.read_text().splitlines() if notes.exists() else []
            if name == "remember":
                notes.write_text("\n".join([*kept, arguments.get("text", "")]))
                text = "kept"
            elif name == "recall":
                query = arguments.get("query", "")
                text = "\n".join(n for n in kept if query in n) or "nothing"
            else:
                notes.write_text("")
                text = "forgotten"
            result = {"content": [{"type": "text", "text": text}]}
        else:
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": "method not found"},
            }
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(
            json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n"
        )
        sys.stdout.flush()


if __name__ == "__main__":
    main()
