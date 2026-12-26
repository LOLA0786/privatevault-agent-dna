"""Write test/vectors.json: real PrivateVault permits and Python's canonical
JSON, for the TypeScript SDK to agree with. Run from the repository root:

    PYTHONPATH=. python sdk/typescript/test/make_vectors.py

tests/test_sdk_vectors.py checks the committed file is still what Python
accepts.
"""

from __future__ import annotations

import importlib
import json
import os
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

CANONICAL_CASES = [
    '{"b":1,"a":[1.0,2.5,-0.0,1e16,1e-7,123456789012345678901234567890,0.1,100.0]}',
    "[1.5e300,5e-324,1e22,1.7976931348623157e308,0.0001,0.00001,1234567890123456.0]",
    "[1,-0,0.0,-1.5,1E5,1e+5,2.50,1e400,-1e-400]",
    '{"text":"Hindi: \\u0928\\u092e\\u0938\\u094d\\u0924\\u0947, emoji: \\ud83d\\ude00, '
    'quote \\" backslash \\\\ tab\\t nl\\n ctrl \\u0001 del \\u007f slash \\/"}',
    '{"\\u00e9":1,"e\\u0301":2,"z":{"y":null,"x":true,"w":false}}',
    '{"\\ud83d\\ude00":"astral key","\\uffff":"high key","a":"low key"}',
    '{"a":1,"a":2}',
    '{"lone":"\\ud800 left alone"}',
    '"plain"',
    "[]",
    "{}",
]


def main() -> None:
    from fastapi.testclient import TestClient

    from agent_dna.apikeys import generate_key
    from agent_dna.message_permits import MessageReceiver
    from agent_dna.messages import Messages
    from agent_dna.signer_python import generate_keypair

    tmp = Path(tempfile.mkdtemp())
    planner = generate_key("planner", "full")
    (tmp / "keys.json").write_text(
        json.dumps({planner["hash"]: {"name": "planner", "scope": "full"}})
    )
    (tmp / "grants.json").write_text(
        json.dumps(
            [{"agent_id": "planner", "capability": "channel.write", "granted_by": "v"}]
        )
    )
    channel = {
        "writers": ["planner"],
        "readers": ["payments"],
        "format": "text",
        "max_bytes": 16384,
    }
    (tmp / "channels.json").write_text(
        json.dumps({"channels": {"payments-desk": channel}})
    )
    signing = generate_keypair()
    os.environ.update(
        PV_DB_PATH=str(tmp / "pv.db"),
        PV_API_KEYS_FILE=str(tmp / "keys.json"),
        PV_GRANTS_FILE=str(tmp / "grants.json"),
        PV_BASELINE_CAPABILITIES="channel.write",
        PV_RECEIPT_SIGNING_KEY=signing["signing_key"],
        PV_TRUSTED_PUBLIC_KEYS=signing["public_key"],
        PV_CHANNELS_FILE=str(tmp / "channels.json"),
    )
    import agent_dna.api.server as server

    importlib.reload(server)
    bodies = [
        {"text": "refund order 1182"},
        {
            "text": 'नमस्ते \U0001f600 "quoted" back\\slash',
            "amount": 12.5,
            "count": 3,
            "ratio": 0.0,
            "big": 12345678901234567890,
            "nested": {"z": [1.0, 2, -0.5], "a": None, "ok": True},
        },
        {"text": "café is normalized before it is decided"},
    ]
    with TestClient(server.app) as client:
        pv = Messages(
            "http://127.0.0.1",
            api_key=planner["key"],
            agent_id="planner",
            client=client,
        )
        sent = [pv.send("payments-desk", body) for body in bodies]
        request = {
            "agent_id": "planner",
            "capability": "channel.write",
            "timestamp": time.time(),
            "arguments": {
                "channel": "payments-desk",
                "body": {"text": "refund order 1182"},
            },
            "request_id": "msg-vector",
            "context": {"transport": "sdk-typescript"},
        }
        answer = client.post(
            "/v1/decide", json=request, headers={"X-API-Key": planner["key"]}
        )
    now = max(float(s.permit["record"]["timestamp"]) for s in sent) + 1
    receiver = MessageReceiver(
        receiver_id="payments",
        accept_channels={"payments-desk"},
        trusted_keys=[signing["public_key"]],
        receipt_key=generate_keypair()["signing_key"],
    )
    for s in sent:
        receiver.accept_message(s.to_dict(), now=now)
    vectors = {
        "public_key": signing["public_key"],
        "now": now,
        "canonical": [
            {
                "json": case,
                "python": json.dumps(
                    json.loads(case), sort_keys=True, separators=(",", ":")
                ),
            }
            for case in CANONICAL_CASES
        ],
        "messages": [json.dumps(s.to_dict()) for s in sent],
        "decide": {"status": answer.status_code, "text": answer.text},
        "python_receipts": receiver.export(),
    }
    (HERE / "vectors.json").write_text(json.dumps(vectors, indent=2) + "\n")
    print(f"wrote {HERE / 'vectors.json'}")


if __name__ == "__main__":
    main()
