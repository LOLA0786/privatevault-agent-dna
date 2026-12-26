#!/usr/bin/env python3
"""
PrivateVault -- the independently witnessed log (ADR 0054)
==========================================================
A real PrivateVault API records decisions and signs pv-checkpoint/2
checkpoints (a Merkle root, a bound Ed25519 + ML-DSA-65 signature). Two
witnesses, each with its own keys and its own database, pin the log's keys.
The publisher sends each checkpoint to both and writes the countersigned
bundle to create-only storage. Then the operator -- holding every log key --
tries to rewrite the history the witnesses have seen, and an auditor checks
one decision without the log.

Every expected outcome is asserted; exit 0 means each one held. Files stay
in ./witness-demo (or --out), and the last lines printed re-run the two
independent verifiers by hand. Everything runs in this process: the API and
the witnesses are the real FastAPI apps, called without a network.
Run in CI by tests/test_witnessed_log_demo.py.

    uv run python examples/witnessed_log_demo.py
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import os
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from agent_dna.checkpoint import build_checkpoint  # noqa: E402
from agent_dna.merkle import consistency_proof, leaf_hash  # noqa: E402
from agent_dna.pq_signing import MLDSASigner  # noqa: E402
from agent_dna.publisher import DirectorySink, Publisher, WitnessTarget  # noqa: E402
from agent_dna.signer_python import ReceiptSigner, generate_keypair  # noqa: E402
from agent_dna.witness import (  # noqa: E402
    LogPolicy,
    Witness,
    WitnessRefusedError,
    create_app,
)

ORIGIN = "acme-prod"
FAILURES: list[str] = []


def expect(label: str, held: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if held else 'FAIL'} {label}" + (f": {detail}" if detail else ""))
    if not held:
        FAILURES.append(label)


def start_log(work: Path) -> tuple[TestClient, dict, str]:
    keys, pq_seed = generate_keypair(), secrets.token_bytes(32).hex()
    grants = work / "grants.json"
    grants.write_text(
        json.dumps(
            [
                {
                    "agent_id": "ap-agent",
                    "capability": "invoice.read",
                    "granted_by": "ops",
                }
            ]
        )
    )
    os.environ.update(
        {
            "PV_DB_PATH": str(work / "pv.db"),
            "PV_GRANTS_FILE": str(grants),
            "PV_BASELINE_CAPABILITIES": "invoice.read",
            "PV_ALLOW_NO_AUTH": "1",
            "PV_RECEIPT_SIGNING_KEY": keys["signing_key"],
            "PV_TRUSTED_PUBLIC_KEYS": keys["public_key"],
            "PV_RECEIPT_PQ_SIGNING_KEY": pq_seed,
            "PV_LOG_ORIGIN": ORIGIN,
        }
    )
    for name in ("PV_API_KEYS_FILE", "PV_USE_RUST_SIGNER", "PV_SECURE_PROFILE"):
        os.environ.pop(name, None)
    # The API prints its configuration banner to stderr at start; the demo
    # says what matters in one line instead.
    with contextlib.redirect_stderr(io.StringIO()):
        import agent_dna.api.server as server

        importlib.reload(server)
        client = TestClient(server.app)
        client.__enter__()
    print("(API started in this process with authentication disabled: demo only)")
    return client, {**keys, "pq_seed": pq_seed}, MLDSASigner(pq_seed).key_id


def decide(client: TestClient, first: int, count: int) -> None:
    for n in range(first, first + count):
        arguments = {"invoice": f"INV-{n}"}
        body = {
            "agent_id": "ap-agent",
            "capability": "invoice.read",
            "timestamp": time.time(),
            "arguments": arguments,
            "execution_action": {
                "subject_principal": "ap-agent@acme.example",
                "subject_key_id": "ap-agent",
                "action": "invoice.read",
                "resource": "invoice:ledger",
                "parameters": arguments,
            },
            "dispatch_context": {
                "adapter": "https",
                "transport": "https",
                "operation": "GET /v1/invoices",
                "destination": "erp.acme.example",
                "wire_content_type": "application/json",
                "serialization": "pv-json-parameters/0.1",
            },
        }
        assert client.post("/v1/decide", json=body).status_code == 200


def router(clients: dict[str, TestClient]):
    def http(method, url, headers, body):
        parts = urllib.parse.urlsplit(url)
        client = clients[f"{parts.scheme}://{parts.netloc}"]
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        response = client.request(method, path, headers=headers, json=body)
        return response.status_code, response.json()

    return http


def run_verifier(args: list[str]) -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, check=False
    )
    return done.returncode, done.stdout + done.stderr


def main(argv: list[str] | None = None) -> int:  # noqa: C901 - a scripted story
    parser = argparse.ArgumentParser(description="The independently witnessed log.")
    parser.add_argument("--out", default="witness-demo")
    out = Path(parser.parse_args(argv).out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="pv-witness-demo-"))

    client, log_keys, pq_key_id = start_log(work)
    witnesses = []
    for name in ("acme-audit", "big4-auditor"):
        own = generate_keypair()
        signer = ReceiptSigner(
            seed_hex=own["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
        )
        policy = LogPolicy(
            ORIGIN, frozenset({log_keys["public_key"]}), frozenset({pq_key_id})
        )
        witnesses.append(Witness(name, signer, {ORIGIN: policy}, work / f"{name}.db"))
    clients = {"http://log": client}
    clients.update({f"http://{w.name}": TestClient(create_app(w)) for w in witnesses})
    publisher = Publisher(
        log_url="http://log",
        api_key="",
        trusted_keys=frozenset({log_keys["public_key"]}),
        trusted_pq_key_ids=frozenset({pq_key_id}),
        witnesses=[
            WitnessTarget(
                w.name,
                f"http://{w.name}",
                w.signer.public_key,
                frozenset({w.signer.pq_key_id}),
            )
            for w in witnesses
        ],
        sinks=[DirectorySink(out / "published")],
        min_witnesses=2,
        http=router(clients),
    )

    print("PrivateVault independently witnessed log (ADR 0054)\n")
    print(
        f"Log {ORIGIN!r}: Ed25519 {log_keys['public_key'][:16]}..., ML-DSA-65 {pq_key_id[:16]}..."
    )
    print(
        f"Witnesses: {', '.join(w.name for w in witnesses)} (own keys, own databases)\n"
    )

    print("1. Decisions, then a witnessed checkpoint")
    decide(client, 1, 4)
    first = publisher.publish_once()
    expect(
        f"checkpoint of {first['tree_size']} records countersigned by {', '.join(first['witnessed_by'])}",
        first["witnessed_by"] == ["acme-audit", "big4-auditor"],
    )
    decide(client, 5, 3)
    second = publisher.publish_once()
    expect(
        f"next checkpoint ({second['tree_size']} records) accepted through a consistency proof",
        second["witnessed_by"] == ["acme-audit", "big4-auditor"],
    )
    bundle = Path(second["written_to"][0])
    print(f"     bundle written once to {bundle}\n")

    print("2. The operator, holding every log key, rewrites the history witnessed")
    held = second["tree_size"]
    rewritten = [
        hashlib.sha256(f"rewritten {i}".encode()).hexdigest() for i in range(held + 1)
    ]
    operator = ReceiptSigner(
        seed_hex=log_keys["signing_key"], pq_seed_hex=log_keys["pq_seed"]
    )

    def forged(hashes):
        lines = [
            json.dumps({"kind": "decision", "agent_id": "ap-agent", "record_hash": h})
            for h in hashes
        ]
        return build_checkpoint(lines, signer=operator, version=2, origin=ORIGIN)

    attempts = [
        (
            "rewrite and extend",
            forged(rewritten),
            [
                p.hex()
                for p in consistency_proof([leaf_hash(h) for h in rewritten], held)
            ],
        ),
        ("fork at the same size", forged(rewritten[:held]), []),
        ("roll back", forged(rewritten[: held - 2]), []),
    ]
    for label, checkpoint, proof in attempts:
        for w in witnesses:
            try:
                w.add_checkpoint(checkpoint, proof)
                expect(f"{w.name} refuses: {label}", False, "it countersigned")
            except WitnessRefusedError as exc:
                expect(f"{w.name} refuses: {label}", True, str(exc).split(" (")[0])
    print()

    print("3. An auditor checks the export against the witnessed bundle")
    records, envelopes = out / "export.jsonl", out / "envelopes.jsonl"
    records.write_text(client.get("/v1/audit/export").text)
    envelopes.write_text(client.get("/v1/audit/envelopes").text)
    witness_args = []
    for w in witnesses:
        witness_args += [
            "--witness-key",
            f"{w.name}={w.signer.public_key}:{w.signer.pq_key_id}",
        ]
    verify_args = [
        str(ROOT / "tools" / "verify_records.py"),
        str(records),
        "--envelopes",
        str(envelopes),
        "--trusted-key",
        log_keys["public_key"],
        "--trusted-pq-key-id",
        pq_key_id,
        "--checkpoint",
        str(bundle),
        *witness_args,
        "--min-witnesses",
        "2",
    ]
    code, output = run_verifier(verify_args)
    expect(
        "verify_records.py: PASS, witnessed by 2 of 2",
        code == 0 and "2 of 2 required" in output,
    )
    print()

    print("4. One decision, proven without the log")
    lines = [json.loads(line) for line in records.read_text().splitlines() if line]
    record = lines[2]
    proof = client.get(
        "/v1/audit/proof/inclusion",
        params={"record_hash": record["record_hash"], "tree_size": second["tree_size"]},
    ).json()
    (out / "decision.json").write_text(json.dumps(record))
    (out / "proof.json").write_text(json.dumps(proof))
    inclusion_args = [
        str(ROOT / "tools" / "verify_inclusion.py"),
        "--record",
        str(out / "decision.json"),
        "--proof",
        str(out / "proof.json"),
        "--checkpoint",
        str(bundle),
        "--trusted-key",
        log_keys["public_key"],
        "--trusted-pq-key-id",
        pq_key_id,
        *witness_args,
        "--min-witnesses",
        "2",
    ]
    code, output = run_verifier(inclusion_args)
    expect(
        f"decision {proof['leaf_index']} of {proof['tree_size']} proven with "
        f"{len(proof['proof'])} hashes",
        code == 0,
    )
    (out / "decision-altered.json").write_text(
        json.dumps({**record, "agent_id": "someone-else"})
    )
    code, output = run_verifier(
        [
            a if a != str(out / "decision.json") else str(out / "decision-altered.json")
            for a in inclusion_args
        ]
    )
    expect(
        "the same decision with one field changed fails",
        code == 1 and "altered" in output,
    )
    client.__exit__(None, None, None)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} outcome(s) did not hold.")
        return 1
    print(
        "Every outcome held. Re-run the two independent checks; paste these lines as they are:\n"
    )
    for args in (verify_args, inclusion_args):
        print("uv run python " + " ".join(shlex.quote(_shown(a)) for a in args))
    return 0


def _shown(arg: str) -> str:
    """Paths relative to the current directory when they are under it."""
    try:
        return str(Path(arg).resolve().relative_to(Path.cwd().resolve()))
    except (ValueError, OSError):
        return arg


if __name__ == "__main__":
    sys.exit(main())
