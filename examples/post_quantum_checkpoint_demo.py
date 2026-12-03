#!/usr/bin/env python3
"""
PrivateVault -- post-quantum checkpoint demonstration (ADR 0050, 0051)
======================================================================
Shor's algorithm, on a large enough quantum computer, recovers an Ed25519
signing key from its public key. With that key a forger can rewrite an
audit log end to end -- every record rehashed, every envelope and the
checkpoint re-signed -- and a verifier that checks Ed25519 alone accepts
the result. A checkpoint that also carries an ML-DSA-65 signature (FIPS
204) closes that hole: Shor's algorithm does not recover ML-DSA keys, and a
pinned ML-DSA key id makes the verifier refuse anything less than both
halves.

The demo records two logs of the same three agent actions:

  honest  PrivateVault holds ap-agent's payment.release for approval; the
          checkpoint is signed Ed25519 + ML-DSA-65.
  forged  the payment was allowed and paid; every record and the
          checkpoint are re-signed with the SAME Ed25519 key. The demo
          hands the forger that key, which is what Shor's algorithm would
          supply. The forger has no ML-DSA key.

It then runs the independent verifier (tools/verify_records.py) seven ways
and asserts every verdict: exit 0 means each one came out as expected.
The files stay in ./pq-demo (or --out), and the last lines printed are
commands that re-run two of the checks when pasted into a shell as they
are. The keys are generated for this run and never written to disk.

Decisions come from the real DecisionEngine and DecisionRecorder with a
neutral drift scorer: the subject here is the signatures, not the policy.
Run in CI by tests/test_post_quantum_checkpoint_demo.py.

    uv run python examples/post_quantum_checkpoint_demo.py
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nacl.signing import SigningKey  # noqa: E402

from agent_dna.advisory import AdvisorySignal, Severity  # noqa: E402
from agent_dna.checkpoint import build_checkpoint  # noqa: E402
from agent_dna.decision import DecisionEngine  # noqa: E402
from agent_dna.decision_recorder import DecisionRecorder  # noqa: E402
from agent_dna.grants import GrantRegistry  # noqa: E402
from agent_dna.pq_signing import (  # noqa: E402
    HYBRID_ALGORITHM,
    PQ_PUBLIC_KEY_BYTES,
    bound_message,
    mldsa_available,
)
from agent_dna.signer_python import ReceiptSigner, generate_keypair  # noqa: E402
from agent_dna.sqlite_store import SQLiteDecisionStore  # noqa: E402
from agent_dna.trace import AgentAction  # noqa: E402

VERIFIER = ROOT / "tools" / "verify_records.py"
ACTIONS = (
    ("ap-agent", "vendor.lookup"),
    ("ap-agent", "payment.release"),
    ("treasury-agent", "ledger.read"),
)
READ_GRANTS = (("ap-agent", "vendor.lookup"), ("treasury-agent", "ledger.read"))
PAYMENT = "ap-agent payment.release"


class NeutralScorer:
    """Zero drift on every action, so grants alone decide."""

    def score(self, action: AgentAction, prev: Any = None) -> AdvisorySignal:
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


@dataclass(frozen=True)
class Log:
    directory: Path
    decisions: dict[str, str]  # "agent capability" -> decision
    executed: frozenset[str]
    checkpoint: dict[str, Any]

    @property
    def records(self) -> Path:
        return self.directory / "records.jsonl"

    @property
    def envelopes(self) -> Path:
        return self.directory / "envelopes.jsonl"


@dataclass(frozen=True)
class Check:
    label: str
    log: Log
    checkpoint: Path
    pin_pq: bool
    passes: bool
    expect: str  # text the verifier must print for this check to hold
    remark: str = ""


def record_log(
    directory: Path, signer: ReceiptSigner, grants: tuple[tuple[str, str], ...]
) -> Log:
    """Run ACTIONS through decide, record them, export, and checkpoint."""
    directory.mkdir(parents=True, exist_ok=True)
    registry = GrantRegistry()
    for agent, capability in grants:
        registry.grant(agent_id=agent, capability=capability, granted_by="ops")
    engine = DecisionEngine(scorer=NeutralScorer(), authorizer=registry)
    decisions: dict[str, str] = {}
    executed: set[str] = set()
    with tempfile.TemporaryDirectory() as tmp:
        store = SQLiteDecisionStore(Path(tmp) / "audit.db")
        try:
            recorder = DecisionRecorder(store=store, signer=signer)
            start = time.time()
            for offset, (agent, capability) in enumerate(ACTIONS):
                action = AgentAction(
                    agent_id=agent, capability=capability, timestamp=start + offset
                )
                result = engine.decide(action)
                record = recorder.record(action, result)
                name = f"{agent} {capability}"
                decisions[name] = result.decision.value
                if result.decision.value == "allow":
                    recorder.report_outcome(record.decision_id, "ok", "executed")
                    executed.add(name)
            store.export_jsonl(directory / "records.jsonl")
            store.export_envelopes_jsonl(directory / "envelopes.jsonl")
        finally:
            store.close()
    with open(directory / "records.jsonl", encoding="utf-8") as handle:
        checkpoint = build_checkpoint(handle, signer=signer)
    write_json(directory / "checkpoint.json", checkpoint)
    return Log(directory, decisions, frozenset(executed), checkpoint)


def write_json(path: Path, value: dict[str, Any]) -> Path:
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    return path


def with_signature(checkpoint: dict[str, Any], signature: dict[str, Any]) -> dict:
    changed = json.loads(json.dumps(checkpoint))
    changed["signature"] = signature
    return changed


def verify(check: Check, public_key: str, pq_key_id: str) -> tuple[int, str]:
    command = [
        sys.executable,
        str(VERIFIER),
        str(check.log.records),
        "--envelopes",
        str(check.log.envelopes),
        "--checkpoint",
        str(check.checkpoint),
        "--trusted-key",
        public_key,
    ]
    if check.pin_pq:
        command += ["--trusted-pq-key-id", pq_key_id]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout + done.stderr


def verifier_says(output: str) -> str:
    """The verifier's own words about the checkpoint signature."""
    failure = re.search(r"FAIL checkpoint .*?\.json: (.+)", output)
    if failure:
        return failure.group(1)
    completeness = re.search(
        r"completeness\s*: checkpoint \S+ covers .*?, (.+)", output
    )
    return completeness.group(1) if completeness else output.strip()[-200:]


def shown(path: Path) -> str:
    """A path as typed from the current directory, quoted for a shell."""
    try:
        text = str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        text = str(path.resolve())
    return shlex.quote(text)


def describe(title: str, log: Log, note: list[str]) -> None:
    print(f"{title}   {shown(log.directory)}")
    width = max(len(name) for name in log.decisions)
    for name, decision in log.decisions.items():
        outcome = "executed" if name in log.executed else "not executed"
        print(f"  {name:<{width}}  {decision}, {outcome}")
    for line in note:
        print(f"  {line}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Record an honest and a forged log, then run the independent "
        "verifier against both with and without the ML-DSA-65 key pinned."
    )
    parser.add_argument(
        "--out", default="pq-demo", help="directory for the logs (default: pq-demo)"
    )
    out = Path(parser.parse_args(argv).out)

    if not mldsa_available():
        print(
            "This Python's cryptography build has no ML-DSA. Run the demo in the "
            "locked environment:\n  uv run python examples/post_quantum_checkpoint_demo.py",
            file=sys.stderr,
        )
        return 2

    keys = generate_keypair()
    honest_signer = ReceiptSigner(
        seed_hex=keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
    )
    # The forger holds the Ed25519 key (Shor's algorithm would recover it) and
    # no ML-DSA key; the empty string also ignores one exported in the shell.
    forger_signer = ReceiptSigner(seed_hex=keys["signing_key"], pq_seed_hex="")
    pq_key_id = str(honest_signer.pq_key_id)
    public_key = keys["public_key"]

    honest = record_log(out / "honest", honest_signer, READ_GRANTS)
    forged = record_log(
        out / "forged", forger_signer, READ_GRANTS + (("ap-agent", "payment.release"),)
    )
    honest_signature = honest.checkpoint["signature"]
    forged_signature = forged.checkpoint["signature"]
    # A forger holding the Ed25519 key re-signs the bound message for the
    # forged hash and keeps the honest ML-DSA half: that half signed the honest
    # hash, so it cannot cover this one.
    kept_message = bound_message(
        forged.checkpoint["checkpoint_hash"], public_key, honest_signature["pq_key_id"]
    )
    kept = write_json(
        out / "forged" / "checkpoint-with-honest-mldsa.json",
        with_signature(
            forged.checkpoint,
            {
                **honest_signature,
                "signed_hash": forged.checkpoint["checkpoint_hash"],
                "signature": SigningKey(bytes.fromhex(keys["signing_key"]))
                .sign(kept_message)
                .signature.hex(),
            },
        ),
    )
    # ... or binds an ML-DSA key of its own, which the stolen Ed25519 key
    # vouches for. Only a pinned ML-DSA key id refuses that.
    own = write_json(
        out / "forged" / "checkpoint-with-forger-mldsa.json",
        with_signature(
            forged.checkpoint,
            ReceiptSigner(
                seed_hex=keys["signing_key"], pq_seed_hex=secrets.token_bytes(32).hex()
            ).sign_hash_hybrid(forged.checkpoint["checkpoint_hash"]),
        ),
    )

    print("PrivateVault post-quantum checkpoint demo (ADR 0050, 0051)\n")
    print("Keys made for this run, never written to disk")
    print(f"  Ed25519 public key  {public_key}")
    print(f"  ML-DSA-65 key id    {pq_key_id}")
    print(
        f"                      (sha256 of the {PQ_PUBLIC_KEY_BYTES:,}-byte public key)\n"
    )
    describe(
        "Honest log",
        honest,
        [
            f"checkpoint signed {honest_signature['algorithm']}: "
            f"{len(json.dumps(honest_signature)):,} bytes of JSON, against "
            f"{len(json.dumps(forged_signature)):,} for Ed25519 alone",
        ],
    )
    describe(
        "Forged log",
        forged,
        [
            "every record and the checkpoint re-signed with the Ed25519 key,",
            "which Shor's algorithm would recover from the public key above;",
            "the forger has no ML-DSA-65 key",
        ],
    )

    checks = [
        Check(
            "honest log, Ed25519 key pinned",
            honest,
            honest.directory / "checkpoint.json",
            pin_pq=False,
            passes=True,
            expect="the ML-DSA-65 key is NOT PINNED",
        ),
        Check(
            "honest log, Ed25519 and ML-DSA-65 keys pinned",
            honest,
            honest.directory / "checkpoint.json",
            pin_pq=True,
            passes=True,
            expect="both halves verified, ML-DSA key pinned",
        ),
        Check(
            "forged log, Ed25519 key pinned",
            forged,
            forged.directory / "checkpoint.json",
            pin_pq=False,
            passes=True,
            expect="signed by a trusted key",
            remark="the forgery is accepted",
        ),
        Check(
            "forged log, Ed25519 and ML-DSA-65 keys pinned",
            forged,
            forged.directory / "checkpoint.json",
            pin_pq=True,
            passes=False,
            expect="is signed with Ed25519 only",
        ),
        Check(
            "forged log with the honest ML-DSA-65 signature attached",
            forged,
            kept,
            pin_pq=True,
            passes=False,
            expect="invalid ML-DSA-65 signature over the bound message",
        ),
        Check(
            "forged log with an ML-DSA-65 key of the forger's own",
            forged,
            own,
            pin_pq=True,
            passes=False,
            expect="untrusted ML-DSA key",
        ),
        Check(
            "forged log with the forger's own ML-DSA-65 key, Ed25519 key pinned",
            forged,
            own,
            pin_pq=False,
            passes=True,
            expect="the ML-DSA-65 key is NOT PINNED",
            remark="why the ML-DSA key id must be pinned",
        ),
    ]

    print(f"Independent verifier: {shown(VERIFIER)}")
    failures = []
    for check in checks:
        code, output = verify(check, public_key, pq_key_id)
        held = (code == 0) == check.passes and check.expect in output
        verdict = "PASS" if code == 0 else "FAIL"
        remark = f"  ({check.remark})" if check.remark else ""
        print(f"  {check.label}")
        print(f"    {verdict}  {verifier_says(output)}{remark}")
        if not held:
            failures.append(check.label)
            print(
                f"    UNEXPECTED: wanted {'PASS' if check.passes else 'FAIL'} "
                f"saying {check.expect!r}"
            )
            print("    " + output.replace("\n", "\n    "))

    story = (
        honest.decisions.get(PAYMENT) != "allow"
        and forged.decisions.get(PAYMENT) == "allow"
        and PAYMENT in forged.executed
        and honest_signature["algorithm"] == HYBRID_ALGORITHM
        and forged_signature["algorithm"] == "Ed25519"
    )
    if not story:
        failures.append("the two logs do not differ the way the demo describes")
    print()
    if failures:
        print(f"{len(failures)} result(s) did not come out as expected:")
        for label in failures:
            print(f"  {label}")
        return 1
    print(f"All {len(checks)} verdicts came out as expected. Ed25519 alone accepted")
    print("the forged log; with the ML-DSA-65 key id pinned, every forgery failed.\n")

    print(
        "Re-run the honest (PASS) and forged (FAIL) checks; paste these lines as they are:\n"
    )
    print(f"ED25519_KEY={public_key}")
    print(f"MLDSA_KEY_ID={pq_key_id}")
    for log in (honest, forged):
        print(
            f"uv run python {shown(VERIFIER)} {shown(log.records)} "
            f"--envelopes {shown(log.envelopes)} "
            f"--checkpoint {shown(log.directory / 'checkpoint.json')} "
            "--trusted-key $ED25519_KEY --trusted-pq-key-id $MLDSA_KEY_ID"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
