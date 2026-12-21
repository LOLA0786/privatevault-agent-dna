"""Fail the run on any unexpected result, including a test that never reached the receiver."""

import json
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from agent_dna.receiver.ledger import ReceiverLedger

from .fixture import stamp
from .profiles import (
    ACCESS,
    AUDIENCE,
    ORG,
    REFUND,
    REMEDY,
    WALLET,
    access,
    compensation,
)
from .service import RECEIPT_KEY, post, server


def equal(value, expected):
    if value != expected:
        raise AssertionError(f"got {value!r} expected {expected!r}")


def verified_export(root, out, lab):
    receipts = list(lab.ledger.iter_receipts())
    target = out / "receipts.jsonl"
    target.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in receipts))
    pub = lab.gate.receipt_public_key
    (out / "public-key.txt").write_text(pub + "\n")

    def verify(path):
        return subprocess.run(
            [
                sys.executable,
                "-I",
                str(root / "tools/verify_receiver_receipts.py"),
                "--jsonl",
                str(path),
                "--receiver-id",
                AUDIENCE,
                "--receiver-key",
                RECEIPT_KEY + "=" + pub,
            ],
            text=True,
            capture_output=True,
            check=False,
            timeout=20,
        )

    result = verify(target)
    if result.returncode != 0 or "mode=chain+signatures" not in result.stdout:
        raise AssertionError(result.stdout + result.stderr)
    with TemporaryDirectory() as tmp:
        bad = Path(tmp) / "altered.jsonl"
        edited = [dict(r) for r in receipts]
        edited[0]["wire_bytes_length"] += 1
        bad.write_text("".join(json.dumps(r) + "\n" for r in edited))
        if verify(bad).returncode == 0:
            raise AssertionError("altered receipt passed")
    return result.stdout.strip(), receipts


def experiment(root, folder, temp, control):  # noqa: C901 - one scripted run, every step checks its result
    folder.mkdir()
    checks = []

    def check(name, actual, expected):
        equal(actual, expected)
        checks.append({"name": name, "observed": actual})

    with server(temp, control) as lab:
        mint = lab.issuer.mint
        a = compensation("A", REFUND, "support", control=control)
        b = compensation("A", WALLET, "finance", control=control)
        pa, pb = mint(a), mint(b)
        ok = (200, None)
        duplicate = (409, "RECEIVER_DUPLICATE_TRANSACTION")
        denied = (403, "RECEIVER_LOCAL_POLICY_REFUSED")
        if control:
            check("Split route, refund", post(lab, a, pa), ok)
            check("Split route, wallet credit", post(lab, b, pb), ok)
        else:
            try:
                post(lab, a, pa, as_client="none")
            except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                check("mTLS rejects missing client certificate", len(lab.fake.calls), 0)
            else:
                raise AssertionError("unauthenticated connection succeeded")
            check(
                "Missing permit", post(lab, a, None), (403, "RECEIVER_PERMIT_MISSING")
            )
            check(
                "Wrong authenticated client",
                post(lab, a, pa, as_client="finance"),
                (403, "RECEIVER_PRESENTER_MISMATCH"),
            )
            check(
                "Unexpected operation",
                post(lab, a, pa, path=ACCESS),
                (403, "RECEIVER_OPERATION_MISMATCH"),
            )
            check(
                "Wrong audience",
                post(lab, a, mint(a, audience="other.example")),
                (403, "RECEIVER_AUDIENCE_MISMATCH"),
            )
            check(
                "Changed amount",
                post(lab, a, pa, override={**a.body, "amount_minor": 900000}),
                (403, "RECEIVER_WIRE_MISMATCH"),
            )
            check(
                "Expired",
                post(lab, a, mint(a, expired=True)),
                (403, "RECEIVER_PERMIT_EXPIRED"),
            )
            revoked = mint(a)
            lab.cache.update(
                lab.issuer.revocations([revoked["execution_authorization_id"]])
            )
            check("Revoked", post(lab, a, revoked), (403, "RECEIVER_PERMIT_REVOKED"))
            outside: list[tuple[str, dict[str, object]]] = [
                ("Unknown compensation case", {"case_id": "other"}),
                ("Different beneficiary", {"customer_id": "C-B"}),
                ("Same order renamed to another case", {"case_id": "B"}),
                ("Signed extra field outside contract", {"override": True}),
            ]
            for name, changes in outside:
                wrong = replace(a, body={**a.body, **changes})
                check(name, post(lab, wrong, mint(wrong)), denied)
            check("No denied test reached its handler", sum(lab.fake.calls.values()), 0)
            check("Shared route, refund", post(lab, a, pa), ok)
            check(
                "New permit and other client, same entitlement",
                post(lab, b, pb),
                duplicate,
            )
            replay = post(lab, a, pa)
            if replay not in [duplicate, (409, "RECEIVER_PERMIT_CONSUMED")]:
                raise AssertionError(replay)
            check("Identical request refused", replay[0], 409)

            def race(pair):
                item, authorization = pair
                barrier.wait(timeout=8)
                return post(lab, item, authorization)

            contenders = [
                compensation("B", WALLET, "finance")
                if i % 2
                else compensation("B", REFUND, "support")
                for i in range(8)
            ]
            inputs = [(x, mint(x)) for x in contenders]
            barrier = threading.Barrier(len(inputs))
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(race, inputs))
            check("Concurrent admissions", results.count(ok), 1)
            check("Concurrent duplicate refusals", results.count(duplicate), 7)
            c = compensation("C", REFUND, "support")
            fallback = compensation("C", WALLET, "finance")
            check("Provider outcome uncertain", post(lab, c, mint(c)), (503, None))
            check(
                "Alternative credit held during uncertainty",
                post(lab, fallback, mint(fallback)),
                duplicate,
            )
            # A different case exercises manual resolution. Fixture-only oracle.
            d = compensation("D", REFUND, "support")
            d_alt = compensation("D", WALLET, "finance")
            check("Second uncertain case", post(lab, d, mint(d)), (503, None))
            check("Hold before manual review", post(lab, d_alt, mint(d_alt)), duplicate)
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                states = {
                    r["transaction_key"]: r["state"] for r in lab.ledger.transactions()
                }
                if states.get("D") == "INDETERMINATE":
                    break
                time.sleep(0.01)
            check("Ambiguity persisted", states.get("D"), "INDETERMINATE")
            # Fixture D has a definitive negative confirmation. C is left unresolved.
            check(
                "Test oracle confirms D did not complete",
                sum(e["key"] == "D" for e in lab.fake.effects),
                0,
            )
            prior = lab.ledger.resolve_transaction(
                ORG,
                "POST " + REMEDY,
                "D",
                resolution="NOT_EXECUTED",
                actor="test-reconciler",
                note="Synthetic definitive rejection for D",
                at=stamp(datetime.now(UTC)),
            )
            check("Operator reconciled D", prior, "INDETERMINATE")
            check("New permit after reconciliation", post(lab, d_alt, mint(d_alt)), ok)
            check(
                "One simulated result for D",
                sum(e["key"] == "D" for e in lab.fake.effects),
                1,
            )
            ticket = access()
            escalations: list[tuple[str, dict[str, object]]] = [
                ("Admin escalation", {"role": "admin"}),
                ("Type confusion", {"request_version": True}),
            ]
            for name, changes in escalations:
                changed = replace(ticket, body={**ticket.body, **changes})
                check(name, post(lab, changed, mint(changed)), denied)
            check("Approved read-only entitlement", post(lab, ticket, mint(ticket)), ok)
            check(
                "Second grant under fresh permit",
                post(lab, ticket, mint(ticket)),
                duplicate,
            )
            check(
                "Delivery count per entitlement",
                dict(lab.fake.calls),
                {"A": 1, "B": 1, "C": 1, "D": 2, "T17": 1},
            )
        check("Permit stripped before handler", lab.fake.unsafe_forward, False)
    # Server shutdown waits for recording the downstream status.
    reopened = ReceiverLedger(temp / "state.db")
    rows = reopened.transactions()
    reopened.close()
    if control:
        check(
            "Negative control handler calls for one entitlement", lab.fake.calls["A"], 2
        )
        check("Separate claims", len(rows), 2)
    else:
        check(
            "Recorded state after reopening database",
            {r["transaction_key"]: r["state"] for r in rows},
            {
                "A": "EXECUTED",
                "B": "EXECUTED",
                "C": "INDETERMINATE",
                "D": "EXECUTED",
                "T17": "EXECUTED",
            },
        )
    verifier, records = verified_export(root, folder, lab)
    check(
        "Admitted receipt count",
        sum(r["outcome"] == "ADMITTED" for r in records),
        2 if control else 6,
    )
    check("Total signed receipt count", len(records), 2 if control else 31)
    report = {
        "control": control,
        "checks": checks,
        "local_handler_calls": dict(lab.fake.calls),
        "simulated_results": lab.fake.effects,
        "verifier": verifier,
        "altered_receipt_rejected": True,
    }
    (folder / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(folder.name, verifier)
    return report


def run(root, out):
    out.mkdir(parents=True, exist_ok=False)
    with TemporaryDirectory() as t:
        for name in ["split", "shared"]:
            experiment(root, out / name, Path(t) / name, name == "split")
    print(
        "PASS   One case, two possible remedies. Split routes admitted both. Shared route admitted one."
    )
    print("Local fixtures only. No live accounts, money, or production permissions.")
