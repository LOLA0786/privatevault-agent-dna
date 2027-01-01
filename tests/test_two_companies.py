"""ADR 0085, rule 5: two companies pay for one thing, and neither pays before the other has
signed. A bank and an NBFC give one loan. A hospital and an insurer settle one claim.

Nothing is patched: each company is two processes, and the payments go to a stand-in bank.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

import pytest

from agent_dna.authority_v01 import sha256_digest
from agent_dna.sqlite_store import SQLiteDecisionStore
from tests.two_companies_world import Company

BORROWER, HOSPITAL, PATIENT = "50100011112222", "50200033334444", "50300055556666"


def _pair(one: Company, two: Company) -> Any:
    try:
        one.start(two)
        two.start(one)
        one.wait()
        two.wait()
        yield one, two
    finally:
        one.stop()
        two.stop()


@pytest.fixture
def lenders(tmp_path):
    """Rs 10 lakh, 80 percent from the bank and 20 from the NBFC."""
    loan = {"thing": ("loan", "LN-88"), "to": BORROWER}
    yield from _pair(
        Company(tmp_path / "bank", "bank", share=800_000, waits_for="nbfc", **loan),
        Company(tmp_path / "nbfc", "nbfc", share=200_000, waits_for="bank", **loan),
    )


@pytest.fixture
def claim(tmp_path):
    """The insurer pays the hospital, and the hospital gives the deposit back."""
    about = {"thing": ("claim", "CL-5")}
    yield from _pair(
        Company(
            tmp_path / "insurer",
            "insurer",
            share=180_000,
            to=HOSPITAL,
            waits_for="hospital",
            **about,
        ),
        Company(
            tmp_path / "hospital",
            "hospital",
            share=50_000,
            to=PATIENT,
            waits_for="insurer",
            **about,
        ),
    )


def waits(answer: dict[str, Any], code: str) -> str:
    assert (answer["decision"], answer["triggered_by"]) == ("block", "statement"), (
        answer
    )
    assert answer["reason"].startswith(f"{code}: "), answer["reason"]
    return str(answer["reason"])


def refused(said: Any, code: str) -> None:
    assert (said.status_code, said.json()["reason_code"]) == (403, f"RECEIVER_{code}")


def kept(both: tuple[Any, Any]) -> None:
    server, gate = both
    assert server.status_code == 200 and server.json()["newest"], server.text
    assert gate.json()["reason_code"] == "RECEIVER_STATEMENT_KEPT", gate.text


def paid(company: Company) -> list[int]:
    return [one["paise"] // 100 for one in company.bank.posts]


def test_a_bank_and_an_nbfc_give_one_loan(lenders):
    bank, nbfc = lenders
    for company in lenders:
        waits(company.ask(), "STATEMENT_MISSING")

    kept(bank.hears(nbfc.says(bank, 800_000, says="KYC done, our 20% is ready")))
    answer = bank.ask()
    assert answer["statements"][0]["says"] == "KYC done, our 20% is ready"
    permit = bank.permit(answer)
    waits(nbfc.ask(), "STATEMENT_MISSING")  # the bank has not signed for the NBFC yet
    kept(nbfc.hears(bank.says(nbfc, 200_000)))

    # The NBFC has a certificate for the bank's gate, to bring what it signs. It cannot pay.
    refused(bank.send(permit, bank.guest), "PRESENTER_MISMATCH")
    assert bank.send(permit).status_code == 200
    assert nbfc.send(nbfc.permit(nbfc.ask())).status_code == 200
    assert (paid(bank), paid(nbfc)) == ([800_000], [200_000])
    _nothing_of_both(bank, nbfc)


def _nothing_of_both(one: Company, two: Company) -> None:
    """Neither has a secret of the other, and each only what was signed for it."""
    for own, other in ((one, two), (two, one)):
        for path in own.folder.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                assert other.key.encode() not in data, path
                for secret in (other.signer, other.voice):
                    assert (
                        bytes(secret) not in data
                        and bytes(secret).hex().encode() not in data
                    )
        with sqlite3.connect(own.folder / "gate.db") as ledger:
            rows = ledger.execute("SELECT document FROM receiver_statements").fetchall()
        assert {json.loads(d)["organisation_id"] for (d,) in rows} == {own.name}


def test_the_bank_cannot_pay_around_the_nbfc(lenders):
    """Attack 7, with the bank's own server and its signing key in the wrong hands."""
    bank, nbfc = lenders
    yes = nbfc.says(bank, 500_000, ago=5, to=BORROWER)
    bank.post("/v1/statements", {"statement": yes})
    permit = bank.permit(bank.ask(500_000))
    # Left out: the gate never saw it.
    refused(bank.send(permit), "STATEMENT_MISSING")
    # Changed: signed by the bank for the NBFC, or with a bigger number.
    for forged in (
        {**yes, "minor_units": 800_000_00},
        {**bank.says(bank, 800_000), "role": "nbfc", "agent_id": nbfc.speaker},
    ):
        said = bank.to_gate(
            "/.well-known/privatevault/statement", {"statement": forged}
        )
        refused(said, "STATEMENT_REFUSED")
    kept(bank.hears(yes))
    # To somebody else: the NBFC has signed for the borrower's account.
    away = bank._action(500_000, "P-0")
    away["parameters"]["to"] = "99990000"
    refused(bank.send(bank.forge(permit, **_acting(away, "P-0"))), "STATEMENT_DIFFERS")
    # For more than the NBFC has signed, or naming something else.
    action = bank._action(800_000, "P-2")
    more = bank.forge(permit, **_acting(action, "P-2"))
    refused(bank.send(more), "STATEMENT_EXCEEDED")
    zeros = bank.forge(permit, obligations_digest="sha256:" + "0" * 64)
    refused(bank.send(zeros), "STATEMENT_CHANGED")
    # Used twice: a second payment with its own number, for the same yes.
    assert bank.send(permit).status_code == 200
    again = bank.forge(permit, **_acting(bank._action(500_000, "P-3"), "P-3"))
    refused(bank.send(again), "STATEMENT_EXCEEDED")
    assert paid(bank) == [500_000]


def _acting(action: dict[str, Any], part: str) -> dict[str, Any]:
    from agent_dna.execution_v01 import sha256_bytes_digest
    from tests.two_companies_world import _dispatch, _wire

    wire = _wire(action["parameters"])
    receiver = f"pay.{action['subject_principal'].split('@')[-1]}"
    return {
        "execution_authorization_id": f"eauth-{part}",
        "decision_receipt_digest": sha256_digest({"decision": part}),
        "action": action,
        "action_digest": sha256_digest(action),
        "expected_wire_bytes_digest": sha256_bytes_digest(wire),
        "expected_wire_bytes_length": len(wire),
        "dispatch": {
            **_dispatch(),
            "operation": "POST /v1/pay",
            "destination": receiver,
            "credential_audience": receiver,
            "idempotency_key_digest": sha256_digest({"part": part}),
        },
    }


def test_the_nbfc_takes_its_yes_back(lenders):
    """Attack 8: after the permit, and before the payment. Nobody at the bank is asked."""
    bank, nbfc = lenders
    kept(bank.hears(nbfc.says(bank, 800_000, ago=5)))
    permit = bank.permit(bank.ask())
    no = nbfc.says(bank, 0, says="the borrower has died")
    done = nbfc.takes_back(bank, no)
    assert (done.returncode, done.stdout) == (
        0,
        "RECEIVER_STATEMENT_KEPT: it counts for loan LN-88; nothing has been paid\n",
    ), done.stderr
    refused(bank.send(permit), "STATEMENT_CHANGED")
    # The bank's server still has the old yes. Its permits are good for nothing.
    assert paid(bank) == []
    bank.post("/v1/statements", {"statement": no})
    waits(bank.ask(part="P-2"), "STATEMENT_EXCEEDED")


def test_it_was_too_late_and_the_nbfc_can_show_it(lenders):
    bank, nbfc = lenders
    kept(bank.hears(nbfc.says(bank, 800_000, ago=5)))
    assert bank.send(bank.permit(bank.ask())).status_code == 200
    done = nbfc.takes_back(bank, nbfc.says(bank, 0))
    assert done.returncode == 1, done.stderr
    assert done.stdout == (
        "RECEIVER_STATEMENT_LATE: it counts for loan LN-88; INR 800000.00 had been let in "
        "before\n"
    )
    receipt = json.loads((nbfc.folder / "receipt.json").read_text())
    assert receipt["reason_code"] == "RECEIVER_STATEMENT_LATE"


def test_the_bank_stops_who_speaks_for_the_nbfc(lenders):
    """Somebody at the NBFC calls: that agent of ours has gone wrong."""
    bank, nbfc = lenders
    kept(bank.hears(nbfc.says(bank, 800_000)))
    permit = bank.permit(bank.ask())
    store = SQLiteDecisionStore(str(bank.folder / "pv.db"))
    store.suspend(
        "agent",
        nbfc.speaker,
        reason="the NBFC called",
        suspended_by="r.iyer",
        suspended_at="2027-01-01T00:00:00Z",
    )
    store.close()
    bank.gate_looks_again()
    refused(bank.send(permit), "STATEMENT_BY_STOPPED")
    waits(bank.ask(part="P-2"), "STATEMENT_BY_STOPPED")
    assert paid(bank) == []


def test_a_hospital_and_an_insurer_settle_one_claim(claim):
    insurer, hospital = claim
    waits(insurer.ask(), "STATEMENT_MISSING")
    kept(
        insurer.hears(
            hospital.says(insurer, 175_000, says="discharged, final bill 1,75,000")
        )
    )
    assert "hospital says up to INR 175000.00 for claim CL-5" in waits(
        insurer.ask(180_000), "STATEMENT_EXCEEDED"
    )
    assert insurer.send(insurer.permit(insurer.ask(175_000))).status_code == 200
    # Of the deposit of Rs 50,000, what the insurer does not cover stays.
    kept(hospital.hears(insurer.says(hospital, 38_000, says="12,000 not covered")))
    waits(hospital.ask(50_000), "STATEMENT_EXCEEDED")
    assert hospital.send(hospital.permit(hospital.ask(38_000))).status_code == 200
    assert (paid(insurer), paid(hospital)) == ([175_000], [38_000])
