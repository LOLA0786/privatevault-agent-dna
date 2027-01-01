"""ADR 0085, rule 5: the gate that pays wants the signed word of the other company itself.

A bank pays its part of a loan that an NBFC gives with it. Here the bank's own decision server
is in the wrong hands: every permit below has the right signature.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any

import pytest
from nacl.signing import SigningKey
from starlette.testclient import TestClient

from agent_dna.authority_v01 import encode_public_key, sign_document
from agent_dna.bills.statements import make_statement, obligations_digest
from agent_dna.bills.totals import part_digest
from agent_dna.money import Money
from agent_dna.operation_registry import parse_operation_registry
from agent_dna.receiver import gate as g
from agent_dna.receiver.asgi import ReceiverGateMiddleware, ReceiverGateProxy
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.receipts import (
    STATEMENT_PATH,
    verify_receiver_receipt_chain,
)
from agent_dna.receiver.statements import GateStatements
from tests.pg_support import requires_pg
from tests.results_world import Bank

from ._world import DESTINATION, NOW, ORG, RECEIVER
from .test_receiver_bills import Bills

LOAN = "LN-88"
TEXT, WHOLE = {"type": "string"}, {"type": "integer"}
ACTION = "loan.disburse_transfer"
NBFC, DESK, LEGAL = (SigningKey.generate() for _ in range(3))
ROLES = {
    "nbfc": {
        "nbfc-credit": {"k1": encode_public_key(NBFC)},
        "nbfc-desk": {"k1": encode_public_key(DESK)},
    },
    "legal": {"legal-agent": {"k1": encode_public_key(LEGAL)}},
}
KEYS = {"nbfc-credit": NBFC, "nbfc-desk": DESK, "legal-agent": LEGAL}


def operation(name: str, **more: Any) -> dict[str, Any]:
    fields = {"loan": TEXT, "part": TEXT, "paise": WHOLE, "currency": TEXT, "to": TEXT}
    return {
        "operation_id": name,
        "capability": f"test.{name}",
        "action": ACTION,
        "transport": "https",
        "destination": DESTINATION,
        "credential_audience": RECEIVER,
        "operation": f"POST /v1/{name}",
        "parameters_schema": {
            "type": "object",
            "properties": fields,
            "additionalProperties": False,
        },
        "moves": {
            "amount": "paise",
            "unit": "minor",
            "currency": "currency",
            "currencies": ["INR", "USD"],
            "to": ["to"],
            "to_kind": "bank account",
        },
        "total": {"of": "loan", "id": "loan", "part": "part"},
        **more,
    }


OPERATIONS = [
    operation("disburse", statements=["nbfc"]),
    operation("fee"),  # takes from the same loan, and waits for nobody
    operation("mortgage", statements=["nbfc", "legal"]),
    operation("rent", total={"of": "flat", "id": "loan", "part": "part"}),
    {
        **{k: v for k, v in operation("look").items() if k != "total"},
        "moves": False,
    },
    operation("elsewhere", credential_audience="another.example", statements=["legal"]),
]
PAYING = frozenset(f"POST /v1/{name}" for name in ("disburse", "fee", "mortgage"))


def statements(operations: Any = None, roles: Any = None) -> GateStatements:
    registry = parse_operation_registry(
        {"spec": "pv-operations/0.1", "operations": operations or OPERATIONS}
    )
    return GateStatements(
        registry, roles or ROLES, receiver_id=RECEIVER, organisation_id=ORG
    )


class Loan(Bills):
    """The permits are made with the decision server's own key."""

    def __init__(self, folder: Any, ledger: Any = None, **gate: Any) -> None:
        super().__init__(
            folder,
            ledger,
            **{"bill_operations": PAYING, "statements": statements(), **gate},
        )

    def permit_for(self, *said: Any, **how: Any) -> dict[str, Any]:
        name, part = how.pop("name", "disburse"), how.pop("part", "P-1")
        request = {
            "loan": LOAN,
            "part": part,
            "paise": round(how.pop("rupees", 800_000) * 100),
            "currency": "INR",
            "to": "50100011112222",
            **how.pop("fields", {}),
        }
        return self.permit(
            operation=f"POST /v1/{name}",
            parameters=request,
            bill=part_digest(ORG, "loan", LOAN, part),
            approval_artifact_digest=None,
            obligations=obligations_digest(said_as_sealed(*said)),
            **how,
        )

    def pay(self, *said: Any, at: datetime = NOW, **how: Any) -> g.ReceiverDecision:
        return self.send(self.permit_for(*said, **how), at=at)

    def bring(self, document: Any, at: datetime = NOW) -> dict[str, Any]:
        raw = document if isinstance(document, bytes) else _body(document)
        status, answer = self.gate.take_statement(raw, received_at=at)
        refused = answer["reason_code"] == "RECEIVER_STATEMENT_REFUSED"
        assert status == (403 if refused else 200), answer
        assert answer["receipt"]["reason_code"] == answer["reason_code"]
        return answer

    def says(self, rupees: float = 800_000, *args: Any, **changes: Any) -> Any:
        document = says(rupees, *args, **changes)
        assert self.bring(document)["reason_code"] != "RECEIVER_STATEMENT_REFUSED"
        return document


def _body(document: Any) -> bytes:
    return json.dumps({"statement": document}).encode()


def said_as_sealed(*said: Any) -> list[dict[str, Any]]:
    from agent_dna.bills.statements import read_statement

    return [read_statement(one).sealed() for one in said]


def says(
    rupees: float = 800_000,
    agent: str = "nbfc-credit",
    *,
    ago: float = 60,
    key: Any = None,
    **changes: Any,
) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "organisation_id": ORG,
        "role": "legal" if agent == "legal-agent" else "nbfc",
        "agent_id": agent,
        "key_id": "k1",
        "of": "loan",
        "thing_id": LOAN,
        "version": 1,
        "money": Money(round(rupees * 100), "INR"),
        "now": NOW - timedelta(seconds=ago),
    }
    return make_statement(key or KEYS[agent], **{**fields, **changes})


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=requires_pg)])
def w(request, tmp_path):
    shared = request.param == "postgresql"
    ledger = ReceiverLedger(request.getfixturevalue("dsn")) if shared else None
    yield Loan(tmp_path, ledger)
    if ledger is not None:
        ledger.close()


def why(decision: g.ReceiverDecision, code: str) -> str:
    assert (decision.admitted, decision.http_status) == (False, 403), decision
    assert decision.reason_code == f"RECEIVER_{code}", decision
    assert decision.receipt["reason_code"] == decision.reason_code
    assert decision.receipt["outcome"] == "REFUSED"
    return str(decision.detail)


# ---- left out, changed, used twice -----------------------------------------------


def test_the_bank_does_not_pay_before_the_nbfc_has_signed(w):
    """Its own server says yes, and may even name a statement that nobody brought."""
    assert why(w.pay(), "STATEMENT_MISSING") == (
        "nbfc has said nothing about loan LN-88 yet"
    )
    why(w.pay(says()), "STATEMENT_MISSING")
    said = w.says()
    first = w.permit_for(said)
    assert w.send(first).admitted
    assert w.gate.record_outcome(w.send(first), 200) is None  # it was not let in again


def test_a_permit_that_names_no_statement_or_another_one(w):
    said = w.says()
    assert why(w.send(w.permit_for()), "STATEMENT_CHANGED") == (
        "the permit was not made for what is signed about loan LN-88 now; decide again"
    )
    zeros = w.permit_for(said)
    nothing = w.permit(
        operation="POST /v1/disburse",
        parameters=zeros["action"]["parameters"],
        bill=zeros["dispatch"]["idempotency_key_digest"],
        approval_artifact_digest=None,
    )
    why(w.send(nothing), "STATEMENT_CHANGED")
    why(w.pay(says(900_000)), "STATEMENT_CHANGED")
    assert w.pay(said).admitted


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"key": SigningKey.generate()}, "signature is not that of this key"),
        ({"key": DESK}, "signature is not that of this key"),
        ({"key_id": "k2"}, "nbfc-credit has no key k2 for nbfc"),
        ({"agent_id": "stranger"}, "stranger has no key k1 for nbfc"),
        ({"role": "legal"}, "nbfc-credit has no key k1 for legal"),
        ({"organisation_id": "nbfc.example"}, "for another organisation"),
        ({"ago": -61}, "made in the future"),
        ({"ago": 86400, "lasts": timedelta(seconds=60)}, "it has ended"),
    ],
)
def test_what_the_nbfc_has_not_signed_for_this_bank(w, changes, words):
    answer = w.bring(says(**changes))
    assert answer["reason_code"] == "RECEIVER_STATEMENT_REFUSED"
    assert words in answer["detail"] and answer["statement"] is None
    assert answer["let_in"] == []
    why(w.pay(), "STATEMENT_MISSING")


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"{",
        b"\xff",
        b'{"statement": 1}',
        b'{"statement": {}}',
        b'{"statement": {}, "statement": {}}',
        b"[" * 90_000,
        json.dumps({"statement": says(), "more": 1}).encode(),
        json.dumps(says()).encode(),
    ],
)
def test_what_is_no_statement(w, body):
    assert w.bring(body)["reason_code"] == "RECEIVER_STATEMENT_REFUSED"


def test_a_changed_statement_is_no_statement(w):
    bigger = {**says(), "minor_units": 900_000_00}
    assert "signature" in w.bring(bigger)["detail"]


def test_somebody_changes_it_in_the_ledger(w):
    """Whoever has the file of the ledger cannot make a statement with it."""
    said = w.says(1)
    more = {**said, "minor_units": 800_000_00}
    with w.ledger._session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE receiver_statements SET document = ?, minor_units = ?",
            (json.dumps(more), 800_000_00),
        )
        conn.commit()
    assert "signature is not that of this key" in why(w.pay(more), "STATEMENT_MISSING")


def test_one_statement_for_two_payments(w):
    """Two permits for two parts, each within the number, and together too much."""
    said = w.says(800_000)
    assert w.pay(said, rupees=500_000).admitted
    assert why(w.pay(said, part="P-2", rupees=300_000.01), "STATEMENT_EXCEEDED") == (
        "nbfc says up to INR 800000.00 for loan LN-88, INR 500000.00 is taken, and INR "
        "300000.01 more is too much"
    )
    assert w.pay(said, part="P-2", rupees=300_000).admitted
    why(w.pay(said, part="P-3", rupees=0.01), "STATEMENT_EXCEEDED")
    why(w.pay(w.says(700_000, ago=50), part="P-4"), "STATEMENT_EXCEEDED")


def test_more_than_the_number_in_one_payment(w):
    said = w.says(799_999.99)
    assert why(w.pay(said), "STATEMENT_EXCEEDED") == (
        "nbfc says up to INR 799999.99 for loan LN-88, INR 800000.00 is too much"
    )


def test_the_money_goes_to_somebody_else(w):
    """The NBFC has said yes, and the bank's server sends it to another account."""
    said = w.says(to="50100011112222")
    assert why(w.pay(said, fields={"to": "99990000"}), "STATEMENT_DIFFERS") == (
        "nbfc has signed for loan LN-88 to another receiver than this one"
    )
    legal = w.says(800_000, "legal-agent", to="99990000")
    why(w.pay(said, legal, name="mortgage"), "STATEMENT_DIFFERS")
    assert w.pay(said).admitted


def test_a_receiver_that_cannot_be_read(w):
    """With a letter that only looks like an a."""
    changed = {k: v for k, v in says().items() if k != "signature"}
    changed["to"] = "5010\u0430"
    bad = sign_document(changed, NBFC, signature_field="signature")
    assert "does not name a receiver" in w.bring(bad)["detail"]


def test_a_statement_for_another_loan(w):
    said = w.says(thing_id="LN-89")
    why(w.pay(said), "STATEMENT_MISSING")
    # And the payment says another loan than the one that was signed for.
    why(w.pay(said, fields={"loan": "ln-89"}), "STATEMENT_DIFFERS")
    assert w.pay(said, fields={"loan": "LN-89"}).admitted


@pytest.mark.parametrize(
    "fields", [{"loan": "LN 88 "}, {"loan": ""}, {"paise": -1}, {"currency": "EUR"}]
)
def test_a_payment_that_cannot_be_read(w, fields):
    why(w.pay(w.says(), fields=fields), "STATEMENT_DIFFERS")


def test_forty_payments_at_the_same_moment(w):
    said = w.says(800_000)
    permits = [w.permit_for(said, part=f"P-{n}", rupees=100_000) for n in range(40)]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(w.send, permits))
    assert sum(r.admitted for r in results) == 8
    assert {r.reason_code for r in results} == {None, "RECEIVER_STATEMENT_EXCEEDED"}


# ---- taken back ------------------------------------------------------------------


def test_the_nbfc_takes_it_back_after_the_permit(w):
    permit = w.permit_for(w.says())
    answer = w.bring(says(0, ago=10))
    assert answer["reason_code"] == "RECEIVER_STATEMENT_KEPT"
    assert answer["detail"] == "it counts for loan LN-88; nothing has been paid"
    why(w.send(permit), "STATEMENT_CHANGED")
    why(w.pay(says(0, ago=10)), "STATEMENT_EXCEEDED")
    # The old yes does not come back by being brought again.
    again = w.bring(says())
    assert again["reason_code"] == "RECEIVER_STATEMENT_OLD" and again["let_in"] == []
    why(w.send(permit), "STATEMENT_CHANGED")
    # A new one does not wake the old permit up either.
    said = w.says(ago=5)
    why(w.send(permit), "STATEMENT_CHANGED")
    assert w.pay(said).admitted


@pytest.mark.parametrize("fraction", [".5", ".000001"])
def test_half_a_second_later(w, fraction):
    """Of two in one second the smaller one counts, however the time is written."""
    said = w.says(ago=10)
    later = {k: v for k, v in says(0, ago=10).items() if k != "signature"}
    later["issued_at"] = later["issued_at"].replace("Z", f"{fraction}Z")
    no = sign_document(later, NBFC, signature_field="signature")
    assert w.bring(no)["reason_code"] == "RECEIVER_STATEMENT_KEPT"
    why(w.pay(said), "STATEMENT_CHANGED")
    why(w.pay(no), "STATEMENT_EXCEEDED")


def test_a_colleague_takes_it_back(w):
    permit = w.permit_for(w.says())
    w.says(0, "nbfc-desk", ago=10)
    why(w.send(permit), "STATEMENT_CHANGED")


def test_it_was_too_late(w):
    assert w.pay(w.says(), rupees=500_000).admitted
    answer = w.bring(says(0, ago=10))
    assert answer["reason_code"] == "RECEIVER_STATEMENT_LATE"
    assert answer["detail"] == (
        "it counts for loan LN-88; INR 500000.00 had been let in before"
    )
    assert answer["let_in"] == [{"minor_units": 500_000_00, "currency": "INR"}]
    why(w.pay(says(0, ago=10), part="P-2", rupees=1), "STATEMENT_EXCEEDED")


def test_it_is_paid_or_taken_back_in_time_and_never_both(w):
    """Both arrive at the same moment, fifty times."""
    together = threading.Barrier(2)

    def send(permit: dict[str, Any]) -> bool:
        together.wait()
        return w.send(permit).admitted

    def take_back(document: dict[str, Any]) -> bool:
        together.wait()
        return bool(w.bring(document)["reason_code"] == "RECEIVER_STATEMENT_KEPT")

    with ThreadPoolExecutor(2) as pool:
        for n in range(50):
            loan = f"LN-{1000 + n}"
            said = w.says(thing_id=loan)
            permit = w.permit_for(said, part=f"P-{n}", fields={"loan": loan})
            paid = pool.submit(send, permit)
            in_time = pool.submit(take_back, says(0, ago=10, thing_id=loan))
            assert paid.result() != in_time.result()


# ---- what else does not count ----------------------------------------------------


def test_it_ends_between_the_permit_and_the_payment(w):
    said = w.says(ago=60, lasts=timedelta(seconds=75))
    permit = w.permit_for(said)
    assert "ended at" in why(
        w.send(permit, at=NOW + timedelta(seconds=15)), "STATEMENT_ENDED"
    )
    assert w.send(permit, at=NOW + timedelta(seconds=14)).admitted


def test_who_pays_did_not_say_it(w):
    why(w.pay(w.says(), agent="NBFC-Credit"), "STATEMENT_BY_PAYER")


def test_an_agent_that_is_stopped_since(w):
    class Stops:
        current = None

        @staticmethod
        def refusal(*_: Any, **__: Any) -> None:
            return None

    w.gate.revocations = Stops()
    said = w.says()
    w.gate.revocations.current = {"suspended_agents": ["NBFC-credit"]}
    why(w.pay(said), "STATEMENT_BY_STOPPED")
    assert w.pay(w.says(800_000, "nbfc-desk", ago=10)).admitted


def test_a_key_that_is_taken_out_takes_its_statements_with_it(w):
    said = w.says()
    w.gate.statements = statements(roles={**ROLES, "nbfc": {"x": {"k": "y"}}})
    assert "has no key k1" in why(w.pay(said), "STATEMENT_MISSING")


def test_a_ledger_from_a_backup_has_forgotten_what_was_taken_back(w):
    """ADR 0086. The NBFC signs again, and then it counts."""
    said = w.says(ago=40)
    w.gate.ledger_restored_at = NOW - timedelta(seconds=40)
    permit = w.permit_for(said, not_before="2026-10-08T12:00:20Z")
    assert "ledger was restored" in why(w.send(permit), "STATEMENT_BEFORE_RESTORE")
    answer = w.bring(says(ago=41))
    assert answer["reason_code"] == "RECEIVER_STATEMENT_REFUSED"
    new = w.says(ago=39)
    assert w.pay(new, not_before="2026-10-08T12:00:20Z").admitted


# ---- several roles, and the other operations of this receiver --------------------


def test_every_role_of_the_operation(w):
    nbfc = w.says()
    why(w.pay(nbfc, name="mortgage"), "STATEMENT_MISSING")
    legal = w.says(600_000, "legal-agent")
    why(w.pay(nbfc, name="mortgage"), "STATEMENT_CHANGED")
    assert why(w.pay(nbfc, legal, name="mortgage"), "STATEMENT_EXCEEDED").startswith(
        "legal says up to INR 600000.00"
    )
    assert w.pay(legal, nbfc, name="mortgage", rupees=600_000).admitted


def test_what_does_not_wait_counts_too(w):
    assert w.pay(name="fee", rupees=100_000).admitted
    said = w.says()
    why(w.pay(said, part="P-2"), "STATEMENT_EXCEEDED")
    assert w.pay(said, part="P-2", rupees=700_000).admitted
    # That one is not held back by the number: nobody asked for a statement there.
    assert w.pay(name="fee", part="P-3", rupees=5).admitted
    assert w.pay(name="rent", part="P-4", rupees=5).admitted  # another kind of thing


def test_only_what_the_file_has(w):
    """A server in the wrong hands names another address, action or field."""
    assert why(w.pay(name="transfer"), "OPERATION_NOT_DECLARED") == (
        "no operation in PV_OPERATIONS_FILE of this gate covers the request"
    )
    why(w.pay(name="elsewhere"), "OPERATION_NOT_DECLARED")
    why(w.pay(fields={"also_to": "x"}), "OPERATION_NOT_DECLARED")
    look = {"loan": LOAN, "part": "", "paise": 0, "currency": "INR", "to": ""}
    assert w.permit_for(name="look", fields=look)
    assert w.pay(name="look", part="P-9", fields=look).admitted


def test_two_operations_cover_it(tmp_path):
    twice = [*OPERATIONS, {**operation("disburse"), "operation_id": "no-waiting"}]
    w = Loan(tmp_path, statements=statements(twice))
    assert why(w.pay(w.says()), "OPERATION_AMBIGUOUS") == (
        "disburse, no-waiting all cover the request"
    )


def test_one_address_for_two_actions(tmp_path):
    """They are told apart by the action, which the permit has signed."""
    fee = {**operation("fee"), "operation": "POST /v1/disburse", "action": "loan.fee"}
    w = Loan(
        tmp_path,
        statements=statements([operation("disburse", statements=["nbfc"]), fee]),
    )
    why(w.pay(), "STATEMENT_MISSING")
    assert w.pay(w.says()).admitted


def test_money_in_two_currencies(w):
    dollars = {"currency": "USD"}
    said = w.says()
    assert why(w.pay(said, fields=dollars), "STATEMENT_DIFFERS") == (
        "nbfc spoke of INR for loan LN-88"
    )
    assert w.pay(name="fee", fields=dollars, rupees=1).admitted
    assert why(w.pay(said, part="P-2"), "STATEMENT_DIFFERS") == (
        "USD 1.00 was let in for loan LN-88, and this is in INR"
    )
    answer = w.bring(says(1, ago=1))
    assert answer["detail"].endswith("USD 1.00 had been let in before")


# ---- a payment that failed, and a restart ----------------------------------------


@pytest.mark.parametrize(("status", "counts"), [(422, False), (200, True), (503, True)])
def test_only_what_failed_for_sure_is_given_back(w, status, counts):
    said = w.says()
    first = w.permit_for(said)
    w.gate.record_outcome(w.send(first), status)
    second = w.pay(said, part="P-2")
    if counts:
        why(second, "STATEMENT_EXCEEDED")
        return
    assert second.admitted
    # The first permit was used, and is not good for a second try.
    assert w.send(first).reason_code == "RECEIVER_STATEMENT_EXCEEDED"
    w.gate.record_outcome(second, 422)
    assert w.send(first).reason_code == g.RECEIVER_PERMIT_CONSUMED
    assert w.pay(said, part="P-3").admitted


def test_a_payment_with_two_claims_counts_once(tmp_path):
    """Its part, and a number in the request that this receiver takes once as well."""
    w = Loan(tmp_path, transaction_keys={"POST /v1/disburse": "part"})
    said = w.says()
    assert w.pay(said, rupees=500_000).admitted
    assert w.pay(said, part="P-2", rupees=300_000).admitted


def test_a_restart_changes_nothing(tmp_path):
    w = Loan(tmp_path)
    said = w.says()
    assert w.pay(said, rupees=500_000).admitted
    w.gate.ledger = ReceiverLedger(w.ledger_path)
    why(w.pay(said, part="P-2", rupees=300_001), "STATEMENT_EXCEEDED")


def test_a_ledger_that_fails_lets_nothing_in_and_keeps_nothing(w, monkeypatch):
    said = w.says()

    def broken(*_: Any, **__: Any) -> Any:
        raise OSError("disk")

    monkeypatch.setattr(w.gate.statements, "_check", broken)
    refused = w.pay(said)
    assert (refused.admitted, refused.http_status) == (False, 503)
    monkeypatch.setattr(w.gate.statements, "bring", broken)
    status, answer = w.gate.take_statement(_body(says(0, ago=1)), received_at=NOW)
    assert (status, answer["receipt"]) == (503, None)


# ---- what is set up wrongly does not start ---------------------------------------


def test_it_has_to_claim_what_it_counts(tmp_path):
    with pytest.raises(ValueError, match="missing: POST /v1/fee; POST /v1/mortgage"):
        Loan(tmp_path, bill_operations=frozenset({"POST /v1/disburse"}))


def test_nobody_waits_at_this_receiver():
    with pytest.raises(ValueError, match="no operation of .* waits for a role"):
        statements([operation("fee")])


def test_a_gate_without_the_files_is_as_it_was(tmp_path):
    w = Loan(tmp_path, statements=None)
    assert w.pay().admitted and w.pay(name="transfer", part="P-2").admitted
    with pytest.raises(RuntimeError):
        w.gate.take_statement(b"")


# ---- over HTTP, with the gate's signature on the answer --------------------------


def _inside(calls: list[str]) -> Any:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        calls.append(scope["path"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    return app


@pytest.fixture(params=["middleware", "proxy"])
def site(request, tmp_path):
    w, calls, bank = Loan(tmp_path), [], Bank()
    if request.param == "middleware":
        app: Any = ReceiverGateMiddleware(_inside(calls), w.gate)
    else:
        url = f"http://127.0.0.1:{bank.port}"
        app = ReceiverGateProxy(w.gate, url, allow_http_upstream=True)
    yield w, TestClient(app), lambda: [*calls, *bank.posts]
    bank.shutdown()
    bank.server_close()


def _today(rupees: float = 1, **changes: Any) -> dict[str, Any]:
    return says(rupees, **{"now": datetime.now(NOW.tzinfo), **changes})


def test_nothing_behind_the_gate_sees_a_statement(site):
    w, client, seen = site
    said = client.post(STATEMENT_PATH, content=_body(_today()))
    assert said.status_code == 200, said.text
    assert said.json()["reason_code"] == "RECEIVER_STATEMENT_KEPT"
    w.gate.max_body_bytes = 20
    assert client.post(STATEMENT_PATH, content=_body(_today())).status_code == 413
    other = client.get(STATEMENT_PATH), client.post(STATEMENT_PATH + "?a=1")
    assert {o.json()["reason_code"] for o in other} == {"RECEIVER_PERMIT_MISSING"}
    w.gate.statements = None
    assert client.post(STATEMENT_PATH, content=b"{}").json()["reason_code"] == (
        "RECEIVER_PERMIT_MISSING"
    )
    assert seen() == []


def test_the_receipts_are_one_chain(w):
    w.says()
    w.pay()
    w.pay(w.says(ago=30))
    w.bring(b"{}")
    w.says(0, ago=1)
    receipts = list(w.ledger.iter_receipts())
    report = verify_receiver_receipt_chain(
        receipts, receiver_public_keys=w.published_keys, receiver_id=RECEIVER
    )
    assert (report.ok, report.count) == (True, 6), report
    assert [r["reason_code"] for r in receipts] == [
        "RECEIVER_STATEMENT_KEPT",
        "RECEIVER_STATEMENT_CHANGED",
        "RECEIVER_STATEMENT_KEPT",
        None,
        "RECEIVER_STATEMENT_REFUSED",
        "RECEIVER_STATEMENT_LATE",
    ]
