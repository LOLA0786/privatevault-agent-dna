# ruff: noqa: F811 - pytest finds the imported fixtures by their names

"""ADR 0082, step 2, from end to end: a server, the receiver kit on a port, and a bank.

What frees a bill that has a permit is the receiver's signed word, and nothing else. The
numbers are those of the attacks in the ADR.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey

from agent_dna.authority_v01 import encode_public_key
from agent_dna.bills.book import BillConfigError, bill_digest, book_file_from_env
from agent_dna.cli import main as pv
from agent_dna.receiver.receipts import (
    RECEIVER_NEVER_ADMITTED,
    RECEIVER_NOT_EXECUTED,
    decode_receipt_header,
    sign_receiver_receipt,
)
from agent_dna.receiver.transactions import EXECUTED, INDETERMINATE, NOT_EXECUTED
from network.receiver_kit.config import ConfigError, build_gate, load_receipt_signer
from network.receiver_kit.config import settings_from_env as kit_settings
from tests.bill_world import (  # noqa: F401
    BILL,
    OPERATIONS,
    ORG,
    BankGate,
    Payer,
    bill,
    book,
    book_file,
    gate,
    paying,
    start,
)
from tests.receiver._world import trust_bundle_for
from tests.results_world import HANG_UP
from tools.receiver_transactions import main as operator

ROOT = Path(__file__).resolve().parents[1]
AFTER_THE_PERMIT = timedelta(seconds=61)


def bring(pay: Payer, receipt: Any, agent: str = "payer-2") -> Any:
    return pay.world.post("/v1/bills/free", {"receipt": receipt}, agent)


def is_taken(pay: Payer) -> bool:
    answer = pay.ask("wallet")
    return answer["decision"] == "block" and answer["reason"].startswith("BILL_TAKEN")


# ---- 24 and 23 -------------------------------------------------------------------


def test_an_ordinary_bill_is_paid_and_stays_paid(paying, gate):
    permit = paying.permit(paying.ask())
    assert gate.send(permit).status_code == 200
    gate.late = AFTER_THE_PERMIT
    assert gate.ask(permit) == {"word": None, "state": EXECUTED, "receipt": None}
    assert is_taken(paying) and len(gate.bank.posts) == 1


def test_a_server_from_yesterdays_backup_pays_no_bill_twice(paying, gate):
    assert gate.send(paying.permit(paying.ask())).status_code == 200
    attempts = paying.world.server.state["bills"]._attempts
    attempts._write("DELETE FROM bill_attempts", ())  # it knows nothing of today
    other = paying.as_agent("payer-2")
    refused = gate.send(other.permit(other.ask()))
    assert refused.status_code == 409
    assert refused.json()["reason_code"] == "RECEIVER_BILL_TAKEN"
    assert len(gate.bank.posts) == 1


# ---- 7: a payment has a bill, or a person ----------------------------------------


def test_a_salary_gets_in_because_a_person_signed(paying, gate):
    paid = paying.ask("salary", approval=paying.approve("salary"))
    assert gate.send(paying.permit(paid, "salary")).status_code == 200


# ---- 10: the permit was never sent -----------------------------------------------


def test_a_permit_that_was_never_sent_frees_its_bill_after_its_end(paying, gate):
    allowed = paying.ask()
    permit = paying.permit(allowed)
    assert gate.ask(permit)["state"] == "NOT_ADMITTED_YET"
    gate.late = AFTER_THE_PERMIT
    said = gate.ask(permit)
    assert said["word"] == RECEIVER_NEVER_ADMITTED
    assert is_taken(paying)  # the receiver has said it, and nobody has brought it yet

    freed = bring(paying, said["receipt"])  # another agent may, or anybody with a key
    assert freed.json() == {"bill": BILL, "word": said["word"], "freed": "now"}
    assert paying.permit(allowed).status_code == 403  # the first decision is over
    gate.late = timedelta(0)
    assert gate.send(permit).json()["reason_code"] == "RECEIVER_PERMIT_CONSUMED"
    assert gate.send(paying.permit(paying.ask())).status_code == 200
    assert len(gate.bank.posts) == 1


# ---- 11 and 12: it got in, and the bank ... --------------------------------------


def test_the_bank_said_no(paying, gate):
    gate.bank.answer = (422, {"error": "the account is closed"})
    first = paying.permit(paying.ask())
    assert gate.send(first).status_code == 422
    said = gate.ask(first)
    assert said["word"] == RECEIVER_NOT_EXECUTED
    assert is_taken(paying)
    assert bring(paying, said["receipt"]).json()["freed"] == "now"
    gate.bank.answer = (200, {})
    second = paying.permit(paying.ask())
    assert gate.send(second).status_code == 200
    # The first word is spent. The bill is the second permit's now, and paid.
    assert bring(paying, said["receipt"]).json()["freed"] == "before"
    assert is_taken(paying) and gate.ask(second)["state"] == EXECUTED


@pytest.mark.parametrize("answer", [500, HANG_UP], ids=["500", "died"])
@pytest.mark.parametrize("found", ["executed", "not-executed"])
def test_nobody_knows_until_an_operator_has_looked(paying, gate, answer, found, capsys):
    gate.bank.answer = (answer, {})
    permit = paying.permit(paying.ask())
    assert gate.send(permit).status_code in (500, 502)
    gate.late = timedelta(days=30)
    assert gate.ask(permit) == {"word": None, "state": INDETERMINATE, "receipt": None}
    assert is_taken(paying)
    _operator_says(gate, found, capsys)
    said = gate.ask(permit)
    if found == "executed":
        assert said["word"] is None and said["state"] == EXECUTED
        return
    assert said["word"] == RECEIVER_NOT_EXECUTED
    assert bring(paying, said["receipt"]).status_code == 200
    assert paying.ask()["decision"] == "allow"


def _operator_says(gate: BankGate, found: str, capsys: Any) -> None:
    digest = bill_digest(ORG, BILL)
    if gate.gate.ledger.shared:  # today's command reads a file
        to = {"executed": EXECUTED, "not-executed": NOT_EXECUTED}[found]
        gate.gate.ledger.resolve_transaction(
            ORG, "bill", digest, resolution=to, actor="ops", note="looked", at="t"
        )
        return
    ledger = ["--ledger", str(gate.folder / "receiver.db")]
    assert operator([*ledger, "list", "--open"]) == 1
    assert json.loads(capsys.readouterr().out)["transaction_key"] == digest
    which = ["--org", ORG, "--operation", "bill", "--key", digest]
    says = ["--as", found, "--by", "ops: a.kumar", "--note", "looked at the bank"]
    assert operator([*ledger, "resolve", *which, *says]) == 0


# ---- 9: words that are none ------------------------------------------------------


def _forged(paying: Payer, gate: BankGate, permit: Any) -> dict[str, Any]:
    """The true receipt after the end of the permit, and what somebody makes of it."""
    gate.late = AFTER_THE_PERMIT
    true = gate.ask(permit)["receipt"]
    key = load_receipt_signer(gate.settings["PV_RECEIPT_KEY_FILE"])
    unsigned = {k: v for k, v in true.items() if k != "signature"}

    def signed(by: Any = key, **changes: Any) -> dict[str, Any]:
        return sign_receiver_receipt({**unsigned, **changes}, by)

    other = paying.permit(paying.ask("bank", "BILL-1043"), "bank", "BILL-1043")
    about_another = gate.ask(other)["receipt"]
    fields = "execution_authorization_id", "execution_authorization_digest"
    starts = permit.json()["authorization"]["not_before"]
    refused = gate.send(permit).headers["x-pv-receiver-signed-receipt"]
    return {
        "unsigned": unsigned,
        "changed after signing": {**true, "sequence": 99},
        "signed by somebody else": signed(SigningKey.generate()),
        "signed by another receiver": signed(receiver_id="branch.example"),
        "with a key nobody knows": signed(receipt_key_id="gate-key-2"),
        "the word about another permit": signed(
            **{fields[1]: about_another[fields[1]]}
        ),
        "about a permit of nobody": signed(**{fields[0]: "eauth-0"}),
        "before the permit had ended": signed(received_at=starts),
        "at no time": signed(received_at="later"),
        "a refused payment is no word": dict(decode_receipt_header(refused)),
        "not an answer to the question": signed(path="/v1/bank"),
        "let in": signed(outcome="ADMITTED", reason_code=None),
        "nothing": {},
    }


def test_no_other_word_frees_a_bill(paying, gate):
    permit = paying.permit(paying.ask())
    for name, receipt in _forged(paying, gate, permit).items():
        answer = bring(paying, receipt)
        assert answer.status_code == 403, name
        assert answer.json()["detail"]["reason_code"] == "BILL_WORD_REFUSED", name
        assert is_taken(paying), name


def test_a_word_frees_the_bill_of_its_own_permit_only(paying, gate):
    salary = paying.permit(
        paying.ask("salary", approval=paying.approve("salary")), "salary"
    )
    assert paying.permit(paying.ask()).status_code == 200
    gate.late = AFTER_THE_PERMIT
    refused = bring(paying, gate.ask(salary)["receipt"])
    assert refused.status_code == 403
    assert refused.json()["detail"]["detail"] == "that permit has no bill"

    attempts = paying.world.server.state["bills"]._attempts
    ((_, permit),) = attempts.permits()
    digest = permit["dispatch"]["idempotency_key_digest"]
    word = {"word": "any", "receipt": {}, "brought_by": "test", "now": time.time()}
    assert attempts.free(digest, permit_id="eauth-of-before", **word) is None
    assert is_taken(paying)


def test_who_may_bring_a_word(paying, gate):
    permit = paying.permit(paying.ask())
    gate.late = AFTER_THE_PERMIT
    word = {"receipt": gate.ask(permit)["receipt"]}
    client = paying.world.client
    assert client.post("/v1/bills/free", json=word).status_code == 401
    assert paying.world.post("/v1/bills/free", word, "desk").status_code == 401
    more = {**word, "bill": "BILL-1043"}
    assert paying.world.post("/v1/bills/free", more, "payer").status_code == 422
    assert is_taken(paying)


def test_a_server_that_was_given_no_keys_believes_nobody(
    start, book_file, gate, monkeypatch
):
    pay = Payer(start(operations=OPERATIONS, PV_BILL_BOOK_FILE=book_file()))
    gate.open(monkeypatch)
    permit = pay.permit(pay.ask())
    gate.late = AFTER_THE_PERMIT
    refused = bring(pay, gate.ask(permit)["receipt"], "payer")
    assert "no key of bank.example is known" in refused.json()["detail"]["detail"]
    pay = Payer(start(operations=[OPERATIONS[-1]], PV_BILL_BOOK_FILE=""))
    assert bring(pay, {}, "payer").status_code == 404


# ---- setting it up ---------------------------------------------------------------


def test_the_server_says_whose_word_counts(paying):
    key = {"X-API-Key": paying.world.keys["payer"]}
    shown = paying.world.client.get("/v1/runtime", headers=key).json()
    assert shown["composition"]["bills"]["receivers"] == ["bank.example"]


def test_a_receiver_does_not_sign_with_our_key(start, book_file, tmp_path):
    start(operations=[OPERATIONS[-1]])
    ours = SigningKey((tmp_path / "exec.key").read_bytes())
    receivers = {"bank.example": {"k": encode_public_key(ours)}}
    with pytest.raises(BillConfigError, match="signs with a key of its own"):
        start(operations=OPERATIONS, PV_BILL_BOOK_FILE=book_file(receivers))


@pytest.mark.parametrize(
    "wrong", [[], {"bank.example": {}}, {"bank.example": "key"}, {"b": {"k": "AAAA"}}]
)
def test_receivers_that_cannot_be_read(book_file, wrong):
    with pytest.raises(BillConfigError, match="receivers has for each receiver ID"):
        book_file_from_env({"PV_BILL_BOOK_FILE": book_file(wrong)})


def test_the_kit_takes_bills_as_its_business_key(tmp_path, gate):
    (tmp_path / "PV_TRUST_BUNDLE.json").write_text(
        json.dumps(trust_bundle_for(SigningKey.generate()))
    )
    settings = kit_settings(gate.settings)
    assert settings.bill_operations == ("POST /v1/bank", "POST /v1/salary")
    assert settings.ledger_restored_at is None
    restored = "PV_RECEIVER_LEDGER_RESTORED_AT"
    set_to = {**gate.settings, restored: "2026-12-30T10:00:00Z"}
    settings = kit_settings(set_to)
    assert build_gate(settings).ledger_restored_at == datetime(
        2026, 12, 30, 10, tzinfo=UTC
    )
    with pytest.raises(ConfigError, match="write it like 2026-12-30T10:00:00Z"):
        kit_settings({**gate.settings, restored: "yesterday"})
    without = {k: v for k, v in gate.settings.items() if "BILL" not in k}
    with pytest.raises(ConfigError, match="PV_RECEIVER_TRANSACTION_KEYS is required"):
        kit_settings(without)


# ---- the operator's command ------------------------------------------------------


def _ok(body: bytes) -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body


@pytest.fixture
def bills(paying, gate, capsys):
    db = os.environ.get("PV_DATABASE_URL") or str(gate.folder / "pv.db")

    def run(action: str, *more: str) -> tuple[int, str]:
        where = ["--receiver", "bank.example", "--url", gate.url]
        code = pv(
            ["bills", action, "--db", db, *(where if action == "ask" else []), *more]
        )
        return code, capsys.readouterr().out

    return run


def test_the_operator_asks_about_all_of_them(paying, gate, bills, book):
    assert bills("list") == (0, "")
    assert bills("ask") == (0, "no permit of bank.example has a bill\n")
    first = paying.permit(paying.ask())
    second = paying.permit(paying.ask("bank", "BILL-1043"), "bank", "BILL-1043")
    # Another receiver's, so not one to ask this gate about.
    book.bills["BILL-1044"] = bill("BILL-1044")
    paying.permit(paying.ask("branch", "BILL-1044"), "branch", "BILL-1044")
    code, listed = bills("list")
    rows = [json.loads(line) for line in listed.splitlines()]
    assert [row["bill"] for row in rows] == [BILL, "BILL-1043", "BILL-1044"]
    assert [row["receiver"] for row in rows] == [
        "bank.example",
        "bank.example",
        "branch.example",
    ]
    assert rows[0]["permit_ends"] == first.json()["authorization"]["expires_at"]
    gate.send(second)
    assert bills("ask") == (
        1,
        f"{BILL}: taken. The receiver says NOT_ADMITTED_YET\n"
        "BILL-1043: taken. The receiver says that it was done\n",
    )
    gate.late = AFTER_THE_PERMIT
    assert bills("ask", "--bill", "BILL-1043")[0] == 0
    nobody = (0, "no permit of bank.example has BILL-1034\n")
    assert bills("ask", "--bill", "BILL-1034") == nobody
    assert bills("ask") == (
        0,
        f"{BILL}: free (RECEIVER_NEVER_ADMITTED)\n"
        "BILL-1043: taken. The receiver says that it was done\n",
    )
    assert paying.ask()["decision"] == "allow"


def test_what_the_operators_command_cannot_do(paying, gate, bills, book_file, capsys):
    paying.permit(paying.ask())
    gate.late = AFTER_THE_PERMIT
    assert bills("ask", "--url", "http://127.0.0.1:1")[0] == 1
    code, said = bills("ask", "--url", "http://bank.example")
    assert code == 1 and "http only to this same computer" in said
    assert bills("ask", "--receiver", "branch.example")[0] == 2
    stranger = {"bank.example": {gate.KEY_ID: encode_public_key(SigningKey.generate())}}
    code, said = bills("ask", "--book-file", book_file(stranger))
    assert code == 1 and "its receiver's word does not count" in said.lower()
    assert pv(["bills", "list", "--db", str(gate.folder / "nothing.db")]) == 2
    assert is_taken(paying)


@pytest.mark.parametrize(
    "answer",
    [b"SSH-2.0", b"", _ok(b"[]"), _ok(b"<html>"), _ok(b"[" * 60_000), _ok(b"{}")],
)
def test_what_answers_there_is_no_receiver(paying, bills, answer):
    paying.permit(paying.ask())
    with socket.create_server(("127.0.0.1", 0)) as server:

        def once() -> None:
            caller, _ = server.accept()
            with caller:
                caller.recv(65536)
                caller.sendall(answer)

        threading.Thread(target=once, daemon=True).start()
        url = f"http://127.0.0.1:{server.getsockname()[1]}"
        code, said = bills("ask", "--url", url)
    assert code == 1 and said.startswith(f"{BILL}: taken. ")
    assert is_taken(paying)


def test_the_kit_and_the_command_as_programs(start, book_file, gate, tmp_path):
    """Attack 10 with nothing patched: a permit of two seconds, the kit in a process of its
    own, and the command as an operator types it."""
    receivers = {"bank.example": {gate.KEY_ID: gate.public_key}}
    file = book_file(receivers)
    env = {"PV_BILL_BOOK_FILE": file, "PV_AUTHORIZATION_TTL_SECONDS": "2"}
    pay = Payer(start(operations=OPERATIONS, **env))
    assert pay.permit(pay.ask()).status_code == 200
    db = os.environ.get("PV_DATABASE_URL") or str(tmp_path / "pv.db")
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    kit = subprocess.Popen(
        [
            *(sys.executable, "-m", "uvicorn", "network.receiver_kit.app:app"),
            *("--port", str(port), "--log-level", "error"),
        ],
        cwd=ROOT,
        env={**os.environ, **gate.settings},
        stderr=subprocess.DEVNULL,
    )
    command = [
        *(sys.executable, "-m", "agent_dna.cli", "bills", "ask", "--db", db),
        *("--receiver", "bank.example", "--url", f"http://127.0.0.1:{port}"),
        *("--book-file", file),
    ]
    try:
        end = time.monotonic() + 40
        while True:
            done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            if done.returncode == 0 or time.monotonic() > end:
                break
            time.sleep(0.3)
    finally:
        kit.terminate()
        kit.wait(10)
    assert done.stdout == f"{BILL}: free (RECEIVER_NEVER_ADMITTED)\n", done.stderr
    assert pay.ask()["decision"] == "allow"
