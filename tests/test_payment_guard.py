"""ADR 0078, step 2: a guard that is asked, on a running server.

The vendor book here is a stand-in that keeps the contract of ``agent_dna.guards.asking``.
cbrain has the real one, and tests it against the same contract.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_dna import ask_service
from agent_dna.guards import asking
from agent_dna.guards.config import GuardConfigError, parse_guards
from tests.guard_world import MAIL_CODES, guard, guards_file, start  # noqa: F401
from tests.test_guards import registry

KNOWN, UNKNOWN = "50100222333444", "912010055556666"
TOKEN = "book-" + "t" * 32
CODES = {
    "ACCOUNT_NOT_KNOWN": {
        "about": "bank account",
        "then": "hold",
        "says": "The owner has not accepted this account.",
    },
    "LIMIT_PASSED": {
        "about": "bank account",
        "then": "hold",
        "says": "This is more than the owner has allowed for this account.",
    },
    "EVERYTHING_STOPPED": {
        "about": "bank account",
        "then": "stop",
        "says": "The owner has stopped all payments.",
    },
}


class Book(ThreadingHTTPServer):
    """Knows one account, with a limit of Rs 1,000 counted over all questions."""

    daemon_threads = True
    block_on_close = False

    def __init__(self) -> None:
        self.limit, self.stopped, self.drips = 100_000, False, False
        self.counted: dict[str, int] = {}
        self.heard: list[dict] = []
        self.lock = threading.Lock()
        self.answer = lambda _question, answer: answer  # a test may spoil it
        book = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers["Authorization"] != f"Bearer {TOKEN}":
                    return self.say(401, {})
                said = book.answer(asked, book.look(asked))
                if book.drips:
                    return self.drip(json.dumps(said).encode())
                if said is not None:
                    self.say(200, said)

            def do_DELETE(self) -> None:
                book.counted.pop(self.path.rsplit("/", 1)[-1], None)
                self.say(200, {})

            def say(self, status: int, body: object) -> None:
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def drip(self, body: bytes) -> None:
                self.send_response(200)
                self.end_headers()
                for byte in body:
                    self.wfile.write(bytes([byte]))
                    time.sleep(0.05)

            def log_message(self, *_args: object) -> None:
                return

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True).start()

    def look(self, asked: dict) -> dict:
        with self.lock:
            self.heard.append(asked)
            codes = ["EVERYTHING_STOPPED"] if self.stopped else []
            question, money = asked["question"], asked["money"]
            if asked["about"]["bank account"] != [KNOWN]:
                codes.append("ACCOUNT_NOT_KNOWN")
            elif money:
                went = sum(p for q, p in self.counted.items() if q != question)
                if went + money["minor_units"] > self.limit:
                    codes.append("LIMIT_PASSED")
            if asked["count"] and money:
                self.counted[question] = money["minor_units"]
        return {"spec": asking.ANSWER_SPEC, "question": question, "codes": codes}

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/v1/firms/acme/payments"


@pytest.fixture()
def book():
    running = Book()
    yield running
    running.shutdown()
    running.server_close()


@pytest.fixture()
def asked(book, tmp_path):
    """The guards file's entry for this book."""
    token = tmp_path / "book-token"
    token.write_text(TOKEN + "\n")

    def _asked(**changes):
        asks = {"url": book.url, "token_file": str(token), "timeout_seconds": 0.5}
        return {
            "id": "payment-guard",
            "mode": "enforce",
            "covers": ["pay", "add-account"],
            "asks": {**asks, **changes.pop("asks", {})},
            "codes": CODES,
            **changes,
        }

    return _asked


@pytest.fixture()
def world(start, asked):  # noqa: F811
    return start(asked())


# ---- what the book says ---------------------------------------------------------------


def test_only_an_account_the_owner_knows_is_paid(world):
    assert world.pay(KNOWN)["decision"] == "allow"
    held = world.pay(UNKNOWN)
    assert held["decision"] == "require_approval" and held["triggered_by"] == "guard"
    assert "The owner has not accepted this account." in held["reason"]
    # Written another way it is not known either: here matching too much would pay.
    for typed in ("0" + KNOWN, KNOWN[:4] + "-" + KNOWN[4:]):
        assert world.pay(typed)["decision"] == "require_approval"


def test_the_book_is_asked_what_the_server_read(world, book):
    said = {"evidence": {"account_known": True, "guards": []}}
    assert world.pay(UNKNOWN, 7, **said)["decision"] == "require_approval"
    (question,) = book.heard
    assert question["about"] == {"bank account": [UNKNOWN]}
    assert question["money"] == {"minor_units": 700, "currency": "INR"}
    assert question["operations"] == ["pay"] and question["count"] is True
    assert "payer" not in json.dumps(question)


def test_adding_an_account_is_asked_about_too(world):
    added = world.ask("add-account", {"vendor": "V-1", "bank": {"number": UNKNOWN}})
    assert added["decision"] == "require_approval"
    known = world.ask("add-account", {"vendor": "V-1", "bank": {"number": KNOWN}})
    assert known["decision"] == "allow"


def test_the_owner_can_pay_an_unknown_account_once(world):
    held = world.pay(UNKNOWN)
    assert held["guard_findings"]["findings"][0]["code"] == "ACCOUNT_NOT_KNOWN"
    blind = world.approve(UNKNOWN)
    assert "APPROVAL_FINDINGS_MISMATCH" in world.pay(UNKNOWN, approval=blind)["reason"]
    paid = world.pay(UNKNOWN, approval=world.approve(UNKNOWN, held=held))
    assert paid["decision"] == "allow"
    assert world.permit(paid, UNKNOWN).status_code == 200
    assert world.pay(UNKNOWN)["decision"] == "require_approval"


def test_one_finger_stops_payments_by_api(world, book):
    allowed = world.pay(KNOWN)
    book.stopped = True
    stopped = world.pay(KNOWN)
    assert stopped["decision"] == "block"
    assert "The owner has stopped all payments." in stopped["reason"]
    # And one that was already allowed gets no permit.
    refused = world.permit(allowed, KNOWN)
    assert refused.status_code == 403
    assert refused.json()["detail"]["reason_code"] == "AUTHORIZE_GUARD_FINDING"


def test_an_account_taken_out_after_the_decision_gets_no_permit(world, book):
    allowed = world.pay(KNOWN)
    book.answer = lambda _q, said: {**said, "codes": ["ACCOUNT_NOT_KNOWN"]}
    assert world.permit(allowed, KNOWN).status_code == 403


# ---- the limit the owner signed ----------------------------------------------------------


def test_small_payments_add_up_to_the_limit(world):
    answers = [world.pay(KNOWN, 300)["decision"] for _ in range(4)]
    assert answers == ["allow"] * 3 + ["require_approval"]  # Rs 900 of 1,000


def test_a_swarm_adds_up_to_the_limit(world):
    together = threading.Barrier(8)

    def pay(_n: int) -> str:
        together.wait()
        return world.pay(KNOWN, 250)["decision"]

    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(pay, range(8))).count("allow") == 4


def test_a_payment_that_is_not_allowed_does_not_count(world, book):
    large = 200_000  # a rule asks for the owner
    assert world.pay(KNOWN, large)["decision"] == "require_approval"
    assert world.pay(KNOWN, 2_000_000)["decision"] == "block"
    assert world.pay(UNKNOWN)["decision"] == "require_approval"
    assert book.counted == {}
    assert world.pay(KNOWN, 1000)["decision"] == "allow"


def test_a_payment_does_not_stand_in_its_own_way(world, book):
    """Before the permit it is asked about again, and is itself in the count."""
    paid = world.pay(KNOWN, 1000)
    assert world.permit(paid, KNOWN, 1000).status_code == 200
    first, second = book.heard
    assert (first["question"], second["count"]) == (second["question"], False)


def test_a_fault_before_the_seal_takes_the_count_back(world, book, monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("no record")

    monkeypatch.setattr(world.server.state["recorder"], "record", broken)
    with pytest.raises(RuntimeError):
        world.pay(KNOWN, 1000)
    assert book.counted == {}


# ---- no answer ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "spoil",
    [
        lambda _q, _a: None,
        lambda _q, _a: b"<html>welcome</html>",
        lambda _q, a: json.dumps(a).encode() + b" " * 100_000,
        lambda _q, _a: b"[" * 60_000,
        lambda _q, _a: [],
        lambda _q, _a: {},
        lambda _q, a: {**a, "question": "0" * 64},
        lambda _q, a: {**a, "spec": "pv-guard-answer/9"},
        lambda _q, a: {**a, "codes": None},
        lambda _q, a: {**a, "codes": "ACCOUNT_KNOWN"},
        lambda _q, a: {**a, "codes": ["ACCOUNT_IS_FINE"]},
        lambda _q, a: {**a, "allow": True},
    ],
    ids="hangs up|html|too long|too deep|a list|nothing|another question|another spec|null|"
    "text|another code|something more".split("|"),
)
def test_what_is_not_an_answer_holds(world, book, spoil):
    book.answer = spoil
    held = world.pay(KNOWN)
    assert held["decision"] == "require_approval" and "GUARD_SILENT" in held["reason"]
    assert "Nobody has checked this request." in held["reason"]


@pytest.mark.parametrize("wrong", ["down", "token"])
def test_a_book_that_cannot_be_asked_holds(start, asked, book, tmp_path, wrong):  # noqa: F811
    if wrong == "down":
        book.shutdown()
        book.server_close()
        world = start(asked())
    else:
        other = tmp_path / "other"
        other.write_text("x" * 40)
        world = start(asked(asks={"token_file": str(other)}))
    held = world.pay(KNOWN)
    assert held["decision"] == "require_approval" and "GUARD_SILENT" in held["reason"]
    signed = world.approve(KNOWN, held=held)  # the owner may still pay
    assert world.pay(KNOWN, approval=signed)["decision"] == "allow"


def test_an_approval_given_while_the_book_was_silent_is_not_for_what_it_says(
    world, book
):
    book.answer = lambda _q, _a: None
    held = world.pay(UNKNOWN)
    paid = world.pay(UNKNOWN, approval=world.approve(UNKNOWN, held=held))
    assert paid["decision"] == "allow"
    book.answer = lambda _q, said: said  # it is back, and does not know this account
    assert world.permit(paid, UNKNOWN).status_code == 403


def test_a_slow_book_costs_its_time_and_no_more(world, book):
    book.answer = lambda _q, said: time.sleep(3) or said
    before = time.monotonic()
    assert world.pay(KNOWN)["decision"] == "require_approval"
    assert time.monotonic() - before < 2
    assert world.ask("read", {"id": "1"})["decision"] == "allow"  # it is not asked


def test_a_book_that_answers_byte_by_byte_has_no_longer(world, book):
    book.drips = True
    before = time.monotonic()
    assert "GUARD_SILENT" in world.pay(KNOWN)["reason"]
    assert time.monotonic() - before < 2


def test_a_book_that_hangs_does_not_take_every_thread(world, book, monkeypatch):
    monkeypatch.setattr(ask_service, "WAIT_SECONDS", 0.05)
    (asker,) = world.server.state["guards"]._askers.values()
    for _ in range(ask_service.AT_ONCE):
        assert asker._places.acquire(blocking=False)
    held = world.pay(KNOWN)
    assert held["decision"] == "require_approval" and book.heard == []
    asker._places.release()
    assert world.pay(KNOWN)["decision"] == "allow"


def test_the_token_goes_to_no_other_address(world, book):
    heard = []

    class Elsewhere(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            heard.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args: object) -> None:
            return

    other = ThreadingHTTPServer(("127.0.0.1", 0), Elsewhere)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    handler = book.RequestHandlerClass
    old = handler.do_POST

    def redirect(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(302)
        self.send_header("Location", f"http://127.0.0.1:{other.server_port}/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    handler.do_POST = redirect
    try:
        assert "GUARD_SILENT" in world.pay(KNOWN)["reason"]
    finally:
        handler.do_POST = old
        other.shutdown()
        other.server_close()
    assert heard == []


# ---- observing, and next to a guard that reports ---------------------------------------------


def test_a_book_that_observes_changes_no_answer(start, asked, book):  # noqa: F811
    world = start(asked(mode="observe"))
    paid = world.pay(UNKNOWN)
    assert paid["decision"] == "allow"
    assert world.permit(paid, UNKNOWN).status_code == 200
    book.answer = lambda _q, _a: None
    assert world.pay(KNOWN)["decision"] == "allow"
    said = world.overview()["guards"]["payment-guard"]
    assert {code: a["requests"] for code, a in said["answers"].items()} == {
        "ACCOUNT_NOT_KNOWN": 1,
        "GUARD_SILENT": 1,
    }


def test_two_guards_are_one_list_for_the_owner(start, asked):  # noqa: F811
    world = start(asked(), guard())
    world.report(("ACCOUNT_CAME_BY_MAIL", UNKNOWN))
    held = world.pay(UNKNOWN)
    found = held["guard_findings"]["findings"]
    assert [f["code"] for f in found] == ["ACCOUNT_CAME_BY_MAIL", "ACCOUNT_NOT_KNOWN"]
    signed = world.approve(UNKNOWN, held=held)
    assert world.pay(UNKNOWN, approval=signed)["decision"] == "allow"
    assert MAIL_CODES["ACCOUNT_CAME_BY_MAIL"]["says"] in held["reason"]


# ---- the file ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"asks": {"url": "http://book.internal/x"}}, "https://host/path"),
        ({"asks": {"url": "https://me:secret@book.internal/x"}}, "https://host/path"),
        ({"asks": {"url": "https://book.internal/x?firm=1"}}, "https://host/path"),
        ({"asks": {"url": 7}}, "https://host/path"),
        ({"asks": {"timeout_seconds": 60}}, "from 0.1 to 10"),
        ({"asks": {"timeout_seconds": True}}, "from 0.1 to 10"),
        ({"asks": {"token_file": "/nowhere"}}, "FileNotFoundError"),
        ({"asks": {"ca_file": "/nowhere"}}, "FileNotFoundError"),
        ({"asks": {"header": "x"}}, "may have ca_file and timeout_seconds"),
        ({"covers": "*"}, "lists what it covers"),
        ({"most_open": 5}, "or asks"),
    ],
)
def test_bad_files_do_not_start(asked, changes, why):
    with pytest.raises(GuardConfigError, match=why):
        parse_guards(guards_file(asked(**changes)), registry())


def test_a_short_token_does_not_start(asked, tmp_path):
    short = tmp_path / "short"
    short.write_text("secret\n")
    with pytest.raises(GuardConfigError, match="32 characters or more"):
        parse_guards(guards_file(asked(asks={"token_file": str(short)})), registry())


def test_a_guard_that_is_asked_has_no_key(start, asked):  # noqa: F811
    with pytest.raises(GuardConfigError, match="needs no API key"):
        start(asked(id="mail-guard"))


def test_the_runtime_does_not_show_where_the_book_is(world, book):
    key = {"X-API-Key": world.keys["payer"]}
    said = world.client.get("/v1/runtime", headers=key).json()["composition"]["guards"]
    assert said["guards"]["payment-guard"]["asked"] is True
    assert str(book.server_port) not in json.dumps(said)
