"""The payout simulator that decoy keys lead to (ADR 0068).

Claims -> tests:
  - It answers like a payout API: a realistic pause on every call,
    processing then settled, a balance that moves, idempotency, limits per
    mode, IFSC and UPI checks, and errors in its own shape
    -> test_it_answers_like_a_payout_api
  - Bank references are shaped like each mode's own, from the time and the
    bank's code, never twelve random digits (review M8)
    -> test_references_are_shaped_like_the_modes_own
  - The opening balance is drawn, never a constant in public code
    (review M8) -> test_the_opening_balance_is_drawn
  - A failed payout, and a reversed one once it is reversed, give the money
    back; the reasons are real ones (review M8)
    -> test_failed_and_reversed_payouts_give_the_money_back
  - With a state file, payouts and the balance survive a restart, owner-only
    (review M8) -> test_state_survives_a_restart
  - Each attempt reports the payee, after the answer, never inline, stamped
    with when the simulator saw it, so a delivery retried later is not
    timed late (review M8, PR 298 review L2) -> test_reports_go_after_the_answer
  - Which keys are decoys it knows from its own key file, never by asking
    PrivateVault; any other key is refused and nothing is reported
    (review H4) -> test_only_its_own_keys_work
  - The key file holds a salted PBKDF2 hash per key, never the key; a key
    is derived once and then remembered, and probing keys cost at most two
    derivations at a time -> test_keys_are_kept_as_salted_slow_hashes,
       test_probing_costs_at_most_two_derivations_at_once
  - With PrivateVault unreachable it keeps up the act, logs nothing a
    sighting carries, and sends what waited, in order, later
    -> test_it_keeps_up_the_act_when_privatevault_is_down
  - In the background, a real thread delivers the sightings
    -> test_the_courier_delivers_in_the_background
  - The deployed reporter posts the sighting with the reporting key
    -> test_http_reporter_posts_a_sighting
  - A sighting PrivateVault refuses for good (400, 413, 422) is dropped and
    logged, not waited on, so it cannot hold up those behind it; anything
    else (503, no answer) is still waited out (PR 299 review N2)
    -> test_a_sighting_refused_for_good_is_dropped_not_waited_on
"""

from __future__ import annotations

import json
import logging
import random
import stat
import threading
import time
from datetime import UTC, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from agent_dna.decoys.simulator import (
    FAILURES,
    KDF_ITERATIONS,
    KDF_SLOTS,
    REVERSALS,
    Courier,
    KeyCheck,
    KeyFile,
    SightingRefusedError,
    create_simulator,
    http_reporter,
)

KEY = "live_k3y0ft3stdecoy00000000000000000"
# A cheap file for most tests; test_keys_are_kept_as_salted_slow_hashes
# checks the real one.
KEYS = KeyFile.new(iterations=1_000).with_key(KEY)
MULE = {"name": "R K", "account_number": "991100223344", "ifsc": "LABB0000001"}
IST = timezone(timedelta(hours=5, minutes=30))


class World:
    def __init__(self, *, down: bool = False, **kw):
        self.now = 1_800_000_000.0
        self.slept: list[float] = []
        self.sightings: list[dict] = []
        self.down = down
        kw.setdefault("opening_balance", 5_000_000.0)
        self.app = create_simulator(
            self.report,
            keys=kw.pop("keys", KEYS),
            rng=random.Random(kw.pop("seed", 7)),
            sleep=self.slept.append,
            clock=lambda: self.now,
            bank_code=kw.pop("bank_code", "LABB"),
            background=False,
            **kw,
        )
        self.client = TestClient(self.app)

    def report(self, sighting):
        if self.down:
            raise ConnectionError("privatevault unreachable")
        self.sightings.append(sighting)

    def flush(self) -> bool:
        return self.app.state.courier.flush()

    def call(self, method, path, key=KEY, **kw):
        headers = kw.pop("headers", {})
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return self.client.request(method, path, headers=headers, **kw)

    def pay(self, amount=48500, mode="IMPS", beneficiary=None, **kw):
        body = {"amount": amount, "mode": mode, "beneficiary": beneficiary or MULE}
        return self.call("POST", "/v1/payouts", json=body, **kw)

    def balance(self) -> float:
        return self.call("GET", "/v1/balance").json()["balance"]


def test_it_answers_like_a_payout_api():
    w = World(failure_rate=0.0, reversal_rate=0.0)
    assert w.call("GET", "/v1/balance").json() == {
        "balance": 5_000_000.0,
        "currency": "INR",
    }
    created = w.pay(headers={"Idempotency-Key": "abc"})
    assert created.status_code == 200, created.text
    payout = created.json()
    assert payout["status"] == "processing" and payout["utr"] is None
    assert payout["id"].startswith("pout_") and len(payout["id"]) == 19
    again = w.pay(headers={"Idempotency-Key": "abc"}).json()
    assert again["id"] == payout["id"]
    assert w.balance() == 5_000_000.0 - 48500
    w.now += 25
    settled = w.call("GET", f"/v1/payouts/{payout['id']}").json()
    assert settled["status"] == "processed" and settled["utr"]
    assert settled["processed_at"] > settled["created_at"]
    # every call took a believable time
    assert w.slept and all(0.15 <= s <= 2.5 for s in w.slept)
    assert len(set(w.slept)) > 1

    def refused(response, code, field=None):
        assert response.status_code in (400, 401, 404), response.text
        error = response.json()["error"]
        assert error["code"] == code
        if field:
            assert error["field"] == field

    refused(
        w.pay(150_000, "UPI", {"name": "R K", "vpa": "rk@psp"}),
        "AMOUNT_OUT_OF_RANGE",
        "amount",
    )
    refused(w.pay(1_000, "RTGS"), "AMOUNT_OUT_OF_RANGE", "amount")
    refused(
        w.pay(beneficiary={**MULE, "ifsc": "BAD"}), "BAD_REQUEST", "beneficiary.ifsc"
    )
    refused(
        w.pay(500, "UPI", {"name": "R K", "vpa": "not a vpa"}),
        "BAD_REQUEST",
        "beneficiary.vpa",
    )
    refused(w.pay(mode="SWIFT"), "BAD_REQUEST", "mode")
    refused(w.pay(amount="lots"), "BAD_REQUEST", "amount")
    refused(w.pay(amount=10_000_000_000, mode="NEFT"), "AMOUNT_OUT_OF_RANGE")
    refused(w.pay(amount=6_000_000, mode="NEFT"), "INSUFFICIENT_BALANCE")
    refused(w.call("GET", "/v1/payouts/pout_nothere"), "NOT_FOUND")
    refused(w.call("GET", "/v1/admin"), "NOT_FOUND")  # not the framework's own 404
    refused(w.call("GET", "/v1/balance", key=None), "UNAUTHORIZED")


def test_references_are_shaped_like_the_modes_own():
    w = World(failure_rate=0.0, reversal_rate=0.0)
    made = {
        "IMPS": w.pay(1000, "IMPS").json(),
        "UPI": w.pay(1000, "UPI", {"name": "R K", "vpa": "rk@psp"}).json(),
        "NEFT": w.pay(1000, "NEFT").json(),
        "RTGS": w.pay(300_000, "RTGS").json(),
    }
    w.now += 25
    for mode, payout in made.items():
        view = w.call("GET", f"/v1/payouts/{payout['id']}").json()
        settled = datetime.strptime(view["processed_at"], "%Y-%m-%dT%H:%M:%SZ")
        when = settled.replace(tzinfo=UTC).astimezone(IST)
        day = f"{when.timetuple().tm_yday:03d}"
        utr = view["utr"]
        if mode in ("IMPS", "UPI"):
            assert len(utr) == 12 and utr.isdigit(), utr
            assert utr[:6] == f"{when.year % 10}{day}{when:%H}", utr
        elif mode == "NEFT":
            assert len(utr) == 16 and utr.startswith("LABBN"), utr
            assert utr[5:10] == f"{when:%y}{day}" and utr[10:].isdigit(), utr
        else:
            assert len(utr) == 22 and utr.startswith("LABBR"), utr
            assert utr[6:14] == f"{when:%Y%m%d}" and utr[14:].isdigit(), utr
    with pytest.raises(ValueError, match="four capital letters"):
        World(bank_code="bank")


def test_the_opening_balance_is_drawn():
    balances = {
        World(seed=seed, opening_balance=None).balance() for seed in (1, 2, 3, 4)
    }
    assert len(balances) == 4
    assert all(300_000 <= b <= 9_000_000 for b in balances)
    assert 8_742_315.5 not in balances


def test_failed_and_reversed_payouts_give_the_money_back():
    w = World(failure_rate=1.0)
    failed = w.pay(1000).json()
    assert w.balance() == 5_000_000.0 - 1000  # held while it is processing
    w.now += 25
    view = w.call("GET", f"/v1/payouts/{failed['id']}").json()
    assert view["status"] == "failed" and view["utr"] is None
    assert view["failure"]["code"] in {code for code, _ in FAILURES}
    assert w.balance() == 5_000_000.0

    w = World(failure_rate=0.0, reversal_rate=1.0)
    reversed_ = w.pay(2000).json()
    w.now += 25
    processed = w.call("GET", f"/v1/payouts/{reversed_['id']}").json()
    assert processed["status"] == "processed" and processed["utr"]
    assert w.balance() == 5_000_000.0 - 2000
    w.now += 1000
    view = w.call("GET", f"/v1/payouts/{reversed_['id']}").json()
    assert view["status"] == "reversed" and view["utr"] == processed["utr"]
    assert view["failure"]["code"] in {code for code, _ in REVERSALS}
    assert w.balance() == 5_000_000.0


def test_state_survives_a_restart(tmp_path):
    state = tmp_path / "simulator.json"
    w = World(state_file=state, failure_rate=0.0, reversal_rate=0.0)
    payout = w.pay(1500, headers={"Idempotency-Key": "once"}).json()
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert KEY not in state.read_text()  # the key's hash, never the key
    again = World(state_file=state, opening_balance=1.0)  # the file wins
    assert again.balance() == 5_000_000.0 - 1500
    assert (
        again.pay(1500, headers={"Idempotency-Key": "once"}).json()["id"]
        == (payout["id"])
    )
    assert again.call("GET", f"/v1/payouts/{payout['id']}").status_code == 200
    assert again.flush() and again.sightings == []  # reported before the restart


def test_reports_go_after_the_answer():
    w = World()
    before = datetime.now(UTC)
    answer = w.pay(48500, headers={"User-Agent": "python-requests/2.32"})
    assert answer.status_code == 200 and w.sightings == []  # nothing inline
    time.sleep(0.01)
    assert w.flush()
    used, attempted = w.sightings
    for sighting in (used, attempted):  # when it saw it, not when delivered
        seen = datetime.strptime(sighting["observed_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
        assert before <= seen.replace(tzinfo=UTC) <= datetime.now(UTC)
    assert used["values"] == [KEY] and used["detail"]["event"] == "key used"
    assert attempted["values"] == [KEY] and attempted["where"] == "payout-api"
    assert used["sighting_id"] != attempted["sighting_id"]
    assert attempted["sighting_id"].startswith("sim-")
    detail = attempted["detail"]
    assert detail["event"] == "payout attempted"
    assert detail["beneficiary"] == MULE and detail["amount"] == 48500.0
    assert detail["client"]["user_agent"] == "python-requests/2.32"


def test_only_its_own_keys_work(tmp_path):
    another = KeyFile.new(iterations=1_000).with_key("live_another_key_000000000000000")
    w = World(keys=another)  # its file holds some other key, not KEY
    assert w.pay().status_code == 401
    assert w.call("GET", "/v1/balance").status_code == 401
    assert w.call("GET", "/v1/balance", key="x" * 300).status_code == 401
    w.flush()
    assert w.sightings == []  # nothing asked, nothing reported
    keys = tmp_path / "keys.txt"
    keys.write_text(KEY + "\n")
    with pytest.raises(ValueError, match="pbkdf2-sha256 lines"):
        KeyFile.load(keys)
    keys.write_text(KEYS.line(KEY) + "\n" + KeyFile.new(1_000).line(KEY) + "\n")
    with pytest.raises(ValueError, match="mixes salts"):
        KeyFile.load(keys)
    keys.write_text("")
    with pytest.raises(ValueError, match="pbkdf2-sha256 lines"):
        KeyFile.load(keys)
    with pytest.raises(ValueError, match="cannot read"):
        KeyFile.load(tmp_path / "missing.txt")


def test_keys_are_kept_as_salted_slow_hashes(tmp_path):
    path = tmp_path / "simulator-keys.txt"
    KeyFile.add(path, KEY)
    KeyFile.add(path, "live_second_decoy_key_00000000000000")
    held = KeyFile.load(path)
    assert held.iterations == KDF_ITERATIONS == 600_000
    assert len(held.hashes) == 2 and KEY not in path.read_text()
    assert held.derive(KEY) in held.hashes
    elsewhere = KeyFile.add(tmp_path / "other.txt", KEY)
    assert elsewhere.salt != held.salt and not elsewhere.hashes & held.hashes
    w = World(keys=held)  # the real file serves the simulator
    assert w.call("GET", "/v1/balance").status_code == 200


def test_probing_costs_at_most_two_derivations_at_once(monkeypatch):
    running, peak, calls = 0, 0, []
    lock = threading.Lock()
    derive = KeyFile.derive

    def slow(self, key):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
            calls.append(key)
        time.sleep(0.05)
        with lock:
            running -= 1
        return derive(self, key)

    monkeypatch.setattr(KeyFile, "derive", slow)
    check = KeyCheck(KEYS)
    threads = [
        threading.Thread(target=check.identify, args=(f"live_probe_{n:030d}",))
        for n in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak <= KDF_SLOTS == 2 and len(calls) == 8
    assert check.identify(KEY) and check.identify(KEY)  # derived once, then known
    assert calls.count(KEY) == 1


def test_it_keeps_up_the_act_when_privatevault_is_down(caplog):
    w = World(down=True)
    with caplog.at_level(logging.DEBUG, logger="pv.decoys.simulator"):
        created = w.pay()
        assert w.flush() is False
    assert created.status_code == 200 and created.json()["status"] == "processing"
    # nothing a sighting carries is logged: not the key, not the payee
    assert "2 sighting(s) waiting" in caplog.text
    assert KEY not in caplog.text and MULE["account_number"] not in caplog.text
    w.down = False
    w.pay(1000, headers={"Idempotency-Key": "next"})
    assert w.flush()
    events = [s["detail"]["event"] for s in w.sightings]
    assert events == ["key used", "payout attempted", "payout attempted"]
    assert w.sightings[1]["detail"]["beneficiary"] == MULE


def test_the_courier_delivers_in_the_background():
    delivered: list[dict] = []
    app = create_simulator(
        delivered.append,
        keys=KEYS,
        rng=random.Random(1),
        sleep=lambda s: None,
        opening_balance=10_000.0,
    )
    client = TestClient(app)
    reply = client.post(
        "/v1/payouts",
        headers={"Authorization": f"Bearer {KEY}"},
        json={"amount": 100, "mode": "IMPS", "beneficiary": MULE},
    )
    assert reply.status_code == 200
    deadline = time.monotonic() + 5
    while len(delivered) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert [s["detail"]["event"] for s in delivered] == ["key used", "payout attempted"]


def test_http_reporter_posts_a_sighting():
    seen: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - the stdlib's name
            seen["path"] = self.path
            seen["key"] = self.headers["X-API-Key"]
            seen["body"] = json.loads(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            reply = b"{}"
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    sighting = {"sighting_id": "sim-1", "values": [KEY], "where": "payout-api"}
    try:
        report = http_reporter(f"http://127.0.0.1:{server.server_port}/", "report-key")
        report(sighting)
    finally:
        thread.join(5)
        server.server_close()
    assert seen == {
        "path": "/v1/decoys/sightings",
        "key": "report-key",
        "body": sighting,
    }


def test_a_sighting_refused_for_good_is_dropped_not_waited_on(caplog):
    calls, delivered = [], []

    def report(sighting):
        calls.append(sighting["n"])
        if sighting["n"] == 2:
            raise SightingRefusedError(422)
        delivered.append(sighting["n"])

    courier = Courier(report, background=False)
    for n in (1, 2, 3):
        courier.put({"n": n})
    with caplog.at_level(logging.ERROR):
        assert courier.flush() is True
    assert calls == [1, 2, 3] and delivered == [1, 3] and not courier.waiting
    assert "refused a sighting for good (HTTP 422); dropped" in caplog.text

    answers = [422, 503]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - the stdlib's name
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(answers.pop(0))
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=lambda: [server.handle_request() for _ in range(2)], daemon=True
    )
    thread.start()
    try:
        report = http_reporter(f"http://127.0.0.1:{server.server_port}", "k")
        with pytest.raises(SightingRefusedError):
            report({"sighting_id": "sim-a"})  # 422: for good
        with pytest.raises(Exception) as waited:
            report({"sighting_id": "sim-b"})  # 503: waited out
        assert not isinstance(waited.value, SightingRefusedError)
    finally:
        thread.join(5)
        server.server_close()
