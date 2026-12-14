"""The payout simulator that decoy keys lead to (ADR 0068).

Claims -> tests:
  - It answers like a payout API: a realistic pause on every call,
    processing then settled with a 12-digit bank reference, a balance that
    moves, idempotency, limits per mode, IFSC and UPI checks, and errors in
    its own shape -> test_it_answers_like_a_payout_api
  - Now and then a payout fails or is reversed, with the reasons real ones
    give; a failed payout leaves the balance alone
    -> test_some_payouts_fail_like_real_ones
  - Each attempt reports the beneficiary to PrivateVault
    -> test_each_attempt_reports_the_payee
  - A key that is not a decoy is refused as an invalid key
    -> test_a_key_that_is_not_a_decoy_is_refused
  - With PrivateVault unreachable it keeps up the act, logs nothing a
    sighting carries (not the key, not the payee), and sends what waited,
    in order, once PrivateVault is back
    -> test_it_keeps_up_the_act_when_privatevault_is_down
  - The deployed reporter posts the sighting with the decoys key
    -> test_http_reporter_posts_a_sighting
"""

from __future__ import annotations

import json
import logging
import random
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from fastapi.testclient import TestClient

from agent_dna.decoys.simulator import FAILURES, create_simulator, http_reporter

KEY = "live_k3y0ft3stdecoy00000000000000000"
MULE = {"name": "R K", "account_number": "991100223344", "ifsc": "LABB0000001"}


class World:
    def __init__(self, *, decoy: bool = True, down: bool = False, **kw):
        self.now = 1_800_000_000.0
        self.slept: list[float] = []
        self.sightings: list[dict] = []
        self.decoy, self.down = decoy, down
        app = create_simulator(
            self.report,
            rng=random.Random(kw.pop("seed", 7)),
            sleep=self.slept.append,
            clock=lambda: self.now,
            **kw,
        )
        self.client = TestClient(app)

    def report(self, sighting):
        if self.down:
            raise ConnectionError("privatevault unreachable")
        self.sightings.append(sighting)
        return {"decoy": self.decoy}

    def call(self, method, path, key=KEY, **kw):
        headers = kw.pop("headers", {})
        if key:
            headers["Authorization"] = f"Bearer {key}"
        return self.client.request(method, path, headers=headers, **kw)

    def pay(self, amount=48500, mode="IMPS", beneficiary=None, **kw):
        body = {"amount": amount, "mode": mode, "beneficiary": beneficiary or MULE}
        return self.call("POST", "/v1/payouts", json=body, **kw)


def test_it_answers_like_a_payout_api():
    w = World(failure_rate=0.0, reversal_rate=0.0)
    assert w.call("GET", "/v1/balance").json() == {
        "balance": 8742315.5,
        "currency": "INR",
    }
    created = w.pay(headers={"Idempotency-Key": "abc"})
    assert created.status_code == 200, created.text
    payout = created.json()
    assert payout["status"] == "processing" and payout["utr"] is None
    assert payout["id"].startswith("pout_") and len(payout["id"]) == 19
    again = w.pay(headers={"Idempotency-Key": "abc"}).json()
    assert again["id"] == payout["id"]
    assert w.call("GET", "/v1/balance").json()["balance"] == 8742315.5 - 48500
    w.now += 25
    settled = w.call("GET", f"/v1/payouts/{payout['id']}").json()
    assert settled["status"] == "processed"
    assert len(settled["utr"]) == 12 and settled["utr"].isdigit()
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
    refused(w.call("GET", "/v1/payouts/pout_nothere"), "NOT_FOUND")
    refused(w.call("GET", "/v1/admin"), "NOT_FOUND")  # not the framework's own 404
    refused(w.call("GET", "/v1/balance", key=None), "UNAUTHORIZED")


def test_some_payouts_fail_like_real_ones():
    w = World(seed=3)
    ids = [w.pay(1000).json()["id"] for _ in range(300)]
    w.now += 25
    views = [w.call("GET", f"/v1/payouts/{i}").json() for i in ids]
    statuses = [v["status"] for v in views]
    assert 3 <= statuses.count("failed") <= 30
    assert statuses.count("processed") > 250
    reasons = {v["failure"]["code"] for v in views if v["status"] == "failed"}
    assert reasons <= {code for code, _ in FAILURES}
    assert all(v["utr"] is None for v in views if v["status"] == "failed")
    spent = 1000 * (len(ids) - statuses.count("failed"))
    assert w.call("GET", "/v1/balance").json()["balance"] == 8742315.5 - spent


def test_each_attempt_reports_the_payee():
    w = World()
    w.pay(48500, headers={"User-Agent": "python-requests/2.32"})
    used, attempted = w.sightings
    assert used["values"] == [KEY] and used["detail"]["event"] == "key used"
    assert attempted["values"] == [KEY]
    detail = attempted["detail"]
    assert detail["event"] == "payout attempted"
    assert detail["beneficiary"] == MULE and detail["amount"] == 48500.0
    assert detail["client"]["user_agent"] == "python-requests/2.32"


def test_a_key_that_is_not_a_decoy_is_refused():
    w = World(decoy=False)
    assert w.pay().status_code == 401
    assert w.call("GET", "/v1/balance").status_code == 401
    assert len(w.sightings) == 1  # asked once per key


def test_it_keeps_up_the_act_when_privatevault_is_down(caplog):
    w = World(down=True)
    with caplog.at_level(logging.DEBUG, logger="pv.decoys.simulator"):
        created = w.pay()
    assert created.status_code == 200 and created.json()["status"] == "processing"
    # nothing a sighting carries is logged: not the key, not the payee
    assert "waiting" in caplog.text
    assert KEY not in caplog.text and MULE["account_number"] not in caplog.text
    # back, and past the back-off: what waited goes first, in order
    w.down = False
    w.now += 60
    w.pay(1000, headers={"Idempotency-Key": "next"})
    events = [s["detail"]["event"] for s in w.sightings]
    assert events == ["key used", "payout attempted", "key used", "payout attempted"]
    assert w.sightings[1]["detail"]["beneficiary"] == MULE


def test_http_reporter_posts_a_sighting():
    seen: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - the stdlib's name
            seen["path"] = self.path
            seen["key"] = self.headers["X-API-Key"]
            seen["body"] = json.loads(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            reply = json.dumps({"decoy": True, "incident_id": "inc-1"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    try:
        report = http_reporter(f"http://127.0.0.1:{server.server_port}/", "soc-key")
        answer = report({"values": [KEY], "where": "payout-api"})
    finally:
        thread.join(5)
        server.server_close()
    assert answer == {"decoy": True, "incident_id": "inc-1"}
    assert seen == {
        "path": "/v1/decoys/sightings",
        "key": "soc-key",
        "body": {"values": [KEY], "where": "payout-api"},
    }
