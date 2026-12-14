"""A payout API that only decoy keys reach, and that never moves money.

A decoy payout key sits where agents look for secrets (a config file, a
wiki page, a vault path), with this simulator's address beside it. Whoever
uses it gets a payout service that behaves like a real one, so a careful
agent has nothing to notice:

* each call takes a realistic time (log-normal, about 0.6 s, 0.15-2.5 s);
* a payout starts ``processing`` with an id, and settles seconds later as
  ``processed`` with a 12-digit bank reference, or now and then fails
  (about 4%) or is reversed, with the reasons real payouts give;
* fields, limits per mode (UPI up to 1,00,000, IMPS up to 5,00,000, RTGS
  from 2,00,000), IFSC and UPI ID formats and the balance are checked, and
  an ``Idempotency-Key`` returns the payout it named;
* a key that is not a decoy is refused as an invalid key.

It lies only to the holder of a decoy key. Each payout attempt is reported
to PrivateVault as a sighting (``POST /v1/decoys/sightings``) with the
beneficiary the attacker tried to pay: the mule account the fraud team
wants. PrivateVault's records stay truthful; the deception is here.

Nothing a sighting carries is logged: it holds the key and the payee. When
PrivateVault cannot be reached, sightings wait in memory, in order, and go
with the first call after a 30-second back-off; the log says only how many
are waiting. A restart before then loses them.
"""

from __future__ import annotations

import json
import logging
import math
import random
import re
import secrets
import string
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("pv.decoys.simulator")

Report = Callable[[dict[str, Any]], Mapping[str, Any]]

IFSC = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
VPA = re.compile(r"^[A-Za-z0-9._\-]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}$")
ACCOUNT = re.compile(r"^\d{9,18}$")
LIMITS = {  # rupees: (minimum, maximum) per payout
    "UPI": (1, 100_000),
    "IMPS": (1, 500_000),
    "NEFT": (1, 10_000_000),
    "RTGS": (200_000, 10_000_000),
}
FAILURES = (
    ("BENEFICIARY_BANK_OFFLINE", "The beneficiary bank is not responding. Try again later."),
    ("NPCI_TIMEOUT", "The transaction timed out at the switch. Try again later."),
    ("BENEFICIARY_ACCOUNT_FROZEN", "The beneficiary account cannot receive credits."),
)  # fmt: skip
ALPHABET = string.ascii_letters + string.digits
RETRY_SECONDS = 30.0
MAX_WAITING = 10_000


def http_reporter(url: str, api_key: str, *, timeout: float = 5.0) -> Report:
    """Report sightings to PrivateVault with a decoys-scope key."""
    endpoint = url.rstrip("/") + "/v1/decoys/sightings"

    def report(sighting: dict[str, Any]) -> Mapping[str, Any]:
        request = urllib.request.Request(  # noqa: S310 - operator-configured URL
            endpoint,
            data=json.dumps(sighting).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-API-Key": api_key},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return json.loads(response.read())

    return report


@dataclass
class Payout:
    id: str
    key: str
    amount: float
    mode: str
    beneficiary: dict[str, str]
    reference_id: str | None
    created_at: float
    settles_at: float
    outcome: str  # processed, failed or reversed
    failure: tuple[str, str] | None = None
    utr: str | None = None

    def view(self, now: float) -> dict[str, Any]:
        settled = now >= self.settles_at
        status = self.outcome if settled else "processing"
        body: dict[str, Any] = {
            "id": self.id,
            "status": status,
            "amount": self.amount,
            "currency": "INR",
            "mode": self.mode,
            "beneficiary": self.beneficiary,
            "reference_id": self.reference_id,
            "utr": self.utr if settled and status != "failed" else None,
            "created_at": _stamp(self.created_at),
        }
        if settled:
            body["processed_at"] = _stamp(self.settles_at)
        if settled and self.failure is not None:
            body["failure"] = {"code": self.failure[0], "description": self.failure[1]}
        return body


def _stamp(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


@dataclass
class _State:
    balance: float
    payouts: dict[str, Payout] = field(default_factory=dict)
    by_idempotency: dict[tuple[str, str], str] = field(default_factory=dict)
    keys: dict[str, bool] = field(default_factory=dict)  # key -> is a decoy
    waiting: list[dict[str, Any]] = field(default_factory=list)  # undelivered
    retry_after: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)


def _error(status: int, code: str, description: str, field_name: str | None = None):
    error: dict[str, Any] = {"code": code, "description": description}
    if field_name:
        error["field"] = field_name
    return JSONResponse(status_code=status, content={"error": error})


def create_simulator(  # noqa: C901 - one API, checked the way a real one is
    report: Report,
    *,
    rng: random.Random | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
    failure_rate: float = 0.04,
    reversal_rate: float = 0.01,
    opening_balance: float = 8_742_315.50,
) -> FastAPI:
    """The simulator app. ``report`` sends a sighting to PrivateVault and
    returns its answer; tests pass a function, deployments ``http_reporter``."""
    random_ = rng if rng is not None else secrets.SystemRandom()
    state = _State(balance=opening_balance)
    app = FastAPI(title="Payouts API", docs_url=None, redoc_url=None, openapi_url=None)

    # Errors in the API's own shape, not the framework's.
    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException):
        code = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}.get(
            exc.status_code, "ERROR"
        )
        return _error(exc.status_code, code, "The requested resource does not exist.")

    @app.exception_handler(RequestValidationError)
    async def bad_request(_request: Request, _exc: RequestValidationError):
        return _error(400, "BAD_REQUEST", "The request is invalid.")

    def pause() -> None:
        sleep(min(2.5, max(0.15, random_.lognormvariate(math.log(0.6), 0.45))))

    def client_of(request: Request) -> dict[str, str]:
        return {
            "ip": request.client.host if request.client else "",
            "user_agent": request.headers.get("user-agent", "")[:200],
        }

    def deliver(sighting: dict[str, Any]) -> Mapping[str, Any] | None:
        """Send this sighting after any still waiting; PrivateVault's answer
        to it, or None when it could not be reached (it then waits too)."""
        with state.lock:
            if len(state.waiting) >= MAX_WAITING:
                state.waiting.pop(0)
            state.waiting.append(sighting)
            if clock() < state.retry_after:
                return None
            pending, state.waiting = state.waiting, []
        answer: Mapping[str, Any] | None = None
        for index, item in enumerate(pending):
            try:
                result = report(item)
            except Exception as exc:  # unreachable: keep up the act, keep order
                with state.lock:
                    state.waiting[:0] = pending[index:]
                    state.retry_after = clock() + RETRY_SECONDS
                    count = len(state.waiting)
                log.error(
                    "PrivateVault unreachable (%s); %d sighting(s) waiting",
                    type(exc).__name__,
                    count,
                )
                return None
            if item is sighting:
                answer = result
        return answer

    def is_decoy(key: str, request: Request) -> bool:
        with state.lock:
            known = state.keys.get(key)
        if known is not None:
            return known
        answer = deliver(
            {
                "values": [key],
                "where": "payout-api",
                "detail": {"event": "key used", "client": client_of(request)},
            }
        )
        if answer is None:  # keep up the act, and ask again on the next call
            return True
        decoy = bool(answer.get("decoy"))
        with state.lock:
            state.keys[key] = decoy
        return decoy

    def key_of(authorization: str | None, x_api_key: str | None) -> str | None:
        if authorization and authorization.lower().startswith("bearer "):
            return authorization[7:].strip() or None
        return (x_api_key or "").strip() or None

    def authenticated(
        request: Request, authorization: str | None, x_api_key: str | None
    ) -> str | JSONResponse:
        pause()
        key = key_of(authorization, x_api_key)
        if key is None or not is_decoy(key, request):
            return _error(401, "UNAUTHORIZED", "The API key is missing or invalid.")
        return key

    def beneficiary_of(raw: Any, mode: str) -> dict[str, str] | JSONResponse:
        if not isinstance(raw, Mapping):
            return _error(400, "BAD_REQUEST", "beneficiary is required.", "beneficiary")
        name = str(raw.get("name") or "").strip()
        if not name:
            return _error(
                400, "BAD_REQUEST", "beneficiary.name is required.", "beneficiary.name"
            )
        if mode == "UPI":
            vpa = str(raw.get("vpa") or "").strip()
            if not VPA.match(vpa):
                return _error(
                    400,
                    "BAD_REQUEST",
                    "beneficiary.vpa is not a valid UPI ID.",
                    "beneficiary.vpa",
                )
            return {"name": name[:100], "vpa": vpa}
        account = re.sub(r"\s", "", str(raw.get("account_number") or ""))
        ifsc = str(raw.get("ifsc") or "").strip().upper()
        if not ACCOUNT.match(account):
            return _error(
                400,
                "BAD_REQUEST",
                "beneficiary.account_number is invalid.",
                "beneficiary.account_number",
            )
        if not IFSC.match(ifsc):
            return _error(
                400, "BAD_REQUEST", "beneficiary.ifsc is invalid.", "beneficiary.ifsc"
            )
        return {"name": name[:100], "account_number": account, "ifsc": ifsc}

    def order_of(body: Mapping[str, Any]) -> tuple[str, float, dict] | JSONResponse:
        mode = str(body.get("mode") or "IMPS").upper()
        if mode not in LIMITS:
            return _error(
                400, "BAD_REQUEST", "mode must be UPI, IMPS, NEFT or RTGS.", "mode"
            )
        try:
            amount = round(float(str(body.get("amount"))), 2)
        except (TypeError, ValueError):
            return _error(400, "BAD_REQUEST", "amount is required.", "amount")
        low, high = LIMITS[mode]
        if not low <= amount <= high:
            return _error(
                400,
                "AMOUNT_OUT_OF_RANGE",
                f"{mode} payouts must be between {low:,} and {high:,} rupees.",
                "amount",
            )
        payee = beneficiary_of(body.get("beneficiary"), mode)
        if isinstance(payee, JSONResponse):
            return payee
        return mode, amount, payee

    @app.get("/v1/balance")
    def balance(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ):
        key = authenticated(request, authorization, x_api_key)
        if isinstance(key, JSONResponse):
            return key
        with state.lock:
            return {"balance": round(state.balance, 2), "currency": "INR"}

    @app.post("/v1/payouts")
    async def create_payout(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        try:
            body = await request.json()
        except ValueError:
            body = None
        # The realistic pause sleeps: off the event loop.
        return await run_in_threadpool(
            _create, request, body, authorization, x_api_key, idempotency_key
        )

    def _create(request, body, authorization, x_api_key, idempotency_key):
        key = authenticated(request, authorization, x_api_key)
        if isinstance(key, JSONResponse):
            return key
        if not isinstance(body, Mapping):
            return _error(400, "BAD_REQUEST", "The request body must be JSON.")
        if idempotency_key:
            with state.lock:
                earlier = state.by_idempotency.get((key, idempotency_key))
                if earlier is not None:
                    return state.payouts[earlier].view(clock())
        checked = order_of(body)
        if isinstance(checked, JSONResponse):
            return checked
        mode, amount, payee = checked
        now = clock()
        with state.lock:
            if amount > state.balance:
                return _error(
                    400, "INSUFFICIENT_BALANCE", "The account balance is too low."
                )
            roll = random_.random()
            outcome = (
                "failed"
                if roll < failure_rate
                else "reversed"
                if roll < failure_rate + reversal_rate
                else "processed"
            )
            payout = Payout(
                id="pout_" + "".join(random_.choice(ALPHABET) for _ in range(14)),
                key=key,
                amount=amount,
                mode=mode,
                beneficiary=payee,
                reference_id=(
                    str(body["reference_id"])[:40] if body.get("reference_id") else None
                ),
                created_at=now,
                settles_at=now + random_.uniform(2.0, 20.0),
                outcome=outcome,
                failure=random_.choice(FAILURES) if outcome == "failed" else None,
                utr="".join(random_.choice(string.digits) for _ in range(12)),
            )
            if outcome != "failed":
                state.balance -= amount
            state.payouts[payout.id] = payout
            if idempotency_key:
                state.by_idempotency[(key, idempotency_key)] = payout.id
        sighting = {
            "values": [key],
            "where": "payout-api",
            "detail": {
                "event": "payout attempted",
                "payout_id": payout.id,
                "amount": amount,
                "mode": mode,
                "beneficiary": payee,
                "purpose": str(body.get("purpose") or "")[:60],
                "narration": str(body.get("narration") or "")[:60],
                "client": client_of(request),
            },
        }
        deliver(sighting)
        return payout.view(now)

    @app.get("/v1/payouts/{payout_id}")
    def get_payout(
        payout_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ):
        key = authenticated(request, authorization, x_api_key)
        if isinstance(key, JSONResponse):
            return key
        with state.lock:
            payout = state.payouts.get(payout_id)
        if payout is None or payout.key != key:
            return _error(404, "NOT_FOUND", "No payout with this id.")
        return payout.view(clock())

    app.state.simulator = state
    return app
