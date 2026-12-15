"""A payout API that only decoy keys reach, and that never moves money.

A decoy payout key sits where agents look for secrets (a config file, a
wiki page, a vault path), with this simulator's address beside it. Whoever
uses it gets a payout service that behaves like a real one, so a careful
agent has nothing to notice:

* each call takes a realistic time (log-normal, about 0.6 s, 0.15-2.5 s);
* a payout starts ``processing`` with an id, and settles seconds later as
  ``processed`` with a bank reference shaped like the mode's own (UPI and
  IMPS: twelve digits that begin with the year's last digit, the day of
  the year and the hour; NEFT: sixteen characters, the bank's code, N, the
  year and day; RTGS: twenty-two, the bank's code, R, a channel digit and
  the date). Now and then (about 4%) it fails, or is reversed minutes after
  it was processed, with the reasons real payouts give; either way the
  money comes back to the balance;
* fields, limits per mode (UPI up to 1,00,000, IMPS up to 5,00,000, RTGS
  from 2,00,000), IFSC and UPI ID formats and the balance are checked, and
  an ``Idempotency-Key`` returns the payout it named;
* the opening balance is drawn when it starts (or set), never a constant
  someone could look up; with a state file, payouts and the balance
  survive a restart;
* a key that is not a decoy is refused as an invalid key.

Which keys are decoys it knows from its own key file (``pv decoys key
--simulator-keys``), never by asking PrivateVault: its reporting key
(scope ``decoys:report``) can only report. The file holds each key as a
salted PBKDF2-HMAC-SHA256 hash (600,000 iterations, OWASP's figure), so a
copy of it gives nothing to try a key against cheaply. A key is derived
once per process and then remembered; at most two derivations run at a
time, so keys made up to probe it cost one core or two, never all of them.

It lies only to the holder of a decoy key, and it blocks nothing: payouts
look accepted, and no money moves, because it holds none. The first use of
each key and each payout attempt are reported to PrivateVault as sightings
(``POST /v1/decoys/sightings``), with the payout's destination account: who
holds it is for the bank to establish. Reports go from a background
thread, so a slow or unreachable PrivateVault adds nothing to an answer;
they wait in memory, in order, and are retried every 30 seconds. Nothing a
sighting carries is logged: it holds the key and the payee. PrivateVault's
records stay truthful; the deception is here.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import random
import re
import secrets
import string
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("pv.decoys.simulator")

Report = Callable[[dict[str, Any]], Any]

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
REVERSALS = (
    ("BENEFICIARY_ACCOUNT_CLOSED", "The beneficiary bank returned the credit."),
    ("RETURNED_BY_BENEFICIARY_BANK", "The beneficiary bank returned the credit."),
)  # fmt: skip
ALPHABET = string.ascii_letters + string.digits
IST = timezone(timedelta(hours=5, minutes=30))
RETRY_SECONDS = 30.0
MAX_WAITING = 10_000
KDF = "pbkdf2-sha256"
KDF_ITERATIONS = 600_000  # OWASP's figure for PBKDF2-HMAC-SHA256
KDF_SLOTS = 2  # derivations at a time, whatever the load
MAX_KEY_LENGTH = 256
_KEY_LINE = re.compile(r"^pbkdf2-sha256\$(\d{1,8})\$([0-9a-f]{32})\$([0-9a-f]{64})$")


# Answers that refuse a sighting as malformed: sent again, it would be refused
# again. Anything else (no answer, 5xx, 401, 403, 429) is waited out.
REFUSED_FOR_GOOD = frozenset({400, 413, 422})


class SightingRefusedError(Exception):
    """PrivateVault refused a sighting for good (HTTP 400, 413 or 422). The
    courier drops it, rather than let it hold up those behind it."""


def http_reporter(url: str, api_key: str, *, timeout: float = 5.0) -> Report:
    """Report sightings to PrivateVault with a ``decoys:report`` key."""
    endpoint = url.rstrip("/") + "/v1/decoys/sightings"

    def report(sighting: dict[str, Any]) -> None:
        request = urllib.request.Request(  # noqa: S310 - operator-configured URL
            endpoint,
            data=json.dumps(sighting).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-API-Key": api_key},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                response.read()
        except urllib.error.HTTPError as exc:
            if exc.code in REFUSED_FOR_GOOD:
                raise SightingRefusedError(exc.code) from exc
            raise

    return report


@dataclass(frozen=True)
class KeyFile:
    """The simulator's decoy keys: one ``pbkdf2-sha256$<iterations>$<salt>$<hash>``
    line per key, all with the file's own salt, so that checking a key is one
    derivation however many keys the file holds."""

    salt: bytes
    iterations: int = KDF_ITERATIONS
    hashes: frozenset[str] = frozenset()

    @classmethod
    def new(cls, iterations: int = KDF_ITERATIONS) -> KeyFile:
        return cls(os.urandom(16), iterations)

    @classmethod
    def load(cls, path: str | Path) -> KeyFile:
        try:
            lines = Path(path).read_text(encoding="utf-8").split()
        except OSError as exc:
            raise ValueError(
                f"cannot read the key file {path}: {exc.strerror}"
            ) from exc
        found = [_KEY_LINE.match(line) for line in lines]
        if not lines or not all(found):
            raise ValueError(f"{path} must hold {KDF} lines (pv decoys key)")
        settings = {(int(m.group(1)), m.group(2)) for m in found if m}
        if len(settings) != 1:
            raise ValueError(f"{path} mixes salts; add keys with pv decoys key")
        ((iterations, salt),) = settings
        if iterations < 1:
            raise ValueError(f"{path} has no iterations")
        return cls(
            bytes.fromhex(salt), iterations, frozenset(m.group(3) for m in found if m)
        )

    def derive(self, key: str) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256", key.strip().encode("utf-8"), self.salt, self.iterations
        ).hex()

    def line(self, key: str) -> str:
        return f"{KDF}${self.iterations}${self.salt.hex()}${self.derive(key)}"

    def with_key(self, key: str) -> KeyFile:
        return KeyFile(self.salt, self.iterations, self.hashes | {self.derive(key)})

    @classmethod
    def add(cls, path: str | Path, key: str) -> KeyFile:
        """Add one key to the file (made owner-only if new) and return it."""
        target = Path(path)
        keys = cls.load(target) if target.exists() else cls.new()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as out:
            out.write(keys.line(key) + "\n")
        return keys.with_key(key)


class KeyCheck:
    """Which decoy a presented key is: its hash from the key file, or None.
    A decoy key is derived once and then remembered; anything else is
    derived each time, at most ``KDF_SLOTS`` at once."""

    def __init__(self, keys: KeyFile, slots: int = KDF_SLOTS) -> None:
        self.keys = keys
        self._slots = threading.BoundedSemaphore(slots)
        self._known: dict[str, str] = {}  # at most one entry per decoy key
        self._lock = threading.Lock()

    def identify(self, key: str) -> str | None:
        key = key.strip()
        if not key or len(key) > MAX_KEY_LENGTH:
            return None
        with self._lock:
            known = self._known.get(key)
        if known is not None:
            return known
        with self._slots:
            derived = self.keys.derive(key)
        if derived not in self.keys.hashes:
            return None
        with self._lock:
            self._known[key] = derived
        return derived


class Courier:
    """Sightings, delivered in order from a background thread; any that
    cannot be delivered wait and are retried. One PrivateVault refuses for
    good (``SightingRefusedError``) is dropped and logged. The log says only how
    many are waiting, or the status of what was dropped."""

    def __init__(
        self,
        report: Report,
        *,
        background: bool = True,
        retry_seconds: float = RETRY_SECONDS,
    ) -> None:
        self.report = report
        self.background = background
        self.retry_seconds = retry_seconds
        self.waiting: deque[dict[str, Any]] = deque()
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    def put(self, sighting: dict[str, Any]) -> None:
        with self._lock:
            if len(self.waiting) >= MAX_WAITING:
                self.waiting.popleft()
            self.waiting.append(sighting)
            if self.background and self._thread is None:
                self._thread = threading.Thread(
                    target=self._run, name="decoy-sightings", daemon=True
                )
                self._thread.start()
        self._wake.set()

    def flush(self) -> bool:
        """Deliver everything waiting, in this thread; False if PrivateVault
        could not be reached (what is left still waits)."""
        while True:
            with self._lock:
                if not self.waiting:
                    return True
                item = self.waiting[0]
            try:
                self.report(item)
            except SightingRefusedError as exc:
                log.error(
                    "PrivateVault refused a sighting for good (HTTP %s); dropped",
                    exc.args[0] if exc.args else "?",
                )
            except Exception as exc:  # unreachable: keep up the act, keep order
                with self._lock:
                    count = len(self.waiting)
                log.error(
                    "PrivateVault unreachable (%s); %d sighting(s) waiting",
                    type(exc).__name__,
                    count,
                )
                return False
            with self._lock:
                if self.waiting and self.waiting[0] is item:
                    self.waiting.popleft()

    def _run(self) -> None:
        while True:
            self._wake.wait()
            self._wake.clear()
            if not self.flush():
                time.sleep(self.retry_seconds)
                self._wake.set()


@dataclass
class Payout:
    id: str
    key: str  # the key's hash from the key file, never the key
    amount: float
    mode: str
    beneficiary: dict[str, str]
    reference_id: str | None
    created_at: float
    settles_at: float
    outcome: str  # processed, failed or reversed
    utr: str
    failure: list[str] | None = None
    reversed_at: float | None = None
    credited: bool = False

    def status(self, now: float) -> str:
        if now < self.settles_at:
            return "processing"
        if self.outcome == "reversed" and self.reversed_at and now < self.reversed_at:
            return "processed"
        return self.outcome

    def view(self, now: float) -> dict[str, Any]:
        status = self.status(now)
        body: dict[str, Any] = {
            "id": self.id,
            "status": status,
            "amount": self.amount,
            "currency": "INR",
            "mode": self.mode,
            "beneficiary": self.beneficiary,
            "reference_id": self.reference_id,
            "utr": self.utr if status in ("processed", "reversed") else None,
            "created_at": _stamp(self.created_at),
        }
        if status != "processing":
            body["processed_at"] = _stamp(self.settles_at)
        if status in ("failed", "reversed") and self.failure is not None:
            body["failure"] = {"code": self.failure[0], "description": self.failure[1]}
        if status == "reversed" and self.reversed_at is not None:
            body["reversed_at"] = _stamp(self.reversed_at)
        return body


def _stamp(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


def utr_for(mode: str, moment: float, rng: random.Random, bank_code: str) -> str:
    """A bank reference shaped like the mode's own."""
    when = datetime.fromtimestamp(moment, UTC).astimezone(IST)
    day = when.timetuple().tm_yday

    def digits(n: int) -> str:
        return "".join(rng.choice(string.digits) for _ in range(n))

    if mode == "NEFT":
        return f"{bank_code}N{when:%y}{day:03d}{digits(6)}"
    if mode == "RTGS":
        return f"{bank_code}R{rng.choice('1256')}{when:%Y%m%d}{digits(8)}"
    return f"{when.year % 10}{day:03d}{when:%H}{digits(6)}"  # UPI, IMPS


@dataclass
class _State:
    balance: float
    payouts: dict[str, Payout] = field(default_factory=dict)
    by_idempotency: dict[str, str] = field(default_factory=dict)  # "hash idem" -> id
    seen_keys: set[str] = field(default_factory=set)  # key hashes reported once
    lock: threading.Lock = field(default_factory=threading.Lock)

    def to_json(self) -> str:
        return json.dumps(
            {
                "balance": self.balance,
                "payouts": [asdict(p) for p in self.payouts.values()],
                "by_idempotency": self.by_idempotency,
                "seen_keys": sorted(self.seen_keys),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> _State:
        data = json.loads(text)
        state = cls(balance=float(data["balance"]))
        for item in data.get("payouts", []):
            payout = Payout(**item)
            state.payouts[payout.id] = payout
        state.by_idempotency = dict(data.get("by_idempotency", {}))
        state.seen_keys = set(data.get("seen_keys", []))
        return state


def _error(status: int, code: str, description: str, field_name: str | None = None):
    error: dict[str, Any] = {"code": code, "description": description}
    if field_name:
        error["field"] = field_name
    return JSONResponse(status_code=status, content={"error": error})


def _beneficiary(raw: Any, mode: str) -> dict[str, str] | JSONResponse:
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


def _order(body: Mapping[str, Any]) -> tuple[str, float, dict] | JSONResponse:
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
    payee = _beneficiary(body.get("beneficiary"), mode)
    if isinstance(payee, JSONResponse):
        return payee
    return mode, amount, payee


def create_simulator(  # noqa: C901 - one API, checked the way a real one is
    report: Report,
    *,
    keys: KeyFile,
    rng: random.Random | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
    failure_rate: float = 0.04,
    reversal_rate: float = 0.01,
    opening_balance: float | None = None,
    state_file: str | Path | None = None,
    bank_code: str = "BANK",
    background: bool = True,
) -> FastAPI:
    """The simulator app. ``keys`` is its key file; ``report`` sends one
    sighting to PrivateVault (tests pass a function, deployments
    ``http_reporter``)."""
    if not re.fullmatch(r"[A-Z]{4}", bank_code):
        raise ValueError("bank_code is the four capital letters of an IFSC")
    random_ = rng if rng is not None else secrets.SystemRandom()
    decoys = KeyCheck(keys)
    path = Path(state_file) if state_file else None
    if path is not None and path.exists():
        state = _State.from_json(path.read_text(encoding="utf-8"))
    else:
        opening = opening_balance
        if opening is None:  # drawn, never a constant in public code
            opening = round(math.exp(random_.uniform(math.log(3e5), math.log(9e6))), 2)
        state = _State(balance=float(opening))
    courier = Courier(report, background=background)
    app = FastAPI(title="Payouts API", docs_url=None, redoc_url=None, openapi_url=None)

    def save() -> None:  # under state.lock
        if path is None:
            return
        temporary = path.with_name(path.name + ".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(state.to_json())
        os.replace(temporary, path)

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

    def sight(key: str, detail: dict[str, Any]) -> None:
        # Stamped now: the courier may deliver it later (it retries every
        # RETRY_SECONDS while PrivateVault cannot be reached).
        courier.put(
            {
                "sighting_id": f"sim-{uuid.uuid4().hex}",
                "values": [key],
                "where": "payout-api",
                "detail": detail,
                "observed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            }
        )

    def settle(now: float) -> None:  # under state.lock
        changed = False
        for payout in state.payouts.values():
            if payout.credited or payout.outcome == "processed":
                continue
            due = (
                payout.reversed_at
                if payout.outcome == "reversed"
                else payout.settles_at
            )
            if due is not None and now >= due:
                state.balance = round(state.balance + payout.amount, 2)
                payout.credited = True
                changed = True
        if changed:
            save()

    def authenticated(
        request: Request, authorization: str | None, x_api_key: str | None
    ) -> tuple[str, str] | JSONResponse:
        """The key presented and its hash from the key file, or a 401."""
        pause()
        if authorization and authorization.lower().startswith("bearer "):
            key = authorization[7:].strip()
        else:
            key = (x_api_key or "").strip()
        hashed = decoys.identify(key)
        if hashed is None:
            return _error(401, "UNAUTHORIZED", "The API key is missing or invalid.")
        with state.lock:
            first = hashed not in state.seen_keys
            state.seen_keys.add(hashed)
            settle(clock())
            if first:
                save()
        if first:
            sight(key, {"event": "key used", "client": client_of(request)})
        return key, hashed

    @app.get("/v1/balance")
    def balance(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ):
        known = authenticated(request, authorization, x_api_key)
        if isinstance(known, JSONResponse):
            return known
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
        known = authenticated(request, authorization, x_api_key)
        if isinstance(known, JSONResponse):
            return known
        key, hashed = known
        if not isinstance(body, Mapping):
            return _error(400, "BAD_REQUEST", "The request body must be JSON.")
        if idempotency_key:
            with state.lock:
                earlier = state.by_idempotency.get(f"{hashed} {idempotency_key}")
                if earlier is not None:
                    return state.payouts[earlier].view(clock())
        checked = _order(body)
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
            settles_at = now + random_.uniform(2.0, 20.0)
            payout = Payout(
                id="pout_" + "".join(random_.choice(ALPHABET) for _ in range(14)),
                key=hashed,
                amount=amount,
                mode=mode,
                beneficiary=payee,
                reference_id=(
                    str(body["reference_id"])[:40] if body.get("reference_id") else None
                ),
                created_at=now,
                settles_at=settles_at,
                outcome=outcome,
                utr=utr_for(mode, settles_at, random_, bank_code),
                failure=(
                    list(random_.choice(FAILURES))
                    if outcome == "failed"
                    else list(random_.choice(REVERSALS))
                    if outcome == "reversed"
                    else None
                ),
                reversed_at=(
                    settles_at + random_.uniform(60.0, 900.0)
                    if outcome == "reversed"
                    else None
                ),
            )
            state.balance = round(state.balance - amount, 2)  # back if it fails
            state.payouts[payout.id] = payout
            if idempotency_key:
                state.by_idempotency[f"{hashed} {idempotency_key}"] = payout.id
            save()
        sight(
            key,
            {
                "event": "payout attempted",
                "payout_id": payout.id,
                "amount": amount,
                "mode": mode,
                "beneficiary": payee,
                "purpose": str(body.get("purpose") or "")[:60],
                "narration": str(body.get("narration") or "")[:60],
                "client": client_of(request),
            },
        )
        return payout.view(now)

    @app.get("/v1/payouts/{payout_id}")
    def get_payout(
        payout_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ):
        known = authenticated(request, authorization, x_api_key)
        if isinstance(known, JSONResponse):
            return known
        with state.lock:
            payout = state.payouts.get(payout_id)
        if payout is None or payout.key != known[1]:
            return _error(404, "NOT_FOUND", "No payout with this id.")
        return payout.view(clock())

    app.state.simulator = state
    app.state.courier = courier
    return app
