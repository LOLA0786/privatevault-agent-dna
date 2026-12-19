"""A message carries its decision; the receiver checks it (ADR 0065).

A ``channel.write`` that PrivateVault allows (ADR 0063) comes back with its
decision record and the record's signature. That pair is the message's
permit: it names the writer, the capability and, through
``arguments_digest``, the channel and every byte of the body. A receiver
accepts a message only when

* the record hashes to its own ``record_hash`` and carries a signature by a
  key the receiver pins (an Ed25519 key, or a bound Ed25519 + ML-DSA-65
  envelope, ADR 0058);
* it is an ALLOW of ``channel.write``;
* the channel is one this receiver reads, and the body hashes, with it, to
  the record's ``arguments_digest``: nothing was changed on the way;
* it was decided less than ``max_age_s`` ago; and
* this receiver has not accepted that record before.

A request to read from the receiver (an A2A task lookup) carries the
allowed ``channel.read`` the same way, for a channel the receiver answers
on, with the query in place of the body.

Every request the receiver is handed, accepted or refused, becomes a
``pv-message-receipt/0.1`` in one hash chain, signed with the receiver's own
Ed25519 key, never a PrivateVault key. The coverage report (ADR 0065) matches
those receipts against the channel decisions.

    receiver = MessageReceiver(
        receiver_id="payments", accept_channels={"payments-desk"},
        trusted_keys=[pv_public_key], receipt_key=receiver_seed_hex,
        ledger_path="/var/lib/payments/messages.db")
    accepted = receiver.accept("payments-desk", body, permit)
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .channels import CHANNEL_READ, CHANNEL_WRITE
from .decision_record import digest_arguments
from .signer_python import verify_trusted_envelope

MESSAGE_PERMIT_SPEC = "pv-message-permit/0.1"
MESSAGE_RECEIPT_SPEC = "pv-message-receipt/0.1"
RECEIPTS_EXPORT_SPEC = "pv-message-receipts/0.1"
RECEIPT_GENESIS = "0" * 64
_RECEIPT_DOMAIN = b"pv-message-receipt/0.1\n"
DEFAULT_MAX_AGE_S = 300.0
MAX_FUTURE_SKEW_S = 30.0

_HEX64 = re.compile(r"[0-9a-f]{64}")

ADMITTED = "ADMITTED"
REFUSED = "REFUSED"
WRITE = "write"
READ = "read"

NO_PERMIT = "message_no_permit"
PERMIT_TAMPERED = "message_permit_tampered"
PERMIT_UNTRUSTED = "message_permit_untrusted"
NOT_ALLOWED = "message_not_allowed"
CHANNEL_NOT_ACCEPTED = "message_channel_not_accepted"
BODY_CHANGED = "message_body_changed"
PERMIT_STALE = "message_permit_stale"
REPLAYED = "message_replayed"


class MessageRefusedError(Exception):
    """A request this receiver will not accept, and the receipt that says so."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.receipt: dict[str, Any] | None = None


@dataclass(frozen=True)
class Accepted:
    record_hash: str
    writer: str  # for a read, the reader
    channel: str
    operation: str  # "write" | "read"
    decided_at: float
    receipt: dict[str, Any]


@dataclass(frozen=True)
class Refused:
    code: str
    detail: str
    receipt: dict[str, Any]


def record_hash_of(record: dict[str, Any]) -> str:
    """The hash a decision record seals: its body without ``record_hash``."""
    payload = {k: v for k, v in record.items() if k != "record_hash"}
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def message_digest(channel: Any, payload: Any, *, reading: bool = False) -> str:
    """What a record's ``arguments_digest`` must be for this request."""
    field = "query" if reading else "body"
    return digest_arguments({"channel": channel, field: payload})


Problem = tuple[str, str]  # a refusal code and why


def _signed_record(
    permit: Any, trusted_keys: Collection[str], trusted_pq_key_ids: Collection[str]
) -> tuple[dict[str, Any] | None, Problem | None]:
    if not isinstance(permit, dict):
        return None, (NO_PERMIT, "the request carries no permit")
    record, envelope = permit.get("record"), permit.get("envelope")
    if not isinstance(record, dict) or not isinstance(envelope, dict):
        return None, (NO_PERMIT, "the permit has no decision record and signature")
    record_hash = record.get("record_hash")
    try:
        intact = isinstance(record_hash, str) and record_hash_of(record) == record_hash
    except (TypeError, ValueError):
        intact = False
    if not intact or not isinstance(record_hash, str):
        return None, (PERMIT_TAMPERED, "the decision record does not match its hash")
    try:
        trusted = envelope.get("signed_hash") == record_hash and (
            verify_trusted_envelope(
                envelope,
                record_hash,
                trusted_keys=trusted_keys,
                trusted_pq_key_ids=trusted_pq_key_ids,
            )
        )
    except (TypeError, ValueError, KeyError):  # a malformed envelope
        trusted = False
    if not trusted:
        return None, (
            PERMIT_UNTRUSTED,
            "the decision is not signed by a PrivateVault key this receiver pins",
        )
    return record, None


def permit_problem(
    channel: Any,
    payload: Any,
    permit: Any,
    *,
    trusted_keys: Collection[str],
    accept_channels: Collection[str],
    trusted_pq_key_ids: Collection[str] = (),
    max_age_s: float = DEFAULT_MAX_AGE_S,
    now: float | None = None,
    reading: bool = False,
) -> tuple[dict[str, Any] | None, Problem | None]:
    """(the decision record that permits this request, None), or (None, the
    refusal code and why). Pure: it does not claim the record.
    ``payload`` is the body of a write, or the query of a read."""
    record, problem = _signed_record(permit, trusted_keys, trusted_pq_key_ids)
    if record is None:
        return None, problem
    capability = CHANNEL_READ if reading else CHANNEL_WRITE
    if record.get("capability") != capability or record.get("decision") != "allow":
        return None, (
            NOT_ALLOWED,
            f"the decision is {record.get('decision')!r} of "
            f"{record.get('capability')!r}, not an allowed {capability}",
        )
    if not isinstance(channel, str) or channel not in accept_channels:
        return None, (
            CHANNEL_NOT_ACCEPTED,
            f"this receiver does not {'answer on' if reading else 'read'} "
            f"channel {channel!r}",
        )
    if record.get("arguments_digest") != message_digest(
        channel, payload, reading=reading
    ):
        return None, (
            BODY_CHANGED,
            "the request is not the one PrivateVault decided: its channel or "
            f"{'query' if reading else 'body'} differs from what the record seals",
        )
    moment = time.time() if now is None else now
    decided = record.get("timestamp")
    if (
        not isinstance(decided, int | float)
        or moment - decided > max_age_s
        or decided - moment > MAX_FUTURE_SKEW_S
    ):
        return None, (
            PERMIT_STALE,
            f"the decision is not from the last {max_age_s:g} s",
        )
    return record, None


def check_permit(
    channel: Any,
    payload: Any,
    permit: Any,
    *,
    trusted_keys: Collection[str],
    accept_channels: Collection[str],
    trusted_pq_key_ids: Collection[str] = (),
    max_age_s: float = DEFAULT_MAX_AGE_S,
    now: float | None = None,
    reading: bool = False,
) -> dict[str, Any]:
    """The decision record that permits this request, or MessageRefusedError.
    Pure: it does not claim the record (``MessageReceiver.accept`` does)."""
    record, problem = permit_problem(
        channel,
        payload,
        permit,
        trusted_keys=trusted_keys,
        accept_channels=accept_channels,
        trusted_pq_key_ids=trusted_pq_key_ids,
        max_age_s=max_age_s,
        now=now,
        reading=reading,
    )
    if record is None:
        code, detail = problem or (NO_PERMIT, "the request carries no permit")
        raise MessageRefusedError(code, detail)
    return record


_SCHEMA = """
CREATE TABLE IF NOT EXISTS message_deliveries (
    record_hash TEXT PRIMARY KEY,
    accepted_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS message_receipts (
    seq          INTEGER PRIMARY KEY,
    receipt_hash TEXT NOT NULL UNIQUE,
    receipt_json TEXT NOT NULL,
    signature    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS message_meta (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def receipt_hash(receipt: dict[str, Any]) -> str:
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(_RECEIPT_DOMAIN + canonical.encode()).hexdigest()


def _safe(text: str) -> str:
    """A caller's string, safe to sign: escaped where it is not text, and
    cut to 128 characters."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")[:128]


def _rfc3339(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


class MessageReceiver:
    """One receiver's check, single-use ledger and signed receipt chain.

    ``accept_channels`` are the channels it reads messages from;
    ``answer_channels`` the channels it answers on, which callers must be
    allowed to read before they look up a task. The ledger is one SQLite
    file (or ``":memory:"``): one receiver host per file. The receipt key is
    the receiver's own and must not be a key it trusts for decisions."""

    def __init__(
        self,
        *,
        receiver_id: str,
        accept_channels: Iterable[str],
        trusted_keys: Iterable[str],
        receipt_key: str,
        ledger_path: str | Path = ":memory:",
        answer_channels: Iterable[str] = (),
        trusted_pq_key_ids: Iterable[str] = (),
        max_age_s: float = DEFAULT_MAX_AGE_S,
    ) -> None:
        self.receiver_id = receiver_id
        self.accept_channels = frozenset(accept_channels)
        self.answer_channels = frozenset(answer_channels)
        self.trusted_keys = tuple(k.lower() for k in trusted_keys)
        self.trusted_pq_key_ids = tuple(k.lower() for k in trusted_pq_key_ids)
        self.max_age_s = max_age_s
        self._key = SigningKey(bytes.fromhex(receipt_key))
        self.public_key = self._key.verify_key.encode().hex()
        if not self.trusted_keys:
            raise ValueError("a receiver must pin at least one PrivateVault key")
        if self.public_key in self.trusted_keys:
            raise ValueError(
                "the receipt key is a key this receiver trusts for decisions; "
                "receipts must be the receiver's own word"
            )
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(ledger_path), timeout=30, check_same_thread=False
        )
        if str(ledger_path) != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._bind()
        self._conn.commit()

    def _bind(self) -> None:
        """A ledger belongs to one receiver and one receipt key: its chain
        is only ever signed by that key."""
        meta = dict(self._conn.execute("SELECT name, value FROM message_meta"))
        if not meta:
            self._conn.executemany(
                "INSERT INTO message_meta (name, value) VALUES (?, ?)",
                [("receiver", self.receiver_id), ("public_key", self.public_key)],
            )
            return
        if meta != {"receiver": self.receiver_id, "public_key": self.public_key}:
            raise ValueError(
                f"this ledger belongs to receiver {meta.get('receiver')!r} and "
                f"receipt key {meta.get('public_key')}; start a new ledger for "
                "another receiver or key"
            )

    def close(self) -> None:
        self._conn.close()

    def export(self) -> dict[str, Any]:
        """Every receipt, for the coverage report (``pv channels coverage``)."""
        return {
            "spec": RECEIPTS_EXPORT_SPEC,
            "receiver": self.receiver_id,
            "public_key": self.public_key,
            "receipts": [
                {k: v for k, v in item.items() if k != "public_key"}
                for item in self.receipts()
            ],
        }

    def accept_message(self, message: Any, *, now: float | None = None) -> Accepted:
        """Accept a ``pv-message/0.1`` object: channel, body and permit."""
        if not isinstance(message, dict):
            message = {}
        return self.accept(
            message.get("channel"), message.get("body"), message.get("permit"), now=now
        )

    def accept(
        self,
        channel: Any,
        payload: Any,
        permit: Any,
        *,
        reading: bool = False,
        now: float | None = None,
    ) -> Accepted:
        """Accept one request, or raise MessageRefusedError; either way a
        signed receipt is kept."""
        result = self.examine(channel, payload, permit, reading=reading, now=now)
        if isinstance(result, Refused):
            refused = MessageRefusedError(result.code, result.detail)
            refused.receipt = result.receipt
            raise refused
        return result

    def examine(
        self,
        channel: Any,
        payload: Any,
        permit: Any,
        *,
        reading: bool = False,
        now: float | None = None,
    ) -> Accepted | Refused:
        """``accept`` without the exception: what a server answers from."""
        moment = time.time() if now is None else now
        operation = READ if reading else WRITE
        with self._lock:
            record, problem = permit_problem(
                channel,
                payload,
                permit,
                trusted_keys=self.trusted_keys,
                trusted_pq_key_ids=self.trusted_pq_key_ids,
                accept_channels=(
                    self.answer_channels if reading else self.accept_channels
                ),
                max_age_s=self.max_age_s,
                now=moment,
                reading=reading,
            )
            if record is None:
                code, detail = problem or (NO_PERMIT, "the request carries no permit")
                claimed = permit.get("record") if isinstance(permit, dict) else None
                receipt = self._receipt(
                    REFUSED, code, claimed, channel, payload, operation, moment
                )
                return Refused(code, detail, receipt)
            return self._admit(record, channel, payload, operation, moment)

    def _admit(
        self,
        record: dict[str, Any],
        channel: str,
        payload: Any,
        operation: str,
        moment: float,
    ) -> Accepted | Refused:
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "INSERT INTO message_deliveries (record_hash, accepted_at) "
                "VALUES (?, ?)",
                (record["record_hash"], moment),
            )
        except sqlite3.IntegrityError:
            conn.rollback()
            receipt = self._receipt(
                REFUSED, REPLAYED, record, channel, payload, operation, moment
            )
            return Refused(
                REPLAYED, "this receiver has already accepted that request", receipt
            )
        try:
            receipt = self._append(
                ADMITTED, None, record, channel, payload, operation, moment
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return Accepted(
            record_hash=record["record_hash"],
            writer=str(record.get("agent_id")),
            channel=channel,
            operation=operation,
            decided_at=float(record["timestamp"]),
            receipt=receipt,
        )

    def _receipt(
        self,
        outcome: str,
        code: str | None,
        record: Any,
        channel: Any,
        payload: Any,
        operation: str,
        moment: float,
    ) -> dict[str, Any]:
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            receipt = self._append(
                outcome, code, record, channel, payload, operation, moment
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return receipt

    def _append(
        self,
        outcome: str,
        code: str | None,
        record: Any,
        channel: Any,
        payload: Any,
        operation: str,
        moment: float,
    ) -> dict[str, Any]:
        """One receipt, chained and signed, inside the caller's transaction."""
        conn = self._conn
        head = conn.execute(
            "SELECT seq, receipt_hash FROM message_receipts ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq = 1 if head is None else int(head[0]) + 1
        claimed_record = record if isinstance(record, dict) else {}
        claimed = claimed_record.get("record_hash")
        writer = claimed_record.get("agent_id")
        named = channel if isinstance(channel, str) else None
        receipt = {
            "spec": MESSAGE_RECEIPT_SPEC,
            "seq": seq,
            "prev_receipt_hash": RECEIPT_GENESIS if head is None else str(head[1]),
            "receiver": self.receiver_id,
            "operation": operation,
            "outcome": outcome,
            "code": code,
            "record_hash": claimed
            if isinstance(claimed, str) and _HEX64.fullmatch(claimed)
            else None,
            "writer": _safe(writer) if isinstance(writer, str) else None,
            "channel": _safe(named) if named else None,
            "message_digest": message_digest(named, payload, reading=operation == READ),
            "received_at": _rfc3339(moment),
        }
        digest = receipt_hash(receipt)
        signature = self._key.sign(digest.encode()).signature.hex()
        conn.execute(
            "INSERT INTO message_receipts (seq, receipt_hash, receipt_json, signature) "
            "VALUES (?, ?, ?, ?)",
            (seq, digest, json.dumps(receipt, sort_keys=True), signature),
        )
        return {
            "receipt": receipt,
            "receipt_hash": digest,
            "signature": signature,
            "public_key": self.public_key,
        }

    def receipts(self) -> list[dict[str, Any]]:
        """Every receipt, in chain order, for the coverage report."""
        rows = self._conn.execute(
            "SELECT receipt_json, receipt_hash, signature FROM message_receipts "
            "ORDER BY seq"
        ).fetchall()
        return [
            {
                "receipt": json.loads(body),
                "receipt_hash": digest,
                "signature": signature,
                "public_key": self.public_key,
            }
            for body, digest, signature in rows
        ]


def export_receipts(ledger_path: str | Path) -> dict[str, Any]:
    """A receiver ledger's receipts, read without its key (``pv channels
    receipts``). Opened read-only."""
    path = Path(ledger_path)
    if not path.is_file():
        raise ValueError(f"{path}: no receiver ledger there")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        meta = dict(conn.execute("SELECT name, value FROM message_meta"))
        rows = conn.execute(
            "SELECT receipt_json, receipt_hash, signature FROM message_receipts "
            "ORDER BY seq"
        ).fetchall()
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"{path}: not a receiver ledger: {exc}") from exc
    finally:
        conn.close()
    return {
        "spec": RECEIPTS_EXPORT_SPEC,
        "receiver": meta.get("receiver"),
        "public_key": meta.get("public_key"),
        "receipts": [
            {"receipt": json.loads(body), "receipt_hash": digest, "signature": sig}
            for body, digest, sig in rows
        ],
    }


def verify_message_receipts(
    items: list[dict[str, Any]], *, public_key: str
) -> list[str]:
    """Problems with one receiver's exported receipts, or [] when the chain
    is whole and every receipt is signed by ``public_key``."""
    problems: list[str] = []
    try:
        key = VerifyKey(bytes.fromhex(public_key))
    except (ValueError, TypeError):
        return ["the receiver's public key is malformed"]
    prev = RECEIPT_GENESIS
    for seq, item in enumerate(items, start=1):
        receipt = item.get("receipt") if isinstance(item, dict) else None
        if not isinstance(receipt, dict) or receipt.get("seq") != seq:
            problems.append(f"receipt {seq}: missing or out of order")
            break
        digest = receipt_hash(receipt)
        if digest != item.get("receipt_hash"):
            problems.append(f"receipt {seq}: hash does not match its contents")
        if receipt.get("prev_receipt_hash") != prev:
            problems.append(f"receipt {seq}: does not name the receipt before it")
        try:
            key.verify(digest.encode(), bytes.fromhex(str(item.get("signature"))))
        except (BadSignatureError, ValueError):
            problems.append(f"receipt {seq}: signature does not verify")
        prev = digest
    return problems
