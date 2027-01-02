"""Receiver gate: enforcement at the system of record, not at the agent.

The exact-byte sidecar verifies and consumes a permit *before it sends*. That
control lives on the agent's side of the wire. An agent (or anything else)
that holds the system's credentials and calls the API directly never meets
it; `docs/WHAT-WE-DO-NOT-CLAIM.md` says so.

``ReceiverGate`` runs on the receiving side, operated by the owner of the
system of record (a core-banking API, a payment rail). It admits a state-
changing request only if the request itself carries a PrivateVault execution
authorization that verifies offline against a pinned trust bundle *and*
binds what actually arrived:

1. signature by an ``execution_authorization_signer`` key in the pinned
   bundle, and the bundle digest the permit names;
2. this receiver as ``dispatch.credential_audience`` and one of its
   configured ``dispatch.destination`` values (a permit for another system
   is refused here);
3. the received ``METHOD path`` equals ``dispatch.operation`` exactly;
4. ``not_before <= received_at < expires_at`` (optional bounded skew);
5. SHA-256 and length of the received body equal the permit's wire digest;
6. the received body equals ``action.parameters`` under the permit's named
   serialization (the signed business fields — payee, amount — are the
   bytes that arrived);
7. operator-owned local checks (may only refuse, never admit);
8. a durable, receiver-owned single-use claim.

Presenter (ADR 0022): a spec 0.2 permit names the TLS client key that may
present it. The gate then requires the request to have arrived over mTLS
with that key, checked right after the signature and before anything else
(a wrong presenter never reaches the ledger, so the permit is not burned).
With ``require_presenter`` the gate refuses permits that name no presenter.

Every evaluated request yields a signed, hash-chained receiver receipt, so
refusals are evidence too. Any internal error refuses (fail closed).

Bills (ADR 0082): with ``bill_operations`` the gate takes the digest of the bill
that a permit names once, over all of its operations. ``permit_outcome`` says
what became of a permit, and signs it when that is final.

Statements (ADR 0085): with ``statements`` the gate wants the signed word of each
role itself, another company's too, and does not rely on the permit for it.
``take_statement`` keeps one and signs what it means for the payments.

Guests (ADR 0087): with ``guests`` instead of ``trust_bundle`` the agents of several companies
come to this gate, each with the permits of its own company, and each gets in only with what
this house has agreed to. Each company has a revocation list of its own. When one is too old,
only that company waits.

What this does not do: it protects only operations routed through a gate.
Coverage of a bank's APIs is a deployment property. See ADR 0019.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from agent_dna.authority_v01 import (
    CANONICALIZATION,
    AuthorityFormatError,
    _parse_timestamp,
    encode_public_key,
    sha256_digest,
    validate_trust_bundle,
    verify_document_signature,
)
from agent_dna.execution_v01 import (
    bound_presenter_digest,
    validate_execution_authorization,
)
from agent_dna.identity import fold_agent_id
from agent_dna.key_custody import Ed25519Signer
from agent_dna.presenter_identity import (
    PresenterIdentityError,
    presenter_identity_digest,
)
from agent_dna.receiver.guests import Agreed, Guests, NotAgreedError
from agent_dna.receiver.ledger import (
    CLAIM_BILL_TAKEN,
    CLAIM_DUPLICATE_APPROVAL,
    CLAIM_DUPLICATE_DECISION,
    CLAIM_DUPLICATE_TRANSACTION,
    ClaimResult,
    ReceiptFactory,
    ReceiverLedger,
)
from agent_dna.receiver.permit_header import PERMIT_HEADER_LOWER, decode_permit_header
from agent_dna.receiver.receipts import (
    GENESIS_DIGEST,
    LAST_WORDS,
    OUTCOME_ADMITTED,
    OUTCOME_METHOD,
    OUTCOME_PATH,
    OUTCOME_REFUSED,
    RECEIVER_RECEIPT_SPEC,
    RECEIVER_STATEMENT_REFUSED,
    STATEMENT_PATH,
    sign_receiver_receipt,
)
from agent_dna.receiver.transactions import (
    HOUSE,
    ONCE,
    TransactionKeyError,
    extract_transaction_key,
    transaction_reference,
    validate_field_path,
)
from agent_dna.revocation_list import (
    RECEIVER_REVOCATION_LIST_STALE,
)
from agent_dna.wire_serialization_v01 import serialize_parameters_wire

if TYPE_CHECKING:
    from agent_dna.receiver.statements import Brought, GateStatements

RECEIVER_PERMIT_MISSING = "RECEIVER_PERMIT_MISSING"
RECEIVER_PERMIT_AMBIGUOUS = "RECEIVER_PERMIT_AMBIGUOUS"
RECEIVER_PERMIT_MALFORMED = "RECEIVER_PERMIT_MALFORMED"
RECEIVER_PERMIT_SCHEMA_INVALID = "RECEIVER_PERMIT_SCHEMA_INVALID"
RECEIVER_ORGANISATION_MISMATCH = "RECEIVER_ORGANISATION_MISMATCH"
RECEIVER_TRUST_ROOT_UNKNOWN = "RECEIVER_TRUST_ROOT_UNKNOWN"
RECEIVER_KEY_USAGE_INVALID = "RECEIVER_KEY_USAGE_INVALID"
RECEIVER_PERMIT_SIGNATURE_INVALID = "RECEIVER_PERMIT_SIGNATURE_INVALID"
RECEIVER_TRUST_BUNDLE_MISMATCH = "RECEIVER_TRUST_BUNDLE_MISMATCH"
RECEIVER_TRANSPORT_UNSUPPORTED = "RECEIVER_TRANSPORT_UNSUPPORTED"
RECEIVER_AUDIENCE_MISMATCH = "RECEIVER_AUDIENCE_MISMATCH"
RECEIVER_DESTINATION_MISMATCH = "RECEIVER_DESTINATION_MISMATCH"
RECEIVER_OPERATION_MISMATCH = "RECEIVER_OPERATION_MISMATCH"
RECEIVER_PERMIT_NOT_YET_VALID = "RECEIVER_PERMIT_NOT_YET_VALID"
RECEIVER_PERMIT_EXPIRED = "RECEIVER_PERMIT_EXPIRED"
RECEIVER_WIRE_MISMATCH = "RECEIVER_WIRE_MISMATCH"
RECEIVER_WIRE_ACTION_MISMATCH = "RECEIVER_WIRE_ACTION_MISMATCH"
RECEIVER_LOCAL_POLICY_REFUSED = "RECEIVER_LOCAL_POLICY_REFUSED"
RECEIVER_PERMIT_CONSUMED = "RECEIVER_PERMIT_CONSUMED"
RECEIVER_BODY_TOO_LARGE = "RECEIVER_BODY_TOO_LARGE"
RECEIVER_CONTENT_ENCODING_REFUSED = "RECEIVER_CONTENT_ENCODING_REFUSED"
RECEIVER_WIRE_HEADER_MISMATCH = "RECEIVER_WIRE_HEADER_MISMATCH"
RECEIVER_INTERNAL_ERROR = "RECEIVER_INTERNAL_ERROR"
RECEIVER_LEDGER_UNAVAILABLE = "RECEIVER_LEDGER_UNAVAILABLE"
RECEIVER_LEDGER_RESTORED = "RECEIVER_LEDGER_RESTORED"
# Presenter binding (ADR 0022)
RECEIVER_PRESENTER_REQUIRED = "RECEIVER_PRESENTER_REQUIRED"
RECEIVER_PRESENTER_MISSING = "RECEIVER_PRESENTER_MISSING"
RECEIVER_PRESENTER_MISMATCH = "RECEIVER_PRESENTER_MISMATCH"
# ADR 0030: business transaction keys.
RECEIVER_TRANSACTION_KEY_INVALID = "RECEIVER_TRANSACTION_KEY_INVALID"
RECEIVER_DUPLICATE_TRANSACTION = "RECEIVER_DUPLICATE_TRANSACTION"
# ADR 0039: another permit was already admitted for this decision, or for
# this approval. The agent side should never mint one; if it did (its
# database was altered or restored), it does not execute here.
RECEIVER_DUPLICATE_DECISION = "RECEIVER_DUPLICATE_DECISION"
RECEIVER_DUPLICATE_APPROVAL = "RECEIVER_DUPLICATE_APPROVAL"
# ADR 0082: every payment has a bill or a person's approval, and a bill gets in once.
RECEIVER_BILL_REQUIRED = "RECEIVER_BILL_REQUIRED"
RECEIVER_BILL_TAKEN = "RECEIVER_BILL_TAKEN"
_HELD = {
    CLAIM_DUPLICATE_TRANSACTION: (
        RECEIVER_DUPLICATE_TRANSACTION,
        "this business transaction was already admitted under another "
        "permit; it is refused until reconciled as not executed",
    ),
    CLAIM_BILL_TAKEN: (
        RECEIVER_BILL_TAKEN,
        "this bill was already let in under another permit, by this operation or "
        "another; it is refused until that one is known not to have been done",
    ),
    CLAIM_DUPLICATE_DECISION: (
        RECEIVER_DUPLICATE_DECISION,
        "another permit for the same decision was already admitted by this "
        "receiver; a decision executes at most once",
    ),
    CLAIM_DUPLICATE_APPROVAL: (
        RECEIVER_DUPLICATE_APPROVAL,
        "another permit made under the same approval was already admitted "
        "by this receiver; an approval is used at most once",
    ),
}

# A digest that names nothing: what a permit without a bill, or without an approval, has.
_NONE_DIGEST = GENESIS_DIGEST

_ENUMERATED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})
_READ_ONLY_METHODS = frozenset({"GET", "HEAD"})

# Headers that make common frameworks and proxies act on a method or URL
# other than the one on the request line. The permit binds METHOD + path,
# so a request carrying any of these is asking the upstream to do
# something the permit did not authorise.
_OVERRIDE_HEADERS = frozenset(
    {
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
        "x-original-url",
        "x-original-method",
        "x-rewrite-url",
    }
)

# A local check sees the verified action and dispatch and returns ``None`` to
# pass or a short refusal detail. It can only add refusals.
LocalCheck = Callable[[Mapping[str, Any], Mapping[str, Any]], str | None]


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _rfc3339(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _split_operation(operation: str) -> tuple[str, str] | None:
    parts = operation.strip().split(None, 1)
    if len(parts) != 2:
        return None
    method, path = parts[0].upper(), parts[1]
    if method not in _ENUMERATED_METHODS or not path.startswith("/"):
        return None
    return method, path


@dataclass(frozen=True)
class ReceiverDecision:
    """Outcome of one evaluation. ``receipt`` is None only on ledger failure
    or for an operator-declared unprotected read."""

    admitted: bool
    reason_code: str | None
    detail: str | None
    http_status: int
    receipt: Mapping[str, Any] | None
    authorization: Mapping[str, Any] | None = None
    # ADR 0030: the business transaction this admission claimed, if the
    # operation declares a key: (operation, key).
    transaction: tuple[str, str] | None = None
    # ADR 0082: the digest of the bill that this admission claimed.
    bill: str | None = None
    # ADR 0087: the company that comes, at a gate with guests. What it claims is claimed for
    # all companies together. Of its headers these go on, and the plain ones.
    guest: str | None = None
    headers: frozenset[str] = frozenset()

    @property
    def transaction_reference(self) -> str | None:
        """Opaque upstream ``Idempotency-Key`` for the claimed transaction."""
        if self.transaction is None or self.authorization is None:
            return None
        holder = HOUSE if self.guest else self.authorization["organisation_id"]
        return transaction_reference(holder, *self.transaction)


class _RefusalError(Exception):
    def __init__(
        self,
        reason_code: str,
        detail: str,
        http_status: int = 403,
        ea: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail
        self.http_status = http_status
        self.ea = ea


def _sources(ea: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """The decision, and the approval if any, a permit was minted from.

    Both are signed fields of the permit (spec execution-v01), so a
    presenter cannot strip or change them without breaking the signature.
    """
    sources = [("decision", str(ea["decision_receipt_digest"]))]
    approval = ea.get("approval_artifact_digest")
    if approval is not None:
        sources.append(("approval", str(approval)))
    return tuple(sources)


@dataclass
class ReceiverGate:
    """Verify-then-admit gate for one receiving system.

    ``receiver_id`` must equal the permit's ``dispatch.credential_audience``.
    ``destinations`` are the ``dispatch.destination`` values that name this
    system. ``trust_bundle`` is the PrivateVault bundle the operator pinned
    out of band, or None for a gate with ``guests``. ``receipt_signing_key``
    belongs to the receiver operator.
    """

    receiver_id: str
    destinations: frozenset[str]
    trust_bundle: Mapping[str, Any] | None
    ledger: ReceiverLedger
    receipt_signing_key: SigningKey | Ed25519Signer
    receipt_key_id: str
    unprotected_operations: frozenset[str] = field(default_factory=frozenset)
    local_checks: Sequence[LocalCheck] = ()
    max_body_bytes: int = 1_048_576
    clock_skew: timedelta = timedelta(0)
    # Optional RevocationListCache (agent_dna.revocation_list). When set,
    # listed or suspended permits are refused, and a missing or expired
    # list refuses everything (fail closed).
    revocations: Any = None
    # Refuse permits that do not bind a presenter (spec 0.1). A permit that
    # does bind one is always checked, whatever this is set to.
    require_presenter: bool = False
    # ADR 0030: "METHOD PATH" -> dotted JSON field in the request body that
    # identifies the business transaction (an invoice number). Each key is
    # admitted once; see agent_dna/receiver/transactions.py.
    transaction_keys: Mapping[str, str] = field(default_factory=dict)
    # ADR 0082: the "METHOD PATH" of each operation that pays bills. With one or more,
    # the bill of every permit is claimed, whichever operation it is for.
    bill_operations: frozenset[str] = field(default_factory=frozenset)
    # ADR 0084: the "METHOD PATH" of each operation whose answer is not the end of it, such
    # as a payment company's. No HTTP status finishes or frees what it claimed.
    ends_later: frozenset[str] = field(default_factory=frozenset)
    # Set after the ledger was started from a backup. It has forgotten what it let in since,
    # so a permit from before does not get in (ADR 0086), and the gate never says of one
    # that it did not.
    ledger_restored_at: datetime | None = None
    # ADR 0085: the operations that wait for a role, and who may speak for it.
    statements: GateStatements | None = None
    # ADR 0087: the companies whose agents may come, and what this house has agreed to.
    guests: Guests | None = None
    # By company: its keys, and the digest of its trust bundle.
    _signers: dict[str, tuple[Mapping[str, Mapping[str, Any]], str]] = field(
        init=False, repr=False
    )
    _unprotected: frozenset[tuple[str, str]] = field(init=False, repr=False)

    def __post_init__(self) -> None:  # noqa: C901 - ordered config refusals
        if not isinstance(self.receiver_id, str) or not self.receiver_id:
            raise ValueError("receiver_id is required")
        if not self.destinations or not all(
            isinstance(d, str) and d for d in self.destinations
        ):
            raise ValueError("at least one receiver destination is required")
        self._signers = self._pinned()
        receipt_public = encode_public_key(self.receipt_signing_key)
        if any(
            key["public_key"] == receipt_public
            for keys, _ in self._signers.values()
            for key in keys.values()
        ):
            raise ValueError(
                "receipt signing key appears in the PrivateVault trust bundle; "
                "the receiver must attest with an independent key"
            )
        if not isinstance(self.receipt_key_id, str) or not self.receipt_key_id:
            raise ValueError("receipt_key_id is required")
        if self.max_body_bytes < 0:
            raise ValueError("max_body_bytes must be >= 0")
        if self.clock_skew < timedelta(0) or self.clock_skew > timedelta(seconds=30):
            raise ValueError("clock_skew must be between 0 and 30 seconds")
        unprotected: set[tuple[str, str]] = set()
        for operation in self.unprotected_operations:
            split = _split_operation(operation)
            if split is None:
                raise ValueError(
                    f"unprotected operation is not METHOD PATH: {operation!r}"
                )
            if split[0] not in _READ_ONLY_METHODS:
                raise ValueError(
                    f"only GET/HEAD may be unprotected; refused {operation!r}"
                )
            unprotected.add(split)
        self._unprotected = frozenset(unprotected)
        for operation, field_path in self.transaction_keys.items():
            split = _split_operation(operation)
            if split is None:
                raise ValueError(
                    f"transaction key operation is not METHOD PATH: {operation!r}"
                )
            if split[0] in _READ_ONLY_METHODS:
                raise ValueError(
                    f"a read cannot carry a transaction key: {operation!r}"
                )
            validate_field_path(field_path)
        for operation in self.bill_operations:
            split = _split_operation(operation)
            if split is None or split[0] in _READ_ONLY_METHODS:
                raise ValueError(
                    f"an operation that pays bills is a METHOD PATH that writes: "
                    f"{operation!r}"
                )
        for operation in self.ends_later:
            # Without a claim there would be nothing to hold until the end.
            if operation not in {*self.transaction_keys, *self.bill_operations}:
                raise ValueError(
                    f"an operation that ends later needs a transaction key or pays "
                    f"bills: {operation!r}"
                )
        if self.statements is not None and (
            open_ones := sorted(self.statements.counted - self.bill_operations)
        ):
            raise ValueError(
                "what counts against a statement is one of the bill_operations; missing: "
                + "; ".join(open_ones)
            )

    def _pinned(self) -> dict[str, tuple[Mapping[str, Mapping[str, Any]], str]]:
        """Whose permits count here, and by which keys."""
        if self.ledger.several_companies != (self.guests is not None):
            raise ValueError(
                "a gate with guests has a ledger for several companies, and no other has"
            )
        if self.guests is not None:
            if self.trust_bundle is not None or any(
                (
                    self.revocations,
                    self.transaction_keys,
                    self.bill_operations,
                    self.ends_later,
                    self.statements,
                )
            ):
                raise ValueError(
                    "with guests, each company has its own trust bundle and revocation "
                    "list, what happens once is in their file, and the settings for "
                    "payments are not there yet"
                )
            return {
                guest.company: (guest.keys, guest.bundle_digest)
                for guest in self.guests.companies.values()
            }
        if self.trust_bundle is None:
            raise ValueError("a gate has a trust bundle, or guests")
        keys = validate_trust_bundle(self.trust_bundle)
        if not any(
            "execution_authorization_signer" in key["usages"] for key in keys.values()
        ):
            raise ValueError(
                "pinned trust bundle has no execution_authorization_signer key"
            )
        company = str(self.trust_bundle["organisation_id"])
        return {company: (keys, sha256_digest(self.trust_bundle))}

    @property
    def receipt_public_key(self) -> str:
        return encode_public_key(self.receipt_signing_key)

    # ------------------------------------------------------------------ check

    def check(
        self,
        *,
        method: str,
        path: str,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        body: bytes,
        received_at: datetime | None = None,
        presenter_certificate: bytes | None = None,
    ) -> ReceiverDecision:
        """Evaluate one received request. Never raises.

        ``presenter_certificate``: DER of the TLS client certificate the
        request arrived with, as authenticated by the server's TLS layer;
        None when there was no client certificate."""

        now = received_at or datetime.now(UTC)
        # HTTP methods are case-sensitive and are forwarded as received, so
        # never normalise: a "post" admitted against a POST permit would be
        # forwarded as "post" while the receipt says "POST".
        method = method or ""
        body = bytes(body)
        if (method, path) in self._unprotected and not body:
            return ReceiverDecision(
                True, None, "operator-declared unprotected read", 200, None
            )

        ea: Mapping[str, Any] | None = None
        try:
            ea = self._verify(method, path, headers, body, now, presenter_certificate)
            bill = self._bill(ea)
            agreed = self._agreed(ea, body, now)
            transaction = self._transaction(ea, body, agreed)
        except _RefusalError as refusal:
            return self._refuse(refusal, method, path, body, now, ea_hint=refusal.ea)
        except Exception as exc:  # fail closed on anything unexpected
            return self._refuse(
                _RefusalError(RECEIVER_INTERNAL_ERROR, type(exc).__name__, 500),
                method,
                path,
                body,
                now,
                ea_hint=None,
            )
        return self._admit(ea, method, path, body, now, transaction, bill, agreed)

    def permit_outcome(
        self,
        *,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        asked_at: datetime | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """What became of the permit in these headers: an HTTP status and an answer
        (ADR 0082). Never raises, and lets nothing through.

        ``receipt`` is there when the answer is final. The permit is the right to ask: it
        need not come from its presenter, and it may name an older trust bundle, as long
        as its signer is still in the pinned one."""
        now = asked_at or datetime.now(UTC)
        nothing: dict[str, Any] = {"word": None, "state": None, "receipt": None}
        try:
            ea = self._permit_from_headers(headers)
            self._verify_signature(ea)
            if ea["dispatch"]["credential_audience"] != self.receiver_id:
                raise _RefusalError(
                    RECEIVER_AUDIENCE_MISMATCH, "permit audience is another system"
                )
            forgotten = self._forgotten(ea)
            ended = now - self.clock_skew >= _parse_timestamp(
                ea["expires_at"], "expires_at"
            )
            state, receipt = self.ledger.last_word(
                ea["organisation_id"],
                ea["execution_authorization_id"],
                ended=ended and not forgotten,
                at=_rfc3339(now),
                make_receipt=self._word(ea, now),
            )
        except _RefusalError as refusal:
            return refusal.http_status, nothing | {
                "reason_code": refusal.reason_code,
                "detail": refusal.detail,
            }
        except Exception as exc:
            return 503, nothing | {
                "reason_code": RECEIVER_LEDGER_UNAVAILABLE,
                "detail": type(exc).__name__,
            }
        if receipt is not None:
            return 200, {"word": state, "state": None, "receipt": receipt}
        unknown = "LEDGER_RESTORED" if forgotten else "NOT_ADMITTED_YET"
        return 200, nothing | {"state": state or unknown}

    def _word(self, ea: Mapping[str, Any], now: datetime) -> ReceiptFactory:
        def make(word: ClaimResult, sequence: int, previous: str) -> dict[str, Any]:
            if word not in LAST_WORDS:
                raise RuntimeError(f"{word!r} is not final")
            return sign_receiver_receipt(
                self._unsigned(
                    sequence=sequence,
                    previous=previous,
                    now=now,
                    # Nothing was let through for this question.
                    outcome=OUTCOME_REFUSED,
                    reason_code=str(word),
                    method=OUTCOME_METHOD,
                    path=OUTCOME_PATH,
                    body=b"",
                    ea=ea,
                ),
                self.receipt_signing_key,
            )

        return make

    def take_statement(
        self, body: bytes, *, received_at: datetime | None = None
    ) -> tuple[int, dict[str, Any]]:
        """Keep what a role has signed: an HTTP status and an answer (ADR 0085). Never
        raises. Anybody may bring it, and what counts is who signed it. The receipt is the
        gate's word for whoever takes a yes back: it says whether that came in time."""
        if self.statements is None:
            raise RuntimeError("this gate waits for no role")
        statements, now = self.statements, received_at or datetime.now(UTC)
        brought: list[Brought] = []

        def within(conn: Any, sequence: int) -> str:
            brought.append(
                statements.bring(
                    conn, sequence, body, now=now, forgotten=self._said_before_restore
                )
            )
            return brought[0].word

        def make(word: ClaimResult, sequence: int, previous: str) -> dict[str, Any]:
            return sign_receiver_receipt(
                self._unsigned(
                    sequence=sequence,
                    previous=previous,
                    now=now,
                    outcome=OUTCOME_REFUSED,  # nothing was let through
                    reason_code=str(word),
                    method=OUTCOME_METHOD,
                    path=STATEMENT_PATH,
                    body=body,
                    ea=None,
                ),
                self.receipt_signing_key,
            )

        try:
            _, receipt = self.ledger.record(
                claim=None, make_receipt=make, within=within
            )
        except Exception as exc:
            return 503, {
                "reason_code": RECEIVER_LEDGER_UNAVAILABLE,
                "detail": type(exc).__name__,
                "receipt": None,
            }
        said = brought[0]
        return 403 if said.word == RECEIVER_STATEMENT_REFUSED else 200, {
            "reason_code": said.word,
            "detail": said.detail,
            "statement": said.statement,
            "let_in": [
                {"minor_units": money.minor, "currency": money.currency}
                for money in said.let_in
            ],
            "receipt": receipt,
        }

    def _said_before_restore(self, issued_at: datetime) -> str | None:
        """A role may have taken it back since, and this ledger would not know."""
        if self.ledger_restored_at is None or issued_at > self.ledger_restored_at:
            return None
        return "it is from before this gate's ledger was restored: sign it again"

    def _stopped(self) -> set[str]:
        current = getattr(self.revocations, "current", None) or {}
        return {fold_agent_id(a) for a in current.get("suspended_agents", ())}

    def record_outcome(
        self,
        decision: ReceiverDecision,
        upstream_status: int | None,
        *,
        at: datetime | None = None,
    ) -> str | None:
        """Record the upstream's answer to an admitted request (ADR 0030).

        ``upstream_status`` is the HTTP status, or None when the upstream
        failed or did not answer. Returns the transaction's new state, or
        None when the admission claimed no transaction key and no bill. Never raises: a
        failure to record leaves the claim CLAIMED, which blocks the key
        until it is reconciled (the safe direction)."""
        if not decision.admitted or (decision.transaction or decision.bill) is None:
            return None
        ea = decision.authorization
        if ea is None:
            return None
        try:
            return self.ledger.record_outcome(
                ea["organisation_id"],
                ea["execution_authorization_id"],
                upstream_status,
                at=_rfc3339(at or datetime.now(UTC)),
                ends_later=self.is_open_ended(decision),
            )
        except Exception:
            return None

    def is_open_ended(self, decision: ReceiverDecision) -> bool:
        """Whether the answer to this request is not the end of it (ADR 0084)."""
        ea = decision.authorization
        return ea is not None and ea["dispatch"]["operation"] in self.ends_later

    def _bill(self, ea: Mapping[str, Any]) -> str | None:
        """The bill that the permit names. An operation that pays bills takes a permit
        without one only when a person has approved the payment, and that approval gets in
        once too (ADR 0039)."""
        if not self.bill_operations:
            return None
        digest = str(ea["dispatch"]["idempotency_key_digest"])
        if digest != _NONE_DIGEST:
            return digest
        approval = ea.get("approval_artifact_digest")
        if ea["dispatch"]["operation"] in self.bill_operations and approval in (
            None,
            _NONE_DIGEST,
        ):
            raise _RefusalError(
                RECEIVER_BILL_REQUIRED,
                "this operation pays bills, and the permit names no bill and no approval",
                ea=ea,
            )
        return None

    def _agreed(
        self, ea: Mapping[str, Any], body: bytes, now: datetime
    ) -> Agreed | None:
        """What this house has agreed to with a guest. None at a gate without guests."""
        if self.guests is None:
            return None
        try:
            return self.guests.agreed(ea, body, now)
        except NotAgreedError as exc:
            raise _RefusalError(exc.reason_code, exc.detail, ea=ea) from None
        except TransactionKeyError as exc:
            raise _RefusalError(
                RECEIVER_TRANSACTION_KEY_INVALID, str(exc), 400, ea=ea
            ) from None

    def _transaction(
        self, ea: Mapping[str, Any], body: bytes, agreed: Agreed | None
    ) -> tuple[str, str] | None:
        if agreed is not None:
            return None if agreed.once is None else (ONCE, agreed.once)
        operation = ea["dispatch"]["operation"]
        field_path = self.transaction_keys.get(operation)
        if field_path is None:
            return None
        try:
            key = extract_transaction_key(body, field_path)
        except TransactionKeyError as exc:
            raise _RefusalError(
                RECEIVER_TRANSACTION_KEY_INVALID, str(exc), 400, ea=ea
            ) from None
        return operation, key

    def refuse_unread_body(
        self, *, method: str, path: str, received_at: datetime | None = None
    ) -> ReceiverDecision:
        """Refuse a request whose body exceeded the bound before it was read.

        The body is not retained, so the receipt records the empty digest.
        """
        return self._refuse(
            _RefusalError(RECEIVER_BODY_TOO_LARGE, "request body exceeds bound", 413),
            (method or "").upper(),
            path,
            b"",
            received_at or datetime.now(UTC),
            ea_hint=None,
        )

    # ---------------------------------------------------------------- verify

    def _verify(
        self,
        method: str,
        path: str,
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
        body: bytes,
        now: datetime,
        presenter_certificate: bytes | None = None,
    ) -> Mapping[str, Any]:
        """Ordered checklist; each step refuses with its own reason code."""
        if len(body) > self.max_body_bytes:
            raise _RefusalError(
                RECEIVER_BODY_TOO_LARGE, "request body exceeds bound", 413
            )
        ea = self._permit_from_headers(headers)
        self._verify_trust(ea)
        self._verify_presenter(ea, presenter_certificate)
        self._verify_destination(ea, method, path)
        self._verify_time(ea, now)
        self._verify_not_revoked(ea, now)
        self._verify_body(ea, body)
        self._verify_headers(ea, headers)
        self._run_local_checks(ea)
        return ea

    @staticmethod
    def _permit_from_headers(
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
    ) -> Mapping[str, Any]:
        pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        lowered = [(str(k).lower(), v) for k, v in pairs]
        encodings = [v for k, v in lowered if k == "content-encoding"]
        if any(str(v).strip().lower() not in {"", "identity"} for v in encodings):
            raise _RefusalError(
                RECEIVER_CONTENT_ENCODING_REFUSED,
                "body must arrive unencoded so its bytes can be bound",
            )
        permits = [v for k, v in lowered if k == PERMIT_HEADER_LOWER]
        if not permits:
            raise _RefusalError(
                RECEIVER_PERMIT_MISSING, "no execution authorization presented"
            )
        if len(permits) > 1:
            raise _RefusalError(
                RECEIVER_PERMIT_AMBIGUOUS, "more than one permit header"
            )
        try:
            decoded = decode_permit_header(permits[0])
        except AuthorityFormatError as exc:
            raise _RefusalError(RECEIVER_PERMIT_MALFORMED, str(exc)) from exc
        try:
            return validate_execution_authorization(decoded)
        except (AuthorityFormatError, TypeError, ValueError) as exc:
            raise _RefusalError(RECEIVER_PERMIT_SCHEMA_INVALID, str(exc)) from exc

    def _verify_presenter(
        self, ea: Mapping[str, Any], certificate: bytes | None
    ) -> None:
        bound = bound_presenter_digest(ea)
        if bound is None:
            if self.require_presenter:
                raise _RefusalError(
                    RECEIVER_PRESENTER_REQUIRED,
                    "this receiver requires permits that bind a presenter",
                    ea=ea,
                )
            return
        if not certificate:
            raise _RefusalError(
                RECEIVER_PRESENTER_MISSING,
                "permit binds a presenter; request carried no TLS client certificate",
                ea=ea,
            )
        try:
            presented = presenter_identity_digest(certificate)
        except PresenterIdentityError as exc:
            raise _RefusalError(RECEIVER_PRESENTER_MISMATCH, str(exc), ea=ea) from exc
        if presented != bound:
            raise _RefusalError(
                RECEIVER_PRESENTER_MISMATCH,
                "TLS client key is not the presenter this permit names",
                ea=ea,
            )

    def _verify_trust(self, ea: Mapping[str, Any]) -> None:
        self._verify_signature(ea)
        if ea["trust_bundle_digest"] != self._signers[ea["organisation_id"]][1]:
            raise _RefusalError(
                RECEIVER_TRUST_BUNDLE_MISMATCH, "permit names another bundle", ea=ea
            )

    def _verify_signature(self, ea: Mapping[str, Any]) -> None:
        pinned = self._signers.get(ea["organisation_id"])
        if pinned is None:
            raise _RefusalError(
                RECEIVER_ORGANISATION_MISMATCH, "permit organisation differs", ea=ea
            )
        key = pinned[0].get(ea["signer_key_id"])
        if key is None:
            raise _RefusalError(
                RECEIVER_TRUST_ROOT_UNKNOWN, "signer key not in pinned bundle", ea=ea
            )
        if "execution_authorization_signer" not in key["usages"]:
            raise _RefusalError(
                RECEIVER_KEY_USAGE_INVALID, "signer key lacks permit usage", ea=ea
            )
        try:
            verify_document_signature(
                ea, signature_field="signature", public_key=key["public_key"]
            )
        except (AuthorityFormatError, BadSignatureError) as exc:
            raise _RefusalError(
                RECEIVER_PERMIT_SIGNATURE_INVALID, "signature invalid", ea=ea
            ) from exc

    def _verify_destination(
        self, ea: Mapping[str, Any], method: str, path: str
    ) -> None:
        dispatch = ea["dispatch"]
        if dispatch["transport"] != "https":
            raise _RefusalError(
                RECEIVER_TRANSPORT_UNSUPPORTED, "only https permits are admitted", ea=ea
            )
        if dispatch["credential_audience"] != self.receiver_id:
            raise _RefusalError(
                RECEIVER_AUDIENCE_MISMATCH, "permit audience is another system", ea=ea
            )
        if dispatch["destination"] not in self.destinations:
            raise _RefusalError(
                RECEIVER_DESTINATION_MISMATCH,
                "permit destination is another system",
                ea=ea,
            )
        bound = _split_operation(dispatch["operation"])
        if bound is None or bound != (method, path):
            raise _RefusalError(
                RECEIVER_OPERATION_MISMATCH, "received METHOD path not bound", ea=ea
            )

    def _verify_not_revoked(self, ea: Mapping[str, Any], now: datetime) -> None:
        stopped = self.revocations
        if self.guests is not None:
            stopped = self.guests.companies[ea["organisation_id"]].revocations
        if stopped is None:
            return
        hit = stopped.refusal(ea, now=now, clock_skew=self.clock_skew)
        if hit is not None:
            code, detail = hit
            status = 503 if code == RECEIVER_REVOCATION_LIST_STALE else 403
            raise _RefusalError(code, detail, status, ea=ea)

    def _forgotten(self, ea: Mapping[str, Any]) -> bool:
        """The second of the restore is before it: the times of a permit are rounded down."""
        return (
            self.ledger_restored_at is not None
            and _parse_timestamp(ea["not_before"], "not_before")
            <= self.ledger_restored_at
        )

    def _verify_time(self, ea: Mapping[str, Any], now: datetime) -> None:
        if self._forgotten(ea):
            raise _RefusalError(
                RECEIVER_LEDGER_RESTORED,
                "the permit is from before this receiver's ledger was restored, and "
                "whether it was used is not known here; get a new one",
                ea=ea,
            )
        not_before = _parse_timestamp(ea["not_before"], "not_before")
        expires_at = _parse_timestamp(ea["expires_at"], "expires_at")
        tolerance = self.clock_skew.total_seconds()
        if now + self.clock_skew < not_before:
            early = (not_before - now).total_seconds()
            raise _RefusalError(
                RECEIVER_PERMIT_NOT_YET_VALID,
                f"permit not yet valid: it starts in {early:.1f}s by this "
                f"receiver's clock (tolerance {tolerance:g}s). A permit that "
                "was just minted points to this receiver's clock running "
                "behind the issuer's: check time sync (NTP) on both, or set "
                "PV_RECEIVER_CLOCK_SKEW_SECONDS (at most 30)",
                ea=ea,
            )
        if now - self.clock_skew >= expires_at:
            late = (now - expires_at).total_seconds()
            lifetime = (expires_at - not_before).total_seconds()
            raise _RefusalError(
                RECEIVER_PERMIT_EXPIRED,
                f"permit expired {late:.1f}s ago by this receiver's clock "
                f"(it was valid for {lifetime:g}s; tolerance {tolerance:g}s). "
                "If it was presented promptly, this receiver's clock may be "
                "ahead of the issuer's: check time sync (NTP)",
                ea=ea,
            )

    @staticmethod
    def _verify_body(ea: Mapping[str, Any], body: bytes) -> None:
        if (
            _sha256_bytes(body) != ea["expected_wire_bytes_digest"]
            or len(body) != ea["expected_wire_bytes_length"]
        ):
            raise _RefusalError(
                RECEIVER_WIRE_MISMATCH, "received body is not the bound bytes", ea=ea
            )
        try:
            expected_wire = serialize_parameters_wire(
                ea["action"]["parameters"],
                serialization=ea["dispatch"]["serialization"],
                path="action.parameters",
            )
        except AuthorityFormatError as exc:
            raise _RefusalError(RECEIVER_WIRE_ACTION_MISMATCH, str(exc), ea=ea) from exc
        if expected_wire != body:
            raise _RefusalError(
                RECEIVER_WIRE_ACTION_MISMATCH,
                "received body is not the signed action parameters",
                ea=ea,
            )

    @staticmethod
    def _verify_headers(
        ea: Mapping[str, Any],
        headers: Iterable[tuple[str, str]] | Mapping[str, str],
    ) -> None:
        """Bind the headers that change how the upstream reads the bytes."""
        pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        lowered = [(str(k).lower(), str(v)) for k, v in pairs]
        dispatch = ea["dispatch"]
        overrides = sorted({k for k, _ in lowered if k in _OVERRIDE_HEADERS})
        if overrides:
            raise _RefusalError(
                RECEIVER_WIRE_HEADER_MISMATCH,
                f"method/URL override header(s) not bound by permit: {overrides}",
                ea=ea,
            )
        if str(dispatch.get("wire_content_encoding", "identity")).lower() != (
            "identity"
        ):
            raise _RefusalError(
                RECEIVER_CONTENT_ENCODING_REFUSED,
                "permit binds an encoded body; only identity is admitted",
                ea=ea,
            )
        content_types = [v for k, v in lowered if k == "content-type"]
        if len(content_types) > 1:
            raise _RefusalError(
                RECEIVER_WIRE_HEADER_MISMATCH, "more than one Content-Type", ea=ea
            )
        bound = str(dispatch.get("wire_content_type") or "").split(";")[0]
        if content_types and bound:
            received = content_types[0].split(";")[0]
            if received.strip().lower() != bound.strip().lower():
                raise _RefusalError(
                    RECEIVER_WIRE_HEADER_MISMATCH,
                    f"Content-Type {received.strip()!r} is not the bound "
                    f"{bound.strip()!r}",
                    ea=ea,
                )

    def _run_local_checks(self, ea: Mapping[str, Any]) -> None:
        for check in self.local_checks:
            try:
                detail = check(ea["action"], ea["dispatch"])
            except Exception as exc:
                detail = f"local check raised {type(exc).__name__}"
            if detail is not None:
                raise _RefusalError(RECEIVER_LOCAL_POLICY_REFUSED, str(detail), ea=ea)

    # --------------------------------------------------------------- receipts

    def _unsigned(
        self,
        *,
        sequence: int,
        previous: str,
        now: datetime,
        outcome: str,
        reason_code: str | None,
        method: str,
        path: str,
        body: bytes,
        ea: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        return {
            "spec": RECEIVER_RECEIPT_SPEC,
            "canonicalization": CANONICALIZATION,
            "receiver_id": self.receiver_id,
            "sequence": sequence,
            "previous_receipt_digest": previous,
            "received_at": _rfc3339(now),
            "outcome": outcome,
            "reason_code": reason_code,
            "method": method[:16] or "?",
            "path": path[:2048] or "?",
            "wire_bytes_digest": _sha256_bytes(body),
            "wire_bytes_length": len(body),
            "execution_authorization_id": None
            if ea is None
            else ea["execution_authorization_id"],
            "execution_authorization_digest": None if ea is None else sha256_digest(ea),
            "organisation_id": None if ea is None else ea["organisation_id"],
            "action_digest": None if ea is None else ea["action_digest"],
            "receipt_key_id": self.receipt_key_id,
        }

    def _refuse(
        self,
        refusal: _RefusalError,
        method: str,
        path: str,
        body: bytes,
        now: datetime,
        *,
        ea_hint: Mapping[str, Any] | None,
    ) -> ReceiverDecision:
        def make(
            _claimed: bool | str | None, sequence: int, previous: str
        ) -> dict[str, Any]:
            return sign_receiver_receipt(
                self._unsigned(
                    sequence=sequence,
                    previous=previous,
                    now=now,
                    outcome=OUTCOME_REFUSED,
                    reason_code=refusal.reason_code,
                    method=method,
                    path=path,
                    body=body,
                    ea=ea_hint,
                ),
                self.receipt_signing_key,
            )

        try:
            _, receipt = self.ledger.record(claim=None, make_receipt=make)
        except Exception as exc:
            return ReceiverDecision(
                False,
                refusal.reason_code,
                f"{refusal.detail}; receipt not recorded ({type(exc).__name__})",
                refusal.http_status,
                None,
                ea_hint,
            )
        return ReceiverDecision(
            False,
            refusal.reason_code,
            refusal.detail,
            refusal.http_status,
            receipt,
            ea_hint,
        )

    def _admit(
        self,
        ea: Mapping[str, Any],
        method: str,
        path: str,
        body: bytes,
        now: datetime,
        transaction: tuple[str, str] | None = None,
        bill: str | None = None,
        agreed: Agreed | None = None,
    ) -> ReceiverDecision:
        unsaid: dict[str, str] = {}  # reason_code -> detail

        def within(conn: Any, sequence: int) -> str | None:
            if self.statements is None:
                return None
            unsaid.update(
                self.statements.check(
                    conn,
                    sequence,
                    ea,
                    now=now,
                    stopped=self._stopped,
                    forgotten=self._said_before_restore,
                )
            )
            return next(iter(unsaid), None)

        def make(
            claimed: bool | str | None, sequence: int, previous: str
        ) -> dict[str, Any]:
            admitted = claimed is True
            refusal = RECEIVER_PERMIT_CONSUMED
            if isinstance(claimed, str):
                refusal = claimed if claimed in unsaid else _HELD[claimed][0]
            return sign_receiver_receipt(
                self._unsigned(
                    sequence=sequence,
                    previous=previous,
                    now=now,
                    outcome=OUTCOME_ADMITTED if admitted else OUTCOME_REFUSED,
                    reason_code=None if admitted else refusal,
                    method=method,
                    path=path,
                    body=body,
                    ea=ea,
                ),
                self.receipt_signing_key,
            )

        try:
            claimed, receipt = self.ledger.record(
                claim=(
                    ea["organisation_id"],
                    ea["execution_authorization_id"],
                    _rfc3339(now),
                ),
                make_receipt=make,
                transaction=transaction,
                bill=bill,
                sources=_sources(ea),
                within=within,
            )
        except Exception as exc:
            return ReceiverDecision(
                False,
                RECEIVER_LEDGER_UNAVAILABLE,
                f"durable claim failed: {type(exc).__name__}",
                503,
                None,
                ea,
            )
        if isinstance(claimed, str) and claimed in unsaid:
            return ReceiverDecision(False, claimed, unsaid[claimed], 403, receipt, ea)
        if isinstance(claimed, str):
            code, detail = _HELD[claimed]
            return ReceiverDecision(False, code, detail, 409, receipt, ea, transaction)
        if claimed is not True:
            return ReceiverDecision(
                False,
                RECEIVER_PERMIT_CONSUMED,
                "permit already admitted by this receiver",
                409,
                receipt,
                ea,
            )
        let_in = ReceiverDecision(True, None, None, 200, receipt, ea, transaction, bill)
        if agreed is None:
            return let_in
        return replace(let_in, guest=ea["organisation_id"], headers=agreed.headers)
