"""
PrivateVault Agent DNA — Decision Security API.

POST /v1/decide is the enforcement surface:
  ALLOW            -> 200
  REQUIRE_APPROVAL -> 202
  BLOCK            -> 403
The HTTP status IS the enforcement signal; the body carries the sealed
DecisionRecord. Every decision is persisted (SQLite, WAL) before the
response is returned — no decision without a record.

Audit surface:
  GET /v1/audit/export  -> canonical JSONL (feed to tools/verify_records.py)
  GET /v1/audit/export/signed -> that export and its signed manifest, one zip
  GET /v1/audit/checkpoint -> signed commitment to the whole log (completeness)
  GET /v1/audit/checkpoint/latest -> newest scheduled checkpoint (ADR 0056)
  GET /v1/verify        -> in-process chain verification per agent
"""

from __future__ import annotations

import hashlib
import json as _pv_json
import math as _math
import os
import shutil
import sqlite3
import sys
import tempfile
import time as _time
import uuid as _uuid
import zipfile
from collections.abc import Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC
from datetime import datetime as _datetime
from datetime import timedelta as _timedelta
from pathlib import Path
from typing import Annotated, Any, Literal, NoReturn, cast

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from starlette.background import BackgroundTask

from agent_dna import __version__
from agent_dna.advisory import Severity
from agent_dna.amount import InvalidAmountError, coerce_amount
from agent_dna.apikeys import (
    DECOYS_READ_SCOPE,
    DECOYS_REPORT_SCOPE,
    GUARDS_READ_SCOPE,
    GUARDS_REPORT_SCOPE,
    PEERS_SCOPE,
    REVOCATIONS_SCOPE,
    ApiKeyRegistry,
)
from agent_dna.approval_bridge import (
    APPROVABLE_TRIGGERS,
    APPROVAL_NOT_CONFIGURED,
    APPROVAL_REQUIRES_BOUND_DECISION,
    TRIGGERED_BY_APPROVAL,
    ApprovalContext,
)
from agent_dna.authority_deadline import (
    DECISION_MINT_WINDOW_SECONDS_DEFAULT,
    DECISION_MINT_WINDOW_SECONDS_MAX,
    DECISION_MINT_WINDOW_SECONDS_MIN,
    AuthorityDeadline,
    AuthorityUnknownError,
    authority_deadline,
)
from agent_dna.authority_v01 import CANONICALIZATION as _PV_CANON
from agent_dna.authority_v01 import MAX_JSON_NESTING_DEPTH
from agent_dna.authority_v01 import encode_public_key as _pv_encode_public_key
from agent_dna.authority_v01 import sha256_digest as _pv_sha256_digest
from agent_dna.authorize_binding import (
    AUTHORIZE_AGENT_SUSPENDED,
    AUTHORIZE_APPROVAL_MISMATCH,
    AUTHORIZE_AUTHORITY_EXPIRED,
    AUTHORIZE_AUTHORITY_UNKNOWN,
    AUTHORIZE_BILL_REFUSED,
    AUTHORIZE_DECISION_NOT_FOUND,
    AUTHORIZE_DECISION_REQUIRED,
    AUTHORIZE_EVIDENCE_MISMATCH,
    AUTHORIZE_EVIDENCE_REQUIRED,
    AUTHORIZE_EVIDENCE_UNKNOWN,
    AUTHORIZE_GRANT_REVOKED,
    AUTHORIZE_GUARD_FINDING,
    AUTHORIZE_OPERATION_MISMATCH,
    AUTHORIZE_OPERATION_NOT_DECLARED,
    AUTHORIZE_OPERATIONS_REQUIRED,
    AUTHORIZE_PERMIT_ALREADY_CONSUMED,
    AUTHORIZE_PERMIT_BINDING_CONFLICT,
    AUTHORIZE_PERMIT_EXPIRED,
    AUTHORIZE_PERMIT_INDETERMINATE,
    AUTHORIZE_PERMIT_TRUST_BUNDLE_DIGEST_MISMATCH,
    AUTHORIZE_PERMIT_TRUST_BUNDLE_MISSING,
    AUTHORIZE_POLICY_CHANGED,
    AUTHORIZE_PRESENTER_NOT_PINNED,
    AUTHORIZE_PRESENTER_REQUIRED,
    AUTHORIZE_PRESENTER_UNCONFIGURED,
    AUTHORIZE_RECORD_HASH_MISMATCH,
    AUTHORIZE_SIGNER_UNAVAILABLE,
    AUTHORIZE_STORE_UNAVAILABLE,
    bind_authorize_to_sealed_allow,
    mint_bindings_digest,
)
from agent_dna.bills import (
    TRIGGERED_BY_BILL,
    TRIGGERED_BY_STATEMENT,
    TRIGGERED_BY_TOTAL,
)
from agent_dna.bills.attempts import BillAttempts, Share
from agent_dna.bills.book import (
    BILLS_ENV,
    NO_BILL,
    BillBook,
    BillRefusedError,
    require_keys_of_their_own,
)
from agent_dna.bills.gate import (
    BillGate,
    Taken,
    claim_of,
    receivers_of,
    the_books,
    the_roles,
)
from agent_dna.bills.statements import (
    StatementError,
    StatementRefusedError,
    Statements,
    StatementStore,
    obligations_digest,
)
from agent_dna.bills.totals import TOTALS_ENV, TotalBook, TotalRefusedError
from agent_dna.bills.word import WordRefusedError
from agent_dna.channels import (
    CHANNEL_READ,
    CHANNEL_WRITE,
    CHANNELS_ENV,
    TRIGGERED_BY_CHANNEL,
    ChannelCheck,
    ChannelGate,
    ChannelLedger,
    ChannelSweeper,
    Prepared,
    bare_record_hash,
    channels_manifest,
    normalize_json,
)
from agent_dna.connector.cross_agent import escalate_with_cross_agent
from agent_dna.control_posture import (
    AUTHORIZE_LOOP_EVENTS_REQUIRED,
    attach_control_posture,
    authorization_mode_of,
    posture_from_evidence,
)
from agent_dna.decide_limits import (
    TRIGGERED_BY_LIMIT,
    DecideLimits,
    limits_from_env,
    limits_manifest,
    subject_for,
)
from agent_dna.decide_limits import Claim as LimitClaim
from agent_dna.decide_limits import Refusal as LimitRefusal
from agent_dna.decide_reservation import (
    CLOCK_MARGIN_SECONDS as RESERVATION_CLOCK_MARGIN_SECONDS,
)
from agent_dna.decide_reservation import (
    TRANSACTION_RESERVED,
    DecideReservations,
    ReservationFinding,
    TransactionKey,
    escalate_with_reservation,
    reservation_keys_from_env,
    reservation_manifest,
    transaction_key_for,
)
from agent_dna.decision import Decision, DecisionResult
from agent_dna.decision_graph import DecisionGraph
from agent_dna.decoys import (
    INCIDENT,
    SKIP,
    DecoyGate,
    Hit,
    TripVerdict,
)
from agent_dna.decoys.ledger import DecoyLedger, bounded_detail
from agent_dna.decoys.registry import FILE_ENV as DECOYS_FILE_ENV
from agent_dna.decoys.report import incident_report
from agent_dna.decoys.values import KEY_ENV as DECOY_KEY_ENV
from agent_dna.decoys.values import ScanTooLargeError
from agent_dna.execution_v01 import EXECUTION_AUTHORIZATION_SPEC as _PV_EA_SPEC
from agent_dna.execution_v01 import (
    EXECUTION_AUTHORIZATION_SPEC_V02 as _PV_EA_SPEC_V02,
)
from agent_dna.execution_v01 import sign_execution_authorization as _pv_sign_ea
from agent_dna.fact_sources import (
    TRIGGERED_BY_FACTS,
    check_facts,
    sources_from_env,
    sources_manifest,
)
from agent_dna.grants import Releasable, collect_spend, release_spend
from agent_dna.guards import GUARDS_CLEAR, TRIGGERED_BY_GUARD
from agent_dna.guards.config import (
    GUARDS_ENV,
    GUARDS_SPEC,
    Guard,
    guards_from_env,
    require_only_reports,
)
from agent_dna.guards.gate import (
    GuardGate,
    Look,
    Request,
    approved_findings,
    clearing,
    described,
    in_words,
    request_of,
    sealed_questions,
)
from agent_dna.guards.ledger import GuardLedger
from agent_dna.identity import fold_agent_id
from agent_dna.key_custody import SignerError, is_kms_ref, signer_from_seed_file
from agent_dna.ledger_reads import (
    CursorError,
    LedgerIntegrityError,
    Page,
    clamp_limit,
    decision_from_dict,
    decode_cursor,
    decode_lineage_cursor,
    lineage_page_from_rows,
    page_from_rows,
)
from agent_dna.lineage import (
    ALREADY_APPROVED as LINEAGE_ALREADY_APPROVED,
)
from agent_dna.lineage import (
    LINEAGE_EVENT_SPEC,
    MAKER_CHECKER_IN_CONTACT,
    LineageContext,
    LineageFinding,
    LineageLedger,
    escalate_with_lineage,
    lineage_manifest,
    lineage_mode,
)
from agent_dna.memory.gate import MemoryGate, MemoryLook, approvers_of
from agent_dna.memory.ledger import EVENT_SPEC as MEMORY_EVENT_SPEC
from agent_dna.memory.ledger import MemoryLedger, MemoryTamperedError
from agent_dna.money import MONEY_UNREADABLE, MoneyUnreadableError
from agent_dna.money_limits import MoneyLimits, money_limits_from_env
from agent_dna.multi_agent_security.budget_ledger import (
    Charge,
    DelegationBudgets,
    Exhausted,
)
from agent_dna.multi_agent_security.delegation import chain_budgets
from agent_dna.multi_agent_security.delegation import link_hash as delegation_link_hash
from agent_dna.multi_agent_security.gate import (
    chain_root,
    sealed_delegation,
    sealed_dispatch,
)
from agent_dna.observability.logger import get_logger
from agent_dna.observability.metrics import MetricsExporter
from agent_dna.observability.prometheus_bridge import (
    generate_latest as _prom_generate_latest,
)
from agent_dna.observability.prometheus_bridge import observe_decide_latency, set_ready
from agent_dna.operation_registry import (
    NAMES_UNREADABLE,
    OPERATION_NOT_DECLARED,
    OperationMatch,
    OperationRegistry,
    OperationRegistryError,
    load_operation_registry,
    operation_block,
)
from agent_dna.permit_evidence import (
    NONE_DIGEST,
    PERMIT_EVIDENCE_KEY,
    SERVER,
    PermitEvidenceError,
    decided_evidence,
    evidence_mode,
    first_mismatch,
    policy_bundle_digest,
    sealed_evidence,
)
from agent_dna.pg_compat import PgCompatConnection
from agent_dna.presenter_identity import (
    PresenterBundle,
    PresenterIdentityError,
    load_presenter_bundle,
)
from agent_dna.rate_limit import RateLimitMiddleware, rate_limit_from_env
from agent_dna.request_bounds import RequestBounds, RequestBoundsMiddleware
from agent_dna.restore_point import RestorePointError, forgotten, restore_point
from agent_dna.revocation_list import build_revocation_list
from agent_dna.runtime import RuntimeMonitor
from agent_dna.security.loop_discovery import (
    LoopDecision,
    LoopFormatError,
    LoopPolicy,
    discover_loops,
)
from agent_dna.signer import verify_trusted_envelope
from agent_dna.trace import AgentAction

_log = get_logger("pv.api")

DB_PATH = os.environ.get("PV_DB_PATH", "data/privatevault.db")

STATUS_MAP = {
    Decision.ALLOW: 200,
    Decision.REQUIRE_APPROVAL: 202,
    Decision.BLOCK: 403,
}

state: dict[str, Any] = {}


@dataclass(frozen=True)
class Principal:
    agent_id: str | None
    scope: str
    authentication_disabled: bool = False
    credential_fingerprint: str = ""

    def owns(self, agent_id: str) -> bool:
        return self.authentication_disabled or self.agent_id == agent_id


AUTH_DISABLED_PRINCIPAL = Principal(
    agent_id=None,
    scope="development",
    authentication_disabled=True,
    credential_fingerprint="disabled",
)


from agent_dna.composition import build_production_runtime  # noqa: E402


def require_api_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """For enforcement endpoints (/v1/decide, /v1/outcome, and every
    other endpoint that exercises or reveals enforcement authority).
    Requires scope="full" explicitly -- an audit-scoped key (the
    credential handed to a third-party auditor) MUST be rejected
    here. verify_scope("full") only matches an entry whose scope is
    literally "full"; it does not accept "audit" for a "full"
    requirement (see ApiKeyRegistry.verify_scope)."""
    reg = state.get("apikeys")
    if not isinstance(reg, ApiKeyRegistry) or not reg.enabled:
        return AUTH_DISABLED_PRINCIPAL
    name = reg.verify_scope(x_api_key, required_scope="full")
    if name is None:
        raise HTTPException(status_code=401, detail="invalid or missing API key")
    return Principal(
        agent_id=name,
        scope="full",
        credential_fingerprint=reg.fingerprint(x_api_key or ""),
    )


def require_audit_or_full_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """For read-only audit endpoints (/v1/verify, /v1/audit/export)
    only. Accepts EITHER a full-scope operator key OR an audit-scoped
    key. Full-scope satisfies this because an operator can do
    everything an auditor can; the reverse is enforced by
    require_api_key above, which rejects audit-scoped keys."""
    reg = state.get("apikeys")
    if not isinstance(reg, ApiKeyRegistry) or not reg.enabled:
        return AUTH_DISABLED_PRINCIPAL
    name = reg.verify_scope(x_api_key, required_scope="audit")
    if name is None:
        raise HTTPException(
            status_code=401,
            detail="invalid API key, or key scope does not permit audit access",
        )
    return Principal(agent_id=name, scope="audit")


def require_revocations_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0087: for a gate. At another company it has a key for this list and nothing
    else. An audit or a full key opens it too."""
    reg = state.get("apikeys")
    if isinstance(reg, ApiKeyRegistry):
        name = reg.verify_exact_scope(x_api_key, REVOCATIONS_SCOPE)
        if name is not None:
            return Principal(agent_id=name, scope=REVOCATIONS_SCOPE)
    return require_audit_or_full_key(x_api_key)


FullPrincipal = Annotated[Principal, Depends(require_api_key)]


def require_messages_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0063: kept channel messages. Only a key whose scope is exactly
    "messages"; a full key does not include it, and with API keys off
    nothing can read a kept message."""
    reg = state.get("apikeys")
    if not isinstance(reg, ApiKeyRegistry) or not reg.enabled:
        raise HTTPException(
            status_code=403,
            detail="kept messages are read only with a messages-scope key, "
            "and API keys are off",
        )
    name = reg.verify_exact_scope(x_api_key, "messages")
    if name is None:
        raise HTTPException(
            status_code=401,
            detail="invalid API key, or key scope is not messages",
        )
    return Principal(agent_id=name, scope="messages")


MessagesPrincipal = Annotated[Principal, Depends(require_messages_key)]


def _exact_key(scope: str, x_api_key: str | None) -> Principal:
    """A key of this one scope. A full key does not include it."""
    reg = state.get("apikeys")
    if not isinstance(reg, ApiKeyRegistry) or not reg.enabled:
        raise HTTPException(
            status_code=403,
            detail=f"this endpoint needs a {scope} key, and API keys are off",
        )
    name = reg.verify_exact_scope(x_api_key, scope)
    if name is None:
        raise HTTPException(
            status_code=401, detail=f"invalid API key, or key scope is not {scope}"
        )
    return Principal(agent_id=name, scope=scope)


def require_decoys_report_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0068: report a sighting, and learn nothing back. The key the
    payout simulator and the bank's mail, SMS and payment systems hold."""
    return _exact_key(DECOYS_REPORT_SCOPE, x_api_key)


def require_decoys_read_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0068: read incidents. The security team's key; a full key does
    not include it, so no agent can ask what is planted."""
    return _exact_key(DECOYS_READ_SCOPE, x_api_key)


DecoysReportPrincipal = Annotated[Principal, Depends(require_decoys_report_key)]
DecoysReadPrincipal = Annotated[Principal, Depends(require_decoys_read_key)]


def require_guards_report_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0078: the one key a guard holds. It reports and learns nothing."""
    return _exact_key(GUARDS_REPORT_SCOPE, x_api_key)


def require_guards_read_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0078: for the approval desk or the security team: list open findings,
    and hand in a person's signed approval to clear them."""
    return _exact_key(GUARDS_READ_SCOPE, x_api_key)


GuardsReportPrincipal = Annotated[Principal, Depends(require_guards_report_key)]
GuardsReadPrincipal = Annotated[Principal, Depends(require_guards_read_key)]


def require_peers_key(
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """ADR 0072: another organisation's key, for checkpoints and nothing else.
    A full key does not include it, so its holder is always named."""
    reg = state.get("apikeys")
    if not isinstance(reg, ApiKeyRegistry) or not reg.enabled:
        raise HTTPException(
            status_code=403,
            detail=f"checkpoint exchange needs a {PEERS_SCOPE} key, and API keys "
            "are off",
        )
    name = reg.verify_exact_scope(x_api_key, PEERS_SCOPE)
    if name is None:
        raise HTTPException(
            status_code=401,
            detail=f"invalid API key, or key scope is not {PEERS_SCOPE}",
        )
    return Principal(agent_id=name, scope=PEERS_SCOPE)


PeersPrincipal = Annotated[Principal, Depends(require_peers_key)]


def _assert_auth_configured(auth_enabled: bool) -> None:
    """Fail closed on auth at startup.

    A security runtime must never silently serve enforcement decisions
    with no authentication. Running without keys is permitted ONLY when
    the operator explicitly opts in, so a forgotten PV_API_KEYS_FILE is
    a refused startup rather than an open endpoint -- the same
    fail-closed principle the runtime enforces on agents, applied to
    its own front door.
    """
    if auth_enabled:
        return
    allow = os.getenv("PV_ALLOW_NO_AUTH", "").lower() in ("1", "true", "yes")
    if not allow:
        raise RuntimeError(
            "PrivateVault refuses to start: no API keys configured "
            "(PV_API_KEYS_FILE unset or empty). Configure at least one key, "
            "or set PV_ALLOW_NO_AUTH=1 to run WITHOUT authentication "
            "(development only -- every request runs as its self-declared "
            "identity)."
        )
    print(
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
        "UNSAFE: PV_ALLOW_NO_AUTH=1 — authentication is DISABLED.\n"
        "Every request runs as its self-declared identity.\n"
        "Never use this in production. Prefer PV_SECURE_PROFILE=1.\n"
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
        file=sys.stderr,
    )


AUTHORIZATION_TTL_SECONDS_DEFAULT = 60
AUTHORIZATION_TTL_SECONDS_MIN = 1
AUTHORIZATION_TTL_SECONDS_MAX = 300
AUTHORIZATION_NOT_BEFORE_LEEWAY_SECONDS_MAX = 30


@dataclass(frozen=True)
class AuthorizationWindow:
    """How long a minted permit lives, and how far back ``not_before`` sits.

    Validated once at startup (R1 #5). The sidecar judges the window
    strictly by its own clock, so ``not_before_leeway_seconds`` is the one
    sanctioned place to absorb a small clock difference between the mint
    host and the dispatching host. It never moves ``expires_at``.
    """

    ttl_seconds: int
    not_before_leeway_seconds: int
    # How long after a decision its ALLOW may still be minted (finding 2 of
    # the 19 October 2026 review). Approval and grant expiry cap it further.
    decision_window_seconds: int = DECISION_MINT_WINDOW_SECONDS_DEFAULT


def _env_int_bounded(
    env: Any, name: str, default: int, minimum: int, maximum: int
) -> int:
    raw = str(env.get(name, "") or "").strip()
    if raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(
            f"{name} must be an integer between {minimum} and {maximum}; got {raw!r}"
        ) from None
    if not minimum <= value <= maximum:
        raise RuntimeError(
            f"{name} must be between {minimum} and {maximum}; got {value}"
        )
    return value


def _authorization_window(env: Any = None) -> AuthorizationWindow:
    """Parse and bound the mint window. Raises RuntimeError on misconfiguration
    so the server refuses to start rather than failing every authorize."""
    source = os.environ if env is None else env
    return AuthorizationWindow(
        ttl_seconds=_env_int_bounded(
            source,
            "PV_AUTHORIZATION_TTL_SECONDS",
            AUTHORIZATION_TTL_SECONDS_DEFAULT,
            AUTHORIZATION_TTL_SECONDS_MIN,
            AUTHORIZATION_TTL_SECONDS_MAX,
        ),
        not_before_leeway_seconds=_env_int_bounded(
            source,
            "PV_AUTHORIZATION_NOT_BEFORE_LEEWAY_SECONDS",
            0,
            0,
            AUTHORIZATION_NOT_BEFORE_LEEWAY_SECONDS_MAX,
        ),
        decision_window_seconds=_env_int_bounded(
            source,
            "PV_DECISION_MINT_WINDOW_SECONDS",
            DECISION_MINT_WINDOW_SECONDS_DEFAULT,
            DECISION_MINT_WINDOW_SECONDS_MIN,
            DECISION_MINT_WINDOW_SECONDS_MAX,
        ),
    )


def _presenter_bundle(env: Any = None) -> PresenterBundle | None:
    """PV_PRESENTER_BUNDLE: operator-pinned TLS presenters per agent (ADR
    0022). A configured bundle that cannot be read stops start-up: serving
    without it would mint permits any process could present."""
    source = os.environ if env is None else env
    path = source.get("PV_PRESENTER_BUNDLE", "")
    if not path:
        return None
    try:
        return load_presenter_bundle(path)
    except PresenterIdentityError as exc:
        raise RuntimeError(f"PV_PRESENTER_BUNDLE: {exc}") from exc


def _presenter_manifest(bundle: PresenterBundle | None) -> dict[str, str]:
    if bundle is None:
        return {
            "status": "not_configured",
            "detail": "PV_PRESENTER_BUNDLE unset: permits do not name who may "
            "present them (spec 0.1); receivers cannot authenticate the presenter",
        }
    return {
        "status": "attached",
        "detail": f"every permit binds a pinned TLS client key "
        f"({len(bundle.presenters)} agent(s), bundle {bundle.digest[:19]}); "
        "spec 0.2",
    }


def _operation_registry(env: Any = None) -> OperationRegistry | None:
    """PV_OPERATIONS_FILE (ADR 0025): the operations each capability may
    perform. A configured file that cannot be read stops start-up."""
    source = os.environ if env is None else env
    path = source.get("PV_OPERATIONS_FILE", "")
    if not path:
        return None
    try:
        registry = load_operation_registry(path)
        if _secure_profile_on(source):
            registry.require_all_said()
        return registry
    except OperationRegistryError as exc:
        raise RuntimeError(f"PV_OPERATIONS_FILE: {exc}") from exc


def _assert_caps_and_money_agree(
    registry: OperationRegistry | None, breaker: Any
) -> None:
    """ADR 0077: a bare number cannot limit an operation that names its currency, and
    a cap in a currency judges only operations that say what they move."""
    if not breaker.capped:
        return
    if breaker.currency is None and registry is not None and registry.moving:
        raise RuntimeError(
            "PV_BREAKER_MAX_AMOUNT and PV_BREAKER_GROUPS_FILE: write each cap with its "
            "currency, such as 'INR 2000000' in rupees. These operations say what they "
            f"move: {', '.join(registry.moving)}"
        )
    if breaker.currency is not None and registry is None:
        raise RuntimeError(
            f"a breaker cap is in {breaker.currency}, and PV_OPERATIONS_FILE is unset: "
            "no operation says what it moves, so every request would be refused"
        )


def _secure_profile_on(env: Any = None) -> bool:
    source = os.environ if env is None else env
    return str(source.get("PV_SECURE_PROFILE", "0")).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _operations_manifest(
    registry: OperationRegistry | None, secure: bool
) -> dict[str, str]:
    if registry is None:
        return {
            "status": "not_configured",
            "detail": (
                "PV_OPERATIONS_FILE unset under the secure profile: every mint is refused"
                if secure
                else "PV_OPERATIONS_FILE unset: a capability is not bound to the "
                "operations it may perform (ADR 0025); constrain them with policy"
            ),
        }
    return {
        "status": "attached",
        "detail": f"{registry.size} declared operation(s), {len(registry.moving)} "
        f"moving money and {len(registry.silent)} not saying; a bound request must "
        f"match one for its capability (registry {registry.digest})",
    }


def _permit_evidence(
    registry: OperationRegistry | None, env: Any = None
) -> dict[str, str]:
    """ADR 0026: where a permit's four evidence references come from, and
    the digest of the decision configuration this server loaded."""
    source = os.environ if env is None else env
    try:
        return {
            "mode": evidence_mode(source, secure=_secure_profile_on(source)),
            "policy_bundle_digest": policy_bundle_digest(
                source,
                operations_digest=registry.digest if registry is not None else None,
            ),
        }
    except PermitEvidenceError as exc:
        raise RuntimeError(str(exc)) from exc


def _permit_evidence_manifest(evidence: dict[str, str]) -> dict[str, str]:
    if evidence["mode"] == SERVER:
        return {
            "status": "attached",
            "mode": SERVER,
            "policy_bundle_digest": evidence["policy_bundle_digest"],
            "detail": "permits cite the policy bundle and grant sealed at decide "
            "time; state snapshot and obligations are the all-zero digest "
            "(not evaluated); a caller value that differs is refused (ADR 0026)",
        }
    return {
        "status": "not_configured",
        "mode": "caller",
        "policy_bundle_digest": evidence["policy_bundle_digest"],
        "detail": "PV_PERMIT_EVIDENCE=caller: a policy, authority receipt, "
        "state snapshot or obligations digest the caller sends is signed as "
        "the caller's assertion, not checked by this server; omitted ones are "
        "the values sealed at decide time (ADR 0026)",
    }


MAX_REQUEST_BYTES_DEFAULT = 1_048_576
MAX_REQUEST_BYTES_MIN = 1024
MAX_REQUEST_BYTES_MAX = 64 * 1_048_576


def _request_bounds(env: Any = None) -> RequestBounds:
    """Body size and JSON nesting limits, validated once at startup (R1 #7)."""
    source = os.environ if env is None else env
    return RequestBounds(
        max_bytes=_env_int_bounded(
            source,
            "PV_MAX_REQUEST_BYTES",
            MAX_REQUEST_BYTES_DEFAULT,
            MAX_REQUEST_BYTES_MIN,
            MAX_REQUEST_BYTES_MAX,
        ),
        max_json_depth=MAX_JSON_NESTING_DEPTH,
    )


def _assert_secure_authorize_material() -> None:
    """Under PV_SECURE_PROFILE, refuse to start without mint material."""
    secure = os.getenv("PV_SECURE_PROFILE", "").lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    if not secure:
        return
    key = os.getenv("PV_EXECUTION_SIGNER_KEY")
    bundle = os.getenv("PV_TRUST_BUNDLE")
    # ADR 0028: every permit names the TLS client key that may present it,
    # so a receiver with default settings (ADR 0027) can admit it.
    presenters = os.getenv("PV_PRESENTER_BUNDLE")
    missing = [
        name
        for name, value in (
            ("PV_EXECUTION_SIGNER_KEY", key),
            ("PV_TRUST_BUNDLE", bundle),
            ("PV_PRESENTER_BUNDLE", presenters),
        )
        if not value
    ]
    if missing:
        raise RuntimeError(
            "PV_SECURE_PROFILE=1 requires execution mint material: "
            + ", ".join(missing)
            + " (tools/init_secure_profile.py writes all of it)"
        )
    for label, path in (
        ("PV_EXECUTION_SIGNER_KEY", key),
        ("PV_TRUST_BUNDLE", bundle),
        ("PV_PRESENTER_BUNDLE", presenters),
    ):
        if path is not None and not is_kms_ref(path) and not Path(path).is_file():
            raise RuntimeError(f"{label} path does not exist: {path}")


def _assert_presenters_match_trust_bundle(bundle: PresenterBundle | None) -> None:
    """The presenter bundle must pin presenters for the organisation that
    signs permits; otherwise every mint would be refused as not pinned."""
    path = os.getenv("PV_TRUST_BUNDLE", "")
    if bundle is None or not path or not Path(path).is_file():
        return
    try:
        org = _pv_json.loads(Path(path).read_text())["organisation_id"]
    except (OSError, ValueError, KeyError, TypeError):
        return  # the signer reports an unreadable trust bundle at mint
    if bundle.organisation_id != org:
        raise RuntimeError(
            f"PV_PRESENTER_BUNDLE is for organisation {bundle.organisation_id!r}, "
            f"PV_TRUST_BUNDLE for {org!r}"
        )


# Stated with their own status word, not as "not attached".
_STATED_AT_START = ("no_approver_fallback", "url_guard")


def _announce_composition(composition: dict[str, dict[str, Any]]) -> None:
    """The startup banner: each level that is not attached, and post-quantum
    TLS either way, so it is stated on or off, never inferred (ADR 0055).
    The no-approver fallback and the URL guard are stated with their setting.
    """
    for level, info in composition.items():
        if level in _STATED_AT_START:
            continue
        if info["status"] != "attached":
            print(f"RUNTIME: {level} not attached -- {info['detail']}", file=sys.stderr)
    for level in _STATED_AT_START:
        stated = composition.get(level)
        if stated is None:
            continue
        print(
            f"RUNTIME: {level} {stated['status']} -- {stated['detail']}",
            file=sys.stderr,
        )
    pq_tls_status = composition.get("post_quantum_tls", {})
    if pq_tls_status.get("status") == "attached":
        print(
            f"RUNTIME: post_quantum_tls attached -- {pq_tls_status['detail']}",
            file=sys.stderr,
        )


def _start_checkpointer(runtime: Any) -> Any:
    """ADR 0056: scheduled checkpoints, beside the request path."""
    if runtime.checkpoint_schedule is None or not hasattr(runtime.store, "log_batch"):
        return None
    from agent_dna.checkpointer import Checkpointer

    checkpointer = Checkpointer(
        runtime.store, runtime.signer, runtime.checkpoint_schedule
    )
    checkpointer.start()
    return checkpointer


def _start_channels(runtime: Any) -> None:
    """ADR 0063: agent messages are actions. A channels file that does not
    load refuses startup; one that stops loading later refuses every write."""
    state["channels"] = ChannelGate.from_env()
    state["channel_ledger"] = None
    state["channel_sweeper"] = None
    if state["channels"] is not None:
        location = _durable_location(runtime, "channels")
        if location is None:
            raise RuntimeError(
                f"{CHANNELS_ENV} is set but the decision store has no durable "
                "location for channel events"
            )
        ledger = ChannelLedger(location, signer=runtime.signer)
        ledger.sweep()
        state["channel_ledger"] = ledger
        state["channel_sweeper"] = ChannelSweeper(ledger)
        state["channel_sweeper"].start()
        _start_memory(runtime, location)
    runtime.composition["channels"] = channels_manifest(state["channels"])
    _attach_parties(runtime)


def _attach_to_votes() -> None:
    """The vote of an agent that is stopped does not count (ADR 0085, rule 3), and neither
    does one from before a restore (ADR 0086)."""
    core = getattr(state.get("engine"), "engine", state.get("engine"))
    if (consensus := getattr(core, "consensus", None)) is not None:
        consensus.use_stopped(_stopped_agents)
        consensus.use_forgotten(_forgotten)


def _start_memory(runtime: Any, location: Any) -> None:
    """ADR 0079: channels with entries. A log that does not verify refuses every read
    and write of them, and nothing else."""
    memory = MemoryLedger(
        location, signer=runtime.signer, trusted_keys=runtime.trusted_public_keys
    )
    try:
        memory.sweep()
    except MemoryTamperedError as exc:
        print(f"RUNTIME: memory REFUSED -- {exc}", file=sys.stderr)
    state["memory"] = MemoryGate(memory)
    state["memory_sweeper"] = ChannelSweeper(memory)
    state["memory_sweeper"].start()


def _start_guards(runtime: Any) -> None:
    """ADR 0078: who may report, and what a report does. A file that would leave
    a guard without effect, or give one more than a report, refuses start-up."""
    state["guards"] = None
    config = guards_from_env(os.environ, state["operation_registry"])
    if config is None:
        runtime.composition["guards"] = {
            "status": "not_configured",
            "detail": f"set {GUARDS_ENV} to take reports from guards",
        }
        return
    core = getattr(runtime.engine, "engine", runtime.engine)
    grants = getattr(runtime.engine, "authorizer", None)
    approvals = getattr(core, "approvals", None)
    approvers: set[str] = set()
    for key in approvals.trust_bundle["keys"] if approvals is not None else ():
        approvers |= {key["key_id"], key["principal"], key["principal"].split("@")[0]}
    require_only_reports(
        config,
        runtime.apikeys.scopes_by_name(),
        {
            "an agent with a grant": getattr(grants, "agents", set)(),
            "in the approvers' trust bundle": approvers,
        },
    )
    location = _durable_location(runtime, "guards")
    if location is None:
        raise RuntimeError(
            f"{GUARDS_ENV} is set but the decision store has no durable location for "
            "findings"
        )
    state["guard_ledger"] = GuardLedger(location, signer=runtime.signer)
    state["guards"] = GuardGate(config, state["guard_ledger"])
    runtime.composition["guards"] = state["guards"].describe()


def _start_bills(runtime: Any) -> None:
    """ADR 0082: the bill book, and the one attempt that each bill may have. ADR 0085: the
    total book, what all parts of one thing have taken, and what each role has said."""
    state["bills"] = None
    registry: OperationRegistry | None = state["operation_registry"]
    book, totals = the_books(os.environ, registry)
    roles = the_roles(os.environ, registry)
    runtime.composition["bills"] = {
        "status": "not_configured",
        "detail": "no operation says which bill it pays: a bill that is asked for "
        "twice, by two routes or in two spellings, is paid twice",
    }
    runtime.composition["totals"] = {
        "status": "not_configured",
        "detail": "no operation says what it is a part of: agents that each pay a part of "
        "one order can pay more than the order",
    }
    runtime.composition["statements"] = {
        "status": "not_configured",
        "detail": "no operation waits for a role: a payment is allowed also when nobody has "
        "said that the goods came",
    }
    if registry is None or (book is None and totals is None):
        return
    names = " and ".join(
        name for name, one in ((BILLS_ENV, book), (TOTALS_ENV, totals)) if one
    )
    location = _durable_location(runtime, "bills")
    if location is None:
        raise RuntimeError(
            f"{names} is set but the decision store has no durable location for attempts"
        )
    try:
        trust = _pv_json.loads(Path(os.environ["PV_TRUST_BUNDLE"]).read_text())
        organisation = str(trust["organisation_id"])
    except (KeyError, TypeError, OSError, ValueError) as exc:
        raise RuntimeError(
            f"{names} needs PV_TRUST_BUNDLE, which names the organisation: "
            f"{type(exc).__name__}"
        ) from exc
    receivers = receivers_of(book, totals)
    require_keys_of_their_own(receivers, trust)
    for agents in (roles or {}).values():
        require_keys_of_their_own(agents, trust, who="roles")
    state["bills"] = BillGate(
        None if book is None else BillBook(book.asks, organisation),
        BillAttempts(location),
        receivers,
        None if totals is None else TotalBook(totals.asks, organisation),
        None
        if roles is None
        else Statements(
            StatementStore(location),
            roles,
            organisation,
            stopped=_stopped_agents,
            forgotten=_forgotten,
        ),
    )
    if roles is not None:
        runtime.composition["statements"] = {
            "status": "attached",
            "detail": "a payment waits until each role of its operation has signed how much "
            "may be paid, and all payments for that thing together stay within the smallest "
            "number",
            "roles": {role: sorted(agents) for role, agents in roles.items()},
            "operations": registry.stated,
            "same_total_without_waiting": registry.beside_statements(),
        }
    if book is not None:
        runtime.composition["bills"] = {
            "status": "attached",
            "detail": "one attempt for each bill over all routes; a bill whose permit was "
            "given stays taken until its receiver signs that nothing was done",
            "receivers": sorted(receivers),
            "operations": registry.billed,
            "wait_for_a_person": registry.without_bill,
        }
    if totals is not None:
        runtime.composition["totals"] = {
            "status": "attached",
            "detail": "all parts of one thing together are never more than the book says, "
            "over all agents and routes; a part whose permit was given counts until its "
            "receiver signs that nothing was done",
            "receivers": sorted(receivers),
            "operations": registry.totalled,
        }


def _forgotten(signed_at: float | _datetime) -> str | None:
    return forgotten(signed_at, state["store"])


def _stopped_agents() -> set[str]:
    """Folded, because a name in a settings file may be spelled in another way."""
    return {fold_agent_id(row[0]) for row in state["store"].suspended_agents()}


def _start_decoys(runtime: Any) -> None:
    """ADR 0068: decoys on the agent's path. A registry or key that does
    not load refuses start-up, as does an unsealed registry, a decoy key
    that is also a signing key, and a registry with nowhere durable to keep
    incidents and suspensions."""
    state["decoys"] = DecoyGate.from_env()
    state["decoy_ledger"] = None
    state["decoy_reports"] = {}
    if state["decoys"] is None:
        runtime.composition["decoys"] = {
            "status": "not_configured",
            "detail": f"set {DECOYS_FILE_ENV} and {DECOY_KEY_ENV} to plant decoys",
        }
        return
    decoy_ref = os.getenv(DECOY_KEY_ENV, "").strip()
    signing_refs = {
        os.getenv(name, "").strip()
        for name in ("PV_RECEIPT_SIGNING_KEY", "PV_EXECUTION_SIGNER_KEY")
    } - {""}
    public = set(getattr(runtime, "trusted_public_keys", ()) or ())
    receipt_public = getattr(runtime.signer, "public_key", None)
    if isinstance(receipt_public, str):
        public.add(receipt_public)
    signing_ids = {
        "sha256:" + hashlib.sha256(bytes.fromhex(k)).hexdigest() for k in public
    }
    if decoy_ref in signing_refs or state["decoys"].key.key_id in signing_ids:
        raise RuntimeError(
            f"{DECOY_KEY_ENV} must be a key of its own, not one the runtime signs "
            "or trusts: the registry's keys are derived from its signature"
        )
    location = _durable_location(runtime, "decoys")
    if location is None or not hasattr(runtime.store, "suspend"):
        raise RuntimeError(
            f"{DECOYS_FILE_ENV} is set but the decision store has no durable "
            "location for decoy incidents and suspensions"
        )
    state["decoy_ledger"] = DecoyLedger(location, signer=runtime.signer)
    runtime.composition["decoys"] = state["decoys"].describe()
    try:  # sightings stored before a restart and not checked yet
        _drain_sightings(state["decoys"], state["decoy_ledger"])
    except Exception as exc:  # noqa: BLE001 - start anyway; checked again later
        _log.error("stored sightings not checked at start-up: %s", type(exc).__name__)


def _attach_parties(runtime: Any) -> None:
    """ADR 0063, part 2: the quorum's require_distinct.party is measured from
    channel contact. A roster that needs it without channels refuses startup,
    rather than holding every quorum."""
    core = getattr(state.get("engine"), "engine", state.get("engine"))
    consensus = getattr(core, "consensus", None)
    if consensus is None or not getattr(consensus, "needs_parties", False):
        return
    gate: ChannelGate | None = state.get("channels")
    ledger: ChannelLedger | None = state.get("channel_ledger")
    if gate is None or ledger is None:
        raise RuntimeError(
            "PV_CONSENSUS_FILE requires distinct parties (require_distinct.party), "
            f"which are measured from channel contact: set {CHANNELS_ENV}"
        )

    def parties(agents: list[str]) -> dict[str, str]:
        window = gate.snapshot()[0].contact_window_seconds
        return ledger.parties(agents, since=_time.time() - window)

    consensus.use_parties(parties)
    runtime.composition["consensus"] = consensus.describe()


def _lineage_contact(ctx: LineageContext) -> None:
    """ADR 0063, part 2: a checker joined to the maker by channel contact is
    in the maker's party, not a second pair of eyes."""
    gate: ChannelGate | None = state.get("channels")
    ledger: ChannelLedger | None = state.get("channel_ledger")
    maker = ctx.maker_norm
    if gate is None or ledger is None or maker is None or maker == ctx.agent_norm:
        return
    window = gate.snapshot()[0].contact_window_seconds
    path = ledger.contact_path(maker, ctx.agent_norm, since=_time.time() - window)
    if path is not None:
        ctx.findings.append(
            LineageFinding(
                MAKER_CHECKER_IN_CONTACT,
                f"maker {maker} and checker {ctx.agent_norm} are one party: "
                f"{' - '.join(path)} wrote to each other through channels in "
                f"the last {window} s (ADR 0063)",
            )
        )


def _stop_channels() -> None:
    if state.get("channel_sweeper") is not None:
        state["channel_sweeper"].stop()
    if state.get("channel_ledger") is not None:
        state["channel_ledger"].close()
    if state.get("memory") is not None:
        state["memory_sweeper"].stop()
        state["memory"].ledger.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # One composition root for every transport (audit Commit set 3):
    # the HTTP API previously constructed scorer+UAAL only, leaving
    # grants/policy/consensus/economics/breaker in the repo but out of
    # the product. build_production_runtime is now the single place
    # the stack is assembled; the connector middleware consumes the
    # same runtime via runtime.middleware().
    runtime = build_production_runtime()
    _announce_composition(runtime.composition)
    if runtime.composition.get("authorization", {}).get("mode") == "open":
        print(
            "UNSAFE: authorization mode=open (PV_ALLOW_NO_AUTH). "
            "Capability default-deny is OFF.",
            file=sys.stderr,
        )
    state["runtime"] = runtime
    state["apikeys"] = runtime.apikeys

    _assert_auth_configured(runtime.apikeys.enabled)
    _assert_secure_authorize_material()
    state["authorization_window"] = _authorization_window()
    state["presenter_bundle"] = _presenter_bundle()
    _assert_presenters_match_trust_bundle(state["presenter_bundle"])
    state["operation_registry"] = _operation_registry()
    _assert_caps_and_money_agree(state["operation_registry"], runtime.breaker)
    runtime.composition["operation_registry"] = _operations_manifest(
        state["operation_registry"], _secure_profile_on()
    )
    state["permit_evidence"] = _permit_evidence(state["operation_registry"])
    runtime.composition["permit_evidence"] = _permit_evidence_manifest(
        state["permit_evidence"]
    )
    runtime.composition["presenter_binding"] = _presenter_manifest(
        state["presenter_bundle"]
    )
    state["request_bounds"] = _request_bounds()
    state["rate_limit"] = rate_limit_from_env(os.environ)
    state["store"] = runtime.store
    state["recorder"] = runtime.recorder
    state["engine"] = runtime.engine
    state["signer"] = runtime.signer
    state["cross_agent"] = runtime.cross_agent
    state["lineage_mode"] = lineage_mode()
    lineage_db = runtime.lineage_db or getattr(runtime.store, "path", None)
    state["lineage"] = (
        LineageLedger(lineage_db, signer=runtime.signer)
        if state["lineage_mode"] != "off" and lineage_db is not None
        else None
    )
    runtime.composition["lineage"] = lineage_manifest(
        state["lineage_mode"], state["lineage"] is not None
    )
    _start_channels(runtime)
    _start_decoys(runtime)
    _start_guards(runtime)
    _start_bills(runtime)
    _attach_to_votes()
    _start_checkpoint_exchange(runtime)
    # ADR 0041: one live ALLOW per business transaction. Malformed
    # configuration, or keys with nowhere durable to hold them, refuses to
    # start rather than silently reserving nothing.
    state["reservation_keys"] = reservation_keys_from_env(os.environ)
    state["reservations"] = None
    if state["reservation_keys"]:
        reservation_db = _durable_location(runtime, "decide_reservations")
        if reservation_db is None:
            raise RuntimeError(
                "PV_DECIDE_TRANSACTION_KEYS is set but the decision store has "
                "no durable location for reservations"
            )
        state["reservations"] = DecideReservations(reservation_db)
    runtime.composition["transaction_reservation"] = reservation_manifest(
        state["reservation_keys"], state["reservations"] is not None
    )
    # ADR 0042: cumulative pv-delegation/2 budgets, charged once per sealed
    # ALLOW under a verified chain. Only when delegation is attached.
    state["delegation_budgets"] = _delegation_budgets_for(runtime)
    # ADR 0045: facts checked against the system of record at decide.
    state["fact_sources"] = sources_from_env(os.environ)
    runtime.composition["fact_sources"] = sources_manifest(state["fact_sources"])
    # ADR 0043: per-key daily count and amount, claimed atomically at decide.
    state["decide_limit_config"] = limits_from_env(os.environ)
    money_limits = money_limits_from_env(os.environ, state["operation_registry"])
    state["decide_limits"] = _decide_limits_for(
        runtime, bool(state["decide_limit_config"] or money_limits)
    )
    if money_limits:
        state["money_limits"] = MoneyLimits(money_limits, state["decide_limits"])
        runtime.composition["money_limits"] = state["money_limits"].manifest()
    runtime.composition["decide_limits"] = limits_manifest(
        state["decide_limit_config"], bool(state["decide_limit_config"])
    )
    state["monitors"] = {}
    state["started_at"] = _datetime.now(UTC).isoformat()
    try:
        runtime.store.ping()
        set_ready(True)
    except Exception as exc:
        set_ready(False)
        raise RuntimeError(f"store not ready at startup: {exc}") from exc
    _log.info(
        f"runtime_ready auth_enabled={runtime.apikeys.enabled} "
        f"db={getattr(runtime.store, 'path', '')}",
    )
    state["checkpointer"] = _start_checkpointer(runtime)
    yield
    set_ready(False)
    if state.get("checkpointer") is not None:
        state["checkpointer"].stop()
    if state.get("lineage") is not None:
        state["lineage"].close()
    _stop_channels()
    for decide_ledger in (
        "reservations",
        "delegation_budgets",
        "decide_limits",
        "guard_ledger",
        "bills",
    ):
        if state.get(decide_ledger) is not None:
            state[decide_ledger].close()
    state["store"].close()
    state.clear()


app = FastAPI(
    title="PrivateVault Agent DNA",
    version=__version__,
    lifespan=lifespan,
)


# PostgreSQL unreachable (an outage, a broken pool, a connection killed by the
# server) is an expected condition, not a crash. Unhandled, it fell through to
# uvicorn's last-resort 500, which closes the connection; under load that close
# raced the client's next request on the same keep-alive connection and
# surfaced as "connection reset by peer" instead of an answer
# (tests/multi_instance/test_two_processes.py::test_database_outage_fails_closed_and_recovers).
# Answer 503 instead: nothing was decided, try again. SQLite errors are not
# mapped here; they are more often bugs and should stay loud.
STORE_UNAVAILABLE = "STORE_UNAVAILABLE"
try:  # PostgreSQL support is optional
    import psycopg as _psycopg
    from psycopg_pool import PoolTimeout as _PoolTimeout

    _STORE_DOWN: tuple[type[Exception], ...] = (
        _psycopg.OperationalError,
        _PoolTimeout,
    )
except ImportError:  # pragma: no cover - installs without PostgreSQL
    _STORE_DOWN = ()


async def _store_unavailable(_request: Any, exc: Exception) -> JSONResponse:
    _log.warning("store_unavailable %s: %s", type(exc).__name__, str(exc)[:200])
    return JSONResponse(
        status_code=503,
        content={
            "detail": "the decision store is unavailable; nothing was decided",
            "reason_code": STORE_UNAVAILABLE,
        },
        headers={"Retry-After": "2"},
    )


for _store_error in _STORE_DOWN:
    app.add_exception_handler(_store_error, _store_unavailable)
# Outermost: oversize or over-nested bodies never reach routing, auth, or
# the JSON parser. Limits are read from state once the lifespan validated them.
app.add_middleware(RequestBoundsMiddleware, bounds=lambda: state.get("request_bounds"))
# Outermost: an over-rate credential is refused before body parsing.
app.add_middleware(
    RateLimitMiddleware,
    limit=lambda: state.get("rate_limit"),
    identify=lambda key: (
        state["apikeys"].verify(key)
        if getattr(state.get("apikeys"), "enabled", False)
        else None
    ),
)


_MONITOR_EVENTS = 256


def _monitor_for(agent_id: str) -> RuntimeMonitor:
    """Per-agent monitor without an attached recorder.

    Recording happens after CABI escalate so the sealed DecisionRecord
    matches the final verdict (same convention as ConnectorMiddleware).
    """
    monitors = state["monitors"]
    if agent_id not in monitors:
        baselines = state["runtime"].agent_baselines
        monitors[agent_id] = RuntimeMonitor(
            state["engine"],
            recorder=None,
            # PostgreSQL: one baseline per agent across every instance.
            state=baselines.for_agent(agent_id) if baselines is not None else None,
            # Decisions are recorded in the store; this history is only for
            # metrics and must not grow with every request.
            max_events=_MONITOR_EVENTS,
        )
    return monitors[agent_id]


# ---------- request models -------------------------------------------------


class LineageRef(BaseModel):
    """ADR 0021: link this decide to decisions the server already sealed.

    Never a caller-chosen flow id: only references to recorded decisions,
    which the server resolves from its own lineage rows.
    """

    model_config = ConfigDict(extra="forbid")
    parent_record_hash: str | None = Field(
        default=None, pattern=r"^(sha256:)?[0-9a-f]{64}$"
    )
    approves: str | None = Field(default=None, pattern=r"^(sha256:)?[0-9a-f]{64}$")


class DecideRequest(BaseModel):
    agent_id: str = Field(min_length=1)
    capability: str = Field(min_length=1)
    timestamp: float
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = None
    # Convenience alias; also accepted via context.execution_id
    execution_id: str | None = None
    # Supply both for a mintable DRP 0.2 record. Omit both for an
    # audit-only DRP 0.1 record, which cannot mint a permit. Digests are
    # derived server-side; callers must not supply action_digest or
    # dispatch_context_digest.
    execution_action: dict[str, Any] | None = None
    dispatch_context: dict[str, Any] | None = None
    # ADR 0020: a signed human approval for exactly this execution action
    # (approval_v01 request, artifact, approver_authority_receipt). Only
    # meaningful on a mintable decide; refused outright when no approver
    # trust bundle is pinned.
    approval: dict[str, Any] | None = None
    # Optional first-request wire binding. When supplied with a mintable
    # decide, these must equal the named serialization of
    # execution_action.parameters — otherwise decide refuses rather than
    # sealing an inconsistent pair.
    expected_wire_bytes_digest: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$"
    )
    expected_wire_bytes_length: int | None = Field(default=None, ge=0)
    # ADR 0021 server-derived lineage (PV_LINEAGE=shadow|enforce).
    lineage: LineageRef | None = None


class OutcomeRequest(BaseModel):
    decision_id: str = Field(min_length=1)
    status: str = Field(pattern="^(ok|error|refused|indeterminate)$")
    detail: str = ""
    response_digest: str = Field(default="", pattern=r"^$|^sha256:[0-9a-f]{64}$")
    # status=ok requires dispatched=true. False or omitted fails closed.
    dispatched: bool | None = None


# ---------- enforcement surface ---------------------------------------------


def _enforce_identity(principal: Principal, agent_id: str) -> None:
    """Require the authenticated credential to own the requested agent."""
    if not principal.owns(agent_id):
        raise HTTPException(
            status_code=403,
            detail=f"authenticated identity {principal.agent_id!r} cannot act as "
            f"agent {agent_id!r}",
        )


def _graph() -> DecisionGraph:
    """The decision graph to read from.

    A multi-writer recorder (PostgreSQL, or PV_MULTI_WRITER=1) does not keep
    its in-memory graph current: other processes write to the store, and the
    store is authoritative. Reading the in-memory graph there would answer
    from a startup snapshot (an outcome for a newer decision would 404, and
    /v1/verify would check nothing new), so read the store instead.
    """
    recorder = state["recorder"]
    if recorder.multi_writer_safe and recorder.store is not None:
        return cast(DecisionGraph, recorder.store.load_graph())
    return cast(DecisionGraph, recorder.graph)


def _indexed_store() -> Any:
    """The store, when it answers reads with indexed SQL (ADR 0029). Both
    ledgers do; the in-memory graph is the fallback only without one."""
    store = getattr(state.get("recorder"), "store", None)
    return store if hasattr(store, "decision_rows") else None


def _ledger_refusal(exc: LedgerIntegrityError) -> NoReturn:
    _log.error("ledger read refused: %s", exc)
    raise HTTPException(
        status_code=500, detail="a stored record failed verification"
    ) from None


def _decision_lineage(decision_id: str, limit: int) -> Page:
    """One page of the path ending at ``decision_id``, root-most first, in
    one recursive query bounded by ``limit``. KeyError if unknown."""
    store = _indexed_store()
    if store is None:
        path = _graph().lineage(decision_id)
        if len(path) > limit:
            return Page(path[-limit:], path[-limit - 1].decision_id)
        return Page(path, None)
    try:
        return lineage_page_from_rows(
            store.decision_lineage_rows(decision_id, limit), decision_id, limit
        )
    except LedgerIntegrityError as exc:
        _ledger_refusal(exc)


def _owned_decision(principal: Principal, decision_id: str):
    """Resolve a decision while preventing cross-agent disclosure."""
    store = _indexed_store()
    try:
        if store is not None:
            stored = store.get_decision(decision_id)
            if stored is None:
                raise KeyError(decision_id)
            record = decision_from_dict(stored)
        else:
            record = _graph().get(decision_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown decision_id") from None
    except LedgerIntegrityError as exc:
        _ledger_refusal(exc)
    if not principal.owns(record.agent_id):
        raise HTTPException(status_code=404, detail="unknown decision_id")
    return record


def _decision_page(
    *,
    agent_id: str | None,
    verdict: str | None,
    divergent: bool,
    limit: int | None,
    cursor: str | None,
) -> Page:
    """One page of decisions, oldest first. Indexed SQL on the store; the
    in-memory graph (no store) pages by position."""
    try:
        size = clamp_limit(limit)
        after = decode_cursor(cursor)
    except CursorError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    store = _indexed_store()
    if store is not None:
        try:
            return page_from_rows(
                store.decision_rows(
                    agent_id=agent_id,
                    verdict=verdict,
                    divergent=divergent,
                    after_seq=after,
                    limit=size,
                ),
                size,
            )
        except LedgerIntegrityError as exc:
            _ledger_refusal(exc)
    g = _graph()
    if divergent:
        rows = g.find_divergent()
    elif verdict == "block":
        rows = g.find_blocked()
    else:
        rows = g.find_by_agent(agent_id) if agent_id is not None else []
    if agent_id is not None:
        rows = [r for r in rows if r.agent_id == agent_id]
    shown = rows[after : after + size]
    more = after + size < len(rows)
    return Page(shown, str(after + size) if more else None)


def _validate_decide_wire_inputs(req: DecideRequest) -> None:
    has_digest = req.expected_wire_bytes_digest is not None
    has_length = req.expected_wire_bytes_length is not None
    if has_digest != has_length:
        raise HTTPException(
            422,
            "expected_wire_bytes_digest and expected_wire_bytes_length must both be provided or both omitted",
        )
    if has_digest and (req.execution_action is None or req.dispatch_context is None):
        raise HTTPException(
            422, "wire binding requires execution_action and dispatch_context"
        )


def _validate_decide_wire_body(
    req: DecideRequest,
    execution_action: dict[str, Any],
    dispatch_context: dict[str, Any],
) -> None:
    from agent_dna.authority_v01 import AuthorityFormatError
    from agent_dna.wire_serialization_v01 import wire_bytes_digest_from_action

    try:
        derived_digest, derived_length, _ = wire_bytes_digest_from_action(
            execution_action,
            serialization=dispatch_context["serialization"],
        )
    except (AuthorityFormatError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if req.expected_wire_bytes_digest is not None:
        if req.expected_wire_bytes_digest != derived_digest:
            raise HTTPException(
                status_code=422,
                detail=(
                    "expected_wire_bytes_digest does not match the named "
                    "serialization of execution_action.parameters"
                ),
            )
        if req.expected_wire_bytes_length != derived_length:
            raise HTTPException(
                status_code=422,
                detail=(
                    "expected_wire_bytes_length does not match the named "
                    "serialization of execution_action.parameters"
                ),
            )


def _strict_json(value: Any) -> str:
    try:
        return _pv_json.dumps(value, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return f"<unserializable {id(value)}>"  # never equal to anything


def _validate_decide_binding(
    req: DecideRequest,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Derive-only binding inputs for DRP 0.2. Refuse caller digests.

    Both absent -> DRP 0.1: the decision is recorded and sealed, but the
    record is audit-only and cannot mint a permit. Exactly one present ->
    422: partial binding is refused, matching DecisionRecorder.record.
    """
    from agent_dna.action_v01 import validate_execution_action
    from agent_dna.authority_v01 import AuthorityFormatError
    from agent_dna.dispatch_context_v01 import validate_dispatch_context

    has_action = req.execution_action is not None
    has_dispatch = req.dispatch_context is not None
    _validate_decide_wire_inputs(req)
    if not has_action and not has_dispatch:
        return None, None
    if has_action ^ has_dispatch:
        raise HTTPException(
            status_code=422,
            detail=(
                "execution_action and dispatch_context must both be provided "
                "for a mintable decision, or both omitted for audit-only"
            ),
        )

    raw_action = req.execution_action or {}
    raw_dispatch = req.dispatch_context or {}
    if "action_digest" in raw_action or "dispatch_context_digest" in raw_dispatch:
        raise HTTPException(
            status_code=422,
            detail=(
                "caller-authored digests are refused; provide execution_action "
                "and dispatch_context fields only"
            ),
        )
    try:
        execution_action = dict(validate_execution_action(raw_action))
        dispatch_context = validate_dispatch_context(raw_dispatch)
    except (AuthorityFormatError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if execution_action["action"] != req.capability:
        raise HTTPException(
            status_code=422,
            detail="execution_action.action must match capability",
        )
    if execution_action["subject_key_id"] != req.agent_id:
        raise HTTPException(
            status_code=422,
            detail="execution_action.subject_key_id must match agent_id",
        )
    # Parameters / arguments must agree so arguments_digest matches EA action.
    # Compared as canonical JSON, not with ==: Python holds 1 == True and
    # 1 == 1.0, so a request could state one value in ``arguments`` (which
    # policy and any signed proof cover) and another in the parameters the
    # permit binds.
    if _strict_json(execution_action["parameters"]) != _strict_json(
        req.arguments or {}
    ):
        raise HTTPException(
            status_code=422,
            detail="execution_action.parameters must match arguments",
        )

    _validate_decide_wire_body(req, execution_action, dispatch_context)

    return execution_action, dispatch_context


def _approval_context_for(
    req: DecideRequest,
    principal: Principal,
    execution_action: dict[str, Any] | None,
) -> ApprovalContext | None:
    """ADR 0020: refuse an approval block outright when it cannot be judged.

    No approver bundle pinned, or an audit-only decide: 422 before any
    decision is made, so a misconfigured deployment never records an
    approval it did not verify.
    """
    if req.approval is None:
        return None
    engine = state.get("engine")
    core = getattr(engine, "engine", engine)
    if getattr(core, "approvals", None) is None:
        raise HTTPException(
            status_code=422,
            detail={
                "reason_code": APPROVAL_NOT_CONFIGURED,
                "detail": "approval presented but no approver trust bundle is "
                "pinned (PV_APPROVER_TRUST_BUNDLE)",
            },
        )
    if execution_action is None:
        raise HTTPException(
            status_code=422,
            detail={
                "reason_code": APPROVAL_REQUIRES_BOUND_DECISION,
                "detail": "an approval requires a mintable decide "
                "(execution_action and dispatch_context)",
            },
        )
    from agent_dna.action_v01 import execution_action_digest

    identities = {
        req.agent_id,
        principal.agent_id or "",
        principal.credential_fingerprint,
    }
    return ApprovalContext(
        expected_action_digest=execution_action_digest(execution_action),
        requester_identities=frozenset(i for i in identities if i),
    )


def _decide_or_block_undeclared(
    req: DecideRequest,
    monitor: RuntimeMonitor,
    action: AgentAction,
    evidence: dict[str, Any],
    approval_context: ApprovalContext | None,
    execution_action: dict[str, Any] | None,
    dispatch_context: dict[str, Any] | None,
    shares: list[Share],
) -> tuple[DecisionResult, Look | None]:
    """ADR 0025: a bound request its capability does not declare is a sealed
    BLOCK, decided before the engine runs, so it spends no grant budget and
    consumes no approval. So is one whose money cannot be read (ADR 0077), or
    that a guard's finding stops (ADR 0078). The credential audience is checked
    again at mint."""
    registry: OperationRegistry | None = state.get("operation_registry")
    asked = Request(req.agent_id)
    if (
        registry is not None
        and execution_action is not None
        and dispatch_context is not None
    ):
        match = registry.check(req.capability, execution_action, dispatch_context)
        if not match.ok:
            return operation_block(req.capability, req.agent_id, match), None
        # ADR 0077: read once, here; every control uses this reading.
        if match.moves is False:
            evidence["bound"]["money"] = False
        elif match.moves is not None:
            try:
                read = match.moves.read(
                    execution_action["parameters"], str(match.operation_id)
                )
            except MoneyUnreadableError as exc:
                unreadable = OperationMatch(False, MONEY_UNREADABLE, str(exc))
                return operation_block(req.capability, req.agent_id, unreadable), None
            evidence["bound"]["money"] = read.sealed()
        try:
            _read_bill(
                match,
                execution_action["parameters"],
                req.agent_id,
                evidence["bound"],
                shares,
            )
        except BillRefusedError as exc:
            return replace(_early_block(req, str(exc)), triggered_by=_by(exc)), None
        try:
            asked = request_of(req.agent_id, match, execution_action["parameters"])
        except MoneyUnreadableError as exc:
            unreadable = OperationMatch(False, NAMES_UNREADABLE, str(exc))
            return operation_block(req.capability, req.agent_id, unreadable), None
    if req.capability == CHANNEL_READ:  # its text comes to the agent
        asked = replace(asked, text=False)
    look = _guards_look(asked, count=True)
    if look is not None and look.stops:
        return _guard_stop(req, look), look
    result = monitor.process(
        action,
        evidence=evidence or None,
        approval=req.approval,
        approval_context=_covering(approval_context, look),
    )
    return result, look


def _by(refusal: BillRefusedError) -> str:
    if isinstance(refusal, StatementRefusedError):
        return TRIGGERED_BY_STATEMENT
    if isinstance(refusal, TotalRefusedError):
        return TRIGGERED_BY_TOTAL
    return TRIGGERED_BY_BILL


def _read_bill(
    match: OperationMatch,
    parameters: Any,
    payer: str,
    bound: dict[str, Any],
    shares: list[Share],
) -> None:
    """ADR 0082, 0085: what the books say that this request pays, what it is a part of, and
    what the roles have said about that.
    ``bound`` keeps them also when somebody else has it, so that the reply can say who.
    ``shares`` gets what it wants of the total."""
    gate: BillGate | None = state.get("bills")
    if gate is not None:
        bill = gate.check(match, parameters) or None
        if bill is not None:
            bound["bill"] = bill
        look = gate.check_total(match, parameters, bill)
        if look is not None:
            bound["total"] = look[0]
        said, look = gate.check_statements(match, parameters, payer, bill, look)
        if said:
            bound["statements"] = said
        if look is not None:
            shares.append(look[1])
        if (claim := claim_of(bound)) is not None:
            gate.require_free(claim, *(look or ()))
    if match.bill is False:
        bound["bill"] = False


def _hold_without_bill(
    result: DecisionResult,
    evidence: dict[str, Any],
    req: DecideRequest,
    approval_context: ApprovalContext | None,
) -> DecisionResult:
    """ADR 0082, rule 5: nothing tells one salary from the same one again, so a person
    decides on each. After the guards, whose findings the approval has to name."""
    bound = evidence.get("bound") or {}
    if result.decision is Decision.BLOCK or bound.get("bill") is not False:
        return result
    return _hold(
        TRIGGERED_BY_BILL,
        result,
        req,
        approval_context,
        f"{NO_BILL}: this payment has no bill, so a person decides on each one",
    )


def _take_bill(
    result: DecisionResult,
    evidence: dict[str, Any],
    holder: str,
    uses: list[Releasable],
    shares: list[Share],
) -> tuple[DecisionResult, Taken | None]:
    """ADR 0082, rule 3: an ALLOW takes the bill, over all routes and servers. ADR 0085,
    rule 4: and its share of what it is a part of."""
    gate: BillGate | None = state.get("bills")
    bound = evidence.get("bound") or {}
    claim = claim_of(bound)
    if gate is None or claim is None or result.decision is not Decision.ALLOW:
        return result, None
    try:
        taken = gate.take(
            claim,
            holder=holder,
            seconds=_seconds_a_permit_can_follow(),
            total=bound.get("total"),
            share=shares[0] if shares else None,
        )
    except BillRefusedError as exc:
        blocked = _escalated(
            _by(exc), result, Decision.BLOCK, str(exc), Severity.CRITICAL
        )
        return blocked, None
    uses.append(taken)
    return result, taken


def _bill_shown(bill: dict[str, Any], result: DecisionResult) -> dict[str, Any]:
    """For the caller: the digest its permit has to name, or who has the bill (or the
    part)."""
    refused = result.triggered_by == TRIGGERED_BY_BILL
    first = state["bills"].first_attempt(bill) if refused else None
    return {**bill, **({"first_attempt": first} if first is not None else {})}


def _guards_look(request: Request, **how: Any) -> Look | None:
    """ADR 0078: what guards reported about this request, and what those say that
    are asked. The server does it; an agent cannot leave a finding out. A store that
    does not answer fails the request, as everywhere on this path."""
    gate: GuardGate | None = state.get("guards")
    return None if gate is None else gate.look(request, now=_time.time(), **how)


def _covering(
    approval_context: ApprovalContext | None, look: Look | None
) -> ApprovalContext | None:
    """ADR 0078, rule 4: an approval has to be signed for the findings that hold
    the request. One signed before them is refused, and not used up."""
    if approval_context is None or look is None:
        return approval_context
    return replace(approval_context, findings_digest=look.digest)


def _guard_stop(req: DecideRequest, look: Look) -> DecisionResult:
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by=TRIGGERED_BY_GUARD,
        reason=in_words(look.stops),
        capability=req.capability,
        agent_id=req.agent_id,
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )


def _apply_guards(
    result: DecisionResult,
    look: Look | None,
    req: DecideRequest,
    approval_context: ApprovalContext | None,
) -> DecisionResult:
    """ADR 0078: after the engine, and only ever stricter."""
    if look is None or not look.holds or result.decision is Decision.BLOCK:
        return result
    return _hold(
        TRIGGERED_BY_GUARD,
        result,
        req,
        _covering(approval_context, look),
        in_words(look.holds),
    )


# ADR 0068: what an agent is told is the same whatever stopped it, so a
# reply never says that a value was planted. The incident log says why.
SUSPENDED_REASON = "AGENT_SUSPENDED: {agent} is suspended"
NOT_PERMITTED_REASON = "AUTHORIZATION_DENIED: not permitted"
TOO_LARGE_REASON = "AUTHORIZATION_DENIED: the request is too large to check"


@dataclass
class _Tripped:
    """A decoy touched in this decide, to be recorded once it is sealed."""

    verdict: TripVerdict
    incident_id: str | None


def _early_block(req: DecideRequest, reason: str) -> DecisionResult:
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by="authorization",
        reason=reason,
        capability=req.capability,
        agent_id=req.agent_id,
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )


def _suspended(req: DecideRequest) -> DecisionResult:
    return _early_block(req, SUSPENDED_REASON.format(agent=req.agent_id))


def _now_stamp() -> str:
    """UTC to the microsecond, for a decoy incident's suspension."""
    return _datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _scanned(req: DecideRequest) -> tuple[Any, ...]:
    """Everything an agent supplies besides its identity, capability and
    timestamp, each part read once. A decide that can mint a permit repeats
    its arguments as ``execution_action.parameters``, which must equal them
    (checked before the tripwire runs): they are read there, in place, and
    not a second time, so the same document meets the same scan budget
    whether or not the decide can mint a permit."""
    rest = req.model_dump(exclude={"agent_id", "capability", "timestamp", "arguments"})
    action = rest.get("execution_action")
    if isinstance(action, dict) and _strict_json(
        action.get("parameters")
    ) == _strict_json(req.arguments or {}):
        return (rest,)
    return (req.arguments, rest)


def _trip_incident(
    req: DecideRequest, principal: Principal, hits: tuple[Hit, ...], note: str = ""
) -> tuple[DecisionResult, _Tripped]:
    """Suspend the agent and record the incident's first event, before
    anything is sealed, so a decide that dies half-way still leaves the agent
    suspended. The suspension is what must not fail: an incident or event
    that cannot be written is logged, and the refusal stands. The event
    says when the suspension had been written: a time taken once the write
    has returned, so a slow write shows as slow."""
    ledger: DecoyLedger = state["decoy_ledger"]
    links = [f"place:{h.decoy.store}/{h.decoy.placement}" for h in hits]
    links += [f"agent:{req.agent_id}", f"credential:{principal.credential_fingerprint}"]
    execution_id = req.execution_id or (req.context or {}).get("execution_id")
    if isinstance(execution_id, str) and execution_id:
        links.append(f"execution:{execution_id}")
    incident: str | None = None
    try:
        incident = ledger.open_incident(links)
    except Exception as exc:  # noqa: BLE001 - the suspension below still runs
        _log.error("decoy incident not opened: %s", type(exc).__name__)
    # The reason is neutral: a permit refusal or a receiver may show it.
    state["store"].suspend(
        "agent",
        req.agent_id,
        reason=f"security incident {incident or 'unrecorded'}",
        suspended_by="tripwire",
        suspended_at=_now_stamp(),
    )
    written = _now_stamp()
    try:
        # And its group, if that stops together (ADR 0085).
        state["runtime"].breaker.stop(
            req.agent_id,
            reason=f"security incident {incident or 'unrecorded'}",
            by="tripwire",
        )
    except Exception as exc:  # noqa: BLE001 - this agent is suspended already
        _log.error("the group of a stopped agent: %s", type(exc).__name__)
    if incident is not None:
        try:
            ledger.append(
                "decide",
                {
                    "incident_id": incident,
                    "source": "decide",
                    "agent_id": req.agent_id,
                    "credential": principal.credential_fingerprint,
                    "capability": req.capability,
                    "hits": [hit.to_dict() for hit in hits],
                    "actions": ["blocked", "agent suspended"],
                    "suspension_written_at": written,
                    **({"note": note} if note else {}),
                },
            )
        except Exception as exc:  # noqa: BLE001 - logged; the refusal stands
            _log.error("decoy event not recorded: %s", type(exc).__name__)
    return _suspended(req), _Tripped(TripVerdict(INCIDENT, hits), incident)


def _quiet_stop(
    req: DecideRequest, principal: Principal, verdict: TripVerdict
) -> tuple[DecisionResult, _Tripped]:
    """A quiet rule's batch work met a decoy: refused like any other action,
    without an incident, until the rule's hourly cap is passed."""
    assert verdict.quiet is not None
    ledger: DecoyLedger = state["decoy_ledger"]
    try:
        stops = ledger.note_quiet(req.agent_id)
    except Exception as exc:  # noqa: BLE001 - still stopped, like any other
        _log.error("quiet stop not counted: %s", type(exc).__name__)
        stops = 0
    if stops > verdict.quiet.max_per_hour:
        return _trip_incident(
            req, principal, verdict.hits, note="quiet stops over the hourly cap"
        )
    return _early_block(req, NOT_PERMITTED_REASON), _Tripped(verdict, None)


def _suspended_or_tripped(
    req: DecideRequest, principal: Principal
) -> tuple[DecisionResult | None, _Tripped | None]:
    """ADR 0068, before the engine: a suspended agent gets nothing, and a
    decide carrying a decoy is refused before the engine spends a grant or
    consumes an approval.

    What the agent sees never depends on whether a value was planted: a
    fault while looking for decoys (or a request too large to look through)
    is a plain refusal whatever the request holds, and a fault once a decoy
    is found is an incident like any other."""
    store = state.get("store")
    suspension_of = getattr(store, "suspension_of", None)
    if suspension_of is not None and suspension_of("agent", req.agent_id) is not None:
        return _suspended(req), None
    gate: DecoyGate | None = state.get("decoys")
    if gate is None or store is None:
        return None, None
    registry = gate.registry
    try:
        decoys = registry.find(_scanned(req))
    except ScanTooLargeError as exc:
        _log.warning("decide from %s refused: %s", req.agent_id, exc)
        return _early_block(req, TOO_LARGE_REASON), None
    except Exception as exc:  # noqa: BLE001 - refused, whatever it held
        _log.error("decoy lookup failed: %s", type(exc).__name__)
        return _early_block(req, NOT_PERMITTED_REASON), None
    if not decoys:
        return None, None
    try:
        verdict = registry.judge(req.agent_id, req.capability, req.arguments, decoys)
    except Exception as exc:  # noqa: BLE001 - a decoy was carried: incident
        _log.error("decoy check failed: %s", type(exc).__name__)
        hits = tuple(Hit(decoy, False, False) for decoy in decoys)
        return _trip_incident(req, principal, hits, note="the decoy check failed")
    if verdict.action == SKIP:
        return _quiet_stop(req, principal, verdict)
    if verdict.action != INCIDENT:
        return None, None
    return _trip_incident(req, principal, verdict.hits)


def _record_trip(
    tripped: _Tripped, req: DecideRequest, principal: Principal, record: Any
) -> None:
    """After the seal: the event that names the sealed record. The refusal,
    the suspension and the incident's first event already stand."""
    body: dict[str, Any]
    if tripped.verdict.action == INCIDENT:
        if tripped.incident_id is None:
            return  # the incident could not be opened; already logged
        kind, body = "sealed", {"incident_id": tripped.incident_id}
    else:
        kind = "skip"
        body = {
            "agent_id": req.agent_id,
            "credential": principal.credential_fingerprint,
            "capability": req.capability,
            "hits": [hit.to_dict() for hit in tripped.verdict.hits],
        }
    body.update(record_hash=record.record_hash, decision_id=record.decision_id)
    try:
        state["decoy_ledger"].append(kind, body)
    except Exception as exc:  # noqa: BLE001 - logged; the verdict stands
        _log.error("decoy event not recorded: %s", type(exc).__name__)


def _suspended_since(result: DecisionResult, req: DecideRequest) -> DecisionResult:
    """ADR 0068, 0085: an ALLOW for an agent suspended while it was being decided
    (another decide of it or of its group tripped) is refused before it is sealed."""
    if result.decision is not Decision.ALLOW:
        return result
    suspension_of = getattr(state.get("store"), "suspension_of", None)
    if suspension_of is None or suspension_of("agent", req.agent_id) is None:
        return result
    return _suspended(req)


def _decided_permit_evidence(
    result: DecisionResult, said: list[dict[str, Any]] | None
) -> dict[str, str]:
    """ADR 0026: the references a permit for this decision will cite, fixed
    now from this server's configuration, the grant the engine used, and what
    other roles have ``said`` (ADR 0085)."""
    evidence = state.get("permit_evidence")
    if evidence is None:
        evidence = state["permit_evidence"] = _permit_evidence(
            state.get("operation_registry")
        )
    grant_id = getattr(result, "grant_id", None)
    grant: dict[str, Any] | None = None
    if isinstance(grant_id, str) and grant_id:
        authorizer = getattr(state.get("engine"), "authorizer", None)
        snapshot = getattr(authorizer, "snapshot_of", None)
        try:
            grant = snapshot(grant_id) if snapshot is not None else None
        except KeyError:
            grant = None
        if grant is None:
            grant = {"grant_id": grant_id}
    return decided_evidence(
        policy_bundle=evidence["policy_bundle_digest"],
        grant=grant,
        obligations=obligations_digest(said) if said else NONE_DIGEST,
    )


def _attach_envelope(content: dict[str, Any], record_hash: str) -> None:
    """ADR 0035: the signature over this record, so a client holding the
    server's public key can tell a real answer from a forged one."""
    envelope = state["recorder"].envelopes.get(record_hash)
    if envelope is not None:
        content["envelope"] = envelope


def _durable_location(runtime: Any, label: str) -> Any:
    """Where a decide-time ledger lives: the shared PostgreSQL database when
    there is one, else the decision store's SQLite file."""
    pg_lineage = runtime.lineage_db
    if isinstance(pg_lineage, PgCompatConnection):
        return PgCompatConnection(pg_lineage.pool, label)
    return getattr(runtime.store, "path", None)


def _delegation_budgets_for(runtime: Any) -> DelegationBudgets | None:
    if getattr(runtime.engine, "delegation", None) is None:
        return None
    location = _durable_location(runtime, "delegation_budgets")
    if location is None:
        raise RuntimeError(
            "PV_DELEGATION_FILE is set but the decision store has no durable "
            "location for delegation budgets"
        )
    return DelegationBudgets(location)


def _decide_limits_for(runtime: Any, wanted: bool) -> DecideLimits | None:
    if not wanted:
        return None
    location = _durable_location(runtime, "decide_limits")
    if location is None:
        raise RuntimeError(
            "PV_DECIDE_LIMITS or PV_MONEY_LIMITS is set but the decision store has no "
            "durable location for the counters"
        )
    return DecideLimits(location)


def _claim_money_limits(
    result: DecisionResult,
    req: DecideRequest,
    evidence: dict[str, Any],
    uses: list[Releasable],
) -> DecisionResult:
    """ADR 0077, rule 5: count an ALLOW against the limits over all operations that
    move money. ``uses`` is what a refused decide gives back."""
    limits: MoneyLimits | None = state.get("money_limits")
    if limits is None or result.decision is not Decision.ALLOW:
        return result
    outcome = limits.claim(
        evidence,
        req.agent_id,
        approved=result.triggered_by == TRIGGERED_BY_APPROVAL,
        now=_datetime.now(UTC),
    )
    if isinstance(outcome, str):
        return _limit_block(result, outcome)
    uses.extend(outcome)
    return result


def _claim_decide_limit(
    result: DecisionResult,
    execution_action: dict[str, Any] | None,
    dispatch_context: dict[str, Any] | None,
) -> tuple[DecisionResult, LimitClaim | None]:
    """ADR 0043: count a mintable ALLOW against its key's daily limits. An
    ALLOW granted by a human approval is not held to the amount limit."""
    ledger: DecideLimits | None = state.get("decide_limits")
    if (
        ledger is None
        or result.decision is not Decision.ALLOW
        or execution_action is None
        or dispatch_context is None
    ):
        return result, None
    limit = (state.get("decide_limit_config") or {}).get(
        str(dispatch_context.get("operation", ""))
    )
    if limit is None:
        return result, None
    subject = subject_for(limit, execution_action, _datetime.now(UTC))
    if isinstance(subject, str):
        return _limit_block(result, f"DECIDE_LIMIT_INPUT_MISSING: {subject}"), None
    outcome = ledger.claim(
        subject, approved=result.triggered_by == TRIGGERED_BY_APPROVAL
    )
    if isinstance(outcome, LimitRefusal):
        return _limit_block(result, f"{outcome.code}: {outcome.detail}"), None
    return result, outcome


def _verify_facts(
    result: DecisionResult,
    req: DecideRequest,
    dispatch_context: dict[str, Any] | None,
) -> DecisionResult:
    """ADR 0045: a decide that would ALLOW or hold for approval is refused when
    a declared fact differs from the system of record, or it cannot be read."""
    if result.decision not in (Decision.ALLOW, Decision.REQUIRE_APPROVAL):
        return result
    source = (state.get("fact_sources") or {}).get(
        str((dispatch_context or {}).get("operation", ""))
    )
    if source is None:
        return result
    finding = check_facts(source, req.arguments or {})
    if finding is None:
        return result
    blocked = _delegation_budget_block(result, f"{finding.code}: {finding.detail}")
    blocked.triggered_by = TRIGGERED_BY_FACTS
    return blocked


def _limit_block(result: DecisionResult, reason: str) -> DecisionResult:
    blocked = _delegation_budget_block(result, reason)
    blocked.triggered_by = TRIGGERED_BY_LIMIT
    return blocked


def _delegation_budget_block(result: DecisionResult, reason: str) -> DecisionResult:
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by="delegation_budget",
        reason=reason,
        capability=result.capability,
        agent_id=result.agent_id,
        drift_score=result.drift_score,
        severity=Severity.CRITICAL,
        advisory_reasons=list(result.advisory_reasons),
        evidence=result.evidence,
        grant_id=result.grant_id,
    )


def _charge_delegation_budget(
    result: DecisionResult, req: DecideRequest
) -> tuple[DecisionResult, Charge | None]:
    """ADR 0042: an ALLOW made under a verified chain is charged to every
    budgeted link of that chain, all or nothing. The engine sets
    ``delegation_seal`` only when it verified the chain in this request."""
    ledger: DelegationBudgets | None = state.get("delegation_budgets")
    if (
        ledger is None
        or result.decision is not Decision.ALLOW
        or not getattr(result, "delegation_seal", None)
    ):
        return result, None
    chain = ((req.evidence or {}).get("delegation") or {}).get("chain")
    if not isinstance(chain, list):
        return result, None
    budgets = chain_budgets(chain)
    if not budgets:
        return result, None
    try:
        amount = float(coerce_amount((req.arguments or {}).get("amount")))
    except (InvalidAmountError, TypeError, ValueError):
        amount = -1.0
    if not amount >= 0:
        return (
            _delegation_budget_block(
                result,
                "delegation_budget_amount_required: the chain carries a budget "
                "and the action states no valid amount",
            ),
            None,
        )
    outcome = ledger.charge(budgets, amount)
    if isinstance(outcome, Exhausted):
        positions = {delegation_link_hash(link): i for i, link in enumerate(chain)}
        return (
            _delegation_budget_block(
                result, outcome.reason(positions.get(outcome.link_hash))
            ),
            None,
        )
    return result, outcome


def _seconds_a_permit_can_follow() -> float:
    window = state.get("authorization_window")
    seconds = (
        window.decision_window_seconds
        if isinstance(window, AuthorizationWindow)
        else DECISION_MINT_WINDOW_SECONDS_DEFAULT
    )
    return seconds + RESERVATION_CLOCK_MARGIN_SECONDS


def _reserve_transaction(
    result: DecisionResult,
    execution_action: dict[str, Any] | None,
    dispatch_context: dict[str, Any] | None,
    holder: str,
) -> tuple[DecisionResult, TransactionKey | None]:
    """Reserve the transaction a mintable ALLOW names (ADR 0041). Returns
    the verdict (BLOCK when another live ALLOW holds it, or the declared key
    is missing) and the key this decide now holds, if any."""
    reservations: DecideReservations | None = state.get("reservations")
    if (
        reservations is None
        or result.decision is not Decision.ALLOW
        or execution_action is None
        or dispatch_context is None
    ):
        return result, None
    found = transaction_key_for(
        state.get("reservation_keys") or {}, execution_action, dispatch_context
    )
    if found is None:
        return result, None
    if isinstance(found, ReservationFinding):
        return escalate_with_reservation(result, found), None
    claim = reservations.claim(
        found,
        holder=holder,
        now=_time.time(),
        hold_seconds=_seconds_a_permit_can_follow(),
    )
    if claim.granted:
        return result, found
    until = _datetime.fromtimestamp(claim.expires_at, UTC).replace(microsecond=0)
    finding = ReservationFinding(
        TRANSACTION_RESERVED,
        f"{found.operation} {found.field} is reserved by decision "
        f"{claim.decision_id or '(being sealed)'} until {_pv_rfc3339(until)}; "
        "mint from that decision, or decide again after it lapses",
    )
    return escalate_with_reservation(result, finding), None


def _release_claims(
    reserved_key: TransactionKey | None,
    holder: str,
    charge: Charge | None,
    limit_claim: LimitClaim | None,
    grant_spend: list[Releasable] | None,
) -> None:
    """Give back what a decide claimed for an ALLOW it will not seal: the
    reservation (ADR 0041), the chain's budget charge (ADR 0042), the daily
    limit claim (ADR 0043), and in one list the grant spend (ADR 0046), the
    breaker's cap and the money limits (ADR 0077). Used for a refused
    verdict, a record that cannot be written, and a fault before the seal
    (ADR 0047)."""
    reservations: DecideReservations | None = state.get("reservations")
    budgets: DelegationBudgets | None = state.get("delegation_budgets")
    limits: DecideLimits | None = state.get("decide_limits")
    if reserved_key is not None and reservations is not None:
        reservations.release(reserved_key, holder=holder)
    if charge is not None and budgets is not None:
        budgets.release(charge)
    if limit_claim is not None and limits is not None:
        limits.release(limit_claim)
    release_spend(grant_spend)


def _seal_decision(
    action: AgentAction,
    result: DecisionResult,
    execution_action: dict[str, Any] | None,
    dispatch_context: dict[str, Any] | None,
    reserved_key: TransactionKey | None,
    holder: str,
    charge: Charge | None = None,
    limit_claim: LimitClaim | None = None,
    grant_spend: list[Releasable] | None = None,
) -> Any:
    """Write the decision record. A reservation (ADR 0041), a delegation
    budget charge (ADR 0042), a daily limit claim (ADR 0043) and the grant
    spend the engine committed (ADR 0046) are kept only by a sealed ALLOW:
    they are released when a later control blocked the decide or the record
    could not be written; a reservation is otherwise named after the record."""
    reservations: DecideReservations | None = state.get("reservations")
    held = reserved_key if reservations is not None else None
    if result.decision is not Decision.ALLOW:
        _release_claims(held, holder, charge, limit_claim, grant_spend)
        held, charge, limit_claim, grant_spend = None, None, None, None
    try:
        record = state["recorder"].record(
            action,
            result,
            execution_action=execution_action,
            dispatch_context=dispatch_context,
        )
    except BaseException:
        _release_claims(held, holder, charge, limit_claim, grant_spend)
        raise
    if held is not None:
        reservations.attach(  # type: ignore[union-attr]
            held, holder=holder, decision_id=record.decision_id
        )
    return record


def _prepare_channel_write(
    req: DecideRequest,
) -> tuple[DecideRequest, Prepared | None]:
    """ADR 0063: a write's strings in NFC before anything reads them, so the
    engine, delegation constraints, binding and digest all see one form.
    ADR 0065: a read's too."""
    gate: ChannelGate | None = state.get("channels")
    if gate is None or req.capability not in (CHANNEL_WRITE, CHANNEL_READ):
        return req, None
    prepared = gate.prepare(req.arguments)
    if not prepared.normalized:
        return req, prepared
    if req.expected_wire_bytes_digest is not None:
        raise HTTPException(
            status_code=422,
            detail=f"{req.capability} arguments are not in NFC; normalize them "
            "before computing expected_wire_bytes_digest",
        )
    update: dict[str, Any] = {"arguments": prepared.arguments}
    action = req.execution_action
    if isinstance(action, dict) and "parameters" in action:
        try:
            parameters, _ = normalize_json(action["parameters"])
        except ValueError:
            parameters = action["parameters"]  # then refused as not matching
        update["execution_action"] = {**action, "parameters": parameters}
    return req.model_copy(update=update), prepared


def _escalated(
    trigger: str,
    result: DecisionResult,
    decision: Decision,
    reason: str,
    severity: Severity,
) -> DecisionResult:
    return DecisionResult(
        decision=decision,
        triggered_by=trigger,
        reason=reason,
        capability=result.capability,
        agent_id=result.agent_id,
        drift_score=result.drift_score,
        severity=severity,
        advisory_reasons=list(result.advisory_reasons),
        evidence=result.evidence,
        grant_id=result.grant_id,
        policy_id=result.policy_id,
        delegation_seal=result.delegation_seal,
    )


def _with_note(result: DecisionResult, note: str) -> DecisionResult:
    """Add to an ALLOW's reason, keeping a delegation seal last."""
    seal = result.delegation_seal
    if seal and result.reason.endswith(seal):
        result.reason = result.reason[: -len(seal)] + note + seal
    else:
        result.reason += note
    return result


def _approve_hold(
    trigger: str,
    result: DecisionResult,
    req: DecideRequest,
    approval_context: ApprovalContext | None,
    held: str,
) -> DecisionResult:
    """A signed approval for exactly this action lifts the hold, as ADR 0020
    lifts a policy hold; refused, the hold stands and says why."""
    engine = state.get("engine")
    approvals = getattr(getattr(engine, "engine", engine), "approvals", None)
    hold = _escalated(
        trigger, result, Decision.REQUIRE_APPROVAL, held, Severity.ELEVATED
    )
    if approvals is None or approval_context is None:
        return hold
    verdict = approvals.consider(
        req.approval,
        context=approval_context,
        agent_id=req.agent_id,
        capability=req.capability,
        delegation_seal=result.delegation_seal,
    )
    if not verdict.ok:
        hold.reason += "; " + verdict.refusal
        return hold
    return DecisionResult(
        decision=Decision.ALLOW,
        triggered_by=TRIGGERED_BY_APPROVAL,
        reason=f"{verdict.detail}; satisfied: {trigger}: {held}; {result.reason}",
        capability=result.capability,
        agent_id=result.agent_id,
        drift_score=result.drift_score,
        severity=result.severity,
        invariant_message=result.invariant_message,
        advisory_reasons=list(result.advisory_reasons),
        evidence=result.evidence,
        grant_id=result.grant_id,
        policy_id=result.policy_id,
        approval_artifact_digest=verdict.artifact_digest,
        delegation_seal=result.delegation_seal,
    )


def _hold(
    trigger: str,
    result: DecisionResult,
    req: DecideRequest,
    approval_context: ApprovalContext | None,
    held: str,
) -> DecisionResult:
    """Hold what the engine did not block. An approval that has already lifted
    another hold lifts this one: it is for exactly this action."""
    if result.decision is Decision.REQUIRE_APPROVAL:
        result.reason += f"; also held by {trigger}: {held}"
        return result
    if result.triggered_by == TRIGGERED_BY_APPROVAL:
        return _with_note(result, f"; {trigger} held, satisfied by it too: {held}")
    if req.approval is not None:
        return _approve_hold(trigger, result, req, approval_context, held)
    return _escalated(
        trigger, result, Decision.REQUIRE_APPROVAL, held, Severity.ELEVATED
    )


def _approval_needed(result: DecisionResult) -> dict[str, Any] | None:
    """ADR 0067: a hold that an approval may lift, made under a chain whose
    rule asks for the approval of the person the chain acts for, says who
    may give it. Not sealed: the record's reason says why it is held."""
    if result.decision is not Decision.REQUIRE_APPROVAL or not result.delegation_seal:
        return None
    approvable = (
        *APPROVABLE_TRIGGERS,
        TRIGGERED_BY_BILL,
        TRIGGERED_BY_CHANNEL,
        TRIGGERED_BY_GUARD,
    )
    if any(t not in approvable for t in (result.triggered_by, *result.also_fired)):
        return None
    engine = state.get("engine")
    approvals = getattr(getattr(engine, "engine", engine), "approvals", None)
    policy = getattr(approvals, "policy", None)
    if policy is None:
        return None
    try:
        root = chain_root(result.delegation_seal)
    except ValueError:
        return None
    return None if root is None else policy.approval_needed(result.capability, root)


def _apply_channel_check(
    result: DecisionResult,
    check: ChannelCheck,
    req: DecideRequest,
    approval_context: ApprovalContext | None,
) -> DecisionResult:
    """ADR 0063: escalate-only. A limit or a string that is not text blocks;
    anything that only looks unusual is held for a person."""
    if not check.findings or result.decision is Decision.BLOCK:
        return result
    if check.blocking:
        return _escalated(
            TRIGGERED_BY_CHANNEL,
            result,
            Decision.BLOCK,
            check.reason(check.blocking),
            Severity.CRITICAL,
        )
    return _hold(TRIGGERED_BY_CHANNEL, result, req, approval_context, check.reason())


def _stage_channel_write(
    check: ChannelCheck | None, result: DecisionResult
) -> str | None:
    """Contact (and a kept message) before the seal, so a sealed ALLOW never
    lacks its contact. A blocked write is never delivered: nothing staged.
    A read stages nothing: its reader is in contact from each write."""
    if check is None or check.reading or result.decision is Decision.BLOCK:
        return None
    ledger: ChannelLedger = state["channel_ledger"]
    return ledger.stage(check)


def _claim_memory(
    result: DecisionResult, look: MemoryLook | None, holder: str
) -> DecisionResult:
    """ADR 0079: of several writes that follow the same text, one is allowed."""
    if look is None or look.rule is None or result.decision is not Decision.ALLOW:
        return result
    assert look.entry is not None and look.now is not None
    if state["memory"].ledger.claim(
        look.channel,
        look.entry,
        version=look.now.version,
        holder=holder,
        now=_time.time(),
    ):
        return result
    return _escalated(
        TRIGGERED_BY_CHANNEL,
        result,
        Decision.BLOCK,
        f"memory_changed: another write to {look.entry!r} came first",
        Severity.CRITICAL,
    )


def _finish_memory(
    result: DecisionResult,
    look: MemoryLook,
    req: DecideRequest,
    holder: str,
    record_hash: str,
) -> dict[str, Any]:
    """After the seal of an ALLOW: the text is written, or given out."""
    if look.rule is None:
        return look.answer()
    assert look.entry is not None
    approved = result.triggered_by == TRIGGERED_BY_APPROVAL
    try:
        written: dict[str, Any] = state["memory"].ledger.write(
            look.channel,
            look.entry,
            look.text,
            by=look.rule.owner,
            holder=holder,
            record_hash=record_hash,
            approvers=approvers_of(req.approval) if approved else (),
            keep_days=look.rule.keep_days,
            now=_time.time(),
        )
    except MemoryTamperedError as exc:
        raise HTTPException(
            status_code=503, detail=f"allowed, and not written: {exc}"
        ) from exc
    return written


def _release_memory(look: MemoryLook | None, holder: str) -> None:
    if look is not None and look.rule is not None:
        state["memory"].ledger.release(holder)


@app.post("/v1/decide")
def decide(req: DecideRequest, principal: FullPrincipal):  # noqa: C901
    _enforce_identity(principal, req.agent_id)
    req, channel_prepared = _prepare_channel_write(req)
    execution_action, dispatch_context = _validate_decide_binding(req)
    context = dict(req.context or {})
    execution_id = req.execution_id or context.get("execution_id")
    if execution_id:
        context["execution_id"] = execution_id
    action = AgentAction(
        agent_id=req.agent_id,
        capability=req.capability,
        timestamp=req.timestamp,
        arguments=req.arguments,
        context=context,
        request_id=req.request_id,
    )
    approval_context = _approval_context_for(req, principal, execution_action)
    monitor = _monitor_for(req.agent_id)
    started = _time.perf_counter()
    evidence = dict(req.evidence or {})
    if execution_action is not None and dispatch_context is not None:
        # The sealed destination, METHOD+path and resource are what the
        # permit will bind and the receiver will execute. Expose them to
        # customer policy under a reserved key that callers cannot supply,
        # so rules can match on where and how the bytes are sent, e.g.
        #   {"field": "evidence.bound.operation", "operator": "not_in",
        #    "value": ["POST /v1/refunds"]}  -> block
        evidence["bound"] = sealed_dispatch(execution_action, dispatch_context)
    elif "bound" in evidence:
        raise HTTPException(
            status_code=422,
            detail="evidence.bound is reserved for sealed dispatch values",
        )
    if "shell" in evidence:
        raise HTTPException(
            status_code=422,
            detail="evidence.shell is reserved; the runtime derives it",
        )
    # ADR 0046, 0047: the grant spend the engine commits here and every claim
    # the controls below make are kept only by a sealed ALLOW. _seal_decision
    # gives them back for any other verdict; a fault before the seal gives back
    # what was claimed so far, and the decide fails closed.
    grant_spend: list[Releasable] | None = None
    reserved_key: TransactionKey | None = None
    limit_claim: LimitClaim | None = None
    budget_charge: Charge | None = None
    channel_check: ChannelCheck | None = None
    channel_staging: str | None = None
    memory_look: MemoryLook | None = None
    reservation_holder = f"hold-{_uuid.uuid4().hex}"
    tripped: _Tripped | None = None
    guards: Look | None = None
    bill_taken: Taken | None = None
    shares: list[Share] = []
    try:
        with collect_spend() as grant_spend:
            early, tripped = _suspended_or_tripped(req, principal)
            if early is not None:
                result = early
            else:
                result, guards = _decide_or_block_undeclared(
                    req,
                    monitor,
                    action,
                    evidence,
                    approval_context,
                    execution_action,
                    dispatch_context,
                    shares,
                )
        result = escalate_with_cross_agent(
            state.get("cross_agent"),
            execution_id=execution_id,
            agent_id=req.agent_id,
            capability=req.capability,
            result=result,
        )
        observe_decide_latency(_time.perf_counter() - started)

        # ADR 0041: reserve the business transaction before anything else is
        # claimed for this ALLOW. Released below if the verdict does not stay
        # ALLOW or the record is not sealed.
        # ADR 0045: facts first, so nothing is reserved or counted on stale ones.
        result = _verify_facts(result, req, dispatch_context)
        # ADR 0078: before the claims below, so a held request reserves nothing.
        result = _apply_guards(result, guards, req, approval_context)
        result = _hold_without_bill(result, evidence, req, approval_context)
        result, reserved_key = _reserve_transaction(
            result, execution_action, dispatch_context, reservation_holder
        )
        result, bill_taken = _take_bill(
            result, evidence, reservation_holder, grant_spend, shares
        )
        # ADR 0043: daily per-key limits; ADR 0042: the chain's budgets. Both are
        # released below, like the reservation, if the decide is not sealed ALLOW.
        result, limit_claim = _claim_decide_limit(
            result, execution_action, dispatch_context
        )
        result = _claim_money_limits(result, req, evidence, grant_spend)
        result, budget_charge = _charge_delegation_budget(result, req)

        # ADR 0063: a channel write, checked after the engine. Escalate-only.
        # ADR 0065: a read, likewise.
        if channel_prepared is not None:
            channel_check = state["channels"].check(
                req.agent_id,
                channel_prepared,
                reading=req.capability == CHANNEL_READ,
            )
            memory_look = state["memory"].look(channel_check, _time.time())
            result = _apply_channel_check(result, channel_check, req, approval_context)

        # ADR 0021: server-derived lineage. Escalate-only; enforce blocks on
        # any finding, shadow reports without changing the verdict.
        ledger: LineageLedger | None = state.get("lineage")
        mode = state.get("lineage_mode", "off")
        lineage_ctx = None
        lineage_claimed = False
        if ledger is not None:
            lineage_ctx = ledger.resolve(
                agent_id=req.agent_id,
                capability=req.capability,
                lineage=req.lineage.model_dump() if req.lineage else None,
            )
            _lineage_contact(lineage_ctx)
            if mode == "enforce":
                result = escalate_with_lineage(result, lineage_ctx.findings)
                if (
                    result.decision is Decision.ALLOW
                    and lineage_ctx.approves_record_hash is not None
                ):
                    lineage_claimed = ledger.claim_approval(lineage_ctx)
                    if not lineage_claimed:
                        finding = LineageFinding(
                            LINEAGE_ALREADY_APPROVED,
                            "this initiate has already been approved once",
                        )
                        lineage_ctx.findings.append(finding)
                        result = escalate_with_lineage(result, [finding])

        enforcer = state.get("cross_agent")
        require_eid = bool(
            enforcer is not None and getattr(enforcer, "require_execution_id", False)
        )
        engine = state.get("engine")
        authorizer = getattr(engine, "authorizer", None)
        runtime = state.get("runtime")
        result = _suspended_since(result, req)
        result = _claim_memory(result, memory_look, reservation_holder)
        bill = (evidence.get("bound") or {}).get("bill")
        total = (evidence.get("bound") or {}).get("total")
        said = (evidence.get("bound") or {}).get("statements")
        attach_control_posture(
            result,
            {
                "authorization_mode": authorization_mode_of(authorizer),
                "cross_agent_attached": enforcer is not None,
                "cross_agent_require_execution_id": require_eid,
                "cross_agent_correlated": bool(execution_id) and enforcer is not None,
                "loop_events_required": bool(
                    getattr(runtime, "loop_events_required", False)
                ),
                "lineage_mode": mode,
                # ADR 0026: what a permit for this decision may cite.
                PERMIT_EVIDENCE_KEY: _decided_permit_evidence(result, said),
                **({"guards": guards.sealed()} if guards is not None else {}),
                **({"bill": bill} if bill else {}),
                **({"total": total} if total else {}),
                **({"statements": said} if said else {}),
            },
        )
        channel_staging = _stage_channel_write(channel_check, result)
    except BaseException:
        _release_memory(memory_look, reservation_holder)
        _release_claims(
            reserved_key, reservation_holder, budget_charge, limit_claim, grant_spend
        )
        raise

    try:
        record = _seal_decision(
            action,
            result,
            execution_action,
            dispatch_context,
            reserved_key,
            reservation_holder,
            budget_charge,
            limit_claim,
            grant_spend,
        )
    except BaseException:
        _release_memory(memory_look, reservation_holder)
        raise
    if tripped is not None:
        _record_trip(tripped, req, principal, record)
    if bill_taken is not None and result.decision is Decision.ALLOW:
        bill_taken.sealed(record.decision_id)

    content: dict[str, Any] = {
        "decision": result.decision.value,
        "triggered_by": result.triggered_by,
        "reason": result.reason,
        "execution_id": execution_id,
        "record": record.to_dict(),
    }
    _attach_envelope(content, record.record_hash)
    if bill:
        content["bill"] = _bill_shown(bill, result)
    if total:
        content["total"] = total if bill else _bill_shown(total, result)
    if said:
        content["statements"] = said
    approval_needed = _approval_needed(result)
    if approval_needed is not None:
        content["approval_needed"] = approval_needed
    if (
        result.decision is Decision.REQUIRE_APPROVAL
        and guards is not None
        and guards.holds
    ):
        # What the person reads, and what an approval has to name as its
        # decision_input_digest (agent_dna.guards.gate.findings_digest).
        content["guard_findings"] = {
            "digest": guards.digest,
            "findings": [m.shown() for m in guards.holds],
        }
    if channel_check is not None and channel_check.reading:
        content["channel"] = state["channel_ledger"].record_read(
            channel_check,
            record_hash=record.record_hash,
            decision_id=record.decision_id,
            decision=result.decision.value,
            arguments_digest=record.arguments_digest,
            memory=memory_look.read()
            if memory_look is not None and result.decision is Decision.ALLOW
            else None,
        )
    elif channel_check is not None:
        content["channel"] = state["channel_ledger"].record_write(
            channel_check,
            staging_id=channel_staging,
            record_hash=record.record_hash,
            decision_id=record.decision_id,
            decision=result.decision.value,
            arguments_digest=record.arguments_digest,
        )
    if ledger is not None and lineage_ctx is not None:
        ledger.record(
            lineage_ctx,
            record_hash=record.record_hash,
            decision_id=record.decision_id,
            decision=result.decision.value,
            claimed=lineage_claimed,
        )
        content["lineage"] = lineage_ctx.report(mode)
    if memory_look is not None and result.decision is Decision.ALLOW:
        content["memory"] = _finish_memory(
            result, memory_look, req, reservation_holder, record.record_hash
        )
    return JSONResponse(status_code=STATUS_MAP[result.decision], content=content)


@app.post("/v1/outcome")
def outcome(req: OutcomeRequest, principal: FullPrincipal):
    _owned_decision(principal, req.decision_id)
    if req.status == "ok" and req.dispatched is not True:
        raise HTTPException(
            status_code=409,
            detail="status=ok requires dispatched=true",
        )
    try:
        event = state["recorder"].report_outcome(
            req.decision_id,
            req.status,
            req.detail,
            response_digest=req.response_digest,
            dispatched=req.dispatched,
        )
    except (KeyError, ValueError) as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return {"event": event.to_dict()}


class BillWord(BaseModel):
    """A receiver's signed receipt that says what became of a permit (ADR 0082)."""

    model_config = ConfigDict(extra="forbid")
    receipt: dict[str, Any]


@app.post("/v1/bills/free")
def free_bill(req: BillWord, principal: FullPrincipal):
    """Free a bill, or a part of a total, whose permit did nothing. Any caller may bring the receipt; it counts
    when the receiver of that permit has signed it."""
    gate: BillGate | None = state.get("bills")
    if gate is None:
        raise HTTPException(status_code=404, detail="no bills or totals are configured")
    try:
        return gate.free(req.receipt, brought_by=principal.agent_id or "no key")
    except WordRefusedError as exc:
        raise HTTPException(
            status_code=403,
            detail={"reason_code": "BILL_WORD_REFUSED", "detail": str(exc)},
        ) from exc


class RoleStatement(BaseModel):
    """What a role has signed about an order or a bill (ADR 0085)."""

    model_config = ConfigDict(extra="forbid")
    statement: dict[str, Any]


@app.post("/v1/statements")
def bring_statement(req: RoleStatement, principal: FullPrincipal):
    """Keep what a role says. Any caller may bring it; it counts when an agent of that role
    has signed it. ``newest`` is false when the role has said something later already."""
    gate: BillGate | None = state.get("bills")
    if gate is None or gate.statements is None:
        raise HTTPException(status_code=404, detail="no operation waits for a role")
    try:
        return gate.statements.bring(
            req.statement, brought_by=principal.agent_id or "no key"
        )
    except StatementError as exc:
        raise HTTPException(
            status_code=403,
            detail={"reason_code": "STATEMENT_REFUSED", "detail": str(exc)},
        ) from exc


@app.get("/v1/runtime", dependencies=[Depends(require_api_key)])
def runtime_composition():
    """The composition manifest: which enforcement levels are attached
    and why the rest are not. Honesty surface -- an operator or
    auditor can see exactly what this deployment enforces."""
    composition = state["runtime"].composition
    if state.get("channels") is not None:  # reloads the file if it changed
        composition = {**composition, "channels": channels_manifest(state["channels"])}
    if state.get("decoys") is not None:  # reloads the registry if it changed
        composition = {**composition, "decoys": state["decoys"].describe()}
    if state.get("checkpointer") is not None:
        composition = {
            **composition,
            "checkpoints": {
                **composition["checkpoints"],
                "live": state["checkpointer"].status(),
            },
        }
    return {"composition": composition}


# ---------- query surface ----------------------------------------------------


# Pages are oldest first. `limit` is 1..1000 (default 100); pass a response's
# `next_cursor` as `cursor` for the next page; `next_cursor` is null on the
# last page. Each page is an indexed query on the store (ADR 0029).


@app.get("/v1/records/{agent_id}")
def records(
    agent_id: str,
    principal: FullPrincipal,
    limit: int | None = None,
    cursor: str | None = None,
):
    if not principal.owns(agent_id):
        raise HTTPException(status_code=404, detail="unknown agent_id")
    page = _decision_page(
        agent_id=agent_id, verdict=None, divergent=False, limit=limit, cursor=cursor
    )
    return {
        "agent_id": agent_id,
        "records": [r.to_dict() for r in page.records],
        "next_cursor": page.next_cursor,
    }


def _own_agent_filter(principal: Principal) -> str | None:
    """Another agent's records are never listed; with authentication
    disabled (development only) every agent's are."""
    return None if principal.authentication_disabled else principal.agent_id


@app.get("/v1/blocked")
def blocked(
    principal: FullPrincipal, limit: int | None = None, cursor: str | None = None
):
    page = _decision_page(
        agent_id=_own_agent_filter(principal),
        verdict="block",
        divergent=False,
        limit=limit,
        cursor=cursor,
    )
    return {
        "blocked": [r.to_dict() for r in page.records],
        "next_cursor": page.next_cursor,
    }


@app.get("/v1/divergent")
def divergent(
    principal: FullPrincipal, limit: int | None = None, cursor: str | None = None
):
    page = _decision_page(
        agent_id=_own_agent_filter(principal),
        verdict=None,
        divergent=True,
        limit=limit,
        cursor=cursor,
    )
    return {
        "divergent": [r.to_dict() for r in page.records],
        "next_cursor": page.next_cursor,
    }


@app.get("/v1/lineage/{decision_id}")
def lineage(
    decision_id: str,
    principal: FullPrincipal,
    limit: int | None = None,
    cursor: str | None = None,
):
    """The chain ending at ``decision_id``, root-most first, at most
    ``limit`` records. A long chain continues with ``next_cursor`` (the
    next older decision): pass it as ``cursor`` for the page before."""
    try:
        size = clamp_limit(limit)
        start = decode_lineage_cursor(cursor) or decision_id
    except CursorError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    _owned_decision(principal, decision_id)
    if start != decision_id:
        _owned_decision(principal, start)
    try:
        page = _decision_lineage(start, size)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown decision_id") from None
    return {
        "lineage": [r.to_dict() for r in page.records],
        "next_cursor": page.next_cursor,
    }


# ---------- audit surface -------------------------------------------------------


@app.get("/v1/revocations", dependencies=[Depends(require_revocations_key)])
def revocations():
    """Signed list of revoked permits, suspended agents and organisation.

    Signed with the execution-authorization key receivers already pin, so a
    receiver gate verifies it like a permit. Short validity: receivers must
    refresh, and refuse everything when their copy expires.
    """
    signer = _pv_load_signer()
    ttl = int(os.environ.get("PV_REVOCATION_LIST_TTL_SECONDS", "30"))
    try:
        return build_revocation_list(
            state["store"],
            organisation_id=signer["trust_bundle"]["organisation_id"],
            signing_key=signer["signing_key"],
            signer_key_id=signer["key_id"],
            validity=_timedelta(seconds=max(1, ttl)),
        )
    except SignerError as exc:
        raise HTTPException(
            status_code=503, detail="revocation list signer unavailable"
        ) from exc


@app.get("/v1/flows/{flow_id}", dependencies=[Depends(require_audit_or_full_key)])
def flow_export(flow_id: str):
    """ADR 0021: sealed lineage events of one multi-agent flow.

    Audit or full scope. Verify offline with tools/verify_lineage.py.
    """
    ledger: LineageLedger | None = state.get("lineage")
    if ledger is None:
        raise HTTPException(status_code=404, detail="lineage is not enabled")
    events = ledger.export_flow(flow_id)
    if not events:
        raise HTTPException(status_code=404, detail="unknown flow")
    return {"flow_id": flow_id, "spec": LINEAGE_EVENT_SPEC, "events": events}


def _channel_ledger() -> ChannelLedger:
    ledger: ChannelLedger | None = state.get("channel_ledger")
    if ledger is None:
        raise HTTPException(
            status_code=404, detail=f"{CHANNELS_ENV} is not set; there are no channels"
        )
    return ledger


def _message_hash(record_hash: str) -> str:
    try:
        return bare_record_hash(record_hash)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


class SightingRequest(BaseModel):
    """ADR 0068: a value seen in use outside the decide path."""

    model_config = ConfigDict(extra="forbid")

    # Unique per reporter: a sighting sent twice is recorded once.
    sighting_id: str = Field(
        min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$"
    )
    values: list[Annotated[str, Field(min_length=1, max_length=4096)]] = Field(
        min_length=1, max_length=20
    )
    where: str = Field(min_length=1, max_length=80)
    detail: dict[str, Any] | None = None
    # Bank logins the reporter saw used; they wait for a person to lock.
    lockouts: list[Annotated[str, Field(min_length=1, max_length=200)]] = Field(
        default_factory=list, max_length=20
    )
    # When the reporter saw the value, by its own clock: RFC 3339 with an
    # offset, or seconds since the epoch. Recorded beside the time
    # PrivateVault recorded the sighting, and labelled as the reporter's; a
    # sighting delivered late is no longer timed as if it happened late.
    observed_at: AwareDatetime | None = None


SIGHTINGS_PER_MINUTE = 600


def _decoys() -> tuple[DecoyGate, DecoyLedger]:
    gate: DecoyGate | None = state.get("decoys")
    ledger: DecoyLedger | None = state.get("decoy_ledger")
    if gate is None or ledger is None:
        raise HTTPException(
            status_code=404, detail=f"{DECOYS_FILE_ENV} is not set; there are no decoys"
        )
    return gate, ledger


def _sighting_allowed(reporter: str) -> bool:
    """A fixed window per reporter, per process."""
    window = int(_time.time() // 60)
    counts: dict[tuple[str, int], int] = state.setdefault("decoy_reports", {})
    for stale in [k for k in counts if k[1] < window]:
        del counts[stale]
    counts[(reporter, window)] = counts.get((reporter, window), 0) + 1
    return counts[(reporter, window)] <= SIGHTINGS_PER_MINUTE


def _redacted(value: Any, gate: DecoyGate) -> Any:
    """Detail as reported, with every string that holds a planted value
    replaced: the incident log must not become a list of what is fake."""
    if isinstance(value, dict):
        return {k: _redacted(v, gate) for k, v in value.items()}
    if isinstance(value, list):
        return [_redacted(v, gate) for v in value]
    if isinstance(value, str):
        try:
            planted = bool(gate.find([value]))
        except ScanTooLargeError:
            planted = True
        return "[planted value]" if planted else value
    return value


def _sighting_links(detail: dict[str, Any]) -> list[str]:
    """A payee's account number or UPI ID joins sightings to one incident.
    The client's address is kept in the event but joins nothing: many
    clients share one (a NAT, a proxy, the reporter's own gateway), and
    joining on it put unrelated touches into one incident, the newest
    inheriting a detection time, and a report deadline, from a day before."""
    links = []
    payee = detail.get("beneficiary")
    if isinstance(payee, dict):
        for field_name in ("account_number", "vpa"):
            if isinstance(payee.get(field_name), str) and payee[field_name]:
                links.append(f"payee:{payee[field_name].lower()}")
    return links


# A reporter's clock may run this far ahead. An observed_at outside the
# window is refused (422) before anything is stored.
OBSERVED_AHEAD_SECONDS = 300
OBSERVED_MAX_AGE_SECONDS = 30 * 86_400


def _observed_in_window(observed_at: Any) -> bool:
    if observed_at is None:
        return True
    try:
        seen = observed_at.timestamp()
    except (OverflowError, OSError, ValueError):
        return False
    now = _time.time()
    return now - OBSERVED_MAX_AGE_SECONDS <= seen <= now + OBSERVED_AHEAD_SECONDS


def _record_sighting(
    gate: DecoyGate,
    ledger: DecoyLedger,
    reporter: str,
    req: SightingRequest,
    detail: dict[str, Any],
) -> None:
    """A stored sighting, checked after its answer: a planted value anywhere
    in it joins or opens an incident as a signed event, with every planted
    value in its detail redacted, and the stored sighting is let go in the
    same write. Anything else is let go unrecorded. A failure raises, and
    the sighting stays stored, to be checked again."""
    try:
        found = {d.digest: d for d in gate.find(req.values)}
        found.update((d.digest, d) for d in gate.find([detail]))
    except ScanTooLargeError:
        _log.warning(
            "sighting %s from %s too large to check", req.sighting_id, reporter
        )
        ledger.finish_sighting(reporter, req.sighting_id)
        return
    if not found:
        ledger.finish_sighting(reporter, req.sighting_id)
        return
    hits = [Hit(decoy, False, False) for decoy in found.values()]
    links = [f"place:{h.decoy.store}/{h.decoy.placement}" for h in hits]
    body: dict[str, Any] = {
        "source": "sighting",
        "where": req.where,
        "reported_by": reporter,
        "sighting_id": req.sighting_id,
        "hits": [hit.to_dict() for hit in hits],
        "detail": _redacted(detail, gate),
        "lockouts": list(req.lockouts),
    }
    if req.observed_at is not None:
        body["observed_at"] = req.observed_at.astimezone(UTC).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
    incident = ledger.open_incident([*links, *_sighting_links(detail)])
    ledger.append(
        "sighting",
        {"incident_id": incident, **body},
        sighting=(reporter, req.sighting_id),
    )


def _drain_sightings(gate: DecoyGate, ledger: DecoyLedger) -> int:
    """Check the stored sightings not checked yet, oldest first. One whose
    check or record fails stays stored and is taken again once its lease
    runs out: after the next sighting, at start-up, or when incidents are
    read. How many were checked."""
    checked = 0
    for reporter, sighting_id, stored in ledger.lease_sightings():
        try:
            req = SightingRequest.model_validate(stored)
            _record_sighting(gate, ledger, reporter, req, bounded_detail(req.detail))
            checked += 1
        except Exception as exc:  # noqa: BLE001 - kept, and checked again
            _log.error(
                "sighting %s from %s not checked yet (%s); kept, and tried again",
                sighting_id,
                reporter,
                type(exc).__name__,
            )
    return checked


@app.post("/v1/decoys/sightings", status_code=202)
def decoy_sighting(
    req: SightingRequest, principal: DecoysReportPrincipal, background: BackgroundTasks
):
    """ADR 0068: the payout simulator, or the bank's mail, SMS or payment
    systems, report a value seen in use, and when they saw it if they say
    (``observed_at``). The sighting is stored before it is answered, so a
    202 means it is kept until it has been checked; storing fails with a
    503, to be sent again. The answer is the same, and takes the same time,
    whatever was reported: a reporting key cannot be used to ask what is
    planted. The sighting is checked after the answer."""
    gate, ledger = _decoys()
    reporter = principal.agent_id or "reporter"
    if not _sighting_allowed(reporter):
        raise HTTPException(status_code=429, detail="too many sightings this minute")
    try:
        detail = bounded_detail(req.detail)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not _observed_in_window(req.observed_at):
        raise HTTPException(
            status_code=422,
            detail="observed_at must be within the last 30 days and no more than "
            "5 minutes ahead of PrivateVault's clock",
        )
    stored = {**req.model_dump(mode="json"), "detail": detail}
    try:
        accepted = ledger.accept_sighting(reporter, req.sighting_id, stored)
    except Exception as exc:  # noqa: BLE001 - nothing stored: send it again
        _log.error(
            "sighting %s from %s not stored: %s",
            req.sighting_id,
            reporter,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503, detail="the sighting could not be stored; send it again"
        ) from exc
    if accepted:
        background.add_task(_drain_sightings, gate, ledger)
    return {}


@app.get("/v1/decoys/incidents")
def decoy_incidents(principal: DecoysReadPrincipal, limit: int = 100):
    """ADR 0068: incidents, newest first, and the event chain's head to keep
    elsewhere (deleting the newest events is caught only against it).
    Stored sightings not checked yet are checked first."""
    gate, ledger = _decoys()
    _drain_sightings(gate, ledger)
    return {"incidents": ledger.incidents(limit=limit), "head": ledger.head()}


@app.get("/v1/decoys/incidents/{incident_id}")
def decoy_incident(
    incident_id: str, principal: DecoysReadPrincipal, organisation: str | None = None
):
    """ADR 0068: one incident's signed events and its report draft. Stored
    sightings not checked yet are checked first."""
    gate, ledger = _decoys()
    _drain_sightings(gate, ledger)
    if not ledger.known(incident_id):
        raise HTTPException(status_code=404, detail="unknown incident")
    events = ledger.events(incident_id)
    return {
        "incident_id": incident_id,
        "events": events,
        "report": (
            incident_report(incident_id, events, organisation=organisation)
            if events
            else None
        ),
    }


class GuardFinding(BaseModel):
    """ADR 0078: a code and whom it is about. No words: the operator's file has
    them."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(max_length=63)
    # The values of one ID, in the order the operations name its fields.
    about: list[Annotated[str, Field(min_length=1, max_length=256)]] = Field(
        min_length=1, max_length=8
    )
    # What the guard saw, for the people who look into it: it stays with the guard.
    source_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")


class GuardReport(BaseModel):
    """An empty list says that the guard looked and has nothing new."""

    model_config = ConfigDict(extra="forbid")

    findings: list[GuardFinding] = Field(max_length=100)


class ClearFindings(BaseModel):
    """ADR 0078, rule 6: end findings, by a person's signed approval of the action
    that ``guards.gate.clearing`` spells out."""

    model_config = ConfigDict(extra="forbid")

    guard: str = Field(max_length=63)
    findings: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        min_length=1, max_length=1000
    )
    # "wrong" is a false alarm; the overview counts them.
    because: Literal["wrong", "settled"]
    approval: dict[str, Any]


def _guards() -> GuardGate:
    gate: GuardGate | None = state.get("guards")
    if gate is None:
        raise HTTPException(
            status_code=404, detail=f"{GUARDS_ENV} is not set; there are no guards"
        )
    return gate


@app.post("/v1/guards/findings", status_code=202)
def guard_report(req: GuardReport, principal: GuardsReportPrincipal):
    """ADR 0078: a guard reports what it found, or that it looked. The answer to a
    report that is taken says what this guard's word does here, and is the same whatever
    the report says. All of a report is taken or none of it, and one that is refused does
    not count as a sign of life."""
    gate = _guards()
    guard: Guard | None = gate.config.guards.get(str(principal.agent_id))
    if guard is None:
        raise HTTPException(status_code=403, detail="no guard has this key's name")
    try:
        found = gate.read_report(guard, req.findings)
    except ValueError as exc:
        _log.warning("report by %s refused: %s", guard.guard_id, exc)
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    gate.ledger.report(guard.guard_id, found, _time.time())
    return described(guard)


@app.get("/v1/guards/findings")
def guard_findings(principal: GuardsReadPrincipal, limit: int = 100):
    """ADR 0078: how each guard is doing, its open findings, and the head of the
    signed log, to keep elsewhere."""
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="limit must be 1 to 1000")
    return {"spec": GUARDS_SPEC, **_guards().overview(limit=limit)}


@app.post("/v1/guards/clear")
def clear_guard_findings(req: ClearFindings, principal: GuardsReadPrincipal):
    """ADR 0078, rule 6. The key only hands the approval in: what counts is the
    signature, checked like any other, under the approval policy's rule for
    ``guards.clear``."""
    gate = _guards()
    core = getattr(state.get("engine"), "engine", state.get("engine"))
    approvals = getattr(core, "approvals", None)
    if approvals is None:
        raise HTTPException(
            status_code=422,
            detail="findings are cleared by an approver, and no approver trust bundle "
            "is pinned (PV_APPROVER_TRUST_BUNDLE)",
        )
    from agent_dna.action_v01 import execution_action_digest

    reader = str(principal.agent_id)
    wanted = set(req.findings)
    found = gate.open_among(req.guard, wanted)
    if len(found) != len(wanted):
        raise HTTPException(status_code=409, detail="not all of these are open")
    action = clearing(
        req.guard,
        found,
        because=req.because,
        reader=reader,
        organisation=approvals.organisation_id,
    )
    verdict = approvals.consider(
        req.approval,
        context=ApprovalContext(
            expected_action_digest=execution_action_digest(action),
            requester_identities=frozenset({reader}),
        ),
        agent_id=reader,
        capability=GUARDS_CLEAR,
    )
    if not verdict.ok:
        raise HTTPException(status_code=403, detail=verdict.refusal)
    if not gate.ledger.clear(
        req.guard,
        wanted,
        because=req.because,
        approval=str(verdict.artifact_digest),
        approvers=verdict.approver_principals,
        now=_time.time(),
    ):
        raise HTTPException(status_code=409, detail="not all of these are open")
    return {"cleared": sorted(wanted)}


@app.get("/v1/channels/messages/{record_hash}")
def channel_message(record_hash: str, principal: MessagesPrincipal):
    """ADR 0063: one kept message, for a messages-scope key only. The read
    is itself a signed channel event naming the key."""
    message = _channel_ledger().read_message(
        _message_hash(record_hash), reader=principal.agent_id or ""
    )
    if message is None:
        raise HTTPException(
            status_code=404,
            detail="no kept message for that record: never kept, expired or erased",
        )
    return message


@app.delete("/v1/channels/messages/{record_hash}")
def erase_channel_message(record_hash: str, principal: MessagesPrincipal):
    """ADR 0063: erase one kept message early. The record, its digest and
    the write event stay; the erasure is a signed event of its own."""
    sealed = _channel_ledger().erase_message(
        _message_hash(record_hash), by=principal.agent_id or ""
    )
    if sealed is None:
        raise HTTPException(
            status_code=404,
            detail="no kept message for that record: never kept, expired or erased",
        )
    return {"erased": _message_hash(record_hash), "erase_event": sealed}


@app.get("/v1/channels/events", dependencies=[Depends(require_audit_or_full_key)])
def channel_events(after: int = 0, limit: int = 500):
    """ADR 0063: the channel event chain, oldest first, without content."""
    if after < 0 or not 1 <= limit <= 1000:
        raise HTTPException(
            status_code=422, detail="after must be >= 0 and limit 1 to 1000"
        )
    events = _channel_ledger().export_events(after=after, limit=limit)
    return {"spec": "pv-channel-event/0.1", "events": events}


def _memory() -> MemoryLedger:
    gate: MemoryGate | None = state.get("memory")
    if gate is None:
        raise HTTPException(
            status_code=404, detail=f"{CHANNELS_ENV} is not set; there is no memory"
        )
    return gate.ledger


@app.get("/v1/memory/events", dependencies=[Depends(require_audit_or_full_key)])
def memory_events(after: int = 0, limit: int = 500):
    """ADR 0079: who wrote which entry when, and who approved it. Names and digests, no
    text."""
    if after < 0 or not 1 <= limit <= 1000:
        raise HTTPException(
            status_code=422, detail="after must be >= 0 and limit 1 to 1000"
        )
    events = _memory().export(after=after, limit=limit)
    return {"spec": MEMORY_EVENT_SPEC, "events": events}


@app.delete("/v1/memory/{channel}/{entry:path}")
def erase_memory(channel: str, entry: str, principal: MessagesPrincipal):
    """ADR 0079: end an entry without its owner, for a request to delete personal data
    or for a text that was changed in the database. The log keeps its digest."""
    try:
        erased = _memory().erase(
            channel, entry, by=str(principal.agent_id), now=_time.time()
        )
    except MemoryTamperedError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not erased:
        raise HTTPException(status_code=404, detail="nothing is kept under this name")
    return {"erased": entry}


@app.get("/v1/envelope/{record_hash}", dependencies=[Depends(require_api_key)])
def envelope(record_hash: str):
    env = state["recorder"].envelopes.get(record_hash)
    if env is None and hasattr(state["store"], "get_envelope"):
        env = state["store"].get_envelope(record_hash)
    if env is None:
        raise HTTPException(
            status_code=404,
            detail="no envelope for this hash (unsigned mode or unknown "
            "hash; envelopes are persisted transactionally with "
            "their records and survive restart)",
        )
    return {"envelope": env}


def _verify_runtime_signatures() -> dict[str, object]:
    runtime = state["runtime"]
    trusted_keys = runtime.trusted_public_keys
    records = list(state["store"].iter_decisions())

    result: dict[str, object] = {
        "mode": "trusted" if state.get("signer") is not None else "disabled",
        "trusted_key_count": len(trusted_keys),
        "records_seen": len(records),
        "valid_envelopes": 0,
        "missing_envelopes": 0,
        "invalid_envelopes": 0,
        "verified": None,
    }

    if state.get("signer") is None:
        return result

    valid = 0
    missing = 0
    invalid = 0

    for record in records:
        record_hash = record["record_hash"]
        envelope = state["store"].get_envelope(record_hash)

        if envelope is None:
            missing += 1
        elif verify_trusted_envelope(
            envelope,
            record_hash,
            trusted_keys=trusted_keys,
        ):
            valid += 1
        else:
            invalid += 1

    result.update(
        {
            "valid_envelopes": valid,
            "missing_envelopes": missing,
            "invalid_envelopes": invalid,
            "verified": missing == 0 and invalid == 0,
        }
    )
    return result


@app.get("/v1/verify", dependencies=[Depends(require_audit_or_full_key)])
def verify():
    chains = _graph().verify_all()
    stored = _verify_stored_records()
    return {
        "chains": chains,
        "chain_integrity_verified": all(chains.values())
        and stored["hash_mismatches"] == 0,
        # Re-read from the decision store on every call. The chain check
        # above runs over records loaded at startup, so an edit made to the
        # database afterwards that kept the stored hash was reported intact
        # until the next restart.
        "stored_records": stored,
        "signatures": _verify_runtime_signatures(),
        "not_verified": (
            "completeness (records removed from the end are not visible "
            "here: use a checkpoint)"
            + (
                ""
                if state.get("signer") is not None
                else "; origin (signing is off, so a record rewritten with its "
                "hash recomputed passes)"
            )
        ),
    }


def _verify_stored_records() -> dict[str, int]:
    seen = mismatches = 0
    for record in state["store"].iter_decisions():
        seen += 1
        body = {k: v for k, v in record.items() if k != "record_hash"}
        try:
            canonical = _pv_json.dumps(
                body, sort_keys=True, separators=(",", ":"), allow_nan=False
            )
            ok = hashlib.sha256(canonical.encode()).hexdigest() == record.get(
                "record_hash"
            )
        except (TypeError, ValueError):
            ok = False
        mismatches += not ok
    return {"records_seen": seen, "hash_mismatches": mismatches}


def _temporary_export(exporter, filename: str) -> FileResponse:
    fd, tmp_path = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd)
    path = Path(tmp_path)

    try:
        exporter(path)
    except Exception:
        path.unlink(missing_ok=True)
        raise

    return FileResponse(
        path,
        media_type="application/x-ndjson",
        filename=filename,
        background=BackgroundTask(path.unlink, missing_ok=True),
    )


@app.get("/v1/audit/export", dependencies=[Depends(require_audit_or_full_key)])
def audit_export():
    return _temporary_export(
        state["store"].export_jsonl,
        "privatevault_audit.jsonl",
    )


@app.get(
    "/v1/audit/envelopes",
    dependencies=[Depends(require_audit_or_full_key)],
)
def audit_envelope_export():
    return _temporary_export(
        state["store"].export_envelopes_jsonl,
        "privatevault_envelopes.jsonl",
    )


@app.get("/v1/audit/export/signed")
def audit_export_signed(
    principal: Annotated[Principal, Depends(require_audit_or_full_key)],
):
    """The audit export and its signed manifest, as one zip (ADR 0057).

    ``records.jsonl`` is what ``GET /v1/audit/export`` returns; ``manifest.json``
    names its SHA-256, its record count, when and for whom it was exported,
    signed with the runtime's key: hybrid Ed25519 + ML-DSA-65 when
    ``PV_RECEIPT_PQ_SIGNING_KEY`` is set. ``verify_records.py records.jsonl
    --manifest manifest.json --trusted-key ...`` checks it. Refused without a
    signing key: an unsigned manifest proves nothing about custody."""
    from agent_dna.export_manifest import create_export_manifest

    signer = state.get("signer")
    if signer is None:
        raise HTTPException(
            status_code=503,
            detail=(
                "no signing key: a signed export needs PV_RECEIPT_SIGNING_KEY "
                "(and PV_RECEIPT_PQ_SIGNING_KEY for a post-quantum signature)"
            ),
        )
    workdir = Path(tempfile.mkdtemp(prefix="pv-signed-export-"))
    try:
        records = Path(state["store"].export_jsonl(workdir / "records.jsonl"))
        with open(records, encoding="utf-8") as handle:
            count = sum(1 for line in handle if line.strip())
        manifest = create_export_manifest(
            records, count, requested_by=principal.agent_id, signer=signer
        )
        bundle = workdir / "privatevault_audit_signed.zip"
        with zipfile.ZipFile(bundle, "w", compression=zipfile.ZIP_DEFLATED) as out:
            out.write(records, "records.jsonl")
            out.writestr(
                "manifest.json",
                _pv_json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n",
            )
    except Exception:
        shutil.rmtree(workdir, ignore_errors=True)
        raise
    return FileResponse(
        bundle,
        media_type="application/zip",
        filename=bundle.name,
        background=BackgroundTask(shutil.rmtree, workdir, ignore_errors=True),
    )


@app.get(
    "/v1/audit/checkpoint",
    dependencies=[Depends(require_audit_or_full_key)],
)
def audit_checkpoint(version: int = 1):
    """Signed commitment to every record the store holds right now.

    Fetch it on a schedule and keep it somewhere this service cannot
    write. ``verify_records.py --checkpoint`` then refuses any later export
    that does not extend it, which is how removed records are detected.
    ``?version=2`` adds the log's origin and a Merkle root, which witnesses
    and single-decision proofs check against (ADR 0054).
    """
    from agent_dna.checkpoint import checkpoint_for_store

    if version not in (1, 2):
        raise HTTPException(status_code=400, detail="version is 1 or 2")
    return checkpoint_for_store(
        state["store"], signer=state.get("signer"), version=version
    )


@app.get(
    "/v1/audit/checkpoint/latest",
    dependencies=[Depends(require_audit_or_full_key)],
)
def audit_latest_checkpoint():
    """The newest scheduled checkpoint (``PV_CHECKPOINT_EVERY``, ADR 0056),
    signed once when it was made: what ``agent_dna.publisher --latest``
    takes to witnesses. Reading it signs nothing. 404 until the first."""
    store = state["store"]
    latest = (
        store.log_latest_checkpoint()
        if hasattr(store, "log_latest_checkpoint")
        else None
    )
    if latest is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "no scheduled checkpoint yet; set PV_CHECKPOINT_EVERY, or use "
                "GET /v1/audit/checkpoint for one made now"
            ),
        )
    return latest


@app.get(
    "/v1/audit/proof/inclusion",
    dependencies=[Depends(require_audit_or_full_key)],
)
def audit_inclusion_proof(record_hash: str, tree_size: int):
    """RFC 9162 proof that one record is among the first ``tree_size``,
    checked against a version 2 checkpoint of that size
    (``tools/verify_inclusion.py``)."""
    from agent_dna import log_tree
    from agent_dna.checkpoint import inclusion_proof_for, store_record_hashes

    store = state["store"]
    try:
        if hasattr(store, "log_batch"):  # from the kept tree (ADR 0056)
            return log_tree.inclusion(store, record_hash.lower(), tree_size)
        return inclusion_proof_for(
            store_record_hashes(store), record_hash.lower(), tree_size
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get(
    "/v1/audit/proof/consistency",
    dependencies=[Depends(require_audit_or_full_key)],
)
def audit_consistency_proof(first: int, second: int):
    """RFC 9162 proof that the first ``first`` records are a prefix of the
    first ``second``: what a witness checks before countersigning."""
    from agent_dna import log_tree
    from agent_dna.checkpoint import consistency_proof_for, store_record_hashes

    store = state["store"]
    try:
        if hasattr(store, "log_batch"):  # from the kept tree (ADR 0056)
            return log_tree.consistency(store, first, second)
        return consistency_proof_for(store_record_hashes(store), first, second)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------- checkpoint exchange (ADR 0072) ------------------------------------------

CHECKPOINT_PEERS_ENV = "PV_CHECKPOINT_PEERS_FILE"


def _start_checkpoint_exchange(runtime: Any) -> None:
    """ADR 0072: attach the peers' pinned log keys, or refuse to start."""
    from agent_dna.checkpoint import DEFAULT_ORIGIN, ORIGIN_ENV
    from agent_dna.checkpoint_exchange import CheckpointExchangeStore
    from agent_dna.witness import load_policies

    state["checkpoint_exchange"] = None
    path = os.getenv(CHECKPOINT_PEERS_ENV, "").strip()
    if not path:
        runtime.composition["checkpoint_exchange"] = {
            "status": "not_configured",
            "detail": f"set {CHECKPOINT_PEERS_ENV} to exchange checkpoints",
        }
        return
    try:
        peers = load_policies(path)
    except (OSError, ValueError, AttributeError) as exc:
        raise RuntimeError(f"{CHECKPOINT_PEERS_ENV}: {exc}") from exc
    own = os.getenv(ORIGIN_ENV, DEFAULT_ORIGIN)
    if own == DEFAULT_ORIGIN or own in peers or not peers:
        raise RuntimeError(
            f"{CHECKPOINT_PEERS_ENV} needs at least one peer, and {ORIGIN_ENV} "
            "set to this organisation's own log name, which no peer uses"
        )
    location = _durable_location(runtime, "checkpoint_exchange")
    if location is None or runtime.signer is None:
        raise RuntimeError(
            f"{CHECKPOINT_PEERS_ENV} is set but checkpoints are not signed "
            "(PV_RECEIPT_SIGNING_KEY) or the store is not durable"
        )
    state["checkpoint_exchange"] = CheckpointExchangeStore(location, peers)
    runtime.composition["checkpoint_exchange"] = {
        "status": "attached",
        "origin": own,
        "peers": sorted(peers),
    }


def _checkpoint_exchange() -> Any:
    exchange = state.get("checkpoint_exchange")
    if exchange is None:
        raise HTTPException(
            status_code=404, detail="checkpoint exchange is not configured"
        )
    return exchange


class PeerCheckpointRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checkpoint: dict[str, Any]
    consistency_proof: list[str] = Field(default_factory=list, max_length=128)


class DisputeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["ACKNOWLEDGED", "RESOLVED"]
    note: str = Field(min_length=1, max_length=2000)


@app.get("/v1/peers/checkpoint")
def own_peer_checkpoint(principal: PeersPrincipal, since: int = 0):
    """ADR 0072: this log's checkpoint, and the proof that it extends the
    tree of ``since`` records the peer holds. The answer is the body the
    peer's own ``POST /v1/peers/checkpoints`` takes."""
    from agent_dna import log_tree
    from agent_dna.checkpoint import (
        checkpoint_for_store,
        consistency_proof_for,
        store_record_hashes,
    )

    _checkpoint_exchange()
    store = state["store"]
    checkpoint = checkpoint_for_store(store, signer=state["signer"], version=2)
    size = checkpoint["record_count"]
    if not 0 <= since <= size:
        raise HTTPException(
            status_code=400, detail=f"since must be between 0 and {size}"
        )
    proof: list[str] = []
    if 0 < since < size:
        found = (
            log_tree.consistency(store, since, size)
            if hasattr(store, "log_batch")
            else consistency_proof_for(store_record_hashes(store), since, size)
        )
        proof = found["proof"]
    return {"checkpoint": checkpoint, "consistency_proof": proof}


@app.post("/v1/peers/checkpoints")
def receive_peer_checkpoint(req: PeerCheckpointRequest, principal: PeersPrincipal):
    """ADR 0072: keep a peer log's signed checkpoint. 409 when it is refused
    (nothing is kept) or when it proves a split view (a dispute is opened)."""
    from agent_dna.checkpoint_exchange import CheckpointRefused

    exchange = _checkpoint_exchange()
    try:
        outcome = exchange.receive(
            req.checkpoint,
            req.consistency_proof,
            submitted_by=principal.agent_id or "peer",
            received_at=_datetime.now(UTC).isoformat(),
        )
    except CheckpointRefused as exc:
        raise HTTPException(
            status_code=409,
            detail={"reason": str(exc), "held_tree_size": exc.held_size},
        ) from exc
    if outcome.equivocation:
        _log.error(
            "peer log %s showed two histories at size %s: dispute %s",
            req.checkpoint.get("origin"),
            outcome.tree_size,
            outcome.dispute_id,
        )
        raise HTTPException(
            status_code=409,
            detail={"reason": outcome.reason, "dispute_id": outcome.dispute_id},
        )
    return {"status": outcome.reason, "tree_size": outcome.tree_size}


@app.get("/v1/peers/checkpoints", dependencies=[Depends(require_audit_or_full_key)])
def peer_checkpoint_heads():
    """ADR 0072: the newest tree held for each peer log."""
    return {"peers": _checkpoint_exchange().heads()}


@app.get("/v1/peers/disputes", dependencies=[Depends(require_audit_or_full_key)])
def peer_disputes(state: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"] | None = None):
    """ADR 0072: split views, each with both signed checkpoints."""
    return {"disputes": _checkpoint_exchange().list_disputes(state)}


@app.post("/v1/peers/disputes/{dispute_id}")
def update_peer_dispute(
    dispute_id: str,
    req: DisputeUpdateRequest,
    principal: Annotated[Principal, Depends(require_api_key)],
):
    """ADR 0072: an operator acknowledges or resolves a dispute, with a note."""
    try:
        _checkpoint_exchange().update_dispute_state(
            dispute_id=dispute_id,
            state=req.state,
            updated_by=principal.agent_id or "operator",
            updated_at=_datetime.now(UTC).isoformat(),
            note=req.note,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="unknown dispute") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"dispute_id": dispute_id, "state": req.state}


# ---------- misc -------------------------------------------------------------------


@app.get("/")
def root():
    return {
        "product": "PrivateVault Agent DNA",
        "category": "Decision Security Platform",
        "deployment": "single-tenant self-hosted",
        "enforcement": "POST /v1/decide (200 allow / 202 approval / 403 block)",
        "ops": {
            "health": "GET /health",
            "ready": "GET /ready",
            "metrics": "GET /metrics",
            "summary": "GET /v1/ops/summary",
            "console": "operator dashboard (compose profile: platform)",
        },
        "calibration": _calibration_summary(),
        "certification": "none — see docs/WHAT-WE-DO-NOT-CLAIM.md",
        "signing": (
            {
                "algorithm": "Ed25519",
                "public_key": state["signer"].public_key,
                # ADR 0050: what an auditor pins as --trusted-pq-key-id;
                # export manifests are signed the same way (ADR 0057), and
                # with PV_HYBRID_RECORDS=1 every record too (ADR 0058)
                **(
                    {
                        **{
                            kind: {
                                "algorithm": "Ed25519+ML-DSA-65",
                                "pq_key_id": state["signer"].pq_key_id,
                            }
                            for kind in _hybrid_signed_kinds()
                        },
                        "pq_backend": getattr(
                            state["signer"].pq_signer, "backend", "custody"
                        ),
                    }
                    if getattr(state["signer"], "pq_key_id", None)
                    else {}
                ),
            }
            if state.get("signer")
            else "disabled"
        ),
        "post_quantum_tls": _post_quantum_tls_summary(),
        "status": "running",
        "started_at": state.get("started_at"),
    }


def _hybrid_signed_kinds() -> tuple[str, ...]:
    """What the ML-DSA-65 key co-signs in this deployment."""
    recorder = state.get("recorder")
    records = ("records",) if getattr(recorder, "hybrid_records", False) else ()
    return ("checkpoints", "export_manifests", *records)


def _calibration_summary() -> str:
    """What GET / says about the drift profile. Synthetic unless a log was fit."""
    runtime = state.get("runtime")
    entry = runtime.composition.get("calibration") if runtime is not None else None
    summary = entry.get("summary") if isinstance(entry, dict) else None
    if isinstance(summary, str) and summary:
        return summary
    return "synthetic behavioral profile — pilot trace pending"


def _post_quantum_tls_summary() -> dict[str, Any] | str:
    """ADR 0055, without the OpenSSL version: that, and the groups offered,
    are in the authenticated GET /v1/runtime."""
    runtime = state.get("runtime")
    entry = runtime.composition.get("post_quantum_tls") if runtime else None
    if not entry:
        return "unknown"
    return {
        "ml_kem": entry["status"] == "attached",
        "self_test_group": entry["group"],
        "required": entry["required"] == "true",
    }


@app.get("/health")
def health():
    """Liveness: process is up. Prefer /ready for orchestration gates."""
    return {"status": "healthy"}


@app.get("/ready")
def ready():
    """Readiness: store accepts queries and auth posture is known."""
    store = state.get("store")
    if store is None:
        set_ready(False)
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "reason": "store_uninitialized"},
        )
    try:
        store.ping()
    except Exception as exc:
        set_ready(False)
        _log.error("readiness: store ping failed", exc_info=exc)
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "reason": "store_unavailable",
                "detail": type(exc).__name__,
            },
        )
    # A quorum that cannot be recorded as spent cannot clear: say so here
    # instead of reporting ready while every vote is held.
    core = getattr(state.get("engine"), "engine", state.get("engine"))
    ledger_problem = None
    for level in ("consensus", "delegation"):
        probe = getattr(getattr(core, level, None), "health", None)
        ledger_problem = probe() if callable(probe) else None
        if ledger_problem is not None:
            break
    if ledger_problem is not None:
        set_ready(False)
        _log.error("readiness: quorum ledger unavailable: %s", ledger_problem)
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "reason": "quorum_ledger_unavailable"},
        )
    set_ready(True)
    reg = state.get("apikeys")
    auth_enabled = isinstance(reg, ApiKeyRegistry) and reg.enabled
    return {
        "status": "ready",
        "auth_enabled": auth_enabled,
        "signing_enabled": state.get("signer") is not None,
        "db_path": str(getattr(store, "path", "")),
        "started_at": state.get("started_at"),
    }


def _aggregate_monitor_metrics() -> dict[str, Any]:
    merged = MetricsExporter()
    for monitor in state.get("monitors", {}).values():
        metrics = getattr(monitor, "metrics", None)
        if isinstance(metrics, MetricsExporter):
            merged.merge(metrics)
    return merged.summary()


@app.get("/v1/ops/summary", dependencies=[Depends(require_audit_or_full_key)])
def ops_summary():
    """Operator-facing JSON metrics (audit or full scope)."""
    summary = _aggregate_monitor_metrics()
    return {
        "product": "PrivateVault Agent DNA",
        "ready": True,
        "auth_enabled": isinstance(state.get("apikeys"), ApiKeyRegistry)
        and state["apikeys"].enabled,
        "agents_monitored": len(state.get("monitors", {})),
        "metrics": summary,
        "started_at": state.get("started_at"),
    }


@app.get("/metrics")
def prometheus_metrics():
    """Prometheus scrape endpoint.

    Prefer prometheus_client counters wired from RuntimeMonitor; fall back to
    in-process monitor aggregates so the endpoint never 500s. Metrics never
    authorize.
    """
    generated = _prom_generate_latest()
    if generated is not None:
        body, content_type = generated
        return Response(content=body, media_type=content_type)

    summary = _aggregate_monitor_metrics()
    lines = [
        "# HELP pv_decisions_total Decisions recorded by verdict.",
        "# TYPE pv_decisions_total counter",
    ]
    for verdict, n in sorted(summary.get("verdict_distribution", {}).items()):
        safe = str(verdict).replace('"', "")
        lines.append(f'pv_decisions_total{{verdict="{safe}"}} {int(n)}')
    lines.extend(
        [
            "# HELP pv_ready 1 when the process reports ready.",
            "# TYPE pv_ready gauge",
            f"pv_ready {1 if state.get('store') is not None else 0}",
        ]
    )
    body = ("\n".join(lines) + "\n").encode()
    return Response(
        content=body,
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# --------------------------------------------------------------------------
# /v1/authorize - mint a signed, single-use execution authorization.
#
# This is the bridge between an ALLOW and a permitted dispatch. It takes the
# wire-byte DIGEST, never the bytes, so payloads stay out of the control
# plane; the permit still binds exact bytes because the digest is a signed
# field the dispatch boundary recomputes.
# --------------------------------------------------------------------------
_PV_DIGEST = r"^sha256:[0-9a-f]{64}$"
_pv_signer_cache: dict[str, Any] = {}


class AuthorizeRequest(BaseModel):
    request_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    organisation_id: str = Field(min_length=1)

    # Required reference to a sealed decision — at least one must be set.
    # There is no flag that disables this binding.
    decision_id: str | None = Field(default=None, min_length=1)
    record_hash: str | None = Field(default=None, min_length=1)

    action: dict[str, Any]
    dispatch: dict[str, Any]

    expected_wire_bytes_digest: str = Field(pattern=_PV_DIGEST)
    expected_wire_bytes_length: int = Field(ge=0)
    expected_peer_identity_digest: str = Field(pattern=_PV_DIGEST)
    # The TLS client key that will present this permit (ADR 0022). Required
    # when PV_PRESENTER_BUNDLE is set, and must be pinned there for the agent.
    presenter_identity_digest: str | None = Field(default=None, pattern=_PV_DIGEST)

    decision_receipt_digest: str = Field(pattern=_PV_DIGEST)
    approval_artifact_digest: str | None = Field(default=None, pattern=_PV_DIGEST)
    # ADR 0026: with PV_PERMIT_EVIDENCE=server (the secure-profile default)
    # the server fills these from the sealed decision; a caller may omit them
    # or repeat the sealed values, never replace them. With =caller they are
    # required and signed as the caller's assertions.
    authority_receipt_digest: str | None = Field(default=None, pattern=_PV_DIGEST)
    state_snapshot_digest: str | None = Field(default=None, pattern=_PV_DIGEST)
    policy_bundle_digest: str | None = Field(default=None, pattern=_PV_DIGEST)
    obligations_digest: str | None = Field(default=None, pattern=_PV_DIGEST)
    # Multi-agent authority boundary: when supplied, discover_loops must ALLOW
    security_events: list[dict[str, Any]] | None = None


def _pv_load_signer() -> dict[str, Any]:
    if _pv_signer_cache:
        return _pv_signer_cache

    key_path = os.environ.get("PV_EXECUTION_SIGNER_KEY", "")
    bundle_path = os.environ.get("PV_TRUST_BUNDLE", "")

    if not key_path or not bundle_path:
        raise HTTPException(
            status_code=503,
            detail="execution authorization signer is not configured",
        )

    try:
        # A seed file, or an awskms:/gcpkms: reference (agent_dna.key_custody).
        signing_key = signer_from_seed_file(key_path)
        trust_bundle = _pv_json.loads(Path(bundle_path).read_text())
    except (OSError, ValueError, KeyError, TypeError, SignerError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"signer material unreadable: {type(exc).__name__}",
        ) from exc

    # The key id comes from the bundle entry that IS this key, with the
    # signer usage; a key the bundle does not pin would mint permits that
    # every receiver rejects, so refuse instead.
    public = _pv_encode_public_key(signing_key)
    key_ids = [
        key.get("key_id")
        for key in trust_bundle.get("keys") or []
        if isinstance(key, dict)
        and key.get("public_key") == public
        and "execution_authorization_signer" in (key.get("usages") or [])
    ]
    if len(key_ids) != 1 or not key_ids[0]:
        raise HTTPException(
            status_code=503,
            detail="execution signer key is not pinned as execution_authorization_signer "
            "in PV_TRUST_BUNDLE",
        )

    _pv_signer_cache["signing_key"] = signing_key
    _pv_signer_cache["trust_bundle"] = trust_bundle
    _pv_signer_cache["key_id"] = key_ids[0]
    return _pv_signer_cache


def _pv_rfc3339(moment: _datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _authorize_refusal(status_code: int, reason_code: str, detail: str) -> NoReturn:
    raise HTTPException(
        status_code=status_code,
        detail={"reason_code": reason_code, "detail": detail},
    )


def _resolve_presenter(req: AuthorizeRequest) -> str | None:
    """The presenter to bind, checked against the pinned bundle."""
    bundle: PresenterBundle | None = state.get("presenter_bundle")
    requested = req.presenter_identity_digest
    if bundle is None:
        if requested is not None:
            _authorize_refusal(
                422,
                AUTHORIZE_PRESENTER_UNCONFIGURED,
                "presenter binding requested but PV_PRESENTER_BUNDLE is not "
                "configured; a caller-supplied presenter cannot be vouched for",
            )
        return None
    if requested is None:
        _authorize_refusal(
            403,
            AUTHORIZE_PRESENTER_REQUIRED,
            "presenter_identity_digest is required: every permit must name "
            "the TLS client key that will present it",
        )
    if bundle.organisation_id != req.organisation_id or requested not in bundle.allowed(
        req.agent_id
    ):
        _authorize_refusal(
            403,
            AUTHORIZE_PRESENTER_NOT_PINNED,
            "presenter_identity_digest is not pinned for this agent",
        )
    return requested


def _require_after_restore_point(record: dict[str, Any]) -> None:
    """After a restore, nothing sealed before it mints (ADR 0086). The rows that made a
    permit single-use may be missing, so a decision that already minted could mint again."""
    try:
        restored_at = restore_point(state["store"])
    except RestorePointError as exc:
        _authorize_refusal(
            403, AUTHORIZE_AUTHORITY_UNKNOWN, f"{exc}; nothing mints until it is fixed"
        )
    if restored_at is None:
        return
    try:
        sealed_at = float(record.get("timestamp"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        sealed_at = -_math.inf
    # The restore tool rounds up: the second of the restore is before it.
    if not sealed_at > restored_at:
        _authorize_refusal(
            403,
            AUTHORIZE_AUTHORITY_EXPIRED,
            "this decision was sealed at or before the restore point; decide again",
        )


def _require_untampered(record: dict[str, Any], store: Any) -> None:
    """The record a permit is minted from must be the record that was signed.

    Minting read the decision back from the database and trusted it. Anyone
    able to write to that database, with no signing key, could change a
    sealed expiry, graft another decision's seal, or turn a stored BLOCK
    into an ALLOW, and a signed permit was minted from the result. So, on
    every mint: recompute the record's hash from its stored contents, and
    check the stored signature over that hash against the keys this server
    trusts. An edit changes the hash; a recomputed hash has no signature.
    """
    stored_hash = record.get("record_hash")
    body = {k: v for k, v in record.items() if k != "record_hash"}
    try:
        canonical = _pv_json.dumps(
            body, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError):
        canonical = None
    if (
        canonical is None
        or not isinstance(stored_hash, str)
        or hashlib.sha256(canonical.encode()).hexdigest() != stored_hash
    ):
        _authorize_refusal(
            403,
            AUTHORIZE_RECORD_HASH_MISMATCH,
            "the stored decision does not match its own hash: the decision "
            "store was altered after this record was sealed",
        )
    runtime = state.get("runtime")
    trusted = getattr(runtime, "trusted_public_keys", None) or frozenset()
    signer = state.get("signer")
    if signer is not None:
        trusted = frozenset(trusted) | {signer.public_key}
    if not trusted:
        return  # signing is off: the hash check is all there is to do
    getter = getattr(store, "get_envelope", None)
    envelope = getter(stored_hash) if callable(getter) else None
    if not isinstance(envelope, dict) or not verify_trusted_envelope(
        envelope, stored_hash, trusted_keys=trusted
    ):
        _authorize_refusal(
            403,
            AUTHORIZE_RECORD_HASH_MISMATCH,
            "the stored decision carries no valid signature from a key this "
            "server trusts: it was not sealed by this deployment, or the "
            "decision store was altered",
        )


def _require_sealed_allow_for_authorize(req: AuthorizeRequest) -> dict[str, Any]:
    """Load and bind a sealed ALLOW; refuse with distinct reason codes."""
    if not req.decision_id and not req.record_hash:
        _authorize_refusal(
            422,
            AUTHORIZE_DECISION_REQUIRED,
            "decision_id and/or record_hash is required to mint",
        )

    store = state.get("store")
    if store is None or not hasattr(store, "get_decision"):
        raise HTTPException(
            status_code=503,
            detail="decision store is not available for authorize binding",
        )

    record: dict[str, Any] | None = None
    if req.decision_id:
        record = store.get_decision(req.decision_id)
    elif req.record_hash:
        record = store.get_decision_by_record_hash(req.record_hash)

    if record is None:
        _authorize_refusal(
            404,
            AUTHORIZE_DECISION_NOT_FOUND,
            "no sealed decision matches the supplied reference",
        )
    _require_untampered(record, store)
    _require_after_restore_point(record)

    bind_reason = bind_authorize_to_sealed_allow(
        record,
        agent_id=req.agent_id,
        decision_receipt_digest=req.decision_receipt_digest,
        action=req.action,
        dispatch=req.dispatch,
        expected_wire_bytes_digest=req.expected_wire_bytes_digest,
        expected_wire_bytes_length=req.expected_wire_bytes_length,
        record_hash=req.record_hash,
    )
    if bind_reason is not None:
        status = 404 if bind_reason == AUTHORIZE_DECISION_NOT_FOUND else 403
        _authorize_refusal(
            status,
            bind_reason,
            "authorize mint refused: sealed ALLOW binding failed",
        )
    return record


def _authorize_loop_gate(
    security_events: list[dict[str, Any]],
) -> dict[str, Any]:
    try:
        report = discover_loops(security_events, LoopPolicy(normalize_agent_ids=True))
    except LoopFormatError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"security_events rejected: {exc}",
        ) from exc
    loop_report = report.to_dict()
    if report.decision is not LoopDecision.ALLOW:
        raise HTTPException(
            status_code=403,
            detail={
                "triggered_by": "loop_discovery",
                "decision": report.decision.value,
                "report_id": report.report_id,
                "input_digest": report.input_digest,
                "findings": loop_report.get("findings", []),
            },
        )
    return loop_report


_NO_APPROVAL_DIGEST = "sha256:" + "0" * 64


def _revoked_grant_for(record: dict[str, Any]) -> str | None:
    """Grant id of a sealed decision if that grant is durably revoked."""
    if record.get("triggered_by") == TRIGGERED_BY_APPROVAL:
        return None  # approval_ref names an approval artifact, not a grant
    grant_id = record.get("approval_ref")
    engine = state.get("engine")
    authorizer = getattr(engine, "authorizer", None)
    ledger = getattr(authorizer, "revocation_ledger", None)
    if ledger is None or not isinstance(grant_id, str):
        return None
    return grant_id if ledger.is_revoked(grant_id) is not None else None


def _grant_expires_at(grant_id: str) -> float | None:
    authorizer = getattr(state.get("engine"), "authorizer", None)
    lookup = getattr(authorizer, "expires_at_of", None)
    if lookup is None:
        raise KeyError(grant_id)  # a grant id with no registry to vouch for it
    return lookup(grant_id)


def _authority_deadline_for(
    record: dict[str, Any], window: AuthorizationWindow
) -> AuthorityDeadline:
    store = state.get("store")
    stored = getattr(store, "approval_not_after", None)
    try:
        deadline = authority_deadline(
            record,
            decision_window_seconds=window.decision_window_seconds,
            approval_not_after=stored if stored is not None else (lambda _d: None),
            grant_expires_at=_grant_expires_at,
        )
    except AuthorityUnknownError as exc:
        _authorize_refusal(403, AUTHORIZE_AUTHORITY_UNKNOWN, str(exc))
    return _cap_by_delegation(record, deadline)


def _cap_by_delegation(
    record: dict[str, Any], deadline: AuthorityDeadline
) -> AuthorityDeadline:
    """A decision made under a delegation chain never outlives the chain,
    and does not survive the revocation of anyone in it.

    The decision seals the chain's expiry, links and parties. Before this,
    an ALLOW obtained just before its chain expired still minted a permit
    good for a full permit lifetime afterwards.
    """
    try:
        sealed = sealed_delegation(record.get("reason"))
    except ValueError as exc:
        _authorize_refusal(403, AUTHORIZE_AUTHORITY_UNKNOWN, str(exc))
    core = getattr(state.get("engine"), "engine", state.get("engine"))
    gate = getattr(core, "delegation", None)
    if sealed is None:
        # Belt and braces: where this deployment requires a chain for the
        # agent or capability, an ALLOW with no seal was not made under one
        # this server can vouch for, whichever path produced it.
        problem = (
            gate.unsealed_problem(
                str(record.get("agent_id")), str(record.get("capability"))
            )
            if gate is not None
            else None
        )
        if problem is not None:
            _authorize_refusal(403, AUTHORIZE_AUTHORITY_UNKNOWN, problem)
        return deadline
    revoked = gate.revocation_of(sealed) if gate is not None else None
    if revoked is not None:
        _authorize_refusal(
            403,
            AUTHORIZE_GRANT_REVOKED,
            f"the delegation behind this decision was revoked ({revoked})",
        )
    chain_end = _datetime.fromtimestamp(float(sealed["expires_at"]), UTC)
    if chain_end >= deadline.not_after:
        return deadline
    return AuthorityDeadline(
        not_after=chain_end,
        basis=f"delegation chain {sealed['chain'][:16]} expiry",
    )


def _require_declared_operation(
    record: dict[str, Any], req: AuthorizeRequest
) -> dict[str, str] | None:
    """ADR 0025: the sealed capability must declare this exact request."""
    registry: OperationRegistry | None = state.get("operation_registry")
    if registry is None:
        if _secure_profile_on():
            _authorize_refusal(
                403,
                AUTHORIZE_OPERATIONS_REQUIRED,
                "PV_SECURE_PROFILE requires PV_OPERATIONS_FILE to mint",
            )
        return None
    match = registry.check(str(record.get("capability")), req.action, req.dispatch)
    if not match.ok:
        _authorize_refusal(
            403,
            AUTHORIZE_OPERATION_NOT_DECLARED
            if match.reason_code == OPERATION_NOT_DECLARED
            else AUTHORIZE_OPERATION_MISMATCH,
            match.detail,
        )
    return {"operation_id": str(match.operation_id), "registry_digest": registry.digest}


def _require_own_statements(
    sealed: dict[str, str] | None, req: AuthorizeRequest
) -> None:
    """ADR 0085: in no mode does a caller say which statements a payment was allowed for."""
    stated = (sealed or {}).get("obligations_digest", NONE_DIGEST)
    if stated != NONE_DIGEST and req.obligations_digest not in (None, stated):
        _authorize_refusal(
            403,
            AUTHORIZE_EVIDENCE_MISMATCH,
            "obligations_digest names the statements that this payment was allowed for; "
            "omit it",
        )


def _permit_evidence_for(
    record: dict[str, Any], req: AuthorizeRequest
) -> tuple[dict[str, str], list[str]]:
    """ADR 0026: the four evidence references the permit will carry, and
    which of them are the caller's assertions rather than sealed values."""
    evidence = state.get("permit_evidence")
    if evidence is None:
        evidence = state["permit_evidence"] = _permit_evidence(
            state.get("operation_registry")
        )
    supplied = {
        "policy_bundle_digest": req.policy_bundle_digest,
        "authority_receipt_digest": req.authority_receipt_digest,
        "state_snapshot_digest": req.state_snapshot_digest,
        "obligations_digest": req.obligations_digest,
    }
    sealed = sealed_evidence(record)
    _require_own_statements(sealed, req)
    if evidence["mode"] != SERVER:
        # Legacy: a caller value is signed as given; an omitted one falls
        # back to the sealed value.
        chosen: dict[str, str] = {}
        missing = []
        for name, value in supplied.items():
            if value is not None:
                chosen[name] = value
            elif sealed is not None:
                chosen[name] = sealed[name]
            else:
                missing.append(name)
        if missing:
            _authorize_refusal(
                422,
                AUTHORIZE_EVIDENCE_REQUIRED,
                "this decision carries no sealed permit evidence; "
                "PV_PERMIT_EVIDENCE=caller requires " + ", ".join(missing),
            )
        asserted = [
            name
            for name, value in supplied.items()
            if value is not None and (sealed is None or value != sealed[name])
        ]
        return chosen, asserted
    if sealed is None:
        _authorize_refusal(
            403,
            AUTHORIZE_EVIDENCE_UNKNOWN,
            "this decision carries no sealed permit evidence (decided before "
            "ADR 0026, or not through /v1/decide); decide again",
        )
    if sealed["policy_bundle_digest"] != evidence["policy_bundle_digest"]:
        _authorize_refusal(
            403,
            AUTHORIZE_POLICY_CHANGED,
            "the policy, grants or operations configuration differs from the "
            "one that made this decision; decide again",
        )
    mismatch = first_mismatch(sealed, supplied)
    if mismatch is not None:
        _authorize_refusal(
            403,
            AUTHORIZE_EVIDENCE_MISMATCH,
            f"{mismatch.field} {mismatch.supplied} is not the sealed "
            f"{mismatch.sealed}; omit it to use the sealed value",
        )
    return sealed, []


def _new_finding(
    record: dict[str, Any], req: AuthorizeRequest, *, ask: bool
) -> str | None:
    """ADR 0078: what guards say now that this ALLOW was not sealed with, in words.
    An approval sealed with the record covers the findings it was signed for."""
    if state.get("guards") is None:
        return None
    match: OperationMatch | None = None
    registry: OperationRegistry | None = state.get("operation_registry")
    if registry is not None:
        match = registry.check(str(record.get("capability")), req.action, req.dispatch)
    try:
        request = request_of(req.agent_id, match, req.action.get("parameters"))
    except MoneyUnreadableError as exc:
        return f"{NAMES_UNREADABLE}: {exc}"
    sealed = posture_from_evidence(record.get("evidence"))
    look = _guards_look(request, questions=sealed_questions(sealed), ask=ask)
    if look is None:
        return None
    # Findings that hold are sealed in an ALLOW only when an approval covered them.
    return in_words(look.uncovered(approved_findings(sealed))) or None


def _bill_before_permit(
    record: dict[str, Any], req: AuthorizeRequest
) -> Mapping[str, Any] | None:
    """ADR 0082, rules 4 and 8: the bill that this permit pays, asked for once more."""
    gate: BillGate | None = state.get("bills")
    registry: OperationRegistry | None = state.get("operation_registry")
    sealed = posture_from_evidence(record.get("evidence")) or {}
    if gate is None or registry is None:
        for name, env in (("bill", BILLS_ENV), ("total", TOTALS_ENV)):
            if sealed.get(name):
                _authorize_refusal(
                    403,
                    AUTHORIZE_BILL_REFUSED,
                    f"this decision has a {name}, and {env} is unset; decide again",
                )
        return None
    match = registry.check(str(record.get("capability")), req.action, req.dispatch)
    try:
        return gate.before_permit(
            match,
            sealed,
            decision_id=record["decision_id"],
            action=req.action,
            dispatch=req.dispatch,
            payer=str(record.get("agent_id")),
        )
    except BillRefusedError as exc:
        _authorize_refusal(403, AUTHORIZE_BILL_REFUSED, str(exc))


@app.post("/v1/authorize")
def authorize(req: AuthorizeRequest, principal: FullPrincipal):  # noqa: C901
    """Issue execution authority bound to a sealed ALLOW and exact bytes."""

    _enforce_identity(principal, req.agent_id)
    record = _require_sealed_allow_for_authorize(req)
    if record.get("triggered_by") == TRIGGERED_BY_APPROVAL and (
        not req.approval_artifact_digest
        or req.approval_artifact_digest != record.get("approval_ref")
    ):
        # ADR 0020: the permit must name the approval that produced the ALLOW.
        _authorize_refusal(
            403,
            AUTHORIZE_APPROVAL_MISMATCH,
            "approval-triggered ALLOW mints only with its sealed approval digest",
        )
    if record.get("triggered_by") != TRIGGERED_BY_APPROVAL and (
        req.approval_artifact_digest not in (None, _NO_APPROVAL_DIGEST)
    ):
        # A permit must never claim a human approval that did not happen.
        # null or the all-zero placeholder (used by shipped partner and
        # receiver kits) both mean "no approval"; any real digest is refused.
        _authorize_refusal(
            403,
            AUTHORIZE_APPROVAL_MISMATCH,
            "approval_artifact_digest is only valid for an approval-triggered ALLOW",
        )

    revoked_grant = _revoked_grant_for(record)
    if revoked_grant is not None:
        _authorize_refusal(
            403,
            AUTHORIZE_GRANT_REVOKED,
            f"the grant behind this decision was revoked ({revoked_grant})",
        )
    suspension_of = getattr(state.get("store"), "suspension_of", None)
    suspended = suspension_of("agent", req.agent_id) if suspension_of else None
    if suspended is None and (running := state.get("runtime")) is not None:
        suspended = running.breaker.pre_gate(req.agent_id)
    if suspended is not None:
        # ADR 0068, 0085: an ALLOW sealed before the agent was stopped mints
        # nothing after it.
        _authorize_refusal(
            403,
            AUTHORIZE_AGENT_SUSPENDED,
            f"agent {req.agent_id} is suspended",
        )

    signer = _pv_load_signer()
    trust_bundle = signer["trust_bundle"]

    if req.organisation_id != trust_bundle["organisation_id"]:
        raise HTTPException(
            status_code=403,
            detail="organisation does not match the pinned trust bundle",
        )

    runtime = state.get("runtime")
    loop_required = bool(getattr(runtime, "loop_events_required", False))
    loop_report: dict[str, Any] | None = None
    loop_ran = False
    if req.security_events is not None:
        loop_report = _authorize_loop_gate(req.security_events)
        loop_ran = True
    elif loop_required:
        raise HTTPException(
            status_code=422,
            detail={
                "reason_code": AUTHORIZE_LOOP_EVENTS_REQUIRED,
                "detail": (
                    "security_events required when PV_LOOP_EVENTS_REQUIRED "
                    "is enabled; omit is not a skip"
                ),
            },
        )

    store = state.get("store")
    if store is None or not hasattr(store, "claim_or_replay_mint"):
        raise HTTPException(
            status_code=503,
            detail="mint claim ledger is not available",
        )

    window = state.get("authorization_window")
    if not isinstance(window, AuthorizationWindow):
        # Only reachable if the lifespan did not run; refuse rather than guess.
        raise HTTPException(
            status_code=503,
            detail="authorization window is not configured",
        )
    presenter = _resolve_presenter(req)
    now = _datetime.now(UTC)
    deadline = _authority_deadline_for(record, window)
    # Permit times are whole seconds; round the end down so the permit can
    # never be valid past it, and refuse when no whole second is left.
    authority_end = deadline.not_after.replace(microsecond=0)
    if now >= authority_end:
        _authorize_refusal(
            403,
            AUTHORIZE_AUTHORITY_EXPIRED,
            f"the authority behind this decision ended at "
            f"{_pv_rfc3339(authority_end)} ({deadline.basis}); decide again",
        )
    operation = _require_declared_operation(record, req)
    finding = _new_finding(record, req, ask=True)
    if finding is not None:
        _authorize_refusal(403, AUTHORIZE_GUARD_FINDING, f"decide again: {finding}")
    bill = _bill_before_permit(record, req)
    evidence, caller_asserted = _permit_evidence_for(record, req)
    # A permit never outlives the approval, grant or decision behind it.
    expires_at = _pv_rfc3339(
        min(now + _timedelta(seconds=window.ttl_seconds), authority_end)
    )
    minted_at = _pv_rfc3339(now)
    not_before = _pv_rfc3339(now - _timedelta(seconds=window.not_before_leeway_seconds))
    bindings = mint_bindings_digest(
        organisation_id=req.organisation_id,
        agent_id=req.agent_id,
        principal_id=principal.credential_fingerprint,
        action=req.action,
        dispatch=req.dispatch,
        expected_wire_bytes_digest=req.expected_wire_bytes_digest,
        expected_wire_bytes_length=req.expected_wire_bytes_length,
        expected_peer_identity_digest=req.expected_peer_identity_digest,
        decision_receipt_digest=req.decision_receipt_digest,
        authority_receipt_digest=evidence["authority_receipt_digest"],
        approval_artifact_digest=req.approval_artifact_digest,
        state_snapshot_digest=evidence["state_snapshot_digest"],
        policy_bundle_digest=evidence["policy_bundle_digest"],
        obligations_digest=evidence["obligations_digest"],
        expected_presenter_identity_digest=presenter,
    )

    def _mint_authorization() -> dict[str, Any]:
        unsigned = {
            "spec": _PV_EA_SPEC if presenter is None else _PV_EA_SPEC_V02,
            "canonicalization": _PV_CANON,
            "execution_authorization_id": f"eauth-{_uuid.uuid4()}",
            "organisation_id": req.organisation_id,
            "request_id": req.request_id,
            "issued_at": not_before,
            "not_before": not_before,
            "expires_at": expires_at,
            "nonce": _uuid.uuid4().hex,
            "decision_receipt_digest": req.decision_receipt_digest,
            "authority_receipt_digest": evidence["authority_receipt_digest"],
            "approval_artifact_digest": req.approval_artifact_digest,
            "action": req.action,
            "action_digest": _pv_sha256_digest(req.action),
            "expected_wire_bytes_digest": req.expected_wire_bytes_digest,
            "expected_wire_bytes_length": req.expected_wire_bytes_length,
            "expected_peer_identity_digest": req.expected_peer_identity_digest,
            "dispatch": req.dispatch,
            "state_snapshot_digest": evidence["state_snapshot_digest"],
            "policy_bundle_digest": evidence["policy_bundle_digest"],
            "trust_bundle_digest": _pv_sha256_digest(trust_bundle),
            "obligations_digest": evidence["obligations_digest"],
            "max_uses": 1,
            "signer_key_id": signer["key_id"],
        }
        if presenter is not None:
            unsigned["expected_presenter_identity_digest"] = presenter
        return _pv_sign_ea(unsigned, signer["signing_key"])

    try:
        mint_result = store.claim_or_replay_mint(
            decision_id=record["decision_id"],
            organisation_id=req.organisation_id,
            agent_id=req.agent_id,
            principal_id=principal.credential_fingerprint,
            bindings_digest=bindings,
            now=now,
            expires_at=expires_at,
            minted_at=minted_at,
            authorization_factory=_mint_authorization,
            trust_bundle=trust_bundle,
        )
    except sqlite3.OperationalError:
        _authorize_refusal(
            503,
            AUTHORIZE_STORE_UNAVAILABLE,
            "mint claim ledger is unavailable",
        )
    except sqlite3.DatabaseError:
        _authorize_refusal(
            503,
            AUTHORIZE_STORE_UNAVAILABLE,
            "mint claim ledger is unavailable",
        )
    except SignerError as exc:
        # KMS unreachable, refused, or answered with a bad signature: no
        # permit, and the mint claim rolled back with the transaction.
        _log.error("execution signer unavailable: %s", exc)
        _authorize_refusal(
            503,
            AUTHORIZE_SIGNER_UNAVAILABLE,
            "execution authorization signer is unavailable",
        )
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=422,
            detail="execution authorization rejected",
        ) from None
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="internal mint failure",
        ) from None

    mint_status = mint_result[0]
    authorization = mint_result[1]
    stored_bundle = mint_result[2] if len(mint_result) > 2 else None

    # Revocation that committed while this mint was being claimed: the
    # revoke scan may not have seen this permit, so suspend it here and
    # refuse to hand it out (grant_revocation module docstring).
    late_revocation = _revoked_grant_for(record)
    if late_revocation is not None and isinstance(authorization, dict):
        store.suspend(
            "authorization",
            str(authorization.get("execution_authorization_id")),
            reason=f"grant revoked during mint ({late_revocation})",
            suspended_by="authorize",
            suspended_at=minted_at,
        )
        _authorize_refusal(
            403,
            AUTHORIZE_GRANT_REVOKED,
            f"the grant behind this decision was revoked ({late_revocation})",
        )
    # So with a finding reported while this mint was being claimed. Who is asked was
    # asked a moment ago.
    late_finding = _new_finding(record, req, ask=False)
    if late_finding is not None and isinstance(authorization, dict):
        store.suspend(
            "authorization",
            str(authorization.get("execution_authorization_id")),
            reason="a guard's finding during mint",
            suspended_by="authorize",
            suspended_at=minted_at,
        )
        _authorize_refusal(
            403, AUTHORIZE_GUARD_FINDING, f"decide again: {late_finding}"
        )

    if mint_status == "conflict":
        _authorize_refusal(
            403,
            AUTHORIZE_PERMIT_BINDING_CONFLICT,
            "mint bindings do not match the live permit for this decision",
        )
    if mint_status == "consumed":
        _authorize_refusal(
            409,
            AUTHORIZE_PERMIT_ALREADY_CONSUMED,
            "the live permit for this decision has already been consumed",
        )
    if mint_status == "expired":
        _authorize_refusal(
            409,
            AUTHORIZE_PERMIT_EXPIRED,
            "the live permit for this decision has expired; recovery is deferred",
        )
    if mint_status == "indeterminate":
        _authorize_refusal(
            409,
            AUTHORIZE_PERMIT_INDETERMINATE,
            "an indeterminate outcome forbids another mint for this decision",
        )
    if mint_status == "missing_trust_bundle":
        _authorize_refusal(
            409,
            AUTHORIZE_PERMIT_TRUST_BUNDLE_MISSING,
            "stored permit is missing its original trust bundle",
        )
    if mint_status == "trust_bundle_digest_mismatch":
        _authorize_refusal(
            409,
            AUTHORIZE_PERMIT_TRUST_BUNDLE_DIGEST_MISMATCH,
            "stored trust bundle does not match the authorization digest",
        )
    if authorization is None:
        raise HTTPException(
            status_code=500,
            detail="mint claim returned no authorization",
        )
    if bill is not None:
        # The last step: from here on, no time frees this bill.
        permit_id = str(authorization.get("execution_authorization_id"))
        try:
            state["bills"].permit_given(
                bill,
                decision_id=record["decision_id"],
                permit_id=permit_id,
                permit_ends=str(authorization["expires_at"]),
            )
        except BillRefusedError as exc:
            store.suspend(
                "authorization",
                permit_id,
                reason="it was made too late to pay its bill",
                suspended_by="authorize",
                suspended_at=minted_at,
            )
            _authorize_refusal(403, AUTHORIZE_BILL_REFUSED, str(exc))

    body: dict[str, Any] = {
        "authorization": authorization,
        # ADR 0025: which declared operation this permit was checked against.
        "operation": operation,
        # ADR 0026: who chose the permit's four evidence references.
        "evidence": {
            "mode": state["permit_evidence"]["mode"],
            **evidence,
            "caller_asserted": caller_asserted,
        },
        "trust_bundle": stored_bundle if stored_bundle is not None else trust_bundle,
        "at_time": _pv_rfc3339(now),
        # Operator posture: whether loop discovery ran (EA schema is closed;
        # this sits beside the permit for adapter retention).
        "loop_discovery": {
            "required": loop_required,
            "ran": loop_ran,
        },
    }
    if loop_report is not None:
        body["loop_discovery"].update(
            {
                "decision": loop_report["decision"],
                "report_id": loop_report["report_id"],
                "input_digest": loop_report["input_digest"],
            }
        )
    return body
