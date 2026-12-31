"""
Production composition root (audit Commit set 3).

One builder constructs the ENTIRE enforcement stack; every transport
(HTTP API, MCP connector, future harnesses) consumes the same
ProductionRuntime. Before this existed, the HTTP API composed only
scorer+UAAL while grants, policy, consensus, economics, the breaker,
and cross-agent enforcement sat in the repo unwired -- components
that exist but are not composed protect nothing.

Attachment policy (honesty over surprise):
  * evidence-gated levels (UAAL, consensus, economics) attach ALWAYS
    -- absent evidence they skip, never silently pass, so attaching
    is free and truthful;
  * verdict-altering levels that require configuration (customer
    policy / OPA, capability grants) attach ONLY when configured --
    an empty grant registry would convert every ALLOW into
    REQUIRE_APPROVAL by surprise;
  * the circuit breaker attaches always with whatever thresholds are
    configured; unconfigured thresholds are inert (a breaker that
    never trips still provides pre-gate + manual-trip machinery);
  * behavioral invariants (learned, L1) require a trained profile and
    are not attached until one is configured -- stated in the
    manifest, not hidden.

The runtime carries a composition MANIFEST: exactly which levels are
attached, why the rest are not, and the calibration caveat (synthetic
scorer until a real execution trace is wired -- the openly stated
binding constraint). GET /v1/runtime serves it.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import checkpointer, pq_tls
from .apikeys import ApiKeyRegistry
from .circuit_breaker import BreakerConfig, CircuitBreaker, GuardedEngine
from .connector.adapters.exact_byte_http import (
    ExactByteHttpDispatcher,
    WitnessSigner,
)
from .connector.adapters.execution_trust import (
    DISPATCH_WITNESS_KEY_ENV,
    EXECUTION_TRUST_BUNDLE_ENV,
    load_execution_trust_bundle,
)
from .connector.adapters.sidecar_transport import TlsHttpsSidecarTransport
from .consensus import ConsensusChecker, ConsensusConfig
from .decision import DecisionEngine
from .decision_recorder import DecisionRecorder
from .economics import CostAnomalyChecker
from .grant_revocation import GrantRevocationLedger
from .grant_spend import GrantSpendLedger
from .grants import GrantRegistry
from .money import Money, parse_money
from .multi_agent_security.gate import DelegationGate
from .multi_agent_security.nonce_ledger import PostgresNonceLedger, SqliteNonceLedger
from .open_authorizer import OpenAuthorizer
from .pg_compat import PgCompatConnection, is_database_url
from .runtime import RuntimeMonitor
from .scorer import DriftScorer
from .signer_python import (
    KEY_ENV,
    TRUSTED_KEYS_ENV,
    ReceiptSigner,
    parse_trusted_keys,
    pq_key_alone,
)
from .sqlite_store import SQLiteDecisionStore

if TYPE_CHECKING:
    from .pg_store import PostgresDecisionStore

    DecisionStoreBackend = SQLiteDecisionStore | PostgresDecisionStore
from .uaal_layer import UAALConstraintChecker


def _env_flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).lower() in ("1", "true", "yes", "on")


def _env_float(name: str) -> float | None:
    v = os.getenv(name)
    return float(v) if v not in (None, "") else None


def _env_cap(name: str) -> float | Money | None:
    """``2000000``, or with its currency (ADR 0077): ``INR 2000000``."""
    v = (os.getenv(name) or "").strip()
    return parse_money(v) if v[:1].isalpha() else _env_float(name)


def _env_int(name: str) -> int | None:
    v = os.getenv(name)
    return int(v) if v not in (None, "") else None


def _csv_frozenset(name: str) -> frozenset[str]:
    raw = os.getenv(name, "")
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


@dataclass
class RuntimeConfig:
    db_path: str = "data/privatevault.db"
    database_url: str | None = None  # PV_DATABASE_URL: decision ledger on PostgreSQL
    database_pool_size: int = 10  # PV_DATABASE_POOL_SIZE, per process
    database_timeout: float = 5.0  # PV_DATABASE_TIMEOUT: wait for a connection (s)
    keys_file: str | None = None
    policy_file: str | None = None  # customer YAML/JSON rules
    # Operator-pinned quorum: voter roster, weights, threshold, required_for.
    consensus_file: str | None = None
    # SQLite file shared by every replica, so a cleared quorum is single-use
    # across all of them. Unset: single-use holds per process only.
    consensus_nonce_db: str | None = None
    # Operator-pinned delegation roots, agent keys, audience and where a
    # chain is mandatory. Unset: delegation is not checked on /v1/decide.
    delegation_file: str | None = None
    opa_endpoint: str | None = None  # OPA adapter (policy_file wins)
    opa_policy_path: str = "agent/governance"
    opa_deadline: float = 1.0  # TOTAL budget, all retries
    opa_cache_ttl: int = 0  # = max policy revocation lag
    opa_token: str | None = None
    opa_client_cert: str | None = None
    opa_client_key: str | None = None
    opa_ca_bundle: str | None = None
    opa_bundle_path: str | None = None  # degraded air-gapped fallback
    replay_fields: list | None = None  # opt-in retrospective-replay input allowlist
    replay_db: str | None = None
    grants_file: str | None = None  # JSON list of capability grants
    multi_writer: bool = False
    breaker_db: str | None = None  # default: <db_path>.breaker.db
    breaker_max_decisions: int | None = None
    breaker_window_seconds: float = 60.0
    breaker_max_amount: float | Money | None = None
    breaker_max_refusals: int | None = None
    breaker_groups_file: str | None = None  # JSON {groups, group_volume_caps}
    trusted_public_keys: frozenset[str] = field(default_factory=frozenset)
    execution_trust_bundle_file: str | None = None
    # ADR 0020: operator-pinned approver keys (usage approval_signer).
    approver_trust_bundle_file: str | None = None
    approval_policy_file: str | None = None
    egress_allowed_destinations: frozenset[str] = field(default_factory=frozenset)
    egress_allowed_audiences: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_env(cls) -> RuntimeConfig:
        return cls(
            db_path=os.environ.get("PV_DB_PATH", "data/privatevault.db"),
            database_url=os.getenv("PV_DATABASE_URL") or None,
            database_pool_size=_env_int("PV_DATABASE_POOL_SIZE") or 10,
            database_timeout=_env_float("PV_DATABASE_TIMEOUT") or 5.0,
            keys_file=os.getenv("PV_API_KEYS_FILE"),
            policy_file=os.getenv("PV_POLICY_FILE"),
            consensus_file=os.getenv("PV_CONSENSUS_FILE") or None,
            consensus_nonce_db=os.getenv("PV_CONSENSUS_NONCE_DB") or None,
            delegation_file=os.getenv("PV_DELEGATION_FILE") or None,
            opa_endpoint=os.getenv("PV_OPA_ENDPOINT"),
            opa_policy_path=os.getenv("PV_OPA_POLICY_PATH", "agent/governance"),
            opa_deadline=_env_float("PV_OPA_DEADLINE") or 1.0,
            opa_cache_ttl=_env_int("PV_OPA_CACHE_TTL") or 0,
            opa_token=os.getenv("PV_OPA_TOKEN"),
            opa_client_cert=os.getenv("PV_OPA_CLIENT_CERT"),
            opa_client_key=os.getenv("PV_OPA_CLIENT_KEY"),
            opa_ca_bundle=os.getenv("PV_OPA_CA_BUNDLE"),
            opa_bundle_path=os.getenv("PV_OPA_BUNDLE"),
            replay_fields=(
                [
                    f.strip()
                    for f in os.environ["PV_REPLAY_FIELDS"].split(",")
                    if f.strip()
                ]
                if os.getenv("PV_REPLAY_FIELDS")
                else None
            ),
            replay_db=os.getenv("PV_REPLAY_DB"),
            grants_file=os.getenv("PV_GRANTS_FILE"),
            multi_writer=os.getenv("PV_MULTI_WRITER", "0") == "1",
            breaker_db=os.getenv("PV_BREAKER_DB"),
            breaker_max_decisions=_env_int("PV_BREAKER_MAX_DECISIONS"),
            breaker_window_seconds=_env_float("PV_BREAKER_WINDOW_SECONDS") or 60.0,
            breaker_max_amount=_env_cap("PV_BREAKER_MAX_AMOUNT"),
            breaker_max_refusals=_env_int("PV_BREAKER_MAX_REFUSALS"),
            breaker_groups_file=os.getenv("PV_BREAKER_GROUPS_FILE"),
            trusted_public_keys=parse_trusted_keys(os.getenv(TRUSTED_KEYS_ENV)),
            execution_trust_bundle_file=os.getenv(EXECUTION_TRUST_BUNDLE_ENV),
            approver_trust_bundle_file=os.getenv(APPROVER_TRUST_BUNDLE_ENV),
            approval_policy_file=os.getenv(APPROVAL_POLICY_ENV),
            egress_allowed_destinations=_csv_frozenset(
                "PV_EGRESS_ALLOWED_DESTINATIONS"
            ),
            egress_allowed_audiences=_csv_frozenset("PV_EGRESS_ALLOWED_AUDIENCES"),
        )


def _pq_signing_detail(signer: Any, recorder: Any) -> str:
    """What the ML-DSA-65 key co-signs, and with which implementation."""
    pq_signer = getattr(signer, "pq_signer", None)
    if pq_signer is None:
        return ""
    signs = "checkpoints, export manifests"
    if getattr(recorder, "hybrid_records", False):
        signs += " and every record"
    backend = getattr(pq_signer, "backend", "custody")
    return f", ML-DSA-65 co-signing {signs} ({backend})"


def _redact_dsn(dsn: str | None) -> str:
    """host:port/db of a PostgreSQL URL, never the password."""
    if not dsn:
        return ""
    from urllib.parse import urlsplit

    parts = urlsplit(dsn)
    host = parts.hostname or "?"
    port = f":{parts.port}" if parts.port else ""
    return f"{host}{port}{parts.path}"


def _agent_baselines(pool: Any) -> Any:
    if pool is None:
        return None
    from .pg_shared_state import PostgresAgentBaselines

    return PostgresAgentBaselines(pool)


def _cabi_windows(pool: Any) -> Any:
    if pool is None:
        return None  # in this process
    from .pg_shared_state import PostgresWindows

    return PostgresWindows(pool)


def _open_decision_store(cfg: RuntimeConfig) -> DecisionStoreBackend:
    if cfg.database_url:
        from .pg_store import PostgresDecisionStore

        return PostgresDecisionStore(
            cfg.database_url,
            max_size=cfg.database_pool_size,
            timeout=cfg.database_timeout,
        )
    return SQLiteDecisionStore(cfg.db_path)


@dataclass
class ProductionRuntime:
    engine: GuardedEngine
    recorder: DecisionRecorder
    store: DecisionStoreBackend
    signer: ReceiptSigner | None
    apikeys: ApiKeyRegistry
    breaker: CircuitBreaker
    replay: Any = None
    cross_agent: Any = None
    trusted_public_keys: frozenset[str] = field(default_factory=frozenset)
    composition: dict[str, dict[str, Any]] = field(default_factory=dict)
    loop_events_required: bool = False
    execution_trust_bundle: dict[str, Any] | None = None
    egress_sidecar: ExactByteHttpDispatcher | None = None
    lineage_db: Any = None  # PgCompatConnection on PostgreSQL; else store.path
    agent_baselines: Any = None  # PostgresAgentBaselines; None: per process
    # ADR 0056: scheduled checkpoints; the API starts the Checkpointer.
    checkpoint_schedule: checkpointer.Schedule | None = None

    def monitor(self) -> RuntimeMonitor:
        """A per-agent monitor bound to this runtime's recorder --
        mirrors both api/server._monitor_for and the connector
        middleware convention (one monitor per agent, caller-held)."""
        return RuntimeMonitor(self.engine, recorder=self.recorder)

    def middleware(self, cross_agent=None, shadow=None):
        """The canonical ConnectorMiddleware over this runtime.
        Requires an enabled key registry -- the middleware refuses to
        run open, by design. Defaults to this runtime's CABI enforcer."""
        from .connector import ConnectorMiddleware

        return ConnectorMiddleware(
            engine=self.engine,
            recorder=self.recorder,
            keys=self.apikeys,
            cross_agent=self.cross_agent if cross_agent is None else cross_agent,
            shadow=shadow,
        )


_BASELINE_CAPABILITY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")


def parse_baseline_capabilities(raw: str | None = None) -> list[str]:
    """Normalize PV_BASELINE_CAPABILITIES. Unset/empty → []. Invalid fails closed."""
    text = os.getenv("PV_BASELINE_CAPABILITIES", "") if raw is None else raw
    if not isinstance(text, str):
        raise ValueError("PV_BASELINE_CAPABILITIES: expected a comma-separated string")
    seen: set[str] = set()
    for part in text.split(","):
        cap = part.strip()
        if not cap:
            continue
        if not _BASELINE_CAPABILITY_RE.fullmatch(cap):
            raise ValueError(f"PV_BASELINE_CAPABILITIES: invalid capability {cap!r}")
        seen.add(cap)
    return sorted(seen)


def _baseline_capabilities() -> list[str]:
    """Optional extra capabilities for the synthetic drift baseline.

    Used by the Campfire evaluation so a granted sandbox write is not
    novelty-escalated. Unset in production: an explicit grant still
    leaves unknown capabilities subject to drift review.
    """
    return parse_baseline_capabilities()


def _train_scorer(
    extra_capabilities: list[str] | None = None,
) -> tuple[DriftScorer, dict[str, Any]]:
    """Synthetic profile, unless PV_PROFILE_TRACES names a log to fit.

    A path that yields no actions refuses to start. It does not fall
    back to the synthetic profile. The returned record is what the
    composition manifest and GET / say about calibration.
    """
    from .scan.calibrate import train_runtime_scorer

    return train_runtime_scorer(extra_capabilities or [])


def _stable_grant_id(
    entry: dict, granted_by: str, ordinals: dict[tuple[str, str, str], int]
) -> str:
    """Grant identity that survives restarts, so durable spend follows it.

    Derived from who/what/granted_by plus the entry's position among
    identical ones -- deliberately NOT from budget or expiry, so raising a
    budget or extending a grant does not reset what was already spent.
    Operators who reorder or split grants should set an explicit grant_id.
    """
    key = (str(entry["agent_id"]), str(entry["capability"]), str(granted_by))
    ordinal = ordinals.get(key, 0)
    ordinals[key] = ordinal + 1
    material = json.dumps([*key, ordinal], separators=(",", ":"))
    return "grant-" + hashlib.sha256(material.encode()).hexdigest()[:32]


def _attach_durable_spend(
    authorizer: object,
    cfg: RuntimeConfig,
    comp: dict[str, Any],
    store: DecisionStoreBackend | None = None,
) -> None:
    """Durable, cross-worker grant spend and revocation in the store's DB."""
    if isinstance(authorizer, GrantRegistry) and (
        authorizer.authorization_mode == "grants_file"
    ):
        if store is not None and hasattr(store, "pool"):
            from .pg_store import (
                PostgresGrantRevocationLedger,
                PostgresGrantSpendLedger,
            )

            authorizer.attach_spend_ledger(PostgresGrantSpendLedger(store.pool))
            authorizer.attach_revocation_ledger(
                PostgresGrantRevocationLedger(store.pool)
            )
            backend = "postgresql"
        else:
            authorizer.attach_spend_ledger(GrantSpendLedger(cfg.db_path))
            authorizer.attach_revocation_ledger(GrantRevocationLedger(cfg.db_path))
            backend = "sqlite"
        comp["authorization"]["spend"] = f"durable ({backend})"
        comp["authorization"]["revocation"] = f"durable ({backend})"


def _looks_like_legacy_grants(obj: dict) -> bool:
    return bool(obj) and all(
        isinstance(caps, dict)
        and caps
        and all(isinstance(e, dict) and "capability" in e for e in caps.values())
        for caps in obj.values()
    )


def _load_grants(path: str) -> GrantRegistry:
    """JSON list: [{agent_id, capability, granted_by?, expires_at?,
    budget?}, ...]. Malformed config fails the BUILD (loudly, at
    startup) -- never a silently empty authorizer."""
    entries = json.loads(Path(path).read_text())
    if isinstance(entries, dict) and _looks_like_legacy_grants(entries):
        raise ValueError(
            f"{path}: this is the legacy per-agent grants format "
            "{agent: {capability: {approved_by, environment, ...}}} (as in "
            "profiles/grants.json). PV_GRANTS_FILE needs a JSON list; convert "
            f"it explicitly: python tools/migrate_grants.py {path} "
            "--environment <env> --out grants.json"
        )
    if not isinstance(entries, list):
        raise ValueError(
            f"{path}: expected a JSON list of grants "
            '[{"agent_id": ..., "capability": ..., ...}] -- see '
            "examples/config/grants.json (profiles/grants.json is the "
            "legacy per-agent skill-adapter format, not PV_GRANTS_FILE)"
        )
    reg = GrantRegistry()
    reg.authorization_mode = "grants_file"
    ordinals: dict[tuple[str, str, str], int] = {}
    for e in entries:
        granted_by = e.get("granted_by", "config")
        reg.grant(
            agent_id=e["agent_id"],
            capability=e["capability"],
            granted_by=granted_by,
            expires_at=e.get("expires_at"),
            budget=e.get("budget"),
            grant_id=e.get("grant_id") or _stable_grant_id(e, granted_by, ordinals),
        )
    reg.authorization_mode = "grants_file"
    return reg


def _secure_profile_enabled() -> bool:
    return _env_flag("PV_SECURE_PROFILE", "0")


def _assert_secure_profile_preconditions(cfg: RuntimeConfig) -> None:
    """Fail closed loudly when the operator asked for secure defaults."""
    if not _secure_profile_enabled():
        return
    if _env_flag("PV_ALLOW_NO_AUTH"):
        raise RuntimeError(
            "PV_SECURE_PROFILE=1 refuses PV_ALLOW_NO_AUTH=1 — "
            "secure profile and open-development auth cannot both be set"
        )
    if not cfg.keys_file:
        raise RuntimeError(
            "PV_SECURE_PROFILE=1 requires PV_API_KEYS_FILE "
            "(real API keys; anonymous decide is refused)"
        )
    if not cfg.grants_file:
        raise RuntimeError(
            "PV_SECURE_PROFILE=1 requires PV_GRANTS_FILE "
            "(explicit grants; deny-all empty registry is not enough)"
        )
    if not os.getenv(KEY_ENV):
        raise RuntimeError(
            f"PV_SECURE_PROFILE=1 requires {KEY_ENV} "
            "(unsigned decisions are not independently verifiable)"
        )
    if not cfg.trusted_public_keys:
        raise RuntimeError(
            f"PV_SECURE_PROFILE=1 requires {TRUSTED_KEYS_ENV} "
            "(a self-attested signer is not a trust root)"
        )
    bundle_path = cfg.execution_trust_bundle_file or os.getenv(
        EXECUTION_TRUST_BUNDLE_ENV, ""
    )
    if not bundle_path:
        raise RuntimeError(
            f"PV_SECURE_PROFILE=1 requires {EXECUTION_TRUST_BUNDLE_ENV} "
            "(deployment-owned execution trust bundle; callers cannot "
            "select a trust root at dispatch time)"
        )


def _secure_profile_manifest(secure: bool) -> dict[str, str]:
    if secure:
        return {
            "status": "attached",
            "detail": (
                "PV_SECURE_PROFILE=1: API keys + grants required; "
                "receipt signer + trust roots required; "
                f"{EXECUTION_TRUST_BUNDLE_ENV} required; "
                "presenter bundle required, every permit binds its presenter; "
                "cross-agent execution_id and loop events required; "
                "PV_ALLOW_NO_AUTH refused"
            ),
        }
    return {
        "status": "not_configured",
        "detail": "set PV_SECURE_PROFILE=1 for secure-by-default operator path",
    }


APPROVER_TRUST_BUNDLE_ENV = "PV_APPROVER_TRUST_BUNDLE"
APPROVAL_POLICY_ENV = "PV_APPROVAL_POLICY_FILE"


def _load_approver_trust_bundle(path: str | None) -> dict[str, Any] | None:
    """Read and validate the approver trust bundle; a bad file refuses startup."""
    if not path:
        return None
    from .authority_v01 import (
        AuthorityFormatError,
        strict_json_loads,
        validate_trust_bundle,
    )

    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise RuntimeError(
            f"{APPROVER_TRUST_BUNDLE_ENV} cannot be read: {path}: {exc.strerror}"
        ) from exc
    try:
        bundle = strict_json_loads(raw)
        keys = validate_trust_bundle(bundle)
    except AuthorityFormatError as exc:
        raise RuntimeError(
            f"{APPROVER_TRUST_BUNDLE_ENV} is not a valid trust bundle: {exc}"
        ) from exc
    if not any("approval_signer" in key["usages"] for key in keys.values()):
        raise RuntimeError(
            f"{APPROVER_TRUST_BUNDLE_ENV} has no key with usage approval_signer"
        )
    return dict(bundle)


def _attach_approvals(
    cfg: RuntimeConfig, engine_core: DecisionEngine, store: DecisionStoreBackend
) -> dict[str, str]:
    """Pin the approver bundle on the engine; manifest entry either way."""
    approver_bundle = _load_approver_trust_bundle(cfg.approver_trust_bundle_file)
    if approver_bundle is None:
        if cfg.approval_policy_file:
            raise RuntimeError(
                f"{APPROVAL_POLICY_ENV} is set but {APPROVER_TRUST_BUNDLE_ENV} is "
                "not: a quorum needs approver keys"
            )
        return {
            "status": "not_configured",
            "detail": (
                f"set {APPROVER_TRUST_BUNDLE_ENV} (approver keys with usage "
                "approval_signer); decide requests carrying an approval are "
                "refused. PV_NO_APPROVER_FALLBACK=deny (the only mode, and the "
                "default) keeps a hold and does not turn it into an allow; a "
                "pinned approver can sign it. allow is not a mode"
            ),
        }
    from .approval_bridge import ApprovalBridge
    from .approval_policy import ApprovalPolicy, ApprovalPolicyError

    policy = None
    if cfg.approval_policy_file:
        try:
            policy = ApprovalPolicy.load(cfg.approval_policy_file)
        except ApprovalPolicyError as exc:
            raise RuntimeError(f"{APPROVAL_POLICY_ENV}: {exc}") from exc
    engine_core.approvals = ApprovalBridge(
        trust_bundle=approver_bundle, ledger=store, policy=policy
    )
    quorum = (
        f"; quorum and roles from {cfg.approval_policy_file} ({policy.digest})"
        if policy is not None
        else f"; one approver suffices (set {APPROVAL_POLICY_ENV} for quorums)"
    )
    if policy is not None and policy.root_rules:
        # ADR 0067
        quorum += (
            "; under a delegation chain, the person it acts for approves too "
            f"(rules {list(policy.root_rules)})"
        )
        if not cfg.delegation_file:
            quorum += ", but PV_DELEGATION_FILE is unset, so no decision has a chain"
    return {
        "status": "attached",
        "detail": (
            f"approver trust bundle {cfg.approver_trust_bundle_file} "
            f"(org {approver_bundle['organisation_id']}); approvals are "
            f"single-use and require separation of duties{quorum}"
        ),
    }


def _compose_authorizer(
    cfg: RuntimeConfig,
) -> tuple[GrantRegistry | OpenAuthorizer, dict[str, str]]:
    if cfg.grants_file:
        authorizer = _load_grants(cfg.grants_file)
        authorizer.authorization_mode = "grants_file"
        return authorizer, {
            "status": "attached",
            "detail": f"grants: {cfg.grants_file}",
            "mode": "grants_file",
        }
    if _env_flag("PV_ALLOW_NO_AUTH"):
        return OpenAuthorizer(), {
            "status": "open_development",
            "detail": (
                "UNSAFE DEVELOPMENT ONLY — PV_ALLOW_NO_AUTH: open authorizer; "
                "capability default-deny is OFF; never use in production; "
                "mode recorded in decision evidence"
            ),
            "mode": "open",
        }
    authorizer = GrantRegistry()
    authorizer.authorization_mode = "deny_all"
    return authorizer, {
        "status": "attached",
        "detail": "deny-all empty GrantRegistry (PV_GRANTS_FILE unset); "
        "default-deny for capabilities",
        "mode": "deny_all",
    }


def _read_strict_json(path: str) -> object:
    """JSON that refuses duplicate keys and NaN/Infinity."""

    def _no_dupes(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError(f"{path}: duplicate JSON key")
        return dict(pairs)

    def _no_nonfinite(tok):
        raise ValueError(f"{path}: non-finite number {tok}")

    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(
                fh, object_pairs_hook=_no_dupes, parse_constant=_no_nonfinite
            )
    except OSError as exc:
        raise ValueError(f"{path}: cannot read breaker groups file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc


def _group_cap(path: str, gid: str, cap: object) -> float | Money:
    if isinstance(cap, str):
        return parse_money(cap)
    if (
        isinstance(cap, bool)
        or not isinstance(cap, (int, float))
        or not math.isfinite(cap)
        or cap <= 0
    ):
        raise ValueError(
            f"{path}: cap for {gid!r} must be a number > 0 or 'INR 500000'"
        )
    return float(cap)


def _check_breaker_group(path: str, gid: object, members: object) -> None:
    if not isinstance(gid, str) or not gid.strip():
        raise ValueError(f"{path}: group id must be a non-empty string")
    members_ok = (
        isinstance(members, list)
        and bool(members)
        and all(isinstance(m, str) and m.strip() for m in members)
        and len(set(members)) == len(members)
    )
    if not members_ok:
        raise ValueError(
            f"{path}: group {gid!r} needs a non-empty list of unique agent ids"
        )


@dataclass(frozen=True)
class BreakerGroups:
    members: dict[str, list[str]] | None = None
    caps: dict[str, float | Money] | None = None
    stop_together: frozenset[str] = frozenset()


def load_breaker_groups(path: str) -> BreakerGroups:
    """Load declared swarm groups for the circuit breaker (ADR-0018 PR-A).

    File: {"groups": {gid: [agent_id, ...]}, "group_volume_caps": {gid: cap},
    "stop_together": [gid, ...]}. The last may be left out; a group in it needs no cap
    (ADR 0085). Fails closed: any malformed input raises at startup rather than
    running with a partially applied swarm limit.
    """
    data = _read_strict_json(path)
    needed = {"groups", "group_volume_caps"}
    if not isinstance(data, dict) or set(data) - {"stop_together"} != needed:
        raise ValueError(
            f"{path}: expected the keys 'groups', 'group_volume_caps' and, if groups "
            "stop as one, 'stop_together'"
        )
    groups, caps = data["groups"], data["group_volume_caps"]
    together = data.get("stop_together", [])
    if not isinstance(groups, dict) or not groups:
        raise ValueError(f"{path}: 'groups' must be a non-empty object")
    if (
        not isinstance(together, list)
        or not all(isinstance(gid, str) for gid in together)
        or len(set(together)) != len(together)
        or not set(together) <= set(groups)
    ):
        raise ValueError(f"{path}: 'stop_together' must list groups of this file")
    if (
        not isinstance(caps, dict)
        or not set(caps) <= set(groups)
        or not set(groups) - set(together) <= set(caps)
    ):
        raise ValueError(
            f"{path}: every cap needs a group, and every group a cap or to be in "
            "'stop_together'"
        )
    for gid, members in groups.items():
        _check_breaker_group(path, gid, members)
    return BreakerGroups(
        {gid: list(m) for gid, m in groups.items()},
        {gid: _group_cap(path, gid, cap) for gid, cap in caps.items()},
        frozenset(together),
    )


def _shown_cap(cap: float | Money | None) -> float | str | None:
    return str(cap) if isinstance(cap, Money) else cap


def _compose_delegation(cfg: RuntimeConfig, comp: dict[str, Any]) -> Any:
    """Delegation on the decision path (multi-agent security layer).

    An unreadable or invalid PV_DELEGATION_FILE refuses startup.
    """
    if not cfg.delegation_file:
        comp["delegation"] = {
            "status": "not attached",
            "detail": "PV_DELEGATION_FILE unset: delegation chains are not checked",
        }
        return None
    delegation = DelegationGate.from_file(
        cfg.delegation_file,
        ledger=(
            SqliteNonceLedger(cfg.consensus_nonce_db)
            if cfg.consensus_nonce_db
            else None
        ),
    )
    comp["delegation"] = delegation.describe()
    return delegation


def _share_single_use_ledger(
    pool: Any, consensus: Any, delegation: Any, comp: dict[str, Any]
) -> None:
    """Separate hosts share PostgreSQL, not a file: keep the single-use
    ledger there so a spent quorum or presentation is spent everywhere."""
    if pool is None:
        return
    shared_votes = PostgresNonceLedger(pool)
    consensus.use_ledger(shared_votes)
    comp["consensus"] = consensus.describe()
    if delegation is not None:
        delegation.use_ledger(shared_votes)
        comp["delegation"] = delegation.describe()


def _post_quantum_tls() -> dict[str, str]:
    """ADR 0055: what this process's TLS negotiates, from a handshake run
    inside it. With PV_REQUIRE_PQ_TLS=1 a process that cannot negotiate
    ML-KEM refuses to start; a malformed value refuses too."""
    try:
        required = pq_tls.required(os.environ)
    except ValueError as exc:
        raise RuntimeError(f"PrivateVault refuses to start: {exc}") from exc
    report = pq_tls.self_test()
    reason = pq_tls.problem(report)
    if required and reason:
        raise RuntimeError(
            f"PrivateVault refuses to start: {pq_tls.REQUIRE_ENV}=1, but {reason}"
        )
    return pq_tls.manifest(report, required=required)


def _checkpoint_schedule() -> checkpointer.Schedule | None:
    """ADR 0056: PV_CHECKPOINT_EVERY; a malformed value refuses to start."""
    try:
        return checkpointer.schedule_from_env(os.environ)
    except ValueError as exc:
        raise RuntimeError(f"PrivateVault refuses to start: {exc}") from exc


def build_production_runtime(
    config: RuntimeConfig | None = None,
) -> ProductionRuntime:
    cfg = config or RuntimeConfig.from_env()
    _assert_secure_profile_preconditions(cfg)
    # Before anything is opened, so a refusal leaves nothing to close.
    post_quantum_tls = _post_quantum_tls()
    checkpoint_schedule = _checkpoint_schedule()
    secure = _secure_profile_enabled()
    comp: dict[str, dict[str, Any]] = {
        "secure_profile": _secure_profile_manifest(secure),
    }

    # ---- always-attached, evidence-gated levels ----
    uaal = UAALConstraintChecker()
    comp["uaal_constraint"] = {
        "status": "attached",
        "detail": "evidence-gated; absent evidence skips, never passes",
    }
    # The roster, weights and threshold are the operator's (PV_CONSENSUS_FILE).
    # An unreadable or invalid file refuses startup: a quorum that silently
    # fell back to "unconfigured" would hold every vote instead of counting it.
    consensus = ConsensusChecker(
        ConsensusConfig.from_file(cfg.consensus_file) if cfg.consensus_file else None,
        ledger=(
            SqliteNonceLedger(cfg.consensus_nonce_db)
            if cfg.consensus_nonce_db
            else None
        ),
    )
    comp["consensus"] = consensus.describe()
    delegation = _compose_delegation(cfg, comp)
    economics = CostAnomalyChecker()
    comp["economics"] = {
        "status": "attached",
        "detail": "evidence-gated cost/ROI checks; never blocks",
    }

    # ---- config-gated: customer policy ----
    policy: Any = None
    if cfg.policy_file:
        from .policy.checker import PolicyChecker
        from .policy.loader import load_policy_file

        policy = PolicyChecker(load_policy_file(cfg.policy_file))
        comp["policy"] = {
            "status": "attached",
            "detail": f"file rules: {cfg.policy_file}",
        }
    elif cfg.opa_endpoint:
        from .adapters_policy.opa import OPAPolicyAdapter

        policy = OPAPolicyAdapter(
            endpoint=cfg.opa_endpoint,
            policy_path=cfg.opa_policy_path,
            bundle_path=cfg.opa_bundle_path,
            cache_ttl=cfg.opa_cache_ttl,
            deadline_seconds=cfg.opa_deadline,
            token=cfg.opa_token,
            client_cert=cfg.opa_client_cert,
            client_key=cfg.opa_client_key,
            ca_bundle=cfg.opa_ca_bundle,
        )
        transport = []
        if cfg.opa_endpoint.startswith("https"):
            transport.append("mTLS" if cfg.opa_client_cert else "TLS")
        else:
            transport.append("plaintext")
        if cfg.opa_token:
            transport.append("bearer-auth")
        comp["policy"] = {
            "status": "attached",
            "detail": (
                f"OPA (fail-closed): {cfg.opa_endpoint} "
                f"[{'+'.join(transport)}, deadline {cfg.opa_deadline}s, "
                f"cache_ttl {cfg.opa_cache_ttl}s = max revocation lag]"
            ),
        }
    else:
        comp["policy"] = {
            "status": "not_configured",
            "detail": "set PV_POLICY_FILE (YAML/JSON rules) or PV_OPA_ENDPOINT",
        }

    # ---- authorization: operator-configured; never caller-skippable ----
    # Non-development: empty GrantRegistry is deny-all (default-deny).
    # Development (PV_ALLOW_NO_AUTH): OpenAuthorizer, mode recorded in
    # decision evidence — not the same as authorizer=None.
    authorizer, comp["authorization"] = _compose_authorizer(cfg)

    comp["invariant"] = {
        "status": "not_configured",
        "detail": "behavioral invariants require a trained per-agent "
        "profile; none configured",
    }
    baseline_caps = parse_baseline_capabilities()
    scorer, calibration = _train_scorer(baseline_caps)
    comp["drift"] = {
        "status": "attached",
        "detail": calibration["drift_detail"],
    }
    comp["calibration"] = {
        "status": "attached",
        "detail": calibration["summary"],
        "summary": calibration["summary"],
        "source": calibration["source"],
        "actions": calibration["actions"],
        "accuracy_claim": None,
    }
    if calibration["source"] == "synthetic":
        baseline_detail = (
            "PV_BASELINE_CAPABILITIES trained into the synthetic drift scorer"
            if baseline_caps
            else "PV_BASELINE_CAPABILITIES unset; synthetic baseline unchanged"
        )
    else:
        baseline_detail = (
            "PV_BASELINE_CAPABILITIES trained in beside the operator-supplied traces"
            if baseline_caps
            else "PV_BASELINE_CAPABILITIES unset; operator-supplied traces only"
        )
    comp["baseline_capabilities"] = {
        "status": "attached" if baseline_caps else "not_configured",
        "capabilities": list(baseline_caps),
        "override": "true" if baseline_caps else "false",
        "detail": baseline_detail,
    }

    engine_core = DecisionEngine(
        scorer=scorer,
        uaal=uaal,
        consensus=consensus,
        delegation=delegation,
        economics=economics,
        policy=policy,
        authorizer=authorizer,
    )
    engine_core.baseline_capabilities = frozenset(baseline_caps)

    # ---- persistence + signing ----
    signer = ReceiptSigner() if os.getenv(KEY_ENV) else None
    if signer is not None and signer.public_key not in cfg.trusted_public_keys:
        raise RuntimeError(
            f"{TRUSTED_KEYS_ENV} must include the active signing public key; "
            "refusing self-attested signing mode"
        )

    store = _open_decision_store(cfg)
    pool = getattr(store, "pool", None)  # PostgreSQL: one database, all ledgers
    _share_single_use_ledger(pool, consensus, delegation, comp)

    # ---- breaker: always attached; unconfigured thresholds are inert ----
    breaker_db: str | PgCompatConnection = (
        PgCompatConnection(pool, "breaker")
        if pool is not None
        else cfg.breaker_db or f"{cfg.db_path}.breaker.db"
    )
    groups = (
        load_breaker_groups(cfg.breaker_groups_file)
        if cfg.breaker_groups_file
        else BreakerGroups()
    )
    breaker = CircuitBreaker(
        breaker_db,
        BreakerConfig(
            max_decisions=cfg.breaker_max_decisions,
            window_seconds=cfg.breaker_window_seconds,
            max_cumulative_amount=cfg.breaker_max_amount,
            max_consecutive_refusals=cfg.breaker_max_refusals,
            groups=groups.members,
            group_volume_caps=groups.caps,
            stop_together=groups.stop_together,
        ),
    )
    breaker.suspensions = store
    breaker.catch_up()
    thresholds = {
        "max_decisions": cfg.breaker_max_decisions,
        "max_cumulative_amount": _shown_cap(cfg.breaker_max_amount),
        "max_consecutive_refusals": cfg.breaker_max_refusals,
        "group_volume_caps": {
            gid: _shown_cap(cap) for gid, cap in (groups.caps or {}).items()
        }
        or None,
        "stop_together": sorted(groups.stop_together) or None,
    }
    active = {k: v for k, v in thresholds.items() if v is not None}
    comp["circuit_breaker"] = {
        "status": "attached",
        "detail": (
            f"transactional preflight; thresholds {active}"
            if active
            else "transactional preflight; no thresholds configured "
            "(inert until PV_BREAKER_* set; pre-gate and manual "
            "trip remain active)"
        ),
    }
    engine = GuardedEngine(engine_core, breaker)

    _attach_durable_spend(authorizer, cfg, comp, store)

    # ---- approvals (ADR 0020): operator-pinned approver trust bundle ----
    # Attached after the store exists because the bridge claims each
    # approval in the same durable ledger as permits.
    comp["approvals"] = _attach_approvals(cfg, engine_core, store)

    # PostgreSQL exists to be shared by several instances, so its chain
    # heads are always read and extended inside the store's transaction.
    multi_writer = cfg.multi_writer or bool(cfg.database_url)
    recorder = DecisionRecorder(
        store=store,
        signer=signer,
        multi_writer_safe=multi_writer,
    )
    # An ML-DSA key with no Ed25519 key signs nothing (ADR 0050): say so.
    unused_pq = pq_key_alone()
    comp["signing"] = {
        "status": "attached" if signer else "not_configured",
        "detail": (
            f"Ed25519 receipt signing{_pq_signing_detail(signer, recorder)}; "
            f"{len(cfg.trusted_public_keys)} configured trust root(s)"
            if signer
            else f"set {KEY_ENV}; decisions will NOT be signed"
            + (f" ({unused_pq}, so it is unused)" if unused_pq else "")
        ),
    }
    comp["persistence"] = {
        "status": "attached",
        "detail": (
            f"PostgreSQL ({_redact_dsn(cfg.database_url)}): decision, grant, "
            "lineage and circuit-breaker ledgers, agent baselines and "
            "cross-agent windows"
            if cfg.database_url
            else f"SQLite {cfg.db_path}"
        )
        + (" (multi-writer safe)" if multi_writer else ""),
    }

    apikeys = ApiKeyRegistry(cfg.keys_file)
    if secure and not apikeys.enabled:
        breaker.close()
        store.close()
        raise RuntimeError(
            "PV_SECURE_PROFILE=1 requires at least one API key in "
            "PV_API_KEYS_FILE (registry empty or unreadable)"
        )
    comp["identity"] = {
        "status": "attached" if apikeys.enabled else "not_configured",
        "detail": (
            "credential-derived agent identity"
            if apikeys.enabled
            else "PV_API_KEYS_FILE unset -- auth DISABLED (dev only)"
        ),
    }

    replay_store = None
    if cfg.replay_fields:
        from .policy_replay import ReplayInputStore

        replay_path = cfg.replay_db or f"{cfg.db_path}.replay.db"
        replay_store = ReplayInputStore(
            path=replay_path,
            retain_fields=cfg.replay_fields,
        )
        recorder.replay_capture = replay_store.capture
        comp["policy_replay"] = {
            "status": "attached",
            "detail": (
                f"OPT-IN retrospective replay; retaining fields "
                f"{sorted(cfg.replay_fields)} in a SEPARATE store "
                f"(privacy boundary: docs/POLICY-REPLAY.md)"
                + (
                    "; per-instance SQLite (set PV_REPLAY_DB to a "
                    "postgresql:// URL to share it)"
                    if cfg.database_url and not is_database_url(replay_path)
                    else ""
                )
            ),
        }
    else:
        comp["policy_replay"] = {
            "status": "not_configured",
            "detail": "retrospective replay OFF (PV_REPLAY_FIELDS unset); "
            "no rule-input retention",
        }

    # ---- multi-agent: definitional CABI + authorize-time loop discovery ----
    cross_agent = None
    cabi_disabled = os.getenv("PV_CROSS_AGENT", "1").lower() in ("0", "false", "no")
    # Secure profile forces these on; env alone may leave them off for
    # compatibility. Callers cannot disable via request fields.
    require_execution_id = secure or _env_flag(
        "PV_CROSS_AGENT_REQUIRE_EXECUTION_ID", "0"
    )
    loop_events_required = secure or _env_flag("PV_LOOP_EVENTS_REQUIRED", "0")
    if cabi_disabled:
        comp["cross_agent"] = {
            "status": "disabled",
            "detail": "PV_CROSS_AGENT=0; dual-control CABI not attached "
            "(operator-disabled; recorded in composition manifest)",
            "require_execution_id": "false",
        }
    else:
        from .connector.cross_agent import production_cross_agent

        cross_agent = production_cross_agent(
            require_execution_id=require_execution_id,
            window_store=_cabi_windows(pool),
        )
        comp["cross_agent"] = {
            "status": "attached",
            "detail": (
                "definitional dual-control + structural approval invariants; "
                "escalation-only; attached on HTTP /v1/decide and connector; "
                + ("windows shared in PostgreSQL; " if pool is not None else "")
                + (
                    "PV_CROSS_AGENT_REQUIRE_EXECUTION_ID=1 (fail-closed without id "
                    "for configured capability prefixes)"
                    if require_execution_id
                    else "PV_CROSS_AGENT_REQUIRE_EXECUTION_ID=0 (uncorrelated "
                    "calls skip CABI; posture recorded in decision evidence)"
                )
            ),
            "require_execution_id": "true" if require_execution_id else "false",
        }
    comp["loop_discovery"] = {
        "status": "required" if loop_events_required else "authorize_gated",
        "detail": (
            "PV_LOOP_EVENTS_REQUIRED=1: /v1/authorize refuses without "
            "security_events (fail-closed)"
            if loop_events_required
            else "discover_loops at POST /v1/authorize when security_events "
            "are supplied; BLOCK/REVIEW refuse mint (fail-closed); "
            "PV_LOOP_EVENTS_REQUIRED=0 (caller may omit; operator-configured)"
        ),
        "events_required": "true" if loop_events_required else "false",
    }

    execution_bundle, sidecar = _compose_egress_sidecar(cfg, store, secure, comp)
    comp["post_quantum_tls"] = post_quantum_tls
    from .approval_fallback import no_approver_fallback_mode
    from .url_guard import network_policy_of

    network = network_policy_of(engine)
    comp["no_approver_fallback"] = {
        "status": no_approver_fallback_mode(),
        "detail": (
            "the only mode is deny, and it is the default. A require_approval "
            "stays a hold: with no approver the reason says it is not an "
            "allow, and a pinned approver leaves the reason unchanged so "
            "they can sign it. allow and queue are not modes"
        ),
    }
    comp["url_guard"] = {
        "status": "on" if network.block_internal_targets else "off",
        "detail": (
            "network URL arguments only (http, https, ws, wss, ftp, gopher); "
            f"block_internal_targets={str(network.block_internal_targets).lower()}; "
            f"allow_targets={len(network.allow_hosts) + len(network.allow_networks)}; "
            "literals and IP forms only, names are not resolved; the sealed "
            "bound destination is not checked; the walk stops at 32 levels "
            "without blocking for depth"
        ),
    }
    status, detail = checkpointer.describe(checkpoint_schedule, signer)
    comp["checkpoints"] = {"status": status, "detail": detail}

    return ProductionRuntime(
        engine=engine,
        recorder=recorder,
        store=store,
        lineage_db=PgCompatConnection(pool, "lineage") if pool is not None else None,
        agent_baselines=_agent_baselines(pool),
        signer=signer,
        apikeys=apikeys,
        breaker=breaker,
        replay=replay_store,
        cross_agent=cross_agent,
        trusted_public_keys=cfg.trusted_public_keys,
        composition=comp,
        loop_events_required=loop_events_required,
        execution_trust_bundle=execution_bundle,
        egress_sidecar=sidecar,
        checkpoint_schedule=checkpoint_schedule,
    )


def _compose_egress_sidecar(
    cfg: RuntimeConfig,
    store: DecisionStoreBackend,
    secure: bool,
    comp: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any] | None, ExactByteHttpDispatcher | None]:
    path = cfg.execution_trust_bundle_file or os.getenv(EXECUTION_TRUST_BUNDLE_ENV, "")
    if not path:
        comp["egress_sidecar"] = {
            "status": "not_configured",
            "detail": (
                f"set {EXECUTION_TRUST_BUNDLE_ENV} to pin a deployment-owned "
                "execution trust bundle; callers cannot select a trust root"
            ),
        }
        return None, None
    bundle = load_execution_trust_bundle(path)
    key_path = os.getenv(DISPATCH_WITNESS_KEY_ENV, "")
    if not key_path:
        if secure:
            raise RuntimeError(
                f"PV_SECURE_PROFILE=1 requires {DISPATCH_WITNESS_KEY_ENV} "
                "(sidecar-owned dispatch-witness key; not caller-supplied)"
            )
        comp["egress_sidecar"] = {
            "status": "not_configured",
            "detail": (
                f"{EXECUTION_TRUST_BUNDLE_ENV} loaded; set "
                f"{DISPATCH_WITNESS_KEY_ENV} to attach the production sidecar"
            ),
        }
        return bundle, None
    signer = _witness_signer_from_bundle(bundle, key_path)
    headers: dict[str, str] = {}
    token = os.getenv("PV_UPSTREAM_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    extra = os.getenv("PV_UPSTREAM_AUTH_HEADER", "")
    if extra:
        headers["Authorization"] = extra
    destinations = cfg.egress_allowed_destinations or _csv_frozenset(
        "PV_EGRESS_ALLOWED_DESTINATIONS"
    )
    audiences = cfg.egress_allowed_audiences or _csv_frozenset(
        "PV_EGRESS_ALLOWED_AUDIENCES"
    )
    if headers and (not destinations or not audiences) and secure:
        raise RuntimeError(
            "PV_SECURE_PROFILE=1 refuses upstream credentials without "
            "PV_EGRESS_ALLOWED_DESTINATIONS and PV_EGRESS_ALLOWED_AUDIENCES"
        )
    dispatcher = ExactByteHttpDispatcher(
        consume_ledger=store,
        witness=signer,
        trust_bundle=bundle,
        transport=TlsHttpsSidecarTransport(
            credentials_headers=headers,
            allowed_destinations=destinations,
            allowed_audiences=audiences,
        ),
    )
    comp["egress_sidecar"] = {
        "status": "attached",
        "detail": (
            "pinned execution trust bundle; sidecar-owned HTTPS/TLS transport; "
            "witness signed after send; at-most-once consume"
        ),
    }
    return bundle, dispatcher


def _witness_signer_from_bundle(bundle: dict[str, Any], key_path: str) -> WitnessSigner:
    from .authority_v01 import encode_public_key
    from .key_custody import SignerError, signer_from_seed_file

    try:  # a 32-byte seed file, or an awskms:/gcpkms: reference
        key = signer_from_seed_file(key_path)
    except SignerError as exc:
        raise RuntimeError(f"{DISPATCH_WITNESS_KEY_ENV}: {exc}") from exc
    pub = encode_public_key(key)
    witness_id = ""
    closure_id = ""
    for item in bundle.get("keys") or []:
        if not isinstance(item, dict):
            continue
        usages = set(item.get("usages") or [])
        if item.get("public_key") != pub:
            continue
        if "dispatch_witness_signer" in usages:
            witness_id = str(item.get("key_id") or "")
        if "closure_signer" in usages:
            closure_id = str(item.get("key_id") or "")
    if not witness_id:
        raise RuntimeError(
            f"{DISPATCH_WITNESS_KEY_ENV} public key is absent from the pinned "
            "execution trust bundle as dispatch_witness_signer"
        )
    if not closure_id:
        raise RuntimeError(
            f"{DISPATCH_WITNESS_KEY_ENV} public key is absent from the pinned "
            "execution trust bundle as closure_signer"
        )
    return WitnessSigner(
        signing_key=key,
        signer_key_id=witness_id,
        witness_component_id="pv-egress-sidecar",
        closure_signer_key_id=closure_id,
        closure_signing_key=key,
    )
