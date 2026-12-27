"""
Connector middleware — zero mocks on the enforcement path.
Covers: identity fail-closed (no key / bad key / audit-scoped key),
allowed call recorded on chain, tripped breaker blocks pre-engine, a
suspended agent (ADR 0068) refused pre-engine, connector faults surface as
BLOCK.
"""

import json
import time

import pytest

from agent_dna.apikeys import ApiKeyRegistry, generate_key
from agent_dna.circuit_breaker import BreakerConfig, CircuitBreaker, GuardedEngine
from agent_dna.connector import ConnectorMiddleware, ToolCallRequest
from agent_dna.decision_recorder import DecisionRecorder
from tests.test_multi_writer_safety import _engine


@pytest.fixture
def keys_file(tmp_path):
    agent = generate_key("harness-agent-01", scope="full")
    auditor = generate_key("auditor-1", scope="audit")
    path = tmp_path / "keys.json"
    path.write_text(
        json.dumps(
            {
                agent["hash"]: {"name": "harness-agent-01", "scope": "full"},
                auditor["hash"]: {"name": "auditor-1", "scope": "audit"},
            }
        )
    )
    return path, agent["key"], auditor["key"]


@pytest.fixture
def middleware(tmp_path, keys_file):
    path, agent_key, auditor_key = keys_file
    breaker = CircuitBreaker(
        tmp_path / "breaker.db",
        BreakerConfig(
            max_decisions=None,
            window_seconds=60.0,
            max_cumulative_amount=None,
            max_consecutive_refusals=None,
        ),
    )
    mw = ConnectorMiddleware(
        engine=GuardedEngine(_engine(), breaker),
        recorder=DecisionRecorder(),
        keys=ApiKeyRegistry(str(path)),
    )
    return mw, agent_key, auditor_key, breaker


def _req(key, tool="crm.read_contact", **kw):
    return ToolCallRequest(adapter="test", tool=tool, api_key=key, **kw)


def test_no_key_blocked_and_not_recorded(middleware):
    mw, *_ = middleware
    v = mw.handle(_req(None))
    assert v.decision == "block"
    assert v.triggered_by == "identity"
    assert v.record_hash is None
    assert len(mw.recorder.graph) == 0  # unauthenticated writes nothing


def test_invalid_key_blocked(middleware):
    mw, *_ = middleware
    v = mw.handle(_req("pv_not-a-real-key"))
    assert v.decision == "block"
    assert v.triggered_by == "identity"


def test_audit_scope_key_cannot_enforce(middleware):
    """The auditor credential must never pass the enforcement gate."""
    mw, _, auditor_key, _ = middleware
    v = mw.handle(_req(auditor_key))
    assert v.decision == "block"
    assert v.triggered_by == "identity"
    assert len(mw.recorder.graph) == 0


def test_allowed_call_recorded_on_chain(middleware):
    mw, agent_key, _, _ = middleware
    v = mw.handle(_req(agent_key))
    assert v.agent_id == "harness-agent-01"
    assert v.record_hash is not None
    assert v.decision in ("allow", "require_approval", "block")
    recs = mw.recorder.graph.find_by_agent("harness-agent-01")
    assert len(recs) == 1
    assert recs[-1].record_hash == v.record_hash


def test_tripped_breaker_blocks_via_connector(middleware):
    """Suspension outranks everything — through the connector too."""
    mw, agent_key, _, breaker = middleware
    for _ in range(3):
        breaker.observe("harness-agent-01", "allow", amount=500.0)
    # no volume cap configured in fixture; trip explicitly instead
    breaker._trip("harness-agent-01", "test_trip: manual", time.time())

    v = mw.handle(_req(agent_key))
    assert v.decision == "block"
    assert v.triggered_by == "circuit_breaker"
    assert v.record_hash is not None  # the refusal itself is chained


def test_a_caller_cannot_say_what_a_server_reads(tmp_path, keys_file):
    """ADR 0077: ``evidence.bound`` is the server's. Taken from the caller, "this
    moves no money" would lift a cap."""
    path, agent_key, _ = keys_file
    config = BreakerConfig(max_cumulative_amount="INR 5")
    mw = ConnectorMiddleware(
        engine=GuardedEngine(_engine(), CircuitBreaker(tmp_path / "b.db", config)),
        recorder=DecisionRecorder(),
        keys=ApiKeyRegistry(str(path)),
    )
    verdict = mw.handle(_req(agent_key, evidence={"bound": {"money": False}}))
    assert verdict.decision == "block"
    assert "MONEY_UNDECLARED" in verdict.reason


def test_connector_fault_is_block(middleware):
    mw, agent_key, _, _ = middleware

    class Bomb:
        def __getattr__(self, name):
            raise RuntimeError("boom")

    mw.engine = Bomb()  # sabotage after construction
    mw._monitors.clear()  # force monitor rebuild on bomb
    v = mw.handle(_req(agent_key))
    assert v.decision == "block"
    assert v.triggered_by in ("connector_fault", "engine_fault")


def test_a_suspended_agent_is_refused_through_the_connector(tmp_path, keys_file):
    """ADR 0068: an agent suspended in the store this middleware records to
    (as the tripwire on POST /v1/decide does, sharing it) is refused here
    too, before the engine weighs the call, with the reply /v1/decide gives;
    the refusal is chained. The pv wrap gateway decides through this path."""
    from agent_dna.sqlite_store import SQLiteDecisionStore

    path, agent_key, _ = keys_file
    store = SQLiteDecisionStore(tmp_path / "pv.db")
    breaker = CircuitBreaker(
        tmp_path / "breaker.db",
        BreakerConfig(
            max_decisions=None,
            window_seconds=60.0,
            max_cumulative_amount=None,
            max_consecutive_refusals=None,
        ),
    )
    mw = ConnectorMiddleware(
        engine=GuardedEngine(_engine(), breaker),
        recorder=DecisionRecorder(store=store),
        keys=ApiKeyRegistry(str(path)),
    )
    before = mw.handle(_req(agent_key))
    assert before.reason != "AGENT_SUSPENDED: harness-agent-01 is suspended"

    store.suspend(
        "agent",
        "harness-agent-01",
        reason="security incident inc-1",
        suspended_by="tripwire",
        suspended_at="2026-12-15T00:00:00.000000Z",
    )
    monitor, _ = mw._monitor_for("harness-agent-01")
    weighed = len(monitor.events)  # one event per call the engine weighs
    after = mw.handle(_req(agent_key))
    assert after.decision == "block" and after.triggered_by == "authorization"
    assert after.reason == "AGENT_SUSPENDED: harness-agent-01 is suspended"
    assert after.record_hash is not None  # the refusal itself is chained
    assert len(monitor.events) == weighed  # refused before the engine


def test_check_decides_and_seals_nothing(tmp_path, keys_file):
    """ADR 0069: for a gateway whose calls are decided and recorded on a
    PrivateVault server, this machine's decision is a check that seals
    nothing here: the same decision, no record hash, nothing on the chain."""
    path, agent_key, _ = keys_file
    breaker = CircuitBreaker(
        tmp_path / "breaker.db",
        BreakerConfig(
            max_decisions=None,
            window_seconds=60.0,
            max_cumulative_amount=None,
            max_consecutive_refusals=None,
        ),
    )
    recorder = DecisionRecorder()
    mw = ConnectorMiddleware(
        engine=GuardedEngine(_engine(), breaker),
        recorder=recorder,
        keys=ApiKeyRegistry(str(path)),
    )
    checked = mw.check(_req(agent_key))
    assert checked.record_hash is None
    assert len(recorder.graph) == 0  # nothing sealed
    sealed = mw.handle(_req(agent_key))
    assert (checked.decision, checked.triggered_by) == (
        sealed.decision,
        sealed.triggered_by,
    )
    assert sealed.record_hash is not None and len(recorder.graph) == 1
    unknown = mw.check(_req("pv_not_a_key"))
    assert unknown.decision == "block" and unknown.triggered_by == "identity"
