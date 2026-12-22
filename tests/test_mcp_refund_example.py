"""examples/mcp_refund: an approval covers one exact call, once, for 5 minutes."""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client
from mcp.server.mcpserver.exceptions import ToolError

from agent_dna.quickstart import QuickstartError, prepare_home
from agent_dna.quickstart.approvals import approve, init_approvers, list_pending
from examples.mcp_refund import demo, server

CALL = demo.CALL


def _home(path: Path, principal: str = "finance@company.example") -> Path:
    prepare_home(path)
    init_approvers(path, principal)
    return path


@pytest.fixture
def home(tmp_path):
    return _home(tmp_path / "home")


def _approved(home: Path, call: dict = CALL) -> Path:
    """The approval file for ``call``, as after ``pv approve``."""
    with pytest.raises(ToolError, match="pv approve"):
        server.Refunds(home).create(call)
    (pending,) = [p for p in list_pending(home) if p["arguments"] == call]
    return approve(home, pending["id"])


def _path_for(home: Path, call: dict) -> Path:
    """Where the server looks for the approval of ``call``."""
    looked = []
    original = server.approved_path

    def spy(*args):
        looked.append(original(*args))
        return looked[-1]

    server.approved_path = spy
    try:
        with pytest.raises(ToolError):
            server.Refunds(home).create(call)
    finally:
        server.approved_path = original
    return looked[0]


def _paid(home: Path) -> list:
    return server.MockProvider(home / "mock-provider.db").paid()


def test_the_demo_passes_over_stdio(capsys):
    assert demo.main() == 0
    out = capsys.readouterr().out
    assert out.count("ok  ") == 5 and out.rstrip().endswith("PASS")


@pytest.mark.parametrize(
    "change",
    [
        {"amount": CALL["amount"] + 1},
        {"payee": "mallory@examplebank"},
        {"order_id": "ord-78"},
        {"refund_id": "rf-1002"},
        {"currency": "USD"},
    ],
    ids=lambda c: next(iter(c)),
)
def test_an_approval_covers_no_other_arguments(home, change):
    filed = _approved(home)
    other = CALL | change
    # Even filed under the other call's name, it does not fit.
    shutil.copy(filed, _path_for(home, other))
    with pytest.raises(ToolError, match="APPROVAL_ACTION_MISMATCH"):
        server.Refunds(home).create(other)
    assert _paid(home) == []
    assert "Refunded" in server.Refunds(home).create(CALL)


def test_an_edited_or_foreign_approval_is_refused(home, tmp_path):
    filed = _approved(home)
    good = filed.read_text()
    edited = json.loads(good)
    edited["request"]["expires_at"] = "2030-01-01T00:00:00Z"
    edited["artifact"]["expires_at"] = "2030-01-01T00:00:00Z"
    stranger = _approved(_home(tmp_path / "other", "mallory@company.example"))
    for bad in (json.dumps(edited), stranger.read_text(), "{}", "not json"):
        filed.write_text(bad)
        filed.chmod(0o600)
        with pytest.raises(ToolError, match="Not paid"):
            server.Refunds(home).create(CALL)
    assert _paid(home) == []


def test_an_approval_expires(home):
    filed = _approved(home)
    copy = filed.read_text()
    refunds = server.Refunds(home)
    refunds.bridge.clock = lambda: datetime.now(UTC) + timedelta(seconds=302)
    with pytest.raises(ToolError, match="APPROVAL_INVALID"):
        refunds.create(CALL)
    assert _paid(home) == []
    # The same approval inside its five minutes is good, so it was the time.
    filed.write_text(copy)
    filed.chmod(0o600)
    refunds.bridge.clock = lambda: datetime.now(UTC) + timedelta(seconds=280)
    assert "Refunded" in refunds.create(CALL)


def test_a_used_approval_is_refused_after_a_restart(home):
    filed = _approved(home)
    copy = filed.read_text()
    server.Refunds(home).create(CALL)
    for _ in range(2):
        filed.write_text(copy)
        filed.chmod(0o600)
        with pytest.raises(ToolError, match="APPROVAL_ALREADY_USED"):
            server.Refunds(home).create(CALL)
    assert len(_paid(home)) == 1


def test_one_approval_pays_once_under_a_race(home, monkeypatch):
    """Eight servers each hold a copy of the approval. The provider would take
    every one of them (its own duplicate check is off here)."""
    filed = _approved(home)
    copies = threading.local()
    monkeypatch.setattr(server, "approved_path", lambda *_: copies.path)
    paid = []
    monkeypatch.setattr(
        server.MockProvider, "refund", lambda self, call: paid.append(call)
    )
    barrier = threading.Barrier(8)

    def attempt(i: int) -> bool:
        copies.path = filed.with_name(f"copy-{i}.json")
        shutil.copy(filed, copies.path)
        refunds = server.Refunds(home)
        barrier.wait()
        try:
            refunds.create(CALL)
        except ToolError as exc:
            assert "APPROVAL_ALREADY_USED" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(8))) == 1
    assert len(paid) == 1


@pytest.mark.parametrize("amount", ["480000", 480000.0, True, 0, -5, 10**9, None])
def test_arguments_are_not_coerced(home, amount):
    async def call():
        async with Client(server.build(home)) as client:
            return await client.call_tool("refund", CALL | {"amount": amount})

    result = asyncio.run(call())
    assert result.is_error
    assert list_pending(home) == []  # not even offered to a person


def test_a_provider_failure_spends_the_approval(home, monkeypatch):
    filed = _approved(home)
    copy = filed.read_text()
    refunds = server.Refunds(home)

    def down(call):
        raise sqlite3.OperationalError("connection lost")

    monkeypatch.setattr(refunds.provider, "refund", down)
    with pytest.raises(ToolError, match="Outcome unknown"):
        refunds.create(CALL)
    filed.write_text(copy)
    filed.chmod(0o600)
    with pytest.raises(ToolError, match="APPROVAL_ALREADY_USED"):
        server.Refunds(home).create(CALL)


def test_one_refund_id_is_paid_once(home):
    _approved(home)
    server.Refunds(home).create(CALL)
    _approved(home)
    with pytest.raises(ToolError, match="already exists"):
        server.Refunds(home).create(CALL)
    assert len(_paid(home)) == 1


def test_no_approver_means_no_server(tmp_path):
    prepare_home(tmp_path / "empty")
    with pytest.raises(QuickstartError, match="pv approvers init"):
        server.Refunds(tmp_path / "empty")
