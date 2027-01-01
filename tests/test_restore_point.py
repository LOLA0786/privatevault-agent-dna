"""ADR 0086: nothing that was signed before a restore counts after it.

The cases are those of a paired recovery test that Junseong Park wrote for the OWASP Top 10 for
Personal AI Agents: nothing happened, the approval was taken back, and the payment was made.
After a restore all three look the same.
"""

# ruff: noqa: F811 - pytest finds the imported fixtures by their names

from __future__ import annotations

import gc
import json
import shutil
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from mcp.server.mcpserver.exceptions import ToolError

from agent_dna.backup import backup_sqlite, restore
from agent_dna.consensus.checker import ConsensusChecker, ConsensusConfig
from agent_dna.consensus.signing import (
    cast_vote_v2,
    consensus_action_id,
    generate_voter_keypair,
)
from agent_dna.restore_point import RestorePointError, forgotten, restore_point
from agent_dna.sqlite_store import SQLiteDecisionStore
from examples.mcp_refund import demo, server
from tests.bill_world import book, book_file, start  # noqa: F401
from tests.statement_world import (  # noqa: F401
    BUYER,
    STORES,
    begin,
    roles_file,
    said,
)
from tests.test_mcp_refund_example import _approved, _home
from tests.test_totals import allowed, blocked
from tests.total_world import total_file, totals  # noqa: F401

CALL = demo.CALL
SETTING = "PV_MINT_NOT_BEFORE"


# ---- the refund server: an approval is the only thing that protects --------------


class PaysWhatItIsSent(server.MockProvider):
    """A provider that does not notice a refund that it knows."""

    def __init__(self, path: Path) -> None:
        self.path = path
        with self._open() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS refunds (refund_id TEXT, order_id TEXT, "
                "amount INTEGER, currency TEXT, payee TEXT)"
            )


class Runtime:
    """The refund server's own files. The provider's ledger is outside of them."""

    def __init__(self, folder: Path) -> None:
        self.home, self.saved = _home(folder / "home"), folder / "saved"
        self.approval = _approved(self.home)

    def ask(self) -> str:
        try:
            return server.Refunds(self.home).create(CALL)
        except ToolError as exc:
            return str(exc)

    def paid(self) -> int:
        return len(server.MockProvider(self.home / "mock-provider.db").paid())

    def _files(self, folder: Path) -> list[Path]:
        gc.collect()  # SQLite takes its -wal file away when nobody holds the database
        return [f for f in folder.iterdir() if not f.name.startswith("mock-provider")]

    def _copy(self, source: Path, target: Path) -> None:
        for one in self._files(source):
            put = target / one.name
            shutil.copytree(one, put) if one.is_dir() else shutil.copy2(one, put)

    def save(self) -> None:
        self.saved.mkdir()
        self._copy(self.home, self.saved)

    def roll_back(self) -> None:
        for one in self._files(self.home):
            shutil.rmtree(one) if one.is_dir() else one.unlink()
        self._copy(self.saved, self.home)


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "MockProvider", PaysWhatItIsSent)
    return Runtime(tmp_path)


def _nothing(_runtime: Runtime) -> None:
    return


def _takes_it_back(runtime: Runtime) -> None:
    runtime.approval.unlink()


def _pays(runtime: Runtime) -> None:
    assert "Refunded" in runtime.ask()


@pytest.mark.parametrize("since", [_nothing, _takes_it_back, _pays])
def test_an_approval_from_before_a_restore_is_not_used(runtime, monkeypatch, since):
    runtime.save()
    since(runtime)
    before = runtime.paid()
    runtime.roll_back()
    monkeypatch.setenv(SETTING, str(time.time() + 1))
    answer = runtime.ask()
    assert answer.startswith("Not paid. approval refused: APPROVAL_BEFORE_RESTORE: ")
    assert "it has to be signed again" in answer
    assert runtime.paid() == before


def test_a_person_who_approves_again_is_heard(runtime, monkeypatch):
    """A server that refuses everything after a restore would pass the test above."""
    runtime.save()
    runtime.roll_back()
    monkeypatch.setenv(SETTING, str(time.time() - 5))
    runtime.approval.unlink()
    _approved(runtime.home)
    assert "Refunded" in runtime.ask()
    assert runtime.paid() == 1


def test_the_restore_tool_needs_no_setting(runtime, tmp_path, monkeypatch):
    monkeypatch.delenv(SETTING, raising=False)
    ledger, saved = runtime.home / "used-approvals.db", runtime.approval.read_text()
    backup_sqlite(ledger, tmp_path / "backup")
    _pays(runtime)
    gc.collect()
    for left in runtime.home.glob("used-approvals.db*"):
        left.unlink()
    restore(tmp_path / "backup", sqlite_path=ledger, trust_embedded_key=True)
    runtime.approval.write_text(saved)
    runtime.approval.chmod(0o600)
    assert "APPROVAL_BEFORE_RESTORE" in runtime.ask()
    assert runtime.paid() == 1


# ---- the decision server ---------------------------------------------------------


@pytest.fixture
def sqlite_only(request, monkeypatch):
    if "postgresql" in request.node.name:
        pytest.skip("its restore is in test_backup.py")
    monkeypatch.delenv(SETTING, raising=False)


def _restored(source: Path, folder: Path) -> Path:
    """The database as it was at the backup, in a new file."""
    target = folder / "restored.db"
    restore(folder / "backup", sqlite_path=target, trust_embedded_key=True)
    assert source != target
    return target


def _ask_a_person(folder: Path) -> str:
    rule = {"id": "ask", "outcome": "require_approval", "reason": "ask"}
    policies = [{**rule, "capability": "test.bank"}]
    path = folder / "ask.json"
    path.write_text(json.dumps({"version": "1.0", "policies": policies}))
    return str(path)


def test_a_paid_bill_is_not_paid_again_with_the_same_approval(
    sqlite_only, begin, tmp_path
):
    """The approval and the decision are good for minutes, and the restore takes seconds."""
    policy = _ask_a_person(tmp_path)
    works = begin(PV_POLICY_FILE=policy)
    works.says(BUYER, 100_000)
    works.says(STORES, 90_000)
    yes = works.approve("bank", bill_id="B-1")
    db = Path(works.world.server.state["store"].path)
    backup_sqlite(db, tmp_path / "backup")
    answer = allowed(works.ask("bank", "B-1", approval=yes))
    assert works.permit(answer, "bank", "B-1").status_code == 200

    works = begin(PV_POLICY_FILE=policy, PV_DB_PATH=str(_restored(db, tmp_path)))
    # What the roles said is as old as the approval. They say it again.
    blocked(
        works.ask("bank", "B-1", approval=yes), "STATEMENT_BEFORE_RESTORE", "statement"
    )
    for agent, rupees in ((BUYER, 100_000), (STORES, 90_000)):
        works.says(agent, rupees, ago=-2)
    held = works.ask("bank", "B-1", approval=yes)
    assert held["decision"] == "require_approval"
    assert "APPROVAL_BEFORE_RESTORE" in held["reason"]
    time.sleep(2.1)  # the restore is rounded up, and the time of a yes down
    action = works.action("bank", works.request("bank", "B-1"))
    half_a_minute_on = datetime.now(UTC) + timedelta(
        seconds=30
    )  # when this one decides
    again = works.world.people.approve(action, request_id="req-1", now=half_a_minute_on)
    allowed(works.ask("bank", "B-1", approval=again))


def test_a_decision_from_before_gets_no_permit(sqlite_only, begin, tmp_path):
    works = begin()
    works.says(BUYER, 100_000)
    works.says(STORES, 90_000)
    answer = allowed(works.ask("bank", "B-1"))
    db = Path(works.world.server.state["store"].path)
    backup_sqlite(db, tmp_path / "backup")
    works = begin(PV_DB_PATH=str(_restored(db, tmp_path)))
    permit = works.permit(answer, "bank", "B-1")
    assert permit.status_code == 403
    assert "before the restore point" in permit.json()["detail"]["detail"]


@pytest.mark.parametrize("timestamp", [None, "soon"])
def test_a_decision_without_a_time_gets_no_permit(begin, monkeypatch, timestamp):
    decisions = begin().world.server
    decisions._require_after_restore_point({"timestamp": timestamp})
    monkeypatch.setenv(SETTING, "1")
    with pytest.raises(HTTPException, match="before the restore point"):
        decisions._require_after_restore_point({"timestamp": timestamp})


def test_what_stores_took_back_does_not_come_back(sqlite_only, begin, tmp_path):
    works = begin()
    works.says(BUYER, 100_000)
    works.says(STORES, 90_000, ago=30)
    db = Path(works.world.server.state["store"].path)
    backup_sqlite(db, tmp_path / "backup")
    works.says(STORES, 0, says="the goods went back")
    works = begin(PV_DB_PATH=str(_restored(db, tmp_path)))
    works.says(BUYER, 100_000, ago=-2)
    why = blocked(works.ask("bank", "B-1"), "STATEMENT_BEFORE_RESTORE", "statement")
    assert "what stores said about purchase-order PO-9: it was signed before" in why
    # Nor by bringing the old one again.
    answer = works.bring(said(STORES, 90_000, ago=30))
    assert answer.status_code == 403
    assert "signed before the database was restored" in answer.text
    works.says(STORES, 90_000, ago=-2)
    allowed(works.ask("bank", "B-1"))


def test_a_statement_signed_before_the_setting(begin, monkeypatch):
    works = begin()
    works.says(BUYER, 100_000)
    works.says(STORES, 90_000)
    answer = allowed(works.ask("bank", "B-1"))
    monkeypatch.setenv(SETTING, str(time.time() - 60))
    assert works.permit(answer, "bank", "B-1").status_code == 200
    monkeypatch.setenv(SETTING, str(time.time() + 1))
    blocked(works.ask("bank", "B-2"), "STATEMENT_BEFORE_RESTORE", "statement")
    assert works.permit(answer, "bank", "B-1").status_code == 403


# ---- votes -----------------------------------------------------------------------


def test_a_vote_from_before_a_restore_counts_zero():
    keys = {name: generate_voter_keypair() for name in ("a", "b")}
    voters = [{"agent_id": n, "public_key": k["public_key"]} for n, k in keys.items()]
    config = ConsensusConfig.from_dict({"threshold": 2, "voters": voters})
    action = consensus_action_id("payer", "pay", {})
    now = time.time()

    def voted(ago: float) -> str:
        checker = ConsensusChecker(config)
        checker.use_forgotten(lambda at: "old" if at <= now - 30 else None)
        votes = [
            cast_vote_v2(
                keys[name]["signing_key"],
                agent_id=name,
                action_id=action,
                vote="APPROVE",
                now=now - ago,
            )
            for name in keys
        ]
        evidence = {"consensus": {"action_id": action, "votes": votes}}
        how: dict[str, Any] = {"agent_id": "payer", "capability": "pay"}
        return checker.check(evidence, **how, arguments={}).reason

    assert "approving weight 0 of threshold 2" in voted(ago=31)
    assert voted(ago=29) == ""


def test_the_server_gives_votes_the_restore_point(begin, monkeypatch):
    works = begin()
    engine = works.world.server.state["engine"]
    consensus = getattr(engine, "engine", engine).consensus
    assert consensus._forgotten(time.time()) is None
    monkeypatch.setenv(SETTING, str(time.time() + 9))
    assert consensus._forgotten(time.time()) is not None


# ---- when it was -----------------------------------------------------------------


def _store(folder: Path, *restores: int) -> SQLiteDecisionStore:
    store = SQLiteDecisionStore(folder / "pv.db")
    with sqlite3.connect(folder / "pv.db") as conn:
        for at in restores:
            conn.execute("INSERT INTO restore_points VALUES (?, NULL)", (at,))
    return store


def test_the_last_restore_counts(tmp_path, monkeypatch):
    monkeypatch.delenv(SETTING, raising=False)
    assert restore_point(None) is None
    assert restore_point(_store(tmp_path)) is None
    store = _store(tmp_path, 100, 300, 200)
    assert restore_point(store) == 300
    monkeypatch.setenv(SETTING, "250")
    assert restore_point(store) == 300
    monkeypatch.setenv(SETTING, "350.5")
    assert restore_point(store) == 350.5
    assert restore_point(None) == 350.5


def test_the_second_of_the_restore_is_before_it(monkeypatch):
    monkeypatch.setenv(SETTING, "1000")
    for before in (1000, 999.9, datetime.fromtimestamp(1000, UTC)):
        assert "restored (1970-01-01T00:16:40Z)" in str(forgotten(before, None))
    later = datetime.fromtimestamp(1000, UTC) + timedelta(seconds=1)
    for after in (1000.1, later):
        assert forgotten(after, None) is None


@pytest.mark.parametrize("value", ["", " ", "nan", "inf", "-1", "soon"])
def test_a_setting_that_cannot_be_read_lets_nothing_count(monkeypatch, tmp_path, value):
    monkeypatch.setenv(SETTING, value)
    with pytest.raises(RestorePointError):
        restore_point(_store(tmp_path, 100))
    assert "is not a finite number" in str(forgotten(time.time(), None))


def test_a_backup_of_a_restored_database_keeps_the_moment(tmp_path, monkeypatch):
    monkeypatch.delenv(SETTING, raising=False)
    _store(tmp_path, 100).close()
    backup_sqlite(tmp_path / "pv.db", tmp_path / "backup")
    target = tmp_path / "again.db"
    report = restore(tmp_path / "backup", sqlite_path=target, trust_embedded_key=True)
    with sqlite3.connect(target) as conn:
        rows = conn.execute("SELECT * FROM restore_points ORDER BY 1").fetchall()
    assert rows == [
        (100, None),
        (report["mint_not_before"], report["backup_created_at"]),
    ]


def test_a_backup_from_before_this_version(tmp_path, monkeypatch):
    """It has no such table, and gets one."""
    monkeypatch.delenv(SETTING, raising=False)
    old = tmp_path / "pv.db"
    _store(tmp_path).close()
    with sqlite3.connect(old) as conn:
        conn.execute("DROP TABLE restore_points")
    backup_sqlite(old, tmp_path / "backup")
    target = tmp_path / "new.db"
    report = restore(tmp_path / "backup", sqlite_path=target, trust_embedded_key=True)
    assert restore_point(SQLiteDecisionStore(target)) == report["mint_not_before"]


def test_another_ledger_than_that_of_decisions(tmp_path):
    """Such as the one of a receiver. It has never had this table."""
    with sqlite3.connect(tmp_path / "other.db") as conn:
        conn.execute("CREATE TABLE seen (permit TEXT)")
    backup_sqlite(tmp_path / "other.db", tmp_path / "backup")
    target = tmp_path / "new.db"
    report = restore(tmp_path / "backup", sqlite_path=target, trust_embedded_key=True)
    with sqlite3.connect(target) as conn:
        (at,) = conn.execute("SELECT restored_at FROM restore_points").fetchone()
    assert at == report["mint_not_before"]


def test_a_restore_that_failed_writes_nothing(tmp_path):
    target = tmp_path / "there.db"
    _store(tmp_path).close()
    backup_sqlite(tmp_path / "pv.db", tmp_path / "backup")
    shutil.copy(tmp_path / "pv.db", target)
    with pytest.raises(RuntimeError, match="target exists"):
        restore(tmp_path / "backup", sqlite_path=target, trust_embedded_key=True)
    assert SQLiteDecisionStore(target).restored_at() is None
