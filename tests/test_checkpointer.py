"""Checkpoints on a schedule (ADR 0056).

Claims -> tests:
  - PV_CHECKPOINT_EVERY / PV_CHECKPOINT_EVERY_RECORDS parse strictly: unset
    or 0 is off, anything malformed or out of range refuses
    -> test_schedule_from_env[*], test_schedule_refuses[*]
  - A round signs a checkpoint only when the tree grew; another instance's
    fresh checkpoint is not duplicated unless enough records wait; the
    store keeps only larger ones
    -> test_a_round_signs_only_new_records, test_a_fresh_checkpoint_is_not_duplicated
  - The thread checkpoints on time and early on the record count, and a
    failing round is counted, logged and retried, never fatal
    -> test_the_thread_checkpoints_on_time, test_the_record_count_triggers_early,
       test_a_failing_round_is_retried
  - The API: hybrid-signed scheduled checkpoints at /latest covering every
    decision within the interval, live status in /v1/runtime, the banner
    says on or off, a malformed schedule refuses to start
    -> test_the_api_checkpoints_every_decision, test_the_banner_says_off,
       test_a_malformed_schedule_refuses_to_start
  - The publisher's --latest mode takes each scheduled checkpoint to the
    witnesses once, and explains a log without a schedule
    -> test_publisher_latest_publishes_each_checkpoint_once,
       test_publisher_latest_without_a_schedule
  - tools/latency_guard.py runs end to end and reports every number CI's
    latency job judges (the 100,000-record gate itself runs in CI)
    -> test_the_latency_guard_runs
  - It keeps the log in RAM where it can, says why when it cannot, and
    deletes the log when the run ends
    -> test_the_latency_guard_keeps_its_log_in_ram_or_says_why
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_dna import checkpointer, log_tree
from agent_dna.checkpoint import signature_problem
from agent_dna.checkpointer import Checkpointer, Schedule, schedule_from_env
from agent_dna.publisher import DirectorySink, Publisher, PublishError
from agent_dna.signer import ReceiptSigner, generate_keypair
from agent_dna.sqlite_store import SQLiteDecisionStore
from tests.test_log_tree import Ledger
from tests.test_witnessed_log import Log, _router, _target, _witness


def _wait(predicate, timeout: float = 5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("timed out waiting")


# ---- the schedule --------------------------------------------------------------


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, None),
        ({"PV_CHECKPOINT_EVERY": "0"}, None),
        ({"PV_CHECKPOINT_EVERY": "1"}, Schedule(1.0, 1000)),
        ({"PV_CHECKPOINT_EVERY": " 0.5 "}, Schedule(0.5, 1000)),
        (
            {"PV_CHECKPOINT_EVERY": "60", "PV_CHECKPOINT_EVERY_RECORDS": "250"},
            Schedule(60.0, 250),
        ),
        (
            {"PV_CHECKPOINT_EVERY": "1", "PV_CHECKPOINT_EVERY_RECORDS": "0"},
            Schedule(1.0, 0),
        ),
    ],
)
def test_schedule_from_env(env, expected):
    assert schedule_from_env(env) == expected


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"PV_CHECKPOINT_EVERY": "1s"}, "must be a number of seconds"),
        ({"PV_CHECKPOINT_EVERY": "-1"}, "between 0.1 and 86400"),
        ({"PV_CHECKPOINT_EVERY": "0.01"}, "between 0.1 and 86400"),
        ({"PV_CHECKPOINT_EVERY": "nan"}, "between 0.1 and 86400"),
        ({"PV_CHECKPOINT_EVERY": "inf"}, "between 0.1 and 86400"),
        (
            {"PV_CHECKPOINT_EVERY": "1", "PV_CHECKPOINT_EVERY_RECORDS": "1e3"},
            "must be a whole number",
        ),
        (
            {"PV_CHECKPOINT_EVERY": "1", "PV_CHECKPOINT_EVERY_RECORDS": "-5"},
            "must be a whole number",
        ),
    ],
)
def test_schedule_refuses(env, message):
    with pytest.raises(ValueError, match=message):
        schedule_from_env(env)


def test_describe_names_the_signature():
    keys = generate_keypair()
    ed25519 = ReceiptSigner(seed_hex=keys["signing_key"])
    hybrid = ReceiptSigner(seed_hex=keys["signing_key"], pq_seed_hex="11" * 32)
    every = Schedule(1.0, 1000)
    assert checkpointer.describe(None, ed25519)[0] == "not_configured"
    assert "unsigned" in checkpointer.describe(every, None)[1]
    assert "Ed25519 only" in checkpointer.describe(every, ed25519)[1]
    status, detail = checkpointer.describe(every, hybrid)
    assert status == "attached"
    assert detail.startswith(
        "a version 2 checkpoint every 1 s or when 1000 records wait, "
        "signed hybrid Ed25519 + ML-DSA-65"
    )


# ---- rounds ----------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def _count(store) -> int:
    return int(store._conn.execute("SELECT count(*) FROM records").fetchone()[0])


def _ledger(tmp_path, name="cp.db") -> Ledger:
    return Ledger(SQLiteDecisionStore(tmp_path / name))


def test_a_round_signs_only_new_records(tmp_path):
    ledger = _ledger(tmp_path)
    wall = Clock()
    rounds = Checkpointer(
        ledger.store, ledger.signer, Schedule(1.0, 1000), origin="o", wall=wall
    )
    assert rounds.tick() is None  # an empty log has nothing to sign
    ledger.steps(4)
    made = rounds.tick()
    assert made["record_count"] == 6 and made["spec"] == "pv-checkpoint/2"
    assert signature_problem(made, {ledger.signer.public_key}) is None
    assert ledger.store.log_latest_checkpoint() == made
    wall.now += 5
    assert rounds.tick() is None  # nothing new
    ledger.steps(1)
    wall.now += 5
    assert rounds.tick()["record_count"] == 7


def test_a_fresh_checkpoint_is_not_duplicated(tmp_path):
    ledger = _ledger(tmp_path)
    wall = Clock()
    one = Checkpointer(
        ledger.store, ledger.signer, Schedule(10.0, 5), origin="o", wall=wall
    )
    other = Checkpointer(
        SQLiteDecisionStore(tmp_path / "cp.db"),
        ledger.signer,
        Schedule(10.0, 5),
        origin="o",
        wall=wall,
    )
    ledger.steps(2)
    assert one.tick()["record_count"] == 3
    ledger.steps(1)  # one record waits; the other instance's is 0 s old
    wall.now += 1
    assert other.tick() is None
    ledger.steps(4)  # 7 now wait: the record trigger overrides freshness
    assert other.tick()["record_count"] == 10
    wall.now += 9.5  # 0.9 of the interval has passed: due again
    ledger.steps(1)
    assert one.tick()["record_count"] == 11


def test_the_thread_checkpoints_on_time(tmp_path):
    ledger = _ledger(tmp_path)
    rounds = Checkpointer(ledger.store, ledger.signer, Schedule(0.2, 0), poll=0.02)
    rounds.start()
    try:
        ledger.steps(10)
        total = _count(ledger.store)
        _wait(
            lambda: (
                (ledger.store.log_latest_checkpoint() or {}).get("record_count")
                == total
            )
        )
        with pytest.raises(RuntimeError, match="already running"):
            rounds.start()
    finally:
        rounds.stop()
    status = rounds.status()
    assert status["made"] >= 1 and status["failures"] == 0
    assert status["last_record_count"] == total == log_tree.current(ledger.store).size


def test_the_record_count_triggers_early(tmp_path):
    ledger = _ledger(tmp_path)
    rounds = Checkpointer(ledger.store, ledger.signer, Schedule(3600.0, 6), poll=0.02)
    rounds.start()
    try:
        ledger.steps(4)  # 6 records: the trigger, an hour before the timer
        _wait(lambda: ledger.store.log_latest_checkpoint(), timeout=3)
    finally:
        rounds.stop()
    assert ledger.store.log_latest_checkpoint()["record_count"] == 6


def test_a_failing_round_is_retried(tmp_path, caplog, monkeypatch):
    import logging

    # logging.disable is process-wide; a demo run in-process earlier once
    # left it on, which silently drops the warning this test reads.
    monkeypatch.setattr(logging.root.manager, "disable", logging.NOTSET)
    ledger = _ledger(tmp_path)

    class Flaky:
        pq_signer = None
        fail = True

        def sign_hash(self, digest):
            if self.fail:
                raise ConnectionError("KMS unreachable")
            return ledger.signer.sign_hash(digest)

    signer = Flaky()
    rounds = Checkpointer(ledger.store, signer, Schedule(0.1, 0), poll=0.02)
    rounds.start()
    try:
        ledger.steps(2)
        _wait(lambda: rounds.status()["failures"] >= 2)
        assert rounds.status()["last_error"] == "ConnectionError: KMS unreachable"
        assert "checkpoint round failed" in caplog.text
        signer.fail = False
        _wait(lambda: rounds.status()["made"] >= 1)
    finally:
        rounds.stop()
    assert rounds.status()["last_error"] is None
    assert ledger.store.log_latest_checkpoint()["record_count"] == 3


# ---- the API and the publisher ----------------------------------------------------------


@pytest.fixture
def scheduled_log(tmp_path, monkeypatch):
    monkeypatch.setenv("PV_CHECKPOINT_EVERY", "0.2")
    log = Log(tmp_path, monkeypatch)
    yield log
    log.client.__exit__(None, None, None)


def _records(log: Log) -> int:
    return log.client.get("/v1/audit/checkpoint?version=2").json()["record_count"]


def test_the_api_checkpoints_every_decision(scheduled_log):
    log = scheduled_log
    log.decide(12)
    total = _records(log)
    latest = _wait(
        lambda: (
            (r := log.client.get("/v1/audit/checkpoint/latest")).status_code == 200
            and r.json()["record_count"] == total
            and r.json()
        )
    )
    assert latest["spec"] == "pv-checkpoint/2" and latest["origin"] == "acme-prod"
    assert latest["signature"]["algorithm"] != "Ed25519"  # hybrid, ML-DSA-65 bound
    assert signature_problem(latest, {log.keys["public_key"]}, {log.pq_key_id}) is None
    live = log.client.get("/v1/runtime").json()["composition"]["checkpoints"]
    assert live["status"] == "attached" and live["live"]["made"] >= 1
    assert live["live"]["failures"] == 0


def test_the_banner_says_off(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("PV_CHECKPOINT_EVERY", raising=False)
    log = Log(tmp_path, monkeypatch)
    try:
        response = log.client.get("/v1/audit/checkpoint/latest")
        assert response.status_code == 404
        assert "set PV_CHECKPOINT_EVERY" in response.json()["detail"]
    finally:
        log.client.__exit__(None, None, None)
    assert (
        "RUNTIME: checkpoints not attached -- checkpoints are made only when "
        "GET /v1/audit/checkpoint is called" in capsys.readouterr().err
    )


def test_a_malformed_schedule_refuses_to_start(tmp_path, monkeypatch):
    monkeypatch.setenv("PV_CHECKPOINT_EVERY", "every second")
    with pytest.raises(RuntimeError, match="PV_CHECKPOINT_EVERY must be a number"):
        Log(tmp_path, monkeypatch)


def test_publisher_latest_publishes_each_checkpoint_once(scheduled_log, tmp_path):
    log = scheduled_log
    witnesses = [_witness(log, tmp_path, "w1"), _witness(log, tmp_path, "w2")]
    from fastapi.testclient import TestClient

    from agent_dna.witness import create_app

    clients = {"http://log": log.client}
    clients.update({f"http://{w.name}": TestClient(create_app(w)) for w in witnesses})
    publisher = Publisher(
        log_url="http://log",
        api_key="",
        trusted_keys=frozenset({log.keys["public_key"]}),
        trusted_pq_key_ids=frozenset({log.pq_key_id}),
        witnesses=[_target(w) for w in witnesses],
        sinks=[DirectorySink(tmp_path / "published")],
        min_witnesses=2,
        http=_router(clients),
        latest=True,
    )
    log.decide(3)
    _wait(lambda: log.client.get("/v1/audit/checkpoint/latest").status_code == 200)
    first = publisher.publish_once()
    assert first["witnessed_by"] == ["w1", "w2"]
    again = publisher.publish_once()
    assert again == {
        "tree_size": first["tree_size"],
        "checkpoint_hash": first["checkpoint_hash"],
        "unchanged": True,
    }
    log.decide(3)
    total = _records(log)
    _wait(
        lambda: (
            log.client.get("/v1/audit/checkpoint/latest").json()["record_count"]
            == total
        )
    )
    second = publisher.publish_once()
    assert second["tree_size"] == total > first["tree_size"]
    assert second["witnessed_by"] == ["w1", "w2"]  # an append, by their proofs
    assert len(list((tmp_path / "published").rglob("*.json"))) == 2


def test_publisher_latest_without_a_schedule(tmp_path, monkeypatch):
    monkeypatch.delenv("PV_CHECKPOINT_EVERY", raising=False)
    log = Log(tmp_path, monkeypatch)
    try:
        publisher = Publisher(
            log_url="http://log",
            api_key="",
            trusted_keys=frozenset({log.keys["public_key"]}),
            trusted_pq_key_ids=frozenset(),
            witnesses=[],
            sinks=[DirectorySink(tmp_path / "published")],
            http=_router({"http://log": log.client}),
            latest=True,
        )
        with pytest.raises(PublishError, match="404.*set PV_CHECKPOINT_EVERY"):
            publisher.publish_once()
    finally:
        log.client.__exit__(None, None, None)


def test_the_latency_guard_runs(tmp_path):
    out = tmp_path / "latency.json"
    run = subprocess.run(
        [
            sys.executable,
            "tools/latency_guard.py",
            "--records",
            "400",
            "--decisions",
            "60",
            "--rounds",
            "1",
            "--warmup",
            "20",
            "--every",
            "0.2",
            "--out",
            str(out),
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert run.returncode in (0, 1), run.stdout + run.stderr  # 1: over budget
    result = json.loads(out.read_text())
    assert result["format"] == "pv-latency-guard/1"
    assert result["log_size_at_end"] >= 400 + 20 + 120
    assert result["checkpoint_rounds"]["n"] >= 1
    assert result["coverage_lag_s"] <= 0.2 + 1.0
    for side in ("decide_without_checkpoints", "decide_with_checkpoints"):
        assert result[side]["n"] == 60 and result[side]["p99_ms"] > 0
    assert result["limits"]["p99_ms"] == round(
        result["decide_without_checkpoints"]["p99_ms"] * 1.2 + 1.0, 3
    )
    assert result["database"]["on"] in ("ram", "disk")
    assert not Path(result["database"]["path"]).parent.exists()  # deleted


def _latency_guard():
    path = Path(__file__).resolve().parents[1] / "tools" / "latency_guard.py"
    spec = importlib.util.spec_from_file_location("latency_guard", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_guard_keeps_its_log_in_ram_or_says_why(tmp_path):
    guard = _latency_guard()
    missing = tmp_path / "missing"
    assert guard.ram_problem(10, missing) == f"{missing} does not exist here"
    assert guard.ram_problem(10, tmp_path) == (
        f"{tmp_path} is not a RAM file system (tmpfs)"
    )
    folder, where = guard.workdir_for(10, on_disk=True)
    try:
        assert where == "disk" and folder.is_dir()
    finally:
        shutil.rmtree(folder)
    ram = guard.RAM_DIR
    if guard.ram_problem(10) is None:  # Linux, as on CI
        assert guard._is_tmpfs(ram)
        assert "MB is needed" in guard.ram_problem(10**12)
        folder, where = guard.workdir_for(10, on_disk=False)
        try:
            assert where == "ram" and folder.parent == ram
        finally:
            shutil.rmtree(folder)
