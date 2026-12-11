"""Operator-supplied traces can replace the synthetic drift profile.

The fit withholds label fields and blocked outcomes, and it records that
no accuracy is claimed. A path that cannot be fit does not fall back to
the synthetic profile.
"""

from __future__ import annotations

import json

import pytest

from agent_dna.composition import RuntimeConfig, build_production_runtime
from agent_dna.scan.calibrate import (
    SYNTHETIC_SUMMARY,
    calibration_report,
    load_operator_traces,
    main,
    train_runtime_scorer,
)

_LOG = "\n".join(
    [
        json.dumps(
            {
                "agent_id": "ops",
                "tool": "crm.read_contact",
                "ts": 1_700_000_000,
                "arguments": {"amount": 10, "is_fraud": True, "card": "4111-secret"},
                "outcome": "ok",
            }
        ),
        json.dumps(
            {
                "agent_id": "ops",
                "tool": "payments.drain",
                "ts": 1_700_000_030,
                "arguments": {"amount": 1},
                "outcome": "blocked",
            }
        ),
        json.dumps(
            {
                "agent_id": "ops",
                "capability": "crm.update_contact",
                "timestamp": 1_700_000_060,
                "args": {"fields": 1},
            }
        ),
    ]
)


def _cfg(tmp_path):
    return RuntimeConfig(db_path=str(tmp_path / "pv.db"))


def test_default_profile_stays_synthetic(tmp_path, monkeypatch):
    monkeypatch.delenv("PV_PROFILE_TRACES", raising=False)
    scorer, record = train_runtime_scorer([])
    assert record["summary"] == SYNTHETIC_SUMMARY
    assert record["source"] == "synthetic"
    assert record["accuracy_claim"] is None
    assert scorer.manifold.known_capability("crm.read_contact")
    runtime = build_production_runtime(_cfg(tmp_path))
    assert runtime.composition["calibration"]["summary"] == SYNTHETIC_SUMMARY
    assert "synthetic" in runtime.composition["drift"]["detail"]


def test_operator_log_withholds_labels_and_blocked_actions(tmp_path, monkeypatch):
    path = tmp_path / "traces.jsonl"
    path.write_text(_LOG + "\n", encoding="utf-8")
    monkeypatch.setenv("PV_PROFILE_TRACES", str(path))
    runtime = build_production_runtime(_cfg(tmp_path))
    scorer = runtime.engine.engine.scorer
    profile = scorer.manifold.profiles["crm.read_contact"]
    assert scorer.manifold.known_capability("crm.read_contact")
    assert scorer.manifold.known_capability("crm.update_contact")
    assert not scorer.manifold.known_capability("payments.drain")
    assert "is_fraud" not in profile.categorical
    assert "card" in profile.categorical
    calibration = runtime.composition["calibration"]
    assert calibration["source"] == "operator-supplied"
    assert calibration["accuracy_claim"] is None
    assert calibration["actions"] == 2
    assert "synthetic" not in runtime.composition["drift"]["detail"]
    assert "No accuracy is claimed" in runtime.composition["drift"]["detail"]


def test_a_missing_or_empty_log_does_not_fall_back(tmp_path, monkeypatch):
    monkeypatch.setenv("PV_PROFILE_TRACES", str(tmp_path / "missing.jsonl"))
    with pytest.raises(RuntimeError, match="readable log"):
        build_production_runtime(_cfg(tmp_path))
    empty = tmp_path / "empty.jsonl"
    empty.write_text("\n", encoding="utf-8")
    monkeypatch.setenv("PV_PROFILE_TRACES", str(empty))
    with pytest.raises(RuntimeError, match="refusing to fall back"):
        build_production_runtime(_cfg(tmp_path / "again"))


def test_report_carries_no_payload_and_no_accuracy_claim(tmp_path, capsys):
    path = tmp_path / "traces.jsonl"
    path.write_text(_LOG + "\n", encoding="utf-8")
    assert main(["--input", str(path), "--out", str(tmp_path / "profiles")]) == 0
    report_path = tmp_path / "profiles" / "calibration-report.json"
    text = report_path.read_text(encoding="utf-8")
    report = json.loads(text)
    fingerprint = (tmp_path / "profiles" / "ops" / "calibrated.json").read_text(
        encoding="utf-8"
    )
    printed = capsys.readouterr().out
    assert report["accuracy_claim"] is None
    assert report["actions_used"] == 2
    assert report["labels_withheld"] == 1
    assert report["blocked_withheld"] == 1
    assert "4111-secret" not in text
    assert "4111-secret" not in fingerprint
    assert "4111-secret" not in printed
    assert "No accuracy is claimed" in printed


def test_committed_session_log_ingests_without_an_accuracy_claim():
    prepared = load_operator_traces(
        "benchmarks/live-agent/claude_session_2026-08-01.jsonl"
    )
    report = calibration_report(prepared)
    assert prepared.actions_used >= 1
    assert report["accuracy_claim"] is None
    assert report["source"] == "operator-supplied"
