"""Fit a behavioral profile from traces an operator already has.

The profile the API ships is fit on synthetic traces. This module is how
an operator replaces that with their own log. It does not download a
dataset, invent rows, or produce an accuracy number. Label fields are
removed before the fit. Actions the source marked blocked are left out,
the same rule as the runtime baseline: a refusal is not evidence of
normal behaviour.

``PV_PROFILE_TRACES`` points the running service at a log. Without it,
nothing here runs and the synthetic profile stays in place.

    python -m agent_dna.scan.calibrate --input traces.jsonl --out profiles/
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from ..adapters import synthetic_normal_trace
from ..dynamics import BehaviorDynamics
from ..fingerprint import FingerprintBuilder
from ..manifold import CapabilityManifold
from ..profile_store import ProfileStore
from ..scorer import DriftScorer
from ..trace import AgentAction, ExecutionTrace
from .ingest import ingest

PROFILE_TRACES_ENV = "PV_PROFILE_TRACES"
SYNTHETIC_SUMMARY = "synthetic behavioral profile — pilot trace pending"

# Names a log might use for an answer key. They are not features.
LABEL_KEYS = frozenset(
    {
        "is_fraud",
        "IS_FRAUD",
        "alert_id",
        "ALERT_ID",
        "alert_type",
        "ALERT_TYPE",
        "label",
        "labels",
        "ground_truth",
        "y",
    }
)

_NOTE = (
    "No accuracy is claimed. Label fields were removed before the fit and "
    "blocked outcomes were not trained on. The API keeps its synthetic "
    "profile until PV_PROFILE_TRACES points at a log. Per-agent files here "
    "are snapshots; the service fits one profile from the whole file."
)


@dataclass(frozen=True)
class PreparedTraces:
    traces: tuple[ExecutionTrace, ...]
    actions_used: int
    rows_skipped: int
    blocked_withheld: int
    labels_withheld: int
    source_format: str
    source_path: str
    agents: tuple[str, ...]


def prepare_actions(
    actions: Sequence[AgentAction],
) -> tuple[list[AgentAction], int, int]:
    """Drop blocked outcomes and label fields. Returns (kept, blocked, labelled)."""
    kept: list[AgentAction] = []
    blocked = 0
    labelled = 0
    for action in actions:
        if action.outcome == "blocked":
            blocked += 1
            continue
        arguments = action.arguments
        if any(key in arguments for key in LABEL_KEYS):
            labelled += 1
            arguments = {
                key: value for key, value in arguments.items() if key not in LABEL_KEYS
            }
            action = replace(action, arguments=arguments)
        kept.append(action)
    return kept, blocked, labelled


def traces_from_actions(actions: Iterable[AgentAction]) -> list[ExecutionTrace]:
    """One trace per agent, in file order. Nothing is reordered inside an agent."""
    grouped: dict[str, ExecutionTrace] = {}
    order: list[str] = []
    for action in actions:
        trace = grouped.get(action.agent_id)
        if trace is None:
            trace = ExecutionTrace(agent_id=action.agent_id)
            grouped[action.agent_id] = trace
            order.append(action.agent_id)
        trace.add(action)
    return [grouped[agent_id] for agent_id in order]


def load_operator_traces(path: str | Path, fmt: str = "auto") -> PreparedTraces:
    """Read a log. Refuses a missing file or a file that yields no actions."""
    try:
        result = ingest(path, fmt)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"{PROFILE_TRACES_ENV} does not name a readable log ({path})"
        ) from exc
    kept, blocked, labelled = prepare_actions(result.actions)
    if not kept:
        raise RuntimeError(
            f"{PROFILE_TRACES_ENV} produced no actions to fit "
            f"({result.lines_read} lines, {len(result.skipped)} skipped, "
            f"{blocked} blocked); refusing to fall back to the synthetic profile"
        )
    traces = traces_from_actions(kept)
    return PreparedTraces(
        traces=tuple(traces),
        actions_used=len(kept),
        rows_skipped=len(result.skipped),
        blocked_withheld=blocked,
        labels_withheld=labelled,
        source_format=result.source_format,
        source_path=str(path),
        agents=tuple(result.agents()),
    )


def fit_scorer(traces: Sequence[ExecutionTrace]) -> DriftScorer:
    manifold = CapabilityManifold().fit(traces)
    dynamics = BehaviorDynamics().fit(traces)
    return DriftScorer(manifold, dynamics)


def _with_baseline(
    traces: list[ExecutionTrace], extra_capabilities: Sequence[str]
) -> list[ExecutionTrace]:
    if not extra_capabilities:
        return traces
    trace = ExecutionTrace(agent_id="grant-baseline")
    timestamp = 1_700_000_000.0
    for capability in extra_capabilities:
        for _ in range(6):
            timestamp += 30.0
            trace.add(
                AgentAction(
                    agent_id="grant-baseline",
                    capability=capability,
                    timestamp=timestamp,
                    arguments={},
                )
            )
    return [*traces, trace]


def _synthetic_detail(extra_capabilities: Sequence[str]) -> str:
    if extra_capabilities:
        return (
            "CALIBRATION CAVEAT: scorer trained on synthetic traces "
            "until a real execution trace is wired -- the openly stated "
            "binding constraint; PV_BASELINE_CAPABILITIES override "
            f"active: {','.join(extra_capabilities)}"
        )
    return (
        "CALIBRATION CAVEAT: scorer trained on synthetic "
        "traces until a real execution trace is wired -- the "
        "openly stated binding constraint"
    )


def train_runtime_scorer(
    extra_capabilities: Sequence[str] | None = None,
) -> tuple[DriftScorer, dict[str, Any]]:
    """The scorer composition attaches, and the calibration record beside it.

    Unset ``PV_PROFILE_TRACES`` keeps the synthetic profile. A set path that
    cannot be fit refuses to start: it does not quietly go back to synthetic.
    """
    extras = list(extra_capabilities or [])
    path = os.getenv(PROFILE_TRACES_ENV, "").strip()
    if not path:
        training = [synthetic_normal_trace(seed=index, loops=6) for index in range(8)]
        scorer = fit_scorer(_with_baseline(training, extras))
        return scorer, {
            "summary": SYNTHETIC_SUMMARY,
            "source": "synthetic",
            "drift_detail": _synthetic_detail(extras),
            "actions": sum(len(trace) for trace in training),
            "accuracy_claim": None,
        }
    prepared = load_operator_traces(path)
    scorer = fit_scorer(_with_baseline(list(prepared.traces), extras))
    detail = (
        "CALIBRATION CAVEAT: scorer fit on operator-supplied traces "
        f"({prepared.actions_used} actions; {prepared.rows_skipped} rows skipped; "
        f"{prepared.blocked_withheld} blocked outcomes withheld; "
        f"{prepared.labels_withheld} label fields withheld). No accuracy is claimed."
    )
    if extras:
        detail += " PV_BASELINE_CAPABILITIES override active: " + ",".join(extras)
    summary = (
        f"operator-supplied traces ({prepared.actions_used} actions) — "
        "no accuracy claim; labels withheld"
    )
    return scorer, {
        "summary": summary,
        "source": "operator-supplied",
        "drift_detail": detail,
        "actions": prepared.actions_used,
        "rows_skipped": prepared.rows_skipped,
        "blocked_withheld": prepared.blocked_withheld,
        "labels_withheld": prepared.labels_withheld,
        "format": prepared.source_format,
        "agents": list(prepared.agents),
        "accuracy_claim": None,
    }


def calibration_report(prepared: PreparedTraces) -> dict[str, Any]:
    """What an operator can publish about a fit. No scores, no payloads."""
    return {
        "source": "operator-supplied",
        "path": prepared.source_path,
        "format": prepared.source_format,
        "actions_used": prepared.actions_used,
        "rows_skipped": prepared.rows_skipped,
        "blocked_withheld": prepared.blocked_withheld,
        "labels_withheld": prepared.labels_withheld,
        "agents": list(prepared.agents),
        "accuracy_claim": None,
        "note": _NOTE,
    }


def write_profiles(prepared: PreparedTraces, out: Path) -> list[Path]:
    store = ProfileStore(str(out))
    builder = FingerprintBuilder()
    written: list[Path] = []
    for agent_id in prepared.agents:
        agent_traces = [
            trace for trace in prepared.traces if trace.agent_id == agent_id
        ]
        fingerprint = builder.build(
            agent_id,
            CapabilityManifold().fit(agent_traces),
            BehaviorDynamics().fit(agent_traces),
        )
        written.append(store.save(fingerprint, "calibrated"))
    report_path = out / "calibration-report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(calibration_report(prepared), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    written.append(report_path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fit a behavioral profile from an operator-supplied log. "
        "Does not claim accuracy and does not change the running service."
    )
    parser.add_argument(
        "--input", required=True, help="log file (jsonl, csv, mcp, ...)"
    )
    parser.add_argument(
        "--format", default="auto", help="ingest format (default: auto)"
    )
    parser.add_argument("--out", default="profiles", help="directory for snapshots")
    args = parser.parse_args(argv)
    try:
        prepared = load_operator_traces(args.input, args.format)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    written = write_profiles(prepared, Path(args.out))
    report = calibration_report(prepared)
    print(
        f"fit {report['actions_used']} actions for {len(report['agents'])} agents "
        f"from {report['format']}; labels withheld: {report['labels_withheld']}; "
        f"blocked withheld: {report['blocked_withheld']}"
    )
    print(_NOTE)
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
