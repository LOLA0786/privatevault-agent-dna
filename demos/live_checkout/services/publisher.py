"""The checkpoint publisher (ADRs 0054, 0056) with a one-line event log.

    python -m demos.live_checkout.services.publisher \\
        --log-url http://127.0.0.1:8702 --witness-url http://127.0.0.1:8705

``agent_dna.publisher.Publisher`` unchanged, as ``--latest --every 1``: each
second it takes the API's newest scheduled checkpoint, checks both halves of
its signature against the log's pinned keys, gets the witness to countersign
it, and writes the bundle as a create-only file under ``checkpoints/``. It
reads the log with its own audit-scope key. Each bundle written is also
logged with the time to ``checkpoints/published.jsonl``, from which the end
screen measures how soon each decision was under a witnessed checkpoint.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))  # run as a script

from demos.live_checkout import config as cfg  # noqa: E402
from demos.live_checkout.events import log, short  # noqa: E402

PUBLISHED_LOG = "published.jsonl"  # in the sink directory, beside the bundles


def build_publisher(run_dir: Path, log_url: str, witness_url: str, sink: Path) -> Any:
    from agent_dna.publisher import DirectorySink, Publisher, WitnessTarget

    ready = json.loads((run_dir / "READY").read_text(encoding="utf-8"))
    return Publisher(
        log_url=log_url,
        api_key=(run_dir / "api-key-publisher.txt").read_text(encoding="utf-8").strip(),
        trusted_keys=frozenset({ready["decision_public_key"]}),
        trusted_pq_key_ids=frozenset({ready["decision_pq_key_id"]}),
        witnesses=[
            WitnessTarget(
                ready["log_witness"],
                witness_url.rstrip("/"),
                ready["log_witness_public_key"],
                frozenset({ready["log_witness_pq_key_id"]}),
            )
        ],
        sinks=[DirectorySink(sink)],
        min_witnesses=1,
        latest=True,
    )


def run(
    publisher: Any,
    published_log: Path,
    *,
    every: float = 1.0,
    rounds: int | None = None,
    clock: Any = time.time,
    sleep: Any = time.sleep,
) -> None:
    """Publish every ``every`` seconds; ``rounds`` bounds it for tests."""
    from agent_dna.publisher import PublishError

    published_log.parent.mkdir(parents=True, exist_ok=True)
    last_problem = None
    done = 0
    while rounds is None or done < rounds:
        done += 1
        try:
            report = publisher.publish_once()
        except PublishError as exc:
            problem = str(exc)
            if "404" in problem:  # no scheduled checkpoint yet: an empty log
                problem = "waiting for the first checkpoint"
            if problem != last_problem:
                log("publisher", "WAITING" if "waiting" in problem else "FAIL", problem)
                last_problem = problem
        except OSError as exc:  # the API or the witness is not up yet
            problem = f"unreachable: {exc}"
            if problem != last_problem:
                log("publisher", "WAITING", problem)
                last_problem = problem
        else:
            last_problem = None
            if not report.get("unchanged"):
                entry = {
                    "t": clock(),
                    "tree_size": report["tree_size"],
                    "checkpoint_hash": report["checkpoint_hash"],
                    "witnessed_by": report["witnessed_by"],
                    "written_to": report["written_to"],
                }
                with published_log.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, sort_keys=True) + "\n")
                log(
                    "publisher",
                    "PUBLISHED",
                    "",
                    tree_size=report["tree_size"],
                    checkpoint=short(report["checkpoint_hash"], 13),
                    witnessed_by=",".join(report["witnessed_by"]) or None,
                )
        if rounds is None or done < rounds:
            sleep(every)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log-url", default=None)
    parser.add_argument("--witness-url", default=None)
    parser.add_argument(
        "--sink-dir", default=None, help="default: checkpoints/ in the run directory"
    )
    parser.add_argument("--every", type=float, default=1.0)
    parser.add_argument("--run-dir", default=None)
    # services.sh passes --host/--port to every service; this one serves nothing
    parser.add_argument("--host", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--port", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.run_dir:
        os.environ["PV_LIVE_RUN_DIR"] = args.run_dir
    run_dir = cfg.run_dir()
    if not (run_dir / "api-key-publisher.txt").exists():
        raise SystemExit(
            "publisher: no audit key in the run directory; run bootstrap.py"
        )
    log_url = args.log_url or cfg.url("privatevault")
    witness_url = args.witness_url or cfg.url("log_witness")
    sink = Path(args.sink_dir) if args.sink_dir else run_dir / "checkpoints"
    publisher = build_publisher(run_dir, log_url, witness_url, sink)
    log(
        "publisher",
        "READY",
        "",
        log=log_url,
        witness=witness_url,
        sink=str(sink),
        every=f"{args.every}s",
    )
    run(publisher, sink / PUBLISHED_LOG, every=args.every)
    return 0


if __name__ == "__main__":
    sys.exit(main())
