"""Run the decoy lab: python examples/decoy_lab/run_lab.py [--fast]

Builds a mock bank in a temporary folder, plants decoys, puts PrivateVault
on the agents' path, runs a scripted attacker and prints what happened and
the incident report draft. Everything is made up and stays on this machine.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab import run_lab  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fast", action="store_true", help="no pauses")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        result = run_lab(Path(work), fast=args.fast)
    print()
    print(
        "Refused at the first use of a planted value through PrivateVault, the "
        f"agent suspended in the same request: {result.blocked_at_first_use} "
        f"(the refusal came back {result.block_latency_ms:.1f} ms after the call, "
        f"in this process; {result.seconds_from_theft_to_block:.2f} s after the "
        "dump began)."
    )
    print(
        f"Payouts sent straight to the payout API with the stolen key: "
        f"{result.payouts_attempted}, not blocked (that path does not go through "
        "PrivateVault); the simulator recorded the destination account and moved "
        "no money."
    )
    print(
        f"Real leads the attacker reached first: {result.allowed_before_block} "
        "(plant more decoys to make this smaller)."
    )
    print(
        f"Filtering out unusual-looking rows told planted from real at AUC "
        f"{result.filter_auc:.2f} (0.50 is a coin flip)."
    )
    print()
    print(result.report)
    return 0 if result.blocked_at_first_use else 1


if __name__ == "__main__":
    sys.exit(main())
