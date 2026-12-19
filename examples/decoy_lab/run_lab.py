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
        "measured in this process)."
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
    well = ", ".join(f"{s} {v:.2f}" for s, v in result.blend_in_auc.items())
    badly = ", ".join(f"{s} {v:.2f}" for s, v in result.badly_planted_auc.items())
    print(
        "Telling planted rows from real by how unusual they look, on 2,000 real "
        f"and 100 planted rows per store (three seeds): AUC {well}. A filter "
        "that cannot tell them apart lands between "
        f"{0.5 - result.coin_flip_band:.2f} and {0.5 + result.coin_flip_band:.2f}; "
        f"badly planted rows score {badly}."
    )
    print()
    print(result.report)
    return 0 if result.blocked_at_first_use else 1


if __name__ == "__main__":
    sys.exit(main())
