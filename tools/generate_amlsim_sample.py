#!/usr/bin/env python3
"""Write a small synthetic stand-in for data/amlsim/transactions.csv.

The repository used to commit a ~61 MB transactions extract. That file
is not the product, and it is no longer in the tree. This script writes
a deterministic CSV with the same columns so examples/amlsim can run.

It is not the AMLSim dataset and its IS_FRAUD column is not ground
truth from a bank. The example still keeps that column out of the
evidence it passes to the engine.

    python tools/generate_amlsim_sample.py
    python tools/generate_amlsim_sample.py --rows 8000 --transfers 6000 --seed 20261211
"""

from __future__ import annotations

import argparse
import csv
import random
import sys
from pathlib import Path

COLUMNS = (
    "TX_ID",
    "SENDER_ACCOUNT_ID",
    "RECEIVER_ACCOUNT_ID",
    "TX_TYPE",
    "TX_AMOUNT",
    "TIMESTAMP",
    "IS_FRAUD",
    "ALERT_ID",
)
OTHER_TYPES = ("CASH_IN", "CASH_OUT", "DEBIT", "PAYMENT")
DEFAULT_OUT = (
    Path(__file__).resolve().parent.parent / "data" / "amlsim" / "transactions.csv"
)


def generate(path: Path, *, rows: int, transfers: int, seed: int) -> None:
    if rows < 1 or transfers < 0 or transfers > rows:
        raise ValueError("transfers must be between 0 and rows")
    rng = random.Random(seed)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        for tx_id in range(1, rows + 1):
            sender = rng.randrange(0, 10000)
            receiver = rng.randrange(0, 10000)
            fraud = rng.random() < 0.02
            writer.writerow(
                {
                    "TX_ID": tx_id,
                    "SENDER_ACCOUNT_ID": sender,
                    "RECEIVER_ACCOUNT_ID": receiver,
                    "TX_TYPE": "TRANSFER"
                    if tx_id <= transfers
                    else rng.choice(OTHER_TYPES),
                    "TX_AMOUNT": f"{rng.uniform(0.5, 500.0):.2f}",
                    "TIMESTAMP": tx_id - 1,
                    "IS_FRAUD": "True" if fraud else "False",
                    "ALERT_ID": rng.randrange(1, 400) if fraud else -1,
                }
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--rows", type=int, default=8000)
    parser.add_argument("--transfers", type=int, default=6000)
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing file (a real extract you placed here is not replaced otherwise)",
    )
    args = parser.parse_args(argv)
    if args.out.exists() and not args.force:
        print(
            f"{args.out} already exists. Refusing to overwrite it. Pass --force to replace it.",
            file=sys.stderr,
        )
        return 2
    try:
        generate(args.out, rows=args.rows, transfers=args.transfers, seed=args.seed)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        f"wrote {args.rows} synthetic rows ({args.transfers} TRANSFER) to {args.out}. "
        "This is not the AMLSim dataset; IS_FRAUD is a synthetic label.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
