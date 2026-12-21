"""Run the receiver lab from the repository root.

python -m demos.receiver_lab --out NEW_DIR
"""

import argparse
from pathlib import Path

from .scenarios import run

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="a NEW directory for synthetic receipts and reports",
    )
    run(ROOT, parser.parse_args().out.resolve())


if __name__ == "__main__":
    main()
