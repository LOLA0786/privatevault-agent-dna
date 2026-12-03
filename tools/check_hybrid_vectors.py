#!/usr/bin/env python3
"""Run a verifier over the hybrid checkpoint signature vectors.

    python3 tools/check_hybrid_vectors.py spec/test-vectors/hybrid
    python3 tools/check_hybrid_vectors.py VECTORS --verifier path/to/verify_records.py

For every case in VECTORS/manifest.json it runs the verifier on the vector
export and envelopes with that case's checkpoint, pinning the ML-DSA key id
when the case says so, and checks the exit code and the message. Standard
library only, so another implementation can use it as it is: point
--verifier at any program with the same command line. The verifier runs on
this interpreter, so run it with one that has the verifier's own needs
(PyNaCl, and cryptography with ML-DSA).

Exit codes: 0 every case held, 1 a case did not, 2 the vectors are damaged.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def _sums_problem(vectors: Path) -> str | None:
    for line in (vectors / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        if hashlib.sha256((vectors / name).read_bytes()).hexdigest() != digest:
            return f"{name} does not match SHA256SUMS"
    return None


def main(argv: list[str] | None = None) -> int:
    default = Path(__file__).resolve().parent / "verify_records.py"
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("vectors", help="directory holding manifest.json")
    parser.add_argument("--verifier", default=str(default), help="verifier to run")
    args = parser.parse_args(argv)
    vectors = Path(args.vectors)
    problem = _sums_problem(vectors)
    if problem is not None:
        print(f"DAMAGED: {problem}")
        return 2
    manifest = json.loads((vectors / "manifest.json").read_text(encoding="utf-8"))
    failed = 0
    for case in manifest["cases"]:
        command = [
            sys.executable,
            args.verifier,
            str(vectors / manifest["records"]),
            "--envelopes",
            str(vectors / manifest["envelopes"]),
            "--trusted-key",
            manifest["trusted_key"],
            "--checkpoint",
            str(vectors / case["checkpoint"]),
        ]
        if case["pin_pq_key_id"]:
            command += ["--trusted-pq-key-id", manifest["trusted_pq_key_id"]]
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        output = done.stdout + done.stderr
        held = (
            done.returncode == case["exit_code"] and case["output_contains"] in output
        )
        failed += not held
        verdict = "ok  " if held else "FAIL"
        print(f"{verdict} {case['name']}")
        if not held:
            print(
                f"     wanted exit {case['exit_code']} with "
                f"{case['output_contains']!r}; got exit {done.returncode}"
            )
    print(f"{len(manifest['cases']) - failed}/{len(manifest['cases'])} cases held")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
