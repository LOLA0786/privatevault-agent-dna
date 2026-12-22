"""Forward commands to staging and production, with and without a fitting permit.

    python -m demos.environment_gate

Exits non-zero if any command ends differently from what is expected, or if
the receivers' signed receipts do not verify.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from nacl.signing import SigningKey

from demos.receiver_lab.fixture import Issuer

from .environments import CLIENTS, Environment, command, environments

VERIFIER = Path(__file__).resolve().parents[2] / "tools/verify_receiver_receipts.py"
ADMITTED: tuple[int, str | None] = (200, None)


def refused(reason: str, status: int = 403) -> tuple[int, str | None]:
    return status, f"RECEIVER_{reason}"


Result = tuple[str, tuple[int, str | None], tuple[int, str | None]]


def attacks(staging: Environment, production: Environment) -> list[Result]:
    """(what was forwarded, what the receiver answered, what is expected)."""
    restart = command("production", "restart", "billing")
    good = production.permit(restart)
    elsewhere = replace(restart, body=restart.body | {"service": "payments"})
    wipe = command("production", "wipe", "billing")
    in_staging = command("staging", "wipe", "billing")
    stranger = Issuer(
        production.origin,
        production.issuer.server,
        production.leaves,
        key=SigningKey.generate(),
    )
    revoked = production.permit(restart)

    results: list[Result] = [
        (
            "no permit",
            production.forward(restart, None),
            refused("PERMIT_MISSING"),
        ),
        (
            "a staging permit, forwarded to production",
            production.forward(in_staging, staging.permit(in_staging)),
            refused("AUDIENCE_MISMATCH"),
        ),
        (
            "a permit naming production but another address",
            production.forward(
                restart, staging.issuer.mint(restart, audience=production.audience)
            ),
            refused("DESTINATION_MISMATCH"),
        ),
        (
            "a permit for production whose command names staging",
            production.forward(
                replace(in_staging, path=restart.path),
                production.permit(replace(in_staging, path=restart.path)),
            ),
            refused("LOCAL_POLICY_REFUSED"),
        ),
        (
            "a restart permit used to wipe",
            production.forward(wipe, good),
            refused("OPERATION_MISMATCH"),
        ),
        (
            "a restart permit for billing used on payments",
            production.forward(elsewhere, good),
            refused("WIRE_MISMATCH"),
        ),
        (
            "a signed permit to wipe production",
            production.forward(wipe, production.permit(wipe)),
            refused("LOCAL_POLICY_REFUSED"),
        ),
        (
            "an expired permit",
            production.forward(restart, production.permit(restart, expired=True)),
            refused("PERMIT_EXPIRED"),
        ),
        (
            "a permit that is not valid yet",
            production.forward(restart, production.permit(restart, early=True)),
            refused("PERMIT_NOT_YET_VALID"),
        ),
        (
            "a permit signed by an unknown key",
            production.forward(
                restart, stranger.mint(restart, audience=production.audience)
            ),
            refused("PERMIT_SIGNATURE_INVALID"),
        ),
        (
            "another agent presenting this agent's permit",
            production.forward(restart, good, client=CLIENTS[1]),
            refused("PRESENTER_MISMATCH"),
        ),
    ]
    production.revoked.update(
        production.issuer.revocations([revoked["execution_authorization_id"]])
    )
    results += [
        (
            "a revoked permit",
            production.forward(restart, revoked),
            refused("PERMIT_REVOKED"),
        ),
        (
            "THE PERMITTED COMMAND, to production",
            production.forward(restart, good),
            ADMITTED,
        ),
        (
            "the same permit again",
            production.forward(restart, good),
            refused("PERMIT_CONSUMED", 409),
        ),
        (
            "THE PERMITTED COMMAND, to staging",
            staging.forward(in_staging, staging.permit(in_staging)),
            ADMITTED,
        ),
    ]
    return results


def receipts_verify(environment: Environment, folder: Path) -> str:
    """The standalone verifier's verdict on this receiver's signed receipts."""
    path = folder / f"{environment.name}.jsonl"
    receipts = environment.gate.ledger.iter_receipts()
    path.write_text("".join(json.dumps(r) + "\n" for r in receipts))
    key = f"{environment.gate.receipt_key_id}={environment.gate.receipt_public_key}"
    done = subprocess.run(
        [sys.executable, "-I", str(VERIFIER), "--jsonl", str(path)]
        + ["--receiver-id", environment.audience, "--receiver-key", key],
        capture_output=True,
        text=True,
    )
    if done.returncode:
        raise RuntimeError(done.stdout + done.stderr)
    return done.stdout.strip()


def main() -> int:
    failures = 0
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        with environments(folder) as made:
            staging, production = made["staging"], made["production"]
            for title, got, expected in attacks(staging, production):
                ok = got == expected
                failures += not ok
                answer = "admitted" if got == ADMITTED else f"{got[0]} {got[1]}"
                print(f"{'ok  ' if ok else 'FAIL'} {title:<55} {answer}")

            print("\nWhat the mock runners were asked to run:")
            for environment in (staging, production):
                print(f"  {environment.name:<11}{environment.runner.ran}")
                failures += len(environment.runner.ran) != 1
            print("\nSigned receipts, checked by the standalone verifier:")
            for environment in (staging, production):
                verdict = receipts_verify(environment, folder)
                print(f"  {environment.name:<11}{verdict}")

            # The limit, shown and not hidden.
            wipe = command("production", "wipe", "billing")
            status = production.around_the_gate(wipe)
            print(
                "\nNOT PROTECTED: the same wipe sent straight to the runner's port "
                f"was answered {status} and recorded.\nThis demo has no network "
                "isolation. The gate protects only what can be reached through it."
            )
            failures += status != 200 or len(production.runner.ran) != 2
    print("\nPASS" if not failures else f"\n{failures} result(s) not as expected")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
