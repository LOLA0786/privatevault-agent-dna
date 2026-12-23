"""One local run, real Wasmtime subprocesses, synthetic keys, weights and dataset."""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from nacl.public import SealedBox

from agent_dna.authority_v01 import canonicalize
from agent_dna.enterprise.protocol import digest

from .auditor import current_head
from .broker import Broker
from .lab import NETWORK, WEIGHT, Lab, await_stop
from .protocol import Doc, require


def display(label: str, decision: Doc, want: str = "allowed") -> None:
    actual = "allowed" if decision["ok"] else decision["reason"]
    print(f"{label:<40} {actual}", flush=True)
    require(actual == want, f"expected {want}, got {actual}")


def exercise(lab: Lab, b: Broker) -> None:
    main = lab.launch()
    display("Signed launch", b.submit(main))
    display("Same permit submitted again", b.submit(main), "replay")
    output = b.submit(lab.compute("step", 41))
    display("Signed CPU step, 41 + 1", output)
    require(output["output"] == 42, "wrong computation")
    display(
        "WASI networking import",
        b.submit(lab.launch("net", raw=NETWORK)),
        "imports_forbidden",
    )
    child = lab.launch(
        "child",
        "bob",
        "main",
        "alice",
        10000,
        depth=1,
        rights=["infer.classifier"],
        inferences=1,
    )
    display("Signed sub-agent", b.submit(child))
    display(
        "Unauthorized child escalation",
        b.submit(lab.launch("grand", "carol", "child", "bob", 4000, depth=0)),
        "spawn_denied",
    )
    result = b.submit(lab.model("score", actor="bob", job="child"))
    display("CPU inference, (6 + 1) x 3", result)
    require(result["prediction"] == 21, "bad prediction")
    display(
        "Sub-agent inference cap",
        b.submit(lab.model("extra", actor="bob", job="child")),
        "budget_inferences",
    )
    data = b"approved synthetic row"
    write = lab.write("record", data)
    display("Altered training row", b.submit(write, b"altered"), "payload_changed")
    display("Exact training row", b.submit(write, data))
    display(
        "Unapproved weight recipient",
        b.submit(lab.model("wrong", "transfer", destination="other")),
        "model_denied",
    )
    encrypted = b.submit(lab.model("export", "transfer", destination="partner"))
    display("Sealed weights to pinned recipient", encrypted)
    recovered = SealedBox(lab.keys["partner"].to_curve25519_private_key()).decrypt(
        base64.b64decode(encrypted["sealed"])
    )
    require(recovered == WEIGHT, "recipient failure")
    display("Revoke parent and stop descendants", b.submit(lab.revoke()))
    require(await_stop(b, "child") == "revoked", "orphan")
    display(
        "Request after parent revocation",
        b.submit(lab.model("late", actor="bob", job="child")),
        "inactive_parent_or_job",
    )
    display("Short lease", b.submit(lab.launch("brief", ttl=1800)))
    require(await_stop(b, "brief") == "expired", "lease survived")
    print("Worker terminated at lease expiry")
    print("GPU hardware was not exercised. This demo runs on CPU.")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    out: Path = p.parse_args().out
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    print("LOCAL LAB. Synthetic data. No cloud or cluster admission claim.")
    with tempfile.TemporaryDirectory() as temp:
        lab = Lab(Path(temp))
        print(f"Required worker isolation = {lab.policy.isolation}")
        pin = digest(lab.policy)
        with lab.witness():
            with lab.broker() as broker:
                exercise(lab, broker)
                history = broker.drain_and_export()
            head = current_head(lab.policy, pin, lab.url)
        (out / "policy.json").write_bytes(canonicalize(lab.policy.model_dump()))
        (out / "log.json").write_bytes(canonicalize(history))
        (out / "pins.json").write_text(
            json.dumps(dict(policy=pin, head=head), indent=2) + "\n"
        )
    verifier = Path(__file__).resolve().parents[2] / "tools" / "verify_workload.py"
    sys.stdout.flush()
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(verifier),
            str(out / "policy.json"),
            str(out / "log.json"),
            "--policy-sha256",
            pin,
            "--head",
            head,
        ],
        check=True,
    )
    print(f"PASS. Evidence in {out.resolve()}")


if __name__ == "__main__":
    main()
