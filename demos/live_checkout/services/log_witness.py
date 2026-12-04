"""The decision log's witness (ADR 0054) with a one-line event log.

    python -m demos.live_checkout.services.log_witness --port 8705

``agent_dna.witness`` unchanged. It pins the log's Ed25519 key and ML-DSA
key id (``log-witness/logs.json`` in the run directory) and countersigns a
checkpoint only if both halves verify and it extends the last one it saw,
with its own two keys (``log-witness/witness.key`` and ``witness-pq.key``).
In production this process belongs to someone else: the customer, an
auditor, a counterparty. Here it runs beside the demo and says so.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))  # run as a script

from demos.live_checkout import config as cfg  # noqa: E402
from demos.live_checkout.events import log, short  # noqa: E402
from demos.live_checkout.services._asgi_log import EventLog, json_or_none  # noqa: E402


def observed(
    method: str,
    path: str,
    request_headers: dict[str, str],
    request_body: bytes,
    status: int,
    response_headers: dict[str, str],
    response_body: bytes,
) -> None:
    if method != "POST" or path != "/v1/witness/add-checkpoint":
        return
    req: Any = json_or_none(request_body) or {}
    res: Any = json_or_none(response_body) or {}
    checkpoint = req.get("checkpoint") or {}
    log(
        "log-witness",
        "COSIGNED" if status == 200 else "REFUSED",
        "",
        log=checkpoint.get("origin"),
        tree_size=checkpoint.get("record_count"),
        checkpoint=short(checkpoint.get("checkpoint_hash"), 13),
        proof=len(req.get("consistency_proof") or []),
        signature=(res.get("signature") or {}).get("algorithm")
        if status == 200
        else None,
        reason=res.get("detail") if status != 200 else None,
        http=status,
    )


def build_witness(run_dir: Path) -> Any:
    from agent_dna.signer_python import ReceiptSigner
    from agent_dna.witness import Witness, load_policies

    home = run_dir / "log-witness"
    signer = ReceiptSigner(
        seed_hex=(home / "witness.key").read_text(encoding="utf-8").strip(),
        pq_seed_hex=(home / "witness-pq.key").read_text(encoding="utf-8").strip(),
    )
    # Under Docker the run directory is read-only; state goes to the volume.
    state = os.environ.get("PV_WITNESS_STATE") or str(home / "witness.db")
    return Witness(
        cfg.LOG_WITNESS_NAME, signer, load_policies(home / "logs.json"), state
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=cfg.PORTS["log_witness"])
    parser.add_argument("--run-dir", default=None)
    args = parser.parse_args(argv)
    if args.run_dir:
        os.environ["PV_LIVE_RUN_DIR"] = args.run_dir
    run_dir = cfg.run_dir()
    if not (run_dir / "log-witness" / "witness.key").exists():
        raise SystemExit("log-witness: no keys in the run directory; run bootstrap.py")
    from agent_dna.witness import create_app

    witness = build_witness(run_dir)
    identity = witness.identity()
    import uvicorn

    log(
        "log-witness",
        "READY",
        "",
        url=f"http://{args.host}:{args.port}",
        name=identity["witness"],
        watches=",".join(identity["logs"]) or None,
        signing="Ed25519+ML-DSA-65" if identity.get("pq_key_id") else "Ed25519",
        pq_key=short(identity.get("pq_key_id"), 13),
    )
    uvicorn.run(
        EventLog(create_app(witness), observed),
        host=args.host,
        port=args.port,
        log_level="warning",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
