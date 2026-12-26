"""Run a disposable secure ledger on loopback. Do not point this at an existing service."""

import hashlib
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from zipfile import ZipFile

import httpx2
from nacl.signing import SigningKey

from agent_dna.authority_v01 import encode_public_key
from agent_dna.backup import backup_sqlite, restore
from agent_dna.export_manifest import verify_export_manifest
from tools.init_secure_profile import provision


def require(value, message):
    if not value:
        raise RuntimeError(message)


def material(folder):
    provision(
        folder,
        org="trial.example",
        agents=[],
        grants=[{"agent_id": "operator", "capability": "crm.read"}],
        baseline_from_grants=True,
    )
    return dict(
        line.split("=", 1)
        for line in shlex.split((folder / "secure.env").read_text(), comments=True)
    )


def probe(client, keys, out):
    for _ in range(150):
        try:
            ready = client.get("/ready")
            if (
                ready.status_code == 200
                and ready.json().get("auth_enabled") is True
                and ready.json().get("signing_enabled") is True
            ):
                break
        except httpx2.TransportError:
            pass
        time.sleep(0.1)
    else:
        raise RuntimeError("Readiness timeout")
    refs = []
    for capability, want, decision in (
        ("crm.read", 200, "allow"),
        ("crm.delete", 403, "block"),
    ):
        body = {
            "execution_id": "procurement-test",
            "agent_id": "operator",
            "capability": capability,
            "timestamp": time.time(),
            "arguments": {"customer": "synthetic-01"},
        }
        response = client.post(
            "/v1/decide", headers={"X-API-Key": keys["PV_OPERATOR_KEY"]}, json=body
        )
        data = response.json()
        require(
            response.status_code == want
            and data.get("record", {}).get("decision") == decision,
            f"{capability} got {response.status_code} {data.get('triggered_by')} {data.get('reason')}",
        )
        refs.append(data["record"]["record_hash"])
    for url, dest in (
        ("/v1/audit/checkpoint", "checkpoint.json"),
        ("/v1/audit/envelopes", "envelopes.jsonl"),
    ):
        response = client.get(url, headers={"X-API-Key": keys["PV_AUDITOR_KEY"]})
        response.raise_for_status()
        (out / dest).write_bytes(response.content)
    result = client.get(
        "/v1/audit/export/signed", headers={"X-API-Key": keys["PV_AUDITOR_KEY"]}
    )
    result.raise_for_status()
    archive = out / "audit.zip"
    archive.write_bytes(result.content)
    records = out / "records.jsonl"
    with ZipFile(archive) as z:
        records.write_bytes(z.read("records.jsonl"))
        (out / "manifest.json").write_bytes(z.read("manifest.json"))
        manifest = json.loads(z.read("manifest.json"))
    verified = verify_export_manifest(
        manifest, records, trusted_keys=[keys["PV_TRUSTED_PUBLIC_KEYS"]]
    )
    require(verified["custody_verified"], "Decision export failed verification")
    require(
        {json.loads(line)["record_hash"] for line in records.read_text().splitlines()}
        == set(refs),
        "Decisions missing from export",
    )
    # Invoke the independent verifier in a fresh interpreter like a buyer would.
    subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.verify_records",
            str(records),
            "--envelopes",
            str(out / "envelopes.jsonl"),
            "--checkpoint",
            str(out / "checkpoint.json"),
            "--manifest",
            str(out / "manifest.json"),
            "--trusted-key",
            keys["PV_TRUSTED_PUBLIC_KEYS"],
        ],
        check=True,
    )
    return refs


def run(out):
    start = time.monotonic()
    out.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "trial"
        keys = material(folder)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
            env.update(
                {
                    k: v
                    for k, v in keys.items()
                    if k not in ("PV_AUDITOR_KEY", "PV_OPERATOR_KEY")
                }
            )
            server = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "api.server:app",  # an image before v0.7 has only this name
                    "--fd",
                    str(listener.fileno()),
                    "--no-access-log",
                    "--log-level",
                    "warning",
                ],
                pass_fds=(listener.fileno(),),
                env=env,
            )
            try:
                with httpx2.Client(
                    base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=4
                ) as client:
                    refs = probe(client, keys, out)
            finally:
                server.terminate()
                server.wait(timeout=15)
        key = SigningKey.generate()
        path = folder / "backup.seed"
        path.write_bytes(bytes(key))
        path.chmod(0o600)
        pin = encode_public_key(key)
        backup_sqlite(keys["PV_DB_PATH"], out / "backup", signing_key=str(path))
        report = restore(
            out / "backup", sqlite_path=folder / "fresh.db", public_key=pin
        )
        require(
            report["verified"] and report["origin_verified"],
            "Restore verification failed",
        )
    result = dict(
        decisions=["allow", "block"],
        records=refs,
        receipt_key_sha256=hashlib.sha256(
            keys["PV_TRUSTED_PUBLIC_KEYS"].encode("utf-8")
        ).hexdigest(),
        backup_public_base64=pin,
        export_verified=True,
        restore=report,
        seconds=round(time.monotonic() - start, 2),
    )
    (out / "evidence.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
