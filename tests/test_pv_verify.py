"""`pv up` signs its log Ed25519 + ML-DSA-65 every second; `pv verify` checks
it the way an auditor would, and that it only grew since the last check.

Claims -> tests:
  - pv up makes an ML-DSA-65 seed once (owner-only) beside the Ed25519 one,
    writes the key id a verifier pins, signs a checkpoint every second, and
    names the seed instead of printing it
    -> test_pv_up_makes_an_ml_dsa_key_once_and_turns_on_checkpoints
  - Where this Python has no ML-DSA, pv up still starts, checkpoints signed
    Ed25519 only, and says so
    -> test_without_ml_dsa_pv_up_stays_ed25519
  - pv verify fetches the signed export, envelopes and newest checkpoint,
    passes with both keys pinned, keeps the checkpoint, and on the next run
    says the log only grew; a log replaced under the same keys fails against
    the checkpoint verified last, with what that means
    -> test_pv_verify_end_to_end
  - Without the standalone verifier it prints the command instead; with
    pv up not running it says so; both exit 2
    -> test_pv_verify_end_to_end, test_pv_verify_when_pv_up_is_not_running
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from agent_dna.cli import main as pv
from agent_dna.quickstart import (
    PQ_KEY_ID_FILE,
    PQ_SIGNING_KEY_FILE,
    prepare_home,
    read_pq_signing_key,
    server_environment,
)

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_pv_up_makes_an_ml_dsa_key_once_and_turns_on_checkpoints(tmp_path, capsys):
    home = tmp_path / "home"
    prepare_home(home)
    seed_file, id_file = home / PQ_SIGNING_KEY_FILE, home / PQ_KEY_ID_FILE
    assert stat.S_IMODE(seed_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(id_file.stat().st_mode) == 0o644
    seed, key_id = read_pq_signing_key(home)
    assert id_file.read_text().strip() == key_id
    prepare_home(home)  # a second start keeps the key
    assert read_pq_signing_key(home) == (seed, key_id)

    env, _ = server_environment(home, tmp_path, {"PATH": "/bin"})
    assert env["PV_RECEIPT_PQ_SIGNING_KEY"] == seed
    assert env["PV_CHECKPOINT_EVERY"] == "1"

    assert (
        pv(["up", "--home", str(home), "--workdir", str(tmp_path), "--print-env"]) == 0
    )
    printed = capsys.readouterr().out
    assert seed not in printed
    assert f"PV_RECEIPT_PQ_SIGNING_KEY=<{seed_file}>" in printed


def test_without_ml_dsa_pv_up_stays_ed25519(tmp_path, monkeypatch):
    import agent_dna.pq_signing as pq_signing
    from agent_dna.quickstart import _banner

    monkeypatch.setattr(pq_signing, "mldsa_available", lambda: False)
    home = tmp_path / "home"
    prepare_home(home)
    assert not (home / PQ_SIGNING_KEY_FILE).exists()
    env, _ = server_environment(home, tmp_path, {"PATH": "/bin"})
    assert "PV_RECEIPT_PQ_SIGNING_KEY" not in env
    assert env["PV_CHECKPOINT_EVERY"] == "1"
    assert "Ed25519 only" in _banner("127.0.0.1", 8000, home, tmp_path, [])


def _http(method: str, url: str, body: dict | None = None) -> int:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    try:
        with opener.open(req, timeout=10) as r:
            return int(r.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


class _PvUp:
    """``pv up`` as a process on a free port."""

    def __init__(self, home: Path, work: Path) -> None:
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "agent_dna.cli",
                "up",
                "--port",
                str(self.port),
                "--home",
                str(home),
                "--workdir",
                str(work),
            ],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for _ in range(150):
            try:
                if _http("GET", f"{self.url}/health") == 200:
                    return
            except OSError:
                pass
            if self.proc.poll() is not None:
                pytest.fail(self.proc.stdout.read())
            time.sleep(0.2)
        pytest.fail("pv up did not become healthy")

    def decide(self, *commands: str) -> list[int]:
        return [
            _http(
                "POST",
                f"{self.url}/v1/decide",
                {
                    "agent_id": "claude-code",
                    "capability": "shell.exec",
                    "timestamp": time.time(),
                    "arguments": {"command": command},
                },
            )
            for command in commands
        ]

    def stop(self) -> str:
        self.proc.terminate()
        out, _ = self.proc.communicate(timeout=20)
        return out


def _verify(capsys, home: Path, url: str, *extra: str) -> tuple[int, str]:
    code = pv(["verify", "--url", url, "--home", str(home), *extra])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def test_pv_verify_end_to_end(tmp_path, capsys):
    work = tmp_path / "project"
    work.mkdir()
    home = tmp_path / "home"
    server = _PvUp(home, work)
    try:
        assert server.decide("ls -la", "git status", "rm -rf build") == [200, 200, 403]
        code, out = _verify(capsys, home, server.url)
        assert code == 0, out
        assert "VERDICT: PASS" in out
        assert "covers 3 record(s)" in out and "ML-DSA key pinned" in out
        assert "this file matches it" in out
        kept = json.loads((home / "verified-checkpoint.json").read_text())
        assert kept["record_count"] == 3

        assert server.decide("pwd", "cat README.md") == [200, 200]
        code, out = _verify(capsys, home, server.url)
        assert code == 0, out
        assert "the log only grew since your last check (3 -> 5 records)" in out

        # no standalone verifier: the files are fetched and the command printed
        code, out = _verify(
            capsys, home, server.url, "--verifier", str(tmp_path / "missing.py")
        )
        assert code == 2 and "python3 verify_records.py" in out
    finally:
        banner = server.stop()
    assert "signed Ed25519 + ML-DSA-65" in banner
    assert "pv verify" in banner

    # The same keys over another log: what an operator who replaced the
    # ledger would show. The checkpoint verified last refuses it.
    home2 = tmp_path / "home2"
    home2.mkdir(mode=0o700)
    for name in ("signing.key", "pq-signing.key", "verified-checkpoint.json"):
        shutil.copy2(home / name, home2 / name)
    server = _PvUp(home2, work)
    try:
        assert server.decide("ls", "whoami") == [200, 200]
        code, out = _verify(capsys, home2, server.url)
    finally:
        server.stop()
    assert code == 1
    assert "INCOMPLETE EXPORT" in out and "covers 5 records, the export has 2" in out
    assert "lost or changed a record since then" in out


def test_pv_verify_when_pv_up_is_not_running(tmp_path, capsys):
    home = tmp_path / "home"
    prepare_home(home)
    code, out = _verify(capsys, home, f"http://127.0.0.1:{_free_port()}")
    assert code == 2 and "is pv up running?" in out
