"""A plain install, with no extras, can start pv up and pv wrap.

uvx --from the repository runs `pv up` without extras. The runtime imports
mcp while it builds, so mcp is a core dependency. This installs that tree
into a clean venv and starts both commands far enough to import it.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _uv() -> str:
    found = shutil.which("uv")
    if found is None:
        pytest.fail("uv is required to install a clean environment")
    return found


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _install(tmp_path: Path) -> Path:
    uv = _uv()
    venv = tmp_path / "venv"
    subprocess.run([uv, "venv", "--seed", str(venv)], check=True, cwd=ROOT)
    pip = venv / "bin" / "pip"
    subprocess.run([str(pip), "install", str(ROOT)], check=True, cwd=ROOT)
    return venv / "bin" / "pv"


def _wait_until_healthy(up: subprocess.Popen[str], port: int) -> None:
    deadline = time.time() + 30
    while time.time() < deadline:
        if up.poll() is not None:
            pytest.fail(up.stdout.read() if up.stdout else "pv up exited")
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/health", timeout=0.5
            ) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    pytest.fail("pv up did not become healthy")


def _stop(proc: subprocess.Popen[str]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def _assert_wrap_starts(pv: Path, home: Path, work: Path, env: dict[str, str]) -> None:
    wrap = subprocess.Popen(
        [
            str(pv),
            "wrap",
            "--home",
            str(home),
            "--name",
            "plain",
            "--",
            "python3",
            "-c",
            "import time; time.sleep(30)",
        ],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + 30
        err = ""
        while time.time() < deadline:
            if wrap.poll() is not None:
                err = wrap.stderr.read() if wrap.stderr else ""
                break
            line = wrap.stderr.readline() if wrap.stderr else ""
            err += line
            if "behind PrivateVault" in err or "ModuleNotFoundError" in err:
                break
            if not line:
                time.sleep(0.1)
        assert "ModuleNotFoundError" not in err
        assert "behind PrivateVault" in err
    finally:
        _stop(wrap)


def test_pv_up_and_pv_wrap_start_without_extras(tmp_path: Path):
    pv = _install(tmp_path)
    home = tmp_path / "home"
    work = tmp_path / "work"
    work.mkdir()
    port = _free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    env["PATH"] = str(pv.parent)
    env["PYTHONUNBUFFERED"] = "1"
    up = subprocess.Popen(
        [
            str(pv),
            "up",
            "--home",
            str(home),
            "--workdir",
            str(work),
            "--port",
            str(port),
        ],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_until_healthy(up, port)
    finally:
        _stop(up)
    _assert_wrap_starts(pv, home, work, env)
