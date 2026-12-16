"""A plain install, with no extras, can start pv up and pv wrap.

uvx --from the repository runs `pv up` without extras. The runtime imports
mcp while it builds, so mcp is a core dependency. This installs that tree
into a clean venv and starts both commands far enough to import it.

The venv is the standard library's (``python -m venv`` plus ``pip install``
of this repo, no extras). That is what the Rust conformance job can run:
it has no uv. When uv is already on PATH it only speeds the same install
up, and it still installs no extras. The runner's pip or uv cache is used.
A missing installer is a failure, not a skip.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_VENV_TIMEOUT = 60
_INSTALL_TIMEOUT = 180


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _run(cmd: list[str], *, timeout: int, env: dict[str, str] | None = None) -> None:
    try:
        done = subprocess.run(
            cmd,
            cwd=ROOT,
            env=env,
            timeout=timeout,
            check=False,
            text=True,
            capture_output=True,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", "replace")
        pytest.fail(
            f"timed out after {timeout}s: {' '.join(cmd)}\n{stdout[-1500:]}\n{stderr[-1500:]}"
        )
    if done.returncode != 0:
        pytest.fail(
            f"exit {done.returncode}: {' '.join(cmd)}\n"
            f"{done.stdout[-1500:]}\n{done.stderr[-1500:]}"
        )


def _install(tmp_path: Path) -> Path:
    """This package in a new venv, core dependencies only."""
    venv = tmp_path / "venv"
    uv = shutil.which("uv")
    if uv is not None:
        # Same install, faster resolver. Caches already on the runner are kept.
        _run([uv, "venv", "--seed", str(venv)], timeout=_VENV_TIMEOUT)
        _run(
            [
                uv,
                "pip",
                "install",
                "--python",
                str(venv / "bin" / "python"),
                str(ROOT),
            ],
            timeout=_INSTALL_TIMEOUT,
        )
    else:
        _run([sys.executable, "-m", "venv", str(venv)], timeout=_VENV_TIMEOUT)
        env = os.environ.copy()
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        _run(
            [str(venv / "bin" / "python"), "-m", "pip", "install", str(ROOT)],
            timeout=_INSTALL_TIMEOUT,
            env=env,
        )
    pv = venv / "bin" / "pv"
    if not pv.is_file():
        pytest.fail(f"plain install produced no {pv}")
    return pv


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
