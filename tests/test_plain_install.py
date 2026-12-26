"""What `pip install privatevault` gives, with no extras and no checkout near.

This installs the tree into a clean venv and does what a new user does there: `pv up`,
`pv wrap`, `pv verify`, then `pv init` and `pv serve`. The runtime imports mcp while it
builds, so mcp is a core dependency.

The venv is the standard library's (``python -m venv`` plus ``pip install``
of this repo, no extras). That is what the Rust conformance job can run:
it has no uv. When uv is already on PATH it only speeds the same install
up, and it still installs no extras. The runner's pip or uv cache is used.
A missing installer is a failure, not a skip.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from agent_dna import __version__
from agent_dna.quickstart.serve import read_settings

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


@pytest.fixture(scope="module")
def pv(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # What an earlier build left in the checkout must not reach the package.
    leftover = ROOT / "build" / "lib" / "leftover" / "__init__.py"
    leftover.parent.mkdir(parents=True, exist_ok=True)
    leftover.touch()
    return _install(tmp_path_factory.mktemp("installed"))


@pytest.fixture
def work(tmp_path: Path) -> Path:
    """A project with folders called like ours. Its code must not run in our place."""
    for name in ("api", "agent_dna"):
        folder = tmp_path / "work" / name
        folder.mkdir(parents=True)
        (folder / "__init__.py").write_text("raise SystemExit('the wrong code')\n")
    return tmp_path / "work"


@pytest.fixture
def env(pv: Path, tmp_path: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PV_", "PYTHON"))}
    return env | {
        "PATH": str(pv.parent),
        "HOME": str(tmp_path / "user"),
        # A Terminal that has seen PrivateVault before.
        "PV_ENFORCE_URL": "http://127.0.0.1:1",
        "PV_API_KEY": "left from before",
        "PYTHONUNBUFFERED": "1",
    }


@contextmanager
def _running(
    command: list[str], port: int, work: Path, env: dict[str, str]
) -> Iterator[None]:
    running = subprocess.Popen(
        [*command, "--port", str(port)],
        cwd=work,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_until_healthy(running, port)
        yield
    finally:
        _stop(running)


def _decide(port: int, body: dict[str, object], key: str = "") -> tuple[int, str]:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/decide",
        data=json.dumps({"timestamp": time.time(), **body}).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.load(response)["decision"]
    except urllib.error.HTTPError as refused:
        with refused:
            return refused.code, json.load(refused).get("decision", "")


def test_the_package_brings_one_folder_and_two_commands(
    pv: Path, work: Path, env: dict[str, str]
):
    (site,) = (pv.parents[1] / "lib").glob("python*/site-packages")
    (info,) = site.glob("privatevault-*.dist-info")
    ours = {
        line.split(",")[0].split("/")[0]
        for line in (info / "RECORD").read_text().splitlines()
    }
    assert ours - {"..", info.name} == {"agent_dna"}
    said = {
        subprocess.run(
            [str(pv.with_name(name)), "--version"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        ).stdout
        for name in ("pv", "privatevault")
    }
    assert said == {f"PrivateVault {__version__}\n"}


def test_pv_up_and_pv_wrap_start_without_extras(
    pv: Path, tmp_path: Path, work: Path, env: dict[str, str]
):
    home, port = tmp_path / "home", _free_port()
    with _running([str(pv), "up", "--home", str(home)], port, work, env):
        pass
    _assert_wrap_starts(pv, home, work, env)


def test_pv_verify_has_its_verifier(pv: Path, work: Path, env: dict[str, str]):
    (copy,) = pv.parents[1].glob("lib/python*/site-packages/agent_dna/*/verify_re*.py")
    assert copy.read_bytes() == (ROOT / "tools" / "verify_records.py").read_bytes()
    port = _free_port()
    with _running([str(pv), "up"], port, work, env):
        _decide(port, {"agent_id": "claude-code", "capability": "fs.read"})
        done = subprocess.run(
            [str(pv), "verify", "--url", f"http://127.0.0.1:{port}"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "pv verify: PASS" in done.stdout
    assert "an auditor uses their own copy" in done.stdout


def test_a_company_server_from_the_package_alone(
    pv: Path, work: Path, env: dict[str, str]
):
    grant = "treasury-agent=payments.pay_invoice"
    done = subprocess.run(
        [str(pv), "init", "--org", "acme.example", "--grant", grant]
        + ["--baseline-from-grants"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    folder = Path(env["HOME"], ".privatevault", "server")
    settings = read_settings(folder)
    secrets = [v for k, v in settings.items() if "KEY" in k and "/" not in v]
    assert len(secrets) >= 4
    assert not [
        s
        for s in secrets
        if s != settings["PV_TRUSTED_PUBLIC_KEYS"] and s in done.stdout + done.stderr
    ]
    key, port = settings["PV_KEY_TREASURY_AGENT"], _free_port()
    ask = {
        "agent_id": "treasury-agent",
        "capability": "payments.pay_invoice",
        "arguments": {"amount": 100},
        "execution_id": "run-1",
    }
    with _running([str(pv), "serve"], port, work, env):
        assert _decide(port, ask, key) == (200, "allow")
        assert _decide(port, ask | {"capability": "payments.refund"}, key)[0] == 403
        assert _decide(port, ask, "wrong")[0] == 401
        assert _decide(port, ask | {"agent_id": "operator"}, key)[0] == 403
