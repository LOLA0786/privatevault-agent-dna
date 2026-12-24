"""tools/release_smoke.py passes on an installed wheel and notices a bad one."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import threading
import tomllib
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "tools" / "release_smoke.py"
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]

_spec = importlib.util.spec_from_file_location("release_smoke", SMOKE)
release_smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_smoke)


def _smoke(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SMOKE), *args], capture_output=True, text=True, timeout=180
    )


@pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv to build the wheel")
def test_the_installed_wheel_passes(tmp_path):
    def run(*command: str) -> None:
        done = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, timeout=240
        )
        assert done.returncode == 0, done.stderr[-2000:]

    python = str(tmp_path / "venv" / "bin" / "python")
    run("uv", "build", "--wheel", "-o", str(tmp_path / "dist"))
    run("uv", "venv", str(tmp_path / "venv"))
    (wheel,) = (tmp_path / "dist").glob("*.whl")
    run("uv", "pip", "install", "--python", python, str(wheel))

    done = _smoke("--version", VERSION, "--python", python)
    assert done.returncode == 0 and done.stdout.startswith("OK"), done.stdout
    wrong = _smoke("--version", "0.0.1", "--python", python)
    assert wrong.returncode == 1 and "expected 0.0.1" in wrong.stdout


def test_a_release_without_the_gate_is_noticed(tmp_path):
    nothing_installed = [sys.executable, "-I", "-S"]
    assert not release_smoke.has_the_gate(nothing_installed, tmp_path)


def test_an_image_must_be_named_by_digest():
    done = _smoke("--version", VERSION, "--image", "ghcr.io/x/y:v1")
    assert done.returncode == 2 and "digest" in done.stderr


def test_the_checkout_does_not_count_as_an_installed_package():
    done = _smoke("--version", VERSION, "--python", sys.executable)
    assert done.returncode != 0
    assert "not the installed package" in done.stderr


def test_a_server_that_decides_without_a_key_fails(tmp_path):
    class Permissive(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps({"record": {}, "info": {"version": "9.9.9"}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer  # noqa: N815

        def log_message(self, *args: object) -> None:
            pass

    @contextmanager
    def run(port: int, no_auth: bool, folder: Path):
        server = ThreadingHTTPServer(("127.0.0.1", port), Permissive)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield lambda: True
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    problems = release_smoke.check(VERSION, run, tmp_path)
    assert "decided without a configured key (200)" in problems
    assert f"serves version 9.9.9, expected {VERSION}" in problems
    assert "the audit export does not verify" in problems
