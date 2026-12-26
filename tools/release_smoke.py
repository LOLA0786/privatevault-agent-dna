#!/usr/bin/env python3
"""Run an installed PrivateVault release and check that it works.

    python tools/release_smoke.py --version 0.7.0 --python /tmp/venv/bin/python
    python tools/release_smoke.py --version 0.7.0 --image ghcr.io/...@sha256:...

Standard library only. With ``--python`` the server runs from an empty
directory with that interpreter, so the code under test is the installed
package, never this checkout. With ``--image`` the container is started by
digest. Either way:

  1. it refuses to serve decisions when no API key is configured;
  2. it reports the expected version;
  3. it answers a decision, and the audit export verifies with the
     independent verifier next to this file;
  4. the same export with one byte changed is refused;
  5. it has the workload gate, and the gate finds what it imports.

This is a smoke test of the packaging on a development profile. It does not
test a production deployment.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path

VERIFIER = Path(__file__).resolve().with_name("verify_records.py")
WAIT_SECONDS = 60


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def fetch(url: str, body: dict[str, object] | None = None) -> tuple[int, bytes]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def decide(base: str) -> tuple[int, bytes]:
    return fetch(
        base + "/v1/decide",
        {
            "agent_id": "release-smoke",
            "capability": "crm.read_contact",
            "timestamp": time.time(),
            "arguments": {"customer": "synthetic-01"},
        },
    )


def verify(export: bytes, folder: Path) -> int:
    path = folder / "export.jsonl"
    path.write_bytes(export)
    return subprocess.run(
        [sys.executable, "-I", str(VERIFIER), str(path)], capture_output=True
    ).returncode


@contextlib.contextmanager
def installed(
    python: str, port: int, no_auth: bool, folder: Path
) -> Iterator[Callable[[], bool]]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PV_", "PYTHON"))}
    env["PV_DB_PATH"] = str(folder / f"smoke-{port}.db")
    env["PV_ALLOW_NO_AUTH"] = "1" if no_auth else "0"
    process = subprocess.Popen(
        [python, "-m", "uvicorn", "agent_dna.api.server:app", "--port", str(port)],
        cwd=folder,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        yield lambda: process.poll() is None
    finally:
        process.terminate()
        process.wait(timeout=20)


@contextlib.contextmanager
def container(
    image: str, port: int, no_auth: bool, folder: Path
) -> Iterator[Callable[[], bool]]:
    name = f"pv-release-smoke-{port}"
    subprocess.run(
        ["docker", "run", "--detach", "--rm", "--name", name]
        + ["--publish", f"127.0.0.1:{port}:8000"]
        + ["--env", f"PV_ALLOW_NO_AUTH={int(no_auth)}", image],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    def running() -> bool:
        listed = subprocess.run(
            ["docker", "ps", "--quiet", "--filter", f"name=^{name}$"],
            check=True,
            capture_output=True,
        )
        return bool(listed.stdout.strip())

    try:
        yield running
    finally:
        subprocess.run(
            ["docker", "stop", name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def wait(base: str) -> bool:
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError):
            if fetch(base + "/health")[0] == 200:
                return True
        time.sleep(0.25)
    return False


def check(version: str, run, folder: Path) -> list[str]:
    problems = []
    port = free_port()
    with run(port, False, folder) as running:
        # Refusing to start and refusing to decide are both acceptable.
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + WAIT_SECONDS
        while running():
            with contextlib.suppress(OSError):
                status, _ = decide(base)
                if status < 400:
                    problems.append(f"decided without a configured key ({status})")
                break
            if time.monotonic() > deadline:
                problems.append("neither answered nor stopped without a key")
                break
            time.sleep(0.25)
    port = free_port()
    with run(port, True, folder):
        base = f"http://127.0.0.1:{port}"
        if not wait(base):
            return [*problems, "did not become healthy"]
        served = json.loads(fetch(base + "/openapi.json")[1])["info"]["version"]
        if served != version:
            problems.append(f"serves version {served}, expected {version}")
        status, body = decide(base)
        if status not in (200, 202, 403) or "record" not in json.loads(body):
            problems.append(f"no decision record ({status})")
        status, export = fetch(base + "/v1/audit/export")
        if status != 200 or not export.strip():
            return [*problems, f"no audit export ({status})"]
        if verify(export, folder) != 0:
            problems.append("the audit export does not verify")
        changed = export.replace(b"release-smoke", b"release-smokd", 1)
        if changed == export or verify(changed, folder) == 0:
            problems.append("a changed export was not refused")
    return problems


def installed_version(python: str, folder: Path) -> str:
    """The version, from a directory that cannot shadow the package."""
    code = (
        "import importlib.metadata as m, agent_dna, agent_dna.api.server as s;"
        "print(m.version('privatevault'), agent_dna.__file__, s.__file__)"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PV_", "PYTHON"))}
    done = subprocess.run(
        [python, "-c", code], cwd=folder, env=env, capture_output=True, text=True
    )
    if done.returncode:
        raise SystemExit(f"cannot import the installed package:\n{done.stderr[-2000:]}")
    found, *files = done.stdout.split()
    checkout = VERIFIER.parents[1]
    if any(
        Path(f).is_relative_to(checkout) and "site-packages" not in f for f in files
    ):
        raise SystemExit("the checkout was imported, not the installed package")
    return found


def has_the_gate(command: list[str], folder: Path) -> bool:
    done = subprocess.run(
        [*command, "-m", "agent_dna.workload.server", "--help"],
        cwd=folder,
        capture_output=True,
        text=True,
    )
    return done.returncode == 0 and "workload gate" in done.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--python", help="interpreter with the wheel installed")
    target.add_argument("--image", help="image reference with a digest")
    args = parser.parse_args()
    if args.image and "@sha256:" not in args.image:
        parser.error("name the image by digest")
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        if args.python:
            found = installed_version(args.python, folder)
            if found != args.version:
                print(f"FAIL installed {found}, expected {args.version}")
                return 1

            interpreter = [args.python, "-I"]

            def run(port: int, no_auth: bool, where: Path):
                return installed(args.python, port, no_auth, where)
        else:
            interpreter = ["docker", "run", "--rm", args.image, "python"]

            def run(port: int, no_auth: bool, where: Path):
                return container(args.image, port, no_auth, where)

        problems = check(args.version, run, folder)
        if not has_the_gate(interpreter, folder):
            problems.append("the workload gate does not start")
    for problem in problems:
        print("FAIL", problem)
    if not problems:
        print(f"OK {args.python or args.image} runs {args.version}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
