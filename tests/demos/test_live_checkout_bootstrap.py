"""The live refund demo's bootstrap.

Claims -> tests:
  - The gate tolerates 5 s of clock difference (ADR 0044)
    -> test_gate_clock_tolerance_is_set
  - A run directory made by an older demo (an older or missing
    bootstrap_version) is regenerated, not reused: an old services.env lacks
    settings today's services require (a gate without a transaction key does
    not start). A current one is reused as is.
    -> test_stale_run_directory_is_regenerated
  - Regenerating it first stops the services started from it: they hold its
    old keys, and once their pid files are gone they keep their ports,
    answer the new services' health checks and refuse the agent's new key
    (401, seen on a Mac). A process that merely reused a stale pid is left
    alone
    -> test_regenerating_stops_the_old_run_directorys_services
  - services.sh refuses to start when another process holds a demo port,
    instead of letting it answer the health checks
    -> test_services_sh_refuses_a_port_another_process_holds
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from demos.live_checkout import config as cfg
from demos.live_checkout.bootstrap import BOOTSTRAP_VERSION, bootstrap

REPO = Path(__file__).resolve().parents[2]


def _sleeper(*argv: str) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)", *argv],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def test_regenerating_stops_the_old_run_directorys_services(tmp_path, capsys):
    run = tmp_path / "run"
    first = bootstrap(run, force=True)
    service = _sleeper("-m", "demos.live_checkout.services.privatevault")
    stranger = _sleeper("unrelated")  # a process that reused a stale pid
    try:
        (run / "pids").mkdir()
        (run / "pids" / "privatevault.pid").write_text(f"{service.pid}\n")
        (run / "pids" / "gate.pid").write_text(f"{stranger.pid}\n")
        (run / "READY").write_text(json.dumps({**first, "bootstrap_version": 4}))
        bootstrap(run)
        assert service.wait(timeout=10) is not None  # stopped
        assert stranger.poll() is None  # left alone
        err = capsys.readouterr().err
        assert (
            f"stopped the services of the old run directory: privatevault (pid {service.pid})"
            in err
        )
        assert "gate" not in err.split("old run directory:", 1)[1]
    finally:
        for proc in (service, stranger):
            proc.kill()
            proc.wait(timeout=10)


def test_services_sh_refuses_a_port_another_process_holds(tmp_path):
    run = tmp_path / "run"
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        held.listen()
        busy = held.getsockname()[1]
        ports = []
        for _ in range(3):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                ports.append(s.getsockname()[1])
        bootstrap(run, force=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
        env.update(
            PV_LIVE_RUN_DIR=str(run),
            PV_LIVE_PORT_PRIVATEVAULT=str(busy),
            PV_LIVE_PORT_GATE=str(ports[0]),
            PV_LIVE_PORT_PAYMENTS=str(ports[1]),
            PV_LIVE_PORT_LOG_WITNESS=str(ports[2]),
            PYTHON=sys.executable,
        )
        started = time.monotonic()
        done = subprocess.run(
            ["bash", str(REPO / "demos" / "live_checkout" / "services.sh"), "up"],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 1, done.stdout + done.stderr
    assert f"port {busy} (privatevault) is taken by another process" in done.stderr
    assert f"lsof -nP -iTCP:{busy} -sTCP:LISTEN" in done.stderr
    assert "started" not in done.stdout  # nothing was started
    assert time.monotonic() - started < 30


def test_gate_clock_tolerance_is_set(tmp_path):
    bootstrap(tmp_path / "run", force=True)
    env = cfg.parse_env_file(tmp_path / "run" / "services.env")
    assert env["PV_RECEIVER_CLOCK_SKEW_SECONDS"] == "5"


def test_stale_run_directory_is_regenerated(tmp_path, capsys):
    run = tmp_path / "run"
    first = bootstrap(run, force=True)
    assert first["bootstrap_version"] == BOOTSTRAP_VERSION
    again = bootstrap(run)
    assert again == first  # current: reused, keys unchanged

    marker = run / "READY"
    old = dict(first)
    old.pop("bootstrap_version")
    marker.write_text(json.dumps(old))
    env_file = run / "services.env"
    env_file.write_text(
        "\n".join(
            line
            for line in env_file.read_text().splitlines()
            if not line.startswith("PV_RECEIVER_TRANSACTION_KEYS")
        )
        + "\n"
    )

    regenerated = bootstrap(run)
    assert regenerated["bootstrap_version"] == BOOTSTRAP_VERSION
    assert "made by an older demo" in capsys.readouterr().err
    assert "PV_RECEIVER_TRANSACTION_KEYS" in cfg.parse_env_file(env_file)
