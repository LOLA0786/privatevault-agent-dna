"""``pv multi-agent``, ``pv swarm`` and ``pv cross-org``.

Claims -> tests:
  - "on" and "off" are what the server says about itself, with each control off and
    with it on -> test_every_control_off, test_controls_that_are_on
  - Each setting that a line names is one the code reads
    -> test_the_settings_exist
  - What a line calls "on no server yet" is not loaded by the server. When somebody
    connects it, this fails, and the line moves
    -> test_a_library_is_not_on_the_server
  - Without a server, or without a key, the command says what to do
    -> test_no_server, test_no_key
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from nacl.signing import SigningKey

from agent_dna.cli import main
from agent_dna.quickstart import teams
from tests.test_authorize_mint_claim import build_mint_env

ROOT = Path(__file__).resolve().parents[1]
CONTROLS = [c for team in teams.TEAMS.values() for c in team.controls]


@pytest.fixture()
def composition(tmp_path, monkeypatch):
    running = []

    def _composition(**env):
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        running.append(build_mint_env(tmp_path, monkeypatch))
        server = next(running[-1])
        answer = server["client"].get(
            "/v1/runtime", headers={"X-API-Key": server["key"]}
        )
        return answer.json()["composition"]

    yield _composition
    for env in running:
        for _ in env:
            pass


def test_every_control_off(composition):
    server = composition()
    for name, team in teams.TEAMS.items():
        shown = teams.report(name, server, "http://s")
        assert "  on   " not in shown
        assert shown.count("  off  ") == len(team.controls)
        for control in team.controls:
            assert control.key in server or control.key == "money_limits"
            assert f"turn it on with {control.setting}" in shown


def test_controls_that_are_on(composition, tmp_path):
    def write(name, content):
        path = tmp_path / name
        path.write_text(json.dumps(content))
        return str(path)

    operation = {
        "operation_id": "pay",
        "capability": "pay",
        "transport": "https",
        "destination": "bank.example",
        "operation": "POST /pay",
        "parameters_schema": {
            "type": "object",
            "properties": {"amount": {"type": "integer"}},
            "additionalProperties": False,
        },
        "moves": {"amount": "amount", "unit": "major", "currencies": ["INR"]},
    }
    voters = [
        {
            "agent_id": name,
            "weight": 1,
            "public_key": bytes(SigningKey.generate().verify_key).hex(),
        }
        for name in ("x", "y")
    ]
    server = composition(
        PV_CONSENSUS_FILE=write("votes.json", {"threshold": 2, "voters": voters}),
        PV_LINEAGE="shadow",
        PV_OPERATIONS_FILE=write(
            "operations.json", {"spec": "pv-operations/0.1", "operations": [operation]}
        ),
        PV_MONEY_LIMITS='[{"id": "day", "max_per_day": "INR 5", "per": "all"}]',
        PV_BREAKER_GROUPS_FILE=write(
            "groups.json",
            {
                "groups": {"g": ["x", "y"]},
                "group_volume_caps": {"g": "INR 5"},
                "stop_together": ["g"],
            },
        ),
        PV_BREAKER_MAX_DECISIONS="100",
    )
    votes = teams.report("multi-agent", server, "http://s")
    assert "on   Several agents must agree" in votes
    assert "part Whoever starts a payment cannot approve it: it reports" in votes
    assert "off  A payment waits until each role has signed" in votes
    assert votes.count("  off  ") == 3
    swarm = teams.report("swarm", server, "http://s")
    assert "on   One daily limit" in swarm and "day: INR 5.00 a day, in all" in swarm
    assert "on   One cap for a group" in swarm and "on   An agent that runs" in swarm
    assert "on   When one of a team is stopped, all of it stops" in swarm
    assert "off  All parts of one order, trip or loan together" in swarm
    assert swarm.count("  off  ") == 2
    # A limit that counts each agent by itself does not hold for all together.
    for limit in server["money_limits"]["limits"].values():
        limit["per"] = "agent"
    assert "off  One daily limit" in teams.report("swarm", server, "http://s")


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: c.setting)
def test_the_settings_exist(control):
    code = "\n".join(p.read_text() for p in (ROOT / "agent_dna").rglob("*.py"))
    for word in control.setting.replace("=", " ").split():
        if word.startswith("PV_"):
            assert f'"{word}"' in code, word


def test_a_library_is_not_on_the_server():
    loaded = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, agent_dna.api.server; print(*sorted(sys.modules))",
        ],
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    ).stdout.split()
    assert "agent_dna.api.server" in loaded
    for team in teams.TEAMS.values():
        for library in team.not_on_the_server:
            path = ROOT / (library.module.replace(".", "/") + ".py")
            assert path.is_file() and library.module not in loaded, library


def test_no_server(capsys):
    assert main(["swarm", "--url", "http://127.0.0.1:9"]) == 2
    assert "start one with: pv up" in capsys.readouterr().out


def test_no_key(capsys):
    class Refuses(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_error(401)

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Refuses) as server:
        threading.Thread(target=server.handle_request, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        typed_by_mistake = "pv_secret_key"
        assert main(["cross-org", "--url", url, "--api-key-env", typed_by_mistake]) == 2
    said = capsys.readouterr().out
    assert "see --api-key-env" in said and typed_by_mistake not in said
