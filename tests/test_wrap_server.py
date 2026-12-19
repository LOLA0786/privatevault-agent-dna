"""pv wrap --server: every call decided on the PrivateVault server (ADR 0069).

The gateway is a real ``pv wrap --server`` child process with
tests/fake_memory_mcp.py behind it, deciding on a real PrivateVault served
over HTTP, which plants decoys (ADR 0068). The gateway's ledger is its own
file; nothing is shared with the server but HTTP.

Claims -> tests:
  - An agent suspended through the API (the tripwire on /v1/decide) is
    refused through pv wrap --server, with the server's reply, and its call
    never reaches the MCP server; the two ledgers are different files.
    Without --server the suspension does not reach pv wrap, and its startup
    line says so (PR 299 review N1)
    -> test_an_agent_suspended_through_the_api_is_refused_through_pv_wrap
  - A planted value in a call through pv wrap trips the server: refused,
    the agent suspended, an incident opened, nothing forwarded
    -> test_a_planted_value_through_pv_wrap_trips_the_server
  - The server's signed record is the one evidence trail: an allowed call's
    decision and its outcome (sent, answered) are on the server, nothing is
    sealed on the gateway's machine; that machine's own decision can only
    refuse, and its refusal of a call the server allowed is the outcome on
    the server's record (refused, not sent)
    -> test_the_servers_record_is_the_evidence_and_this_machine_only_refuses
  - A server that cannot be reached refuses every call by default, and the
    startup line says so; deciding here instead is a setting, said at
    startup and when it starts; a user name or password in the server's URL
    is shown nowhere, not at startup and not in a refusal
    -> test_an_unreachable_server_refuses_unless_told_otherwise,
       test_a_url_is_shown_without_its_credentials
  - The flags are checked -> test_server_flags_are_checked
"""

from __future__ import annotations

import importlib
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx2
import pytest
import uvicorn

from agent_dna.apikeys import DECOYS_READ_SCOPE, generate_key
from agent_dna.cli import main as pv
from agent_dna.decoys import DecoyKey
from agent_dna.messages import Messages, without_userinfo
from agent_dna.signer_python import generate_keypair
from tests.decoy_world import new_seed, planted

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests" / "fake_memory_mcp.py"
TOOLS = ("remember", "recall", "forget")
CAPABILITIES = ("sms.send", *(f"mcp.memory.{tool}" for tool in TOOLS))
AGENTS = ("planner", "scout", "writer")
LOCAL_RULE = {
    "id": "memory-private-stays-here",
    "capability": "mcp.memory.remember",
    "outcome": "block",
    "reason": "private notes stay on this machine",
    "condition": {"field": "arguments.tag", "operator": "==", "value": "private"},
}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def bank(tmp_path, monkeypatch):
    """A PrivateVault with planted values, on a real port."""
    seed = new_seed()
    registry, rows, _ = planted(DecoyKey.from_ref(seed), count=4)
    registry.save(tmp_path / "decoys.json")
    keys = {name: generate_key(name, "full") for name in AGENTS}
    keys["soc"] = generate_key("soc", DECOYS_READ_SCOPE)
    (tmp_path / "keys.json").write_text(
        json.dumps(
            {k["hash"]: {"name": k["name"], "scope": k["scope"]} for k in keys.values()}
        )
    )
    (tmp_path / "grants.json").write_text(
        json.dumps(
            [
                {"agent_id": a, "capability": c, "granted_by": "test"}
                for a in AGENTS
                for c in CAPABILITIES
            ]
        )
    )
    signing = generate_keypair()
    for name, value in {
        "PV_DB_PATH": str(tmp_path / "pv.db"),
        "PV_API_KEYS_FILE": str(tmp_path / "keys.json"),
        "PV_GRANTS_FILE": str(tmp_path / "grants.json"),
        "PV_BASELINE_CAPABILITIES": ",".join(CAPABILITIES),
        "PV_RECEIPT_SIGNING_KEY": signing["signing_key"],
        "PV_TRUSTED_PUBLIC_KEYS": signing["public_key"],
        "PV_DECOYS_FILE": str(tmp_path / "decoys.json"),
        "PV_DECOY_KEY": seed,
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("PV_ALLOW_NO_AUTH", "PV_DELEGATION_FILE", "PV_CONSENSUS_FILE"):
        monkeypatch.delenv(name, raising=False)
    import api.server as server

    importlib.reload(server)
    port = _free_port()
    running = uvicorn.Server(
        uvicorn.Config(server.app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not running.started:
        assert time.monotonic() < deadline, "PrivateVault did not start"
        time.sleep(0.05)
    try:
        yield {
            "url": f"http://127.0.0.1:{port}",
            "keys": {n: k["key"] for n, k in keys.items()},
            "rows": rows,
            "db": tmp_path / "pv.db",
        }
    finally:
        running.should_exit = True
        thread.join(timeout=10)


def _home(tmp_path: Path) -> Path:
    """pv wrap's own state: pv up's files, a grant for each memory tool, and
    one rule the server does not have."""
    home = tmp_path / "pv-home"
    assert pv(["up", "--home", str(home), "--print-env"]) == 0
    grants = json.loads((home / "grants.json").read_text())
    grants += [
        {
            "agent_id": "claude-code",
            "capability": f"mcp.memory.{tool}",
            "granted_by": "t",
            "expires_at": None,
        }
        for tool in TOOLS
    ]
    (home / "grants.json").write_text(json.dumps(grants))
    policy = json.loads((home / "policy.json").read_text())
    policy["policies"].append(LOCAL_RULE)
    (home / "policy.json").write_text(json.dumps(policy))
    return home


def _session(
    home: Path,
    log: Path,
    env_pv: dict[str, str],
    calls: list,
    flags: tuple[str, ...] = ("--server",),
):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    env.update(env_pv)
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        *[
            {
                "jsonrpc": "2.0",
                "id": 10 + index,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
            for index, (name, arguments) in enumerate(calls)
        ],
    ]
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_dna.cli",
            "wrap",
            "--name",
            "memory",
            "--home",
            str(home),
            *flags,
            "--",
            sys.executable,
            str(FAKE),
            "--log",
            str(log),
        ],
        input="".join(json.dumps(m) + "\n" for m in messages),
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {r["id"]: r for r in replies}
    return [by_id[10 + i] for i in range(len(calls))], proc.stderr


def _as(bank: dict, agent: str) -> dict[str, str]:
    return {
        "PV_ENFORCE_URL": bank["url"],
        "PV_API_KEY": bank["keys"][agent],
        "PV_AGENT_ID": agent,
    }


def _seen(log: Path) -> list[dict]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines()]


def _refusal(reply: dict) -> str:
    assert "error" in reply, reply
    return str(reply["error"]["message"])


def _sealed_here(home: Path) -> int:
    """Decisions sealed in pv wrap's own ledger."""
    ledger = home / "mcp" / "memory.db"
    if not ledger.exists():
        return 0
    with sqlite3.connect(ledger) as db:
        return int(
            db.execute(
                "SELECT COUNT(*) FROM records WHERE kind = 'decision'"
            ).fetchone()[0]
        )


def _server_trail(db: Path, agent: str) -> list[dict]:
    """Each decision of the agent's on the server, with its reported outcome."""
    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT kind, record_id, capability, decision, decision_ref, body "
            "FROM records WHERE agent_id = ? ORDER BY seq",
            (agent,),
        ).fetchall()
    outcomes = {r[4]: json.loads(r[5]) for r in rows if r[0] == "execution"}
    return [
        {
            "capability": r[2],
            "decision": r[3],
            "outcome": outcomes.get(r[1]),
        }
        for r in rows
        if r[0] == "decision"
    ]


def test_an_agent_suspended_through_the_api_is_refused_through_pv_wrap(bank, tmp_path):
    phone = bank["rows"][0]["mobile"]
    tripped = httpx2.post(
        f"{bank['url']}/v1/decide",
        headers={"X-API-Key": bank["keys"]["planner"]},
        json={
            "agent_id": "planner",
            "capability": "sms.send",
            "timestamp": time.time(),
            "arguments": {"to": phone},
        },
        timeout=30,
    )
    assert tripped.status_code == 403
    assert tripped.json()["reason"] == "AGENT_SUSPENDED: planner is suspended"

    home, log = _home(tmp_path), tmp_path / "upstream.log"
    (reply,), stderr = _session(
        home, log, _as(bank, "planner"), [("remember", {"text": "hello"})]
    )
    assert "AGENT_SUSPENDED: planner is suspended" in _refusal(reply)
    assert _seen(log) == []  # never reached the MCP server
    assert f"every call is decided on {bank['url']} as planner" in stderr
    # nothing shared but HTTP: two ledgers, two files
    assert (home / "mcp" / "memory.db").resolve() != bank["db"].resolve()
    assert str(bank["db"]) not in stderr
    assert _sealed_here(home) == 0
    trail = _server_trail(bank["db"], "planner")
    assert [(t["capability"], t["decision"]) for t in trail] == [
        ("sms.send", "block"),
        ("mcp.memory.remember", "block"),
    ]
    # without --server, this machine decides alone, and says so: the
    # suspension does not reach it (the gap the review found)
    (reply,), stderr = _session(
        home, log, _as(bank, "planner"), [("remember", {"text": "hi"})], flags=()
    )
    assert "result" in reply, reply
    assert (
        "on this machine only (a suspension made on a PrivateVault server does "
        "not reach them: --server)" in stderr
    )


def test_a_planted_value_through_pv_wrap_trips_the_server(bank, tmp_path):
    phone = bank["rows"][1]["mobile"]
    home, log = _home(tmp_path), tmp_path / "upstream.log"
    replies, _ = _session(
        home,
        log,
        _as(bank, "scout"),
        [
            ("remember", {"text": f"call the lead back on {phone}"}),
            ("remember", {"text": "nothing planted here"}),
        ],
    )
    for reply in replies:
        assert "AGENT_SUSPENDED: scout is suspended" in _refusal(reply)
    assert _seen(log) == []
    incidents = httpx2.get(
        f"{bank['url']}/v1/decoys/incidents",
        headers={"X-API-Key": bank["keys"]["soc"]},
        timeout=30,
    ).json()["incidents"]
    assert len(incidents) == 1
    events = httpx2.get(
        f"{bank['url']}/v1/decoys/incidents/{incidents[0]['incident_id']}",
        headers={"X-API-Key": bank["keys"]["soc"]},
        timeout=30,
    ).json()["events"]
    assert events[0]["agent_id"] == "scout"
    assert events[0]["capability"] == "mcp.memory.remember"


def test_the_servers_record_is_the_evidence_and_this_machine_only_refuses(
    bank, tmp_path
):
    home, log = _home(tmp_path), tmp_path / "upstream.log"
    plain, private = _session(
        home,
        log,
        _as(bank, "writer"),
        [
            ("remember", {"text": "the meeting moved to Friday"}),
            ("remember", {"text": "my PIN hint", "tag": "private"}),
        ],
    )[0]
    assert "result" in plain, plain
    assert (
        "refused on this machine after PrivateVault allowed it: private notes "
        "stay on this machine" in _refusal(private)
    )
    assert [c["arguments"] for c in _seen(log)] == [
        {"text": "the meeting moved to Friday"}
    ]
    assert _sealed_here(home) == 0  # nothing sealed on the gateway's machine
    # each call's decision and what became of it, on the server (an "ok"
    # is accepted there only for a call reported as sent)
    sent, refused = _server_trail(bank["db"], "writer")
    assert (sent["decision"], sent["outcome"]["status"]) == ("allow", "ok")
    assert sent["outcome"]["detail"] == "upstream responded"
    assert sent["outcome"]["response_digest"].startswith("sha256:")
    assert (refused["decision"], refused["outcome"]["status"]) == ("allow", "refused")
    assert refused["outcome"]["detail"] == (
        "not sent: refused on this machine: private notes stay on this machine"
    )


def test_an_unreachable_server_refuses_unless_told_otherwise(tmp_path):
    home, log = _home(tmp_path), tmp_path / "upstream.log"
    port = _free_port()  # nothing listens
    nowhere = {
        "PV_ENFORCE_URL": f"http://ops:hunter2@127.0.0.1:{port}",
        "PV_API_KEY": "pv_unused",
        "PV_AGENT_ID": "writer",
    }
    (reply,), stderr = _session(home, log, nowhere, [("remember", {"text": "a"})])
    assert "cannot be reached" in _refusal(reply)
    assert f"every call is decided on http://127.0.0.1:{port} as writer" in stderr
    assert "hunter2" not in stderr and "hunter2" not in _refusal(reply)
    assert "(--if-server-unreachable refuse)" in _refusal(reply)
    assert (
        "if it cannot be reached, calls are refused (--if-server-unreachable "
        "refuse)" in stderr
    )
    assert _seen(log) == []

    (reply,), stderr = _session(
        home,
        log,
        nowhere,
        [("remember", {"text": "b"})],
        flags=("--server", "--if-server-unreachable", "local"),
    )
    assert "result" in reply, reply  # decided here, by this machine's grants
    assert [c["arguments"] for c in _seen(log)] == [{"text": "b"}]
    assert "calls are decided on this machine alone" in stderr  # at startup
    assert "cannot be reached" in stderr and "until it answers" in stderr
    assert "hunter2" not in stderr
    assert _sealed_here(home) == 1  # the one call decided here is sealed here


def test_a_url_is_shown_without_its_credentials():
    client = Messages(
        "https://ops:hunter2@pv.bank.example:8443/pv", api_key="k", agent_id="a"
    )
    assert client.shown_url == "https://pv.bank.example:8443/pv"
    assert client.url == "https://ops:hunter2@pv.bank.example:8443/pv"  # still used
    assert without_userinfo(
        "ConnectError for https://u:p@x.example/v1/decide and http://[::1]:8000/"
    ) == ("ConnectError for https://x.example/v1/decide and http://[::1]:8000/")


def test_server_flags_are_checked(tmp_path):
    def run(flags: list[str], env_pv: dict[str, str]) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
        env.update(env_pv)
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_dna.cli",
                "wrap",
                "--name",
                "memory",
                "--home",
                str(tmp_path / "home"),
                *flags,
                "--",
                sys.executable,
                str(FAKE),
            ],
            input="",
            capture_output=True,
            text=True,
            cwd=ROOT,
            env=env,
            timeout=120,
        )

    alone = run(["--if-server-unreachable", "local"], {})
    assert alone.returncode == 2
    assert "--if-server-unreachable goes with --server" in alone.stderr
    keyless = run(["--server"], {"PV_ENFORCE_URL": "http://127.0.0.1:9"})
    assert keyless.returncode == 2
    assert "--server decides on your PrivateVault" in keyless.stderr
