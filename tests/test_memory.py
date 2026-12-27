"""An entry of a memory has one owner, and a write says what it replaces (ADR 0079).

Everything goes through a real server, on SQLite and on PostgreSQL.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading

import pytest

from agent_dna.channels import ChannelsConfig, ChannelsConfigError
from agent_dna.cli import main as pv
from agent_dna.memory import ledger as memory_ledger
from agent_dna.memory.cli import MemoryTools
from agent_dna.memory.rules import entry_rules, name_problem, rule_for
from agent_dna.messages import MessageBlockedError, MessageHeldError
from tests.memory_world import CHANNEL, RULES, STORE, World, codes
from tests.pg_support import requires_pg

ACCOUNT = "company/gupta-account"
OLD, NEW = "HDFC 5010", "WXYZ 9120"


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=requires_pg)])
def built(request, tmp_path, monkeypatch):
    dsn = request.getfixturevalue("dsn") if request.param == "postgres" else None
    return World(tmp_path, monkeypatch, dsn)


@pytest.fixture()
def world(built):
    with built.running():
        yield built


# ------------------------------------------------------------------ what works


def test_a_text_is_kept_read_changed_and_deleted(world):
    written = world.put("planner", "planner/today", "call Gupta")
    assert written.status_code == 200, written.text
    assert written.json()["memory"]["version"] == 1
    read = world.ask("payer", {"entry": "planner/today"}).json()["memory"]
    assert (read["text"], read["by"], read["version"]) == ("call Gupta", "planner", 1)

    assert world.put("planner", "planner/today", "call Verma", "call Gupta").is_success
    assert world.text("planner/today") == "call Verma"
    listed = world.ask("payer", {"list": "planner/"}).json()["memory"]["entries"]
    assert [(one["entry"], one["version"]) for one in listed] == [("planner/today", 2)]

    assert world.put("planner", "planner/today", None, "call Verma").is_success
    assert world.text("planner/today") is None
    assert world.ask("payer", {"list": ""}).json()["memory"]["entries"] == []
    # Its number goes on: a deleted entry is not a new one.
    assert (
        world.put("planner", "planner/today", "again").json()["memory"]["version"] == 4
    )


def test_what_nobody_wrote_is_nothing(world):
    answer = world.ask("payer", {"entry": "planner/never"}).json()["memory"]
    assert answer == {
        "entry": "planner/never",
        "text": None,
        "version": 0,
        "by": None,
        "at": None,
    }


def test_the_log_says_who_wrote_what_and_who_approved_it(world):
    world.put("planner", "planner/today", "one")
    request = world.request("planner", ACCOUNT, OLD, None)
    decided = world.post("planner", world.signed(request))
    assert decided.status_code == 200, decided.text
    first, second = world.events()
    assert (first["entry"], first["by"], first["approvers"]) == (
        "planner/today",
        "planner",
        [],
    )
    assert (second["entry"], second["by"]) == (ACCOUNT, "planner")
    assert second["approvers"] == [world.people.approver_principal]
    # Which decision it was, and no text anywhere in the log.
    assert second["record_hash"] == decided.json()["record"]["record_hash"]
    assert OLD not in json.dumps(world.events())


def test_the_read_event_names_the_version(world):
    world.put("planner", "planner/today", "one")
    world.ask("payer", {"entry": "planner/today"})
    world.ask("payer", {"list": ""})
    events = world.client.get(
        "/v1/channels/events", headers={"X-API-Key": world.keys["auditor"]}
    ).json()["events"]
    given = [e["event"].get("memory") for e in events]
    assert given == [None, {"entry": "planner/today", "version": 1}, {"listed": 1}]


def test_agents_of_one_memory_have_talked(world):
    """ADR 0063, part 2: the maker's note to the checker makes them one party."""
    world.put("planner", "planner/today", "please approve")
    contacts = world.server.state["channel_ledger"].contacts_since(0)
    assert ("planner", "payer") in contacts


def test_a_server_that_starts_again_knows_it_all(built):
    with built.running():
        built.put("planner", "planner/today", "one")
        built.put("planner", "planner/today", "two", "one")
    with built.running():
        assert built.text("planner/today") == "two"
        assert codes(built.put("planner", "planner/today", "x", "one")) == [
            "memory_changed"
        ]
        assert built.put("planner", "planner/today", "three", "two").is_success


def test_a_channel_without_entries_stays_as_it_was(world):
    from tests.decide_binding import decide_json

    arguments = {"channel": "store.notes", "body": {"tool": "remember", "x": "y"}}
    answer = world.post(
        "planner", decide_json("planner", "channel.write", arguments=arguments)
    )
    assert answer.status_code == 200 and "memory" not in answer.json()


# --------------------------------------------------------------- time and deletion


def test_a_text_goes_when_its_time_is_over(built, monkeypatch):
    built.entries({"planner/*": {"owner": "planner", "ask": "never", "keep_days": 30}})
    with built.running():
        assert built.put("planner", "planner/today", "a phone number").is_success
        ledger = built.server.state["memory"].ledger
        later = memory_ledger.time.time() + 31 * 86400
        assert ledger.current(STORE, "planner/today", later).text is None
        assert ledger.sweep() == 0
        assert ledger.sweep(later) == 1
        assert built.sql("SELECT COUNT(*) FROM memory_texts") == [(0,)]
        assert [e["kind"] for e in built.events()] == ["write", "expire"]


def test_a_text_is_erased_on_request(world):
    world.put("planner", "planner/meena", "her phone number")
    for key in ("planner", "auditor"):
        assert world.erase("planner/meena", by=key).status_code == 401
    assert world.erase("planner/meena").json() == {"erased": "planner/meena"}
    assert world.sql("SELECT COUNT(*) FROM memory_texts") == [(0,)]
    assert world.text("planner/meena") is None
    last = world.events()[-1]
    assert (last["kind"], last["by"], last["text_digest"]) == ("erase", "privacy", None)
    assert world.erase("planner/meena").status_code == 404


# ----------------------------------------------------------- the agent's own program


def test_an_agent_reads_before_it_writes_over_something(world):
    planner, again = world.memory("planner"), world.memory("planner")
    planner.remember("planner/today", "one")
    planner.remember("planner/today", "two")
    with pytest.raises(MessageBlockedError, match="read it, then write again"):
        again.remember("planner/today", "three")
    assert again.recall("planner/today") == "two"
    again.remember("planner/today", "three")
    with pytest.raises(MessageBlockedError):
        planner.forget("planner/today")
    assert planner.recall("planner/today") == "three"
    planner.forget("planner/today")
    assert planner.recall("planner/today") is None and planner.entries() == []
    with pytest.raises(MessageHeldError, match="only with a person's approval"):
        planner.remember(ACCOUNT, NEW)


def test_the_tools_say_what_became_of_it(world):
    tools = MemoryTools(world.memory("planner"))
    assert tools.recall("planner/today") == "Nothing is kept under this name."
    assert tools.list_entries() == "Nothing is kept."
    assert tools.remember("planner/today", "one") == "Written, version 1."
    assert tools.recall("planner/today") == "one"
    assert tools.list_entries("pl") == "planner/today"
    assert tools.remember(ACCOUNT, NEW).startswith("NOT WRITTEN. A person has to")
    assert tools.remember("scout/x", "y").startswith("REFUSED.")
    assert tools.forget("planner/today") == "Deleted."


def test_a_text_in_another_unicode_form_is_the_same_text(world):
    """macOS writes some letters in two pieces. The server puts them together."""
    memory = world.memory("planner")
    memory.remember("planner/name", "Jose\u0301")
    assert memory.recall("planner/name") == "Jos\u00e9"
    memory.remember("planner/name", "Jose\u0301 Garci\u0301a")
    memory.remember("planner/name", "done")


# ------------------------------------------------------------------------ pv memory


def test_the_tools_over_mcp_and_the_history(tmp_path, monkeypatch, capsys):
    """Both programs as they are run, against a server on a port."""
    import uvicorn

    from tests.test_stores import _free_port

    world = World(tmp_path, monkeypatch)
    with world.running():
        port = _free_port()
        running = uvicorn.Server(
            uvicorn.Config(
                world.server.app, port=port, log_level="error", lifespan="off"
            )
        )
        thread = threading.Thread(target=running.run, daemon=True)
        thread.start()
        while not running.started:
            thread.join(0.05)
        url = f"http://127.0.0.1:{port}"
        calls = [
            ("remember", {"entry": "planner/today", "text": "call Gupta"}),
            ("recall", {"entry": "planner/today"}),
            ("remember", {"entry": "scout/today", "text": "mine now"}),
        ]
        messages = [
            {
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "t", "version": "1"},
                },
            },
            {"method": "notifications/initialized"},
        ]
        process = subprocess.Popen(
            [sys.executable, "-m", "agent_dna.cli", "memory", "serve"]
            + ["--channel", STORE],
            env={
                "PATH": "",
                "PV_ENFORCE_URL": url,
                "PV_API_KEY": world.keys["planner"],
                "PV_AGENT_ID": "planner",
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        assert process.stdin and process.stdout

        def say(message):
            process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            process.stdin.flush()

        for message in messages:
            say(message)
        assert json.loads(process.stdout.readline())["id"] == 1
        said = []
        for number, (name, arguments) in enumerate(calls, 10):
            params = {"name": name, "arguments": arguments}
            say({"id": number, "method": "tools/call", "params": params})
            answer = json.loads(process.stdout.readline())
            said.append(answer["result"]["content"][0]["text"])
        process.stdin.close()
        assert process.wait(20) == 0
        assert said[:2] == ["Written, version 1.", "call Gupta"]
        assert "belongs to 'scout'" in said[2]

        command = ["memory", "history", "--channel", STORE, "--url", url]
        command += ["--api-key", world.keys["auditor"], "--trusted-key"]
        assert pv([*command, world.public_key]) == 0
        out = capsys.readouterr().out
        assert "planner/today  version 1  write by planner" in out
        assert "Changes: 1. The log is good: 1 signed events." in out
        assert pv([*command, "0" * 64]) == 2
        assert "NOT GOOD" in capsys.readouterr().err
        running.should_exit = True
        thread.join(10)


# ------------------------------------------------------------------------- the file


@pytest.mark.parametrize(
    ("entries", "why"),
    [
        ({}, "at least one"),
        ([], "at least one"),
        ({"Planner/*": {"owner": "planner", "ask": "never"}}, "must be a name"),
        ({"plan*": {"owner": "planner", "ask": "never"}}, "must be a name"),
        ({"a/*/b": {"owner": "planner", "ask": "never"}}, "must be a name"),
        ({"/*": {"owner": "planner", "ask": "never"}}, "must be a name"),
        ({"a/*": {"owner": "planner"}}, "needs owner and ask"),
        ({"a/*": {"owner": "planner", "ask": "never", "x": 1}}, "needs owner and ask"),
        ({"a/*": {"owner": "payer", "ask": "never"}}, "must be a writer"),
        ({"a/*": {"owner": 5, "ask": "never"}}, "must be a writer"),
        ({"a/*": {"owner": "planner", "ask": "sometimes"}}, "ask must be"),
        ({"a/*": {"owner": "planner", "ask": "never", "most": 0}}, "most must be"),
        ({"a/*": {"owner": "planner", "ask": "never", "most": True}}, "most must be"),
        ({"a/*": {"owner": "planner", "ask": "never", "keep_days": 0}}, "keep_days"),
    ],
)
def test_a_file_that_does_not_say_whose_it_is_does_not_load(entries, why):
    with pytest.raises(ChannelsConfigError, match=why):
        ChannelsConfig.from_dict({"channels": {STORE: {**CHANNEL, "entries": entries}}})


def test_a_memory_is_text_and_keeps_itself():
    for change in ({"format": "vectors"}, {"keep": "bytes", "keep_days": 3}):
        with pytest.raises(ChannelsConfigError, match="is text, and keeps them itself"):
            ChannelsConfig.from_dict(
                {"channels": {STORE: {**CHANNEL, "entries": RULES, **change}}}
            )


def test_the_most_exact_line_counts():
    rules = entry_rules(
        {
            "*": {"owner": "a", "ask": "never"},
            "company/*": {"owner": "b", "ask": "never"},
            "company/bank/*": {"owner": "c", "ask": "never"},
            "company/bank/main": {"owner": "D", "ask": "never"},
        },
        writers=frozenset("abcd"),
    )
    owners = {
        name: rule.owner if (rule := rule_for(rules, name)) else None
        for name in ("x", "company", "company/x", "company/bank/x", "company/bank/main")
    }
    assert list(owners.values()) == ["a", "a", "b", "c", "d"]
    assert rule_for(rules, "companyx").owner == "a"


@pytest.mark.parametrize("name", ["a", "a/b", "a-b_c.d/0", "a" * 128])
def test_names(name):
    assert name_problem(name) is None


def test_who_may_run_it_is_in_the_manifest(world):
    answer = world.client.get(
        "/v1/runtime", headers={"X-API-Key": world.keys["planner"]}
    )
    detail = answer.json()["composition"]["channels"]["detail"]
    assert "1 with entries that have owners" in detail
