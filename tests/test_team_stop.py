"""ADR 0085, step 2: one agent stops, and its team stops with it. Everywhere: for new
decisions, for a permit of what was allowed before, at the receiver, on another server and
after a restart. Only a person starts them again.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

import pytest

from agent_dna.apikeys import generate_key
from agent_dna.circuit_breaker import BreakerConfig, CircuitBreaker
from agent_dna.cli import main
from agent_dna.composition import RuntimeConfig, build_production_runtime
from agent_dna.consensus.signing import (
    cast_vote_v2,
    consensus_action_id,
    generate_voter_keypair,
)
from agent_dna.revocation_list import RECEIVER_PERMIT_REVOKED, RevocationListCache
from tests.decide_binding import decide_json, dispatch_context_for
from tests.guard_world import ORG, World, start

__all__ = ["start"]  # the fixture

TEAM = ("payer", "field-1", "field-2")
OFFICE = "office"
FILE = {"groups": {"field": list(TEAM)}, "group_volume_caps": {}}
TOGETHER = {**FILE, "stop_together": ["field"]}
MOST = 4


class Field:
    """A server with a field team and one agent of the office."""

    def __init__(self, start: Any, folder: Any) -> None:
        self._start, self._folder = start, folder
        self._keys = {a: generate_key(a, "full") for a in (*TEAM, OFFICE, "field-3")}
        self._keys["desk"] = generate_key("desk", "guards:read")
        self._keys["log"] = generate_key("log", "audit")

    def begin(self, groups: Any = TOGETHER, **env: str) -> Field:
        path = self._folder / "groups.json"
        path.write_text(json.dumps(groups))
        self.w: World = self._start(
            keys_file={
                k["hash"]: {"name": k["name"], "scope": k["scope"]}
                for k in self._keys.values()
            },
            grants=tuple(self._keys),
            PV_BREAKER_GROUPS_FILE=str(path),
            **{
                "PV_BREAKER_MAX_DECISIONS": str(MOST),
                "PV_BREAKER_WINDOW_SECONDS": "600",
                **env,
            },
        )
        self.w.keys = {name: k["key"] for name, k in self._keys.items()}
        return self

    def ask(
        self, agent: str, amount: int = 5, approval: Any = None, **more: Any
    ) -> dict[str, Any]:
        body = decide_json(
            agent,
            "test.pay",
            arguments={"account": "1", "amount": amount},
            resource="book:1",
            org=ORG,
            request_id="req-1",
            dispatch_context=dispatch_context_for(
                operation="POST /v1/pay", destination="bank.example"
            ),
            **({"approval": approval} if approval is not None else {}),
            **more,
        )
        return dict(self.w.post("/v1/decide", body, agent).json())

    def goes_on(self, agent: str) -> bool:
        said = self.ask(agent)
        assert said["decision"] == "allow" or "suspended" in said["reason"], said
        return bool(said["decision"] == "allow")

    def runs_away(self, agent: str = "field-1") -> None:
        while self.goes_on(agent):
            pass

    def permit(self, agent: str, answer: dict[str, Any]) -> Any:
        return self.w.permit(answer, "1", agent=agent)

    def on_the_list(self) -> list[str]:
        headers = {"X-API-Key": self.w.keys["log"]}
        self.listed = self.w.client.get("/v1/revocations", headers=headers).json()
        return list(self.listed["suspended_agents"])

    @property
    def database(self) -> list[str]:
        runtime = self.w.server.state["runtime"]
        pool = getattr(runtime.store, "pool", None)
        if pool is not None:
            import os

            return ["--db", os.environ["PV_DATABASE_URL"]]
        return ["--db", str(self._folder / "pv.db")]

    def command(self, *words: str) -> int:
        note = [] if words[0] == "stopped" else ["--by", "r.iyer", "--note", "ticket 7"]
        return main(["swarm", *words, *note, *self.database])


@pytest.fixture()
def field(start, tmp_path) -> Field:
    return Field(start, tmp_path)


# ------------------------------------------------------------------- one stops, all stop


def test_one_runs_away_and_its_team_stops(field):
    field.begin()
    assert all(field.goes_on(agent) for agent in (*TEAM, OFFICE))
    field.runs_away("field-1")
    assert [field.goes_on(agent) for agent in TEAM] == [False] * 3
    assert field.goes_on(OFFICE)
    # What they are told is the same, and names nobody.
    told = field.ask("field-2")
    assert told["reason"] == "AGENT_SUSPENDED: field-2 is suspended"
    assert field.on_the_list() == sorted(TEAM)


def test_a_group_that_is_not_declared_so_goes_on(field):
    field.begin({**FILE, "group_volume_caps": {"field": "INR 100000"}})
    field.runs_away("field-1")
    assert field.goes_on("field-2") and field.goes_on("payer")
    assert field.on_the_list() == ["field-1"]


def test_a_stopped_agent_gets_no_permit_for_what_it_was_allowed_before(field):
    """Also in no team. It was a way around the stop until ADR 0085."""
    field.begin()
    before = {agent: field.ask(agent) for agent in (*TEAM, OFFICE)}
    held = field.permit("field-2", before["field-2"])
    assert held.status_code == 200
    field.runs_away("field-1")
    for agent in ("field-1", "payer"):
        refused = field.permit(agent, before[agent])
        assert refused.status_code == 403
        assert "suspended" in refused.text and "field-1" not in refused.text.replace(
            f"agent {agent} ", ""
        )
    assert field.permit(OFFICE, before[OFFICE]).status_code == 200

    # The permit that field-2 has already is refused at a receiver.
    field.on_the_list()
    receiver = RevocationListCache(field.w.server._pv_load_signer()["trust_bundle"])
    receiver.update(field.listed)
    refusal = receiver.refusal(held.json()["authorization"], now=datetime.now(UTC))
    assert refusal is not None and refusal[0] == RECEIVER_PERMIT_REVOKED


def test_an_owners_yes_after_the_stop_does_not_help(field):
    field.begin()
    assert field.ask("payer", 100_001)["decision"] == "require_approval"
    yes = field.w.approve("1", 100_001)
    field.runs_away("field-1")
    assert "suspended" in field.ask("payer", 100_001, yes)["reason"]
    assert field.command("start", "--team", "field") == 0
    assert field.ask("payer", 100_001, yes)["decision"] == "allow"


def test_a_cap_over_the_group_reaches_permits_and_receivers_too(field):
    field.begin({**FILE, "group_volume_caps": {"field": "INR 12"}})
    before = field.ask("payer")
    assert field.goes_on("field-1") and not field.goes_on("field-2")
    assert field.on_the_list() == sorted(TEAM)
    assert field.permit("payer", before).status_code == 403


def test_a_payment_that_was_being_decided_is_refused(field, monkeypatch):
    field.begin()
    engine = field.w.server.state["runtime"].engine.engine
    decide = type(engine).decide

    def slowly(self: Any, action: Any, *rest: Any, **more: Any) -> Any:
        said = decide(self, action, *rest, **more)
        if action.agent_id == "payer":
            field.w.server.state["runtime"].breaker.stop(
                "field-1", reason="r", by="somebody"
            )
        return said

    monkeypatch.setattr(type(engine), "decide", slowly)
    assert not field.goes_on("payer")


def test_nothing_is_allowed_after_the_stop_is_written(field):
    """Many at once. A decision that starts after the stop never says yes."""
    field.begin(PV_BREAKER_MAX_DECISIONS="100000")
    going, stopped = threading.Barrier(5), threading.Event()

    def work(agent: str) -> tuple[bool, list[bool]]:
        first, late = field.goes_on(agent), []
        going.wait()
        while len(late) < 5:
            after = stopped.is_set()
            said = field.goes_on(agent)
            if after:
                late.append(said)
        return first, late

    with ThreadPoolExecutor(4) as pool:
        running = [pool.submit(work, agent) for agent in (*TEAM, "field-1")]
        going.wait()
        field.w.server.state["runtime"].breaker.stop("field-1", reason="r", by="x")
        stopped.set()
        assert [one.result() for one in running] == [(True, [False] * 5)] * 4


# ----------------------------------------------------- another server, and a restart


def test_another_server_and_a_restart(field):
    field.begin()
    other = build_production_runtime(RuntimeConfig.from_env())
    assert other.breaker.pre_gate("field-2") is None
    field.runs_away("field-1")
    assert other.breaker.pre_gate("field-2") and other.breaker.pre_gate("payer")
    assert other.store.suspension_of("agent", "field-2")
    other.breaker.close()
    other.store.close()
    field.begin()
    assert [field.goes_on(agent) for agent in TEAM] == [False] * 3


def test_who_joins_a_stopped_team_is_stopped(field):
    field.begin()
    field.runs_away("field-1")
    assert field.goes_on("field-3")
    field.begin({**TOGETHER, "groups": {"field": [*TEAM, "field-3"]}})
    assert not field.goes_on("field-3") and "field-3" in field.on_the_list()


def test_a_stop_of_an_older_version_reaches_receivers_after_the_upgrade(field):
    field.begin()
    runtime = field.w.server.state["runtime"]
    runtime.breaker.suspensions = None  # as it was
    runtime.breaker.stop("office", reason="rate_trip: 9", by="system:breaker")
    assert field.on_the_list() == []
    field.begin()
    assert field.on_the_list() == ["office"]


def test_a_store_that_fails_leaves_them_stopped(field, monkeypatch):
    field.begin()
    before = {agent: field.ask(agent) for agent in TEAM}
    store = type(field.w.server.state["store"])

    def broken(*_: Any, **__: Any) -> bool:
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(store, "suspend", broken)
        field.runs_away("field-1")
    assert [field.goes_on(agent) for agent in TEAM] == [False] * 3
    assert {field.permit(a, before[a]).status_code for a in TEAM} == {403}
    field.begin()
    assert field.on_the_list() == sorted(TEAM)
    rows = field.w.server.state["store"].suspended_agents()
    assert {row[0]: row[2] for row in rows} == {
        "field-1": "system:breaker",
        "field-2": "team:field",
        "payer": "team:field",
    }


# ------------------------------------------------------------------- a person starts them


def test_only_a_person_starts_them_again(field, capsys):
    field.begin()
    assert field.command("stopped") == 0
    field.runs_away("field-1")
    capsys.readouterr()
    assert field.command("stopped") == 1
    out = capsys.readouterr().out
    assert "by system:breaker  rate_trip: 5 decisions" in out
    assert "by team:field  group_trip:field: stopped with field-1" in out

    # The one that caused it is not the first to start, and not with the others.
    assert field.command("start", "--agent", "field-1") == 2
    assert "start the group first" in capsys.readouterr().err
    assert field.command("start", "--agent", "field-2") == 2
    assert "GROUP suspension" in capsys.readouterr().err
    assert not field.goes_on("field-2")
    assert field.command("start", "--team", "field") == 0
    out = capsys.readouterr().out
    assert "started: field-2, payer\nstill stopped: field-1\n" in out
    assert field.goes_on("field-2") and field.goes_on("payer")
    assert not field.goes_on("field-1") and field.on_the_list() == ["field-1"]

    assert field.command("start", "--agent", "field-1") == 0
    assert field.on_the_list() == [] and field.command("stopped") == 0
    breaker = field.w.server.state["runtime"].breaker
    log = breaker._conn.execute(
        "SELECT agent_id, event_type, actor, reason FROM breaker_log ORDER BY id"
    ).fetchall()
    assert [tuple(row)[:3] for row in log] == [
        ("field-1", "trip", "system:breaker"),
        ("field", "group_trip", "system:breaker"),
        ("field", "group_reset", "r.iyer"),
        ("field-1", "reset", "r.iyer"),
    ]
    assert log[2][3] == "ticket 7 (2 members)" and log[3][3] == "ticket 7"
    assert breaker.verify_log()


def test_a_person_stops_a_team_or_an_agent(field, capsys, monkeypatch):
    field.begin()
    assert field.goes_on("payer") and field.goes_on(OFFICE)
    assert field.command("stop", "--team", "field") == 0
    assert "stopped: field-1, field-2, payer" in capsys.readouterr().out
    assert not field.goes_on("payer") and field.goes_on(OFFICE)
    assert field.command("start", "--team", "field") == 0
    assert field.goes_on("payer")
    assert field.command("stop", "--agent", "payer") == 0  # and with it its team
    assert not field.goes_on("field-2")
    capsys.readouterr()
    monkeypatch.delenv("PV_BREAKER_GROUPS_FILE")
    assert field.command("stop", "--agent", "ofice") == 0
    out = capsys.readouterr().out
    assert "ofice has asked for nothing here yet" in out and "goes on" in out
    for wrong in (["start", "--team", "feild"], ["stop", "--team", "field"]):
        assert field.command(*wrong) == 2
        assert "unknown group" in capsys.readouterr().err


def test_no_database_is_made_by_a_wrong_path(tmp_path, capsys):
    gone = tmp_path / "gone.db"
    assert main(["swarm", "stopped", "--db", str(gone)]) == 2
    assert "no database at" in capsys.readouterr().err and not gone.exists()


# --------------------------------------------------------------------- votes (step 4)


def test_the_vote_of_a_stopped_agent_does_not_count(field, tmp_path):
    keys = {name: generate_voter_keypair() for name in ("Field-1", "field-3", OFFICE)}
    voters = [
        {"agent_id": name, "public_key": key["public_key"]}
        for name, key in keys.items()
    ]
    roster = tmp_path / "votes.json"
    needs = {"threshold": 2, "voters": voters, "required_for": ["test.pay"]}
    roster.write_text(json.dumps(needs))
    field.begin(PV_CONSENSUS_FILE=str(roster), PV_BREAKER_MAX_DECISIONS="99")

    def voted(*names: str) -> dict[str, Any]:
        arguments = {"account": "1", "amount": 5}
        action = consensus_action_id("payer", "test.pay", arguments)
        votes = [
            cast_vote_v2(
                keys[name]["signing_key"],
                agent_id=name,
                action_id=action,
                vote="APPROVE",
            )
            for name in names
        ]
        evidence = {"consensus": {"action_id": action, "votes": votes}}
        return field.ask("payer", evidence=evidence)

    assert voted("Field-1", OFFICE)["decision"] == "allow"
    # This one only, and in the spelling of its requests.
    assert field.command("stop", "--agent", "field-1", "--groups-file", "") == 0
    held = voted("Field-1", OFFICE)
    assert held["decision"] == "require_approval"
    assert "approving weight 1 of threshold 2" in held["reason"]
    assert voted("field-3", OFFICE)["decision"] == "allow"
    assert field.command("start", "--agent", "field-1") == 0
    assert voted("Field-1", OFFICE)["decision"] == "allow"


# ------------------------------------------------------------------------ the settings


@pytest.mark.parametrize(
    ("changed", "complaint"),
    [
        ({"stop_together": ["feild"]}, "must list groups of this file"),
        ({"stop_together": ["field", "field"]}, "must list groups of this file"),
        ({"stop_together": "field"}, "must list groups of this file"),
        ({"stop_together": []}, "a cap or to be in"),
        ({"stop_togehter": ["field"]}, "expected the keys"),
        (
            {"groups": {"field": ["a"], "b": ["a"]}, "stop_together": ["field", "b"]},
            "it can be in one of them",
        ),
        ({"groups": {"a:b": ["a"]}, "stop_together": ["a:b"]}, "has no ':'"),
    ],
)
def test_a_file_that_is_not_clear_stops_the_start(tmp_path, changed, complaint):
    path = tmp_path / "groups.json"
    path.write_text(json.dumps({**TOGETHER, **changed}))
    with pytest.raises(ValueError, match=complaint):
        build_production_runtime(
            RuntimeConfig(
                db_path=str(tmp_path / "pv.db"), breaker_groups_file=str(path)
            )
        )


def test_no_clock_starts_a_team_again(tmp_path):
    with pytest.raises(ValueError, match="started by a person"):
        CircuitBreaker(
            tmp_path / "b.db",
            BreakerConfig(
                groups={"field": ["a"]},
                stop_together=frozenset({"field"}),
                cooldown_seconds=5,
            ),
        )
