"""``pv guests show`` and ``pv guests try`` (ADR 0087)."""

from __future__ import annotations

import json

import pytest

from agent_dna.cli import main
from agent_dna.receiver.permit_header import encode_permit_header
from tests.guests_world import House, may

A = "forwarder-a.example"
RELEASE = may(
    "container.release",
    "POST /api/containers/{container}/release",
    "container:{container}",
    where={"container": {"pattern": "MSKU[0-9]{7}", "not": ["MSKU4719999"]}},
    body={"truck": {"type": "string"}},
    once="release of container {container}",
)
OPEN = may("yard.open", "POST /api/yard/open", "yard")


@pytest.fixture
def house(tmp_path, monkeypatch):
    house = House(tmp_path, "terminal.example", {A: [RELEASE, OPEN]})
    (tmp_path / "body.json").write_text('{"truck": "MH04AB1234"}')
    monkeypatch.chdir(tmp_path)
    return house


def _try(capsys, *args: str) -> tuple[int, list[str]]:
    code = main(["guests", "try", "guests.json", *args])
    said = capsys.readouterr()
    return code, (said.out + said.err).splitlines()


def test_show_says_what_the_gate_says(house, capsys):
    assert main(["guests", "show", "guests.json"]) == 0
    assert capsys.readouterr().out.splitlines() == house.gate.guests.summary()


@pytest.mark.parametrize(
    "operation, body, code, first",
    [
        (
            "POST /api/containers/MSKU4711001/release",
            True,
            0,
            "container.release: yes, once: RELEASE OF CONTAINER MSKU4711001",
        ),
        (
            "POST /api/containers/MSKU4719999/release",
            True,
            1,
            "container.release: no, 'MSKU4719999' may not stand for {container}",
        ),
        (
            "POST /api/containers/MSKU4711001/release",
            False,
            1,
            "container.release: no, parameters: 'truck' is a required property",
        ),
    ],
)
def test_an_order_before_a_guest_sends_it(house, capsys, operation, body, code, first):
    args = ["--company", A, "--operation", operation]
    said = _try(capsys, *args, *(["--body", "body.json"] if body else []))
    assert (said[0], said[1][0]) == (code, first)


@pytest.mark.parametrize("as_header", [False, True])
def test_why_a_permit_was_refused(house, capsys, as_header):
    path = "POST /api/containers/MSKU4711001/release"
    for name, differs in (
        ("MSKU4711001", "'MSKU4711001' is not 'container:MSKU4711001', whose address"),
        ("container:MSKU4711001", None),
    ):
        body = {"truck": "MH04AB1234"}
        permit = house.permit(A, "container.release", path, name, body)
        text = encode_permit_header(permit) + "\n" if as_header else json.dumps(permit)
        (house.folder / "permit").write_text(text)
        code, said = _try(capsys, "--permit", "permit")
        assert code == (1 if differs else 0)
        assert (differs or "yes, once") in said[0]


def test_an_entry_twice_and_an_agreement_that_ended(house, capsys):
    args = ("--company", A, "--operation", "POST /api/yard/open")
    assert _try(capsys, *args)[0] == 0
    house.file["guests"][A]["may"].append(OPEN)
    house.write()
    code, said = _try(capsys, *args)
    assert code == 1 and "not clear which entry counts" in said[-1]
    house.file["guests"][A]["may"].pop()
    house.file["guests"][A]["until"] = "2026-12-31T18:30:00Z"
    house.write()
    code, said = _try(capsys, *args)
    assert code == 1 and "ended at 2026-12-31 18:30 UTC" in said[-1]


@pytest.mark.parametrize(
    "args, says",
    [
        ([], "try needs --permit, or --company and --operation"),
        (["--company", "x.example", "--operation", "POST /"], "x.example is not in"),
        (["--permit", "nothing"], "cannot read it"),
        (["--permit", "body.json"], "unsupported spec"),
    ],
)
def test_what_it_cannot_answer(house, capsys, args, says):
    code, said = _try(capsys, *args)
    assert code == 2 and says in said[-1]
