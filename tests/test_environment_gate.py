"""demos/environment_gate: refusals happen at the receiver, per environment."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import demos.environment_gate.__main__ as demo
from demos.environment_gate.environments import command, environments

README = Path(demo.__file__).with_name("README.md")


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    with environments(tmp_path_factory.mktemp("environments")) as found:
        yield found


def test_the_demo_passes_and_states_its_limit(capsys):
    assert demo.main() == 0
    out = capsys.readouterr().out
    assert out.rstrip().endswith("PASS") and "FAIL" not in out
    assert out.count("admitted\n") == 2
    assert "production OK 14 receipts (1 admitted, 13 refused)" in out
    assert "NOT PROTECTED" in out and "no network isolation" in out


def test_every_refusal_reason_is_documented_and_exercised(made):
    # Two bundles a second apart made this fail now and then.
    assert made["staging"].issuer.bundle is made["production"].issuer.bundle
    results = demo.attacks(made["staging"], made["production"])
    assert [got for _, got, _ in results] == [want for *_, want in results]
    seen = {got[1] for _, got, _ in results if got[1]}
    assert seen == set(re.findall(r"RECEIVER_\w+", README.read_text()))


@pytest.mark.parametrize(
    "here, there", [("staging", "production"), ("production", "staging")]
)
def test_a_permit_opens_only_its_own_environment(made, here, there):
    intent = command(here, "restart", "search")
    permit = made[here].permit(intent)
    before = len(made[there].runner.ran)
    status, reason = made[there].forward(intent, permit)
    assert (status, reason) == (403, "RECEIVER_AUDIENCE_MISMATCH")
    assert len(made[there].runner.ran) == before
    # The refusal elsewhere did not use the permit up.
    assert made[here].forward(intent, permit) == demo.ADMITTED


def test_the_runner_is_open_to_anyone_who_can_reach_it(made):
    """The documented limit. If this ever fails, the demo gained isolation and
    the README must say how it was tested."""
    wipe = command("production", "wipe", "search")
    assert made["production"].around_the_gate(wipe) == 200
    assert "**No network isolation.**" in README.read_text()
