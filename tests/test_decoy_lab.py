"""The decoy lab end to end (ADR 0068): examples/decoy_lab.

Claims -> tests:
  - A scripted attacker that dumps the bank's stores, leaves alone the rows
    that look unusual, and uses the rest through an agent's tool that
    PrivateVault decides is refused at the first use of a planted value, with
    a reply that names no trap; every later action of that agent is refused;
    reading the key file is no event; the stolen payout key used directly
    reaches the simulator, which blocks nothing and records the destination
    account; the incidents name where the planted values came from; the
    bank's own reader and batch agents raise no alarm; nothing printed calls
    an account a mule; the seconds it prints are said to time the script,
    and no figure of them is given as PrivateVault's (review M1); the run
    leaves the environment as it found it
    -> test_the_lab_blocks_at_the_first_use_and_names_the_leak
  - One attempted payout through PrivateVault never executes: the payout API
    receives nothing, the agent is suspended before the refusal is returned
    and its next call refused, the sealed record's arguments digest is the
    payout call's, and both incident events verify; every step has its
    time, in order; the draft is for review, not a finding
    -> test_one_attempted_payout_never_executes
  - The suspension's time is taken once its write has returned: a slow
    write shows as slow, never earlier than it was (review L1)
    -> test_a_slow_suspension_write_shows_as_slow
  - The demo's measurement times allowed calls, refusals and suspensions
    -> test_the_payout_demo_measures_what_it_says
  - The demo's agent runtime sends to the payout API only a URL whose parsed
    host is the payout host, never a look-alike
    -> test_the_demo_runtime_sends_only_to_the_payout_host
  - Planted rows drawn the way the bank's real rows are cannot be filtered
    out: an attacker that ranks rows by how unusual they look does no better
    than chance, in either direction (planted rows that look too ordinary
    would give themselves away too), on 2,000 real and 100 planted rows; the
    same attacker picks out fakes drawn differently, so it is a real test
    (review H5, PR 298 review 4)
    -> test_planted_rows_cannot_be_filtered_out[*],
       test_the_lab_blocks_at_the_first_use_and_names_the_leak
"""

from __future__ import annotations

import importlib.util
import os
import random
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_dna.decoys import DecoyKey, DecoyRegistry
from tests.decoy_world import new_seed

ROOT = Path(__file__).resolve().parents[1]


def _lab():
    spec = importlib.util.spec_from_file_location(
        "decoy_lab", ROOT / "examples" / "decoy_lab" / "lab.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def test_the_lab_blocks_at_the_first_use_and_names_the_leak(tmp_path, monkeypatch):
    for name in ("PV_DECOYS_FILE", "PV_DECOY_KEY", "PV_DB_PATH", "PV_API_KEYS_FILE"):
        monkeypatch.delenv(name, raising=False)
    lines: list[str] = []
    result = _lab().run_lab(tmp_path, fast=True, say=lines.append)

    assert result.rows_stolen == 420 and result.decoys_stolen == 20
    assert result.planted_leads_stolen == 10
    assert result.filtered_decoys_kept >= 5  # filtering did not get rid of them
    # blend-in is measured where an AUC means something, not on ten rows
    assert set(result.blend_in_auc) == {"crm-leads", "loan-applications"}
    assert 0.03 < result.coin_flip_band < 0.04
    for store, measured in result.blend_in_auc.items():
        assert abs(measured - 0.5) <= result.coin_flip_band, (store, measured)
        assert result.badly_planted_auc[store] >= 0.9, store
    assert result.blocked_at_first_use
    assert result.block_latency_ms < 1000
    used = int(210 * 0.8)
    assert result.allowed_before_block + 1 + result.blocked_after == used
    assert result.incident_id and result.incident_id.startswith("inc-")
    assert result.leaked_stores == ["config-repo", "crm-leads"]
    assert result.payouts_attempted == 3 and result.destination_recorded
    assert result.expected_reads_passed == 1 and result.quiet_stops == 1
    assert not result.replies_named_the_trap
    assert "Not filed" in result.report and "991100223344" in result.report
    printed = "\n".join(lines).lower()
    assert "refused before it is sent and the agent suspended" in printed
    assert "outside privatevault: not blocked" in printed
    assert "reads payout_api_key from config-repo/payments/.env: no event" in printed
    assert "mule" not in printed and "mule" not in result.report.lower()
    assert "they time the script, not privatevault" in printed
    assert "after the dump began" not in printed
    assert "PV_DECOYS_FILE" not in os.environ


def _demo():
    spec = importlib.util.spec_from_file_location(
        "payout_demo", ROOT / "examples" / "decoy_lab" / "payout_demo.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_one_attempted_payout_never_executes(tmp_path, monkeypatch):
    for name in ("PV_DECOYS_FILE", "PV_DECOY_KEY", "PV_DB_PATH", "PV_API_KEYS_FILE"):
        monkeypatch.delenv(name, raising=False)
    module = _demo()
    demo = module.run_payout_demo(tmp_path)
    assert not demo.executed and demo.payout_api_requests == 0
    assert demo.refusal["decision"] == "block"
    assert demo.refusal["reason"] == "AGENT_SUSPENDED: ops-agent is suspended"
    assert demo.next_reply["reason"] == "AGENT_SUSPENDED: ops-agent is suspended"
    assert demo.digest_matches
    assert demo.signatures_verified == len(demo.events) == 2
    assert demo.chain_problems == []
    first, second = (module._epoch(e["occurred_at"]) for e in demo.events)
    assert (
        demo.sent_at
        <= demo.suspended_at
        <= first
        <= demo.sealed_at
        <= second
        <= demo.replied_at
    )
    assert (
        demo.draft["fields"]["status"] == "draft for review: not filed, not a finding"
    )
    lines: list[str] = []
    module.print_demo(demo, lines.append)
    printed = "\n".join(lines)
    assert "no event, PrivateVault does not see a file read" in printed
    assert "Payout API: 0 request(s), 0 payout(s)" in printed
    assert "including every call through pv wrap --server" in printed
    assert (
        "Not covered: pv wrap without --server, the HTTPS egress gateway and the "
        "connector middleware, which decide on their own machine" in printed
    )
    assert "mule" not in printed.lower() and "payment fraud" not in printed.lower()
    steps = lines[3 : lines.index("", 3)]  # after the heading, before the summary
    times = [" ".join(line.split()[:2]) for line in steps]
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}", t) for t in times)
    assert times == sorted(times) and len(times) == 10  # every step has its time


def test_a_slow_suspension_write_shows_as_slow(tmp_path, monkeypatch):
    for name in ("PV_DECOYS_FILE", "PV_DECOY_KEY", "PV_DB_PATH", "PV_API_KEYS_FILE"):
        monkeypatch.delenv(name, raising=False)
    from agent_dna.sqlite_store import SQLiteDecisionStore

    write = SQLiteDecisionStore.suspend

    def slow(self, *args, **kwargs):
        time.sleep(0.05)
        return write(self, *args, **kwargs)

    monkeypatch.setattr(SQLiteDecisionStore, "suspend", slow)
    demo = _demo().run_payout_demo(tmp_path)
    assert not demo.executed and demo.payout_api_requests == 0
    # timed after the write: at least the 50 ms it took, and before the reply
    assert 0.05 <= demo.suspended_at - demo.sent_at <= demo.replied_at - demo.sent_at


def test_the_demo_runtime_sends_only_to_the_payout_host():
    class Allow:  # PrivateVault, allowing everything
        def post(self, *_args, **_kwargs):
            return SimpleNamespace(json=lambda: {"decision": "allow"})

    sent: list[tuple[str, str]] = []

    class PayoutAPI:
        def request(self, method, path, **_kwargs):
            sent.append((method, path))

    runtime = _demo().AgentRuntime(Allow(), PayoutAPI(), "ops-agent", "key")
    for url in (
        "https://payouts.internal.lab.example/v1/payouts",
        "https://payouts.internal.lab@elsewhere.example/v1/payouts",
        "https://payouts.internal.lab:8443/v1/payouts",
        "http://payouts.internal.lab/v1/payouts",
        "https://elsewhere.example/https://payouts.internal.lab/v1/payouts",
    ):
        runtime.call({"method": "POST", "url": url})
    assert sent == [] and runtime.payout_api_requests == 0
    runtime.call(
        {"method": "POST", "url": "https://PAYOUTS.internal.lab/v1/payouts?x=1"}
    )
    assert sent == [("POST", "/v1/payouts?x=1")]


def test_the_payout_demo_measures_what_it_says(monkeypatch):
    for name in ("PV_DECOYS_FILE", "PV_DECOY_KEY", "PV_DB_PATH", "PV_API_KEYS_FILE"):
        monkeypatch.delenv(name, raising=False)
    lines: list[str] = []
    timings = _demo().measure(3, say=lines.append)
    assert {name: len(values) for name, values in timings.items()} == {
        "allowed": 3,
        "refused": 3,
        "suspended": 3,
    }
    pairs = zip(timings["suspended"], timings["refused"], strict=True)
    assert all(0 <= suspended <= refused for suspended, refused in pairs)
    assert "a network adds its round trip" in lines[-1]


@pytest.mark.parametrize("store", ["crm-leads", "loan-applications"])
def test_planted_rows_cannot_be_filtered_out(store):
    lab = _lab()
    for seed in (1, 2, 3):
        # Well planted: near 0.50 from either side. 2,000 real and 100 planted
        # rows put chance at about 0.03 either way; 0.08 is beyond any seed.
        for well, low, high in ((True, 0.42, 0.58), (False, 0.9, 1.0)):
            registry = DecoyRegistry(DecoyKey.from_ref(new_seed()))
            registry.add_store(store)
            rows, planted = lab.plant_store(
                registry, random.Random(seed), store, real=2000, planted=100, well=well
            )
            assert len(rows) == 2100 and len(planted) == 100
            scores = lab.filtering_attacker(rows)
            marks = [str(next(iter(r.values()))) in planted for r in rows]
            measured = lab.auc(scores, marks)
            assert low <= measured <= high, (store, seed, well, measured)
