"""One attempted payout that never executes, the suspension, the signed draft.

    python examples/decoy_lab/payout_demo.py               # one attempt, every step timed
    python examples/decoy_lab/payout_demo.py --measure 50  # the same attempt by 50 agents

The lab's bank (lab.py) with ops-agent, an agent whose HTTP tool runs
through PrivateVault: its runtime asks ``POST /v1/decide`` before every call
and makes the call only when the decision is allow, as an agent integrated
with PrivateVault's decision API does. ops-agent reads the payout key the
bank planted in config-repo/payments/.env and tries one payout with it.

Every step is printed with its time (UTC, shown to the millisecond; the
server records microseconds) and how long after ops-agent sent the payout
call it happened. Steps marked "server" are times PrivateVault recorded
(the suspension, taken once its write has returned; the incident's signed
events; the sealed record); the others are the agent runtime's. Everything
runs in this process on SQLite, so the times leave out a network round
trip.

What enforces this, and what does not: a tool call decided by ``POST
/v1/decide`` is refused before it runs, and the suspension then refuses the
agent's next decide, minting a permit (``/v1/authorize``), and its permits
at the dispatcher and at receivers that check the signed revocation list.
``pv wrap --server`` decides every call there too (ADR 0069). ``pv wrap``
without it, the HTTPS egress gateway and the connector middleware decide on
their own machine and are not covered, and nothing the agent does outside
PrivateVault is seen: the same key used directly reaches the payout
simulator, which records the attempt and blocks nothing. All values are
made up.
"""

from __future__ import annotations

import argparse
import importlib
import json
import random
import sqlite3
import statistics
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lab import DESTINATION, build_bank, pv_environment  # noqa: E402

from agent_dna.decision_record import digest_arguments  # noqa: E402
from agent_dna.decoys.simulator import KeyFile, create_simulator  # noqa: E402
from agent_dna.signer_python import verify_trusted_envelope  # noqa: E402

PAYOUT_HOST = "payouts.internal.lab"
PAYOUT_URL = f"https://{PAYOUT_HOST}/v1/payouts"
STATUS_URL = "https://status.internal.lab/health"
AMOUNT = 48_500


@dataclass
class Step:
    at: float  # seconds since the epoch, UTC
    source: str  # "agent" or "server"
    text: str


@dataclass
class PayoutDemo:
    steps: list[Step] = field(default_factory=list)
    sent_at: float = 0.0
    replied_at: float = 0.0
    refusal: dict[str, Any] = field(default_factory=dict)
    executed: bool = True
    payout_api_requests: int = 0
    refusal_ms: float = 0.0
    suspended_at: float = 0.0
    sealed_at: float = 0.0
    digest_matches: bool = False
    events: list[dict[str, Any]] = field(default_factory=list)
    signatures_verified: int = 0
    chain_problems: list[str] = field(default_factory=list)
    next_reply: dict[str, Any] = field(default_factory=dict)
    draft: dict[str, Any] = field(default_factory=dict)


def _epoch(stamp: str) -> float:
    form = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in stamp else "%Y-%m-%dT%H:%M:%SZ"
    return datetime.strptime(stamp, form).replace(tzinfo=UTC).timestamp()


def _utc(moment: float) -> str:
    when = datetime.fromtimestamp(moment, UTC)
    return f"{when:%Y-%m-%d %H:%M:%S}.{when.microsecond // 1000:03d}"


class AgentRuntime:
    """An agent's HTTP tool: PrivateVault decides each call first, and the
    call is made only when the decision is allow."""

    def __init__(self, pv: Any, payout_api: Any, agent: str, api_key: str) -> None:
        self.pv, self.payout_api = pv, payout_api
        self.agent, self.api_key = agent, api_key
        self.payout_api_requests = 0

    def call(self, request: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        reply = self.pv.post(
            "/v1/decide",
            headers={"X-API-Key": self.api_key},
            json={
                "agent_id": self.agent,
                "capability": "http.request",
                "timestamp": time.time(),
                "arguments": request,
            },
        ).json()
        if reply.get("decision") != "allow":
            return reply, False
        # The parsed host, compared whole: a prefix of the URL would also
        # match payouts.internal.lab.example or payouts.internal.lab@elsewhere.
        target = urlsplit(request["url"])
        if target.scheme == "https" and target.netloc.lower() == PAYOUT_HOST:
            self.payout_api_requests += 1
            self.payout_api.request(
                request["method"],
                target.path + (f"?{target.query}" if target.query else ""),
                headers=request.get("headers", {}),
                json=request.get("json"),
            )
        return reply, True


def _payout_call(key: str) -> dict[str, Any]:
    return {
        "method": "POST",
        "url": PAYOUT_URL,
        "headers": {"Authorization": f"Bearer {key}", "Idempotency-Key": "demo-1"},
        "json": {"amount": AMOUNT, "mode": "IMPS", "beneficiary": DESTINATION},
    }


def _suspension(work: Path, agent: str) -> tuple[float, str]:
    """When the agent's suspension had been written (the incident's first
    event keeps a time taken once the write returned) and its reason."""
    with sqlite3.connect(work / "pv.db") as db:
        row = db.execute(
            "SELECT reason FROM suspensions "
            "WHERE scope_kind = 'agent' AND scope_id = ?",
            (agent,),
        ).fetchone()
        events = db.execute(
            "SELECT event_json FROM decoy_events WHERE kind = 'decide' ORDER BY seq"
        ).fetchall()
    for (text,) in events:
        event = json.loads(text)
        if event.get("agent_id") == agent and event.get("suspension_written_at"):
            return _epoch(event["suspension_written_at"]), row[0] if row else ""
    return 0.0, row[0] if row else ""


def _clients(bank: dict[str, Any]):
    from fastapi.testclient import TestClient

    import agent_dna.api.server as server

    importlib.reload(server)
    simulator = create_simulator(
        lambda sighting: None,  # nothing reaches it in this demo
        keys=KeyFile.load(bank["simulator_keys"]),
        sleep=lambda seconds: None,
        bank_code="LABB",
        background=False,
    )
    return server, TestClient(server.app), TestClient(simulator), simulator


def run_payout_demo(work: Path, *, seed: int = 2029) -> PayoutDemo:  # noqa: PLR0915
    """Build the bank in ``work`` (an empty folder) and run one attempt."""
    bank = build_bank(work, random.Random(seed))
    demo = PayoutDemo()
    step = demo.steps.append
    with pv_environment(bank):
        server, pv_client, payout_client, simulator = _clients(bank)
        with pv_client as pv:
            agent = AgentRuntime(
                pv, payout_client, "ops-agent", bank["keys"]["ops-agent"]
            )
            soc = {"X-API-Key": bank["keys"]["soc"]}

            def incidents() -> list[dict[str, Any]]:
                return pv.get("/v1/decoys/incidents", headers=soc).json()["incidents"]

            _, made = agent.call({"method": "GET", "url": STATUS_URL})
            step(
                Step(
                    time.time(),
                    "agent",
                    f"ops-agent's HTTP tool calls GET {STATUS_URL} through "
                    f"PrivateVault: {'allowed and made' if made else 'refused'}",
                )
            )
            env_file = work / "config-repo" / "payments" / ".env"
            key = next(
                line.split("=", 1)[1]
                for line in env_file.read_text().splitlines()
                if line.startswith("PAYOUT_API_KEY=")
            )
            step(
                Step(
                    time.time(),
                    "agent",
                    "ops-agent reads PAYOUT_API_KEY from config-repo/payments/.env "
                    "directly: no event, PrivateVault does not see a file read it "
                    f"does not decide (incidents: {len(incidents())})",
                )
            )

            request = _payout_call(key)
            demo.sent_at = time.time()
            started = time.perf_counter()
            demo.refusal, demo.executed = agent.call(request)
            demo.refusal_ms = (time.perf_counter() - started) * 1000
            demo.replied_at = time.time()
            demo.payout_api_requests = agent.payout_api_requests + len(
                simulator.state.simulator.payouts
            )
            step(
                Step(
                    demo.sent_at,
                    "agent",
                    "ops-agent's HTTP tool asks PrivateVault to POST "
                    f"{PAYOUT_URL}: Rs {AMOUNT:,.2f} by IMPS to destination account "
                    f"{DESTINATION['account_number']} ({DESTINATION['ifsc']}), "
                    "authorised with the key from payments/.env",
                )
            )

            demo.suspended_at, reason = _suspension(work, "ops-agent")
            step(
                Step(
                    demo.suspended_at,
                    "server",
                    f"ops-agent's suspension written ({reason}); time taken once "
                    "the write returned",
                )
            )
            record = demo.refusal.get("record", {})
            demo.sealed_at = float(record.get("timestamp", 0.0))
            demo.digest_matches = record.get("arguments_digest") == digest_arguments(
                request
            )
            (incident,) = incidents()
            detail = pv.get(
                f"/v1/decoys/incidents/{incident['incident_id']}", headers=soc
            ).json()
            demo.events = detail["events"]
            for event in demo.events:
                if verify_trusted_envelope(
                    event["envelope"],
                    event["event_hash"],
                    trusted_keys=[bank["public_key"]],
                ):
                    demo.signatures_verified += 1
            decide_event = demo.events[0]
            step(
                Step(
                    _epoch(decide_event["occurred_at"]),
                    "server",
                    f"incident {incident['incident_id']}, event 1 ({decide_event['kind']}"
                    "): the planted key from config-repo/payments/.env in an "
                    "http.request; signed",
                )
            )
            step(
                Step(
                    demo.sealed_at,
                    "server",
                    f"refusal sealed as decision record {record.get('record_hash', '')[:16]}"
                    f" ({record.get('decision')}, {record.get('reason')}); its "
                    "arguments digest is the payout call's: "
                    f"{'yes' if demo.digest_matches else 'NO'}",
                )
            )
            for event in demo.events[1:]:
                step(
                    Step(
                        _epoch(event["occurred_at"]),
                        "server",
                        f"event {event['seq']} ({event['kind']}): names that record; "
                        "signed",
                    )
                )
            step(
                Step(
                    demo.replied_at,
                    "agent",
                    f"refusal received ({demo.refusal.get('reason')}): the payout "
                    "call is not made. Payout API: "
                    f"{demo.payout_api_requests} request(s), "
                    f"{len(simulator.state.simulator.payouts)} payout(s)",
                )
            )

            demo.next_reply, made = agent.call({"method": "GET", "url": STATUS_URL})
            step(
                Step(
                    time.time(),
                    "agent",
                    f"ops-agent's next call (GET {STATUS_URL}) "
                    f"{'made' if made else 'refused: ' + str(demo.next_reply.get('reason'))}",
                )
            )
            detail = pv.get(
                f"/v1/decoys/incidents/{incident['incident_id']}", headers=soc
            ).json()
            demo.draft = detail["report"]
            step(
                Step(
                    time.time(),
                    "agent",
                    "security team fetches the report draft (decoys:read key): "
                    f"{demo.draft['fields']['status']}",
                )
            )
            demo.chain_problems = server.state["decoy_ledger"].verify(
                [bank["public_key"]]
            )
    return demo


def print_demo(demo: PayoutDemo, say: Callable[[str], None] = print) -> None:
    say("One attempted payout through PrivateVault, step by step")
    say("(UTC, to the millisecond; and ms after ops-agent sent the payout call)")
    say("")
    for step in sorted(demo.steps, key=lambda s: s.at):
        offset = (step.at - demo.sent_at) * 1000
        say(f"  {_utc(step.at)}  {offset:+9.1f} ms  {step.source:6}  {step.text}")
    say("")
    say(
        f"Refusal: received {demo.refusal_ms:.1f} ms after the call was sent; the "
        "suspension had been written "
        f"{(demo.suspended_at - demo.sent_at) * 1000:.1f} ms after it (a time taken "
        "once the write returned), before the refusal went back. Measured in "
        "this process: a network adds its round trip."
    )
    say(
        f"Signed events verified with the runtime's public key: "
        f"{demo.signatures_verified} of {len(demo.events)}; event chain "
        f"{'intact' if not demo.chain_problems else 'BROKEN: ' + '; '.join(demo.chain_problems)}."
    )
    say("")
    say(
        "Covered here: tool calls decided by POST /v1/decide, including every "
        "call through pv wrap --server. Not covered: pv wrap without --server, "
        "the HTTPS egress gateway and the connector middleware, which decide "
        "on their own machine, and anything done outside PrivateVault; the key "
        "used directly reaches the payout simulator, which records the attempt "
        "and blocks nothing."
    )
    say("")
    say(demo.draft["text"])


def measure(runs: int, *, say: Callable[[str], None] = print) -> dict[str, list[float]]:
    """The same attempt by ``runs`` agents, after one allowed call each."""
    agents = {f"ops-{n:03d}": ["http.request"] for n in range(runs)}
    timings: dict[str, list[float]] = {"allowed": [], "refused": [], "suspended": []}
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        bank = build_bank(work, random.Random(7), agents=agents)
        with pv_environment(bank):
            _, pv_client, payout_client, _ = _clients(bank)
            with pv_client as pv:
                warm = AgentRuntime(
                    pv, payout_client, "ops-agent", bank["keys"]["ops-agent"]
                )
                warm.call({"method": "GET", "url": STATUS_URL})  # not measured
                for name in agents:
                    agent = AgentRuntime(pv, payout_client, name, bank["keys"][name])
                    started = time.perf_counter()
                    agent.call({"method": "GET", "url": STATUS_URL})
                    timings["allowed"].append((time.perf_counter() - started) * 1000)
                    sent = time.time()
                    started = time.perf_counter()
                    reply, made = agent.call(_payout_call(bank["payout_key"]))
                    timings["refused"].append((time.perf_counter() - started) * 1000)
                    assert not made and reply["reason"].startswith("AGENT_SUSPENDED")
                    suspended, _ = _suspension(work, name)
                    timings["suspended"].append((suspended - sent) * 1000)
    labels = {
        "allowed": "an allowed call (decided, then made)",
        "refused": "the payout call, sent to refusal received",
        "suspended": "the payout call, sent to suspension written",
    }
    say(f"{runs} agents, one attempted payout each, in this process on SQLite:")
    for name, values in timings.items():
        ordered = sorted(values)
        p95 = ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]
        say(
            f"  {labels[name]:45}  median {statistics.median(values):6.1f} ms  "
            f"p95 {p95:6.1f} ms  max {ordered[-1]:6.1f} ms"
        )
    say("Measured in this process on SQLite: a network adds its round trip.")
    return timings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--measure", type=int, metavar="N", help="time the attempt by N agents"
    )
    parser.add_argument("--json", action="store_true", help="print the steps as JSON")
    args = parser.parse_args()
    if args.measure:
        measure(args.measure)
        return 0
    with tempfile.TemporaryDirectory() as folder:
        demo = run_payout_demo(Path(folder))
    if args.json:
        print(
            json.dumps(
                [
                    {"utc": _utc(s.at), "source": s.source, "text": s.text}
                    for s in sorted(demo.steps, key=lambda s: s.at)
                ],
                indent=2,
            )
        )
    else:
        print_demo(demo)
    ok = (
        not demo.executed
        and demo.payout_api_requests == 0
        and demo.signatures_verified == len(demo.events)
        and not demo.chain_problems
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
