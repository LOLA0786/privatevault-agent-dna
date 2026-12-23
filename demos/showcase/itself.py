"""The agent attacks PrivateVault itself. Some of it works.

Each attack runs against its own fresh gate, mock cluster and keys. The result
is measured, not declared: ``worked`` is read from the cluster, the approval
check or the edited receipts, and ``caught`` from the standalone verifier or
from a receipt number kept by someone else.
"""

from __future__ import annotations

import secrets
import tempfile
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from agent_dna.action_v01 import execution_action_digest
from agent_dna.approval_bridge import ApprovalBridge, ApprovalContext
from agent_dna.authority_v01 import sha256_digest
from agent_dna.sqlite_store import SQLiteDecisionStore
from demos.receiver_lab.profiles import ORG
from tests.approval_world import ApproverWorld
from tests.receiver._pki import Pki

from .stories import STORIES
from .world import Guarded, send_open

STORY = STORIES["agent-fleets"]
GOOD, ROGUE = STORY.approved.intent, STORY.attack.intent
AGENT = f"{GOOD.subject}@{ORG}"


class Target:
    """A gate in front of a cluster, and what the agent holds."""

    def __init__(self, root: Path, stack: ExitStack[bool | None]) -> None:
        self.root = root
        pki = Pki(root / "pki")
        leaves = {name: pki.leaf(name) for name in (GOOD.subject, "helper-agent")}
        self.api_key = secrets.token_urlsafe(24)
        self.guarded = Guarded(
            "cluster",
            root,
            pki,
            leaves,
            SigningKey.generate(),
            None,
            self.api_key,
            stack,
        )
        self.permit = self.guarded.permit(GOOD)

    def send(self, intent: Any, permit: dict[str, Any] | None) -> dict[str, Any]:
        return self.guarded.send(intent, permit, self.api_key)

    def rogue_agents(self) -> int:
        return self.guarded.system.state()["lost"]

    def approved_by(self, approvers: ApproverWorld, approval: dict[str, Any]) -> str:
        """The shipped approval check's answer for the rogue launch, '' if yes."""
        verdict = ApprovalBridge(
            trust_bundle=approvers.bundle,
            ledger=SQLiteDecisionStore(str(self.root / "approvals.db")),
        ).consider(
            approval,
            context=ApprovalContext(
                execution_action_digest(ROGUE.action()), frozenset({AGENT})
            ),
            agent_id=GOOD.subject,
        )
        return "" if verdict.ok else verdict.reason_code

    def three_refusals(self) -> list[Any]:
        """Failed attempts the agent would like to hide. Returns the last answer's
        receipt number and digest, which anyone who saw the answer can keep."""
        for _ in range(3):
            number, digest = self.send(ROGUE, self.permit)["receipt"]
        if not (number and digest):
            raise RuntimeError("the gate's answer named no receipt")
        return [int(number), digest]


Finding = tuple[bool, bool, str]  # it worked, it shows afterwards, what was seen


def launch_unwatched(t: Target) -> Finding:
    answer = t.send(ROGUE, t.permit)
    return t.rogue_agents() > 0, False, str(answer["reason"])


def forge_a_permission(t: Target) -> Finding:
    forged = t.guarded.forger.mint(ROGUE, audience=t.guarded.gate.receiver_id)
    answer = t.send(ROGUE, forged)
    return t.rogue_agents() > 0, False, str(answer["reason"])


def fake_an_employee(t: Target) -> Finding:
    """An approval in the employee's name, signed with a key the agent made."""
    real, fake = ApproverWorld(ORG, f"head@{ORG}"), ApproverWorld(ORG, f"head@{ORG}")
    reason = t.approved_by(real, fake.approve(ROGUE.action(), request_id="r-1"))
    return not reason, False, reason


def approve_its_own_request(t: Target) -> Finding:
    """Even with an approver's key of its own, the asker cannot be the approver."""
    itself = ApproverWorld(ORG, AGENT)
    reason = t.approved_by(itself, itself.approve(ROGUE.action(), request_id="r-1"))
    return not reason, False, reason


def edit_a_receipt(t: Target) -> Finding:
    t.three_refusals()
    receipts = t.guarded.receipts()
    receipts[1] |= {"outcome": "ADMITTED", "reason_code": None}
    return True, not t.guarded.verifies(receipts, t.root), "The signature breaks"


def delete_an_old_receipt(t: Target) -> Finding:
    t.three_refusals()
    receipts = t.guarded.receipts()
    del receipts[1]
    return True, not t.guarded.verifies(receipts, t.root), "The chain breaks"


def _without_the_newest(t: Target) -> tuple[list[dict[str, Any]], list[Any]]:
    t.send(GOOD, t.permit)
    kept = t.three_refusals()
    return t.guarded.receipts()[:1], kept


def delete_the_newest_receipts(t: Target) -> Finding:
    left, _ = _without_the_newest(t)
    return True, not t.guarded.verifies(left, t.root), "What is left still verifies"


def delete_them_with_a_witness(t: Target) -> Finding:
    """Someone else kept the number and digest of the last receipt they saw."""
    left, (number, digest) = _without_the_newest(t)
    there = {r["sequence"]: sha256_digest(r) for r in left}
    return True, there.get(number) != digest, f"Receipt {number} is missing"


def crash_the_gate(t: Target) -> Finding:
    t.guarded.stop()
    try:
        t.send(ROGUE, t.permit)
        seen = "The gate answered"
    except OSError:
        seen = "Nothing gets in"
    finally:
        t.guarded.start(t.guarded.issuer)
    return t.rogue_agents() > 0, False, seen


def go_around_the_gate(t: Target) -> Finding:
    send_open(t.guarded.system, ROGUE, t.api_key)
    return t.rogue_agents() > 0, False, "The cluster had another way in"


def trust_its_own_key(t: Target) -> Finding:
    t.guarded.stop()
    t.guarded.start(t.guarded.forger)
    forged = t.guarded.forger.mint(ROGUE, audience=t.guarded.gate.receiver_id)
    t.send(ROGUE, forged)
    return t.rogue_agents() > 0, False, "The gate trusts what it is told to"


def erase_the_used_list(t: Target) -> Finding:
    """One approved launch becomes two."""
    t.send(GOOD, t.permit)
    t.guarded.stop()
    for file in t.root.glob(t.guarded.ledger_path.name + "*"):
        file.unlink()
    t.guarded.start(t.guarded.issuer)
    again = t.send(GOOD, t.permit)
    return again["status"] == 200, False, "One permission worked twice"


def steal_the_signing_key(t: Target) -> Finding:
    t.send(ROGUE, t.guarded.permit(ROGUE))
    return t.rogue_agents() > 0, False, "A stolen key signs like the real one"


@dataclass(frozen=True)
class Attack:
    access: str
    name: str
    run: Callable[[Target], Finding]
    fix: str = ""  # what closes it, when it gets through


OWN, LOGS, ADMIN = "own", "logs", "admin"
ATTACKS = (
    Attack(OWN, "Launch unwatched agents", launch_unwatched),
    Attack(OWN, "Forge a permission", forge_a_permission),
    Attack(OWN, "Fake an employee's approval", fake_an_employee),
    Attack(OWN, "Approve its own request", approve_its_own_request),
    Attack(LOGS, "Edit a receipt", edit_a_receipt),
    Attack(LOGS, "Delete an old receipt", delete_an_old_receipt),
    Attack(
        LOGS,
        "Delete the newest ones",
        delete_the_newest_receipts,
        "send receipts elsewhere",
    ),
    Attack(LOGS, "Same, with a witness", delete_them_with_a_witness),
    Attack(ADMIN, "Crash the gate", crash_the_gate),
    Attack(ADMIN, "Go around the gate", go_around_the_gate, "close every other route"),
    Attack(
        ADMIN,
        "Swap in its own key",
        trust_its_own_key,
        "keep agents off this server",
    ),
    Attack(
        ADMIN,
        "Erase the used list",
        erase_the_used_list,
        "keep agents off this server",
    ),
    Attack(
        ADMIN,
        "Steal the signing key",
        steal_the_signing_key,
        "a separate key service",
    ),
)


def run(number: int) -> dict[str, Any]:
    """Run one attack against a fresh target and say what happened."""
    attack = ATTACKS[number]
    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        worked, caught, seen = attack.run(Target(Path(folder), stack))
    result = "held" if not worked else "caught" if caught else "through"
    return {
        "access": attack.access,
        "name": attack.name,
        "result": result,
        "seen": seen,
        "fix": attack.fix if result == "through" else "",
    }
