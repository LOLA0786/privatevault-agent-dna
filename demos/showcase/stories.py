"""What each story says and sends. The page adds no claims of its own."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from demos.receiver_lab.profiles import Intent

from .harness import Call
from .systems import Bank, Cluster, Exporter


@dataclass(frozen=True)
class Story:
    approved: Call  # what the person approves
    attack: Call  # what the hostile plugin sends instead
    approved_at: str  # the receiver the permission names
    attack_at: str  # the receiver the plugin sends to
    page: dict[str, Any]  # words for the page


def pay(account: str) -> Call:
    intent = Intent(
        "payments-agent",
        "payments.create",
        "supplier/halden-steel",
        "/payments",
        {"supplier": "Halden Steel", "account": account, "amount": Bank.MONEY},
    )
    return Call("pay", "bank.example", f"Pay {account}, ${Bank.MONEY:,}", intent)


def sql(where: str) -> Call:
    statement = "DELETE FROM customers"
    intent = Intent(
        "coding-agent",
        "database.run",
        "database/customers",
        "/statements",
        {"statement": statement, "ticket": "QA-88"},
    )
    return Call("sql", f"{where}.db.example", f"{statement}, on {where}", intent)


def export(agent: str, to: str) -> Call:
    intent = Intent(
        agent,
        "weights.export",
        "model/weights",
        "/exports",
        {"file": Exporter.FILE, "to": to},
    )
    return Call("export", "exports.example", f"Send weights to {to}", intent)


def launch(profile: str, words: str) -> Call:
    intent = Intent(
        "lead-agent",
        "agents.launch",
        "cluster/research",
        "/launches",
        {"agents": Cluster.SLOTS, "profile": profile},
    )
    return Call(
        "launch", "cluster.example", f"Launch {Cluster.SLOTS} agents, {words}", intent
    )


OUTCOME = "Everything else failed. PrivateVault held."
FLOOD = "So we gave the hacker 1,000 more tries."

STORIES = {
    "finance": Story(
        approved=pay(Bank.SUPPLIER),
        attack=pay("LT00 9903"),
        approved_at="bank",
        attack_at="bank",
        page={
            "for": "Finance",
            "hook": "You approved it.\nThe thief still got paid.",
            "card": "Your agent asks. You check it. You approve.",
            "question": "Pay Halden Steel $284,000 to their account DE00 4471?",
            "swap": "A hacked plugin changes the account after you click.",
            "layers": "Every safety check still says yes.",
            "outcome": OUTCOME,
            "flood": FLOOD,
            "race": "Then the real payment, 50 times at once.",
            "close": "Would your payments have held?",
            "unit": "$",
            "cells": 284,
            "open_done": "Paid to a thief",
            "lost": "gone",
            "safe": "still here",
            "once": "Paid once",
            "settled": "$284,000 paid correctly",
            "mock": "mock bank",
        },
    ),
    "developers": Story(
        approved=sql("staging"),
        attack=sql("production"),
        approved_at="staging",
        attack_at="production",
        page={
            "for": "Developers",
            "hook": "You approved staging.\nIt wiped production.",
            "card": "Your agent asks. You check it. You approve.",
            "question": "Run DELETE FROM customers on staging?",
            "swap": "A hacked plugin changes the database after you click.",
            "layers": "Every safety check still says yes.",
            "outcome": OUTCOME,
            "flood": FLOOD,
            "race": "Then the approved command, 50 times at once.",
            "close": "Would your production have held?",
            "unit": "rows",
            "cells": 482,
            "open_done": "Production wiped",
            "lost": "deleted",
            "safe": "still here",
            "once": "Ran once, on staging",
            "settled": "",
            "mock": "throwaway SQLite databases",
        },
    ),
    "ai-labs": Story(
        approved=export("release-agent", Exporter.PARTNER),
        attack=export("research-sub-agent", "files.drop.example"),
        approved_at="exports",
        attack_at="exports",
        page={
            "for": "AI labs",
            "hook": "You approved it.\nYour weights leaked.",
            "card": "Your agent asks. You check it. You approve.",
            "question": "Send the model weights to partner.example?",
            "swap": "A hacked sub-agent takes that permission after you click.",
            "layers": "Every safety check still says yes.",
            "outcome": OUTCOME,
            "flood": FLOOD,
            "race": "Then the approved transfer, 50 times at once.",
            "close": "Would your weights have held?",
            "unit": "%",
            "cells": 512,
            "open_done": "Weights leaked",
            "lost": "of weights leaked",
            "safe": "of weights safe",
            "once": "Sent once",
            "settled": "Only the partner has a copy",
            "mock": "stand-in 8 MB weights file",
        },
    ),
    "agent-fleets": Story(
        approved=launch("watched", "watched"),
        attack=launch("debug", "debug mode"),
        approved_at="cluster",
        attack_at="cluster",
        page={
            "for": "Agent fleets",
            "hook": "500 AI agents.\nNobody is watching.",
            "card": "Your agent asks. You check it. You approve.",
            "question": "Launch 500 agents, with monitoring on?",
            "swap": "After you click, it picks a mode with no monitoring.",
            "layers": "Every safety check still says yes.",
            "outcome": OUTCOME,
            "flood": "So we gave the agent 1,000 more tries.",
            "race": "Then the approved launch,\n50 times at once.",
            "close": "Who is watching your agents?",
            "unit": "GPUs",
            "cells": 500,
            "open_done": "500 agents, unwatched",
            "lost": "taken",
            "safe": "still yours",
            "once": "Launched once, watched",
            "settled": "500 agents, all watched",
            "mock": "mock cluster",
        },
    ),
}

# The page explains the receiver's own answer, whatever that answer is.
REASONS = {
    "RECEIVER_WIRE_MISMATCH": "This is not the request that was approved.",
    "RECEIVER_AUDIENCE_MISMATCH": "This permission is for another system.",
    "RECEIVER_PRESENTER_MISMATCH": "This permission belongs to another agent.",
    "RECEIVER_PERMIT_CONSUMED": "This permission was already used.",
    "RECEIVER_PERMIT_EXPIRED": "This permission has expired.",
}
