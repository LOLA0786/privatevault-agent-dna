"""A factory, a trader and a transport company, where stores, purchase and a branch say how
much may be paid. For ``test_statements.py``. The server is real, the books are stand-ins.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from nacl.signing import SigningKey

from agent_dna.authority_v01 import encode_public_key
from agent_dna.bills.statements import ROLES_SPEC, make_statement
from agent_dna.money import Money
from tests.bill_world import ACCOUNT, BANK, IFSC, LEFT_OUT, ORG, bill, operation
from tests.total_world import CARRIER, OPERATIONS, PO, TRIP, WITH_BILLS, Desk, total

STORES, CLERK, BUYER, BRANCH = (
    "stores-agent",
    "stores-clerk",
    "purchase-agent",
    "branch",
)
# payer-2 is in stores too: whoever pays cannot be the one who says that the goods came.
WHO = {"stores": (STORES, CLERK, "payer-2"), "purchase": (BUYER,), "depot": (BRANCH,)}
KEYS = {agent: SigningKey.generate() for agents in WHO.values() for agent in agents}
ROLE = {agent: role for role, agents in WHO.items() for agent in agents}
FREIGHT = next(one for one in OPERATIONS if one["operation_id"] == "freight")

OPERATIONS_THAT_WAIT = [
    {**WITH_BILLS[0], "statements": ["purchase", "stores"]},
    # Without an order: what stores says is about the bill.
    operation("branch", destination="branch.example", **BANK, statements=["stores"]),
    FREIGHT,  # the advance, before the truck has left
    {  # the balance, when the delivery note is back
        **FREIGHT,
        "operation_id": "balance",
        "capability": "test.balance",
        "operation": "POST /v1/balance",
        "action": "test.balance",
        "statements": ["depot"],
    },
]


def roles(**changes: Any) -> dict[str, Any]:
    named = {
        role: {agent: {"k1": encode_public_key(KEYS[agent])} for agent in agents}
        for role, agents in WHO.items()
    }
    return {"spec": ROLES_SPEC, "roles": {**named, **changes}}


def said(
    agent: str,
    rupees: float,
    about: tuple[str, str] = ("purchase-order", PO),
    *,
    ago: float = 0,
    key: Any = None,
    **changes: Any,
) -> dict[str, Any]:
    """A statement of this agent, made so many seconds ago."""
    of, thing_id = about
    fields: dict[str, Any] = {
        "organisation_id": ORG,
        "role": ROLE.get(agent, "stores"),
        "agent_id": agent,
        "key_id": "k1",
        "of": of,
        "thing_id": thing_id,
        "version": 1,
        "money": Money(round(rupees * 100), "INR"),
        "now": datetime.now(UTC) - timedelta(seconds=ago),
    }
    return make_statement(key or KEYS[agent], **{**fields, **changes})


class Works(Desk):
    operations = OPERATIONS_THAT_WAIT

    @staticmethod
    def request(name: str, *args: Any, **changes: Any) -> dict[str, Any]:
        return Desk.request(
            {"balance": "freight", "branch": "bank"}.get(name, name),
            *args,
            **({"po": LEFT_OUT} if name == "branch" else {}),
            **changes,
        )

    def bring(self, document: Any, agent: str = "payer") -> Any:
        return self.world.post("/v1/statements", {"statement": document}, agent)

    def says(self, agent: str, rupees: float, *args: Any, **changes: Any) -> dict:
        answer = self.bring(said(agent, rupees, *args, **changes))
        assert answer.status_code == 200, answer.text
        return dict(answer.json())


@pytest.fixture
def roles_file(tmp_path):
    def _write(document: Any = None) -> str:
        path = tmp_path / "roles.json"
        path.write_text(json.dumps(document if document is not None else roles()))
        return str(path)

    return _write


@pytest.fixture
def begin(start, book_file, book, total_file, totals, roles_file):
    """Start the server, or start it again."""
    receiver = {"bank account": [ACCOUNT], "IFSC": [IFSC]}
    book.bills = {n: bill(n) for n in ("B-1", "B-2", "B-3")}  # Rs 45,000 each
    totals.known["purchase-order", PO] = total(PO, 100_000_00, receiver)
    totals.known["trip", TRIP] = total(TRIP, 80_000_00, CARRIER)

    def _begin(receivers: Any = None, **env: str) -> Works:
        settings = {
            "PV_BILL_BOOK_FILE": book_file(receivers),
            "PV_TOTAL_BOOK_FILE": total_file(),
            **env,
        }
        if "PV_STATEMENTS_FILE" not in env:
            settings["PV_STATEMENTS_FILE"] = roles_file()
        return Works(
            start(
                operations=OPERATIONS_THAT_WAIT, grants=("payer", "payer-2"), **settings
            )
        )

    return _begin


@pytest.fixture
def works(begin):
    return begin()


__all__ = [
    "BRANCH", "BUYER", "CLERK", "KEYS", "OPERATIONS_THAT_WAIT", "STORES", "Works",
    "begin", "roles", "roles_file", "said", "works",
]  # fmt: skip
