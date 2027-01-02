"""A gate whose guests are other companies, in one process. Each company has keys of its own,
and ``send`` is an order of its agent with a permit that its server could have signed: also one
that it never should have."""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any

from nacl.signing import SigningKey

from agent_dna.receiver.gate import ReceiverDecision, ReceiverGate
from agent_dna.receiver.guests import GUESTS_SPEC, load_guests
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from tests.receiver._world import (
    DESTINATION,
    NOW,
    RECEIVER,
    mint,
    trust_bundle_for,
    wire_for,
)

UNTIL = "2099-06-30T18:30:00Z"
Order = dict[str, Any]


def may(
    action: str,
    operation: str,
    resource: str,
    *,
    where: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    once: str | bool = False,
    headers: list[str] | None = None,
) -> Order:
    """One entry of the file. ``body``: what each field may be."""
    entry: Order = {
        "action": action,
        "operation": operation,
        "resource": resource,
        "parameters_schema": {
            "type": "object",
            "properties": body or {},
            "required": sorted(body or {}),
            "additionalProperties": False,
        },
        "once": once,
    }
    for name, said in (("where", where), ("headers", headers)):
        if said is not None:
            entry[name] = said
    return entry


class House:
    def __init__(self, folder: Path, name: str, guests: dict[str, list[Order]]) -> None:
        self.folder, self.name = folder, name
        self.keys = {company: SigningKey.generate() for company in guests}
        self.receipt_key = SigningKey.generate()
        self.file: dict[str, Any] = {
            "spec": GUESTS_SPEC,
            "house": name,
            "guests": {
                company: {
                    "trust_bundle": f"{company}.json",
                    "until": UNTIL,
                    "may": deepcopy(orders),
                }
                for company, orders in guests.items()
            },
        }
        self.ledger_path = folder / "gate.db"
        self.open()

    def bundle(self, company: str) -> dict[str, Any]:
        return trust_bundle_for(self.keys[company], org=company)

    def write(self) -> Path:
        for company in self.keys:
            bundle = json.dumps(self.bundle(company))
            (self.folder / f"{company}.json").write_text(bundle)
        path = self.folder / "guests.json"
        path.write_text(json.dumps(self.file))
        return path

    def open(self, ledger: Any = None, **settings: Any) -> ReceiverGate:
        """Also what a restart does: the same ledger, and the file as it is now."""
        self.gate = ReceiverGate(
            receiver_id=RECEIVER,
            destinations=frozenset({DESTINATION}),
            trust_bundle=None,
            guests=load_guests(self.write()),
            ledger=ReceiverLedger(ledger or self.ledger_path, several_companies=True),
            receipt_signing_key=self.receipt_key,
            receipt_key_id="house-gate-1",
            **settings,
        )
        return self.gate

    def permit(
        self,
        company: str,
        does: str,
        operation: str,
        resource: str,
        body: dict[str, Any] | None = None,
        **other: Any,
    ) -> dict[str, Any]:
        return mint(
            self.keys[company],
            self.bundle(company),
            organisation_id=company,
            does=does,
            operation=operation,
            resource=resource,
            parameters=body or {},
            **other,
        )

    def bring(self, permit: dict[str, Any], at: datetime = NOW) -> ReceiverDecision:
        method, _, path = permit["dispatch"]["operation"].partition(" ")
        return self.gate.check(
            method=method,
            path=path,
            headers={PERMIT_HEADER: encode_permit_header(permit)},
            body=wire_for(permit["action"]["parameters"]),
            received_at=at,
        )

    def send(self, *order: Any, **other: Any) -> ReceiverDecision:
        return self.bring(self.permit(*order, **other))
