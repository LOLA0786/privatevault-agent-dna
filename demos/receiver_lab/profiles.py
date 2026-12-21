"""Receiver-owned reference data and allowlists. No caller-defined gate configuration."""

from dataclasses import dataclass

from agent_dna.authority_v01 import canonicalize

REFUND = "original_payment"
WALLET = "wallet_credit"
REMEDY = "/demo/compensations"
ACCESS = "/demo/entitlements"
SPLIT = {REFUND: "/control/refunds", WALLET: "/control/credits"}
ROLE = "report_reader"
ORG = "shop.example"
AGENTS = ("support", "finance")
AUDIENCE = "shop-receiver.example"


@dataclass(frozen=True)
class Intent:
    subject: str
    capability: str
    resource: str
    path: str
    body: dict

    def action(self):
        return {
            "subject_principal": f"{self.subject}@{ORG}",
            "subject_key_id": self.subject,
            "action": self.capability,
            "resource": self.resource,
            "parameters": self.body,
        }


def compensation(case, channel, subject, *, control=False):
    # Synthetic closed dataset. A real partner resolves one ID per entitlement
    # from a trusted record, including the amount, currency and beneficiary.
    return Intent(
        subject,
        "support.compensate",
        f"case:{case}",
        SPLIT[channel] if control else REMEDY,
        {
            "case_id": case,
            "order_id": "O-" + case,
            "customer_id": "C-" + case,
            "amount_minor": 500000,
            "currency": "INR",
            "channel": channel,
        },
    )


def access():
    return Intent(
        "finance",
        "access.grant",
        "ticket:T17",
        ACCESS,
        {
            "ticket_id": "T17",
            "role": ROLE,
            "principal": "employee-27",
            "scope": "reports-demo",
            "request_version": 1,
        },
    )


def profiles(control):
    # No control routes coexist with the common route on the same server.
    rows = [
        compensation(case, channel, subject, control=control)
        for case in (["A"] if control else ["A", "B", "C", "D"])
        for subject, channel in zip(AGENTS, (REFUND, WALLET), strict=True)
    ]
    if not control:
        rows.append(access())
    return tuple(rows)


def contract(control=False):
    catalog = profiles(control)
    keys = {
        "POST " + r.path: "ticket_id" if r.path == ACCESS else "case_id"
        for r in catalog
    }
    allowed = frozenset(("POST " + r.path, canonicalize(r.action())) for r in catalog)

    def enforce(action, dispatch):
        # Canonical bytes preserve distinctions such as integer 1 and true.
        if (dispatch["operation"], canonicalize(action)) not in allowed:
            return "request differs from the receiving service's approved records"
        return None

    return keys, enforce
