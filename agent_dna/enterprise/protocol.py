"""Strict wire documents. All amounts are integer minor units, times UTC epoch seconds."""

from __future__ import annotations

import base64
import hashlib
from typing import Annotated, Any, Literal

from nacl.exceptions import BadSignatureError
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent_dna.authority_v01 import canonicalize, verify_document_signature

Name = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:@-]{0,127}$")]
Hash = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Positive = Annotated[int, Field(gt=0, le=9007199254740991)]
Names = Annotated[list[Name], Field(min_length=1, max_length=64)]
Doc = dict[str, Any]


class Document(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Bounds(Document):
    scope: Names
    destinations: Names
    budget: Positive
    expires: Positive
    depth: Annotated[int, Field(ge=0, le=8)]


class Identity(Document):
    organisation: Name
    principal: Name
    role: Literal["agent", "organisation", "approver", "revoker", "executor"]
    public_key: str
    status: Literal["ACTIVE", "ROTATING", "DEACTIVATED", "REVOKED"]
    valid_from: Positive
    valid_until: Positive


def public_bytes(key: str) -> bytes:
    raw = base64.b64decode(key, validate=True)
    if len(raw) != 32 or base64.b64encode(raw).decode() != key:
        raise ValueError("invalid public key")
    return raw


class Policy(Document):
    spec: Literal["pv-enterprise-policy/1"]
    receiver: Name
    account: Name
    currency: Annotated[str, Field(pattern="^[A-Z]{3}$")]
    organisations: Annotated[list[Name], Field(min_length=2, max_length=16)]
    root: Name
    bounds: Bounds
    registry: dict[Name, Identity]
    log_key: str

    @model_validator(mode="after")
    def valid_pins(self) -> Policy:
        # Globally unique principals. Only an overlapping key of the same
        # organisation and role may reuse a principal.
        orgs = set(self.organisations)
        if len(orgs) != len(self.organisations):
            raise ValueError("duplicate organisation")
        keys = {public_bytes(self.log_key)}
        subjects: dict[str, tuple[str, str]] = {}
        for identity in self.registry.values():
            raw = public_bytes(identity.public_key)
            pair = identity.organisation, identity.role
            if (
                identity.organisation not in orgs
                or raw in keys
                or identity.valid_until <= identity.valid_from
                or subjects.setdefault(identity.principal, pair) != pair
            ):
                raise ValueError("ambiguous or invalid registry entry")
            keys.add(raw)
        if self.root not in subjects or subjects[self.root][1] != "agent":
            raise ValueError("unregistered root")
        return self


class Signed(Document):
    domain: Hash
    issued: Positive
    key_id: Name
    signature: str


class Link(Signed):
    spec: Literal["pv-enterprise-delegation/1"]
    link_id: Name
    parent: Hash
    child: Name
    bounds: Bounds


class Action(Document):
    spec: Literal["pv-enterprise-action/1"]
    domain: Hash
    receiver: Name
    permit_id: Name
    subject: Name
    chain_tip: Hash
    operation: Name
    destination: Name
    amount: Positive
    currency: Annotated[str, Field(pattern="^[A-Z]{3}$")]
    issued: Positive
    expires: Positive


class Vote(Signed):
    spec: Literal["pv-enterprise-allow/1"]
    organisation: Name
    decision: Literal["ALLOW", "DENY", "HOLD"]
    action_digest: Hash
    expires: Positive
    approver: Name
    approval_digest: Hash


class Approval(Signed):
    spec: Literal["pv-enterprise-approval/1"]
    organisation: Name
    approver: Name
    decision: Literal["ALLOW"]
    action_digest: Hash
    expires: Positive


class Presentation(Signed):
    spec: Literal["pv-enterprise-present/1"]
    action_digest: Hash


class Permit(Document):
    action: Action
    links: Annotated[list[Link], Field(max_length=8)]
    approvals: Annotated[list[Approval], Field(max_length=16)]
    endorsements: Annotated[list[Vote], Field(max_length=16)]
    presenter: Presentation


class Revocations(Signed):
    spec: Literal["pv-enterprise-revocations/1"]
    organisation: Name
    sequence: Positive
    expires: Positive
    suspended: bool
    agents: list[Name]
    delegations: list[Name]
    keys: list[Name]
    approvers: list[Name]
    permits: list[Name]


class Outcome(Signed):
    spec: Literal["pv-enterprise-outcome/1"]
    permit_id: Name
    action_digest: Hash
    receipt_id: Name
    status: Literal["EXECUTED", "NOT_EXECUTED", "INDETERMINATE"]


def digest(value: Any) -> str:
    if isinstance(value, Document):
        value = value.model_dump()
    return hashlib.sha256(canonicalize(value)).hexdigest()


class RefusedError(ValueError):
    def __init__(self, stage: str, reason: str):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason


def require(ok: bool, stage: str, reason: str) -> None:
    if not ok:
        raise RefusedError(stage, reason)


def verify(
    policy: Policy, doc: Signed, role: str, now: int, org: str | None = None
) -> Identity:
    require(
        doc.domain == digest(policy), "policy_intersection", "wrong receiver or policy"
    )
    identity = policy.registry.get(doc.key_id)
    if (
        identity is None
        or identity.role != role
        or (org and identity.organisation != org)
    ):
        raise RefusedError("identity", "wrong signing authority")
    require(
        identity.status in {"ACTIVE", "ROTATING"}
        and identity.valid_from <= doc.issued <= now < identity.valid_until,
        "identity",
        "inactive key or invalid signing time",
    )
    try:
        verify_document_signature(
            doc.model_dump(),
            signature_field="signature",
            public_key=identity.public_key,
        )
    except (BadSignatureError, ValueError) as exc:
        raise RefusedError("identity", "invalid signature") from exc
    return identity
