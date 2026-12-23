"""Signed, domain-separated requests. The receiver owns the policy and public keys."""

from __future__ import annotations

import hashlib
import time
from typing import Annotated, Any, Literal, Self

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey
from pydantic import Field, model_validator

from agent_dna.authority_v01 import sign_document, verify_document_signature
from agent_dna.enterprise.protocol import Document, Hash, digest, public_bytes

Doc = dict[str, Any]
Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")]
Units = Annotated[int, Field(ge=0, le=10**12)]
Millis = Annotated[int, Field(gt=0, le=9007199254740991)]
Right = Annotated[
    str,
    Field(
        pattern=r"^(spawn|compute|cuda|(write|read|infer)\.[a-z][a-z0-9_-]{0,62}|transfer\.[a-z][a-z0-9_-]{0,62}\.[a-z][a-z0-9_-]{0,62})$"
    ),
]


class DeniedError(ValueError):
    """A deterministic policy decision."""


def require(ok: object, reason: str) -> None:
    if not ok:
        raise DeniedError(reason)


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def seal(sk: SigningKey, body: Doc) -> Doc:
    return sign_document(body, sk, signature_field="signature")


def check(body: Doc, key: str) -> None:
    try:
        verify_document_signature(body, signature_field="signature", public_key=key)
    except (BadSignatureError, ValueError, KeyError, TypeError) as exc:
        raise DeniedError("invalid_signature") from exc


class Budget(Document):
    compute_ms: Units
    gpu_ms: Units
    inferences: Units

    def fits(self, limit: Budget) -> bool:
        return all(n <= getattr(limit, k) for k, n in self.model_dump().items())

    def plus(self, other: Budget) -> Budget:
        return Budget(
            **{k: getattr(self, k) + getattr(other, k) for k in type(self).model_fields}
        )


ZERO = Budget(compute_ms=0, gpu_ms=0, inferences=0)


class Grant(Document):
    rights: list[Right] = Field(max_length=64)
    modules: list[Hash] = Field(min_length=1, max_length=32)
    ceiling: Budget
    depth: int = Field(ge=0, le=8)

    def within(self, outer: Grant) -> bool:
        return (
            set(self.rights) <= set(outer.rights)
            and set(self.modules) <= set(outer.modules)
            and self.ceiling.fits(outer.ceiling)
            and self.depth <= outer.depth
        )


class Policy(Document):
    spec: Literal["pv-workload-policy/1"]
    isolation: Literal["wasm", "wasm+seccomp"]
    realm: Name
    root: Name
    issuer: str
    broker: str
    witness: str
    agents: dict[Name, str]
    recipients: dict[Name, str]
    weights: dict[Name, Hash]
    limit: Grant
    max_lease_ms: int = Field(gt=0, le=300000)
    max_workers: int = Field(gt=0, le=128)

    @model_validator(mode="after")
    def validate_keys(self) -> Self:
        keys = [
            self.issuer,
            self.broker,
            self.witness,
            *self.agents.values(),
            *self.recipients.values(),
        ]
        if self.root not in self.agents or len(
            {public_bytes(key) for key in keys}
        ) != len(keys):
            raise ValueError("roles require independent keys and a registered root")
        return self


class Launch(Document):
    kind: Literal["launch"]
    parent: Name | None
    subject: Name
    module: Hash
    grant: Grant
    device: Literal["cpu", "cuda"]


class Compute(Document):
    kind: Literal["compute"]
    job: Name
    value: int = Field(ge=-(2**31), le=2**31 - 1)


class Write(Document):
    kind: Literal["write"]
    job: Name
    dataset: Name
    previous: Hash | None
    content: Hash


class Model(Document):
    kind: Literal["infer", "read", "transfer"]
    job: Name
    model: Name
    content: Hash
    destination: Name | None = None
    value: int | None = Field(default=None, ge=-32768, le=32767)

    @model_validator(mode="after")
    def exact_arguments(self) -> Self:
        if (self.kind == "transfer") != (self.destination is not None) or (
            self.kind == "infer"
        ) != (self.value is not None):
            raise ValueError("wrong fields for model action")
        return self


class Revoke(Document):
    kind: Literal["revoke"]
    job: Name


class Ticket(Document):
    spec: Literal["pv-workload-ticket/1"]
    domain: Hash
    nonce: Name
    actor: Name
    issued: Millis
    expires: Millis
    action: Annotated[
        Launch | Compute | Write | Model | Revoke, Field(discriminator="kind")
    ]


class Envelope(Document):
    ticket: Ticket
    approval: str
    presentation: str


def authorize(ticket: Ticket, issuer: SigningKey, actor: SigningKey) -> Doc:
    """For the trusted controller. No private key is passed to guest code."""
    doc = ticket.model_dump()
    return dict(
        ticket=doc,
        approval=seal(issuer, doc)["signature"],
        presentation=seal(actor, doc)["signature"],
    )


def authenticate(policy: Policy, e: Envelope, at: int) -> Ticket:
    t = e.ticket
    require(t.domain == digest(policy), "wrong_domain")
    require(t.actor in policy.agents, "unknown_actor")
    check(t.model_dump() | {"signature": e.approval}, policy.issuer)
    check(t.model_dump() | {"signature": e.presentation}, policy.agents[t.actor])
    require(
        t.issued <= at < t.expires and t.expires - t.issued <= policy.max_lease_ms,
        "outside_window",
    )
    return t
