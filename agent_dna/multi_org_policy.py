"""Multi-organisation policy intersection (ADR 0070).

Allows a receiver to trust multiple organisations by mapping each
``organisation_id`` to its validated trust bundle, verifying signed
``pv-policy-endorsement/0.1`` documents over a canonical action digest, and
computing the strict fail-closed intersection of their decisions and bounds.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from nacl.exceptions import BadSignatureError

from .authority_v01 import (
    AuthorityFormatError,
    sign_document,
    validate_trust_bundle,
    verify_document_signature,
)

POLICY_ENDORSEMENT_SPEC = "pv-policy-endorsement/0.1"
_SIGNER_USAGE = "execution_authorization_signer"
_FIELDS = frozenset(
    {
        "spec",
        "action_digest",
        "organisation_id",
        "policy_version",
        "decision",
        "constraints",
        "issued_at",
        "expires_at",
        "signer_key_id",
        "signature",
    }
)
_VALID_DECISIONS = frozenset({"ALLOW", "DENY", "HOLD"})


class MultiOrgPolicyError(ValueError):
    """A trust store or endorsement error that must fail closed."""


def _rfc3339(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezone required")
    return parsed


def canonical_action_digest(action: Mapping[str, Any]) -> str:
    """Return the SHA-256 hex digest of a canonicalised action payload."""
    encoded = json.dumps(
        dict(action), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sign_endorsement(
    *,
    action_digest: str,
    organisation_id: str,
    policy_version: str,
    decision: str,
    constraints: Mapping[str, Any] | None,
    issued_at: datetime,
    expires_at: datetime,
    signing_key: Any,
    signer_key_id: str,
) -> dict[str, Any]:
    """Create and sign a ``pv-policy-endorsement/0.1`` document."""
    if decision not in _VALID_DECISIONS:
        raise MultiOrgPolicyError(f"unsupported decision: {decision}")
    if expires_at <= issued_at:
        raise MultiOrgPolicyError("expires_at must be after issued_at")
    doc = {
        "spec": POLICY_ENDORSEMENT_SPEC,
        "action_digest": action_digest,
        "organisation_id": organisation_id,
        "policy_version": policy_version,
        "decision": decision,
        "constraints": dict(constraints or {}),
        "issued_at": _rfc3339(issued_at),
        "expires_at": _rfc3339(expires_at),
        "signer_key_id": signer_key_id,
    }
    return sign_document(doc, signing_key, signature_field="signature")


class MultiOrgTrustStore:
    """Per-organisation validated trust bundles for a receiver."""

    def __init__(self, bundles: Sequence[Mapping[str, Any]]) -> None:
        self._by_org: dict[str, dict[str, Mapping[str, Any]]] = {}
        for bundle in bundles:
            org_id = bundle.get("organisation_id")
            if not isinstance(org_id, str) or not org_id:
                raise MultiOrgPolicyError("trust bundle missing organisation_id")
            if org_id in self._by_org:
                raise MultiOrgPolicyError(f"duplicate trust bundle for {org_id}")
            self._by_org[org_id] = validate_trust_bundle(bundle)

    @property
    def organisation_ids(self) -> frozenset[str]:
        return frozenset(self._by_org)

    def keys_for(self, organisation_id: str) -> dict[str, Mapping[str, Any]]:
        keys = self._by_org.get(organisation_id)
        if keys is None:
            raise MultiOrgPolicyError(f"untrusted organisation: {organisation_id}")
        return keys


@dataclass(frozen=True)
class IntersectionResult:
    allowed: bool
    reason: str
    effective_max_amount: float | None
    effective_expires_at: datetime | None
    effective_allowed_actions: frozenset[str] | None
    verified_organisations: frozenset[str]


def _fail(reason: str, verified: frozenset[str] = frozenset()) -> IntersectionResult:
    return IntersectionResult(False, reason, None, None, None, verified)


def _verify_endorsement_signature(
    doc: dict[str, Any], trust_store: MultiOrgTrustStore, org_id: str
) -> str | None:
    try:
        key = trust_store.keys_for(org_id).get(doc["signer_key_id"])
    except MultiOrgPolicyError as exc:
        return str(exc)
    if key is None or _SIGNER_USAGE not in key["usages"]:
        return f"untrusted signer for {org_id}"
    try:
        valid = verify_document_signature(
            doc, signature_field="signature", public_key=key["public_key"]
        )
    except (AuthorityFormatError, BadSignatureError, ValueError) as exc:
        return f"invalid signature for {org_id}: {exc}"
    return None if valid else f"invalid signature for {org_id}"


def _check_endorsement_window(
    doc: dict[str, Any], org_id: str, now: datetime
) -> str | None:
    try:
        issued, expires = _parse_ts(doc["issued_at"]), _parse_ts(doc["expires_at"])
    except (TypeError, ValueError):
        return f"bad timestamps for {org_id}"
    if now < issued or now >= expires:
        return f"endorsement expired for {org_id}"
    if doc["decision"] != "ALLOW":
        return f"organisation {org_id} returned {doc['decision']}"
    return None


def _verify_endorsement(
    raw: Mapping[str, Any],
    *,
    trust_store: MultiOrgTrustStore,
    required: frozenset[str],
    seen: dict[str, dict[str, Any]],
    action_digest: str,
    now: datetime,
) -> tuple[str, dict[str, Any]] | str:
    if not isinstance(raw, Mapping) or set(raw) != _FIELDS:
        return "endorsement field set mismatch"
    doc = dict(raw)
    if doc["spec"] != POLICY_ENDORSEMENT_SPEC:
        return "unsupported endorsement spec"
    if doc["action_digest"] != action_digest:
        return "action_digest mismatch"
    org_id = doc["organisation_id"]
    if not all(
        isinstance(doc[name], str) and doc[name] for name in _FIELDS - {"constraints"}
    ):
        return "endorsement field type mismatch"
    if org_id not in required:
        return f"unexpected organisation: {org_id}"
    if org_id in seen:
        return f"duplicate endorsement for {org_id}"
    sig_err = _verify_endorsement_signature(doc, trust_store, org_id)
    if sig_err is not None:
        return sig_err
    win_err = _check_endorsement_window(doc, org_id, now)
    if win_err is not None:
        return win_err
    return org_id, doc


def _intersect_constraints(
    docs: Sequence[dict[str, Any]], verified: frozenset[str]
) -> IntersectionResult:
    min_amount: float | None = None
    earliest_expiry: datetime | None = None
    allowed_actions: frozenset[str] | None = None
    for doc in docs:
        exp = _parse_ts(doc["expires_at"])
        earliest_expiry = exp if earliest_expiry is None else min(earliest_expiry, exp)
        constraints = doc["constraints"]
        if not isinstance(constraints, Mapping):
            return _fail("constraints must be a mapping", verified)
        if set(constraints) - {"max_amount", "allowed_actions"}:
            return _fail("unsupported constraint", verified)
        if "max_amount" in constraints:
            val = constraints["max_amount"]
            if type(val) is not int or val < 0:
                return _fail("invalid max_amount", verified)
            min_amount = val if min_amount is None else min(min_amount, val)
        if "allowed_actions" in constraints:
            names = constraints["allowed_actions"]
            if not isinstance(names, list) or not all(
                isinstance(name, str) and name for name in names
            ):
                return _fail("invalid allowed_actions", verified)
            actions = frozenset(names)
            allowed_actions = (
                actions if allowed_actions is None else (allowed_actions & actions)
            )
            if not allowed_actions:
                return IntersectionResult(
                    False,
                    "empty allowed_actions intersection",
                    min_amount,
                    earliest_expiry,
                    allowed_actions,
                    verified,
                )
    return IntersectionResult(
        True,
        "all required organisations allowed",
        min_amount,
        earliest_expiry,
        allowed_actions,
        verified,
    )


def evaluate_policy_intersection(
    *,
    trust_store: MultiOrgTrustStore,
    required_orgs: Sequence[str],
    action_digest: str,
    endorsements: Sequence[Mapping[str, Any]],
    now: datetime | None = None,
) -> IntersectionResult:
    """Verify every required organisation's endorsement and intersect bounds."""
    now = now or datetime.now(UTC)
    required = frozenset(required_orgs)
    if len(required) != len(required_orgs):
        return _fail("duplicate required organisation")
    if not required:
        return _fail("no required organisations configured")

    seen: dict[str, dict[str, Any]] = {}
    for raw in endorsements:
        outcome = _verify_endorsement(
            raw,
            trust_store=trust_store,
            required=required,
            seen=seen,
            action_digest=action_digest,
            now=now,
        )
        if isinstance(outcome, str):
            return _fail(outcome, frozenset(seen))
        org_id, doc = outcome
        key = trust_store.keys_for(org_id)[doc["signer_key_id"]]
        for other, old in seen.items():
            pinned = trust_store.keys_for(other)[old["signer_key_id"]]
            if (
                key["principal"] == pinned["principal"]
                or key["public_key"] == pinned["public_key"]
            ):
                return _fail("duplicate signer", frozenset(seen))
        seen[org_id] = doc

    missing = required - frozenset(seen)
    if missing:
        return _fail(
            f"missing endorsements: {','.join(sorted(missing))}",
            frozenset(seen),
        )
    return _intersect_constraints(list(seen.values()), frozenset(seen))
