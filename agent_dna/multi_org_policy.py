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
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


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
        self._by_org: dict[str, dict[str, dict[str, Any]]] = {}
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

    def keys_for(self, organisation_id: str) -> dict[str, dict[str, Any]]:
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
    if not required:
        return IntersectionResult(
            False, "no required organisations configured", None, None, None, frozenset()
        )

    seen: dict[str, dict[str, Any]] = {}
    for raw in endorsements:
        if not isinstance(raw, Mapping) or set(raw) != _FIELDS:
            return IntersectionResult(
                False, "endorsement field set mismatch", None, None, None, frozenset()
            )
        doc = dict(raw)
        if doc["spec"] != POLICY_ENDORSEMENT_SPEC:
            return IntersectionResult(
                False, "unsupported endorsement spec", None, None, None, frozenset()
            )
        if doc["action_digest"] != action_digest:
            return IntersectionResult(
                False, "action_digest mismatch", None, None, None, frozenset()
            )
        org_id = doc["organisation_id"]
        if org_id not in required:
            return IntersectionResult(
                False,
                f"unexpected organisation: {org_id}",
                None,
                None,
                None,
                frozenset(),
            )
        if org_id in seen:
            return IntersectionResult(
                False,
                f"duplicate endorsement for {org_id}",
                None,
                None,
                None,
                frozenset(),
            )
        try:
            keys = trust_store.keys_for(org_id)
        except MultiOrgPolicyError as exc:
            return IntersectionResult(False, str(exc), None, None, None, frozenset())
        key = keys.get(doc["signer_key_id"])
        if key is None or _SIGNER_USAGE not in key["usages"]:
            return IntersectionResult(
                False, f"untrusted signer for {org_id}", None, None, None, frozenset()
            )
        try:
            valid = verify_document_signature(
                doc, signature_field="signature", public_key=key["public_key"]
            )
        except (AuthorityFormatError, BadSignatureError, ValueError) as exc:
            return IntersectionResult(
                False,
                f"invalid signature for {org_id}: {exc}",
                None,
                None,
                None,
                frozenset(),
            )
        if not valid:
            return IntersectionResult(
                False, f"invalid signature for {org_id}", None, None, None, frozenset()
            )
        try:
            issued = _parse_ts(doc["issued_at"])
            expires = _parse_ts(doc["expires_at"])
        except (TypeError, ValueError):
            return IntersectionResult(
                False, f"bad timestamps for {org_id}", None, None, None, frozenset()
            )
        if expires <= issued or now >= expires:
            return IntersectionResult(
                False,
                f"endorsement expired for {org_id}",
                None,
                None,
                None,
                frozenset(),
            )
        if doc["decision"] != "ALLOW":
            return IntersectionResult(
                False,
                f"organisation {org_id} returned {doc['decision']}",
                None,
                None,
                None,
                frozenset(seen),
            )
        seen[org_id] = doc

    missing = required - frozenset(seen)
    if missing:
        return IntersectionResult(
            False,
            f"missing endorsements: {','.join(sorted(missing))}",
            None,
            None,
            None,
            frozenset(seen),
        )

    min_amount: float | None = None
    earliest_expiry: datetime | None = None
    allowed_actions: frozenset[str] | None = None
    for doc in seen.values():
        exp = _parse_ts(doc["expires_at"])
        earliest_expiry = exp if earliest_expiry is None else min(earliest_expiry, exp)
        constraints = doc["constraints"]
        if not isinstance(constraints, Mapping):
            return IntersectionResult(
                False,
                "constraints must be a mapping",
                None,
                None,
                None,
                frozenset(seen),
            )
        if "max_amount" in constraints:
            val = float(constraints["max_amount"])
            min_amount = val if min_amount is None else min(min_amount, val)
        if "allowed_actions" in constraints:
            actions = frozenset(str(x) for x in constraints["allowed_actions"])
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
                    frozenset(seen),
                )

    return IntersectionResult(
        True,
        "all required organisations allowed",
        min_amount,
        earliest_expiry,
        allowed_actions,
        frozenset(seen),
    )
