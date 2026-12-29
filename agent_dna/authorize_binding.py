"""Bind POST /v1/authorize minting to a sealed ALLOW DecisionRecord.

No configuration flag disables this binding. Mint without a verifiable
sealed DRP 0.2 ALLOW (action + dispatch-context digests) is refused.
DRP 0.1 records are categorically non-authorizing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from agent_dna.action_v01 import execution_action_digest
from agent_dna.authority_v01 import AuthorityFormatError, sha256_digest
from agent_dna.decision_record import DRP_V02
from agent_dna.dispatch_context_v01 import (
    dispatch_context_digest,
    dispatch_context_from_ea_dispatch,
)
from agent_dna.wire_serialization_v01 import (
    AUTHORIZE_WIRE_ACTION_MISMATCH as AUTHORIZE_WIRE_ACTION_MISMATCH,
)
from agent_dna.wire_serialization_v01 import (
    AUTHORIZE_WIRE_SERIALIZATION_REQUIRED as AUTHORIZE_WIRE_SERIALIZATION_REQUIRED,
)
from agent_dna.wire_serialization_v01 import (
    AUTHORIZE_WIRE_SERIALIZATION_UNKNOWN as AUTHORIZE_WIRE_SERIALIZATION_UNKNOWN,
)
from agent_dna.wire_serialization_v01 import (
    wire_action_binding_reason,
)

# Re-export wire refusal codes with the authorize_* family.
# (Imported above; listed here so `from authorize_binding import *` callers
# and grep-based audits see them next to the other AUTHORIZE_* constants.)

# Distinct reason codes — auditors must distinguish failure modes.
AUTHORIZE_DECISION_REQUIRED = "AUTHORIZE_DECISION_REQUIRED"
AUTHORIZE_DECISION_NOT_FOUND = "AUTHORIZE_DECISION_NOT_FOUND"
AUTHORIZE_DECISION_NOT_ALLOW = "AUTHORIZE_DECISION_NOT_ALLOW"
AUTHORIZE_AGENT_MISMATCH = "AUTHORIZE_AGENT_MISMATCH"
AUTHORIZE_RECEIPT_DIGEST_MISMATCH = "AUTHORIZE_RECEIPT_DIGEST_MISMATCH"
AUTHORIZE_RECORD_HASH_MISMATCH = "AUTHORIZE_RECORD_HASH_MISMATCH"
AUTHORIZE_ACTION_MISMATCH = "AUTHORIZE_ACTION_MISMATCH"
AUTHORIZE_ARGUMENTS_DIGEST_MISMATCH = "AUTHORIZE_ARGUMENTS_DIGEST_MISMATCH"
AUTHORIZE_ACTION_DIGEST_MISMATCH = "AUTHORIZE_ACTION_DIGEST_MISMATCH"
AUTHORIZE_ACTION_DIGEST_REQUIRED = "AUTHORIZE_ACTION_DIGEST_REQUIRED"
AUTHORIZE_DISPATCH_CONTEXT_DIGEST_MISMATCH = (
    "AUTHORIZE_DISPATCH_CONTEXT_DIGEST_MISMATCH"
)
AUTHORIZE_DISPATCH_CONTEXT_DIGEST_REQUIRED = (
    "AUTHORIZE_DISPATCH_CONTEXT_DIGEST_REQUIRED"
)
AUTHORIZE_PROTOCOL_NOT_AUTHORIZING = "AUTHORIZE_PROTOCOL_NOT_AUTHORIZING"
AUTHORIZE_PERMIT_BINDING_CONFLICT = "AUTHORIZE_PERMIT_BINDING_CONFLICT"
AUTHORIZE_PERMIT_ALREADY_CONSUMED = "AUTHORIZE_PERMIT_ALREADY_CONSUMED"
AUTHORIZE_PERMIT_EXPIRED = "AUTHORIZE_PERMIT_EXPIRED"
AUTHORIZE_PERMIT_INDETERMINATE = "AUTHORIZE_PERMIT_INDETERMINATE"
# Presenter binding (ADR 0022): the permit names the TLS client key that may
# present it, chosen from the operator's pinned presenter bundle.
AUTHORIZE_PRESENTER_REQUIRED = "AUTHORIZE_PRESENTER_REQUIRED"
AUTHORIZE_PRESENTER_NOT_PINNED = "AUTHORIZE_PRESENTER_NOT_PINNED"
AUTHORIZE_PRESENTER_UNCONFIGURED = "AUTHORIZE_PRESENTER_UNCONFIGURED"
# The execution signer (local or KMS) could not produce a verified signature.
AUTHORIZE_SIGNER_UNAVAILABLE = "AUTHORIZE_SIGNER_UNAVAILABLE"
AUTHORIZE_PERMIT_TRUST_BUNDLE_MISSING = "AUTHORIZE_PERMIT_TRUST_BUNDLE_MISSING"
AUTHORIZE_PERMIT_TRUST_BUNDLE_DIGEST_MISMATCH = (
    "AUTHORIZE_PERMIT_TRUST_BUNDLE_DIGEST_MISMATCH"
)
AUTHORIZE_STORE_UNAVAILABLE = "AUTHORIZE_STORE_UNAVAILABLE"
AUTHORIZE_GRANT_REVOKED = "AUTHORIZE_GRANT_REVOKED"
# ADR 0068: the agent is suspended (a decoy incident, or an operator).
AUTHORIZE_AGENT_SUSPENDED = "AUTHORIZE_AGENT_SUSPENDED"
AUTHORIZE_GUARD_FINDING = "AUTHORIZE_GUARD_FINDING"
AUTHORIZE_BILL_REFUSED = "AUTHORIZE_BILL_REFUSED"
# The approval, grant or decision window behind the ALLOW has ended, or its
# end cannot be established (agent_dna/authority_deadline.py).
AUTHORIZE_AUTHORITY_EXPIRED = "AUTHORIZE_AUTHORITY_EXPIRED"
AUTHORIZE_AUTHORITY_UNKNOWN = "AUTHORIZE_AUTHORITY_UNKNOWN"
# ADR 0025: the capability must declare the request's operation; under the
# secure profile a mint without an operations registry is refused.
AUTHORIZE_OPERATION_NOT_DECLARED = "AUTHORIZE_OPERATION_NOT_DECLARED"
AUTHORIZE_OPERATION_MISMATCH = "AUTHORIZE_OPERATION_MISMATCH"
AUTHORIZE_OPERATIONS_REQUIRED = "AUTHORIZE_OPERATIONS_REQUIRED"
# ADR 0026: the permit's policy, authority-receipt, state and obligations
# references are the ones sealed at decide time, not the caller's.
AUTHORIZE_EVIDENCE_MISMATCH = "AUTHORIZE_EVIDENCE_MISMATCH"
AUTHORIZE_EVIDENCE_UNKNOWN = "AUTHORIZE_EVIDENCE_UNKNOWN"
AUTHORIZE_EVIDENCE_REQUIRED = "AUTHORIZE_EVIDENCE_REQUIRED"
AUTHORIZE_POLICY_CHANGED = "AUTHORIZE_POLICY_CHANGED"
# ADR 0020: an approval-triggered ALLOW mints only with the sealed digest.
AUTHORIZE_APPROVAL_MISMATCH = "AUTHORIZE_APPROVAL_MISMATCH"

EXECUTION_AUTHORIZATION_CONSUMED = "EXECUTION_AUTHORIZATION_CONSUMED"


def normalize_sha256_digest(value: str) -> str:
    """Normalize bare hex or sha256:-prefixed digests to sha256:<hex>."""
    text = value.strip().lower()
    if text.startswith("sha256:"):
        return text
    return f"sha256:{text}"


def _digests_equal(left: str, right: str) -> bool:
    """Constant-time compare for security-sensitive digest equality."""
    a = normalize_sha256_digest(left).encode("utf-8")
    b = normalize_sha256_digest(right).encode("utf-8")
    if len(a) != len(b):
        return False
    return hmac.compare_digest(a, b)


def arguments_digest(arguments: dict[str, Any]) -> str:
    """Match DecisionRecord._digest_arguments (bare 64-hex, no prefix)."""
    canonical = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def capability_from_action(action: dict[str, Any]) -> str | None:
    """Capability claim from authorize action object (decide or EA shapes)."""
    for key in ("capability", "action"):
        value = action.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def arguments_from_action(action: dict[str, Any]) -> dict[str, Any]:
    for key in ("arguments", "parameters"):
        value = action.get(key)
        if isinstance(value, dict):
            return value
    return {}


def _receipt_binding_reason(
    record: dict[str, Any],
    *,
    decision_receipt_digest: str,
    record_hash: str | None,
) -> str | None:
    sealed_hash = record.get("record_hash")
    if not isinstance(sealed_hash, str) or not sealed_hash:
        return AUTHORIZE_DECISION_NOT_FOUND

    if not _digests_equal(decision_receipt_digest, sealed_hash):
        return AUTHORIZE_RECEIPT_DIGEST_MISMATCH

    if record_hash is not None and not _digests_equal(record_hash, sealed_hash):
        return AUTHORIZE_RECORD_HASH_MISMATCH
    return None


def _protocol_authorizing(record: dict[str, Any]) -> str | None:
    protocol = record.get("protocol_version")
    if protocol != DRP_V02:
        return AUTHORIZE_PROTOCOL_NOT_AUTHORIZING
    return None


def _arguments_binding_reason(
    record: dict[str, Any],
    action: dict[str, Any],
) -> str | None:
    sealed_args = record.get("arguments_digest")
    if not isinstance(sealed_args, str) or not sealed_args:
        return AUTHORIZE_ARGUMENTS_DIGEST_MISMATCH
    observed_args = arguments_digest(arguments_from_action(action))
    # arguments_digest is bare hex in DRP; compare as utf-8 of equal length.
    if not hmac.compare_digest(
        observed_args.encode("utf-8"),
        sealed_args.encode("utf-8"),
    ):
        return AUTHORIZE_ARGUMENTS_DIGEST_MISMATCH
    return None


def _action_digest_binding_reason(
    record: dict[str, Any],
    action: dict[str, Any],
) -> str | None:
    sealed_action_digest = record.get("action_digest")
    if not isinstance(sealed_action_digest, str) or not sealed_action_digest:
        return AUTHORIZE_ACTION_DIGEST_REQUIRED
    try:
        observed_action = execution_action_digest(action)
    except (AuthorityFormatError, TypeError, ValueError):
        return AUTHORIZE_ACTION_DIGEST_MISMATCH
    if not _digests_equal(observed_action, sealed_action_digest):
        return AUTHORIZE_ACTION_DIGEST_MISMATCH
    return None


def _dispatch_digest_binding_reason(
    record: dict[str, Any],
    dispatch: dict[str, Any],
) -> str | None:
    sealed_dispatch = record.get("dispatch_context_digest")
    if not isinstance(sealed_dispatch, str) or not sealed_dispatch:
        return AUTHORIZE_DISPATCH_CONTEXT_DIGEST_REQUIRED
    try:
        context = dispatch_context_from_ea_dispatch(dispatch)
        observed_dispatch = dispatch_context_digest(context)
    except (AuthorityFormatError, TypeError, ValueError):
        return AUTHORIZE_DISPATCH_CONTEXT_DIGEST_MISMATCH
    if not _digests_equal(observed_dispatch, sealed_dispatch):
        return AUTHORIZE_DISPATCH_CONTEXT_DIGEST_MISMATCH
    return None


def _wire_binding_reason(
    action: dict[str, Any],
    dispatch: dict[str, Any],
    *,
    expected_wire_bytes_digest: str,
    expected_wire_bytes_length: int,
) -> str | None:
    """Refuse a wire digest that is not the sealed action under its serializer."""
    try:
        context = dispatch_context_from_ea_dispatch(dispatch)
    except (AuthorityFormatError, TypeError, ValueError):
        return AUTHORIZE_DISPATCH_CONTEXT_DIGEST_MISMATCH
    return wire_action_binding_reason(
        action=action,
        serialization=context.get("serialization"),
        expected_wire_bytes_digest=expected_wire_bytes_digest,
        expected_wire_bytes_length=expected_wire_bytes_length,
    )


def _action_binding_reason(
    record: dict[str, Any],
    action: dict[str, Any],
    dispatch: dict[str, Any],
    *,
    expected_wire_bytes_digest: str,
    expected_wire_bytes_length: int,
) -> str | None:
    protocol_reason = _protocol_authorizing(record)
    if protocol_reason is not None:
        return protocol_reason

    claimed_capability = capability_from_action(action)
    if claimed_capability is None or claimed_capability != record.get("capability"):
        return AUTHORIZE_ACTION_MISMATCH

    for reason in (
        _arguments_binding_reason(record, action),
        _action_digest_binding_reason(record, action),
        _dispatch_digest_binding_reason(record, dispatch),
        _wire_binding_reason(
            action,
            dispatch,
            expected_wire_bytes_digest=expected_wire_bytes_digest,
            expected_wire_bytes_length=expected_wire_bytes_length,
        ),
    ):
        if reason is not None:
            return reason
    return None


def bind_authorize_to_sealed_allow(
    record: dict[str, Any] | None,
    *,
    agent_id: str,
    decision_receipt_digest: str,
    action: dict[str, Any],
    dispatch: dict[str, Any],
    expected_wire_bytes_digest: str,
    expected_wire_bytes_length: int,
    record_hash: str | None = None,
) -> str | None:
    """Return a reason_code on refusal, or None when mint may proceed.

    Organisation is not a DecisionRecord field; callers must continue to
    bind organisation_id to the trust bundle separately. Wire bytes are
    not sealed as an independent caller hash at decide time: they must
    equal the named serialization of the sealed action parameters.
    """
    if record is None:
        return AUTHORIZE_DECISION_NOT_FOUND

    if record.get("decision") != "allow":
        return AUTHORIZE_DECISION_NOT_ALLOW

    if record.get("agent_id") != agent_id:
        return AUTHORIZE_AGENT_MISMATCH

    receipt_reason = _receipt_binding_reason(
        record,
        decision_receipt_digest=decision_receipt_digest,
        record_hash=record_hash,
    )
    if receipt_reason is not None:
        return receipt_reason

    return _action_binding_reason(
        record,
        action,
        dispatch,
        expected_wire_bytes_digest=expected_wire_bytes_digest,
        expected_wire_bytes_length=expected_wire_bytes_length,
    )


def mint_bindings_digest(
    *,
    organisation_id: str,
    agent_id: str,
    principal_id: str,
    action: dict[str, Any],
    dispatch: dict[str, Any],
    expected_wire_bytes_digest: str,
    expected_wire_bytes_length: int,
    expected_peer_identity_digest: str,
    decision_receipt_digest: str,
    authority_receipt_digest: str,
    approval_artifact_digest: str | None,
    state_snapshot_digest: str,
    policy_bundle_digest: str,
    obligations_digest: str,
    expected_presenter_identity_digest: str | None = None,
) -> str:
    """Digest of mint-time bindings. Changing any field is a new effect.

    The presenter is included only when bound, so digests of permits minted
    without one are unchanged (replay of earlier mints still matches)."""
    bindings: dict[str, Any] = {
        "organisation_id": organisation_id,
        "agent_id": agent_id,
        "principal_id": principal_id,
        "action": action,
        "dispatch": dispatch,
        "expected_wire_bytes_digest": expected_wire_bytes_digest,
        "expected_wire_bytes_length": expected_wire_bytes_length,
        "expected_peer_identity_digest": expected_peer_identity_digest,
        "decision_receipt_digest": decision_receipt_digest,
        "authority_receipt_digest": authority_receipt_digest,
        "approval_artifact_digest": approval_artifact_digest,
        "state_snapshot_digest": state_snapshot_digest,
        "policy_bundle_digest": policy_bundle_digest,
        "obligations_digest": obligations_digest,
    }
    if expected_presenter_identity_digest is not None:
        bindings["expected_presenter_identity_digest"] = (
            expected_presenter_identity_digest
        )
    return sha256_digest(bindings)


def dump_stored_authorization(authorization: dict[str, Any]) -> str:
    """Canonical JSON used for byte-identical mint replay."""
    return json.dumps(authorization, sort_keys=True, separators=(",", ":"))
