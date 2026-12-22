"""Local test issuer only. Uses real permit signing, synthetic decision references."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from nacl.signing import SigningKey

from agent_dna.authority_v01 import (
    CANONICALIZATION,
    TRUST_SPEC,
    encode_public_key,
    sha256_digest,
)
from agent_dna.execution_v01 import (
    EXECUTION_AUTHORIZATION_SPEC_V02,
    sha256_bytes_digest,
    sign_execution_authorization,
)
from agent_dna.presenter_identity import (
    certificate_der_from_file,
    presenter_identity_digest,
)
from agent_dna.revocation_list import build_revocation_list
from agent_dna.wire_serialization_v01 import serialize_parameters_wire

from .profiles import AUDIENCE, ORG

FORMAT = "pv-json-parameters/0.1"
ISSUER = "lab-issuer-only"


def stamp(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def wire(body):
    return serialize_parameters_wire(body, serialization=FORMAT)


class Suspensions:
    def __init__(self, ids):
        self.ids = ids

    def revocation_rows(self):
        return [("authorization", i) for i in self.ids], {}


class Issuer:
    """Only the test driver calls this fixture. Nothing here approves a real action."""

    def __init__(self, origin, server, leaves, key=None):
        self.key = key or SigningKey.generate()
        self.origin = origin
        self.server = server
        self.leaves = leaves
        self.bundle = {
            "spec": TRUST_SPEC,
            "canonicalization": CANONICALIZATION,
            "organisation_id": ORG,
            "bundle_version": 1,
            "pinned_at": stamp(datetime.now(UTC)),
            "keys": [
                {
                    "key_id": ISSUER,
                    "principal": f"test-runtime@{ORG}",
                    "algorithm": "ed25519",
                    "public_key": encode_public_key(self.key),
                    "usages": ["execution_authorization_signer"],
                }
            ],
        }

    def revocations(self, ids=()):
        return build_revocation_list(
            Suspensions(ids),
            organisation_id=ORG,
            signing_key=self.key,
            signer_key_id=ISSUER,
            validity=timedelta(minutes=5),
        )

    def mint(self, intent, *, expired=False, early=False, audience=AUDIENCE):
        now = datetime.now(UTC)
        start = now + timedelta(seconds=90 if early else -90 if expired else -2)
        end = start + timedelta(seconds=60)
        presenter = presenter_identity_digest(
            certificate_der_from_file(self.leaves[intent.subject].cert)
        )
        action = intent.action()
        raw = wire(intent.body)
        label = sha256_digest({"fixture": "synthetic"})
        dispatch = {
            "transport": "https",
            "destination": self.origin,
            "operation": "POST " + intent.path,
            "wire_content_type": "application/json",
            "wire_content_encoding": "identity",
            "tool_id": "lab.receiver",
            "tool_schema_digest": label,
            "tool_artifact_digest": label,
            "credential_audience": audience,
            "idempotency_key_digest": label,
            "retry_policy_digest": label,
            "serialization": FORMAT,
        }
        unsigned = {
            "spec": EXECUTION_AUTHORIZATION_SPEC_V02,
            "canonicalization": CANONICALIZATION,
            "execution_authorization_id": "eauth-" + uuid4().hex,
            "organisation_id": ORG,
            "request_id": "lab-" + uuid4().hex,
            "issued_at": stamp(start),
            "not_before": stamp(start),
            "expires_at": stamp(end),
            "nonce": uuid4().hex,
            "decision_receipt_digest": sha256_digest({"fixture_decision": uuid4().hex}),
            "authority_receipt_digest": label,
            "approval_artifact_digest": None,
            "action": action,
            "action_digest": sha256_digest(action),
            "dispatch": dispatch,
            "expected_wire_bytes_digest": sha256_bytes_digest(raw),
            "expected_wire_bytes_length": len(raw),
            "expected_peer_identity_digest": sha256_bytes_digest(
                certificate_der_from_file(self.server.cert)
            ),
            "expected_presenter_identity_digest": presenter,
            "state_snapshot_digest": label,
            "policy_bundle_digest": label,
            "trust_bundle_digest": sha256_digest(self.bundle),
            "obligations_digest": label,
            "max_uses": 1,
            "signer_key_id": ISSUER,
        }
        return sign_execution_authorization(unsigned, self.key)
