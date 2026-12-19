# ADR 0070: Multi-organisation policy intersection and trust store

- Status: Proposed
- Date: 2026-12-19

## Context

Today, a receiver trusts exactly one `organisation_id` (`receiver/gate.py` and
`agent_dna/revocation_list.py` reject any permit or revocation list issued by
a different organisation). Cross-organisation flows (buyer, seller, bank)
cannot evaluate signed policies from multiple independent organisations where
each party pins its own signing keys.

## Decision

1. **Multi-organisation trust store (`MultiOrgTrustStore`)**: map each
   `organisation_id` to its validated trust bundle (`validate_trust_bundle`)
   and require explicit opt-in of the participating organisation IDs.
2. **Signed policy endorsements (`pv-policy-endorsement/0.1`)**: each
   participating organisation signs its policy decision over the canonical
   SHA-256 `action_digest` using Ed25519 keys with usage
   `execution_authorization_signer`.
3. **Fail-closed intersection**: an action is admitted only when every
   required organisation supplies a valid, unexpired endorsement with
   `decision == "ALLOW"`. Effective bounds are the strict intersection:
   - `max_amount`: minimum across all endorsements carrying a bound.
   - `expires_at`: earliest expiry across all endorsements.
   - `allowed_actions`: set intersection across all endorsements carrying the
     constraint.
   Any missing, duplicate, expired, malformed, untrusted, or non-`ALLOW`
   endorsement refuses the action.

## Consequences

- Single-organisation receivers remain unchanged unless configured with a
  multi-org quorum.
- Receivers must also maintain one `RevocationListCache` per trusted
  organisation (covered in the follow-up revocation fan-out step).
- Does not change DB-writer tampering limits or operator-declared independence
  labels.
