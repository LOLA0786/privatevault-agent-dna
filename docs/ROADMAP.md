# Roadmap and known limitations

Items here are known gaps, stated so a demo or a pilot does not claim them.
Each names the control that exists today and what is missing.

## External review, 19 October 2026: fixed

An independent review reproduced these at `f96804e`. Each was fixed with the
review's probes turned into regression tests. The last column says what is
still open.

| Order | Finding | Planned fix |
|---|---|---|
| 1 | Authority freshness: an ALLOW can be minted after its approval or grant expired, and a permit can outlive its approval | **Done** (ADR 0024): server-derived deadline at mint, earliest of approval expiry, grant expiry and the decision window; mint refused after it, permit expiry capped at it |
| 2 | A grant names a capability, not an operation | **Done** (ADR 0025): operator-declared operations per capability; sealed BLOCK at decide, refused at mint, required to mint under the secure profile; registry digest in `/v1/runtime` and the mint response. Open: path templates, digest inside the permit |
| 3 | Permit digests for policy, state, authority receipt and obligations are caller assertions | **Done** (ADR 0026): sealed at decide from the server's policy, grants and operations configuration and the grant used; caller values that differ are refused, and a configuration change between decide and mint refuses the mint, under the secure profile. State snapshot and obligations are signed as the all-zero digest (not evaluated). Open: digests inside the permit spec for receivers to check |
| 4 | Receiver kit is not a hardened deployment by default | **Done** (ADR 0027, 0028): receiver mTLS only, presenters required, revocation list attached by `build_gate` and refreshed, refusing everything while stale; demo relaxations are explicit flags. The secure profile requires `PV_PRESENTER_BUNDLE`; `init_secure_profile` issues agent client certificates. Open: receiver ledger on PostgreSQL (one receiver host until then), certificate renewal |
| 5 | Routine reads rebuild the full ledger | **Done** (ADR 0029): indexed SQL with keyset pagination for records, blocked and divergent; one recursive query for lineage; single-row ownership checks; every record served is seal-checked. Full verification, exports and backups stay explicit whole-ledger calls. Open: streamed exports, a multi-host load test |

## Follow-up review, 20 October 2026

| Item | Finding | Status |
|---|---|---|
| 1 | Run one scoped design-partner pilot on one receiver host | Open: needs a partner |
| 2 | A new decision for the same invoice mints a new permit: no business-level duplicate prevention | **Done** (ADR 0030): the receiver claims a declared transaction key once; uncertain answers and crashes hold it until reconciled (`tools/receiver_transactions.py`). Open: outcomes are not in the signed receipt chain; one receiver host |
| 3 | No failover, backup/restore, KMS-in-cluster or load evidence on the intended deployment | Open: needs the deployment |
| 4 | Lineage reads were unbounded | **Done** (#194): paged like the lists |
| 5 | Release process never exercised | **Done**: v0.4.0, v0.5.0, v0.6.0, v0.6.1 and v0.6.2 released and verified; tags must be signed by a listed release manager (#196) |

## Receiver gate: presenter identity (shipped, ADR 0022)

Shipped: per-agent mTLS client certificates, the key pinned per agent in
`PV_PRESENTER_BUNDLE`, bound into permits (spec 0.2) and checked by the gate
before the ledger. The receiver kit serves mTLS only and attaches the
revocation list (ADR 0027), and the secure profile requires the presenter
bundle (ADR 0028). Still open:

- The receiver kit's ledger is SQLite: run one receiver host. The ledger code
  also runs on PostgreSQL (ADR 0049, step 1), but the kit cannot be configured
  for it yet.
- No CRL/OCSP at the gate; a removed key's outstanding permits live until
  expiry (one minute by default).
- The sidecar does not refuse locally when a permit names a different
  presenter; the gate does.
- The treasury demo still uses plain HTTP on loopback.

## Policy replay: library only

`agent_dna.policy_replay.PolicyReplay` re-evaluates a policy over sealed
decisions with opt-in retained inputs (`PV_REPLAY_FIELDS`). There is no
API endpoint; a deployment calls it in process against its stores. The
treasury demo does exactly that.

## Approvals: people and directories

Shipped: a signed approval bound to one action (ADR 0020), quorums and roles
from an operator file (ADR 0031), and an approval by the person a delegation
chain acts for (ADR 0067). The separate [approval desk](../deploy/procurement/PACK-3-IDENTITY.md)
adds sign-in and directory provisioning from source. Still open:

- The [Okta test plan](../deploy/procurement/OKTA-TEST-PLAN.md) has no live
  results.
- The desk has not run on Kubernetes, across hosts or through a database
  failover, and it is not in the wheel or the image.
- The stock runtime does not detect one person holding two approver keys. The
  desk relies on a person mapping that an operator maintains.

## Between organisations

Shipped: checkpoint exchange between two organisations (ADR 0072) and tested
distribution of revocations. Admission across organisations (ADR 0071) is
library code with a local demo. Open: an API route for it. Peer gossip is a
non-goal.

## Not in the product

Sanctions and watchlist screening, beneficiary name matching, and board
approval workflows are outside the product. A hard cap is a block; what
happens above it is the customer's process.
