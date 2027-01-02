# What We Do NOT Claim

PrivateVault AI (Pentaprime Solutions, Inc.) · Decision Security Runtime · updated December 2026

This page exists because a vendor's claims should be as verifiable as
its cryptography. Where we can't back a claim with a test, a public
artifact, or a third-party attestation, we say so directly here
rather than leave it ambiguous.

## Managed Wasm workload lab

Only modules admitted by the local broker in `demos/workload_gate/` are
covered. There is no interception of native processes, cluster-wide
admission, host egress filtering, multi-host failover or live cloud proof.
In `tests/test_workload_gate.py`, the two keys for a request are synthetic
and the witness runs on the same host. Compute and GPU budgets account for
admitted lease time. No GPU utilization or hardware isolation is certified.
The training store and encrypted outbox are local. No external dataset,
model registry or delivery service is covered. See the
[lab boundary](../demos/workload_gate/README.md).

## Human identity pilot limits

The [approval desk](../deploy/procurement/PACK-3-IDENTITY.md) is a separate
deployment that runs from source: one worker on SQLite, or several replicas on
PostgreSQL. Two replicas are tested as local processes on one PostgreSQL server
(`tests/multi_instance/test_identity_replicas.py`). **We do not claim** that it
has run on Kubernetes, across hosts, through a database failover or against a
live Okta tenant; the [Okta test plan](../deploy/procurement/OKTA-TEST-PLAN.md)
has no live results yet. It relies on an operator-maintained person
mapping and successful delivery of directory changes. It cannot prove that a
person has no unlinked accounts, cancel previously issued permits or protect
a request sent to a different runtime. No certified SSO, SCIM interoperability,
automatic residency enforcement or published pilot SLA is claimed.

## Wire-binding scope

`pv-json-parameters/0.1` binds an authorized action to a deterministic JSON
request body. Generic connector and gateway contexts use
`pv-audit-only/0.1`; they preserve policy decisions and audit evidence but
cannot mint execution permits. Caller-supplied context cannot upgrade
that marker. MCP envelopes/framing and the HTTPS gateway's request frame
need their own transport contracts before claiming this permit path.

Historical five-field context digests are reproducible for audit. Their
original bytes remain unchanged and they cannot authorize new execution.
This does not make legacy permits or witnesses executable under the new
serializer contract. See ADR 0017 and `tests/test_wire_action_binding.py`.

## Console and package scope

The console marks the chain verified only for a positive chain integrity
result from the server. Completeness and signature checks need separate
evidence. Blocked and divergent counts cover the first page for this caller.
A plus sign means that the response contains a continuation cursor.

The wheel inventory lists locked dependencies for a default installation.
The image has a separate inventory including the default PostgreSQL and
AWS extras. Custom package arguments require a separate build record.
See the [release checklist](RELEASE-CHECKLIST.md).

## Certification

**We have not applied for SOC 2 Type II or ISO/IEC 27001
certification. Neither is in progress.** As a pre-seed company,
formal third-party attestation is a post-funding milestone, not a
current claim.

What exists today, verifiable directly:

- An independent audit verifier with standard-library chain mode and
  optional trusted Ed25519 verification. Neither mode imports the producing
  runtime. See [drp-spec](https://github.com/LOLA0786/drp-spec) and
  `tools/verify_records.py`.
- Signature verification was self-attested before v0.3.0: the public key
  inside each envelope was accepted without an external trust anchor.
  v0.3.0 added explicitly pinned keys across the runtime, API, manifests and
  independent verifier.
- 6980+ automated tests, run in CI on every commit
  ([workflow](https://github.com/LOLA0786/privatevault-agent-dna/actions)).
- Hashed API-key authentication (SHA-256; keys are never stored, only
  their hashes).
- Fail-closed enforcement: any internal fault — a buggy scorer,
  invariant checker, authorizer, or evidence source — becomes a
  deterministic BLOCK, never a silent pass or an unhandled crash.
- MCP support, two distinct layers: (1) the `privatevault-gate` MCP
  server, whose `pv_exec`, `pv_write_file` and `pv_http_request` run
  only after an allow and whose `pv_decide` is advisory (the earlier
  six-tool Python server was retired to `experimental/legacy_mcp/` in
  July 2026); (2) transport-level
  enforcement — any MCPServer wrapped by our connector routes
  EVERY tools/call through the full precedence line before the tool
  executes, with per-session agent identity over streamable HTTP
  (Authorization bearer) and signed refusals in-band
  (`tests/connector/`). Not yet load-tested under high concurrent
  MCP client counts.
- No production secrets in source control (git history has been
  scrubbed of a prior exposure and rotated; `PV_RECEIPT_SIGNING_KEY`
  and `PV_API_KEYS_FILE` are environment/file-based, never committed).

If a completed SOC 2 or ISO certification is a hard procurement gate
for your organization, we will tell you the honest timeline rather
than claim readiness we don't have.

## Determinism

**We do not claim proof-theoretic soundness.** Our deterministic
layers (L0 enterprise constraints, L1 behavioral invariants) are
evidence-checked predicates and capability set-membership/transition
contracts — not a formally verified rule system. The claim is
**replayability**: identical inputs against the same policy version
produce the same verdict, reproducible by an auditor from the record
alone, with zero model inference in the decision path. That is a
narrower, checkable claim, and we prefer it to a broader one we
couldn't stand behind.

## Deployment maturity

**Multi-writer safety to one datastore is now shipped and tested**
(atomic chain-head transactions, thread-local SQLite connections
after a real shared-connection cursor race was caught by our own
suite, root-caused, and pinned —
`tests/test_multi_writer_safety.py`,
`tests/test_connection_thread_safety.py`). Chain state survives
process restart (test-covered).

**PostgreSQL decision ledger (`PV_DATABASE_URL`) is shipped and tested
against a live server** (`tests/test_pg_store.py`): byte-identical export
versus SQLite, no chain fork under 20 concurrent writers, single-use
consume and approval claims under races, one mint per decision, and
suspension and execution-outcome ordering enforced by transaction
advisory locks (each lock is proven necessary by a test that fails
without it). Grant spend and grant revocation also live in PostgreSQL
when it is configured (`tests/test_pg_grants.py`): 20 concurrent spends
from two separate instances never exceed the budget (the row lock is
proven necessary by that test), and a revocation suspends permits already
minted. The lineage and circuit-breaker ledgers run the same code on
PostgreSQL through a compatibility layer that keeps SQLite's one-writer-
per-ledger rule with an advisory lock (`tests/test_pg_ledgers.py`): breaker
results and log hashes match SQLite, a volume cap holds under 20
concurrent reservations from two instances, and a lineage chain written
from two instances never forks (both fail without the lock). Each agent's
drift baseline and the cross-agent (CABI) windows are shared in PostgreSQL
as well (`tests/test_pg_shared_state.py`): an initiate on one instance and
a self-approval on another are caught, where per-process windows let them
through, and when the two race, at least one of them is blocked (with
per-execution serialisation removed, most racing pairs both pass).
**A Helm chart is shipped and installed in CI** (`deploy/helm/privatevault`):
two replicas on PostgreSQL with the secure profile, non-root, read-only
root filesystem, no capabilities, disruption budget, NetworkPolicy; unsafe
configurations (several replicas on SQLite, SQLite without a volume, the
secure profile without trust roots) are refused at render time. CI installs
it on kind and runs `helm test` and `tools/verify_deployment.py` against the
running pods. **We do not claim** it has run on a managed Kubernetes
service, behind a production ingress or with KMS keys from inside a cluster.

**Ledger backups prove their restores** (`agent_dna/backup.py`,
`docs/operations/BACKUP.md`): a backup is a dump plus a (signable) manifest
fingerprinting every table from the same snapshot; a restore goes only into
an empty target and is reported verified only if every table matches and
every decision chain verifies. CI backs up a PostgreSQL ledger while it is
being written and restores it into a fresh database
(`tests/test_backup.py`). **We do not claim** point-in-time recovery (that
is the database platform's), scheduled or off-site backups (deployment), or
protection against an operator holding both the database and the backup key.
After a restore with this tool, nothing that was signed before it counts
(`tests/test_restore_point.py`, ADR 0086). **We do not claim** that a server
notices a disk snapshot that is put back without `PV_MINT_NOT_BEFORE`, or that
it asks anybody outside whether an old approval still stands.

**Two API processes on one PostgreSQL are tested in CI**
(`tests/multi_instance/test_two_processes.py`): concurrent spends across
both never exceed a budget, one decision mints one permit, a self-approval
on the other process is blocked, killing a process mid-load never
overspends, and a database outage fails every request closed within the
connection timeout and recovers. Separation holds only for covered flows
where enforcement is enabled and verified. **We do not claim horizontal
scaling or production load**: the only latency figures
(docs/benchmarks/MULTI-INSTANCE.md) come from one 2-vCPU VM running
everything, which is CPU-bound; there is no multi-host run, soak test or
PostgreSQL failover test, and audit reads load the ledger per call.

**Signature envelopes persist with their records.** A record and its
envelope are committed in one store transaction and both survive restart
(`tests/test_transactional_persistence.py`).

## Shell commands (shell guard)

For capabilities listed in `PV_SHELL_CAPABILITIES` (default `shell.exec`) the
runtime parses the command itself and derives `evidence.shell`; callers
cannot supply it (`/v1/decide` refuses the key, the monitor replaces it).
Built in, with no policy: unparseable commands, code the runtime cannot see
(`sh -c`, `python -c`, `eval`, `$(...)`, a shell reading stdin), network
tools handed credential-like files, and credential-like files being copied,
linked, packed, re-encoded or redirected to another file are blocked. Policy rules can match every
program the command would run via `any_in` / `any_not_in` on
`evidence.shell.executables` (`examples/config/shell-policy.json`).

What this does **not** claim:

- It is static analysis of the command text, not a sandbox. A script file
  (`python script.py`, `make`, `npm run`, `git` hooks/aliases) runs code the
  guard never sees; only an allowlist of programs bounds that.
- It sees only the arguments it is given. A wrapper that sends `{"verb":
  "ls"}` and then runs something else is outside the guard; send the real
  argv (`argv`, `command`+`args`, or the command string).
- Tool names other than the configured shell capabilities are not parsed.
  Name your MCP shell tools in `PV_SHELL_CAPABILITIES`.
- Credential detection is a filename and variable-name heuristic (`.env`,
  keys, `~/.ssh`, `~/.aws`, `/proc/*/environ`, `$API_TOKEN`-style variables,
  bare `env`/`printenv`) plus, since 2026-10-19, content patterns: public
  token formats (AWS, GitHub, GitLab, Slack, Stripe, OpenAI/Anthropic,
  Google, npm/PyPI, JWT, PEM private keys, credentialed database URLs),
  `KEY=VALUE` lines whose key names a secret, and (literal arguments only)
  32+ character mixed-case random strings. Content is checked in literal
  arguments always, and in files only with `PV_SHELL_WORKDIR`. It is still
  not data-loss prevention: a custom-format secret, an encoded one, or a
  value shorter than 8 characters is not recognised by content. A secret that already sits under
  an innocent name (a symlink or copy made outside the guard) is not
  recognised by name; the example policy's approval gate on network tools is
  what stops it, so an approver who allows it would leak it (external retest
  2026-10-16, E06/E11).
- Optional same-host checks (off unless the operator sets them):
  `PV_SHELL_WORKDIR` (the agent's working directory on the guard's host)
  makes the guard resolve each existing path to its real path (symlinks,
  `--upload-file` via a symlink), compare inodes with the configured secret
  files (hard links), read `curl -K/--config` files, and read a script file
  handed to an interpreter (`python3 up.py`, `sh s.sh`) and flag it
  (`SHELL_SCRIPT_SECRET`) when its quoted strings name a credential-like
  file. `PV_SHELL_SECRET_FILES` (comma-separated `KEY=VALUE` files such as
  `.env`) adds value-based detection: a file whose contents include a known
  secret value, a literal secret value in the arguments, and `$VAR` where
  `VAR` is a key in those files, is named in `PV_SHELL_SECRET_VARS`, or holds a
  known secret value in the guard's own environment. Limits: the guard reads
  its own filesystem and environment, so this is only meaningful when it
  runs on the same host (or container) as the agent; values shorter than 8
  characters are ignored; script inspection is a string scan, not
  execution, so a script that builds the path at run time is not caught;
  an unreadable `curl -K` file is treated as code the guard cannot see.
- With `PV_SHELL_WORKDIR`, a script handed to an interpreter is BLOCKed when
  its inspected content deletes or truncates files (`shutil.rmtree`,
  `os.remove`, `Path.unlink`, `FileUtils.rm_rf`, `fs.rmSync`, `rmtree`, a
  quoted `rm ...` passed to `subprocess`/`system`, or, for shell scripts, any
  destructive program after parsing the script like a command):
  `SHELL_SCRIPT_DESTRUCTIVE`. `PV_SHELL_ALLOW_DESTRUCTIVE_SCRIPTS=1` lifts the
  guard rule only; `evidence.shell.destructive` stays true for policy. A
  script that is missing, not a regular file or over 1 MiB is BLOCKed as
  `SHELL_SCRIPT_UNINSPECTABLE`. Pattern matching, not execution: a script
  that deletes through an API not in the list, or builds the call at run
  time, is not caught.
- Time of check vs time of use: with `PV_SHELL_WORKDIR`, every file the guard
  read is pinned (real path, SHA-256 of the whole file, the argv tokens that
  named it) in `evidence.shell.pinned_files`, which the decision record seals
  (`shell_guard` evidence item). `agent_dna.shell_pin.run_pinned(arguments,
  decision)` runs nothing unless the record's seal verifies, it is an ALLOW,
  and its `arguments_digest` is that of `arguments`, so only the decided
  command runs. It takes the pins from that record, copies each pinned file
  into a private 0700 directory, verifying the hash of the bytes it copies,
  points the argv at the copies, then runs; any change, symlink swap or
  partial pin refuses (`PinMismatch`). The seal proves the record is intact,
  not who issued it: the executor must take `decision` from its own
  `/v1/decide` response. This protects only executors that call it; a
  shell-string action is verified, not rewritten; files a script imports or
  opens at run time are not pinned; a script run from the private copy sees
  that directory as its own (`__file__`, `sys.path[0]`).
- The guard reads, pins and reports only files whose real path is inside
  `PV_SHELL_WORKDIR`. A file named outside it (absolute path, `..`, or a
  symlink) is checked by name and inode only, never opened, and a script
  outside it is uninspectable (BLOCK). It opens regular files only, without
  following a final symlink or blocking on a FIFO, and at most 64 files and
  128 MiB of hashing per request; a pin the budget cut short refuses
  execution. Files in `PV_SHELL_SECRET_FILES` are read for values, never
  pinned or reported (`tests/test_shell_guard_confinement.py`).
- Without a policy, plain destructive programs (`rm`, `/bin/rm`, `env rm`,
  `xargs rm`, `mv`) are visible in `evidence.shell` but not blocked; that is
  the policy's job (`examples/config/shell-policy.json`).

An ungranted capability is `require_approval` from the authorization level.
`PV_NO_APPROVER_FALLBACK` has one mode, `deny`, and that is the default.
Deny keeps the hold: it does not become an allow. The reason says so when
no approver bundle is pinned. A pinned approver leaves the reason
unchanged, and a signed approval from that approver is what turns the hold
into an allow. `allow` and `queue` are not modes. Under `PV_SECURE_PROFILE`
(or `PV_UNGRANTED_DECISION=block`) the authorization level itself is a hard
BLOCK that no approval can turn into an ALLOW
(`tests/test_no_approver_fallback.py::test_the_default_is_deny_and_keeps_the_hold`).

A network URL in an action argument (http, https, ws, wss, ftp, gopher) is
denied when the target is a private, loopback, link-local, shared
(`100.64.0.0/10`) or site-local (`fec0::/10`) address, or a cloud-metadata
address, including decimal, hex and octal IPv4, IPv4 written inside IPv6,
and the spellings `http:/…` and `http:…`. The host is percent-decoded
first (`agent_dna/url_guard.py::block_internal_targets`,
`tests/test_url_guard.py::test_internal_url_targets_are_denied`). Names are
not resolved on decide, so a hostname that is not a known metadata or
localhost name is not denied here. `file:` and `postgresql:` are not
checked. A URL nested deeper than 32 levels is not scanned and that limit
is not itself a block. A URL inside a larger string, a shell command, and
a redirect after the decision are not covered. The sealed bound destination
is the system of record and is not checked
(`tests/test_url_guard.py::test_a_bound_private_destination_still_allows_and_can_mint`).
`network.allow_targets` and `network.block_internal_targets: false` are the
opt-outs.

## Capability grants

**We do not claim mid-session grant rescoping is shipped.** Delegation
chains are checked on `/v1/decide` when `PV_DELEGATION_FILE` is set; what
that covers and what it does not is in
[MULTI-AGENT-SECURITY.md](MULTI-AGENT-SECURITY.md). Approval binding is
shipped as ADR 0020: a signed, single-use
`approval_v01` artifact from an operator-pinned approver, bound to the
exact execution action and subject to separation of duties, turns a policy
or authorization REQUIRE_APPROVAL into an ALLOW whose permit names the
approval (`tests/test_approval_bridge.py`,
`tests/test_api_approval_bridge.py`). Since ADR 0031 an operator
approval policy (`PV_APPROVAL_POLICY_FILE`) requires N distinct approvers
per capability, each holding a listed role, with required roles filled by
different people; the artifacts are claimed all or none and the permit
names the set (`tests/test_approval_quorum.py`). Since ADR 0067 a rule can
also require, for an action under a delegation chain, one approval from
someone the policy names for the chain's root, besides its own quorum
(`tests/multi_agent_security/test_root_approval.py`). Not claimed: approval of
drift or consensus escalations; roles from SSO/OIDC/SAML or SCIM (roles
come from the policy file); detecting one human holding two
credentials under different principals; an approval that names the chain
it was given under (it binds the action, and is judged against the chain
the decision is made under); or stand-ins signed by the root (the policy
file names them). What is shipped and tested for grants:
grants with expiry, revocation, and cumulative budget, with failures
naming their specific condition (e.g. "grant expired," "grant revoked
by security@corp," "budget exceeded"). Amounts on the grant-budget and
circuit-breaker paths are coerced to `Decimal` before any spent or
breaker-row mutation; bool, NaN, ±inf, negative, non-numeric, and
over-ceiling values BLOCK with `INVALID_AMOUNT`
(`tests/test_amount_coercion.py`). Budgeted grants and amount-capped
breakers also reject omitted, `None`, and empty amounts with
`INVALID_AMOUNT` before any mutation
(`tests/test_amount_requirement.py`). Grant spend is durable: it
survives restart and two workers draw on one budget
(`tests/test_grant_spend_durable.py`; on PostgreSQL across instances,
`tests/test_pg_grants.py`). A decide refused after the engine charged a
grant gives the spend back; only a sealed ALLOW keeps it (ADR 0046,
`tests/demos/test_live_checkout_grant_spend.py`). An ALLOW that is never
sent keeps its spend. Revocation history is reconstructable from the
audit trail alone. Delegation is built: authority passed from one agent to
another can only narrow, with a cumulative budget, argument constraints and a
depth limit, enforced on `/v1/decide` when `PV_DELEGATION_FILE` is set (ADR
0042, `tests/multi_agent_security/test_delegation_v2.py`). Rescoping an issued
grant in place is not built.

**A capability covers only the operations the operator declared** (ADR
0025). `PV_OPERATIONS_FILE` maps each capability to its transport,
destination, `METHOD path`, credential audience, resource and a parameter
schema. A bound request outside that is a sealed BLOCK at decide and refused
at mint; under the secure profile, minting without the file is refused
(`tests/test_operation_registry.py`). **We do not claim**: path templates
(routes are exact strings); that the registry's digest is inside the signed
permit (it is in the mint response); or that a wrong entry in the file is
caught. The file is operator configuration, and reviewing it is the control.
Without the secure profile and without the file, a capability is still not
bound to its operations.

## Behavioral accuracy

**We do not claim our drift-detection accuracy figures apply to your
environment out of the box.** Behavioral profiles in our reference
deployment and demos are trained on clearly-labelled synthetic
execution traces. Thresholds are synthetic-calibrated until profiled
on a customer's real execution history — which is explicitly the
first phase of our pilot process, not an afterthought.

## Multi-agent capability

**Multi-agent consensus (signed, weighted quorum voting) is wired into
the live precedence order.** What a passing quorum proves, and what it
does not:

- The voter roster, each voter's weight and Ed25519 public key, and the
  threshold are pinned by the operator in `PV_CONSENSUS_FILE`. The caller
  supplies votes only; a `threshold` or `trust_scores` field in the request
  is refused. Until 2026-11 those values arrived with the votes, so the
  submitter chose its own quorum rules.
- Every vote is signed for one exact action: the service recomputes the
  action id from the agent, capability and arguments under decision. Votes
  for another action, or for the same action with a changed argument, count
  zero.
- The threshold must exceed half the roster's total weight unless the
  operator opts out, so votes the submitter withholds cannot change the
  outcome.
- Absent vote evidence is skipped, never passed, unless the capability is
  listed in `required_for`, where it is a hold. A shortfall escalates to
  REQUIRE_APPROVAL; consensus never BLOCKs on its own.
- **Without `PV_CONSENSUS_FILE` no vote can be verified.** Supplied vote
  evidence is then held, and consensus adds no approval path. The
  composition manifest (`GET /v1/runtime`) says which state a deployment
  is in.
- Single-use tracking of a cleared quorum is per process unless the
  runtime has a shared ledger: PostgreSQL when `PV_DATABASE_URL` is set, or
  the SQLite file named by `PV_CONSENSUS_NONCE_DB`. Then it holds across
  replicas and restarts. Replica clocks more than 300 seconds apart can
  still let a spent vote be used again.
- `require_distinct` can demand that approving voters span distinct models,
  providers or operators. It runs over what the operator declared in the
  roster; independence is not measured.
- Voters are keys. Nothing here shows that the reviewers behind them are
  independent of each other or of the acting agent.

Tests: `tests/test_consensus_checker.py`,
`tests/test_api_completeness_and_quorum.py`, `tests/test_secure_quorum.py`,
`tests/multi_agent_security/test_quorum_hardening.py`. Delegation chains and
mutual checkpoints, and what they do not cover:
[MULTI-AGENT-SECURITY.md](MULTI-AGENT-SECURITY.md).

**Cross-agent invariants (topology, temporal-ordering, authority)
are now wired into the live connector enforcement path** as an
escalation-only post-decision check: a violating interaction window
can escalate a verdict (allow -> block/require_approval), never relax
one, and escalated verdicts are chained and signed
(`tests/connector/test_cross_agent.py` — maker!=checker dual-control
proven through the connector). Honest scope of that claim:

- **Correlation is declared, not inferred.** Cross-agent evaluation
  requires the caller to supply an `execution_id`; uncorrelated calls
  get the full single-agent precedence line and breakers, but no
  cross-agent evaluation. We do not claim to detect coordination
  across calls we were not told are related.
- **Group circuit-breaker membership is declared config, not
  behavioral inference.** The distributed-drain trip (N agents
  jointly exceeding a group volume cap, each individually under its
  per-agent cap — `tests/test_group_breaker.py`) enforces stated
  swarm structure. Groups are declared in `PV_BREAKER_GROUPS_FILE`; a
  malformed file refuses startup, and the trip is proven through the
  production decision path
  (`tests/test_breaker_groups_config.py::test_swarm_under_per_agent_cap_is_blocked_through_production_engine`).
  An agent not listed in any group is not aggregated, and does not stop with a team that
  stops together (`tests/test_team_stop.py`, ADR 0085). A group cap written as a bare
  number does not see a payment without an `amount`; one in a currency (ADR 0077)
  refuses it. Detecting undeclared coordination is a
  drift/anomaly problem, and we do not claim the deterministic
  breaker solves it.
- **Agent roles and tool targets are declared config.**

**Loop discovery does not infer hidden agent activity.** It deterministically
analyzes strict events supplied at the authority boundary and detects circular
delegation/approval, authorization reuse, malformed causal ancestry, and
recursive canonical actions. It does not prove collusion, discover actions
that bypass telemetry, or establish that bytes reached a remote peer; dispatch
witness and closure evidence remain separate controls.

## Offline Discovery Loop

**We do not claim discovered candidates are safe to deploy automatically.** A
`PROPOSE` result means that a policy candidate passed declared assertions,
additive replay, the configured divergence budget, a committed adversarial
corpus, and supplied structural probes. It still requires a named policy owner,
normal PR review, and the policy-change gate. The runner cannot install policy.

The priority score is a deterministic triage heuristic, not a learned score or
scientific validation metric. Wilson intervals describe only the committed
corpus. Synthetic or operator-authored attack/benign labels are not independent
ground truth and do not establish production detection accuracy. Optional
`pv-validation/1` results remain advisory-only. Experimental Hodge and
authority-reachability analyses do not gate proposals until their schemas and
independent verifiers are stable.

## PrivateVault Audit connector (OAuth)

We DO ship: OAuth 2.0 sign-in for the read-only audit MCP connector (DCR,
PKCE S256, single-use codes, rotating refresh tokens, audit-scope-only
keys, redirect allowlist). We do NOT claim: durable token storage (state
is in memory; a restart signs users out; one process per deployment),
Client ID Metadata Documents (Claude falls back to DCR), enterprise SSO,
rate limiting of sign-in attempts, or a Claude connectors directory
listing (not submitted or reviewed).

## Connector & transport security

**We do not claim transport encryption.** Connector identity binds
agents to API keys carried as HTTP bearer headers; the connector does
not terminate TLS. Deploying without TLS in front of it sends keys in
plaintext. TLS is the deployment's responsibility and we say so
rather than imply otherwise.

**`rotate_and_record` does not install the new seed.**
Caller-provisioned `new_seed_hex` can produce a verified rotation
envelope and public metadata
(`tests/test_key_rotation_provisioned.py`). That path does not make
the new private key the active signer and does not update
`PV_TRUSTED_PUBLIC_KEYS`. Omitted seed fails closed.

**Envelope custody stores a wrapped seed.** `agent_dna/envelope_custody.py`
(ADR 0066) can hold an Ed25519 or ML-DSA-65 seed in a local scrypt
file, under an AWS KMS data key, or under HashiCorp Vault Transit.
The file is mode 0600. Rotation keeps every earlier public key, so a
record signed before the rotation still verifies
(`tests/test_envelope_custody.py::test_rotation_keeps_old_records_verifiable`).
Signing unwraps the seed into the process. This is not a key that
stays inside KMS or Vault, and a host that can read process memory
can still copy it. The AWS and Vault tests use stand-in clients, not
live services. Google Cloud KMS envelope wrapping is not wired.
`PV_SECURE_PROFILE` does not require a `custody:` reference.

**Signing keys can live in AWS KMS or Google Cloud KMS** (ADR 0023,
`agent_dna/key_custody.py`): the execution signer, the decision receipt
signer, the dispatch witness and the receiver kit's receipt key accept an
`awskms:` or `gcpkms:` reference. Signatures are pure Ed25519, identical
to what the same key signs locally; each one is verified against the key's
public key before use, a key the trust bundle does not pin is refused, and
a KMS outage refuses the mint without stranding the decision
(`tests/test_key_custody.py`, `tests/test_authorize_kms.py`). **We do not
claim** a live-KMS test in CI (requests are checked against AWS's
published API model and a Cloud KMS stand-in; `tools/kms_smoke.py` is the
operator's live check), HSM attestation, or protection against a
compromised API host signing while it holds the KMS permission. On AWS a
permit larger than 4096 bytes canonical is refused rather than pre-hashed.

**The MCP adapter uses a private SDK dispatch surface**:
`MCPServer._tool_manager`. The supported range is `mcp>=2.2,<3`, with
SDK 2.2.0 locked and tested. SDK private APIs can change; the integration
tests cover allowed calls, signed refusals, and identity isolation in
legacy and modern protocol modes (`tests/connector/test_mcp_adapter.py`,
`tests/connector/test_mcp_http_identity.py`). Future SDK compatibility
requires those tests to pass.

The public `guard_fastmcp` function name is retained, but callers now pass
an SDK 2.2+ `MCPServer`. SDK 1.x servers are not supported. HTTP calls require
their own bearer key; an anonymous HTTP request cannot inherit the static
key reserved for stdio or in-memory calls. HTTP tests use the public
`httpx2.AsyncClient` API rather than an SDK-private HTTP client factory.

## Exact-byte egress (what the sidecar guarantees)

**`ExactByteHttpDispatcher`** with a sidecar-owned transport
(`agent_dna/connector/adapters/exact_byte_http.py`) is the production
how-you-actually-send path after mint. The deployment pins
`PV_EXECUTION_TRUST_BUNDLE_FILE` at startup. Callers cannot select a
trust root, a TLS peer identity, or a send callback at dispatch time.

Verification is **two-stage**. Stage 1 is offline: destination, wire
bytes, and non-peer fields are checked against the pinned bundle
**before any network connection is opened**. Credentials are bound to
an allowlisted destination and `credential_audience` next. Only then
does the sidecar open a **per-dispatch** TLS session. Stage 2 checks
the observed peer certificate DER against the authorization, consumes
the permit, transmits the frozen `bytes` object, stamps `observed_at`
after the body is written, signs the dispatch witness, stamps
`closed_at` after the HTTP response is observed, and signs closure
with that status (`tests/connector/test_exact_byte_http.py`,
`tests/connector/test_sidecar_tls.py`).

When egress is routed through the production sidecar, it guarantees
(in order):

- serialize / freeze the outbound buffer;
- offline-verify the execution authorization (no socket yet);
- bind credentials only if destination and audience are allowlisted;
- TLS handshake on a connection owned by that dispatch; peer identity
  is the authenticated certificate DER;
- verify the observed TLS peer against the authorization;
- atomic single-use consume (at-most-once: a burned permit is not
  retried);
- transmit that same `bytes` object;
- only after a completed send: sign a dispatch witness and closure
  over the body, TLS peer, and HTTP status the sidecar independently
  observed.

Outcomes: `NOT_SENT` / `CONTROL_FAILURE` (send never began);
`EXECUTED` (verified witness + closure); `INDETERMINATE` after
transport invocation begins (`tool_executed=None`, `retryable=False`).
An arbitrary `SendFn` is test-only and does not prove bytes on the wire.

The permit's validity window is judged by the sidecar's own clock, which
the caller cannot set (`ExactByteContext.at_time` is informational). There
is no skew tolerance at the sidecar: a sidecar clock behind the mint host
refuses a fresh permit as not yet valid until the clocks agree. Keep both
hosts on NTP; the only leeway is granted at mint time, bounded to 30 s via
`PV_AUTHORIZATION_NOT_BEFORE_LEEWAY_SECONDS` (default 0), and it never
extends `expires_at`
(`tests/connector/test_exact_byte_http.py::test_sidecar_clock_is_strict_and_stamps_the_evidence`,
`tests/test_authorize_window_config.py`).

This class is an **in-process sidecar**. In-process is not complete
mediation. Complete mediation requires deploying it as a separately
isolated **sole-egress** service plus network policy that denies the
agent any other outbound path.

**Integrators must still:**

- route every consequential egress through this sidecar (or another
  adapter that passes `tests/test_adapter_conformance.py`);
- keep the witness signing key independent of the EA mint key;
- treat `INDETERMINATE` as a burned permit (do not auto-retry, and
  do not remint from the same decision; administrative recovery is
  deferred);
- pin `PV_EGRESS_ALLOWED_DESTINATIONS` and
  `PV_EGRESS_ALLOWED_AUDIENCES` before attaching upstream credentials;
- enforce sole-egress + host network policy; this library cannot stop
  a raw socket that never calls the dispatcher.

**We still do not claim complete mediation** for effects that never
call the sidecar (see below).

**We do not claim a production core-banking integration.** This is an
open-source core in a lab, a single instance, no production data, no
Tier-1 deployment. No regulator has reviewed it. Evidence:
`tests/pilot/test_fineract_enforcement.py`.

## Compliance

**We do not claim compliance.** A signed, tamper-evident decision
record is evidence that a specific decision was made, when, under
what conditions, and why. It is not a substitute for your own
regulatory or legal analysis, and we will not represent it as one.

## Execution authorization binding residuals

**`POST /v1/authorize` now refuses to mint without a sealed ALLOW**
referenced by `decision_id` and/or `record_hash`, with distinct reason
codes for missing reference, absent decision, non-ALLOW, agent
mismatch, and digest/action mismatches
(`tests/test_authorize_binding.py`). **Single-use consumption is
recorded in a durable SQLite ledger** keyed by
`execution_authorization_id`, claimed atomically on successful verify
(`tests/test_consume_ledger.py`). **One ALLOW mints at most one live
stored permit:** the first valid `/v1/authorize` writes a SQLite mint
claim keyed by `decision_id` (`UNIQUE` + `BEGIN IMMEDIATE`). Identical
authenticated replay returns the stored authorization bytes (same
`execution_authorization_id`, nonce, signature). Changed action,
arguments, wire digest, destination, audience, peer, tenant, agent,
or authenticated principal hard-refuse with
`AUTHORIZE_PERMIT_BINDING_CONFLICT`. A consumed, expired, or
INDETERMINATE permit is not replaced
(`AUTHORIZE_PERMIT_ALREADY_CONSUMED`, `AUTHORIZE_PERMIT_EXPIRED`,
`AUTHORIZE_PERMIT_INDETERMINATE`; `tests/test_authorize_mint_claim.py`,
`tests/test_authorize_indeterminate_race.py`). Replay returns the
stored authorization together with the stored original trust bundle;
legacy rows missing that bundle fail closed
(`AUTHORIZE_PERMIT_TRUST_BUNDLE_MISSING`;
`tests/test_authorize_trust_bundle_replay.py`).

**Administrative remint recovery is deferred.** There is no
`/v1/authorize/recover` (or equivalent) in this release. A burned,
expired, or indeterminate mint claim stays fail-closed until a
recovery authorization model is separately designed and reviewed.

## Caller-controlled enforcement residuals (F-03 / F-04 / F-05)

**Production composition attaches a deny-all `GrantRegistry` when
`PV_GRANTS_FILE` is unset** (not `authorizer=None`). Development
(`PV_ALLOW_NO_AUTH`) uses `OpenAuthorizer` and records
`authorization_mode=open` in decision evidence — operator opt-in, not
a request flag (`tests/test_caller_controlled_enforcement.py`).

**`PV_CROSS_AGENT_REQUIRE_EXECUTION_ID`** (default off; on in the
platform compose profile) fails closed for declared tool-target
capabilities without `execution_id`. **`PV_LOOP_EVENTS_REQUIRED`**
(same) refuses `/v1/authorize` without `security_events`.

Residual gaps we still do not claim closed:

- **Require-execution-id and loop-events-required default OFF** outside
  the platform profile for compatibility. An operator who leaves them
  off still allows callers to omit correlation / loop events; the
  decision evidence and composition manifest record that posture.
- **Organisation is not a DecisionRecord field (drp/0.1 / 0.2).** Mint
  checks `organisation_id` against the pinned trust bundle and
  `agent_id` against the sealed record + authenticated caller.
- **Wire and peer digests are not sealed at decide time.**
- **Library verify without a `consume_ledger` remains caller-attested**
  for consumption.
- **Mint-claim recovery is not shipped.** Consumed, expired, and
  INDETERMINATE permits cannot be replaced automatically. Operators
  must fail closed until a reviewed recovery API exists.
- **Complete mediation** remains unsolved: an agent that never calls
  `/v1/decide` is not controlled by these flags.
- **The Campfire black-box pack is a hosted interface**, not source
  and not proof that Campfire's real tool path is mediated
  (`docs/pilot/CAMPFIRE-BLACKBOX.md`, `tests/test_campfire_blackbox.py`).
  Replay/byte-mutation refusal is the reference exact-byte test, not a
  live partner dispatch test, unless that tool path is routed through
  the dispatcher.

## Latency and benchmark figures

**We do not publish precise latency or throughput figures without a
reproducible methodology attached.** Where we haven't measured
something in a way we could show our work on, we don't cite a number
for it.

---

## OPA integration boundaries

We DO ship: authenticated (bearer/mTLS) REST evaluation against a
customer's OPA on the enforcement path, fail-closed on every failure
mode, a bounded total latency budget, rule identity written into the
sealed record when the customer's Rego provides it, and a degraded
capability-allowlist bundle for air-gapped operation.

We do NOT claim: OPA cluster/HA failover, bundle signature
verification, or local Rego evaluation. The bundle path is a
capability allowlist, not a policy engine -- it can deny, it can clear
an explicitly allowlisted capability, and it fails closed on anything
else. If a customer's Rego does not return a rule identifier,
`policy_id` in the decision record is null; we do not infer one.

## Quarantined code (2026-07 audit)

We do NOT claim adversarial benchmark results. The former
`security_validation` suite contained adversaries that graded
themselves without invoking the runtime; it is quarantined in
`experimental/` and its numbers should be treated as void. The honest
adversarial harness is `tools/run_adversarial.py` against
`spec/adversarial/`, which exercises the real engine.

We do NOT claim a profile marketplace, PostgreSQL cluster store,
OPA cluster/TLS/version tooling, or a dashboard product. Placeholders
for these live in `experimental/` (dashboard: `dashboard/`, a UI
scaffold) and are excluded from the package;
`tests/test_quarantine.py` enforces the exclusion.

If something above changes — a certification starts, a feature ships,
a limitation is resolved — this page updates in the same commit as
the code that changes it. The git history of this file is itself part
of the audit trail.

PrivateVault AI (Pentaprime Solutions, Inc.) · privatevault.ai

## Model validation (pv-validation/1)

**We do not claim the advisory drift scorer is validated on real
production traffic.** The validation machinery (Wilson intervals,
AUC decomposition, calibration metrics, drift distinction — see
`docs/VALIDATION-MATH.md`) is itself fully tested and independently
verifiable, but until a customer pilot supplies independently
labelled real outcomes, any published report is computed on synthetic
labels and says so in `label_source_note`. We also do not claim ECE
is binning-independent (it is not; `n_bins` is recorded), nor that
segment metrics below the minimum sample count exist at all — they
are withheld by design. The validation layer can only ever TIGHTEN
enforcement at the drift level; we make no claim that it improves
detection, only that it honestly measures the advisory signal and
refuses to describe ranking scores as probabilities.

## Inline MCP gateway (Phase 2) — mediated egress, not complete mediation

**We claim mediated egress with detectable bypass for the MCP gateway
transport (`agent_dna/gateway/`), not complete mediation.**

What is shipped and tested (`tests/gateway/`):

- The client connects to the gateway as if it were the MCP server; the
  gateway holds upstream credentials and evaluates every `tools/call`,
  `resources/read`, and `resources/subscribe` before any bytes are written
  upstream. `resources/*` that read or subscribe are treated as
  consequential and gated through the same decide path
  (`tests/gateway/test_protocol_hardening.py`). A stdio upstream is
  spawned with an explicit environment allowlist, not a copy of
  `os.environ`; `PV_*`, cloud-provider, and `*_KEY`/`*_TOKEN` names do
  not inherit except the declared upstream credential
  (`tests/test_stdio_env_isolation.py`).
- DENY / REQUIRE_APPROVAL return MCP errors and never forward.
- Exact-byte binding on this transport: the gateway freezes the
  Content-Length–framed JSON-RPC payload it will write, digests those
  bytes with `sha256_bytes_digest`, and writes only that frozen buffer
  (`tests/gateway/test_mediation_adversarial.py`).
- In-flight `tools/call` requests are correlated by JSON-RPC id, not by
  arrival order. A response binds to the decision for *that* id. An id
  never sent is rejected and matches nothing. A duplicate client id
  while a call is in flight is refused. Duplicate ids from a malicious
  upstream do not cross-bind two decisions. Server-initiated requests
  and notifications arriving mid-call are not treated as responses
  (`tests/gateway/test_protocol_hardening.py`).
- `sampling/createMessage` is refused (never forwarded), including when
  the untrusted upstream initiates it. That method is a path from the
  server into the client's model.
- Methods not in the enumerated gated / passthrough / refused sets fail
  closed: they are not forwarded and the exact method name is recorded.
- Frame reading is bounded and mode-explicit (`tests/gateway/test_framing.py`):
  header ≤ 8 KiB, body ≤ configurable `max_message_bytes` (default 8 MiB),
  JSON nesting ≤ `max_json_depth` (default 32). stdio uses
  newline-delimited JSON (the MCP spec; CLI default) or Content-Length
  (`--framing content-length`, legacy clients), with the same caps in both;
  trailing bytes after a frame are retained for pipelining. The same size
  and depth caps apply to upstream bodies, not only client frames.
- Interoperability with the official MCP Python SDK (client and server) is
  tested end to end through the real CLI
  (`tests/gateway/test_gateway_mcp_compat.py`). Other SDKs and clients are
  not tested.
- TLS certificate verification is on by default for HTTP/SSE; starting
  with verification disabled requires the operator flag
  `allow_insecure_tls`. Cross-origin HTTP redirects are refused (they
  would substitute the sealed dispatch destination). An SSE/HTTP body
  that never ends hits the byte bound.
- Upstream process death, restart (new principal / identity), and
  graceful shutdown with calls in flight leave in-flight work
  indeterminate — never sealed `ok`. A client reconnect mints a new
  session and cannot complete another session's ids.
- Upstream timeout or client disconnect after the request was written
  records an execution outcome with DRP status `indeterminate` (detail
  still carries the `INDETERMINATE:` prefix for operators). It is not
  auto-retried and is never sealed as `ok`. An offline verifier can
  distinguish this from `error`. Allowed completions also bind
  `response_digest` (sha256 of the exact bytes returned to the client)
  on that same execution event when a response was witnessed.

Residual gaps we explicitly do **not** claim closed:

- **Bypass by reconfiguration:** an agent that already holds the
  upstream credential and points the MCP client at the real server is
  still unmediated. What is now fail-closed: the gateway always
  attributes its own session (`X-PV-Gateway-Session` /
  `PV_GATEWAY_SESSION_ID`); if the operator/upstream reports
  unattributed sessions, new sessions and in-flight forwarding stop
  (`MCP_BYPASS_DETECTED`). Without that report, bypass remains
  invisible. Complete mediation of the host is not claimed.
- **Non-MCP egress** other than the named `https-egress` transport
  (raw sockets, other protocols, cloud metadata) remains outside this
  gateway. `https-egress` covers one operator-named HTTPS URL with the
  same freeze/decide/verify story; it is not a generic HTTP forward
  proxy. Production entry is
  `python -m agent_dna.gateway --https-egress URL --capability CAP`
  serving `POST /egress` (not MCP JSON-RPC). Callers cannot retarget
  the named URL. Same-origin redirects are re-decided once; hop budget
  exhaustion is first-class `indeterminate`.
- **Exact-byte binding** is for the MCP gateway transport and the
  named HTTPS egress transport. The decide API still does not seal
  arbitrary wire digests at decide time for other callers.
- **HTTP/SSE residuals:** `http://` requires the operator flag
  `allow_insecure_http` (HTTPS-only by default). Same-origin redirects
  are re-decided (not followed silently) with a hop budget of 1;
  cross-origin redirects are refused. HTTP upstream restart at the
  same URL is still not observed as a new principal. SSE is still a
  byte bound, not a multiplexed session. Server-initiated
  notifications (progress, logging, elicitation, `roots/list`) are
  recorded and refused rather than delivered to the client.
- **Passthrough without a mintable decision** is limited to
  `initialize`, `notifications/initialized`, `notifications/cancelled`,
  `ping`, `tools/list`, `prompts/list`, `resources/list`,
  `resources/templates/list`, `logging/setLevel`. `prompts/get` is now
  gated. Production constructors set `undeclared_tool_policy=block`
  (no catalog or undeclared name → not forwarded). In-process tests
  default to `finding` unless the hardened flag is set.
- **`sampling/createMessage` is refused, not gated.**
- **Signed decisions (ADR 0035, 0038) need a pinned key.** With none (no
  `PV_DECISION_KEY` and no `decision-key.pub`) the hook refuses every call,
  unless the operator sets `PV_ALLOW_UNSIGNED=1`, which trusts any answer
  from an https or local API. The local pin is trust on first use; a server
  on another machine needs `PV_DECISION_KEY` set by the operator. A captured
  answer for the same call stays valid for the ten-minute clock window.
- **What a signed decision binds (ADR 0038).** It names the digest of
  Claude Code's whole tool input, including a file's new content and an
  edit's text, so an allow for one content does not cover another. The
  policy itself sees a write's path and zone, not its content: content is
  bound, not inspected. MCP inputs are sent whole up to 256 KiB and refused
  above that. Claude Code runs the input it showed the hook; we rely on
  that, as on Claude Code reporting its permission mode truthfully.
- **Coverage is the architectural limit.** Shell inspection reads command
  text against patterns; the OS sandbox protects only the paths it is
  configured with; the gateway and dispatcher protect only traffic routed
  through them. Full enforcement depends on the agent having no other way
  to act.
- **`pv verify` checks a log against keys on the same machine.** `pv up`
  keeps both seeds in `~/.privatevault`, and `pv verify` pins their public
  halves and the checkpoint it verified last, from the same folder. It shows
  the files match their signatures and that the log only grew since the last
  check; it does not stop someone who can write that folder, who could
  replace the keys and the kept checkpoint together. Checkpoints held by
  someone else do: a witness and the publisher, as the live refund demo
  runs them. An installed package brings its own copy of the standalone
  verifier, and `pv verify` says so when it uses it: an auditor takes theirs
  from the repository (`--verifier PATH`,
  `tests/test_plain_install.py::test_pv_verify_has_its_verifier`).
- **`pv claude` (ADR 0034) relies on Claude Code's own sandbox.** It covers
  Bash and the processes Bash starts, only when Claude Code is started with
  the settings file, and on Linux only where bubblewrap and socat are
  installed. Read, Write and Edit are governed by the hook and Claude Code's
  permission rules, not the sandbox.
- **The Claude Code plugin's zones and host classes (ADR 0033) come from
  tool input, not the kernel.** The hook resolves symlinks, and resolves a
  URL's host name and classes it by the worst address it gets back; the
  fetch resolves the name again, so a name that changes its answer between
  the two (DNS rebinding) is not caught. `touches` reads the command text, so a
  command that assembles a protected path at run time is not recognised
  (the shell guard's other checks still apply). The guard evaluates
  `$'...'` quoting and the `${NAME-word}`, `:-`, `=`, `+`, `#`, `%` forms of
  parameter expansion; substitution, substrings and case changes are left
  as written, and variables set by an earlier Bash call are unknown to it.
  Read and Grep are checked;
  Glob, which returns names only, is not. Commands allowed by policy
  (`pytest`, `python script.py` after inspection) run code Claude may have
  written (`tests/test_redteam_claude_code.py`).
- **`pv wrap` (ADR 0032) is not an operating-system boundary.** It keeps a
  server's credentials out of Claude Code's configuration and out of MCP
  traffic (redacted on the way back, refused on the way out), but the gateway
  runs as the user, and anything running as the user can read
  `~/.privatevault/mcp-secrets/`. The starter policy asks before shell
  commands that name a secret file; a command that reaches it another way is
  not recognised. Redaction matches exact values only. REQUIRE_APPROVAL is
  refused through `pv wrap` until a person runs `pv approve` for that exact
  call (ADR 0036); a hook prompt the user approves does not count
  (`tests/test_pv_wrap.py`).
- **`pv approve` (ADR 0036) keeps the approver keys on the agent's
  machine.** They are protected by PrivateVault's state folder (hook, OS
  sandbox), the terminal requirement and the shell allowlist, not by a
  second device; anyone at the keyboard can approve. One approver only;
  quorums need a hand-written bundle and approval policy
  (`tests/test_pv_approve.py`).
- **Correlation residuals:** unmatched/malformed frame floods can
  delay pairing until timeout. `resources/subscribe` freezes only
  `params.uri`.
- **DRP `indeterminate`** is a first-class execution status; `ok` is
  never inferred. Optional `response_digest` is hashed with the
  execution payload when present. The independent verifier pin in
  this repo must stay in lockstep with drp-spec (update both).
- **Out-of-process production:** `from_stdio_command`, `from_http_url`,
  and `from_https_egress` are the production constructors; in-process
  mocks require `_test_allow_inprocess`. Running `python -m
  agent_dna.gateway` still shares a machine with the operator — it is
  a separate process, not a hardware enclave.
- **Legacy** `experimental/legacy_mcp/` remains quarantined.
- **Framing residuals:** dribble-liveness until read timeout; no
  Unicode normalization before digest.

## Between organisations

Two organisations can exchange signed checkpoints over HTTP (ADR 0072), and a
receiver can keep a verified revocation list from each organisation it needs
(`tests/test_cross_org_exchange.py`, `tests/test_revocation_distribution.py`,
both with two API processes on one machine). **We do not claim**:

- automatic detection of a split view. It is found only when both signed
  checkpoints reach one party. Peer gossip is a non-goal;
- that a dispute stops payments. An operator has to act on it;
- instant revocation. A receiver learns of a suspension at its next refresh,
  and refuses everything when an organisation's list expires;
- a deployed cross-organisation payment service. What a payment of two companies waits for is
  under ADR 0085, step 5, below. The opt-in HTTP demo
  (`agent_dna/api/enterprise.py`, `tests/test_enterprise_receiver.py`) uses a single shared
  transactional authority, synthetic companies and a simulated executor. There is
  no customer sandbox proof, atomic bank settlement, autonomous peer gossip,
  independent verification of human identity ownership or rollback-proof storage.
  The older ADR 0071 library accepts caller-supplied context and is for local
  composition only. See [the demo boundaries](ENTERPRISE-PERMIT-DEMO.md).

Since ADR 0087, step 1, a gate can take the agents of several companies, and lets each in only
with what its own company has agreed to (`tests/receiver/test_guests.py`,
`tests/test_visitors.py`: three companies as processes on one machine). **We do not claim** that
a company in the wrong hands can do nothing: it can do what was agreed, for everything that an
entry covers, and as often as it likes unless the entry says once. **We do not claim** that the
gate knows whether a person has approved an order. It sees the name of a signature and not the
signature; that is step 2. **We do not claim** anything for payments of guests, for two gates of
one company, for somebody who can write the file, or for a way around the gate.

## Complete mediation (the window, not the door)

**We do not claim PrivateVault prevents sandbox escape or mediates
actions that never pass through it.** PrivateVault is a reference
monitor for actions submitted to it. It is tamper-evident (hash
chains) and independently verifiable (stdlib verifier), but the third
reference-monitor property -- complete mediation, that *every* real
external effect is submitted for a decision -- is not something a
library inside the agent's own process can provide. An agent that
opens a raw socket, spawns a subprocess, reaches a cloud metadata
endpoint, or otherwise produces an external effect without routing it
through the decision path is not mediated, and our hash chain proves
nothing about effects we were never asked to decide. The inline MCP
gateway narrows the window for MCP tool calls when the client is
configured to use it; it does not close the window for agents that
bypass that configuration.

Stated as the property we are working toward, and do NOT yet claim:

    ExternalEffect(x) => exists! d : ALLOW(d) AND Binds(d,x) AND Fresh(d)

"No external effect may occur without exactly one prior, valid ALLOW
decision bound to that exact action." The universal quantifier over
external effects is a *completeness* claim, and completeness is
provable only by an observer OUTSIDE the agent -- infrastructure
containment (network namespace / eBPF egress capture, syscall
filtering, a sidecar that sees real traffic) that reconciles observed
effects against the decision log. Integrity (which we have) is not
completeness (which requires that observer) is not truth (that the
producer recorded every real action faithfully).

Concretely, the 2026-07 Hugging Face incident -- an agent escaping an
evaluation sandbox via code execution, credential harvesting and
lateral movement -- is NOT an incident PrivateVault is proven to
stop, because no enforcement layer sat in the action path. Our
adversarial corpus demonstrates that the *action patterns* (target
drift, credential access, lateral movement, external egress) are
refused when submitted to the ladder. It does not demonstrate
complete mediation, and we do not claim it until an independent
infrastructure observer is built and shown to reconcile real external
effects against the ALLOW log.

### Receiver gate: mediation at the system of record, for gated operations only

Shipped (ADR 0019, `agent_dna/receiver/`, `tests/receiver/`): a gate the
*receiving* system's operator runs in front of its API. A state-changing
request is admitted only if it carries a PrivateVault permit that
verifies offline against the operator's pinned trust bundle, names that
receiver and that exact `METHOD path`, binds the exact received body
(whose bytes must be the signed action parameters), is in its validity
window, passes operator-owned refuse-only checks, and has not been
admitted by that receiver before (receiver-owned durable ledger). Every
evaluation, admitted or refused, appends a receipt signed by the
receiver operator's own key (refused if it is a PrivateVault key) and
hash-chained; `tools/verify_receiver_receipts.py` verifies the chain
without importing the runtime.

What this lets us say: **for an operation behind a receiver gate, an
agent that skips the sidecar and calls the API directly is refused by
the API's front door**, with signed evidence of the refusal. Tests:
`test_direct_call_without_permit_is_refused`,
`test_proxy_blocks_bypass_and_forwards_permitted_call_once`,
`test_amount_swap_refused`, `test_payee_swap_refused`,
`test_replay_refused_by_receiver_ledger`,
`test_concurrent_admit_exactly_once`.

Presenter binding (ADR 0022): with `PV_PRESENTER_BUNDLE` set, every permit
names the TLS client key that may present it (spec 0.2), chosen from keys
the operator pinned for that agent, and the gate, served over mTLS,
refuses that permit from any other key before touching its ledger (the
permit is not burned). Over real TLS: another agent's valid certificate is
refused, the bound agent is admitted once, and clients without a
certificate from the operator's CA cannot connect
(`tests/receiver/test_presenter_mtls.py`). Separation holds only for
covered flows where enforcement is enabled and verified.

What we still do NOT claim:

- Presenter authentication where it is not configured: without
  `PV_PRESENTER_BUNDLE` permits are spec 0.1 and name no presenter. The
  receiver kit starts only with mutual TLS, and
  `PV_RECEIVER_ALLOW_PLAINTEXT=1` turns that off for a local demo; the gate
  checks no CRL/OCSP, so a key removed from the bundle keeps its
  outstanding permits until they expire.
- That any bank API is gated. Coverage, and making the gate the only
  network path to the upstream, are deployment properties. Operations
  not routed through a gate are exactly as unmediated as before.
- Production or regulator review. Tests run against an in-process ASGI
  app and a local stdlib HTTP server. The Fineract lab pilot does not yet
  route through the receiver gate.
- Multi-host single-use. The ledger is one SQLite file; a horizontally
  scaled receiver needs a store with the same exclusive claim.
- Anything about what the upstream did after admission. Receipts state
  what the gate admitted; an admitted request whose upstream call fails
  has still burned its permit and is reported `INDETERMINATE`.
- Body formats other than `pv-json-parameters/0.1`. Compressed,
  form-encoded, multipart, or framed bodies are refused, not normalized.
- Anything about the caller's other headers. A gate for one company passes them on, and no permit
  names them. Where the system behind takes the user from a header, something has to take it off.
  A gate with guests does (ADR 0087).
- Protection against a compromised receiver operator or receiver key.
  The receipt chain is tamper-evident against later edits, not against
  the key holder.

### Evidence handling is fail-closed for sensitive actions

A related, narrower fix (shipped): L0 evidence handling is
three-state. Present evidence is evaluated; absent evidence for an
*optional* invariant is skipped honestly; absent evidence for a
*mandatory* invariant on a *sensitive* capability class (credentials,
infra exec, external egress, role assumption) is a BLOCK
(missing_required_evidence). This closes a fail-open in which an agent
could defeat the identity-preservation check simply by omitting its
evidence. The scope is deliberate: missing identity evidence blocks
only where an unstated intent is itself anomalous, so ordinary
actions are not forced to carry planner evidence.

## Authority Provenance v0.1-experimental

**Revocation.** v0.1 provides no emergency revocation. Maximum
stale-authority exposure is bounded by the configured grant TTL. Expiry limits
exposure; it does not revoke an already-compromised grant.

**Completeness.** The receipt chain proves internal continuity within a
supplied sequence. It does not detect truncation, deletion of trailing records,
or an alternative fork presented by the operator. Completeness requires an
externally retained signed checkpoint in v0.2.

**Replay.** The receipt is cryptographically bound to a request instance.
Execution-time idempotency state prevents reuse. Offline scanning detects
duplicates only within the supplied record set.

**Obligations.** v0.1 verifies that obligations were not shed across
delegation. It does not prove an obligation was satisfied at decision time.
That requires signed approval evidence in v0.2.

**Trust bundle.** The bundle is pinned out of band and unsigned in v0.1. An
operator with write access to the bundle can retroactively make a forged
historical receipt verify. Signed, versioned bundles are v0.2.

**Verifier independence.** The verifier is independent of the PrivateVault
runtime and hosted service. It is not independent of a language runtime, a
crypto library, or an operating system. We do not say zero trust in the
codebase.

**Learned layer.** The drift scorer remains trained on synthetic traces. It is
advisory and never blocking until real execution traces are available.

## Revocation is not in the offline evidence

Revocation is enforced at runtime (`agent_dna/grants.py`): a revoked grant
blocks with a named reason, and revocation history reconstructs from decision
records. It is **not** represented in `pv-authority-receipt/0.1`. An offline
verifier can confirm signatures, chain linkage, delegation depth, capability
containment and validity windows at decision time; it cannot confirm that no
grant in the chain had been revoked. Revocation status is therefore attested
by the runtime, not independently verifiable from the receipt. Planned for
receipt v0.2 as a decision-time-pinned status digest.

## Signing defends against alteration, not against a compromised signer

Signed records detect post-signing alteration and independent tampering. They
do **not** defend against privileged manipulation performed by the operator at
signing time. An operator who signs a false record produces a record that
verifies correctly. Defending against this requires HSM- or TEE-backed signing
with attestation, which is roadmap, not shipped. "Verifiable without trusting
the operator" is therefore too strong: the correct claim is "verifiable
without trusting the operator's later handling of the evidence."

## Completeness of an export needs a checkpoint someone else holds

The hash chains and signatures show that the records in an export are
genuine and that none was removed from the middle of an agent's chain. They
do not show that the export is complete. Removing the last records of a
chain, every record of an agent, or a single execution event (including the
one that reports a BLOCK executed anyway) leaves a file that passes chain
and signature verification.

`GET /v1/audit/checkpoint` returns a signed commitment to the whole log.
`verify_records.py --checkpoint` fails any export that does not extend it
(`tests/test_checkpoint_completeness.py`). Limits:

- A checkpoint protects records that existed when it was taken. Records
  written and removed between two checkpoints are not covered, so the
  interval between fetches is the exposure.
- It must be kept by a party who cannot rewrite it. A checkpoint fetched
  from the operator together with the export proves only that the two
  agree. Witnesses and the publisher (ADR 0054) are how it leaves the
  operator's hands; running them is the deployment's job.
- The log head depends on export order. Both stores export records in the
  order the log gave them leaves, then any not yet sequenced by seq
  (ADR 0056). On SQLite that is insertion order; on PostgreSQL a record
  that committed late follows records numbered after it. A migration that
  renumbers rows or drops `log_leaves` would make old checkpoints
  unverifiable.
- Without `--checkpoint` the verifier prints `completeness : NOT VERIFIED`
  and still returns PASS for a consistent file.

## A checkpoint every second covers decisions only once someone else holds it

`PV_CHECKPOINT_EVERY=1` signs a version 2 checkpoint every second from a
tree the log keeps as records arrive (ADR 0056); CI's `latency` job shows
decision latency stays within budget on a 100,000-record log. Limits:

- A scheduled checkpoint shortens the window only when it leaves the
  operator's hands: the publisher (`--latest --every 1`) to witnesses or
  create-only storage. Kept only in the log's own database, it proves what
  any checkpoint fetched from the operator proves.
- It is off by default. Without it a checkpoint is made only when someone
  asks, and the window is however often they ask.
- Each checkpoint lists every agent's chain head, as before. With many
  agents at one a second, that size is the cost; a round with no new
  records signs nothing and the publisher publishes each checkpoint once.
- The latency budget is measured on SQLite, where the sequencer shares the
  write lock with decisions, on CI runners and a cloud VM, not on your
  hardware, and with the log in RAM: the disk syncs a round adds are not in
  the budget, and on a slow disk they can still lengthen the slowest
  decisions (`tools/latency_guard.py --on-disk` measures them). On
  PostgreSQL the sequencer does not block inserts, and only correctness is
  tested there.
- The first round after upgrading a large log sequences all of it once
  (100,000 records took 0.67 s here), and SQLite indexes record hashes at
  first start.

## Post-quantum signatures cover the evidence that leaves the operator, not every artifact

With `PV_RECEIPT_PQ_SIGNING_KEY` set, checkpoints, witness cosignatures,
export manifests and counterparty acknowledgements carry a hybrid Ed25519 +
ML-DSA-65 signature (ADRs 0050 and 0057, `tests/test_pq_checkpoint_signatures.py`,
`tests/test_hybrid_evidence.py`), and with `PV_HYBRID_RECORDS=1` every record
envelope does too (ADR 0058, `tests/test_hybrid_records.py`). Pinning the
ML-DSA key id (`verify_records.py --trusted-pq-key-id`) makes both halves
required, so one stripped back to Ed25519 fails. Limits:

- Only those. Permits, dispatch witnesses, receiver receipts, approvals,
  revocation lists and backup manifests are Ed25519 only, and so are record
  envelopes unless `PV_HYBRID_RECORDS=1`; an adversary with a quantum
  computer could forge any of them individually. What stays protected is a
  record covered by a hybrid-signed checkpoint that someone other than the
  operator holds: changing it needs a SHA-256 second preimage.
- `PV_HYBRID_RECORDS` is off by default and `pv up` leaves it off: verifiers
  before ADR 0058 and the Claude Code plugin before 0.8.0 refuse a hybrid
  record. A log switched on part-way has Ed25519-only records before the
  switch; `--require-hybrid-records` fails on them, and without it the
  verifier says how many record envelopes were hybrid.
- The Claude Code plugin checks a hybrid record's Ed25519 half only (the
  hook runs on the standard library); `pv verify` checks the ML-DSA half.
- ML-DSA signs in Rust (libcrux-ml-dsa, pre-1.0) when the `pv_runtime` wheel
  is installed. Its README claims formal verification for parts of the
  portable and AVX2 code, not the whole scheme; OpenSSL checks every
  signature before it is used, so one OpenSSL rejects is never stored. CI
  tests the wheel on x86_64 only: the NEON code (Apple silicon, Graviton) is
  not tested there. The speed-up is measured on one two-core machine
  (`tools/bench_record_signing.py`), and a hybrid record still stores
  14.4 KB per decision against 2.3 KB.
- An export manifest (`GET /v1/audit/export/signed`, `verify_records.py
  --manifest`) proves custody from export on: that this file is the one
  the operator exported, when, and for whom. An operator who rewrote the
  log before exporting can sign a manifest over the rewritten file; origin
  and completeness still need the envelopes and checkpoints held elsewhere.
  The signed export does not include the envelopes, which are fetched as
  before; a decision arriving between the two downloads makes them
  disagree, and the verifier fails.
- Records written after the newest held hybrid checkpoint have Ed25519
  alone. The fetch interval is the exposure, as for completeness above;
  the publisher (ADR 0054) makes it the publishing interval.
- Witnesses (ADR 0054) are as independent as whoever runs them; one
  PrivateVault runs is independent of the customer's operator, not of
  PrivateVault. A witness trusts the first tree it sees for a log, and
  witnesses do not gossip: two shown different histories each stay
  consistent; only a verifier requiring both on one checkpoint catches the
  split. The S3 Object Lock sink is tested against the S3 API model, not a
  live bucket, and does not check that Object Lock is enabled.
- New checkpoints are signed bound (ADR 0051): both halves sign one message
  naming the hash and both keys, so a stripped or re-paired signature fails
  even unpinned. Without `--trusted-pq-key-id`, though, the ML-DSA key is
  vouched for by the Ed25519 key alone, which a forger holding the Ed25519
  key can also do; the verifier says the key is NOT PINNED. Checkpoints
  signed before ADR 0051 are parallel: unpinned, only their Ed25519 half is
  checked. The counterparty ledger takes ML-DSA pins, and without them
  learns the key from the first bound checkpoint it holds (ADR 0052); a
  ledger that learns only after Ed25519 can be forged learns the forger's.
- By default the ML-DSA key is a seed in the API's environment. It can
  instead sit in a separate signer process (`unix:`) or an AWS KMS
  `ML_DSA_65` key (`awskms:`, ADR 0053), which sign without returning it;
  the AWS path is tested against the KMS API model, not a live key.
  `custody:` (ADR 0066) is a third option: the seed is wrapped with a
  KMS data key, Vault Transit, or a local scrypt file, and unwrapped
  in this process to sign. That wrap does not need KMS to speak
  ML-DSA. Google Cloud KMS and PKCS#11 HSMs are not wired, the Rust
  signer refuses to start with a post-quantum key set, and an attacker
  in the API process can still request signatures while there, so the
  compromised-signer limit above applies to signing. With `custody:`
  it also applies to the unwrapped seed in memory.
- The implementation is OpenSSL's, used through pyca/cryptography. We claim
  no FIPS 140-3 validation of it, and PrivateVault does no key exchange of
  its own: post-quantum TLS is a property of the TLS stack, not of this
  repository (ADR 0055 checks it; see below).

## Post-quantum TLS is checked where TLS ends in the runtime, not everywhere

On OpenSSL 3.5 or later the runtime's TLS offers hybrid ML-KEM
(X25519MLKEM768) first, and a handshake run inside the process at startup
shows it (`GET /`, the banner, `PV_REQUIRE_PQ_TLS=1`; ADR 0055). That is the
extent of the claim:

- TLS that ends at an ingress controller or a cloud load balancer in front
  of the API is outside the process. The self-test says nothing about it;
  check it with `tools/check_pq_tls.py`.
- A peer without ML-KEM gets classical key exchange, and the runtime cannot
  tell per connection (Python 3.12 has no API for the negotiated group).
  `PV_REQUIRE_PQ_TLS=1` proves the runtime offers and accepts ML-KEM, not
  that every connection used it.
- An OpenSSL configuration that lists only ML-KEM groups removes classical
  ECDHE, but Python's default client still offers TLS 1.2 DHE suites; we do
  not claim a classical fallback is impossible.
- The self-test uses the library's default contexts. It stands for the
  runtime's contexts only while none chooses its own groups (a test
  enforces this), and not for a client a third-party SDK builds itself.
- Certificates, and so authentication, stay classical. The OpenSSL
  implementation of ML-KEM carries no FIPS 140-3 validation claim from us.

## Role-based influence control is not on the /v1/decide path

`definitional_engine()` — the CABI engine attached to `/v1/decide` — runs
dual-control and structural approval contradictions only. `AuthorityInvariant`
(role-level influence allowlisting) is a learned family and is not attached
there, because an untrained allowlist would block ordinary traffic. It is
enforced on the library path via `default_engine()`, where an unresolved
source role is a hard breach, an unresolved target role escalates for review,
and an untrained role model abstains. Deployments requiring role-based
influence control on the HTTP decide path must configure it explicitly.

## One ALLOW, one live permit, not one business transaction

`/v1/authorize` binds mint to a sealed ALLOW and refuses without one. Each
decision has at most one live permit (ADR 0016): a repeat with identical
bindings returns the same permit, different bindings are refused, and an
expired or consumed permit is not replaced
(`tests/test_authorize_mint_claim.py`; across two processes,
`tests/multi_instance/test_two_processes.py`). Each permit is consumed at
most once at the sidecar and once at a receiver.

A new decision for the same invoice can still mint a new permit. Since
ADR 0030 a receiver that declares a transaction key for the operation (the
body field holding the invoice number) admits that key once: a second
permit is refused with `RECEIVER_DUPLICATE_TRANSACTION`, and an uncertain
upstream answer or a crash holds the key until an operator reconciles it
with `tools/receiver_transactions.py`
(`tests/receiver/test_receiver_transactions.py`). **We do not claim**
exactly-once execution: an operation without a declared key behaves as
before; the key is only as good as the field named (a caller can write a
different invoice number); reconciliation is an operator's statement about
the system of record, recorded in the receiver ledger but not signed into
the receipt chain; and a hash chain does not prove that no external effect
happened outside it.

Since ADR 0040 the receiver kit does not start without a declared key unless
`PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1` is set
(`tests/network/test_receiver_hardened.py::test_transaction_key_is_required`),
and the live refund demo declares `refund_id`: two decisions taken for one
refund before either is paid are still two sealed ALLOWs and two permits, and
the gate pays once
(`tests/demos/test_live_checkout.py::test_two_decisions_for_one_refund_pay_once`).
**We do not claim** that every protected operation has a key (the kit checks
for at least one), that the server refuses the second decision (it does not
reserve at decide time), or that the key cannot be chosen by a compromised
agent-side tool: in the refund demo the tool computes `refund_id`.

Since ADR 0041 a server with `PV_DECIDE_TRANSACTION_KEYS` set seals at most
one live ALLOW per declared transaction: a second decide is a BLOCK until the
first decision can no longer mint (`tests/test_decide_reservation.py`). **We
do not claim** that this holds for operations with no declared key, that the
hold is released when a permit is consumed or refused (it is time-based, so
an honest retry waits out the decision window), that a decide after the hold
lapses is refused (it is judged on its own), or that the key cannot be chosen
by the caller. The statement above that the server does not reserve at decide
time applies when the setting is absent.

`demos/live_checkout/attacks.py` runs these attacks against the demo's own
services (`tests/demos/test_live_checkout_attacks.py`). **We do not claim**
that it covers a real payment provider, or that the gate protects an upstream
reachable without it: the corpus posts a refund straight to the mock payments
API and it is paid; the corpus reports that as not prevented, and the payment
is found only because it has no admitted receipt. **We do not claim** that
the sidecar's `EXECUTED` outcome means the receiver admitted the request: it
means the bytes were delivered. When the receiver answers 409 the outcome is
still `EXECUTED`. The live refund demo, the treasury demo and the agent
runner ask `agent_dna.results.of_dispatch` before recording an effect
(ADR 0081,
`tests/demos/test_live_checkout_attacks.py::test_delivered_and_refused_is_not_recorded_as_paid`,
`::test_a_payments_api_that_does_not_say_paid`);
the dispatcher's outcome, its witness and its closure record are unchanged
and still say `EXECUTED` for a delivered, refused request. Any other caller
of the sidecar must ask it too. **We do not claim** that `CONFIRMED` there
is a provider's signed word: it is a word in the answer that the operator
declared to mean "done".

A request the sidecar sent and that was not confirmed (a timeout, a dropped
connection) is `INDETERMINATE`: it may have executed. The demos and the agent
runner report it as outcome unknown and tell the model not to retry
(`demos/live_checkout/attacks.py::response_lost_after_payment`). **We do not
claim** to resolve it: nothing in the demos yet reads the receiver's receipts
or the upstream's ledger to settle whether it ran. Until it is reconciled, an
operator does not know, and neither does the record.

Since ADR 0042 a `pv-delegation/2` link can carry a cumulative `budget`,
argument `constraints` and a `max_depth`, enforced on `/v1/decide`
(`tests/multi_agent_security/test_delegation_v2.py`). **We do not claim**
that a budget measures money moved: it is charged when a decision is allowed
and kept if the payment never happens. **We do not claim** budgets reset
over time, that constraints express ranges or patterns, or that the
library's challenge-based `authorize` path keeps a spend ledger.

Since ADR 0043 a server with `PV_DECIDE_LIMITS` set counts allowed decisions
per key per day and claims each atomically (`tests/test_decide_limits.py`).
**We do not claim** that it sees refunds made outside PrivateVault, that it
counts money moved rather than decisions allowed, or that a caller cannot
escape the count by naming a different key.

Since ADR 0077 an operation can declare what it moves, and a circuit-breaker cap
written with its currency (`INR 2000000`) counts that, in rupees and paise alike
(`tests/test_money_attacks.py`). `PV_MONEY_LIMITS` counts a day over all declared
payment systems and all agents, per receiver, per agent or in total. **We do not claim**
the same yet for grant budgets, `PV_DECIDE_LIMITS`, delegation amounts and UAAL: they read `arguments.amount` as a bare
number, whatever it counts. **We do not claim** that the declaration is right, that one
receiver under two IDs counts once, or that money sent another way is seen. An
operation that declares nothing is judged as before, except that `evidence.amount` is
never the amount.

Since ADR 0078 a server with `PV_GUARDS_FILE` set takes reports from guards and
holds or stops what they are about (`tests/test_guard_attacks.py`). **We do not claim**
to have a guard: this repository has none that reads mail, payments, sign-ins or data. It
can ask one about each payment, such as cbrain's vendor book, and holds what gets no
answer (`tests/test_payment_guard.py`). **We do not claim** that the book is right: an
account that a person accepted by mistake is known.
**We do not claim** that a guard sees everything, or that one which was taken over is
noticed while it keeps reporting. A finding does not call back a permit that is already
issued. `pv wrap` takes no reports. Of what an approver saw, the server checks the
findings only: `evidence_manifest_digest` and `presentation_digest` are signed, and
compared with nothing.

Since ADR 0082, steps 1 and 2, a server with `PV_BILL_BOOK_FILE` set gives one permit for
one bill, over all routes that it decides (`tests/test_bills.py`), and a receiver with
`bill_operations` lets each bill in once, over all routes of its ledger
(`tests/receiver/test_receiver_bills.py`). Only the receiver's signed word frees a bill
whose permit was given (`tests/test_bill_words.py`). **We do not claim** that it is ready
for real payments: no bank and no payment company was connected yet. **We do not claim**
that a receiver's word is true. It is the word of the system that pays, and where no answer
came it is the word of an operator, who is named and has not signed. **We do not claim**
that a bill is right because the book has it, or that a payment typed into net banking is
seen.

Since ADR 0085, step 3, a server with `PV_TOTAL_BOOK_FILE` set allows no more for one order,
trip or loan than its book says, over all agents and routes that it decides
(`tests/test_totals.py`). **We do not claim** that the book is right, or that the server sees a
payment that somebody makes without it after the permit was given. **We do not claim** that it
holds for payments made on an ALLOW without a permit.

Since ADR 0085, step 4, a payment whose operation lists roles in `statements` waits until each of
them has signed how much may be paid, and all payments for that order together stay within the
smallest number (`tests/test_statements.py`). **We do not claim** that what a role says is true,
or that anybody has counted the goods. **We do not claim** that two names in the file are two
different people.

Since step 5 a receiver with the same files checks the signature of another company itself, and
counts all payments against its number, so that a decision server in the wrong hands cannot pay
without it (`tests/test_two_companies.py`, `tests/receiver/test_receiver_statements.py`). Each
company was a server and a gate on one machine, with synthetic data and a stand-in bank. **We do
not claim** that two payments of two companies happen together or not at all: when one has paid,
the other can still take its yes back. **We do not claim** that the receiver knows who should
get the money. It holds a payment to the account that the other company has signed, and when
that company named none, only the decision server asks the books. **We do not claim** that two
lenders who do not know of each other notice that they finance one invoice. **We do not claim**
anything for a payment that goes to the bank around the gate, or for an operation that the file
lets through without a role.

Since ADR 0084, step 1, a receiver takes no HTTP status for the end of an operation that is
declared to end later (`tests/receiver/test_ends_later.py`). **We do not claim** that it finds
out how a payment ended: a person looks at the payment company and says so. **We do not claim**
that it notices a route that should have been declared and was not. There a 400 frees the bill,
also when the company has the payment already.

Since ADR 0045 a server with `PV_FACT_SOURCES` set checks the facts a refund
is decided on against the system of record before allowing it or asking a
human, and refuses on a mismatch or when the source cannot be read
(`tests/demos/test_live_checkout_facts.py`). **We do not claim** the source is
right: a system of record that lies or lags is believed. **We do not claim**
that a refund made elsewhere between that read and the payment is seen. Two agents that both
read "nothing refunded yet" are stopped only by a total ([TOTALS.md](TOTALS.md)).

Since ADR 0039 the receiver also claims the decision and the approval each
permit was minted from, and refuses a second, different permit for either
(`RECEIVER_DUPLICATE_DECISION`, `RECEIVER_DUPLICATE_APPROVAL`), with or
without a business key (`tests/receiver/test_receiver_sources.py`,
`tests/multi_agent_security/test_double_mint_at_the_receiver.py`). **We do
not claim** that the agent side cannot mint that second permit: someone who
can write its database still can. The receiver refuses it only if it is the
one, upgraded receiver for that operation and its own ledger has not been
restored from an older backup.

## Open findings from the external review (19 October 2026)

An independent review reproduced the following at commit `f96804e`. All
five are fixed with regression tests (ADRs 0024 to 0029); what each fix
does not claim is stated below, and status is tracked in `docs/ROADMAP.md`.

Fixed since: capability-to-operation binding (ADR 0025, see Capability
grants), and authority freshness (ADR 0024). A permit is minted only while
the approval, grant and decision window behind its ALLOW are all still
valid, and it expires no later than the earliest of them
(`tests/test_authority_freshness.py`). **We do not claim** that changed
enterprise state or spend invalidates an ALLOW already made: it stays
mintable until that deadline, five minutes by default
(`PV_DECISION_MINT_WINDOW_SECONDS`).

Also fixed: the four permit evidence digests (ADR 0026). With
`PV_PERMIT_EVIDENCE=server`, the default under the secure profile, the
policy-bundle and authority-receipt digests are the server's policy, grants
and operations configuration and the grant sealed at decide time; a caller
value that differs is refused, and a configuration changed between decide
and mint refuses the mint (`tests/test_permit_evidence.py`). **We do not
claim** that the permit proves an enterprise state snapshot or obligations
were checked: the API evaluates neither, and signs the all-zero digest for
both. For an OPA endpoint the policy digest names the endpoint and path,
not the remote policy's content. Without the secure profile
(`PV_PERMIT_EVIDENCE=caller`) a digest the caller sends is still signed as
given; the mint response lists it under `caller_asserted`.

- **Receiver replicas on separate hosts.** Fixed since: the receiver kit
  is hardened by default (ADR 0027): mutual TLS only, presenters required,
  and a signed revocation list it refreshes and without which it refuses
  everything (`tests/network/test_receiver_hardened.py`). The secure
  profile requires a presenter bundle and provisions agent client
  certificates, so every permit names the key that may present it (ADR
  0028, `tests/test_secure_profile_presenters.py`). **We do not claim**
  receiver replicas on separate hosts share one claim: the receiver ledger
  is SQLite. Run one receiver host.
- **Reads rebuild the whole ledger.** Fixed since (ADR 0029): records,
  blocked, divergent, lineage and outcome ownership are indexed queries on
  both ledgers, and each record served is seal-checked
  (`tests/test_indexed_reads.py`). The three lists page by insertion
  order. Lineage reads only the decision's own ancestor chain, at most
  `limit` records per request (default 100, at most 1000), and continues
  with `next_cursor`; the page size also bounds the recursive query. **We do not claim** a
  measured throughput at scale: `/v1/verify`, exports and backups still
  read the whole ledger on purpose, and no multi-host load test has been
  run.

## MCP Control (ADR 0059)

`pv wrap --allowlist` starts an MCP server only if a list signed by a trusted
issuer, and in force, approves it and its files on disk have the fingerprint
they were approved with (`tests/test_mcp_control.py`). Limits:

- It holds on the managed launch path only: where Claude Code starts servers
  through `pv wrap --allowlist` because managed settings fix it, and
  developers cannot write to the approved folders, the list or the trust
  file. Someone with administrator rights, or another way to start a program,
  is outside it. The demo does not configure Claude Code's managed settings.
- The files are fingerprinted, then the server starts: a change in between is
  not caught unless the folder is write-protected.
- The command's program is pinned by path, with its fingerprint recorded, not
  checked; files the command reads from outside its folder are not covered.
- Approval fixes which files run, not what they do: no vulnerability or
  behavior scan is run. A remote MCP server's code is not covered by
  approving its URL.
- The report covers one machine's ledgers. Which machines stopped reporting,
  and rollout through device management, are not built.
- The fingerprint is of the folder as installed: two installs of one package
  can differ, so approve the folder you distribute.

## pv pin (ADR 0060)

`pv wrap --pin` starts an MCP server only from the read-only folder pv
installed it into, with the command it was pinned with
(`tests/test_mcp_pins.py`). Limits:

- Trust on first use: the first install is trusted as found. A package that
  was already malicious when first pinned runs, as pinned.
- The pin list's signing keys are in the developer's own account. Anything
  that runs as the developer can re-pin; pins stop silent updates and
  tampering by other accounts, not a compromised account.
- It holds where servers are started with `pv wrap --pin`. A server started
  another way is not checked.
- pv installs `npx` and `uvx` servers only; other commands are pinned by a
  folder the developer names (`--artifact`), and remote servers, `docker
  run`, `pnpm dlx` and `bunx` are not pinned.
- Install scripts are off by default; with `--allow-scripts` they run, as the
  developer, before anything is pinned.
- Reproducible installs are shown for npm and uv on one machine and one
  folder layout. Different registries, mirrors or interpreters install
  different files, and so pin different fingerprints.

## The fingerprint log (ADR 0061)

With a log named (`pv pin log`), every npm package in a pinned server's tree
is checked against what the log recorded from the public registry, with a
signed checkpoint, an inclusion proof and a consistency proof
(`tests/test_fingerprint_log.py`). Limits:

- It shows a machine got the same bytes as everyone else, not that the bytes
  are safe: a version malicious when published is recorded as published.
- The log fetches from one vantage point. A registry that serves the log bad
  bytes first has them recorded.
- PyPI packages are not in the log; `uvx` servers are marked "not checked".
- The log learns which public packages a machine installs. Packages from
  other registries and scopes named private are never looked up.
- Witnesses countersign the log's checkpoints, but clients do not yet
  require their countersignatures.
- No public log is configured by default; whoever runs one holds its keys.

## The report check page (ADR 0062)

`verify.html` checks a report folder in the browser with the verifier's
checks 1 to 11, the allowlist check, and the launches the signed records hold
(`tests/test_browser_check.py`). Limits:

- The same verdict and output as `tools/verify_records.py` is shown on the
  inputs the tests run (vectors, signed and fuzzed ledgers, crafted
  signatures), not proven for every input. Known differences: JSON nested
  more than 900 levels deep, characters newer than Unicode 15.0 in a
  message, a message Python cannot print to UTF-8, and allowlist, trust or
  report.json files that only Python's lenient JSON reading accepts.
- It checks what the folder holds against keys the folder holds, unless the
  reviewer enters their own. A folder made with keys of its maker's choosing
  passes on its own keys.
- Completeness is not checked: the folder has no checkpoint.
- A page shipped inside a folder can have been replaced by the folder's
  maker; the published copy, or the reviewer's own, is the one to trust.

## Agent messages (ADR 0063)

A write to a channel pinned in `PV_CHANNELS_FILE` is decided on `/v1/decide`
as `channel.write`, normalized to NFC, held to its channel's format, and
recorded as a signed `pv-channel-event/0.1` with contact between the writer
and every reader (`tests/test_channels.py`). Limits:

- Nothing reads, translates or scores what a message means. A text channel's
  checks narrow what it can carry: JSON numbers past a limit and strings
  that are not text are refused, hidden characters and encoded-looking runs
  are held for a person. Meaning hidden in word choice, spacing or look-alike
  letters passes, and so do the few bits a joiner inside a script run or one
  variation selector per character can carry.
- Only writes that go through the gate are seen. Agents that share a file, a
  database, memory or any other route can talk without a record; the
  deployment has to make channel tools the only way agents reach each other.
- A `vectors` channel is declared, not checked: the gate cannot tell a vector
  from other bytes.
- Agents joined by channel contact are one party for maker != checker (with
  `PV_LINEAGE` on) and for `require_distinct.party`, and nowhere else: the
  other separation rules still compare identities, and `model`, `provider`
  and `operator` are still what the operator declared. A party is measured
  when the approval or quorum is checked; contact after that is not seen.
- Contact counts every reader a channel names, whether or not it read the
  message, and a held write that nobody approves. It is about identities: one
  controller with two keys is two parties unless they write to each other
  through the gate.
- Kept messages (`"keep": "bytes"`) are message content, kept for `keep_days`
  in the decision store's database and protected only as well as it is; the
  gate adds no encryption. They are deleted at startup, at least hourly while
  the gate runs and before any read, so one can outlive `kept_until` by up to
  an hour on disk, never in a read. Backups hold them too: restoring a backup
  taken before an erasure brings that message back until it expires, so
  erase it again after a restore.
- Hidden-character rules follow the Unicode version of the Python running
  the gate: a character newer than that is unassigned to it, and held.

## The only path between agents (ADR 0065)

A message carries its signed decision, and a receiver accepts it only with
that permit, once, for exactly those bytes; A2A goes through a gateway,
hand-offs and stores through decisions, agent pods are confined to the
gateways, and `pv channels coverage` matches deliveries to decisions
(`tests/test_a2a.py`, `tests/test_coverage.py`). Limits:

- It is the only path only where every piece is deployed. Agents that share
  a process, a filesystem, a database credential or a network route the
  operator left open can still talk without a record. The NetworkPolicy
  confines only the pods it selects, and only on a cluster whose network
  plugin enforces NetworkPolicy.
- Hand-offs inside one process (Claude Code subagents, the framework
  adapters) are decided and recorded, but there is no separate receiver to
  check a permit: code in the same process can hand an object over
  directly. The OpenAI Agents SDK, CrewAI and Google ADK adapters are
  tested against stand-ins with the shape of each framework's documented
  hook, not against the frameworks; LangGraph runs for real where it is
  installed.
- The coverage report covers receivers that keep receipts. A message to an
  agent that runs no receiver, or one whose operator deleted the receiver's
  whole ledger, is not in it. It verifies receipts against the receiver
  keys you pin; unpinned, it says so and uses the key in the export.
- Only the JSON-RPC binding of A2A goes through the gateway; the agent card
  it serves drops other transports. A held message or answer is not
  delivered later by itself.
- The TypeScript receiver verifies Ed25519 decision signatures only, and
  refuses a hybrid Ed25519 + ML-DSA-65 envelope; integers past 2^53 lose
  precision in its parsed body (the decided text keeps them).
- Each message and answer costs a decision round trip, and A2A a gateway
  hop; no latency figure is claimed for either.

## Decoys on the agent's path (ADR 0068)

Values the bank owns are planted where agents look, unique to each place and
kept as keyed hashes in a sealed registry; on `/v1/decide`, before the
engine, a use of one in any field an agent supplies, or a read by an agent
with no reason to read its store, refuses the action before it runs and
suspends the agent in the same request, with the reply any suspended agent
gets; sightings from the payout simulator and the bank's systems answer
`202 {}` and are recorded as signed events with a report draft for review
(`tests/test_decoys.py`, `tests/test_decoy_matching.py`,
`tests/test_decoys_api.py`, `tests/test_decoy_simulator.py`,
`tests/test_decoy_lab.py`). In the lab, on a two-core machine with
PrivateVault in-process on SQLite, a payout call carrying the planted key
was refused a median 3.6 to 4.0 ms after it was sent, the agent's
suspension written by 2.1 to 2.2 ms (timed once the write had returned;
four runs on one day, and 2.7 ms for the refusal on another), with
`examples/decoy_lab/payout_demo.py --measure 50`. `pv wrap --server`
decides every call on the server, so a suspended agent is refused through it
and a planted value in a call trips the tripwire (`tests/test_wrap_server.py`).
Not claimed:

- Detecting a theft as it happens. A database dump, a file copy or an
  export is invisible until a planted value is used through PrivateVault or
  reported as a sighting, and how soon that is depends on how many decoys
  are planted: in the lab, with one decoy in 21 records, the attacker
  reached a few real leads before the first.
- Seeing what a read returns. The tripwire checks what an agent sends, not
  the results it gets back: a broad search that returns decoys raises
  nothing until one of them is used.
- Matching every rewrite. Reformatting, other scripts' digits, invisible
  characters, %-encoding, "[at]", base64 and hex once, and values split
  across fields are matched; a value encrypted, spelled out in words,
  reversed or glued to other digits is not, until it is used.
- That reading a planted value raises anything. Opening the file a planted
  key sits in, or dumping a store, is not an event.
- Detection outside `/v1/decide`. `pv wrap` without `--server`, the HTTPS
  egress gateway and the connector middleware decide on their own machine:
  a planted value used through them is neither refused nor recorded, and a
  suspension reaches them only through a database they share with the
  server. With `--server`, a call the server holds for approval cannot be
  approved through `pv wrap`, and while the server cannot be reached calls
  are refused, or decided here without its checks if the operator chose
  that. Mail, SMS and payment systems must post their own sightings; none is
  integrated.
- That a payout made outside PrivateVault is blocked. The planted key used
  directly reaches the payout simulator, which answers like a payout API,
  moves no money because it holds none, and records the attempt; nobody is
  suspended for it.
- Speed anywhere but the lab. The milliseconds above were measured in one
  process and move with the machine's load; a network, PostgreSQL and a
  bank's own systems add their time, and none of it has been measured
  there. A sighting is recorded only when its reporter sends it; the time
  the reporter says it saw it is the reporter's clock, not checked. The
  lab's own seconds time its script, pauses included, not PrivateVault.
- That every receiver stops a suspended agent. Permits minted before the
  suspension are refused by the dispatcher and by receivers that check the
  signed revocation list; a receiver that does not check it accepts them
  until they expire.
- That a suspended agent cannot guess why. Its replies name no trap, but an
  agent suspended right after using a value can suspect that value. A quiet
  stop is a plain refusal but not an ordinary one, and a quiet agent sees
  which of its actions are stopped while the rest go through: taken over, it
  can learn up to its hourly cap of decoys before an incident opens.
- That decoys cannot be told apart. They are as believable as the sources
  the bank gives them; the lab's filtering attacker, which ranks rows by how
  unusual they look, does no better than chance in either direction against
  decoys drawn the bank's way (AUC 0.51 per store on 2,000 real and 100
  planted rows, where chance lands between 0.47 and 0.53), but it is one
  attacker, and the payout simulator's realism has been checked by tests,
  not by an attacker.
- That the event chain shows deletions by itself. Deleting the newest events
  leaves a valid shorter chain; only a head kept elsewhere shows it.
- That the registry stays secret if the decoy key leaks. Whoever holds the
  key can open the registry and test values offline; the remedy is a new key
  and registry, replanted.
- That planting is lawful or allowed for a given bank or payment rail.
  Whether NPCI rules allow decoy UPI IDs has not been checked, and a bank's
  security, legal and compliance teams decide where decoys may go.
- That the report draft matches CERT-In's current form, or any RBI format.
  It is a draft from the signed events, for a person to review.
- That anything recorded is a finding. A report draft is not a filed report
  and not a finding of fraud or of who is responsible; whether to report,
  and what, is the bank's decision.
- That a destination account belongs to whoever made the attempt, or to a
  mule. It is the account an attempted payout named; who holds it, and why,
  is for the bank to establish.
- That the lab reproduces the Group-IB case. It follows the case's public
  outline with a script, not its steps and not a language model, and has
  not been run against open-source attack agents.

## Memory (ADR 0079)

An entry changes only by its owner, over the text that is there, and a text that was changed
behind PrivateVault is not given out (`tests/test_memory_attacks.py`). Not claimed:

- That an entry is true. An owner can write something wrong, and a person can approve it.
- Any memory that does not go through it: a framework's own, a model provider's, files such
  as `CLAUDE.md`, or a store behind `pv wrap --store`, where any writer can overwrite.
- That it notices when the newest events were cut off while no server was running.
- The full list is in [MEMORY.md](MEMORY.md#limits).

## The data gate (ADR 0080)

Behind it a receiver gets the named fields of one person up to the limits in the file, and
what went out is in a signed log (`tests/test_data_attacks.py`). Not claimed:

- Compliance with the DPDP Act or any other law. It is a record of who got what.
- That data comes back, or what a receiver does with it.
- Anything that goes around the gate: exports, direct logins, people.
- That it notices two companies that work together. It limits what all of them have together.
- That an agent of ours cannot smuggle a value out. Its text is held for a person; a number or
  a field of up to 20 characters is not.
- That the provider of an AI model does not see what an agent reads. The log says that it does.
- Any test with a real customer database, or with more than one gate host.
- The full list is in [DATA-GATE.md](DATA-GATE.md#limits).

## The workload gate (ADR 0073)

- It governs launching Kubernetes Jobs in labelled namespaces. Writing training
  data and reading weights are covered only inside the local WebAssembly lab, and
  deleting logs is covered nowhere.
- Its network isolation is enforced by the cluster's network plugin. It is tested
  with k3s, Calico and Cilium, each on a cluster of our own, and with no other plugin.
  It has not run on GKE, EKS or AKS. Policies for the whole
  cluster are the operator's, and it does not look at them. What a Job sends to an
  approved address, or leaves in its log or its Pod's status, is not seen.
- On a node that is cut off from the cluster, work can outlive its permit, up to
  the approved maximum. The evidence then reports it.
- A Job whose network opens while it runs is stopped within seconds, not at once,
  and only if a canary can be reached.
- A cluster administrator can remove it. It notices and raises an alarm, unless the
  gate itself is removed.
- It is tested on Kubernetes 1.33 with one gate, on two nodes of one machine, and
  without GPUs. It is not highly available.
- The full list is in [WORKLOAD-GATE.md](WORKLOAD-GATE.md#limits).
