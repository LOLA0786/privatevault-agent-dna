# Managed WebAssembly workload lab

This experimental receiver owns the process that runs a signed WebAssembly
module. The operator provisions the module bytes, model files, policy and
broker key. An agent can propose an operation. The operator's issuer and
the registered actor must each sign its exact ticket. The guest gets no
key, filesystem, network imports or authority to launch another process.

**Scope.** The guarantee covers guest code inside this broker. A person with
a shell, cloud launch credentials or direct access to a training store can
still operate outside it. Keep those privileges with the platform owner.
This code has no Kubernetes admission hook, native Python job sandbox or
public service route. Use synthetic data in an isolated environment.
The gate for Kubernetes Jobs is a separate one:
[docs/WORKLOAD-GATE.md](../../docs/WORKLOAD-GATE.md).

## Run the proof

Use Python 3.12 and uv from the repository root on a POSIX machine. Linux
also needs `libseccomp.so.2` and permission to install a tighter filter.
macOS uses the WebAssembly boundary alone. The demo prints its required
isolation mode. Use a fresh output directory on each run.

```sh
uv sync --locked --extra dev
uv run --no-sync python -m pytest -q tests/test_workload_gate.py
uv run --no-sync python -m demos.workload_gate --out .artifacts/workload-proof
```

The exercise starts a separate witness and actual CPU workers. It checks a
signed parent and child, a duplicate launch, an unapproved network import,
an attempted permission increase, an inference limit, dataset integrity,
weight delivery, cancellation and lease expiry. The signed CPU step returns 42 and the
fixed inference example returns 21. The same run charges 31,800 ms of compute, zero GPU ms and one
inference. A failing assertion or verifier exits nonzero.

The export includes `policy.json`, `log.json` and `pins.json`. The lab creates
all identities on one machine, reads the head from the witness after the
broker exits and deletes the temporary databases and signing seeds. The
export is an illustration. Anyone who controls all three files could
replace the example. An auditor needs a trusted policy digest and a recent
head obtained separately.

## What the gate owns

| Operation | Decision before the effect | Test in [the suite](../../tests/test_workload_gate.py) |
| --- | --- | --- |
| Launch | Check both signatures, timing, realm, unique nonce, approved binary, worker limit and budget. Commit a witnessed debit before starting the worker. | `test_direct_authority_and_policy_pins`, `test_ledger_failure_before_admission_leaves_no_process` |
| Child | Require the active parent's principal, spawn right, distinct subject along this chain, decreasing depth, narrower or equal rights, modules, ceilings and expiry. | `test_child_attenuation_and_revocation` |
| Network | Reject all guest imports twice. On Linux also install a worker socket filter and verify socket creation fails before loading the module. | `test_imports_and_changed_module_refused` |
| Stop | The worker arms an OS timer. The supervisor watches the wall and monotonic deadlines. Parent cancellation stops the entire subtree. | `test_lease_timer_without_a_supervisor`, `test_revocation_interrupts_an_inflight_worker` |
| Write | Match dataset permission, previous content hash and new bytes. Atomically store a local blob and current digest. | `test_data_cas_no_plaintext_and_destination` |
| Weights | Require the signed model hash and a separate right for inference, read or transfer. Deliver encrypted bytes to the actor or approved partner key. | `test_data_cas_no_plaintext_and_destination` |
| Audit | Verify separate broker and witness signatures, append order and latest head. Refuse a stale database or competing history. | `test_signed_fork_rejected_and_rollback_detected`, `test_independent_brokers_one_realm_one_winner` |
| Cost | Debit the full requested lease at the root, job and every ancestor. Charge each admitted inference before execution. | `test_atomic_launch_and_sibling_caps`, `test_gpu_charge_derived_from_lease_without_device` |

## Provision a controlled integration

1. Use separate OS identities and private directories with `umask 077`.
   Keep the controller, actor, broker and witness signing keys separate.
   The operator must protect the trusted host, clock, runtime, credentials,
   local storage, IPC and policy distribution. Give guests no launch path
   outside the broker. Run one broker per policy and local database.
2. Prepare a [Policy](protocol.py) for a new realm. Use a unique public
   key in each role, base64 encoded. The signed domain is the SHA-256 of
   the canonical policy. Obtain this digest from the trusted operator.
   Require `wasm+seccomp` for Linux-only policies. A Mac cannot admit them.
   The [Lab fixture](lab.py) shows the schema and signed requests. Never
   deploy its all-in-one signer or use demo keys for a buyer.
3. Give the witness a copy of `policy.json` and only the witness's own
   32-byte raw Ed25519 seed with mode 0600. Start it in a private directory.

```sh
uv run --no-sync python -m demos.workload_gate.witness \
  "$WITNESS_DIR/policy.json" "$WITNESS_DIR/heads.sqlite" \
  "$WITNESS_DIR/witness.seed" --port 8087
```

4. For a local trial use `WITNESS_URL=http://127.0.0.1:8087/anchor`.
   For independent custody run the witness on a separately administered
   host and put its loopback listener behind an authenticated HTTPS
   ingress. The broker accepts plain HTTP only at 127.0.0.1. The ingress,
   certificates and key custody are operator responsibilities.
5. In `$CONFIG`, provision `policy.json`, `broker.seed` (raw 32 bytes,
   mode 0600), `modules/<sha256>.wasm` for every allowed module and
   `weights/<model-name>` for every model. The broker checks their digests.
   Use a trusted controller's private pipe for stdin and stdout. Never
   expose this command as a public shell or give its account to a guest.

```sh
uv run --no-sync python -m demos.workload_gate.serve \
  "$CONFIG" "$STATE_DIR/ledger.sqlite" "$WITNESS_URL" \
  --export "$STATE_DIR/final-log.json"
```

Each input line has exactly two fields. `request` is the signed
[Envelope](protocol.py) and `payload` is standard base64, empty except for
writes. A controller validates a Ticket, signs its normalized
`model_dump()` with the issuer and actor separately, then sends the two
signatures with that ticket. See `authorize` for a fixture and
`test_broker_and_witness_in_separate_processes` for the complete exchange.
Keep the pipe open for the life of the jobs. Replies carry the 1-based
line number and may arrive out of order. Wait for a successful launch
before issuing dependent actions. On EOF the service drains outstanding
requests, stops live workers and writes a new export if requested.

- Times are UTC epoch milliseconds. Maximum signed lifetime is 300 seconds.
  Launch nonce is the job ID. Use a fresh nonce per intended operation.
  A successful admission consumes the nonce, including a failed start.
  A semantic refusal is logged as a hash and reason without consuming an
  unused nonce. Malformed frames are rejected at the transport boundary.
- The supported ABI is `run(i32) -> i32`. Modules have no imports or WASI,
  a 256 KiB binary limit, an 8 MiB guest memory limit and execution fuel.
  A signed compute call needs the compute right and consumes the existing
  CPU lease. A tighter invocation deadline can terminate a busy worker early.
  A compute call gets no model weights. An inference call instead requires a
  model right and uses an inference unit. The trusted scorer multiplies the
  output by a signed 32-bit big-endian
  coefficient. The example does not establish confidentiality against
  inference from legitimate outputs or support general model training.
- Write payloads are 1 byte through 1 MiB. The previous hash is null for a
  new dataset. The local database contains plaintext training data. Restrict
  database and backup access. Weight read and transfer return sealed bytes
  and store ciphertext locally. Receipt by a remote registry is unproven.
- A CUDA worker requires an operator-provisioned CUDA PyTorch build and
  visible GPU. It refuses startup on initialization failure. CUDA leases
  debit GPU time as well as compute time. Charges measure reserved lease
  milliseconds and inference admissions. They do not measure physical GPU
  utilization, tokens or cloud invoices. No refunds after admission.
- On witness failure during a transaction the broker stops its workers.
  Idle workers still have their own lease deadlines. A crash between remote
  append and local commit can leave the witness ahead. Quarantine the realm,
  preserve both databases and compare signed heads. Resume only with a
  matching verified snapshot. There is no automatic reconciliation. Never
  reset the witness or reissue an uncertain operation to clear an error.

## Verify independently

Use a trusted copy of the policy and a digest from the policy owner.
Quiesce the broker first. The auditor fetches the current head using a fresh
challenge without submitting the broker's export to the witness.

```sh
head_hash=$(uv run --no-sync python -m demos.workload_gate.auditor \
  "$POLICY" --policy-sha256 "$POLICY_PIN" --witness "$WITNESS_URL")
uv run --no-sync python -I tools/verify_workload.py \
  "$POLICY" "$LOG" --policy-sha256 "$POLICY_PIN" --head "$head_hash"
```

The second command works offline with Python and PyNaCl alone. It checks
the pinned policy, both signatures on admitted tickets, broker and witness
signatures, event order, current head, authority along the job tree,
dataset versions and cumulative charges. It does not independently observe
the host, prove a physical GPU ran, validate the contents of omitted blobs
or establish that the broker logged actions outside its control.
