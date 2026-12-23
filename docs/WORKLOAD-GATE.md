# The workload gate: the cluster checks the permit

An agent that may launch Jobs can launch any Job, for as long as it likes. This
gate moves the check out of the agent's reach. The Kubernetes API server asks it
before anything can start in a governed namespace, whoever sent the request and
with whatever client. Work also ends when its permission does.

It is the first receiver of its kind here: **launching cluster Jobs**. Writing
training data, deleting logs and reading weights are not built for a cluster
([ADR 0073](adr/0073-the-cluster-checks-the-permit.md)). The
[managed WebAssembly lab](../demos/workload_gate/README.md) is a separate
experiment. It shows data writes, weights, child permissions and a witnessed log
inside its own runtime.

## What it does

- **Start.** A Job starts only with a permit for that exact Job: image digest,
  command, copies, CPU, memory, GPUs, time limit. The permit is the one used for
  payments: signed, single use, with an expiry, naming the approval behind it.
- **No other way in.** Bare Pods, Deployments, CronJobs, a shell in a running
  Pod and debug containers are refused. Pods are admitted only from the Job
  controller, for an admitted Job.
- **Budget.** Each agent has core-seconds and GPU-seconds per period. The
  approved maximum is held at launch and charged when the work ends.
- **End.** The time limit must fit inside the permit, so Kubernetes stops the
  Job before the permit expires, even when this gate is down. A second loop, the
  reaper, stops work whose permit was revoked or has expired, and work that has
  no permit.
- **More time.** PrivateVault's permits last at most 300 seconds. Longer work is
  extended: a new permit for a later `activeDeadlineSeconds`, up to the maximum
  approved at launch. No new permit, no more time.
- **Evidence.** Every request gets a signed receipt. Every start, extension and
  end gets a signed record. `tools/verify_workload_records.py` checks both
  offline, without this package.

## Proof

```bash
uv sync --locked --extra dev
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove
```

It starts one real Kubernetes node, the real PrivateVault API and the gate, and
takes about three minutes ([proof/workload_gate](../proof/workload_gate/README.md)).

## Install

1. Run `python -m agent_dna.workload.server settings.json` on a host that agents
   cannot administer and the API server can reach over TLS.
2. Give its identity `deploy/workload-gate/rbac.yaml`: it can see and stop work,
   and start nothing.
3. Label a namespace that only Jobs use: `privatevault.io/governed=true`. **The
   reaper stops everything in it that has no permit.**
4. Apply `deploy/workload-gate/webhook.yaml` with the gate's address and CA.
5. Give agents rights in governed namespaces only.

| Setting | Meaning |
|---|---|
| `receiver_id`, `destination` | The audience and destination that permits must name |
| `trust_bundle_file` | The PrivateVault trust bundle, pinned |
| `receipt_key_file`, `receipt_key_id` | The gate's own signing key: a 32-byte seed file or a KMS reference |
| `data_directory` | Where the receipts and workload records are kept |
| `namespaces` | The governed namespaces the reaper looks after |
| `agents` | Kubernetes user name to PrivateVault agent |
| `budgets` | Per agent: `period`, `core_seconds`, `gpu_seconds` |
| `revocations` | `url` of `/v1/revocations` and `api_key_file` |
| `kubernetes` | `server`, `ca_file`, and `token_file` or `cert_file` and `key_file` |
| `listen` | `host`, `port`, `cert_file`, `key_file` |
| `interval_seconds` | How often the reaper looks |

A client makes the Job with `agent_dna.workload.job.job_manifest(parameters,
permit=...)` and sends it with any Kubernetes client.

## Limits

- **Not network isolation.** The gate decides what starts and how long it runs.
  What a running Job can reach is for network policy.
- **Not what the program does.** The image and the command are fixed. Code that
  the program downloads and runs is not seen.
- **A cluster administrator beats it.** They can remove the webhook, the label or
  the gate. While the reaper still runs it stops what gets in through the gap,
  seconds later. If both are gone, nothing does.
- **Only governed namespaces.** An agent with rights elsewhere can work there.
- **Only the API server may reach the gate.** It does not authenticate its
  caller. Someone who can reach it and holds a permit could use the permit up.
  Nothing would start, and the record would say `NOT_SEEN`.
- **A node that is cut off** keeps its processes until it is back. The workload
  stays open in the record until the node confirms.
- **Running work survives an old revocation list.** A list that cannot be
  refreshed stops new work. Running work ends with its permit.
- **One gate, SQLite.** No second replica. While the gate is down nothing starts
  and nothing is extended, and work can still be stopped.
- **Tested on Kubernetes 1.33** with one node and no GPU. GPU amounts are bound
  and budgeted in unit tests only. A version that adds new default fields to
  Jobs is refused until `job_manifest` knows them. It needs 1.30 or later.
