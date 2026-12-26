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
  command, copies, CPU, memory, GPUs, network destinations, time limit. The
  permit is the one used for payments: signed, single use, with an expiry, naming
  the approval behind it.
- **No other way in.** Bare Pods, Deployments, CronJobs, a shell in a running
  Pod and debug containers are refused. Pods are admitted only from the Job
  controller, for an admitted Job.
- **Network.** A Job reaches the addresses in its permit, and nothing else: one
  IPv4 address and TCP port each, with an optional name. No DNS, no ping, and no
  connection into it. See [below](#the-network).
- **Budget.** Each agent has core-seconds and GPU-seconds per period. The
  approved maximum is held at launch and charged when the work ends.
- **End.** The time limit must fit inside the permit, so Kubernetes stops the
  Job before the permit expires, even when this gate is down. A second loop, the
  reaper, stops work whose permit was revoked or has expired, and work that has
  no permit. A node that is cut off from the cluster stops the work by itself at
  the approved maximum.
- **More time.** PrivateVault's permits last at most 300 seconds. Longer work is
  extended: a new permit for a later `activeDeadlineSeconds`, up to the maximum
  approved at launch. No new permit, no more time.
- **Evidence.** Every request gets a signed receipt. Every start, extension and
  end gets a signed record. An end is recorded when the node has confirmed it, not
  when the cluster's list is empty. `tools/verify_workload_records.py` checks both
  offline, without this package.

## The network

Kubernetes adds network policies together, so one that allows undoes one that
denies. The gate therefore owns all of them in a governed namespace: one that
denies everything, and one per Job that opens its approved addresses. It finds the
Job's Pods by a label made from the permit, which no other Job can have.

- **Agents cannot change them**, also as admin of the namespace. If a policy does
  appear or change, nothing starts until the reaper has put it back, and that is
  recorded.
- **Policies of the network plugin count too.** Calico's own come before those of
  Kubernetes and Cilium's add to them, so one of either can undo the deny. The gate asks the cluster which
  kinds it has and keeps a governed namespace free of all of them.
- **A guard runs before the program.** A network plugin applies policies some time
  after a Pod starts. On the test node a Pod under a deny-all policy got out 2 to
  18 times before that. The guard tries addresses that answer, the canaries, and
  lets the program start when none of them can be reached any more.
- **A plugin that ignores policies is noticed**, if it connects a Pod at once. The
  guard then never lets the program start, and the record says `NETWORK_OPEN`.
- **A watch runs beside the program.** It goes on trying the canaries. A plugin can
  fail, or be overruled on the node, while every policy looks as it should. When a
  canary answers, the gate stops the Job, and the record says `NETWORK_OPEN`.
- **Some addresses are never opened**, whatever a permit says: link-local, where
  clouds keep credentials, loopback, multicast, and the operator's own list.

## When the check itself is taken away

A cluster administrator can remove the webhook or the namespace's label. The gate
cannot prevent that. It looks every round, and while something is not as installed
it starts nothing, records the gap and says so in two ways:

- **An alarm** to the address in `alarm`: a JSON `POST` with a `text` and the list of
  `gaps`, sent until it arrives, and once more when all is well.
- **A page**, `/enforcement`: 200 while all is in place, 503 and the gaps otherwise.
  Have a monitor outside the cluster read it. A gate that is down raises no alarm,
  so no answer is an alarm too. It is not a liveness probe.

| Gap | Meaning |
|---|---|
| `WEBHOOK_MISSING`, `WEBHOOK_CHANGED` | The cluster does not ask the gate, or not as it was set up to |
| `LABEL_MISSING` | A governed namespace has lost its label |
| `CANARY_SILENT` | A canary does not answer, so nobody can tell an open network from a closed one. Told from a minute after the gate's start on: an upgrade restarts both |
| `NETWORK_NOT_KEPT` | The gate could not read or write network policies |
| `GATE_NOT_REACHED` | The cluster asks the gate and gets no answer, so it starts nothing. Told from a minute after the gate's start on. Often a firewall between the control plane and the nodes |
| `NOT_CHECKED` | Three looks in a row failed, or the gate has not looked lately |

The verifier lists each gap with its start and length.

## Proof

```bash
uv sync --locked --extra dev
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --network calico
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --network cilium
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --nodes 2
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --chart gate.tar
```

Each starts real Kubernetes, the real PrivateVault API and the gate, and
takes about five minutes ([proof/workload_gate](../proof/workload_gate/README.md)).

## Install

With Helm: [deploy/helm/privatevault-workload-gate](../deploy/helm/privatevault-workload-gate/README.md).
By hand:

1. Run `python -m agent_dna.workload.server settings.json` on a host that agents
   cannot administer and the API server can reach over TLS.
2. Give its identity `deploy/workload-gate/rbac.yaml`: it can see and stop work
   and write network policies, read whether a node is in touch and whether its own
   webhook is in place, and start nothing.
3. Label a namespace that only Jobs use: `privatevault.io/governed=true`. **The
   reaper stops everything in it that has no permit.**
4. Apply `deploy/workload-gate/webhook.yaml` with the gate's address and CA. Give
   the gate the same file as `webhook_file`.
5. Give agents `deploy/workload-gate/agent-rbac.yaml`, in governed namespaces
   only.
6. Look for cluster-wide policies, such as Calico's `GlobalNetworkPolicy`. Many
   clusters have one that allows DNS for every Pod. It must leave governed
   namespaces out.
7. Check from an ungoverned Pod that each canary answers. One that no Pod can
   reach would make every network look closed.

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
| `identity` | The Kubernetes user name the gate runs as |
| `network` | `guard_image`, pinned, with `sh` and `nc`; `canaries`, one to four `ip` and `port`; `never`, networks no permit opens: put the cluster's service range and its nodes here |
| `canary_listen` | `host` and `port` of a canary that the gate runs itself, or `null` |
| `webhook_file` | The webhook as installed, with every field written out |
| `alarm` | `url`, https, `key_file` for its bearer token, and `ca_file` if its authority is a private one; or `null`, and nobody is told |
| `listen` | `host`, `port`, `cert_file`, `key_file` |
| `interval_seconds` | How often the reaper looks |

A client makes the Job with `agent_dna.workload.job.job_manifest(parameters,
guard=..., permit=...)` and sends it with any Kubernetes client. A Job made without
the permit, to add it as an annotation later, is refused: the label is missing.

## Limits

- **An approved address is a way out.** What a Job sends there is not looked at.
- **Reading is another.** A program can print what it may not send, or leave it in
  the status of its Pod. Reading does not pass the gate, so `agent-rbac.yaml` lets
  an agent read Jobs only. Whoever reads logs or Pods there can carry data out.
- **Cluster-wide policies are the operator's.** The gate does not look at them. One
  that allows can undo the deny, and guard and watch notice only if it opens a
  canary.
- **Single addresses only.** No names that change, no ranges, no UDP. Put a proxy
  with a fixed address in front of such a service. An address behind a Service
  must be the one the traffic ends at.
- **With Cilium, no address of a Pod.** Cilium knows Pods by their labels, and an
  address in a policy means one outside the cluster. A permit that names a Pod's
  address lets the Job start and opens nothing. Give such a service an address
  outside the cluster.
- **Pods of one Job cannot talk to each other**, so training across Pods does not
  work yet.
- **The network plugin does the blocking**, on the node. Someone who controls the
  node, or the plugin, can open it.
- **The guard looks at the start.** It cannot tell a closed network from one
  that is not up yet. A plugin that connects Pods late and ignores policies would
  not be noticed.
- **The watch needs seconds, and sees canaries only.** In the proof a Job was gone
  5 to 7 seconds after its network opened, and up to 31 requests had left. An
  opening that reaches no canary is not noticed. With the gate down, or the node
  cut off, nobody acts on it.
- **Not what the program does.** The image and the command are fixed. What the
  program computes is not seen.
- **A cluster administrator beats it.** They can remove the webhook, the label or
  the gate. While the reaper still runs it stops what gets in through the gap,
  seconds later, and the gate raises an alarm. If the gate is gone too, only your
  monitor can tell, and the record has nothing about that time.
- **Only governed namespaces.** An agent with rights elsewhere can work there.
- **Only the API server may reach the gate.** It does not authenticate its
  caller. Someone who can reach it and holds a permit could use the permit up.
  Nothing would start, and the record would say `NOT_SEEN`.
- **A node that is cut off runs work past its permit.** Nobody can reach it, so
  it stops the work only at `max_runtime_seconds`, counted from the Pod's start.
  Approve a maximum you can live with. The record stays open until the node is
  heard from, and the verifier reports the overrun. For a node that never comes
  back, the record says that no node confirmed the end. All this rests on the
  node's kubelet: when that is not running, nothing stops the work. Work that got
  in without a permit has no such limit.
- **Running work survives an old revocation list.** A list that cannot be
  refreshed stops new work. Running work ends with its permit.
- **One gate, SQLite.** No second replica. While the gate is down nothing starts
  and nothing is extended, and work can still be stopped.
- **Tested on Kubernetes 1.33** (k3s) with three network plugins: its own
  (kube-router), Calico 3.32 with iptables, and Cilium 1.20, which works with eBPF and
  in place of kube-proxy. Not with Calico's eBPF mode, its operator or its API server.
  Not on GKE, EKS or AKS: GKE's Dataplane V2 is built on Cilium, but it is Google's
  build with Google's settings. Two nodes on one machine with k3s's own plugin, one
  with the others, and no GPU. GPU amounts are bound and budgeted
  in unit tests only. A version that adds new default fields to Jobs is refused
  until `job_manifest` knows them. It needs 1.30 or later.
