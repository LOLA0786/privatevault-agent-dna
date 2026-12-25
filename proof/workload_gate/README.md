# Proof: the cluster checks the permit

Real Kubernetes (k3s 1.33), the real PrivateVault API, and the workload gate as its
own process. The agent is admin of its namespace.

```bash
uv sync --locked --extra dev
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --network calico
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --network cilium
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --nodes 2

docker build -t privatevault-agent-dna:ci . && docker save privatevault-agent-dna:ci -o gate.tar
sudo -E env "PATH=$PATH" uv run python -m proof.workload_gate.prove --chart gate.tar
```

It needs Linux on x86-64, root and about 250 MB from the k3s release on GitHub, or
1.4 GB with Calico and 900 MB with Cilium, checked against pinned digests. Cilium also
needs `helm` and a kernel that lets root load eBPF programs. Use a machine you can throw
away: Kubernetes changes its network settings. Each run takes about five minutes
and exits non-zero if any answer differs from the expected one. CI runs all
five on every pull request.

| Step | What happens |
|---|---|
| 1 | A cluster whose network plugin ignores policies. An approved Job does not start its program there. |
| 2 | On a cluster that enforces them, the agent calls the API directly: a Job, `kubectl`, a Pod, a Deployment, a CronJob. All refused. |
| 3 | No approval, no permit. With one: another command, more copies, host access, another agent, too long, over budget, revoked. All refused. |
| 4 | The approved Job runs. The same permit again, more copies, more time, a shell, a debug container, leaving its Pod behind. All refused. |
| 5 | A new approval extends it past its first limit. The operator revokes the permit, and the process is killed. |
| 6 | A Job with one approved address tries the others from its first moment: another server over TCP and UDP, the Kubernetes API, the node. The agent tries to open the network, to connect in, and to redirect the approved address. With the role for agents, it cannot read what a Job leaves behind either. |
| 7 | The firewall on the node is opened while a Job runs. Every policy is still in place. The Job is killed within seconds. |
| 8 | The gate is killed. Nothing new starts, the network stays closed, work can still be stopped, and the running Job is dead before its permit expires. |
| 9 | An administrator removes the webhook, and the operator gets an alarm. A policy that allows all and a Pod with no permit get in, and the reaper removes both. |
| 10 | The webhook is weakened, then the label removed. Each raises an alarm, and an approved Job is refused meanwhile. |
| 11 | The evidence verifies offline, and an edited record does not. |

With Calico there is no step 1, and one more after the network step. The agent has
the right to write Calico's own policies, which come before those of Kubernetes. It
is refused. With the webhook removed its policy gets in, with a finalizer that
should keep it there, and the reaper takes it out.

With Cilium it is the same, with Cilium's own policies. Step 7 there switches its
enforcement off, as an operator can: Cilium goes on and lets everything through. The
approved address is a server outside the cluster, on a network of its own. One more step
shows that a Pod's address in a permit opens nothing.

With `--nodes 2` there is no step 1. Jobs run on a second node, with its own
network, mounts and cgroups on the same machine, and the servers they may or may
not reach are on the first. At the end the second node is cut off while a Job runs
on it. The cluster cannot stop the Job, and an administrator deletes its Pod by
force. The process runs on, the record does not call it stopped, and the node ends
it at the approved maximum. The verifier then reports that it outlived its permit.

With `--chart` the gate runs inside the cluster, installed with Helm from its image as
an operator would do it, and there is no step 1. It adds `--network calico` too. The
same attempts follow. At the end the release is removed, and its records stay.

What got out is read from the log of the server that plays the thief. A Pod that
nobody governs makes the same attempts and gets through, so the addresses do
answer. "Killed" is checked on the node, by looking for the process. The workload
ignores a polite stop on purpose.

## On GKE and EKS

```bash
proof/workload_gate/cloud.sh gke
proof/workload_gate/cloud.sh eks
```

Each makes a small cluster in the account that `gcloud` or `aws` is signed in to,
runs `cloud.py` on it, and deletes it. **It costs money**: a control plane, two
machines and small disks, for about an hour. It asks first. When a run is cut off,
add `delete` to the same command. On another cluster that you may break, run
`uv run python -m proof.workload_gate.cloud --context CONTEXT`.

It installs the released image with the chart, runs PrivateVault in the cluster as
well, and makes the main attempts of the table above: no permit, a changed Job, a
used permit, a shell, a revoked permit, five addresses that the permit does not
name, the webhook removed, the gate down. One of the addresses is the one where
clouds give out credentials. It cannot see processes on a node, so "stopped" is what
Kubernetes says. The report has the versions and results, and names no account.

**Not run on GKE or EKS yet.** CI runs `cloud.py` on k3s, with its own network plugin
and with Cilium, which GKE's Dataplane V2 is built on. The settings of the two
clusters were only checked with `eksctl` and `gcloud`, which made none. GKE Autopilot
is not covered: it changes Pods on their way in, and the gate refuses changed work.

## What is real

**Real:** Kubernetes, its processes, the API's decisions, permits and revocation
list, the gate, the receipts. **Stand-ins:** the approver's key is held by the
script, the script receives the alarms, and the workload is a shell loop. Limits are in
[docs/WORKLOAD-GATE.md](../../docs/WORKLOAD-GATE.md#limits).
