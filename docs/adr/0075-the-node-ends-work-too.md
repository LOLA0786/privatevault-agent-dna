# ADR 0075: The node ends work too, and an end is what the node confirms

- Status: Accepted
- Date: 2026-12-24

## Context

ADR 0073 relies on the time limit of the Job. The cluster's control plane applies
that limit, and asks the node to stop the processes. We cut a second node off from
its cluster while a Job with a limit of 40 seconds ran on it. The Job was still
running after 150 seconds, and ended when the node was connected again.

The evidence had the same weakness. A Pod can leave the cluster's list while its
processes run on: after a forced delete, or when a cloud takes a silent node off.
The gate then recorded an end that had not happened.

## Decision

1. **The Pod carries a limit of its own**, `activeDeadlineSeconds`, which the
   node's kubelet applies without the cluster. It is part of the exact Job.
2. **That limit is the approved maximum.** Kubernetes does not let it be raised, so
   it cannot follow extensions.
3. **An empty list is not an end.** When a Pod disappears and its node had not
   reported it as stopped, the gate waits for the node's next sign of life, its
   lease in `kube-node-lease`.
4. **A node that stays silent is named.** Once its own limit has passed, the gate
   records `NODE_SILENT` and then the end. The budget is held until then.
5. **The cluster is not believed about a silent node.** The time at which it says
   the Job ended is left out, and the verifier reports the overrun.

## Alternatives

- **Set the Pod's limit to the permit's.** Extensions would be impossible.
- **Kill the work when the node loses the gate.** It keeps to the permit exactly,
  and turns every outage of the gate into an outage of all work. Worth another look
  once the gate is highly available.
- **Finalizers on Pods.** They keep the list honest, and keep Pods and namespaces
  from going away while the gate is down.

## Consequences

- On a cut-off node work can outlive its permit, up to the approved maximum.
- The end of a deleted Job is recorded up to ten seconds later, when its node is
  next heard from.
- The gate needs the right to read node leases.
- Without a running kubelet, nothing on that node stops the work.
