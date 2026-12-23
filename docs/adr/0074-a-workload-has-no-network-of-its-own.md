# ADR 0074: A workload has no network but what its permit names

- Status: Accepted
- Date: 2026-12-23

## Context

ADR 0073 decides what starts and how long it runs. An approved Job could still
send anything anywhere. Kubernetes has network policies for this. Three things
make them weaker than they look.

- **They add up.** An agent that is admin of its namespace can add one that allows
  everything.
- **They come late.** The plugin applies them after the Pod has started. We
  measured it: with a deny-all policy in place beforehand, six new Pods in a row
  got out 2 to 18 times each in their first moments.
- **They may do nothing.** Some plugins accept policies and ignore them.

## Decision

1. **Destinations are part of the permit.** Each is one IPv4 address and one TCP
   port. The approver sees them, and another destination is another Job.
2. **The gate owns every policy in a governed namespace.** The API server refuses
   anyone else's, including the policy kinds of Calico and Cilium.
3. **A guard container runs first.** It ends when addresses that answer can no
   longer be reached. It is part of the exact Job, so it cannot be left out.
4. **No DNS.** A lookup carries data out. Approved addresses get their names
   through the Pod's hosts file.
5. **No connections in**, by policy and through the API server's own
   `port-forward` and proxies.
6. **Nothing starts when the state is unclear**: the deny policy is missing, a
   policy is not the gate's, or a canary does not answer.

## Alternatives

- **Wait a fixed time before starting.** It fails on the slow day and proves
  nothing on a plugin that ignores policies.
- **A mutating webhook that adds the guard.** The Job that runs would then not be
  the Job that was approved.
- **Names in place of addresses.** Policies know addresses. Resolving a name at
  approval and again at launch gives two answers.

## Consequences

- A Job starts later: by a second or two with kube-router, a few more with Calico.
- Pods of one Job cannot reach each other.
- What a program prints, or leaves in its Pod's status, needs no network. Agents
  therefore get a role that reads Jobs only.
- Operators must keep the canaries running. When one is down, nothing starts.
- If a canary dies between the launch and the guard, the guard sees a closed
  network that may not be. The window is a few seconds.

## Added on 2026-12-23: Calico

The same proof on Calico 3.32 found two gaps. The webhook refuses such policies.
The gaps were for one that got in before the namespace was governed, or while the
webhook was away.

- **Calico's own policies come before those of Kubernetes**, and the gate did not
  look for them. With the webhook removed, the agent added one. A running Job then
  sent 86 requests in about 20 seconds to an address that its permit did not name,
  and nothing took the policy out. The gate now asks the cluster which kinds of
  policy a namespace can hold, and takes out all but its own. If it may not read
  one of them, nothing starts.
- **A finalizer keeps a deleted policy in force.** The gate now takes it off first.

It also showed a limit. On a host without eBPF, Calico's XDP failed and kept it
busy, and new Pods got their network 2 to 6 seconds late. The guard then found a
closed network before there was one. Nothing got out, then or later, because Calico
did enforce the policies. The guard would not notice a plugin that connects late
and ignores them.
