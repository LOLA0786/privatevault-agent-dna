# ADR 0073: The cluster checks the permit, and work ends with it

- Status: Accepted
- Date: 2026-12-23

## Context

The receiver gate protects APIs that sit behind it. An agent with rights on a
compute cluster does not call such an API. It talks to the scheduler, and a check
in its harness is a check it can go round. Two more things differ from payments.
A launch is not over when it is admitted, and there are many ways to start a
process in a cluster.

## Decision

1. **The scheduler asks.** The gate is a Kubernetes validating admission webhook
   that fails closed. The API server makes the call, so there is no client that
   skips it.
2. **The same permit and the same gate.** `ReceiverGate` judges the launch as it
   judges a payment. The bytes the permit binds are the Job's parameters.
3. **A Job is a function of its parameters.** The gate rebuilds the one Job that
   the signed parameters stand for and compares all of it. A field that nobody
   listed is refused, including fields that do not exist yet.
4. **One way in.** Everything else that starts a container is refused.
5. **The time limit fits inside the permit.** Kubernetes enforces it by itself.
   The reaper is a second layer, for revocation and for what got past the first.
6. **Extension, not long permits.** Permits stay short (300 seconds at most). An
   extension is an action of its own, with its own permit.
7. **Stopped means seen to be gone.** The gate never force-deletes a Pod, because
   that removes it from the list before its processes have ended.
8. **Stopping is never blocked.** Deleting work and Kubernetes' own upkeep do not
   go through the gate, so they also work while it is down.

## Not built

Each of these is its own receiver, with its own place to check:

| Action | Where the check would sit |
|---|---|
| Write training data | The storage layer, before a write to a protected dataset |
| Delete logs | The log store, or storage that cannot be deleted from |
| Read weights | The secrets or key service that releases the decryption key |

## Consequences

- The scheduler now depends on the gate: with the gate down, nothing new starts.
- Governed namespaces are for Jobs only.
- An extension that meets an edit conflict in Kubernetes uses its permit up, and
  needs another one. The work then ends at its old limit.
- The network of a running Job is decided in ADR 0074.
- What happens on a node that is cut off is decided in ADR 0075.
- How the gate notices that it is bypassed is decided in ADR 0076.
