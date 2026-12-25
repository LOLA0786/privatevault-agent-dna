# ADR 0076: The gate notices when it is no longer obeyed

- Status: Accepted
- Date: 2026-12-24

## Context

The gate decided at the start and then trusted what it had set up. We opened the
firewall on a node while a Job ran, with every network policy in place. The Job
sent 39 requests in 8 seconds to an address its permit did not name, and nothing
noticed. We removed the webhook and the namespace's label. The gate went on as if
nobody had anything to launch, and the record showed nothing.

## Decision

1. **A watch runs beside the program**, in the same network, and tries the
   canaries for as long as the program runs. When one answers it ends, and the gate
   stops the Job: `NETWORK_OPEN`. A watch that ends for any other reason stops the
   Job too: `NETWORK_UNWATCHED`. It is part of the exact Job.
2. **The gate compares its webhook and labels** with what the operator installed,
   every round and field by field. While something differs it admits nothing,
   records the gap, and tells an address of the operator's choice.
3. **It does not put the webhook back.** Whoever may write webhooks can see and
   block every request in the cluster. The gate may only read this one.
4. **A page for a monitor**, `/enforcement`, answers 200 only while all is in place
   and the gate has looked lately. A gate that is down raises no alarm by itself.

## Alternatives

- **Let the node kill the program**, with a liveness probe that the watch answers.
  It would work without the gate. The program shares the watch's network and could
  answer the probe in its place.
- **Read the firewall on every node.** It needs a privileged agent on each node and
  knowledge of each plugin.

## Consequences

- Between the opening and the kill, data can leave. In 38 runs on the test cluster
  it took 4.6 to 6.9 seconds, and up to 31 requests got out.
- The watch tries the canaries only. A rule that opens another address and no
  canary is not noticed.
- The kill needs the gate and a connection to the node.
- Each Pod has one more small container.
- A gate that has just started cannot be reached yet, so the cluster refuses even the
  gate's own first network policy. For one minute that is no alarm. Nothing can start
  meanwhile, because the webhook fails closed. (Changed 2026-12-25: every install
  used to raise a false alarm.)
- The record lists the gaps the gate saw. It has nothing about the time in which
  the gate itself was down.
