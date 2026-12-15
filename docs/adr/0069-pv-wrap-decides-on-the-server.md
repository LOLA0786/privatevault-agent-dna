# 0069: pv wrap decides on the server

Status:     accepted
Date:       2026-12-15
Pinned by:  tests/test_wrap_server.py::test_an_agent_suspended_through_the_api_is_refused_through_pv_wrap
            (a suspension made on the server reaches pv wrap) and
            tests/test_wrap_server.py::test_the_servers_record_is_the_evidence_and_this_machine_only_refuses
            (one evidence trail; this machine can only refuse)

## Context

`pv wrap` decides each call on its own machine, against a ledger of its own
(`~/.privatevault/mcp/<name>.db`, one per wrapped server). What only the
PrivateVault server knows does not reach it: the suspensions the tripwire
writes (ADR 0068), the planted values it looks for, the grants kept there.
The PR 299 review ran it: an agent suspended through the API was still
allowed through `pv wrap`. The check PR 299 added looks in the gateway's own
ledger, which the tripwire never writes to.

## Decision

`pv wrap --server` decides every call on the PrivateVault at
`PV_ENFORCE_URL`, as the agent the server knows (`PV_API_KEY`,
`PV_AGENT_ID`), before anything else
(`agent_dna/gateway/server_decision.py`).

- The server's signed record is the call's one evidence trail. The gateway
  binds what it sends to that record and reports there what became of the
  call (`POST /v1/outcome`: `ok` when sent and answered, `indeterminate`
  when sent and the answer is unknown).
- This machine's own decision runs only when the server has allowed the
  call, as a check that can only refuse and that seals nothing here. A
  refusal here is reported to the server's record as the call's outcome
  (`refused`, not sent), so no ledger contradicts the server's. A hold here
  does not count: in this mode, grants and approvals are the server's.
- The server sees every call first, so a planted value trips it even in a
  call this machine would have refused.
- If the server cannot be reached (no answer, or HTTP 502, 503 or 504),
  calls are refused. `--if-server-unreachable local` decides them here
  instead, sealed in the gateway's ledger, without the server's suspensions
  or its check for planted values. The startup line names the setting, and
  the gateway says when it starts deciding alone and when the server
  answers again. Any other answer from the server (a refusal, a bad key, a
  fault) is final.
- Without `--server`, `pv wrap` decides alone, as before, and its startup
  line says that a suspension made on a PrivateVault server does not reach
  it.

## Consequences

- One round trip to the server for every call.
- While the server is down, every wrapped tool is refused, unless the
  operator chose to decide locally, which drops the server's suspensions and
  planted-value check for as long as it lasts.
- A call the server holds for approval is refused through `pv wrap
  --server`: the server accepts an approval only on a decide that can mint a
  permit, and the gateway sends a plain one. Approving through `pv wrap` in
  this mode is not built.
- An outcome that cannot be reported (the server went away between the
  decision and the report) is said on stderr; the server's record then shows
  the decision without what became of it.

## What it does not do

- The HTTPS egress gateway and the in-process connector middleware still
  decide on their own machine. `ServerDecisionMiddleware` wraps any
  middleware with the connector's `handle` contract, but only `pv wrap` uses
  it so far.
- It does not look for planted values on the gateway's machine; the server
  does.
- It does not stop a call that never came through `pv wrap`: refusing those
  is the system of record's job (the receiver gate, ADR 0019).

## What would make us revisit

- Approvals through `pv wrap --server`, by sending a decide that can mint a
  permit.
- The same mode for the HTTPS egress gateway and the connector.
- Outcomes that must not be lost: a local outbox, sent when the server
  answers again.
