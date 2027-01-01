# MCP refund server with exact-call approval

An MCP server with one money tool, `refund`. It pays only a refund that a
person approved, with exactly those arguments, once. **The payment provider is a
mock.** No money moves.

Use it as a starting point when you write the MCP server yourself. To put
approval in front of a server you did not write, use `pv wrap` instead.

## Try it

```bash
uv sync --locked --extra dev
uv run python -m examples.mcp_refund.demo
```

The demo starts the server over MCP stdio for each call and signs for a
simulated approver. To approve by hand:

```bash
uv run pv approvers init --principal you@company.example --home ~/.pv-refunds
claude mcp add refunds -- uv run --directory "$PWD" \
  python -m examples.mcp_refund.server --home ~/.pv-refunds
# Ask for a refund. It is refused with an id. Then, in a terminal:
uv run pv approve <id> --home ~/.pv-refunds
# Ask for the same refund again within 5 minutes.
```

## What is enforced

| Attempt | Result | Test in `tests/test_mcp_refund_example.py` |
|---|---|---|
| No approval | Refused, with an id for a person to approve | `test_the_demo_passes_over_stdio` |
| Any argument changed after approval | Refused | `test_an_approval_covers_no_other_arguments` |
| The approval file edited | Refused | `test_an_edited_or_foreign_approval_is_refused` |
| Approval older than 5 minutes | Refused | `test_an_approval_expires` |
| Approval used again, also after a restart | Refused | `test_a_used_approval_is_refused_after_a_restart` |
| Eight processes with one approval at once | One refund | `test_one_approval_pays_once_under_a_race` |
| `"500"`, `500.0` or `true` as the amount | Refused | `test_arguments_are_not_coerced` |
| The provider fails after the approval is claimed | Reported as unknown, approval spent | `test_a_provider_failure_spends_the_approval` |
| The server's files put back from a copy, with `PV_MINT_NOT_BEFORE` | Approvals from before are refused | `tests/test_restore_point.py` |
| Two approvals for one `refund_id` | One refund | `test_one_refund_id_is_paid_once` |

## Limits

- The approver's keys are in `--home` on the same machine. An agent that can
  read files there can sign its own approval. Run the agent as another user, or
  keep the keys on another machine and copy the approval file across.
- Stdio has no login. The server treats every caller as `refund-agent`.
- An agent that holds the provider's own credentials does not need this
  server. Give the credentials to the server only.
- The server does not check the order against a system of record, and it keeps
  no signed decision record. The full runtime does both.
- If `--home` is put back from a copy, set `PV_MINT_NOT_BEFORE` to that moment
  (`date +%s`). Used approvals in the copy look unused. 0.7.0 does not know this
  setting for approvals.
- After an unknown outcome a person must check the provider. The server does not
  reconcile.
