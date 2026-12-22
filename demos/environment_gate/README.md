# Environment gate: a permit for one environment opens only that one

Staging and production each run commands behind their own receiver gate. A
careless forwarder passes on any command with any permit it was handed. The
receiver decides. **The command runners are mocks:** they write down what they
were asked to run and run nothing.

```bash
uv sync --locked --extra dev
uv run python -m demos.environment_gate
```

It needs OpenSSL 3 for the throwaway certificates. The run exits non-zero if
any answer differs from the expected one.

## What the receiver refuses

| Bound to | Attempt | Answer |
|---|---|---|
| Presence | No permit | 403 `RECEIVER_PERMIT_MISSING` |
| Environment | A staging permit sent to production | 403 `RECEIVER_AUDIENCE_MISMATCH` |
| Environment | The production name with another address | 403 `RECEIVER_DESTINATION_MISMATCH` |
| Environment | A production permit whose command names staging | 403 `RECEIVER_LOCAL_POLICY_REFUSED` |
| Scope | A restart permit used to wipe | 403 `RECEIVER_OPERATION_MISMATCH` |
| Scope | A permit for one service used on another | 403 `RECEIVER_WIRE_MISMATCH` |
| Scope | A signed permit for something production never allows | 403 `RECEIVER_LOCAL_POLICY_REFUSED` |
| Time | Expired, or not valid yet | 403 `RECEIVER_PERMIT_EXPIRED`, `RECEIVER_PERMIT_NOT_YET_VALID` |
| Time | Revoked | 403 `RECEIVER_PERMIT_REVOKED` |
| Issuer | Signed by an unknown key | 403 `RECEIVER_PERMIT_SIGNATURE_INVALID` |
| Presenter | Another agent's certificate | 403 `RECEIVER_PRESENTER_MISMATCH` |
| Single use | The admitted permit again | 409 `RECEIVER_PERMIT_CONSUMED` |

One command is admitted in each environment. Each receiver signs a receipt for
every answer, and the run checks them with `tools/verify_receiver_receipts.py`.
`tests/test_environment_gate.py` runs all of this in CI.

## What this does not show

- **No network isolation.** The last step sends the refused command straight to
  the runner's own port, and it goes through. In a real deployment the runner
  must be reachable only from the gate, and that is for you to build and test.
- **No control over outgoing traffic.** The sender is not restricted. It can
  contact anything it likes. The receiver decides only what it accepts.
- **No real decisions.** Permits come from the receiver lab's test issuer. The
  signatures are real, but no policy or person approved these commands.
- **One machine.** Both receivers run on loopback with SQLite ledgers.

`environments.py` holds the two receivers and their rules. The gate, proxy,
ledger, revocation list and mTLS code are the shipped ones, unmodified.
