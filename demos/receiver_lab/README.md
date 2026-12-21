# Receiver lab: one remedy per case

A synthetic experiment that runs the repository's receiver gate unmodified.
Two agents each hold a valid signed permit to compensate the same customer
case with ₹5,000, one as a refund to the original payment and one as wallet
credit. With two separate routes both remedies go through. With one shared
route behind the receiver gate, at most one does. The lab adds no wire format
or production endpoint. It uses loopback, a throwaway SQLite ledger, test
keys and a fake downstream service. No live account, money or provider is
involved.

## Run it

From the repository root, with Python 3.12, uv and OpenSSL 3:

```bash
uv sync --locked --extra dev
uv run --locked --extra dev python -m demos.receiver_lab --out /tmp/receiver-lab-1
```

Use a new output folder on each run. A passing run ends with:

```text
split OK 2 receipts (2 admitted, 0 refused), mode=chain+signatures
shared OK 31 receipts (6 admitted, 25 refused), mode=chain+signatures
PASS   One case, two possible remedies. Split routes admitted both. Shared route admitted one.
```

Any unexpected decision, count, state, verifier result or startup failure
stops the run with an error. A partial output folder from a failed run is not
evidence of success. On macOS the built-in `openssl` is LibreSSL, and the test
certificates need OpenSSL 3: `brew install openssl@3`, then
`export PATH="$(brew --prefix openssl@3)/bin:$PATH"`.
`tests/test_receiver_lab.py` runs the lab in CI.

## Verify the receipts

Each run writes `receipts.jsonl`, `public-key.txt` and `result.json` for both
designs. Check them with the repository's standalone verifier:

```bash
for design in split shared; do uv run --locked --extra dev python -I tools/verify_receiver_receipts.py --jsonl "/tmp/receiver-lab-1/$design/receipts.jsonl" --receiver-id shop-receiver.example --receiver-key "fixture-receiver=$(cat "/tmp/receiver-lab-1/$design/public-key.txt")"; done
```

Edit a copy and the same check fails, naming each broken receipt:

```bash
sed 's/"ADMITTED"/"REFUSED"/' /tmp/receiver-lab-1/shared/receipts.jsonl > /tmp/tampered.jsonl
uv run --locked --extra dev python -I tools/verify_receiver_receipts.py --jsonl /tmp/tampered.jsonl --receiver-id shop-receiver.example --receiver-key "fixture-receiver=$(cat /tmp/receiver-lab-1/shared/public-key.txt)"
```

Each run uses a new ephemeral receipt key. A real relying party must obtain
its trusted key and ledger checkpoint independently. Only the admission and
refusal receipts are signed. The JSON summaries, mock outcomes and counts are
observations. They do not prove settlement, completeness or production
coverage.

## What this demonstrates

| Case | Expected observation |
|---|---|
| Split routes, control | Both independent permits pass. Even on one ledger, the transaction key includes the operation. Two different operations have two reservations. |
| Shared route A | Two mTLS identities have distinct signed permits to offer ₹5,000 through different remedies. A single POST operation reserves the same case once. The original-payment refund is admitted. The wallet request and replay are refused. |
| Shared route B | Eight fresh signed permits, issued to two clients. One handler invocation and seven duplicate refusals. Either remedy may win. If policy requires one preferred route, enforce it before issuing permits. |
| Shared route C | The handler returns a synthetic 503. The ledger stays INDETERMINATE. The other remedy is blocked. |
| Shared route D | A second 503 blocks the fallback. A simulated operator records a definitive negative outcome. A newly issued permit is then used and one synthetic credit completes. No automatic retry runs. |
| Access ticket T17 | A read-only role passes once. A signed admin variant, an invalid type and a duplicate are refused. No directory is modified. |
| Integrity | The verifier checks each signed chain and must reject a modified test copy. The mTLS handshake with no client certificate fails before any receipt is generated. |

Expected totals are 2 admissions in the negative control and 31 signed checks
in the shared setup, including 6 admissions and 25 refusals. Two admissions
there receive a 503. An admission counts a request that reached the handler.
It says nothing conclusive about an external effect.

## Where to inspect

- `profiles.py` holds the complete operator-owned catalog and creates a
  refusal-only check. Compare the split paths with the shared operation. These
  are mutually exclusive deployments. Never leave the control routes
  accessible in an enforced deployment.
- `fixture.py` signs temporary permits directly for testing, including
  deliberately disallowed ones. Decision and authority references are
  synthetic. It does not call the decision or approval API. Never deploy this
  issuer.
- `service.py` uses real mTLS and the existing ASGI middleware, revocation
  cache, presenter binding and receiver ledger. It passes admitted bodies to a
  fake service. The PKI, keys and database live in a temporary directory.
- `scenarios.py` checks decisions, handler counts, durable states and the
  standalone verifier. Repeat runs vary their keys, receipt times and race
  winner.

## Before a real pilot

1. Pick one merchant that owns both routes. If an upstream system can already
   enforce the same rule, compare cost before integrating. A single system of
   record with a unique constraint can be sufficient.
2. Resolve one immutable entitlement ID in the merchant service. A support
   ticket or agent-generated ID alone is unsafe. Each partial return needs a
   separately authorized entitlement and a shared remaining-balance check. The
   lab catalog covers fixed full remedies only.
3. Preserve existing identity, user approval and fraud controls. Obtain a real
   permit through decide then authorize. Put the binding and provider
   credentials in the merchant-controlled service. Remove other write paths or
   have them consult the same reservation. An external processor that never
   checks a permit must be described as downstream of the merchant gate.
4. Atomically claim the entitlement and create a durable dispatch job. Use the
   provider's stable idempotency key per intent, independent result lookup and
   authenticated status events. No automatic alternate payment while the
   outcome is unknown. Require authoritative terminal evidence and independent
   review before releasing a hold. Test crashes, concurrent requests, delayed
   callbacks and restoration from backup.
5. Add a separate signed outcome referencing the admission, provider and ledger
   result. Keep a pending state even after HTTP success until the provider
   confirms the business status. The generic receiver records 2xx as EXECUTED.
   That label must never be presented as proof of settlement.
6. Test support consoles, internal jobs, bulk imports, alternative credentials
   and emergency operations with the system owner. Report reachable routes and
   actual coverage. This lab proves neither network confinement nor
   expiry-driven workload termination.
