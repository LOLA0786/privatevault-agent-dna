# Receiver kit quickstart

Run a PrivateVault receiver gate on your own machine, with your own key, and
watch it refuse an altered payment. About 15 minutes. Every command is run
from the repository root unless noted.

What you get at the end: a gate that admitted one permitted transfer, refused
the same transfer with the amount changed, refused a replay, and a receipt
chain signed by your key that passes the open verifier.

This demo runs the gate in its two explicit demo relaxations (plain HTTP, no
revocation list). Without them the gate does not start. For a real
deployment see [Run it for real](#run-it-for-real).

The kit can also stand beside a customer database and hand out single fields instead of
passing requests on: see [the data gate](../../docs/DATA-GATE.md).

## 0. Prerequisites

- Docker with Compose v2
- Python 3.12
- This repository cloned

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
```

## 1. Generate your keys (they never leave this machine)

```sh
python -m network.receiver_kit.keygen receiver --out network/receiver_kit/keys
python -m network.receiver_kit.keygen issuer   --out network/receiver_kit/keys
```

Expected:

```
private key written to network/receiver_kit/keys/receiver.key (mode 0600, keep it here)
public key written to  network/receiver_kit/keys/receiver.pub
receiver public key: <BASE64>
private key written to network/receiver_kit/keys/issuer.key (mode 0600, keep it here)
public key written to  network/receiver_kit/keys/issuer.pub
issuer public key: <BASE64>
```

The receiver key is yours: it signs every receipt. The issuer key is a
throwaway that stands in for PrivateVault's permit signer so the demo runs
without any other party. The `keys/` directory is ignored by git.

## 2. Configure the gate

```sh
cd network/receiver_kit
cp .env.example .env
sed -i.bak "s#PASTE_ISSUER_PUBLIC_KEY_HERE#$(cat keys/issuer.pub)#" .env && rm .env.bak
mkdir -p data
```

`.env` now pins the issuer's public key. Nothing else needs changing for the
demo. `PV_RECEIVER_ID` is who you are; a permit that names another receiver
is refused.

About the destination: `PV_RECEIVER_DESTINATIONS=https://payments.partner.example`
is a logical identity the permit must name exactly, not an address. The demo
gate listens on plain `http://localhost:8080`; the permit still says `https`
because the gate admits only `https` permits.

## 3. Start the gate and the dummy upstream

```sh
docker compose up --build -d
docker compose logs gate | head -12
```

Expected in the gate log:

```
receiver gate
  receiver_id          payments.partner.example
  destinations         https://payments.partner.example
  issuer organisation  lender.example
  issuer key ids       ea-signer
  trust bundle digest  sha256:<64 hex>
  receipt key id       partner-receiver-01
  receipt public key   <BASE64, same as keys/receiver.pub>
  ledger               /data/receiver.db
  upstream             http://upstream:9001
  unprotected          GET /_health
```

How the key is handled: the gate container starts as root only to copy
`keys/receiver.key` into a private tmpfs owned by the gate user (uid 10001,
mode 0400), then drops root before the gate starts. The mounted file is
never modified. This is what makes the same compose file work on Linux,
where a bind-mounted 0600 file keeps your uid.

Demo only: port 9001 and `GET /_seen` on the upstream exist so the next step
can prove what never reached it. A real partner never exposes the upstream.
The gate is its only network path.

## 4. Send three requests from outside

```sh
cd ../..
python -m network.receiver_kit.send_test
```

Expected:

```
PASS  valid permit    got 200                              want 200                              upstream +1  upstream saw it once, permit header stripped, receipt returned
PASS  amount changed  got 403 RECEIVER_WIRE_MISMATCH       want 403 RECEIVER_WIRE_MISMATCH       upstream +0  upstream never saw the altered body
PASS  replay          got 409 RECEIVER_PERMIT_CONSUMED     want 409 RECEIVER_PERMIT_CONSUMED     upstream +0  permit already consumed; upstream saw nothing new
ALL PASS
```

What happened: `send_test` signed one permit for a 5,000 USD transfer with the
demo issuer key. The first request carried it and went through, once. The
second request carried the same permit with the body changed to 50,000 USD;
the gate recomputed the body digest, found it did not match the permit, and
refused before any byte reached the upstream. The third request was the first
one again; the receiver's own ledger had already consumed that permit.

Optional, the direct-call bypass:

```sh
curl -s -o /dev/null -w "%{http_code}\n" -X POST localhost:8080/api/v1/transfers \
  -H 'Content-Type: application/json' -d '{"amount":1}'
```

Expected: `403`. No permit, no entry.

## 5. Export the receipts and verify them with your key

The ledger lives in a Docker volume, so export inside the container and
copy the file out:

```sh
docker compose -f network/receiver_kit/docker-compose.yml exec gate \
  python -m network.receiver_kit.export_receipts --db /data/receiver.db --out /tmp/receipts.jsonl
docker compose -f network/receiver_kit/docker-compose.yml cp gate:/tmp/receipts.jsonl receipts.jsonl
python -I tools/verify_receiver_receipts.py --jsonl receipts.jsonl \
  --receiver-id payments.partner.example \
  --receiver-key "partner-receiver-01=$(cat network/receiver_kit/keys/receiver.pub)"
```

Expected (one more refused receipt if you ran the curl):

```
wrote 3 receipts to /tmp/receipts.jsonl
OK 3 receipts (1 admitted, 2 refused), mode=chain+signatures
```

The verifier is a standalone script. It does not import this package, and
the public key comes from your file, not from the receipts.

## 6. What you send back to us

Two files, nothing else:

- `receipts.jsonl`
- `network/receiver_kit/keys/receiver.pub`

Do not send `receiver.key`, `issuer.key`, `.env`, or the ledger database.
With the two files above, anyone can run the verifier and confirm that a gate
you operate, under a key only you hold, admitted the permitted action once
and refused the altered and replayed ones.

## 7. Stop

```sh
cd network/receiver_kit && docker compose down
```

## Run it for real

The gate's defaults are the hardened deployment (ADR 0027). Leave out both
demo flags and give it:

1. **Mutual TLS.** `PV_RECEIVER_TLS_CERT` and `PV_RECEIVER_TLS_KEY` (the
   gate's server certificate), and `PV_RECEIVER_CLIENT_CA` (the CA that
   signs your callers' client certificates). Every caller must present a
   certificate, and every permit must name the key of the certificate that
   presents it (ADR 0022). The issuer mints such permits when its API runs
   with `PV_PRESENTER_BUNDLE`.
2. **The revocation list.** `PV_REVOCATION_URL=https://<privatevault-api>/v1/revocations`
   and `PV_REVOCATION_API_KEY_FILE`, a file holding an API key with the scope
   `revocations:read` the issuer gives you. An audit key works too, and reads
   every record of the issuer. Add `PV_REVOCATION_CA_FILE` if the API's
   certificate is not from a public CA. The gate refreshes every 10 seconds
   and refuses every permit (503 `RECEIVER_REVOCATION_LIST_STALE`) while it
   holds no fresh list. If the API is unreachable, your receiver admits
   nothing.
3. **A private upstream.** `PV_UPSTREAM` is https and reachable only from
   the gate; do not publish its port. `PV_ALLOW_HTTP_UPSTREAM=1` only for a
   loopback upstream on the same host.
4. **One receiver host.** The consume ledger is SQLite on that host. Two
   gate hosts would each admit a permit once. Run one replica, with the
   ledger on a persistent volume.

Mount the key files read-only, as in the demo. The entrypoint gives the
gate user a private 0400 copy of the receipt key, the TLS key and the API
key, then drops root. The start-up summary shows `client TLS required`,
`presenter required` and the revocation source; anything else is a demo.

### Several companies at one gate

Agents of other companies come to your gate, each with permits of its own company: two
forwarders at a terminal, a security company at a bank. Set `PV_GUESTS_FILE` instead of the
settings for one company, and write into that file what you agreed with each of them
([GUESTS.md](../../docs/GUESTS.md), ADR 0087). What is not there does not get in, also when the
other company's server is in the wrong hands.

Put the file, the trust bundles and the API keys of the guests into one folder. The image copies
that folder for the gate user as it does with the other keys. `PV_RECEIVER_CLIENT_CA` holds the
CAs of all guests, one after the other.

## Settings reference

| Variable | Meaning |
|---|---|
| `PV_RECEIVER_ID` | Your receiver identity; must equal the permit's `credential_audience`. |
| `PV_RECEIVER_DESTINATIONS` | Logical destinations a permit may name, `;` separated. |
| `PV_ISSUER_ORGANISATION` | The issuing organisation named in permits. For several, see `PV_GUESTS_FILE`. |
| `PV_ISSUER_KEYS` | `key_id=BASE64;...` permit-signing public keys you trust. |
| `PV_RECEIPT_KEY_FILE` | Path to your Ed25519 seed file (0600). Set by compose. Or `awskms:<key ARN>` / `gcpkms:<key version>` to keep the receipt key in your KMS (ADR 0023); check it first with `python tools/kms_smoke.py`. |
| `PV_RECEIPT_KEY_ID` | The id written into every receipt you sign. |
| `PV_UPSTREAM` | The system the gate forwards admitted requests to. Set by compose. |
| `PV_ALLOW_HTTP_UPSTREAM` | `1` only for a loopback upstream inside one host. |
| `PV_LEDGER_PATH` | SQLite file for the consume ledger and receipt chain. |
| `PV_UNPROTECTED_OPERATIONS` | `GET`/`HEAD` routes that bypass the gate, `;` separated. Writes cannot be unprotected. |
| `PV_RECEIVER_TRANSACTION_KEYS` | Required unless `PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1` (ADR 0030, ADR 0040). JSON mapping a write operation to the body field naming the business transaction, e.g. `{"POST /api/v1/transfers": "invoice_id"}`. Each value is admitted once; a 202, 5xx, timeout or crash holds it until you reconcile it with `python tools/receiver_transactions.py --ledger <PV_LEDGER_PATH> list --open`. |
| `PV_RECEIVER_BILL_OPERATIONS` | Optional (ADR 0082). The operations that pay bills, `;` separated, e.g. `POST /api/v1/transfers; POST /v1/payouts`. They take a permit only when it names a bill or a person's approval, and each bill gets in once over all operations of this gate. `PV_RECEIVER_TRANSACTION_KEYS` may then be left out. With it or without, `POST /.well-known/privatevault/permit-outcome` with a permit in its header says what became of that permit ([BILLS.md](../../docs/BILLS.md)). |
| `PV_RECEIVER_ENDS_LATER` | Optional (ADR 0084). The operations whose answer is not the end of it, `;` separated, such as those of a payment company. No HTTP status finishes or frees what they claimed: an operator does, with `python tools/receiver_transactions.py`. Each needs a transaction key or pays bills. |
| `PV_RECEIVER_LEDGER_RESTORED_AT` | Set it, such as `2026-12-30T10:00:00Z`, whenever the ledger was started from a backup. The gate then lets no older permit in (`RECEIVER_LEDGER_RESTORED`), and does not say of one that it never got in: it may have forgotten. |
| `PV_STATEMENTS_FILE`, with `PV_OPERATIONS_FILE` | Optional (ADR 0085): the same two files that the decision server has. The gate then wants the signed word of every role itself, such as that of the other lender of a loan, counts all payments against the smallest number, and lets in only what the operations file has for it. Roles and partners bring what they sign to `POST /.well-known/privatevault/statement`. Each operation that takes from such a loan or order is in `PV_RECEIVER_BILL_OPERATIONS` ([STATEMENTS.md](../../docs/STATEMENTS.md#another-company)). `PV_OPERATIONS_FILE` alone changes nothing. |
| `PV_GUESTS_FILE` | Agents of several companies come to this gate (ADR 0087): for each its keys, its revocation list, the end, and what it may order here. Then `PV_ISSUER_ORGANISATION`, `PV_ISSUER_KEYS`, `PV_TRUST_BUNDLE_FILE`, `PV_REVOCATION_URL` and the settings for transactions, bills and statements are refused. `pv guests show` reads it back ([GUESTS.md](../../docs/GUESTS.md)). |
| `PV_RECEIVER_IDEMPOTENCY_HEADER` | Optional, e.g. `Idempotency-Key`: send each transaction's opaque reference upstream in that header so your system can deduplicate too. |
| `PV_GATE_UID`, `PV_GATE_GID` | Optional. The uid and gid the entrypoint drops to after copying the key (default 10001). |
| `PV_TRUST_BUNDLE_VERSION`, `PV_TRUST_BUNDLE_PINNED_AT` | Optional; both sides must agree. A pinned bundle file replaces these in Phase 2. |
| `PV_RECEIVER_TLS_CERT`, `PV_RECEIVER_TLS_KEY`, `PV_RECEIVER_CLIENT_CA` | Required, all three: serve HTTPS and require a client certificate from that CA. The image's command (`python -m network.receiver_kit.serve`) does this. |
| `PV_RECEIVER_ALLOW_PLAINTEXT` | `1` serves plain HTTP without the TLS variables. Local demo only. |
| `PV_REQUIRE_PQ_TLS` | `1` refuses to start unless the gate serves TLS and a handshake inside it negotiates ML-KEM (X25519MLKEM768 on OpenSSL 3.5 or later; ADR 0055). The start-up summary's `key exchange` line says which group it got either way. Check what clients get with `python tools/check_pq_tls.py <gate host>:8080 --cafile <server CA>`. |
| `PV_RECEIVER_REQUIRE_PRESENTER` | Default `1` with mTLS: refuse permits that do not name a presenter (ADR 0022). `0` turns that off. A permit that names one is always checked. |
| `PV_REVOCATION_URL` | Required: the issuer API's `GET /v1/revocations`, https. |
| `PV_REVOCATION_API_KEY_FILE` | Required with the URL: file holding an API key with the scope `revocations:read`. Read on every refresh, never logged. |
| `PV_REVOCATION_CA_FILE` | Optional CA for the API's certificate. |
| `PV_REVOCATION_REFRESH_SECONDS` | Optional, 1 to 300, default 10. Keep it below the list's validity (30 s by default). |
| `PV_ALLOW_HTTP_REVOCATION` | `1` allows an http list URL, inside one host only. |
| `PV_RECEIVER_ALLOW_NO_REVOCATION` | `1` runs without a list: a revoked permit is admitted until it expires. Local demo only. |
| `PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY` | `1` runs with no business key: a second decision for the same transaction mints a second permit and is admitted and paid again. Local demo, or an upstream that deduplicates itself. |
| `PV_RECEIVER_CLOCK_SKEW_SECONDS` | Whole seconds, 0 to 30 (default 0), tolerated at each end of a permit's validity window (ADR 0044). With 0, a receiver clock even slightly behind the issuer's refuses freshly minted permits as not yet valid. Keep both clocks synced (NTP); a time refusal reports the offset. |

## What this does not show

The pilot upstream is a stub that records requests. Coverage of a real API,
and making the gate its only network path, are deployment properties of your
system. Receipts prove what the gate admitted, not what the upstream did with
it. The ledger is a single SQLite file: one host. Without the demo flags the
gate admits nothing while the issuer API is unreachable for longer than the
revocation list's validity.
