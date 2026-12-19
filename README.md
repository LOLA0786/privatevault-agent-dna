

https://github.com/user-attachments/assets/4fab6944-7ddd-4f61-ae73-e19a91164a73



https://github.com/user-attachments/assets/23c3fd70-8d2e-479f-92d1-b6dae6481ddd

# PrivateVault

[![ci](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml/badge.svg)](https://github.com/LOLA0786/privatevault-agent-dna/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Decision service for AI agent actions. It checks each action before it runs and returns allow, require approval, or block. Every decision is a hash-chained, signed record.

```
agent --> POST /v1/decide --> precedence --> 200 allow / 202 approval / 403 block
                                    |
                                    v
                          hash-chained record --> tools/verify_records.py
```

The learned drift score can send an action to a person. It cannot allow or block one. A fault, a bad input, or missing authority is a block. The promises are in [INVARIANTS.md](INVARIANTS.md). The decision path is in [docs/architecture/DECISION-PATH.md](docs/architecture/DECISION-PATH.md).

## Quick start

```bash
uv sync --locked --extra dev
python -m pytest -q                    # 4314+ tests
PV_ALLOW_NO_AUTH=1 uv run python -m uvicorn api.server:app --port 8000
```

`PV_ALLOW_NO_AUTH=1` is local only. A forgotten key file otherwise refuses to start.

```bash
curl -s -X POST localhost:8000/v1/decide \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"a1","capability":"crm.read_contact","timestamp":1700000000,"arguments":{}}'
```

`crm.read_contact` is in the synthetic profile the service ships, so this request is an allow when nothing else is configured. Check a sealed export with `python tools/verify_records.py`. That verifier uses the Python standard library and does not import this repository.

## Security model

Models propose. They do not authorize. The gate decides from a fixed order in `spec/contracts/precedence-order.json`. An allow that changes something gets a signed, single-use permit for those exact bytes. The receiver gate refuses a changed byte, a replay, or a permit from an unpinned key.

Signing keys are a seed, an `awskms:` or `gcpkms:` reference, or a `custody:` name for an envelope-wrapped seed. Private keys are not committed. Who holds each key is in [docs/architecture/TRUST-AND-KEYS.md](docs/architecture/TRUST-AND-KEYS.md). Trust assumptions and residual risk are in [docs/SECURITY.md](docs/SECURITY.md). Vulnerability reports go to the address in [SECURITY.md](SECURITY.md).

## Benchmarks

One Locust run of `POST /v1/decide`, with and without hybrid Ed25519 + ML-DSA-65 records, is in [docs/benchmarks.md](docs/benchmarks.md). Those numbers are from one machine. They are not a capacity claim.

## Limitations

The full list is [docs/WHAT-WE-DO-NOT-CLAIM.md](docs/WHAT-WE-DO-NOT-CLAIM.md).

- The drift profile ships fit on synthetic traces. `PV_PROFILE_TRACES` can point at a log you supply. Label fields and blocked outcomes are left out. That fit does not produce an accuracy number. `GET /` states which profile is loaded.
- There is no SOC 2 or ISO 27001 certification.
- Determinism here means the same inputs and the same policy version produce the same verdict. It is not a formal proof.
- MCP transport has not been load-tested. The decide-path numbers above are one machine.
- Cross-agent invariants run only when a connector supplies a declared correlation window.
- The offline discovery loop proposes policy changes. It cannot approve or deploy them.
- Complete mediation requires every consequential effect to go through an adapter that passes the conformance suite, or an out-of-process observer.

## License

Apache-2.0. See [LICENSE](LICENSE).
