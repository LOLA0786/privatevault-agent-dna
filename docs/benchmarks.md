# POST /v1/decide, one measured run

Locust 2.48.0 drove `POST /v1/decide` for 30 seconds, twice, against one
`uvicorn` worker on this machine. Ten users, spawn rate 10, no wait
between requests. The body is the mintable `crm.read_contact` request
in `benchmarks/decide_load.py`. The store was SQLite. Authentication
was off (`PV_ALLOW_NO_AUTH=1`). Both runs loaded an Ed25519 receipt key
and an ML-DSA-65 seed. The first run left `PV_HYBRID_RECORDS` off, so
records were Ed25519. The second set `PV_HYBRID_RECORDS=1`, so every
record was Ed25519 plus ML-DSA-65. The profile was the synthetic one.

These are the numbers Locust wrote for the `POST /v1/decide` row. There
were no failed requests in either run. They are not a capacity claim,
and they say nothing about MCP.

| | Ed25519 records | Hybrid records |
|---|---:|---:|
| Requests | 18014 | 11827 |
| Failures | 0 | 0 |
| Requests/s | 611.9 | 396.3 |
| p50 | 11 ms | 25 ms |
| p95 | 44 ms | 29 ms |
| p99 | 110 ms | 32 ms |

The Ed25519 run was first. On this run its tail was longer than the
hybrid run's, and the hybrid run completed fewer requests per second.
That is what this machine did. It is not a claim that hybrid signing
is faster at the tail.

## Machine

- Linux 6.12.115+ x86_64, KVM guest
- 4 vCPU, Intel Xeon (family 6, model 207, stepping 2), 1 thread per core
- MemTotal 16387320 kB (`/proc/meminfo`)
- CPython 3.12.3

Reproduce with:

```bash
uv run --with locust python benchmarks/run_decision_load.py
```

The command prints the same JSON the table was copied from. It does
not write this file.
