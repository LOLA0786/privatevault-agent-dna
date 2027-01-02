# What is in which version

The newest release is **0.7.0**, of 26 December 2026. This repository is ahead of it: the
README and the guides describe `master`. What follows is not in 0.7.0.

| Not released yet | Commands | Guide |
|---|---|---|
| What protects several agents, in three commands | `multi-agent`, `swarm`, `cross-org` | [README](../README.md#several-agents-pv-multi-agent-pv-swarm-pv-cross-org) |
| Memory entries with one owner, and the extra `privatevault[memory]` | `memory` | [MEMORY.md](MEMORY.md) |
| The gate beside a customer database | `data` | [DATA-GATE.md](DATA-GATE.md) |
| Guards, and the guard that asks the vendor book: `PV_GUARDS_FILE` | | [GUARDS.md](GUARDS.md) |
| `moves` in the operations file, and one limit per vendor over all payment systems | | [ADR 0077](adr/0077-money-has-one-meaning.md) |
| One attempt for each bill over all payment systems, at the server and at the receiver. The bill book, and the files for net banking, are in cbrain | `bills` | [BILLS.md](BILLS.md) |
| Delivered, admitted, done: `agent_dna.results` and the receiver's `X-PV-Receiver-Signed-Receipt` | | [ADR 0081](adr/0081-a-result-has-three-answers.md) |
| 202 leaves a transaction open, and `PV_RECEIVER_ENDS_LATER` for routes whose answer is not the end of it | | [ADR 0084](adr/0084-a-payment-company-says-later-how-it-ended.md) |
| All payments for one order, trip or loan together stay within its total | | [TOTALS.md](TOTALS.md) |
| A payment waits until stores, another role or another company has signed how much may be paid: `PV_STATEMENTS_FILE`, also at the gate that pays | `statements` | [STATEMENTS.md](STATEMENTS.md) |
| Agents of several companies at one gate, each only with what was agreed: `PV_GUESTS_FILE`. One entry of the operations file for many things: `where` and `resource` | `guests` | [GUESTS.md](GUESTS.md) |
| A team stops together, and the operator starts it again | `swarm stopped`, `swarm stop`, `swarm start` | [MULTI-AGENT-SECURITY](MULTI-AGENT-SECURITY.md#a-team-stops-together) |

The next release changes two things that stop a start: under `PV_SECURE_PROFILE` every
operation has to say what money it moves, and every one that moves money has to say where its
bill stands, or that it has none ([changelog](../CHANGELOG.md#unreleased)).

0.7.0 is under Apache-2.0, also in production. `master` and the next release are not: using
them in production needs a paid licence ([LICENSING.md](../LICENSING.md)).

To try `master` before it is released, for a test and not for production. Nobody has signed
it or pulled it from a release:

```bash
uv tool install "git+https://github.com/LOLA0786/privatevault-agent-dna"
```

Both answer `PrivateVault 0.7.0` to `--version`. `privatevault swarm --help` tells them
apart: 0.7.0 does not know it.

0.7.0 has these commands: `approve`, `approvers`, `authority`, `channels`, `claude`, `decoys`,
`discover`, `grants`, `init`, `loop`, `mcp`, `pin`, `policy`, `secret`, `serve`, `up`,
`verify`, `wrap`.

## When `pv` is another program

`pv` is also the name of Pipe Viewer, which many Linux machines have. `privatevault` is the
same command as ours: write `privatevault up` for `pv up`. To see which one you have:

```bash
command -v pv
pv --version
```

## How this page is checked

`tests/test_versions_doc.py` fails when a command stands in neither list. Once a week, and
when these pages change, `tools/published.py` installs the newest release from PyPI on a
clean machine, runs it, and compares its commands with this page and its files with
[the release record](../deploy/procurement/PACK-2-RELEASE.md).
