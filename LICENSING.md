# Licence

From version 0.8.0 everybody can read the code of PrivateVault, change it and test it.
**Using it in production needs a paid licence** from Pentaprime Solutions, Inc.:
chandan.galani@privatevault.ai.

The [LICENSE](LICENSE) is the Business Source License 1.1, and it decides. This page
explains how we read it. It is not an open-source licence, and we do not call it one.

| You want to | |
|---|---|
| read the code, change it, build it, or pass it on under the same licence | free |
| test it or judge it, with test systems and made-up data | free |
| show it or teach with it | free |
| check a record, a receipt or a report that somebody gave you | free |
| let it decide on, hold back or record what counts: real money, real customers' data, systems that people work with | paid licence |
| run a pilot | the [signed pilot](docs/PILOT-SCOPE.md) says so |

Four years after a version is published, that version is under Apache-2.0.

There is no licence key in the software. What it writes for you, such as records, reports
and their check pages, is yours.

## What stays open

An auditor must be able to check your records without us, and without a licence
([ADR 0013](docs/adr/0013-open-core-split.md)).

| Part | Licence |
|---|---|
| `spec/`, `vectors/`: the formats and their test vectors | [Apache-2.0](LICENSES/Apache-2.0.txt) |
| `tools/verify_*.py`: the verifiers. `privatevault verify` runs one of them | Apache-2.0 |
| `docs/mcp-control/verify.html`: the page that checks a report | Apache-2.0 |
| `examples/langgraph_hitl/`, contributed by Kurapati manobiram | Apache-2.0 |
| `privatevault-gate/`, `sdk/typescript/`: the npm packages | MIT |

Code by others keeps its own licence: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## What was published before

Version 0.7.0 and everything before it are under [Apache-2.0](LICENSES/Apache-2.0.txt), and
so is every commit before the one that added this page. That stays so, also in production.
