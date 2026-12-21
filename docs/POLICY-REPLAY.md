# Policy replay: what is retained, and where

`pv policy check` replays a candidate rule against past decisions and reports
which ones it would have changed. Decision records store `arguments_digest`, a
SHA-256 of the arguments, never the arguments themselves. A rule cannot be
re-evaluated against a hash, so replay over sealed history needs the
rule-relevant inputs kept somewhere else. This page states that boundary. The
implementation is `agent_dna/policy_replay.py`.

## Off unless an operator turns it on

- With `PV_REPLAY_FIELDS` unset nothing is retained. `GET /v1/runtime` reports
  `policy_replay` as `not_configured`, and replay over history reports
  `unavailable`.
- `PV_REPLAY_FIELDS` is a comma-separated allowlist of argument fields, for
  example `amount,currency,target_type`. Only those fields are kept. A field
  that is not on the list is never stored, and neither is the whole payload.

## A store separate from the decision chain

- Retained fields go to a sidecar keyed by `decision_id`: `PV_REPLAY_DB`, or
  `<PV_DB_PATH>.replay.db` when that is unset. `PV_REPLAY_DB` may be a
  `postgresql://` URL so that every API instance shares it. With
  `PV_DATABASE_URL` set and no shared sidecar, each instance keeps its own
  SQLite file, and the runtime manifest says so.
- The sidecar is not part of the hash-chained audit trail. Its retention,
  access and deletion are governed on their own, and removing rows from it
  never touches a sealed record. `ReplayInputStore.purge_before` deletes rows
  older than a cutoff.
- Each retained row records the allowlist that produced it, so an auditor can
  see exactly what was and was not kept.

## Running a replay

- Without production data, against a committed decision corpus (the CI mode
  of the [policy change gate](POLICY-GATE.md)):
  `pv policy check --rule candidate.json --fixture policies/corpus.jsonl`.
- Against sealed history:
  `pv policy check --rule candidate.json --history-db pv.db --replay-fields amount,currency`.
  `--replay-fields` is required here. The sidecar defaults to
  `<history-db>.replay.db`; `--replay-db` names another one. `--since-days`
  sets the window (30 days by default). `--max-new-blocks` and
  `--max-new-allows` (0 by default) are the numbers of changed outcomes the
  change may cause.

Retaining argument fields is a data-retention decision. Have the privacy team
approve the field list before setting `PV_REPLAY_FIELDS`.
