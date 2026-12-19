# 0052: A checkpoint holder pins the ML-DSA key or learns it once

Status:     proposed (2026-12-03). Accept on review.
Date:       2026-12-03
Pinned by:  tests/multi_agent_security/test_counterparty_pq.py::test_a_pinned_ledger_refuses_an_ed25519_only_checkpoint;
            tests/multi_agent_security/test_counterparty_pq.py::test_an_unpinned_ledger_learns_the_key_and_refuses_a_downgrade;
            tests/multi_agent_security/test_counterparty_pq.py::test_a_learned_key_is_not_replaced_by_a_forgers;
            tests/multi_agent_security/test_counterparty_pq.py::test_a_parallel_checkpoint_teaches_no_key;
            tests/multi_agent_security/test_counterparty_pq.py::test_the_learned_key_survives_a_restart

## What forced the decision

The post-quantum half of a checkpoint protects anyone only if the party
holding the checkpoint checks it. `verify_records.py --trusted-pq-key-id`
did; the counterparty ledger, the component that holds another party's
checkpoints, checked the Ed25519 half alone. A checkpoint stripped back to
Ed25519 was accepted, and so was one co-signed by any ML-DSA key. And a pin
that must be configured by hand is a pin that most holders will not set.

## The decision

`CounterpartyLedger(path, trusted_keys, trusted_pq_key_ids=())`:

- With pins, every new checkpoint must carry a hybrid signature co-signed by
  a pinned ML-DSA key, both halves verified. Ed25519 alone is refused.
- Without pins, the ledger learns the ML-DSA key from the first BOUND hybrid
  checkpoint it accepts. In a bound envelope (ADR 0051) the trusted Ed25519
  key signs the ML-DSA key id, so while Ed25519 is unbroken that signature
  authenticates the key. From then on the learned key is a pin: an
  Ed25519-only checkpoint is a downgrade and is refused, and so is a
  checkpoint co-signed by any other ML-DSA key.
- A parallel envelope (ADR 0050) teaches nothing: nothing the Ed25519 key
  signed in it names the ML-DSA key.
- Learned keys come from the held checkpoints themselves, so they survive a
  restart and cannot be unlearned by configuration.
- A new ML-DSA key from the counterparty is refused until it is pinned.
  Rotation is an operator decision, not something a checkpoint can announce,
  because a forger holding the Ed25519 key could announce one too.

This is trust on first use with a ratchet, the way HTTP Strict Transport
Security works for HTTPS: the first bound checkpoint decides, and nothing
weaker is accepted after it.

## What this costs us

Held checkpoints are re-checked for tampering with the Ed25519 rule only;
the post-quantum policy runs once, when a checkpoint is accepted. A held
checkpoint that predates a pin stays held.

## What this does not do

- Learning is only as sound as Ed25519 at the moment of learning. A ledger
  that sees its first bound checkpoint after Ed25519 can be forged must have
  the key pinned instead.
- Acknowledgements the ledger signs remain Ed25519.
