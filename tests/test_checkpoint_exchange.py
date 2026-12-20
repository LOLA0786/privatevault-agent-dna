from __future__ import annotations

import sqlite3

from agent_dna.checkpoint_exchange import CheckpointExchangeStore


def test_checkpoint_exchange_detects_equivocation_and_tracks_dispute():
    conn = sqlite3.connect(":memory:")
    store = CheckpointExchangeStore(conn)

    ok = store.record_checkpoint(
        origin_org="org-buyer",
        tree_size=42,
        root_hash="sha256:aaa",
        signer_org="org-buyer",
        signature="ed25519:sig1",
        received_at="2026-12-20T10:00:00Z",
    )
    assert ok.accepted is True and ok.equivocation is False and ok.dispute_id is None

    conflict = store.record_checkpoint(
        origin_org="org-buyer",
        tree_size=42,
        root_hash="sha256:bbb",
        signer_org="org-witness",
        signature="ed25519:sig2",
        received_at="2026-12-20T10:01:00Z",
    )
    assert conflict.accepted is False
    assert conflict.equivocation is True
    assert conflict.dispute_id is not None

    open_disputes = store.list_disputes("OPEN")
    assert len(open_disputes) == 1
    assert open_disputes[0]["dispute_id"] == conflict.dispute_id

    store.update_dispute_state(dispute_id=conflict.dispute_id, state="ACKNOWLEDGED")
    assert len(store.list_disputes("ACKNOWLEDGED")) == 1
