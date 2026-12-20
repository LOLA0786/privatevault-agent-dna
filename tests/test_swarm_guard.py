from __future__ import annotations

import sqlite3

from agent_dna.swarm_guard import SwarmGuard


def test_swarm_guard_blocks_peer_go_fanout_and_suspends_cohort():
    conn = sqlite3.connect(":memory:")
    guard = SwarmGuard(conn)
    guard.register_cohort(
        cohort_id="cohort-treasury-1",
        max_fanout=2,
        updated_at="2026-12-20T12:00:00Z",
    )

    unauth = guard.check_peer_instruction(
        cohort_id="cohort-treasury-1",
        sender_id="peer-rogue",
        receiver_id="worker-1",
        authorized_parents={"orchestrator-1"},
        observed_at="2026-12-20T12:01:00Z",
    )
    assert unauth.allowed is False
    assert unauth.reason == "unauthorized_peer_instruction"

    ok1 = guard.check_peer_instruction(
        cohort_id="cohort-treasury-1",
        sender_id="orchestrator-1",
        receiver_id="worker-1",
        authorized_parents={"orchestrator-1"},
        observed_at="2026-12-20T12:01:05Z",
    )
    ok2 = guard.check_peer_instruction(
        cohort_id="cohort-treasury-1",
        sender_id="orchestrator-1",
        receiver_id="worker-2",
        authorized_parents={"orchestrator-1"},
        observed_at="2026-12-20T12:01:06Z",
    )
    assert ok1.allowed is True and ok2.allowed is True

    burst = guard.check_peer_instruction(
        cohort_id="cohort-treasury-1",
        sender_id="orchestrator-1",
        receiver_id="worker-3",
        authorized_parents={"orchestrator-1"},
        observed_at="2026-12-20T12:01:07Z",
    )
    assert burst.allowed is False and burst.reason == "swarm_fanout_exceeded"

    guard.suspend_cohort(
        cohort_id="cohort-treasury-1",
        reason="unauthorized_peer_board",
        updated_at="2026-12-20T12:02:00Z",
    )
    halted = guard.check_peer_instruction(
        cohort_id="cohort-treasury-1",
        sender_id="orchestrator-1",
        receiver_id="worker-1",
        authorized_parents={"orchestrator-1"},
        observed_at="2026-12-20T12:02:01Z",
    )
    assert halted.allowed is False and halted.reason == "cohort_suspended"
