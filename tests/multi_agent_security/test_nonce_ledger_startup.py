"""Replicas that start together on a new database all start."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_dna.multi_agent_security.nonce_ledger import PostgresNonceLedger
from tests.pg_support import requires_pg

psycopg_pool = pytest.importorskip("psycopg_pool")
pytestmark = requires_pg

REPLICAS = 8


def test_replicas_starting_together_all_create_the_ledger(dsn):
    with psycopg_pool.ConnectionPool(dsn, min_size=REPLICAS, max_size=REPLICAS) as pool:
        pool.wait()
        for _ in range(20):  # the race needs only one bad interleaving
            with pool.connection() as conn:
                conn.execute("DROP TABLE IF EXISTS used_votes")
            barrier = threading.Barrier(REPLICAS)

            def start(_: int, barrier: threading.Barrier = barrier) -> bool:
                barrier.wait()
                return PostgresNonceLedger(pool).health() is None

            with ThreadPoolExecutor(max_workers=REPLICAS) as threads:
                assert all(threads.map(start, range(REPLICAS)))
