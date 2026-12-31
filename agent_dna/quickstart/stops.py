"""``pv swarm stopped | stop | start``: which agents are stopped, and a person's word (ADR 0085).

    pv swarm stopped --db pv.db
    pv swarm stop  --team field-team --by r.iyer --note "wrong amounts" --db pv.db
    pv swarm start --team field-team --by r.iyer --note "fixed, ticket 118" --db pv.db

For the operator, who has the server's database. An agent's key opens nothing here.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from agent_dna.circuit_breaker import BreakerConfig, CircuitBreaker
from agent_dna.pg_compat import PgCompatConnection, is_database_url

GROUPS_ENV = "PV_BREAKER_GROUPS_FILE"


@contextmanager
def _open(args: argparse.Namespace) -> Iterator[tuple[CircuitBreaker, Any]]:
    from agent_dna.composition import BreakerGroups, load_breaker_groups

    path = getattr(args, "groups_file", "")
    groups = load_breaker_groups(path) if path else BreakerGroups()
    config = BreakerConfig(
        groups=groups.members,
        group_volume_caps=groups.caps,
        stop_together=groups.stop_together,
    )
    store: Any
    where: str | PgCompatConnection
    if is_database_url(args.db):
        from agent_dna.pg_store import PostgresDecisionStore

        store = PostgresDecisionStore(args.db)
        where = PgCompatConnection(store.pool, "breaker")
    else:
        from agent_dna.sqlite_store import SQLiteDecisionStore

        where = args.breaker_db or f"{args.db}.breaker.db"
        for needed in (args.db, where):
            if not Path(needed).is_file():
                raise FileNotFoundError(f"no database at {needed}")
        store = SQLiteDecisionStore(args.db)
    try:
        breaker = CircuitBreaker(where, config)
        breaker.suspensions = store
        yield breaker, store
        breaker.close()
    finally:
        store.close()


def cmd_stopped(args: argparse.Namespace) -> int:
    """0 when no agent is stopped, 1 when one is."""
    with _open(args) as (_, store):
        rows = store.suspended_agents()
    for agent, reason, by, at in rows:
        print(f"{agent}  since {at}  by {by}  {reason}")
    if not rows:
        print("no agent is stopped")
    return 1 if rows else 0


def cmd_stop(args: argparse.Namespace) -> int:
    with _open(args) as (breaker, store):
        before = {row[0] for row in store.suspended_agents()}
        if args.team:
            breaker.stop_group(args.team, reason=args.note, by=args.by)
        else:
            if not breaker.has_seen(args.agent):
                print(
                    f"{args.agent} has asked for nothing here yet. Is the name right?"
                )
            if not args.groups_file:
                print(f"Without {GROUPS_ENV} its team is not known, and goes on.")
            breaker.stop(args.agent, reason=args.note, by=args.by)
        now = [row[0] for row in store.suspended_agents()]
    print(f"stopped: {', '.join(a for a in now if a not in before) or 'nobody new'}")
    print("A receiver hears of it with its next revocation list.")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    def operator(_actor: str, _capability: str) -> bool:
        return True  # whoever has the database

    with _open(args) as (breaker, store):
        before = [row[0] for row in store.suspended_agents()]
        if args.team:
            breaker.reset_group(args.team, args.by, operator, note=args.note)
        elif args.agent in before or breaker.is_tripped(args.agent):
            breaker.reset(args.agent, args.by, operator, note=args.note)
        still = {row[0] for row in store.suspended_agents()}
    print(f"started: {', '.join(a for a in before if a not in still) or 'nobody'}")
    if still:
        print(f"still stopped: {', '.join(sorted(still))}")
    return 0


def _run(command: Callable[[argparse.Namespace], int]) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            return command(args)
        except (OSError, sqlite3.Error, ValueError, PermissionError) as exc:
            print(exc, file=sys.stderr)
            return 2

    return run


def add_parsers(swarm: argparse.ArgumentParser) -> None:
    sub = swarm.add_subparsers(dest="action", required=False)
    stopped = sub.add_parser("stopped", help="the agents that are stopped (operator)")
    stop = sub.add_parser("stop", help="stop an agent or a team (operator)")
    start = sub.add_parser("start", help="start an agent or a team again (operator)")
    for parser, command in (
        (stopped, cmd_stopped),
        (stop, cmd_stop),
        (start, cmd_start),
    ):
        parser.set_defaults(func=_run(command))
        parser.add_argument(
            "--db", required=True, help="SQLite database path or postgresql:// URL"
        )
        parser.add_argument(
            "--breaker-db",
            default=os.environ.get("PV_BREAKER_DB", ""),
            help="with SQLite, when PV_BREAKER_DB is set for the server",
        )
    for parser in (stop, start):
        whom = parser.add_mutually_exclusive_group(required=True)
        whom.add_argument("--agent", help="its ID")
        whom.add_argument("--team", help=f"a group of {GROUPS_ENV}")
        parser.add_argument("--by", required=True, help="who says so (recorded)")
        parser.add_argument("--note", required=True, help="why (recorded)")
    stop.add_argument(
        "--groups-file",
        default=os.environ.get(GROUPS_ENV, ""),
        help=f"the server's {GROUPS_ENV} (default: that variable)",
    )
