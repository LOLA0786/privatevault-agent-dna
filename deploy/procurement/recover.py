"""Quarantine a separately restored identity ledger before any application opens it."""

import argparse
import json
import os
import sqlite3
from pathlib import Path

from .store import encode, event


def disable(db):
    for table in ("flows", "sessions", "reviews", "members"):
        db.execute(f"DELETE FROM {table}")
    # Keep the SCIM resource IDs but force explicit re-provisioning.
    users = db.execute("SELECT id,data FROM directory WHERE kind='Users'").fetchall()
    for key, data in users:
        db.execute(
            "UPDATE directory SET active=0,data=? WHERE id=?",
            (encode(json.loads(data) | {"active": False}), key),
        )
    event(db, "recovery_quarantine")


def quarantine(path: Path):
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError("Require a private, restored pilot database")
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
    try:
        db.execute("BEGIN EXCLUSIVE")
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite check failed")
        disable(db)
        db.commit()
    finally:
        db.close()


def quarantine_database(dsn: str):
    """The same for a PostgreSQL identity database restored into a new one."""
    import psycopg

    from .pg import LOCK, TABLES, Database, rows

    with psycopg.connect(dsn, row_factory=rows) as conn:
        found = conn.execute(
            "SELECT count(*) FROM unnest(%s::text[]) t WHERE to_regclass(t) IS NOT NULL",
            (list(TABLES),),
        ).fetchone()
        if not found or found[0] != len(TABLES):
            raise ValueError("Require a restored identity database")
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (LOCK,))
        disable(Database(conn))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--quarantine-restored-copy", type=Path)
    target.add_argument(
        "--quarantine-restored-database",
        metavar="VARIABLE",
        help="environment variable holding the restored database's URL",
    )
    args = parser.parse_args()
    if args.quarantine_restored_copy:
        quarantine(args.quarantine_restored_copy)
    else:
        quarantine_database(os.environ[args.quarantine_restored_database])
    print("Restored users disabled. Reconcile SCIM before resuming.")
