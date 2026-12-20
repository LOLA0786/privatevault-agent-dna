"""Quarantine a separately restored identity ledger before any application opens it."""

import argparse
import sqlite3
from pathlib import Path

from .store import event


def quarantine(path: Path):
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError("Require a private, restored pilot database")
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
    try:
        db.execute("BEGIN EXCLUSIVE")
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite check failed")
        for table in ("flows", "sessions", "reviews", "members"):
            db.execute(f"DELETE FROM {table}")
        # Keep the SCIM resource IDs but force explicit re-provisioning.
        db.execute("""UPDATE directory SET active=0,
          data=json_set(data,'$.active',json('false')) WHERE kind='Users'""")
        event(db, "recovery_quarantine")
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--quarantine-restored-copy", required=True, type=Path)
    quarantine(parser.parse_args().quarantine_restored_copy)
    print("Restored users disabled. Reconcile SCIM before resuming.")
