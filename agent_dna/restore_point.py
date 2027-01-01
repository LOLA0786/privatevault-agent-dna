"""Nothing that was signed before a restore counts after it (ADR 0086).

A database from a backup has forgotten what happened since: that an approval was used or taken
back, that a vote was counted, that stores said "the goods went back". What is left looks
current. So whatever was signed up to the restore is not used any more, and has to be signed
again.

``agent_dna.backup restore`` writes the moment into the database that it restores. For one that
was restored in another way, such as a snapshot of the disk, ``PV_MINT_NOT_BEFORE`` says it, in
seconds since 1970. The later of the two counts.
"""

from __future__ import annotations

import math
import os
from datetime import UTC, datetime
from typing import Any

RESTORE_ENV = "PV_MINT_NOT_BEFORE"

RESTORE_SCHEMA = """
CREATE TABLE IF NOT EXISTS restore_points (
    restored_at       BIGINT NOT NULL,
    backup_created_at TEXT
);
"""


class RestorePointError(ValueError):
    """The setting is there and cannot be read. Nothing counts until it is fixed."""


def restore_point(store: Any) -> float | None:
    """When the database of this store was restored, or None when nobody says that it was."""
    of_the_store = getattr(store, "restored_at", None)
    points = [] if of_the_store is None else [of_the_store()]
    # Set means in force. An empty text or "nan" must not read as no restore.
    if (raw := os.environ.get(RESTORE_ENV)) is not None:
        try:
            said = float(raw)
        except ValueError:
            said = math.nan
        if not math.isfinite(said) or said < 0:
            raise RestorePointError(
                f"{RESTORE_ENV} is set but is not a finite number of epoch seconds"
            )
        points.append(said)
    return max((point for point in points if point is not None), default=None)


def forgotten(signed_at: float | datetime, store: Any) -> str | None:
    """Why what was signed then does not count any more, or None. In the second of the
    restore is before it: the restore tool rounds up."""
    try:
        restored_at = restore_point(store)
    except RestorePointError as exc:
        return str(exc)
    moment = signed_at.timestamp() if isinstance(signed_at, datetime) else signed_at
    if restored_at is None or moment > restored_at:
        return None
    when = datetime.fromtimestamp(restored_at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        f"it was signed before the database was restored ({when}), and what happened to it "
        "since is not known here; it has to be signed again"
    )
