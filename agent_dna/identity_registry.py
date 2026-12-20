"""DB-backed identity registry for agents, roots, and voters.

Consolidates pinned keys and auditable metadata (``organisation_id``,
``vendor``, ``owner``, ``role``, ``usages``) into one append-friendly table
with dual-key overlap support for zero-downtime rotation and explicit
retirement/revocation status.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS identity_registry (
    organisation_id  TEXT NOT NULL,
    key_id           TEXT NOT NULL,
    principal        TEXT NOT NULL,
    public_key       TEXT NOT NULL,
    role             TEXT NOT NULL,
    vendor           TEXT NOT NULL,
    owner            TEXT NOT NULL,
    usages_json      TEXT NOT NULL,
    not_before       TEXT NOT NULL,
    not_after        TEXT NOT NULL,
    status           TEXT NOT NULL,
    PRIMARY KEY (organisation_id, key_id)
);
"""
_VALID_STATUS = frozenset({"ACTIVE", "ROTATING", "RETIRED", "REVOKED"})


@dataclass(frozen=True)
class RegisteredIdentity:
    organisation_id: str
    key_id: str
    principal: str
    public_key: str
    role: str
    vendor: str
    owner: str
    usages: tuple[str, ...]
    not_before: str
    not_after: str
    status: str


class IdentityRegistry:
    """SQLite/PostgreSQL-compatible identity registry with rotation support."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._conn.execute(_SCHEMA)
        self._conn.commit()

    def enrol(
        self,
        *,
        organisation_id: str,
        key_id: str,
        principal: str,
        public_key: str,
        role: str,
        vendor: str,
        owner: str,
        usages: list[str] | tuple[str, ...],
        not_before: str,
        not_after: str,
        status: str = "ACTIVE",
    ) -> None:
        if status not in _VALID_STATUS:
            raise ValueError(f"unsupported status: {status}")
        if not organisation_id or not key_id or not principal or not public_key:
            raise ValueError("identity fields must be non-empty")
        if not usages:
            raise ValueError("usages must be non-empty")
        self._conn.execute(
            "INSERT INTO identity_registry "
            "(organisation_id, key_id, principal, public_key, role, vendor, owner, "
            "usages_json, not_before, not_after, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (organisation_id, key_id) DO NOTHING",
            (
                organisation_id,
                key_id,
                principal,
                public_key,
                role,
                vendor,
                owner,
                json.dumps(sorted(set(usages))),
                not_before,
                not_after,
                status,
            ),
        )
        self._conn.commit()

    def set_status(self, *, organisation_id: str, key_id: str, status: str) -> None:
        if status not in _VALID_STATUS:
            raise ValueError(f"unsupported status: {status}")
        cur = self._conn.execute(
            "UPDATE identity_registry SET status = ? "
            "WHERE organisation_id = ? AND key_id = ?",
            (status, organisation_id, key_id),
        )
        if cur.rowcount != 1:
            raise KeyError(f"identity not found: {organisation_id}/{key_id}")
        self._conn.commit()

    def active_keys(self, organisation_id: str) -> list[RegisteredIdentity]:
        """Return both ``ACTIVE`` and ``ROTATING`` keys for zero-downtime overlap."""
        rows = self._conn.execute(
            "SELECT organisation_id, key_id, principal, public_key, role, vendor, "
            "owner, usages_json, not_before, not_after, status "
            "FROM identity_registry "
            "WHERE organisation_id = ? AND status IN ('ACTIVE', 'ROTATING') "
            "ORDER BY key_id",
            (organisation_id,),
        ).fetchall()
        return [
            RegisteredIdentity(
                organisation_id=str(r[0]),
                key_id=str(r[1]),
                principal=str(r[2]),
                public_key=str(r[3]),
                role=str(r[4]),
                vendor=str(r[5]),
                owner=str(r[6]),
                usages=tuple(json.loads(str(r[7]))),
                not_before=str(r[8]),
                not_after=str(r[9]),
                status=str(r[10]),
            )
            for r in rows
        ]
