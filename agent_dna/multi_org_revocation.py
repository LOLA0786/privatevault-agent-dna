"""Cross-organisation revocation cache and delegation revocation store.

Builds on ``agent_dna.revocation_list.RevocationListCache`` without changing
single-organisation behavior: holds one verified cache per required
``organisation_id`` and fails closed if any organisation's list is missing,
stale, or revokes the permit, agent, or organisation. Also provides a small
SQLite/PostgreSQL-compatible table for shared delegation revocations across
replicas.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from .revocation_list import (
    RECEIVER_REVOCATION_LIST_STALE,
    RevocationListCache,
    RevocationListError,
)

_DELEGATION_REVOCATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS delegation_revocations (
    kind        TEXT NOT NULL,
    scope_id    TEXT NOT NULL,
    revoked_at  TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, scope_id)
);
"""
_VALID_KINDS = frozenset({"link", "agent"})


class DelegationRevocationStore:
    """Shared DB store for delegation link and agent revocations."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._conn.execute(_DELEGATION_REVOCATION_SCHEMA)
        self._conn.commit()

    def revoke(
        self, *, kind: str, scope_id: str, revoked_at: str, reason: str = ""
    ) -> None:
        if kind not in _VALID_KINDS:
            raise ValueError(f"unsupported revocation kind: {kind}")
        if not scope_id:
            raise ValueError("scope_id must be non-empty")
        self._conn.execute(
            "INSERT INTO delegation_revocations (kind, scope_id, revoked_at, reason) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT (kind, scope_id) DO UPDATE SET revoked_at = excluded.revoked_at, "
            "reason = excluded.reason",
            (kind, scope_id, revoked_at, reason),
        )
        self._conn.commit()

    def is_revoked(self, kind: str, scope_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM delegation_revocations WHERE kind = ? AND scope_id = ?",
            (kind, scope_id),
        ).fetchone()
        return row is not None

    def list_revoked(self, kind: str | None = None) -> list[tuple[str, str]]:
        if kind is None:
            rows = self._conn.execute(
                "SELECT kind, scope_id FROM delegation_revocations ORDER BY kind, scope_id"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT kind, scope_id FROM delegation_revocations "
                "WHERE kind = ? ORDER BY scope_id",
                (kind,),
            ).fetchall()
        return [(str(r[0]), str(r[1])) for r in rows]


class MultiOrgRevocationCache:
    """Per-organisation ``RevocationListCache`` fan-out for multi-org receivers."""

    def __init__(self, bundles: Sequence[Mapping[str, Any]]) -> None:
        self._caches: dict[str, RevocationListCache] = {}
        for bundle in bundles:
            org_id = bundle.get("organisation_id")
            if not isinstance(org_id, str) or not org_id:
                raise RevocationListError("trust bundle missing organisation_id")
            if org_id in self._caches:
                raise RevocationListError(f"duplicate trust bundle for {org_id}")
            self._caches[org_id] = RevocationListCache(bundle)

    @property
    def organisation_ids(self) -> frozenset[str]:
        return frozenset(self._caches)

    def cache_for(self, organisation_id: str) -> RevocationListCache:
        """One organisation's cache, to keep fresh from its own API, e.g. with
        ``network.receiver_kit.revocations.RevocationRefresher``."""
        cache = self._caches.get(organisation_id)
        if cache is None:
            raise RevocationListError(f"untrusted organisation: {organisation_id}")
        return cache

    def update(
        self,
        organisation_id: str,
        document: Mapping[str, Any],
        *,
        now: datetime | None = None,
    ) -> None:
        self.cache_for(organisation_id).update(document, now=now)

    def refusal(
        self,
        required_orgs: Sequence[str],
        authorization: Mapping[str, Any],
        *,
        now: datetime,
        clock_skew: timedelta = timedelta(0),
    ) -> tuple[str, str] | None:
        """Return ``(reason_code, detail)`` if any required org refuses or is stale."""
        if not required_orgs:
            return (
                RECEIVER_REVOCATION_LIST_STALE,
                "no required organisations configured",
            )
        for org_id in sorted(frozenset(required_orgs)):
            cache = self._caches.get(org_id)
            if cache is None:
                return (
                    RECEIVER_REVOCATION_LIST_STALE,
                    f"no revocation cache for organisation {org_id}",
                )
            hit = cache.refusal(authorization, now=now, clock_skew=clock_skew)
            if hit is not None:
                code, detail = hit
                return code, f"{org_id}: {detail}"
        return None
