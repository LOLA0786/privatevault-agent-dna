"""Proves an upgrade from the last release, and the way back, on one ledger.

    uv run python -m proof.upgrade                      # SQLite
    uv run python -m proof.upgrade postgresql://...     # a database that may
                                                        # create databases

Runs the shipped API of the last release from its git tag, then this version
on the same ledger, then the last release again. On PostgreSQL both then serve
at once, as they do during a rolling update. Both versions run with the
packages of this environment. Exits non-zero if an answer is not the expected
one.
"""

from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_dna.pg_store import PostgresDecisionStore
from agent_dna.sqlite_store import SQLiteDecisionStore

from .workload_gate.privatevault import AGENT, OTHER, PrivateVault, free_port

LAST_RELEASE = "v0.6.0"
ROOT = Path(__file__).resolve().parents[1]
PERMITS, RACES = 10, 10


def work(name: str) -> dict[str, Any]:
    return {"namespace": "research", "name": name}


def released(folder: Path) -> Path:
    """The source of the last release."""
    packed = subprocess.run(
        ["git", "archive", LAST_RELEASE], cwd=ROOT, check=True, stdout=subprocess.PIPE
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
        tar.extractall(folder, filter="data")
    return folder


class Upgrade:
    def __init__(self, vault: PrivateVault, old: Path, url: str | None) -> None:
        self.vault, self.old, self.url = vault, old, url
        # Long enough to outlive a slow restart.
        self.settings = {"PV_AUTHORIZATION_TTL_SECONDS": "300"}
        if url:
            self.settings["PV_DATABASE_URL"] = url
        self.failed = 0
        self.records: list[bytes] = []
        self.unfinished: dict[str, Any] | None = None
        self.permits: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

    def check(self, what: str, good: bool, seen: str = "") -> None:
        self.failed += not good
        print(f"  {'ok  ' if good else 'FAIL'} {what}{f'  [{seen}]' if seen else ''}")

    def get(self, path: str, port: int | None = None) -> bytes:
        request = urllib.request.Request(  # noqa: S310 - this computer
            f"http://127.0.0.1:{port or self.vault.port}{path}",
            headers={"X-API-Key": self.vault.keys[AGENT]["key"]},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=60) as answer:
            body: bytes = answer.read()
        return body

    def approved(self, name: str) -> dict[str, Any]:
        status, request = self.vault.decide(work(name))
        if request is None:
            raise RuntimeError(f"/v1/decide: {status}")
        return request

    def suspend(self, agent: str) -> None:
        store: Any = (
            PostgresDecisionStore(self.url)
            if self.url
            else SQLiteDecisionStore(str(self.vault.folder / "pv.db"))
        )
        when = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        store.suspend(
            "agent", agent, reason="proof", suspended_by="operator", suspended_at=when
        )
        store.close()

    def ledger(self) -> None:
        """Every earlier record is still there, byte for byte, and the whole
        verifies with the verifier of either version."""
        records = self.get("/v1/audit/export").splitlines()
        same = records[: len(self.records)] == self.records
        self.check(
            "no earlier record changed", same, f"{len(self.records)} of {len(records)}"
        )
        self.records = records
        with tempfile.TemporaryDirectory() as folder:
            export = Path(folder) / "export.jsonl"
            export.write_bytes(b"\n".join(records) + b"\n")
            for name, code in (("this version", ROOT), ("the last release", self.old)):
                tool = [sys.executable, "-I", str(code / "tools/verify_records.py")]
                done = subprocess.run([*tool, str(export)], capture_output=True)
                self.check(
                    f"the records verify with the tool of {name}", done.returncode == 0
                )

    @contextmanager
    def serving(self, vault: PrivateVault, code: Path) -> Iterator[None]:
        project = tomllib.loads((code / "pyproject.toml").read_text())["project"]
        with vault.running(code, self.settings):
            served = json.loads(self.get("/openapi.json", vault.port))["info"]
            self.check(
                "it is that version",
                served["version"] == project["version"],
                served["version"],
            )
            yield

    def use(self, title: str, code: Path) -> None:
        """One version on what the other left behind."""
        print(f"\n{title}")
        with self.serving(self.vault, code):
            if self.unfinished:
                status, permit = self.vault.mint(self.unfinished)
                self.check(
                    "a decision of the other version becomes a permit",
                    permit is not None,
                    str(status),
                )
                self.permits.append((self.unfinished, permit))
                same = [self.vault.mint(r)[1] == p for r, p in self.permits]
                self.check("the same request gets the same permit", all(same))
                changed = {"state_snapshot_digest": "sha256:" + "0" * 64}
                answers = {self.vault.mint(r | changed)[0] for r, _ in self.permits}
                self.check(
                    "no decision gets a second permit", answers == {403}, str(answers)
                )
                status = self.vault.decide(work("suspended"), agent=OTHER)[0]
                self.check("a suspended agent stays so", status == 403, str(status))
            status = self.vault.decide(work("nobody-approved"), approve=False)[0]
            self.check("no approval, no permit", status == 202, str(status))
            asked = [self.approved(f"job-{n}") for n in range(PERMITS)]
            self.permits = [(request, self.vault.mint(request)[1]) for request in asked]
            got = sum(permit is not None for _, permit in self.permits)
            self.check("approved work gets permits", got == PERMITS, f"{got}/{PERMITS}")
            self.unfinished = self.approved("unfinished")
            self.ledger()

    def both(self) -> None:
        """A rolling update: replicas of both versions on one database."""
        other = copy.copy(self.vault)
        other.port = free_port()
        print("\nBoth versions at once")
        with (
            self.serving(self.vault, self.old),
            self.serving(other, ROOT),
            ThreadPoolExecutor(8) as pool,
        ):
            servers = (self.vault, other)
            answers = list(
                pool.map(
                    lambda n: servers[n % 2].ask(work(f"both-{n}"))[0],
                    range(4 * PERMITS),
                )
            )
            self.check(
                "approved work gets permits from both",
                set(answers) == {200},
                f"{answers.count(200)}/{len(answers)}",
            )
            permits = set()
            for n in range(RACES):
                request = self.approved(f"race-{n}")
                racing = [pool.submit(s.mint, request) for s in servers for _ in "xx"]
                permits |= {json.dumps(r.result()[1]) for r in racing} - {"null"}
            self.check(
                "both asked at once, one decision gets one permit",
                len(permits) == RACES,
                f"{len(permits)} permits, {RACES} decisions",
            )
            self.ledger()


@contextmanager
def database(admin: str) -> Iterator[str]:
    import psycopg

    name = f"pv_upgrade_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(admin, autocommit=True) as db:
        db.execute(f'CREATE DATABASE "{name}"')
        try:
            yield urlsplit(admin)._replace(path=f"/{name}").geturl()
        finally:
            db.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def run(url: str | None) -> int:
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        old = released(folder / "old")
        upgrade = Upgrade(PrivateVault(folder / "vault"), old, url)
        upgrade.use(f"{LAST_RELEASE} on a new ledger", old)
        upgrade.suspend(OTHER)
        upgrade.use("This version on the same ledger", ROOT)
        upgrade.use(f"Back to {LAST_RELEASE}", old)
        upgrade.use("This version again", ROOT)
        if url:
            upgrade.both()
    return upgrade.failed


def main(argv: list[str]) -> int:
    print("PostgreSQL" if argv else "SQLite")
    if argv:
        with database(argv[0]) as url:
            failed = run(url)
    else:
        failed = run(None)
    print(f"\n{'PROVED' if not failed else f'{failed} FAILED'}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
