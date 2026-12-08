"""A public, append-only log of package fingerprints for MCP servers (ADR 0061).

``pv pin`` (ADR 0060) trusts a server's first install as found. This log is
how a first install gets checked against everyone else's. For every npm
package version anyone asks about, it records the hash of the tarball the
public registry served it, once, and never changes it, as Go's checksum
database does for Go modules:

- The log fetches from the registry itself and checks the tarball against
  the registry's own integrity hash before recording it. Clients only look
  up. Nobody can submit a hash, so nobody can claim a version first with
  the wrong bytes.
- Each entry is a leaf of an RFC 9162 Merkle tree (``agent_dna.merkle``,
  kept by ``agent_dna.log_tree``), and every new tree is a
  ``pv-checkpoint/2`` signed Ed25519 + ML-DSA-65 by the log's key. An answer
  carries an inclusion proof against a signed checkpoint, and a consistency
  proof shows a later tree extends an earlier one, so the log cannot change
  an entry, or show two people different histories, without signing the
  proof against itself. The checkpoints are ordinary ``pv-checkpoint/2``,
  so ADR 0054's witnesses countersign them unchanged.
- An entry records when the registry says the version was published, so a
  client can refuse versions too new for anyone to have looked at.

An entry, hashed as canonical JSON:

    {"spec": "pv-fingerprint/1", "ecosystem": "npm",
     "package": "@acme/notes-mcp", "version": "1.0.0",
     "integrity": "sha512-...",   the tarball, as npm's lockfile records it
     "sha1": "sha1-...",          the same tarball, for old lockfiles
     "published": "2026-12-01T10:00:00.000Z" or null,
     "first_seen": "2026-12-08T09:00:00Z"}

Running one:

    python -m agent_dna.mcp_control.fingerprint_log keygen --keys log-keys/
    python -m agent_dna.mcp_control.fingerprint_log serve --keys log-keys/ \\
        --db fingerprints.db --port 8790

    GET /                                 the log's name and keys
    GET /v1/checkpoint                    the newest signed checkpoint
    GET /v1/consistency?first=M&second=N  proof that tree N extends tree M
    GET /v1/npm/<package>@<version>       the entry, its inclusion proof, and
                                          the checkpoint it is proved against
    POST /v1/npm {"packages": [...]}      up to 2,000 at once, every one proved
                                          against one checkpoint
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_dna import log_tree
from agent_dna.checkpoint import assemble_checkpoint

SPEC = "pv-fingerprint/1"
LOG_SPEC = "pv-fingerprint-log/1"
DEFAULT_ORIGIN = "pv-fingerprints"
NPM_REGISTRY = "https://registry.npmjs.org"
CHAIN = "entries"  # the checkpoint tally's one chain: the log's entries
MAX_TARBALL = 200 * 1024 * 1024
MAX_BATCH = 2000  # packages in one lookup: a large server's whole tree
FETCHERS = 8  # versions fetched from the registry at once
TIMES_CACHED = 4096  # packages whose publish times are kept between lookups
MAX_DOCUMENT = 64 * 1024 * 1024
NPM_NAME = re.compile(
    r"(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*"
)
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,99}")
ENTRY_FIELDS = frozenset(
    {
        "spec",
        "ecosystem",
        "package",
        "version",
        "integrity",
        "sha1",
        "published",
        "first_seen",
    }
)


class LogError(Exception):
    """A lookup the log cannot answer; ``status`` is the HTTP status."""

    status = 502


class BadRequestError(LogError):
    status = 400


class NotInRegistryError(LogError):
    status = 404


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def entry_hash(entry: dict[str, Any]) -> str:
    """What the Merkle leaf commits to: sha256 of the canonical entry."""
    return hashlib.sha256(canonical(entry)).hexdigest()


def entry_problem(entry: Any) -> str | None:
    """Why ``entry`` is not a well-formed fingerprint entry, or None."""
    if not isinstance(entry, dict) or set(entry) != ENTRY_FIELDS:
        return "an entry has exactly the fields of pv-fingerprint/1"
    if entry["spec"] != SPEC or entry["ecosystem"] != "npm":
        return "not a pv-fingerprint/1 npm entry"
    if not isinstance(entry["package"], str) or not NPM_NAME.fullmatch(
        entry["package"]
    ):
        return "package is not an npm package name"
    if not isinstance(entry["version"], str) or not VERSION.fullmatch(entry["version"]):
        return "version is not a version"
    if not str(entry["integrity"]).startswith("sha512-"):
        return "integrity is not a sha512 hash"
    if not str(entry["sha1"]).startswith("sha1-"):
        return "sha1 is not a sha1 hash"
    return None


def checked_name(package: str, version: str) -> tuple[str, str]:
    if not NPM_NAME.fullmatch(package):
        raise BadRequestError(f"{package!r} is not an npm package name")
    if not VERSION.fullmatch(version):
        raise BadRequestError(f"{version!r} is not an exact version")
    return package, version


def parse_specs(specs: Any) -> list[tuple[str, str]]:
    """A batch of ``package@version``, each checked."""
    if not isinstance(specs, list) or not 0 < len(specs) <= MAX_BATCH:
        raise BadRequestError(f'send {{"packages": [...]}}, 1 to {MAX_BATCH} of them')
    wanted = []
    for spec in specs:
        package, at, version = str(spec).rpartition("@")
        if not at or not package:
            raise BadRequestError(f"{spec!r}: ask for <package>@<version>")
        wanted.append(checked_name(package, version))
    return wanted


def utc_text(moment: float | None = None) -> str:
    when = datetime.fromtimestamp(time.time() if moment is None else moment, UTC)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    """urlopen, going straight to a loopback address: a proxy from the
    environment cannot reach this machine's own ports."""
    parts = urllib.parse.urlsplit(request.full_url)
    if parts.scheme not in ("http", "https"):
        raise urllib.error.URLError(f"only http and https, not {parts.scheme!r}")
    host = parts.hostname or ""
    if host in LOOPBACK:
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return direct.open(request, timeout=timeout)
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - checked above


# ---- the registry ----------------------------------------------------------------


class NpmRegistry:
    """What the public npm registry serves for one version: its tarball's
    hashes, checked against the registry's own claim, and when it was
    published."""

    def __init__(self, base: str = NPM_REGISTRY, *, timeout: float = 30.0) -> None:
        self.base = base.rstrip("/")
        parts = urllib.parse.urlsplit(self.base)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError(f"{base!r} is not an http(s) registry URL")
        self.scheme, self.host = parts.scheme, parts.netloc
        self.timeout = timeout
        self._times: dict[str, dict[str, Any]] = {}  # package -> publish times
        self._times_lock = threading.Lock()

    @contextlib.contextmanager
    def _open(self, url: str) -> Iterator[Any]:
        request = urllib.request.Request(
            url, headers={"Accept": "application/json", "User-Agent": "pv-fingerprints"}
        )
        try:
            with open_url(request, self.timeout) as response:
                yield response
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise NotInRegistryError(f"the registry has no {url}") from exc
            raise LogError(f"the registry answered {exc.code} for {url}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise LogError(f"cannot reach the registry: {exc}") from exc

    def _json(self, url: str) -> Any:
        with self._open(url) as response:
            data = response.read(MAX_DOCUMENT + 1)
        if len(data) > MAX_DOCUMENT:
            raise LogError(f"{url} is larger than {MAX_DOCUMENT} bytes")
        try:
            return json.loads(data)
        except ValueError as exc:
            raise LogError(
                f"the registry sent something other than JSON: {exc}"
            ) from exc

    def _hashes(self, url: str) -> tuple[hashlib._Hash, hashlib._Hash]:
        """SHA-512 and SHA-1 of the tarball at ``url``, read a piece at a
        time: a lookup never holds a whole tarball in memory."""
        sha512, sha1 = hashlib.sha512(), hashlib.sha1()  # noqa: S324 - npm's shasum
        size = 0
        with self._open(url) as response:
            while piece := response.read(1 << 20):
                size += len(piece)
                if size > MAX_TARBALL:
                    raise LogError(f"{url} is larger than {MAX_TARBALL} bytes")
                sha512.update(piece)
                sha1.update(piece)
        return sha512, sha1

    def fingerprint(self, package: str, version: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(package, safe="@")
        doc = self._json(f"{self.base}/{quoted}/{urllib.parse.quote(version)}")
        dist = doc.get("dist") if isinstance(doc, dict) else None
        if not isinstance(dist, dict) or doc.get("version") != version:
            raise LogError(
                f"the registry's document for {package}@{version} has no dist"
            )
        tarball = str(dist.get("tarball") or "")
        where = urllib.parse.urlsplit(tarball)
        if (where.scheme, where.netloc) != (self.scheme, self.host):
            raise LogError(
                f"the tarball for {package}@{version} is not on the registry"
            )
        sha512, sha1 = self._hashes(tarball)
        integrity = f"sha512-{base64.b64encode(sha512.digest()).decode()}"
        claimed = str(dist.get("integrity") or "")
        if claimed.startswith("sha512-") and claimed != integrity:
            raise LogError(
                f"the registry's tarball for {package}@{version} does not match "
                "its own integrity hash"
            )
        shasum = str(dist.get("shasum") or "")
        if shasum and shasum != sha1.hexdigest():
            raise LogError(
                f"the registry's tarball for {package}@{version} does not match "
                "its own shasum"
            )
        return {
            "integrity": integrity,
            "sha1": f"sha1-{base64.b64encode(sha1.digest()).decode()}",
            "published": self._published(package, version),
        }

    def _published(self, package: str, version: str) -> str | None:
        """The registry's publish time, or None: the full document can be
        large or missing, and an entry is still worth recording without it.
        Each package's times are fetched once while they cover the version
        asked about, since one tree often holds several versions of one."""
        with self._times_lock:
            times = self._times.get(package)
        if times is None or version not in times:
            try:
                doc = self._json(f"{self.base}/{urllib.parse.quote(package, safe='@')}")
            except LogError:
                return None
            found = doc.get("time") if isinstance(doc, dict) else None
            times = found if isinstance(found, dict) else {}
            with self._times_lock:
                if len(self._times) >= TIMES_CACHED:
                    self._times.clear()
                self._times[package] = times
        published = times.get(version)
        return published if isinstance(published, str) else None


# ---- the store -----------------------------------------------------------------


class LogStore:
    """Entries, the tree's stored hashes and its signed checkpoints, in
    SQLite: what ``agent_dna.log_tree`` needs to prove inclusion and
    consistency, and nothing ever rewritten."""

    def __init__(self, path: str | Path) -> None:
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS fp_entries (
                leaf_index INTEGER PRIMARY KEY,
                entry_hash TEXT NOT NULL UNIQUE,
                ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
                body TEXT NOT NULL,
                UNIQUE (ecosystem, package, version));
            CREATE TABLE IF NOT EXISTS fp_nodes (
                level INTEGER NOT NULL, idx INTEGER NOT NULL, hash BLOB NOT NULL,
                PRIMARY KEY (level, idx));
            CREATE TABLE IF NOT EXISTS fp_state (
                id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS fp_checkpoints (
                tree_size INTEGER PRIMARY KEY, body TEXT NOT NULL);
            """
        )
        self._db.commit()
        self._lock = threading.Lock()

    # what agent_dna.log_tree reads
    def log_state(self) -> str | None:
        row = self._db.execute("SELECT body FROM fp_state WHERE id = 1").fetchone()
        return row[0] if row else None

    def log_leaf_hashes(self, indices: Iterable[int]) -> dict[int, str]:
        wanted = list(indices)
        if not wanted:
            return {}
        marks = ",".join("?" * len(wanted))
        rows = self._db.execute(
            f"SELECT leaf_index, entry_hash FROM fp_entries WHERE leaf_index IN ({marks})",  # noqa: S608
            wanted,
        )
        return {int(i): str(h) for i, h in rows}

    def log_nodes(
        self, nodes: Iterable[tuple[int, int]]
    ) -> dict[tuple[int, int], bytes]:
        out = {}
        for level, index in nodes:
            row = self._db.execute(
                "SELECT hash FROM fp_nodes WHERE level = ? AND idx = ?", (level, index)
            ).fetchone()
            if row is not None:
                out[(level, index)] = bytes(row[0])
        return out

    def log_leaf_index(self, record_hash: str) -> int | None:
        row = self._db.execute(
            "SELECT leaf_index FROM fp_entries WHERE entry_hash = ?", (record_hash,)
        ).fetchone()
        return int(row[0]) if row else None

    # the log's own
    def find(
        self, ecosystem: str, package: str, version: str
    ) -> tuple[int, dict] | None:
        row = self._db.execute(
            "SELECT leaf_index, body FROM fp_entries WHERE ecosystem = ? AND package = ? "
            "AND version = ?",
            (ecosystem, package, version),
        ).fetchone()
        return (int(row[0]), json.loads(row[1])) if row else None

    def checkpoint(self) -> dict[str, Any] | None:
        row = self._db.execute(
            "SELECT body FROM fp_checkpoints ORDER BY tree_size DESC LIMIT 1"
        ).fetchone()
        return json.loads(row[0]) if row else None

    def append(
        self, entries: list[dict[str, Any]], signer: Any, origin: str
    ) -> dict[str, Any]:
        """Add ``entries`` as the next leaves and sign the new tree once, in
        one transaction. Returns the new checkpoint."""
        if not entries:
            raise ValueError("nothing to append")
        with self._lock:
            state = log_tree.LogState.from_json(self.log_state())
            rows, nodes = [], []
            for entry in entries:
                digest = entry_hash(entry)
                rows.append(
                    (
                        state.size,
                        digest,
                        entry["ecosystem"],
                        entry["package"],
                        entry["version"],
                        json.dumps(entry, sort_keys=True),
                    )
                )
                nodes += state.append(digest, "decision", CHAIN)
            checkpoint = assemble_checkpoint(
                state.tally,
                root_hash=state.root(),
                signer=signer,
                version=2,
                origin=origin,
            )
            with self._db:
                self._db.executemany(
                    "INSERT INTO fp_entries VALUES (?, ?, ?, ?, ?, ?)", rows
                )
                self._db.executemany("INSERT INTO fp_nodes VALUES (?, ?, ?)", nodes)
                self._db.execute(
                    "INSERT INTO fp_state VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET "
                    "body = excluded.body",
                    (state.to_json(),),
                )
                self._db.execute(
                    "INSERT INTO fp_checkpoints VALUES (?, ?)",
                    (state.size, json.dumps(checkpoint, sort_keys=True)),
                )
        return checkpoint


# ---- the log -------------------------------------------------------------------


class FingerprintLog:
    def __init__(
        self,
        store: LogStore,
        signer: Any,
        origin: str = DEFAULT_ORIGIN,
        *,
        npm: NpmRegistry | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store = store
        self.signer = signer
        self.origin = origin
        self.npm_registry = npm or NpmRegistry()
        self.clock = clock
        self._lock = threading.Lock()

    def identity(self) -> dict[str, Any]:
        checkpoint = self.store.checkpoint()
        return {
            "spec": LOG_SPEC,
            "origin": self.origin,
            "public_key": self.signer.public_key,
            "pq_key_id": getattr(self.signer, "pq_key_id", None),
            "registries": {"npm": self.npm_registry.base},
            "tree_size": checkpoint["record_count"] if checkpoint else 0,
        }

    def checkpoint(self) -> dict[str, Any] | None:
        return self.store.checkpoint()

    def consistency(self, first: int, second: int) -> dict[str, Any]:
        newest = self.store.checkpoint()
        size = newest["record_count"] if newest else 0
        if not 0 <= first <= second <= size:
            raise BadRequestError(f"need 0 <= first <= second <= {size}")
        return log_tree.consistency(self.store, first, second)

    def _fetched(self, wanted: tuple[str, str]) -> dict[str, Any] | LogError:
        try:
            return self.npm_registry.fingerprint(*wanted)
        except LogError as exc:
            return exc

    def _record(
        self, missing: list[tuple[str, str]]
    ) -> dict[tuple[str, str], LogError]:
        """Fetch and record versions nobody asked about before; the ones the
        registry could not vouch for, with why."""
        with ThreadPoolExecutor(max_workers=FETCHERS) as pool:  # no lock held
            facts = dict(zip(missing, pool.map(self._fetched, missing), strict=True))
        failed = {w: f for w, f in facts.items() if isinstance(f, LogError)}
        with self._lock:  # someone may have recorded some meanwhile
            new = [
                {
                    "spec": SPEC,
                    "ecosystem": "npm",
                    "package": package,
                    "version": version,
                    **found,
                    "first_seen": utc_text(self.clock()),
                }
                for (package, version), found in facts.items()
                if not isinstance(found, LogError)
                and self.store.find("npm", package, version) is None
            ]
            if new:
                self.store.append(new, self.signer, self.origin)
        return failed

    def _answer(
        self, wanted: tuple[str, str], failed: dict, size: int
    ) -> dict[str, Any]:
        problem = failed.get(wanted)
        row = None if problem else self.store.find("npm", *wanted)
        if row is None:
            error = problem or LogError(f"{wanted[0]}@{wanted[1]} was not recorded")
            return {
                "package": wanted[0],
                "version": wanted[1],
                "status": error.status,
                "error": str(error),
            }
        index, entry = row
        proof = log_tree.inclusion(self.store, entry_hash(entry), size)
        return {"entry": entry, "leaf_index": index, "proof": proof["proof"]}

    def npm_many(self, specs: Any) -> dict[str, Any]:
        """Each ``package@version``'s entry, recording the ones nobody asked
        about before, all proved against one signed checkpoint."""
        wanted = parse_specs(specs)
        unique = list(dict.fromkeys(wanted))
        missing = [w for w in unique if self.store.find("npm", *w) is None]
        failed = self._record(missing) if missing else {}
        checkpoint = self.store.checkpoint()
        size = checkpoint["record_count"] if checkpoint else 0
        return {
            "checkpoint": checkpoint,
            "entries": [self._answer(w, failed, size) for w in wanted],
        }

    def npm(self, package: str, version: str) -> dict[str, Any]:
        """One ``package@version``: its entry, its inclusion proof, and the
        checkpoint it is proved against."""
        many = self.npm_many([f"{package}@{version}"])
        (answer,) = many["entries"]
        if "error" in answer:
            raise (NotInRegistryError if answer["status"] == 404 else LogError)(
                answer["error"]
            )
        return {**answer, "checkpoint": many["checkpoint"]}


def create_app(log: FingerprintLog) -> Any:
    from fastapi import Body, FastAPI, HTTPException

    app = FastAPI(title="PrivateVault fingerprint log", docs_url=None, redoc_url=None)

    def answer(call: Callable[[], Any]) -> Any:
        try:
            return call()
        except LogError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc

    @app.get("/")
    def identity() -> dict[str, Any]:
        return log.identity()

    @app.get("/v1/checkpoint")
    def checkpoint() -> Any:
        found = log.checkpoint()
        if found is None:
            raise HTTPException(status_code=404, detail="the log is empty")
        return found

    @app.get("/v1/consistency")
    def consistency(first: int, second: int) -> Any:
        return answer(lambda: log.consistency(first, second))

    @app.get("/v1/npm/{spec:path}")
    def npm(spec: str) -> Any:
        package, at, version = spec.rpartition("@")
        if not at or not package:
            raise HTTPException(status_code=400, detail="ask for <package>@<version>")
        return answer(lambda: log.npm(package, version))

    @app.post("/v1/npm")
    def npm_many(request: dict[str, Any] = Body(...)) -> Any:  # noqa: B008
        return answer(lambda: log.npm_many(request.get("packages")))

    return app


# ---- running one -----------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    from . import keys

    parser = argparse.ArgumentParser(
        description="PrivateVault fingerprint log (ADR 0061)."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("keygen", help="new signing keys for a log")
    make.add_argument("--keys", type=Path, required=True, help="folder for the keys")
    make.add_argument("--origin", default=DEFAULT_ORIGIN, help="the log's name")
    run = commands.add_parser("serve", help="serve the log")
    run.add_argument("--keys", type=Path, required=True)
    run.add_argument("--db", type=Path, required=True)
    run.add_argument("--npm-registry", default=NPM_REGISTRY)
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=8790)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            trust = keys.create_issuer(args.keys, args.origin)
            print(json.dumps({"origin": args.origin, **trust["issuers"][0]}, indent=2))
            return 0
        trust = json.loads((args.keys / keys.TRUST_FILE).read_text())
        origin = trust["issuers"][0]["issuer"]
        log = FingerprintLog(
            LogStore(args.db),
            keys.issuer_signer(args.keys),
            origin,
            npm=NpmRegistry(args.npm_registry),
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    import uvicorn

    uvicorn.run(create_app(log), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
