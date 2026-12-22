"""The identity store on PostgreSQL, so that several replicas can share it.

``store.Directory`` runs every read and write inside ``tx()``. On SQLite that
takes the file's write lock. Here it takes one transaction advisory lock, so
the guarantee is the same across replicas: a role check, the approval it
releases and a directory change never interleave.

The SQL in this package is the subset both databases accept. ``Database``
replaces the ``?`` placeholders, returns rows that can be read by name, and
raises ``sqlite3`` exceptions, so the callers have one set of error rules.

Use a database of its own, not the runtime's (``runtime.py`` refuses that).
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg_pool import ConnectionPool

WAIT_SECONDS = 4
LOCK = "pv:identity"
TABLES = ("directory", "members", "flows", "sessions", "reviews", "events", "config")
# Events are numbered from a counter row, not a sequence: a rolled-back
# transaction must not leave a gap, which an auditor would read as a deletion.
DDL = """
CREATE TABLE IF NOT EXISTS directory (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
 active INTEGER NOT NULL, data TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS directory_name ON directory(kind,lower(name));
CREATE TABLE IF NOT EXISTS members (
 gid TEXT REFERENCES directory(id) ON DELETE CASCADE,
 uid TEXT REFERENCES directory(id) ON DELETE CASCADE, PRIMARY KEY(gid,uid));
CREATE TABLE IF NOT EXISTS flows (
 handle TEXT PRIMARY KEY, nonce TEXT, verifier TEXT, expires BIGINT, prior TEXT);
CREATE TABLE IF NOT EXISTS sessions (
 handle TEXT PRIMARY KEY, uid TEXT, auth BIGINT, created BIGINT, last BIGINT,
 csrf TEXT);
CREATE TABLE IF NOT EXISTS reviews (
 digest TEXT PRIMARY KEY, maker TEXT, checker TEXT, action TEXT,
 expires BIGINT, auth BIGINT, approved INTEGER);
CREATE TABLE IF NOT EXISTS events (seq BIGINT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS event_count (
 id INTEGER PRIMARY KEY CHECK (id=1), n BIGINT NOT NULL);
INSERT INTO event_count VALUES (1,0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS config (digest TEXT);
"""


class Row(tuple):
    """A row read by position or by name, as ``sqlite3.Row`` is."""

    names: tuple[str, ...]

    def keys(self):
        return self.names

    def __getitem__(self, key):
        return super().__getitem__(
            self.names.index(key) if isinstance(key, str) else key
        )


def rows(cursor):
    names = tuple(c.name for c in cursor.description or ())

    def make(values):
        row = Row(values)
        row.names = names
        return row

    return make


@contextmanager
def sqlite_errors():
    try:
        yield
    except psycopg.IntegrityError as exc:
        raise sqlite3.IntegrityError("constraint refused") from exc
    except psycopg.DataError as exc:
        raise ValueError("value refused by the database") from exc
    except psycopg.Error as exc:
        # Never quote the driver's text: it can contain the connection string.
        raise sqlite3.OperationalError("identity database unavailable") from exc


class Database:
    """One open transaction."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, args=()):
        with sqlite_errors():
            return self._conn.execute(sql.replace("?", "%s"), tuple(args))

    def executemany(self, sql, many):
        with sqlite_errors(), self._conn.cursor() as cursor:
            cursor.executemany(sql.replace("?", "%s"), list(many))

    def add_event(self, data):
        self.execute(
            """WITH next AS (UPDATE event_count SET n=n+1 RETURNING n)
          INSERT INTO events(seq,data) SELECT n,? FROM next""",
            (data,),
        )


class Server:
    """A pool on the identity database. ``tx()`` admits one writer at a time."""

    def __init__(self, dsn):
        with sqlite_errors():
            self.pool = ConnectionPool(
                dsn,
                min_size=1,
                max_size=8,
                timeout=WAIT_SECONDS,
                check=ConnectionPool.check_connection,
                kwargs={"connect_timeout": WAIT_SECONDS, "row_factory": rows},
                open=False,
            )
            try:
                self.pool.open(wait=True, timeout=WAIT_SECONDS * 2)
            except psycopg.Error:
                self.pool.close()
                raise
        with self.tx() as db:
            db._conn.execute(DDL)

    @contextmanager
    def tx(self):
        with sqlite_errors(), self.pool.connection() as conn:
            conn.execute(f"SET LOCAL lock_timeout='{WAIT_SECONDS}s'")
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (LOCK,)
            )
            yield Database(conn)

    def close(self):
        self.pool.close()


def same_database(a, b):
    """Whether two connection strings name one database, as far as they say."""
    fields = {"host": "", "hostaddr": "", "port": "5432", "dbname": ""}
    x, y = (conninfo_to_dict(value) for value in (a, b))
    return all(str(x.get(k) or v) == str(y.get(k) or v) for k, v in fields.items())


def holds_runtime(server):
    """Whether the runtime's decision ledger lives in this database."""
    with server.tx() as db:
        return db.execute("SELECT to_regclass('records') IS NOT NULL").fetchone()[0]
