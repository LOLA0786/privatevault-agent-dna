"""Local directory and approval gate. Every authorisation reads current membership."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException

from agent_dna.approval_bridge import MAX_APPROVALS, ApprovalContext, ApprovalVerdict
from agent_dna.approval_v01 import approval_artifact_digest
from agent_dna.authority_v01 import sha256_digest

DDL = """
CREATE TABLE IF NOT EXISTS directory (
 id TEXT PRIMARY KEY,kind TEXT NOT NULL,name TEXT COLLATE NOCASE NOT NULL,
 active INTEGER NOT NULL, data TEXT NOT NULL, UNIQUE(kind,name));
CREATE TABLE IF NOT EXISTS members (
 gid TEXT REFERENCES directory(id) ON DELETE CASCADE,
 uid TEXT REFERENCES directory(id) ON DELETE CASCADE, PRIMARY KEY(gid,uid));
CREATE TABLE IF NOT EXISTS flows (
 handle TEXT PRIMARY KEY, nonce TEXT, verifier TEXT, expires INTEGER, prior TEXT);
CREATE TABLE IF NOT EXISTS sessions (
 handle TEXT PRIMARY KEY,uid TEXT,auth INTEGER,created INTEGER,last INTEGER,csrf TEXT);
CREATE TABLE IF NOT EXISTS reviews (
 digest TEXT PRIMARY KEY, maker TEXT, checker TEXT, action TEXT,
 expires INTEGER, auth INTEGER, approved INTEGER);
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT,data TEXT);
CREATE TABLE IF NOT EXISTS config (digest TEXT);
"""
ROLES = {"maker", "checker", "admin", "auditor"}
IDLE = 600
SESSION = 1800
FRESH = 120
# The identity provider's clock, or another replica's, may run slightly ahead
# of or behind ours.
SKEW = 30


def now():
    return int(time.time())


def encode(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def check(ok, status=403, reason="Permission denied"):
    if not ok:
        raise HTTPException(status, reason)


def event(db, op, **details):
    data = encode(dict(at=now(), event=op, **details))
    if isinstance(db, sqlite3.Connection):
        db.execute("INSERT INTO events(data) VALUES (?)", (data,))
    else:
        db.add_event(data)


def revoke(db, uid, why):
    db.execute("DELETE FROM sessions WHERE uid=?", (uid,))
    db.execute("DELETE FROM reviews WHERE maker=? OR checker=?", (uid, uid))
    db.execute("DELETE FROM flows WHERE prior=?", (uid,))
    event(db, "revoked", uid=uid, reason=why)


def https(url):
    p = urlsplit(url)
    if (
        p.scheme != "https"
        or not p.hostname
        or p.username is not None
        or p.fragment
        or p.query
    ):
        raise ValueError(
            "Require fixed HTTPS URLs without credentials, query or fragment"
        )


class Directory:
    """The pilot's identity state: a private SQLite file, or a PostgreSQL
    database shared by every replica when ``dsn`` is given."""

    def __init__(self, path, config, dsn=None):
        self.path = Path(path) if dsn is None else None
        self.server = None
        self.config = config
        self.fingerprint = digest(encode(config))
        for field in ("origin", "issuer", "authorize", "token", "jwks"):
            https(config[field])
        if urlsplit(config["origin"]).path or len(config["client_id"]) < 1:
            raise ValueError("Set a bare origin and a client ID")
        if not set(config["groups"].values()) <= ROLES:
            raise ValueError("Unknown role")
        if not all(type(n) is int and n >= 0 for n in config["thresholds"].values()):
            raise ValueError("Use nonnegative integer thresholds")
        self.users: dict[str, dict] = {}
        self._bindings(config)
        if dsn is None:
            self._open_file()
        else:
            from .pg import Server

            self.server = Server(dsn)
        self._adopt(config)

    def _bindings(self, config):
        principals = set()
        for sub, binding in config["bindings"].items():
            uid, person, principal = (
                binding[k] for k in ("uid", "person", "principal")
            )
            if not all(
                isinstance(s, str) and s.strip() == s and s
                for s in (uid, person, principal, sub)
            ):
                raise ValueError("Incomplete binding")
            if uid in self.users or principal.casefold() in principals:
                raise ValueError("Ambiguous binding")
            principals.add(principal.casefold())
            self.users[uid] = dict(binding, sub=sub, iss=config["issuer"])

    def _open_file(self):
        if not self.path.is_absolute() or self.path.parent.stat().st_mode & 0o077:
            raise ValueError("Use a private 0700 state directory and absolute path")
        if not self.path.exists():
            self.path.touch(mode=0o600, exist_ok=False)
        if self.path.is_symlink() or self.path.stat().st_mode & 0o077:
            raise ValueError("Use a private local database")
        with self._raw() as db:
            db.executescript(DDL)

    def _adopt(self, config):
        """Make this configuration the current one. A changed configuration
        clears every sign-in and review made under the old one."""
        with self._raw() as db:
            row = db.execute("SELECT digest FROM config").fetchone()
            if not row or row[0] != self.fingerprint:
                for name in ("reviews", "flows", "sessions", "config"):
                    db.execute(f"DELETE FROM {name}")
                db.execute("INSERT INTO config VALUES (?)", (self.fingerprint,))
                event(
                    db,
                    "configuration",
                    fingerprint=self.fingerprint,
                    groups=config["groups"],
                )

    @contextmanager
    def _raw(self):
        if self.server is not None:
            with self.server.tx() as db:
                yield db
            return
        db = sqlite3.connect(self.path, timeout=4)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        finally:
            db.close()

    @contextmanager
    def tx(self):
        with self._raw() as db:
            # Another replica may have started with newer groups or bindings.
            # This one must not go on deciding with the old ones.
            row = db.execute("SELECT digest FROM config").fetchone()
            check(
                row and row[0] == self.fingerprint,
                503,
                "Identity configuration changed. Restart this replica",
            )
            yield db

    def close(self):
        if self.server is not None:
            self.server.close()

    def role(self, db, uid):
        groups = db.execute(
            """SELECT gid FROM members JOIN directory ON uid=id
          WHERE uid=? AND kind='Users' AND active=1""",
            (uid,),
        )
        roles = {self.config["groups"].get(g[0]) for g in groups} - {None}
        check(uid in self.users and len(roles) == 1)
        return roles.pop()

    def session(self, db, cookie, csrf=None):
        sid = digest(cookie or "")
        s = db.execute("SELECT * FROM sessions WHERE handle=?", (sid,)).fetchone()
        check(
            s
            and -SKEW <= now() - s["last"] < IDLE
            and -SKEW <= now() - s["created"] < SESSION,
            401,
            "Sign in again",
        )
        if csrf is not None:
            check(
                isinstance(csrf, str)
                and csrf.isascii()
                and secrets.compare_digest(csrf, s["csrf"])
            )
        db.execute("UPDATE sessions SET last=? WHERE handle=?", (now(), sid))
        return dict(s, role=self.role(db, s["uid"]))

    def require_recent(self, action, auth):
        params = action["parameters"]
        amount = params.get("amount")
        limit = self.config["thresholds"].get(
            action["action"] + "/" + str(params.get("currency"))
        )
        if limit is None or type(amount) is not int or amount < 0 or amount >= limit:
            check(-SKEW <= now() - auth <= FRESH, 403, "Fresh authentication required")

    def submit(self, db, session, block, bridge):
        check(session["role"] == "maker")
        maker = self.users[session["uid"]]
        request = block["request"]
        action = request["action"]
        # Verify before display. The original bridge repeats this with the real caller.
        verdict, expiry = bridge._check_one(
            block,
            context=ApprovalContext(
                sha256_digest(action), frozenset([maker["principal"]])
            ),
            agent_id=action["subject_key_id"],
            now=bridge.clock(),
        )
        check(verdict.ok, 400, "Signed approval was refused")
        candidates = [
            x
            for x in self.users.values()
            if x["principal"] == verdict.approver_principal
        ]
        check(len(candidates) == 1)
        checker = candidates[0]
        self.pair(db, maker["uid"], checker["uid"])
        from datetime import datetime

        end = int(datetime.fromisoformat(expiry).timestamp())
        db.execute("DELETE FROM reviews WHERE expires<=?", (now(),))
        cur = db.execute(
            "INSERT INTO reviews VALUES(?,?,?,?,?,NULL,NULL) ON CONFLICT DO NOTHING",
            (
                verdict.artifact_digest,
                maker["uid"],
                checker["uid"],
                encode(action),
                end,
            ),
        )
        check(cur.rowcount == 1, 409, "Already submitted")
        event(
            db,
            "submitted",
            actor=maker,
            auth_time=session["auth"],
            artifact=verdict.artifact_digest,
            action_digest=request["action_digest"],
            checker=checker["uid"],
        )

    def pair(self, db, maker, checker):
        check(self.role(db, maker) == "maker" and self.role(db, checker) == "checker")
        check(
            self.users[maker]["person"].casefold()
            != self.users[checker]["person"].casefold()
        )

    def review(self, db, session, key, accept):
        check(session["role"] == "checker")
        r = db.execute(
            """SELECT * FROM reviews WHERE digest=? AND checker=?
          AND approved IS NULL AND expires>?""",
            (key, session["uid"], now()),
        ).fetchone()
        check(r)
        self.pair(db, r["maker"], r["checker"])
        if accept:
            self.require_recent(json.loads(r["action"]), session["auth"])
        db.execute(
            "UPDATE reviews SET approved=?,auth=? WHERE digest=?",
            (int(accept), session["auth"], key),
        )
        event(
            db,
            "approved" if accept else "declined",
            actor=self.users[r["checker"]],
            auth_time=session["auth"],
            artifact=key,
            action_digest=sha256_digest(json.loads(r["action"])),
        )


class Gate:
    """Serialise the human check and the standard bridge claim against SCIM."""

    def __init__(self, store, bridge):
        self.store = store
        self.bridge = bridge
        self.policy = bridge.policy
        self.trust_bundle = bridge.trust_bundle
        self.organisation_id = bridge.organisation_id

    def consider(self, approval, **kwargs):
        try:
            with self.store.tx() as db:
                try:
                    blocks = (
                        approval["approvals"]
                        if isinstance(approval, dict) and set(approval) == {"approvals"}
                        else [approval]
                    )
                    check(
                        isinstance(blocks, list) and 1 <= len(blocks) <= MAX_APPROVALS
                    )
                    people = set()
                    makers = set()
                    refs = []
                    for block in blocks:
                        key = approval_artifact_digest(block["artifact"])
                        row = db.execute(
                            "SELECT * FROM reviews WHERE digest=? AND approved=1 AND expires>?",
                            (key, now()),
                        ).fetchone()
                        check(
                            row and row["action"] == encode(block["request"]["action"])
                        )
                        self.store.pair(db, row["maker"], row["checker"])
                        checker = self.store.users[row["checker"]]
                        check(
                            checker["principal"]
                            == block["artifact"]["approver_principal"]
                        )
                        self.store.require_recent(
                            json.loads(row["action"]), row["auth"]
                        )
                        people.add(checker["person"].casefold())
                        makers.add(self.store.users[row["maker"]]["person"].casefold())
                        refs.append(key)
                    check(len(people) == len(blocks) and not makers & people)
                except (HTTPException, KeyError, TypeError, ValueError):
                    event(db, "human_check_refused", agent=kwargs["agent_id"])
                    return ApprovalVerdict(
                        False,
                        "APPROVAL_INVALID",
                        "Human approval unavailable or no longer valid",
                    )
                verdict = self.bridge.consider(approval, **kwargs)
                event(
                    db,
                    "bridge_result",
                    artifacts=refs,
                    accepted=verdict.ok,
                    reason=verdict.reason_code,
                )
                if verdict.ok:
                    db.executemany(
                        "DELETE FROM reviews WHERE digest=?", [(k,) for k in refs]
                    )
                return verdict
        except Exception:
            return ApprovalVerdict(
                False, "APPROVAL_INVALID", "Unable to confirm human approval"
            )
