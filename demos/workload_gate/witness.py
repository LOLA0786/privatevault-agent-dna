"""Independent monotonic witness. Only signed pointers and a nonce leave the broker."""

from __future__ import annotations

import argparse
import secrets
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
from nacl.signing import SigningKey
from pydantic import Field

from agent_dna.authority_v01 import canonicalize, encode_public_key, strict_json_loads
from agent_dna.enterprise.protocol import Document, Hash, digest

from .protocol import Doc, Policy, check, require, seal

ZERO_HASH = "0" * 64


class Head(Document):
    spec: Literal["pv-workload-head/1"]
    domain: Hash
    seq: int = Field(gt=0, le=9007199254740991)
    prev: Hash
    event: Hash
    signature: str


class Witness:
    def __init__(self, db: Path, policy: Policy, key: SigningKey):
        require(encode_public_key(key) == policy.witness, "wrong_witness")
        self.db, self.policy, self.key = db, policy, key
        self.domain = digest(policy)
        with closing(sqlite3.connect(db)) as c, c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS workload_heads(seq INTEGER PRIMARY KEY,head TEXT NOT NULL)"
            )

    def answer(self, req: Doc) -> Doc:
        require(
            set(req) == {"domain", "nonce", "head"} and req["domain"] == self.domain,
            "domain",
        )
        require(isinstance(req["nonce"], str) and len(req["nonce"]) == 64, "nonce")
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT head FROM workload_heads ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prior = Head.model_validate(strict_json_loads(row[0])) if row else None
            if prior:
                require(prior.domain == self.domain, "domain")
                check(prior.model_dump(), self.policy.broker)
            if req["head"] is not None:
                head = Head.model_validate(req["head"])
                check(head.model_dump(), self.policy.broker)
                require(head.domain == self.domain, "domain")
                if head != prior:
                    require(
                        head.seq == (prior.seq + 1 if prior else 1)
                        and head.prev == (prior.event if prior else ZERO_HASH),
                        "fork_or_gap",
                    )
                    c.execute(
                        "INSERT INTO workload_heads VALUES(?,?)",
                        (head.seq, canonicalize(head.model_dump()).decode()),
                    )
                    prior = head
            latest = prior.model_dump() if prior else None
        return seal(
            self.key,
            {
                "spec": "pv-workload-anchor/1",
                "domain": self.domain,
                "nonce": req["nonce"],
                "head": latest,
            },
        )


class Remote:
    """Use HTTPS off-host. Every response is bound to an unpredictable query."""

    def __init__(self, url: str, policy: Policy):
        parts = urlsplit(url)
        if parts.scheme != "https" and not (
            parts.scheme == "http" and parts.hostname == "127.0.0.1"
        ):
            raise ValueError("use HTTPS outside loopback")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("expected a fixed witness endpoint")
        self.url = url
        self.policy = policy

    def _call(self, head: Doc | None) -> Doc:
        q = {
            "domain": digest(self.policy),
            "nonce": secrets.token_hex(32),
            "head": head,
        }
        r = httpx.post(
            self.url, json=q, timeout=2, trust_env=False, follow_redirects=False
        )
        r.raise_for_status()
        answer: Doc = strict_json_loads(r.content)
        check(answer, self.policy.witness)
        reported = answer["head"]
        if reported is not None:
            parsed = Head.model_validate(reported)
            require(parsed.domain == q["domain"], "wrong_head_domain")
            check(parsed.model_dump(), self.policy.broker)
        want = q | {"spec": "pv-workload-anchor/1", "head": reported}
        require(
            canonicalize({k: v for k, v in answer.items() if k != "signature"})
            == canonicalize(want),
            "witness_mismatch",
        )
        return answer

    def latest(self) -> Doc:
        return self._call(None)

    def attest(self, expected: Doc | None, *, append: bool = False) -> Doc:
        answer = self._call(expected if append else None)
        require(
            canonicalize(answer["head"]) == canonicalize(expected), "witness_mismatch"
        )
        return answer


def serve(witness: Witness, port: int) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            try:
                self.connection.settimeout(2)
                size = int(self.headers["Content-Length"])
                require(self.path == "/anchor" and 0 < size <= 4096, "invalid")
                data = canonicalize(
                    witness.answer(strict_json_loads(self.rfile.read(size)))
                )
            except Exception:
                self.send_error(409)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"http://127.0.0.1:{server.server_port}/anchor", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("policy", type=Path)
    p.add_argument("database", type=Path)
    p.add_argument("seed", type=Path)
    p.add_argument("--port", type=int, default=0)
    a = p.parse_args()
    if a.seed.stat().st_mode & 0o077:
        raise SystemExit("witness seed must be owner only")
    serve(
        Witness(
            a.database,
            Policy.model_validate(strict_json_loads(a.policy.read_bytes())),
            SigningKey(a.seed.read_bytes()),
        ),
        a.port,
    )
