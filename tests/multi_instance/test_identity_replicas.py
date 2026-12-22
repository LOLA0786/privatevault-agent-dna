"""Two approval desk processes, one PostgreSQL for each store.

The claims in deploy/procurement/PACK-3-IDENTITY.md about replicas:

  - sign-in, review and decision may each reach a different replica
    -> test_each_step_may_reach_another_replica
  - one set of approvals releases one action, however many replicas race
    -> test_racing_replicas_release_one_action
  - a deactivation acknowledged by one replica holds on the other at once
    -> test_deactivation_on_one_replica_holds_on_the_other
  - no approval is accepted after the revocation in the event order
    -> test_deactivation_race_never_releases_after_the_revocation
  - losing a replica loses no session -> test_a_killed_replica_loses_no_session

The identity provider is a local stand-in. Nothing here ran against Okta or
on Kubernetes.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import cycle
from pathlib import Path

import httpx
import pytest

from deploy.procurement.audit import verify
from tests.multi_instance.cluster import _free_ports
from tests.pg_support import requires_pg
from tests.test_procurement_pilot import ORIGIN, Pilot

psycopg = pytest.importorskip("psycopg")
pytestmark = requires_pg

ROOT = Path(__file__).resolve().parents[2]


class Balancer(httpx.BaseTransport):
    """https://desk.example, served by the replicas in turn (or by one)."""

    def __init__(self, ports: list[int]) -> None:
        self.inner = httpx.HTTPTransport()
        self.turn = cycle(ports)
        self.lock = threading.Lock()
        self.only: int | None = None

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with self.lock:
            port = self.only or next(self.turn)
        url = request.url.copy_with(scheme="http", host="127.0.0.1", port=port)
        return self.inner.handle_request(
            httpx.Request(
                request.method,
                url,
                headers=request.headers,  # keeps Host: desk.example
                content=request.read(),
                extensions=request.extensions,
            )
        )


class Desk(Pilot):
    ports: list[int]
    replicas: dict[int, subprocess.Popen]

    def on(self, index: int | None) -> None:
        self.balancer.only = None if index is None else self.ports[index]

    def post_decide(self, index: int, *blocks: dict) -> int:
        """A decision on one replica, safe to call from threads."""
        body = dict(self.action) | {"approval": {"approvals": list(blocks)}}
        return httpx.post(
            f"http://127.0.0.1:{self.ports[index]}/v1/decide",
            headers={"X-API-Key": self.keys["PV_OPERATOR_KEY"]},
            json=body,
            timeout=30,
        ).status_code

    def deactivate(self, index: int, sub: str) -> int:
        return httpx.patch(
            f"http://127.0.0.1:{self.ports[index]}/scim/v2/Users/{self.uids[sub]}",
            headers={"Host": "desk.example", "Authorization": f"Bearer {self.token}"},
            json={"Operations": [{"op": "replace", "value": {"active": False}}]},
            timeout=30,
        ).status_code

    def events(self) -> list[dict]:
        with psycopg.connect(self.people_url) as conn:
            rows = conn.execute("SELECT seq,data FROM events ORDER BY seq").fetchall()
        assert [seq for seq, _ in rows] == list(range(1, len(rows) + 1))
        return [json.loads(data) for _, data in rows]


def _identity_provider(desk: Desk) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            body = json.dumps(desk.remote(call["url"], call["form"])).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def desk(tmp_path, monkeypatch, dsn, second_dsn):
    tmp_path.chmod(0o700)
    desk = Desk(tmp_path, monkeypatch, dsn, second_dsn)
    idp = _identity_provider(desk)
    desk.ports = _free_ports(2)
    env = os.environ | {"PV_TEST_IDP": f"http://127.0.0.1:{idp.server_address[1]}"}
    desk.replicas = {}
    try:
        for port in desk.ports:
            log = (tmp_path / f"replica-{port}.log").open("wb")
            desk.replicas[port] = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "--port", str(port)]
                + ["tests.multi_instance.identity_replica:app"],
                cwd=ROOT,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        for port in desk.ports:
            _wait(port, desk.replicas[port], tmp_path / f"replica-{port}.log")
        desk.balancer = Balancer(desk.ports)
        with httpx.Client(
            transport=desk.balancer, base_url=ORIGIN, timeout=30
        ) as client:
            desk.c = client
            yield desk
    finally:
        for process in desk.replicas.values():
            process.kill()
            process.wait()
        idp.shutdown()
        idp.server_close()


def _wait(port: int, process: subprocess.Popen, log: Path) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and process.poll() is None:
        try:
            if httpx.get(f"http://127.0.0.1:{port}/ready").status_code == 200:
                return
        except httpx.TransportError:
            time.sleep(0.1)
    pytest.fail(log.read_text()[-3000:])


def test_each_step_may_reach_another_replica(desk):
    assert desk.decide().status_code == 202
    a, b = desk.approve("a"), desk.approve("b")
    released = desk.decide(a, b)
    assert released.status_code == 200, released.text
    assert desk.decide(a, b).status_code == 202  # used on the other replica
    desk.login("audit")
    bundle = desk.post("export", 200).content
    pins = bytes(desk.export.verify_key).hex(), desk.keys["PV_TRUSTED_PUBLIC_KEYS"]
    assert verify(io.BytesIO(bundle), *pins) == len(desk.events())


def test_racing_replicas_release_one_action(desk):
    blocks = desk.approve("a"), desk.approve("b")
    with ThreadPoolExecutor(max_workers=12) as pool:
        codes = list(pool.map(lambda i: desk.post_decide(i % 2, *blocks), range(12)))
    assert codes.count(200) == 1 and set(codes) == {200, 202}, codes
    accepted = [
        e for e in desk.events() if e["event"] == "bridge_result" and e["accepted"]
    ]
    assert len(accepted) == 1


def test_deactivation_on_one_replica_holds_on_the_other(desk):
    blocks = desk.approve("a"), desk.approve("b")
    assert desk.deactivate(0, "b") == 200
    desk.on(1)
    assert desk.c.get("/people/").status_code == 401
    assert desk.decide(*blocks).status_code == 202
    desk.login("b", want=401)
    # The runtime itself still works: this is a refusal, not an outage.
    assert desk.c.get("/ready").status_code == 200


def test_deactivation_race_never_releases_after_the_revocation(desk):
    """Eight decisions race one deactivation. Whichever wins, the event order
    must never show an accepted approval after the checker was revoked."""
    blocks = desk.approve("a"), desk.approve("b")
    with ThreadPoolExecutor(max_workers=9) as pool:
        decisions = [pool.submit(desk.post_decide, i % 2, *blocks) for i in range(4)]
        change = pool.submit(desk.deactivate, 0, "b")
        decisions += [pool.submit(desk.post_decide, i % 2, *blocks) for i in range(4)]
    assert change.result() == 200
    codes = [d.result() for d in decisions]
    assert codes.count(200) <= 1 and set(codes) <= {200, 202}, codes
    events = desk.events()
    revoked = next(
        i
        for i, e in enumerate(events)
        if e["event"] == "revoked" and e["reason"] == "user updated"
    )
    accepted = [
        i
        for i, e in enumerate(events)
        if e["event"] == "bridge_result" and e["accepted"]
    ]
    assert len(accepted) == codes.count(200)
    assert all(i < revoked for i in accepted)
    assert desk.post_decide(1, *blocks) == 202


def test_a_killed_replica_loses_no_session(desk):
    a, b = desk.approve("a"), desk.approve("b")
    first = desk.replicas[desk.ports[0]]
    first.kill()
    first.wait()
    desk.on(1)
    assert desk.c.get("/people/").status_code == 200
    assert desk.decide(a, b).status_code == 200
