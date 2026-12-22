"""Disposable loopback server with the repository's mTLS middleware and durable ledger."""

import http.client
import json
import socket
import ssl
import threading
import time
from collections import Counter
from contextlib import contextmanager
from types import SimpleNamespace

import uvicorn
from nacl.signing import SigningKey

from agent_dna.receiver.asgi import ReceiverGateMiddleware
from agent_dna.receiver.gate import ReceiverGate
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.receiver.tls import ClientCertH11Protocol
from agent_dna.revocation_list import RevocationListCache
from tests.receiver._pki import Pki

from .fixture import Issuer, wire
from .profiles import AGENTS, AUDIENCE, contract

RECEIPT_KEY = "fixture-receiver"


class FakeServices:
    """Count admitted attempts. A 503 simulates an ambiguous provider response."""

    def __init__(self):
        self.calls: Counter[str] = Counter()
        self.effects = []
        self.unsafe_forward = False

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            raise RuntimeError("only HTTP is expected")
        if any(
            k.lower() == PERMIT_HEADER.lower().encode() for k, _ in scope["headers"]
        ):
            self.unsafe_forward = True
            raise RuntimeError("unexpected permit at target")
        data = json.loads((await receive())["body"])
        key = data.get("case_id") or data["ticket_id"]
        self.calls[key] += 1
        if key == "C" or (key == "D" and self.calls[key] == 1):
            status = 503
        else:
            status = 200
            self.effects.append(
                {"key": key, "result": data.get("channel") or data["role"]}
            )
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": json.dumps({"fixture": True}).encode(),
            }
        )


def post(lab, intent, permit, *, as_client=None, override=None, path=None):
    client = as_client or intent.subject
    ctx = ssl.create_default_context(cafile=str(lab.ca))
    if client != "none":
        leaf = lab.clients[client]
        ctx.load_cert_chain(str(leaf.cert), str(leaf.key))
    conn = http.client.HTTPSConnection("127.0.0.1", lab.port, context=ctx, timeout=10)
    try:
        headers = {"Content-Type": "application/json"}
        if permit is not None:
            headers[PERMIT_HEADER] = encode_permit_header(permit)
        body = wire(intent.body if override is None else override)
        conn.request("POST", path or intent.path, body=body, headers=headers)
        res = conn.getresponse()
        return res.status, json.loads(res.read()).get("reason_code")
    finally:
        conn.close()


@contextmanager
def serving(app, sock, cert, ca):
    """``app`` behind mTLS on an already bound loopback socket."""
    srv = uvicorn.Server(
        uvicorn.Config(
            app,
            http=ClientCertH11Protocol,
            host="127.0.0.1",
            port=sock.getsockname()[1],
            lifespan="off",
            proxy_headers=False,
            log_level="error",
            ssl_certfile=str(cert.cert),
            ssl_keyfile=str(cert.key),
            ssl_ca_certs=str(ca),
            ssl_cert_reqs=ssl.CERT_REQUIRED,
        )
    )
    worker = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 8
        while not srv.started and worker.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        if not srv.started:
            raise RuntimeError("loopback startup failed")
        yield
    finally:
        srv.should_exit = True
        worker.join(timeout=10)
        if worker.is_alive():
            raise RuntimeError("server did not stop")


@contextmanager
def server(root, control):
    root.mkdir()
    pki = Pki(root / "pki")
    cert = pki.leaf("receiver", server=True)
    clients = {a: pki.leaf(a) for a in AGENTS}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        origin = f"https://127.0.0.1:{port}"
        issuer = Issuer(origin, cert, clients)
        cache = RevocationListCache(issuer.bundle)
        cache.update(issuer.revocations())
        keys, guard = contract(control)
        ledger = ReceiverLedger(root / "state.db")
        gate = ReceiverGate(
            receiver_id=AUDIENCE,
            destinations=frozenset({origin}),
            trust_bundle=issuer.bundle,
            ledger=ledger,
            receipt_signing_key=SigningKey.generate(),
            receipt_key_id=RECEIPT_KEY,
            require_presenter=True,
            revocations=cache,
            local_checks=(guard,),
            transaction_keys=keys,
            max_body_bytes=8192,
        )
        fake = FakeServices()
        app = ReceiverGateMiddleware(fake, gate)
        with serving(app, sock, cert, pki.ca_cert):
            try:
                yield SimpleNamespace(
                    issuer=issuer,
                    port=port,
                    clients=clients,
                    ca=pki.ca_cert,
                    gate=gate,
                    cache=cache,
                    fake=fake,
                    ledger=ledger,
                )
            finally:
                ledger.close()
