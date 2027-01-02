"""The gate kit with guests (ADR 0087): its settings, and one list of stopped agents for each
company, which comes from a server of that company. That server may be in the wrong hands."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from nacl.signing import SigningKey

from agent_dna.authority_v01 import sign_document
from agent_dna.revocation_list import RevocationListError, build_revocation_list
from network.receiver_kit import config, revocations
from network.receiver_kit.revocations import start_refreshers
from tests.guests_world import House, may
from tests.network.test_receiver_kit import _env

ENTRY = may(
    "container.release",
    "POST /api/containers/{container}/release",
    "container:{container}",
    where={"container": {"pattern": "[A-Z]{4}[0-9]{7}"}},
    once="release of container {container}",
)
A, B = "forwarder-a.example", "forwarder-b.example"


@pytest.fixture
def terminal(tmp_path):
    return House(tmp_path, "terminal.example", {A: [ENTRY], B: [ENTRY]})


def _settings(house: House, folder, **over: str) -> dict[str, str]:
    env = _env(folder, SigningKey.generate(), SigningKey.generate())
    for name in config.ONE_COMPANY_VARS:
        env.pop(name, None)
    return {**env, "PV_GUESTS_FILE": str(house.write()), **over}


def test_the_kit_reads_the_file_and_says_who_may_what(terminal, tmp_path):
    (tmp_path / "a.key").write_text("x")
    terminal.file["guests"][A]["revocations"] = {
        "url": "https://pv.forwarder-a.example/v1/revocations",
        "api_key_file": "a.key",
    }
    settings = config.settings_from_env(_settings(terminal, tmp_path))
    gate = config.build_gate(settings)
    assert set(gate.guests.companies) == {A, B}
    said = config.describe(settings, gate)
    for line in (
        "house                terminal.example",
        gate.guests.digest,
        f"{A}  until 2099-06-30 18:30 UTC; its stopped agents: https://pv.forwarder-a",
        f"{B}  until 2099-06-30 18:30 UTC; its stopped agents: nowhere, so",
        "container.release  POST /api/containers/{container}/release  once: release of",
        "one of each company",
    ):
        assert line in said, said
    assert "issuer organisation" not in said and "statements" not in said


@pytest.mark.parametrize(
    "over, says",
    [
        ({"PV_GUESTS_FILE": "/nowhere"}, "PV_GUESTS_FILE: /nowhere is not a file"),
        ({"PV_TRUST_BUNDLE_FILE": "/b.json"}, "unset PV_TRUST_BUNDLE_FILE"),
        ({"PV_ISSUER_KEYS": "a=b"}, "unset PV_ISSUER_KEYS"),
        ({"PV_REVOCATION_URL": "https://x"}, "unset PV_REVOCATION_URL"),
        ({"PV_RECEIVER_TRANSACTION_KEYS": "{}"}, "unset PV_RECEIVER_TRANSACTION_KEYS"),
        ({"PV_RECEIVER_BILL_OPERATIONS": "POST /x"}, "is not for payments"),
        ({"PV_STATEMENTS_FILE": "/roles"}, "unset PV_STATEMENTS_FILE"),
        ({"PV_DATA_FILE": "/data.json"}, "unset PV_UPSTREAM, PV_GUESTS_FILE"),
        ({"PV_RECEIVER_ALLOW_NO_REVOCATION": ""}, f"{A} has no revocations"),
    ],
)
def test_settings_that_say_two_things_start_no_gate(terminal, tmp_path, over, says):
    with pytest.raises(config.ConfigError, match=says):
        config.settings_from_env(_settings(terminal, tmp_path, **over))


def test_a_file_that_is_not_clear_starts_no_gate(terminal, tmp_path):
    del terminal.file["guests"][B]["may"][0]["once"]
    with pytest.raises(config.ConfigError, match="PV_GUESTS_FILE: .*once missing"):
        config.settings_from_env(_settings(terminal, tmp_path))


def test_the_list_of_a_guest_comes_over_https(terminal, tmp_path):
    (tmp_path / "a.key").write_text("x")
    for company in (A, B):
        terminal.file["guests"][company]["revocations"] = {
            "url": "http://127.0.0.1:1/v1/revocations",
            "api_key_file": "a.key",
        }
    with pytest.raises(config.ConfigError, match=f"of {A} is http://"):
        config.settings_from_env(_settings(terminal, tmp_path))
    config.settings_from_env(
        _settings(terminal, tmp_path, PV_ALLOW_HTTP_REVOCATION="1")
    )


# ---- a list server in the wrong hands --------------------------------------------


class _Lists(ThreadingHTTPServer):
    """``/v1/revocations`` of one company. ``answer`` is what it does instead."""

    daemon_threads = True

    def __init__(self, company: str, key: SigningKey) -> None:
        self.company, self.key, self.answer, self.asked = company, key, None, []
        self.over, self.sent = threading.Event(), 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.asked.append((self.path, self.headers.get("X-API-Key")))
                if outer.answer is not None:
                    return outer.answer(self)
                outer.say(self, outer.list())

            def log_message(self, *args: object) -> None:
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address) -> None:
        pass  # the gate hangs up on an answer that is too long

    def stop(self) -> None:
        self.over.set()
        self.shutdown()
        self.server_close()

    def list(self, **changes: object) -> bytes:
        nothing = SimpleNamespace(revocation_rows=lambda: ([], {}))
        said = build_revocation_list(
            nothing,
            organisation_id=self.company,
            signing_key=self.key,
            signer_key_id="ea-signer",
        )
        if changes:
            said = {k: v for k, v in said.items() if k != "signature"} | changes
            said = sign_document(said, self.key, signature_field="signature")
        return json.dumps(said).encode()

    @staticmethod
    def say(handler, body: bytes) -> None:
        handler.send_response(200)
        handler.end_headers()
        handler.wfile.write(body)


MB = 1024 * 1024


def _endless(handler) -> None:
    handler.send_response(200)
    handler.end_headers()
    while handler.server.sent < 256 * MB and not handler.server.over.is_set():
        handler.wfile.write(b" " * 65536)
        handler.server.sent += 65536


def _a_drop_at_a_time(handler) -> None:
    handler.send_response(200)
    handler.end_headers()
    for _ in range(100):  # 20 seconds
        if handler.server.over.wait(0.2):
            return
        handler.wfile.write(b" ")


def _nested(handler) -> None:
    _Lists.say(handler, b"[" * 200_000)


def _wrong_kinds(handler) -> None:
    lists = handler.server
    _Lists.say(handler, lists.list(issued_at=7))


def _a_key_that_is_a_list(handler) -> None:
    said = json.loads(handler.server.list())
    _Lists.say(handler, json.dumps(said | {"signer_key_id": ["ea-signer"]}).encode())


@pytest.mark.parametrize(
    "attack",
    [_endless, _a_drop_at_a_time, _nested, _wrong_kinds, _a_key_that_is_a_list],
)
def test_a_hacked_list_server_stops_only_its_own_company(
    terminal, tmp_path, capsys, attack
):
    lists = {name: _Lists(name, terminal.keys[name]) for name in (A, B)}
    for name, server in lists.items():
        (tmp_path / f"{name}.key").write_text("key of " + name)
        terminal.file["guests"][name]["revocations"] = {
            "url": f"http://127.0.0.1:{server.server_port}/v1/revocations",
            "api_key_file": f"{name}.key",
        }
    lists[A].answer = attack
    gate = terminal.open()
    began = time.monotonic()
    refreshers = start_refreshers(gate, SimpleNamespace(revocation_refresh_seconds=1))
    assert time.monotonic() - began < 1, "the gate waited for a guest's server"
    try:
        good, bad = (gate.guests.companies[name].revocations for name in (B, A))
        _until(lambda: good.current is not None)
        _until(lambda: len(lists[B].asked) > 2)
        now = datetime.now(UTC)
        said = {
            name: terminal.bring(_now(terminal, name, number), now)
            for number, name in enumerate((A, B))
        }
        assert said[A].reason_code == "RECEIVER_REVOCATION_LIST_STALE"
        assert said[B].admitted
        assert bad.current is None
        # Its people have it back.
        if attack is not _a_drop_at_a_time:
            assert f"refuses the permits of {A} once" in capsys.readouterr().err
            lists[A].answer = None
            _until(lambda: bad.current is not None)
            assert terminal.bring(_now(terminal, A, 2), datetime.now(UTC)).admitted
    finally:
        for refresher in refreshers:
            refresher._stop.set()
        for server in lists.values():
            server.stop()
        for refresher in refreshers:
            refresher.stop()


def _now(terminal: House, company: str, number: int) -> dict:
    container = f"MSKU{number:07d}"
    now = datetime.now(UTC)
    return terminal.permit(
        company,
        "container.release",
        f"POST /api/containers/{container}/release",
        f"container:{container}",
        not_before=f"{now:%Y-%m-%dT%H:%M:%SZ}",
        expires_at=f"{now.replace(year=now.year + 1):%Y-%m-%dT%H:%M:%SZ}",
    )


def _until(true) -> None:
    end = time.monotonic() + 20
    while not true():
        assert time.monotonic() < end, "it did not happen"
        time.sleep(0.02)


def test_a_list_server_sends_the_gate_nowhere_else(terminal, tmp_path, capsys):
    """Something inside the house that answers to whoever can reach it."""
    inside = _Lists("inside", SigningKey.generate())
    guest = _Lists(A, terminal.keys[A])

    def go_there(handler) -> None:
        handler.send_response(302)
        handler.send_header(
            "Location", f"http://127.0.0.1:{inside.server_port}/admin/restart"
        )
        handler.end_headers()

    guest.answer = go_there
    (tmp_path / "a.key").write_text("our key at their server")
    cache = revocations.RevocationListCache(terminal.bundle(A))
    refresher = revocations.RevocationRefresher(
        cache,
        url=f"http://127.0.0.1:{guest.server_port}/v1/revocations",
        api_key_file=tmp_path / "a.key",
        refused=f"the permits of {A}",
    )
    try:
        assert not refresher.refresh_once()
        assert guest.asked == [("/v1/revocations", "our key at their server")]
        assert inside.asked == []
        said = capsys.readouterr().err
        assert "302" in said and f"refuses the permits of {A} once" in said
    finally:
        for server in (inside, guest):
            server.stop()


def test_a_list_by_nobody_is_not_trusted(terminal):
    lists = _Lists(A, terminal.keys[A])
    cache = revocations.RevocationListCache(terminal.bundle(A))
    said = json.loads(lists.list())
    lists.stop()
    for nobody in (["ea-signer"], {}, None, "another-key"):
        with pytest.raises(RevocationListError, match="signer is not trusted"):
            cache.update(said | {"signer_key_id": nobody})
    cache.update(said)


def test_a_list_has_a_largest_size(terminal, tmp_path, monkeypatch):
    guest = _Lists(A, terminal.keys[A])
    (tmp_path / "a.key").write_text("x")
    cache = revocations.RevocationListCache(terminal.bundle(A))
    refresher = revocations.RevocationRefresher(
        cache,
        url=f"http://127.0.0.1:{guest.server_port}/v1/revocations",
        api_key_file=tmp_path / "a.key",
    )
    try:
        size = len(guest.list())
        monkeypatch.setattr(revocations, "MAX_LIST_BYTES", size)
        assert refresher.refresh_once()
        monkeypatch.setattr(revocations, "MAX_LIST_BYTES", size - 1)
        assert not refresher.refresh_once()
        assert "at most" in str(refresher.last_error)
        guest.answer = _endless
        assert not refresher.refresh_once()
        assert guest.sent < 64 * MB, "the gate read on"
    finally:
        guest.stop()
