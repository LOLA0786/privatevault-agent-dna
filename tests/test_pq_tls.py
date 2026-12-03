"""Post-quantum key exchange in TLS, checked rather than assumed (ADR 0055).

Claims -> tests:
  - The handshake reader names the groups offered and the group chosen, from
    real OpenSSL 3.5 and 3.0 transcripts and through a hello retry
    -> test_real_transcripts_read_as_recorded[*]
  - TLS 1.2, alerts, fragmented and coalesced records, GREASE, a partial last
    record and the pre-standard Kyber draft are read for what they are; bytes
    that are not TLS, or a truncated ServerHello, yield no group
    -> test_tls12_* , test_an_alert_*, test_records_split_*, test_*_is_not_ml_kem,
       test_garbage_and_truncation_never_yield_a_group[*]
  - ML-KEM is reported only for a completed handshake that chose it; every
    other outcome has a reason
    -> test_problem_states_why[*], test_a_pure_ml_kem_group_counts
  - The self-test runs a real handshake on this OpenSSL; a client or server
    that drops ML-KEM, or a certificate the client does not trust, is not
    reported as ML-KEM; a self-test that cannot run fails closed; its
    throwaway key never stays on disk, with memfd (Linux) or without (macOS)
    -> test_self_test_*, test_a_self_test_that_cannot_run_reports_an_error,
       test_the_self_test_key_is_not_left_on_disk,
       test_without_memfd_the_key_file_is_private_and_removed
  - probe() reads a live endpoint: the default server, a classical-only one
    (after a hello retry), a non-TLS answer, silence, a refused port
    -> test_probe_*
  - tools/check_pq_tls.py: exit 0/1/2 as documented, JSON, IPv6 targets, and
    it runs with the standard library alone
    -> test_check_tool_*, test_parse_target[*], test_outcome[*]
  - Startup: PV_REQUIRE_PQ_TLS=1 refuses to start without ML-KEM, a value
    that is not 0 or 1 refuses too, GET / and the banner say which group
    the self-test got, and GET / does not disclose the OpenSSL version
    -> test_startup_*, test_root_*, test_banner_*
  - Nothing in the runtime chooses its own TLS groups, so the self-test
    measures what the runtime's contexts do
    -> test_no_runtime_tls_context_chooses_its_own_groups
"""

from __future__ import annotations

import importlib
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent_dna import pq_tls

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "check_pq_tls.py"
TRANSCRIPTS = json.loads((Path(__file__).parent / "pq_tls_handshakes.json").read_text())
LOCAL = pq_tls.run_self_test()  # what this interpreter's OpenSSL does

HYBRID = pq_tls.Report(
    openssl="OpenSSL 3.5.4 30 Sep 2025",
    offered=("X25519MLKEM768", "x25519", "secp256r1"),
    key_shares=("X25519MLKEM768", "x25519"),
    group="X25519MLKEM768",
    tls_version="TLSv1.3",
    client_hello_bytes=1531,
)
CLASSICAL = pq_tls.Report(
    openssl="OpenSSL 3.0.13 30 Jan 2024",
    offered=("x25519", "secp256r1"),
    key_shares=("x25519",),
    group="x25519",
    tls_version="TLSv1.3",
    client_hello_bytes=517,
)


# ---- building TLS bytes by hand ----------------------------------------------


def _vec(width: int, data: bytes) -> bytes:
    return len(data).to_bytes(width, "big") + data


def _record(content_type: int, payload: bytes, version: bytes = b"\x03\x03") -> bytes:
    return bytes([content_type]) + version + _vec(2, payload)


def _message(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + _vec(3, body)


def _ext(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2, "big") + _vec(2, data)


def _client_hello(groups: list[int], shares: list[tuple[int, int]]) -> bytes:
    extensions = (
        _ext(10, _vec(2, b"".join(g.to_bytes(2, "big") for g in groups)))
        + _ext(
            51,
            _vec(
                2,
                b"".join(g.to_bytes(2, "big") + _vec(2, bytes(n)) for g, n in shares),
            ),
        )
        + _ext(43, _vec(1, b"\x03\x04\x03\x03"))
    )
    body = (
        b"\x03\x03"
        + bytes(32)
        + _vec(1, b"")
        + _vec(2, b"\x13\x01")
        + _vec(1, b"\x00")
        + _vec(2, extensions)
    )
    return _record(22, _message(1, body), b"\x03\x01")


OFFER = _client_hello([0x11EC, 0x001D, 0x0017], [(0x11EC, 1216), (0x001D, 32)])


def _server_hello(
    group: int | None, *, tls13: bool = True, retry: bool = False, share: int = 32
) -> bytes:
    extensions = b""
    if tls13:
        extensions += _ext(43, b"\x03\x04")
        if group is not None:
            key = b"" if retry else _vec(2, bytes(share))
            extensions += _ext(51, group.to_bytes(2, "big") + key)
    random = pq_tls._HELLO_RETRY_RANDOM if retry else bytes(range(32))
    body = b"\x03\x03" + random + _vec(1, b"") + b"\x13\x01\x00"
    if extensions:
        body += _vec(2, extensions)
    return _message(2, body)


ENCRYPTED = _record(20, b"\x01") + _record(23, b"\xaa" * 64)


def _read(server: bytes, client: bytes = OFFER, error: str | None = None):
    return pq_tls._report(client, server, error)


# ---- the handshake reader ------------------------------------------------------


@pytest.mark.parametrize("name", sorted(TRANSCRIPTS))
def test_real_transcripts_read_as_recorded(name):
    """Bytes OpenSSL 3.5.9 and 3.0.13 really sent, read back the same way."""
    case = TRANSCRIPTS[name]
    report = pq_tls._report(
        bytes.fromhex(case["client"]), bytes.fromhex(case["server"]), None
    )
    expect = case["expect"]
    assert list(report.offered) == expect["offered"]
    assert list(report.key_shares) == expect["key_shares"]
    assert report.group == expect["group"]
    assert report.tls_version == expect["tls_version"] == "TLSv1.3"
    assert report.hello_retry is expect["hello_retry"]
    assert report.client_hello_bytes == expect["client_hello_bytes"]
    if name == "openssl35_default":
        assert report.group == "X25519MLKEM768" and report.hybrid
        assert report.key_shares == ("X25519MLKEM768", "x25519")
        assert pq_tls.problem(report) is None
    else:
        assert not report.ml_kem and pq_tls.problem(report)
    if name.endswith("secp256r1_only"):
        assert report.group == "secp256r1" and report.hello_retry


def test_a_hello_retry_to_ml_kem_is_read_as_ml_kem():
    server = (
        _record(22, _server_hello(0x11EC, retry=True))
        + _record(20, b"\x01")
        + _record(22, _server_hello(0x11EC, share=1120))
        + _record(23, b"\xaa" * 32)
    )
    report = _read(server)
    assert report.group == "X25519MLKEM768" and report.hello_retry
    assert pq_tls.problem(report) is None


def test_tls12_ecdhe_names_its_curve():
    server = _record(
        22,
        _server_hello(None, tls13=False)
        + _message(11, _vec(3, b""))
        + _message(
            12, b"\x03\x00\x1d" + _vec(1, bytes(32)) + b"\x04\x03" + _vec(2, b"s")
        )
        + _message(14, b""),
    )
    report = _read(server + ENCRYPTED)
    assert (report.tls_version, report.group) == ("TLSv1.2", "x25519")
    assert "classical" in pq_tls.problem(report)


def test_tls12_without_a_key_exchange_message_is_rsa_key_transport():
    server = _record(22, _server_hello(None, tls13=False) + _message(14, b""))
    assert _read(server).group == "RSA key transport"


def test_tls12_dhe_and_an_unknown_curve_read_as_dhe():
    for parameters in (_vec(2, b"\xff" * 256), b"\x03\x00\xff" + bytes(8)):
        server = _record(
            22, _server_hello(None, tls13=False) + _message(12, parameters)
        )
        assert _read(server).group == "DHE"


def test_an_alert_instead_of_a_server_hello_is_the_error():
    report = _read(_record(21, b"\x02\x28"))
    assert report.group is None
    assert report.error == "the server sent a handshake_failure alert"
    assert "chose no group" in pq_tls.problem(report)


def test_records_split_and_coalesced_still_read():
    hello = _server_hello(0x11EC, share=1120)
    split = (
        _record(22, hello[:5]) + _record(22, hello[5:300]) + _record(22, hello[300:])
    )
    assert _read(split + ENCRYPTED).group == "X25519MLKEM768"
    tls12 = _server_hello(None, tls13=False) + _message(12, b"\x03\x00\x17" + bytes(4))
    assert _read(_record(22, tls12)).group == "secp256r1"


def test_a_partial_last_record_is_left_out_not_misread():
    hello = _record(22, _server_hello(0x11EC, share=1120))
    report = _read(hello[:-10])
    assert report.group is None and report.error is None
    assert "chose no group" in pq_tls.problem(report)


def test_grease_and_unknown_groups_are_named_and_never_ml_kem():
    hello = _client_hello([0x2A2A, 0x11EC, 0x9999], [(0x2A2A, 1), (0x11EC, 1216)])
    report = _read(_record(22, _server_hello(0x11EC, share=1120)), client=hello)
    assert report.offered == ("GREASE", "X25519MLKEM768", "0x9999")
    assert report.classical_offered == ("0x9999",)


def test_the_kyber_draft_is_not_ml_kem():
    report = _read(_record(22, _server_hello(0x6399, share=1120)))
    assert report.group == "X25519Kyber768Draft00" and not report.ml_kem
    assert "classical" in pq_tls.problem(report)


@pytest.mark.parametrize(
    "server",
    [
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        _record(22, _server_hello(0x11EC, share=1120)[:60]),  # truncated message
        _record(22, _message(2, b"\x03\x03" + bytes(10))),  # short ServerHello
        _record(  # a key share that claims more bytes than its extension holds
            22,
            _message(
                2,
                b"\x03\x03"
                + bytes(range(32))
                + b"\x00\x13\x01\x00"
                + _vec(2, _ext(51, b"\x11\xec\x07\xd0" + bytes(10))),
            ),
        ),
    ],
    ids=["not-tls", "truncated-record", "short-server-hello", "overlong-key-share"],
)
def test_garbage_and_truncation_never_yield_a_group(server):
    report = _read(server)
    assert not report.ml_kem
    assert pq_tls.problem(report)


def test_a_client_hello_that_is_not_tls_is_reported():
    report = _read(_record(22, _server_hello(0x11EC)), client=b"GET / HTTP/1.1\r\n")
    assert report.offered == () and "unreadable ClientHello" in report.error
    assert pq_tls.problem(report).startswith("no TLS handshake")


# ---- the verdict ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("report", "reason"),
    [
        (HYBRID, None),
        (CLASSICAL, "offers no ML-KEM group"),
        (
            pq_tls.Report(
                openssl="x", offered=("X25519MLKEM768", "x25519"), group="x25519"
            ),
            "chose x25519, a classical key exchange",
        ),
        (
            pq_tls.Report(
                openssl="x",
                offered=("X25519MLKEM768",),
                group="secp256r1",
                hello_retry=True,
            ),
            "(after a hello retry)",
        ),
        (
            pq_tls.Report(
                openssl="x",
                offered=("X25519MLKEM768",),
                group="X25519MLKEM768",
                error="certificate verify failed: unknown",
            ),
            "but the handshake failed",
        ),
        (
            pq_tls.Report(openssl="x", offered=("X25519MLKEM768",), error="reset"),
            "the server chose no group: reset",
        ),
        (pq_tls.Report(openssl="x", error="refused"), "no TLS handshake: refused"),
    ],
    ids=[
        "hybrid",
        "not-offered",
        "classical",
        "hello-retry",
        "failed-after",
        "no-answer",
        "no-hello",
    ],
)
def test_problem_states_why(report, reason):
    found = pq_tls.problem(report)
    verdict = pq_tls.render(report, "t").splitlines()[-1].split(None, 1)[1]
    if reason is None:
        assert found is None
        assert verdict == "post-quantum: hybrid ML-KEM key exchange"
    else:
        assert reason in found
        assert not verdict.startswith("post-quantum")


def test_ml_kem_chosen_but_not_completed_is_not_called_classical():
    report = pq_tls.Report(
        openssl="x",
        offered=("X25519MLKEM768",),
        group="X25519MLKEM768",
        error="certificate verify failed",
    )
    verdict = pq_tls.render(report, "t").splitlines()[-1]
    assert "chosen, but the handshake did not complete" in verdict
    assert "NOT post-quantum" not in verdict


def test_a_pure_ml_kem_group_counts():
    report = pq_tls.Report(openssl="x", offered=("MLKEM1024",), group="MLKEM1024")
    assert report.ml_kem and not report.hybrid
    assert pq_tls.problem(report) is None
    assert pq_tls.manifest(report, required=True)["status"] == "attached"


# ---- the self-test ----------------------------------------------------------------


def test_self_test_completes_a_real_handshake_on_this_openssl():
    assert LOCAL.error is None, LOCAL.error
    assert LOCAL.tls_version == "TLSv1.3"
    assert LOCAL.group in LOCAL.offered
    assert LOCAL.openssl == ssl.OPENSSL_VERSION
    if LOCAL.ml_kem_offered:  # OpenSSL 3.5+: what the image and a uv Python run
        assert LOCAL.group == "X25519MLKEM768"
        assert LOCAL.key_shares[0] == "X25519MLKEM768"
        assert pq_tls.problem(LOCAL) is None
    else:  # OpenSSL 3.0, as on Ubuntu 24.04's system Python
        assert LOCAL.group == "x25519"
        assert "offers no ML-KEM group" in pq_tls.problem(LOCAL)


def test_self_test_against_a_classical_only_server_is_not_ml_kem():
    client, server = pq_tls.self_test_contexts()
    server.set_ecdh_curve("prime256v1")
    report = pq_tls.run_self_test((client, server))
    assert report.group == "secp256r1" and report.hello_retry
    assert report.error is None and pq_tls.problem(report)


def test_self_test_with_a_client_that_drops_ml_kem_is_not_ml_kem():
    """What an OpenSSL configuration without ML-KEM looks like."""
    client, server = pq_tls.self_test_contexts()
    client.set_ecdh_curve("X25519")
    report = pq_tls.run_self_test((client, server))
    assert report.offered == ("x25519",) and report.group == "x25519"
    assert "offers no ML-KEM group" in pq_tls.problem(report)


def test_self_test_with_an_untrusted_certificate_fails_closed():
    _, server = pq_tls.self_test_contexts()
    stranger, _ = pq_tls.self_test_contexts()  # trusts a different CA
    report = pq_tls.run_self_test((stranger, server))
    assert report.error and "certificate verify failed" in report.error
    assert report.group == LOCAL.group  # chosen before the certificate arrived
    assert pq_tls.problem(report)


def test_self_test_is_run_once_per_process():
    assert pq_tls.self_test() is pq_tls.self_test()


def test_a_self_test_that_cannot_run_reports_an_error(monkeypatch):
    def broken(contexts=None):
        raise OSError("no entropy")

    monkeypatch.setattr(pq_tls, "run_self_test", broken)
    pq_tls.self_test.cache_clear()
    try:
        report = pq_tls.self_test()
    finally:
        pq_tls.self_test.cache_clear()
    assert report.error == "the self-test could not run: no entropy"
    assert pq_tls.problem(report).startswith("no TLS handshake")


def test_the_self_test_key_is_not_left_on_disk(tmp_path, monkeypatch):
    monkeypatch.setattr(pq_tls.tempfile, "tempdir", str(tmp_path))
    with pq_tls._readable_path(b"secret") as path:
        assert Path(path).read_bytes() == b"secret"
    assert list(tmp_path.iterdir()) == []


def test_without_memfd_the_key_file_is_private_and_removed(tmp_path, monkeypatch):
    """macOS has no memfd_create: the self-test's key goes through a 0600
    file in a private directory that is gone afterwards."""
    monkeypatch.delattr(pq_tls.os, "memfd_create", raising=False)
    monkeypatch.setattr(pq_tls.tempfile, "tempdir", str(tmp_path))
    with pq_tls._readable_path(b"secret") as path:
        assert Path(path).parent.parent == tmp_path
        assert Path(path).stat().st_mode & 0o777 == 0o600
        assert Path(path).parent.stat().st_mode & 0o777 == 0o700
    assert list(tmp_path.iterdir()) == []
    report = pq_tls.run_self_test()
    assert report.error is None and report.group == LOCAL.group
    assert list(tmp_path.iterdir()) == []


def test_self_test_cli_exit_status():
    run = subprocess.run(
        [sys.executable, "-m", "agent_dna.pq_tls", "--require", "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    report = json.loads(run.stdout)
    assert report["group"] == LOCAL.group
    assert run.returncode == (0 if report["problem"] is None else 1)


# ---- a live endpoint ----------------------------------------------------------------


def _server_contexts() -> tuple[str, ssl.SSLContext, ssl.SSLContext]:
    ca, chain = pq_tls._throwaway_pki()
    client = ssl.create_default_context(cadata=ca)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with pq_tls._readable_path(chain) as path:
        server.load_cert_chain(path)
    return ca, client, server


@contextmanager
def _serving(handle: Callable[[socket.socket], None]) -> Iterator[int]:
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            connection.settimeout(5)
            threading.Thread(target=handle, args=(connection,), daemon=True).start()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        listener.close()


def _tls(context: ssl.SSLContext) -> Callable[[socket.socket], None]:
    def handle(connection: socket.socket) -> None:
        with connection:
            try:
                with context.wrap_socket(connection, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError):
                pass

    return handle


def _http(connection: socket.socket) -> None:
    with connection:
        connection.recv(65536)
        connection.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")


def _silent(connection: socket.socket) -> None:
    time.sleep(3)
    connection.close()


def test_probe_reads_what_a_default_server_chooses():
    _, client, server = _server_contexts()
    with _serving(_tls(server)) as port:
        report = pq_tls.probe(
            "127.0.0.1", port, server_hostname=pq_tls.SELF_TEST_HOST, context=client
        )
    assert report.error is None
    assert report.group == LOCAL.group
    assert (pq_tls.problem(report) is None) == LOCAL.ml_kem


def test_probe_reads_a_classical_only_server_after_a_hello_retry():
    _, client, server = _server_contexts()
    server.set_ecdh_curve("prime256v1")
    with _serving(_tls(server)) as port:
        report = pq_tls.probe(
            "127.0.0.1", port, server_hostname=pq_tls.SELF_TEST_HOST, context=client
        )
    assert report.group == "secp256r1" and report.hello_retry
    assert report.error is None and pq_tls.problem(report)


def test_probe_of_a_server_that_is_not_tls():
    with _serving(_http) as port:
        report = pq_tls.probe("127.0.0.1", port, timeout=5)
    assert report.group is None and "not TLS" in report.error
    assert report.offered == LOCAL.offered


def test_probe_of_a_server_that_never_answers_names_the_hello_size():
    with _serving(_silent) as port:
        report = pq_tls.probe("127.0.0.1", port, timeout=0.5)
    assert report.group is None
    assert report.error == (
        f"no answer within 0.5s to a {report.client_hello_bytes}-byte ClientHello"
    )


def test_probe_of_a_closed_port_raises():
    with socket.create_server(("127.0.0.1", 0)) as spare:
        port = spare.getsockname()[1]
    with pytest.raises(OSError):
        pq_tls.probe("127.0.0.1", port, timeout=2)


# ---- tools/check_pq_tls.py ----------------------------------------------------------


def _tool(*args: str, isolated: bool = False) -> subprocess.CompletedProcess[str]:
    flags = ["-I", "-S"] if isolated else []
    return subprocess.run(
        [sys.executable, *flags, str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def _load_tool():
    spec = importlib.util.spec_from_file_location("check_pq_tls", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("text", "target"),
    [
        ("example.com", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("[::1]:8443", ("::1", 8443)),
        ("[::1]", ("::1", 443)),
        ("2001:db8::1", ("2001:db8::1", 443)),
    ],
)
def test_parse_target(text, target):
    assert _load_tool().parse_target(text) == target


@pytest.mark.parametrize("text", ["example.com:0", "example.com:99999", ":443", "a:b"])
def test_parse_target_refuses(text):
    import argparse

    with pytest.raises(argparse.ArgumentTypeError):
        _load_tool().parse_target(text)


@pytest.mark.parametrize(
    ("report", "require", "status"),
    [
        (HYBRID, True, 0),
        (HYBRID, False, 0),
        (
            pq_tls.Report(openssl="x", offered=("X25519MLKEM768",), group="x25519"),
            True,
            1,
        ),
        (
            pq_tls.Report(openssl="x", offered=("X25519MLKEM768",), group="x25519"),
            False,
            0,
        ),
        (CLASSICAL, True, 2),  # this client cannot offer ML-KEM: cannot tell
        (CLASSICAL, False, 2),
        (None, False, 2),  # unreachable
    ],
)
def test_outcome(report, require, status):
    tool = _load_tool()
    assert tool.outcome(report, require=require) == status


def test_check_tool_against_a_default_server(tmp_path):
    ca, _, server = _server_contexts()
    (tmp_path / "ca.pem").write_text(ca)
    with _serving(_tls(server)) as port:
        run = _tool(
            f"127.0.0.1:{port}",
            "--cafile",
            str(tmp_path / "ca.pem"),
            "--servername",
            pq_tls.SELF_TEST_HOST,
            "--require",
        )
    assert f"chosen        {LOCAL.group} (" in run.stdout
    assert "certificate   verified for pq-tls-self-test.invalid" in run.stdout
    if LOCAL.ml_kem:
        assert run.returncode == 0, run.stdout
        assert "result        post-quantum: hybrid ML-KEM key exchange" in run.stdout
    else:
        assert run.returncode == 2, run.stdout
        assert "CANNOT TELL" in run.stdout


def test_check_tool_require_fails_on_a_classical_server(tmp_path):
    ca, _, server = _server_contexts()
    server.set_ecdh_curve("prime256v1")
    with _serving(_tls(server)) as port:
        run = _tool(f"127.0.0.1:{port}", "--insecure", "--require", "--json")
    (result,) = json.loads(run.stdout)
    assert result["report"]["group"] == "secp256r1"
    assert result["report"]["hello_retry"] is True
    assert run.returncode == result["exit"] == (1 if LOCAL.ml_kem_offered else 2)


def test_check_tool_reports_the_certificate_it_could_not_verify():
    _, _, server = _server_contexts()
    with _serving(_tls(server)) as port:
        run = _tool(f"127.0.0.1:{port}", "--require")
    assert "certificate   NOT verified: --cafile trusts a private CA" in run.stdout
    assert run.returncode in (1, 2)


def test_check_tool_runs_on_the_standard_library_alone(tmp_path):
    """-I -S: no site-packages, so no agent_dna dependencies."""
    ca, _, server = _server_contexts()
    (tmp_path / "ca.pem").write_text(ca)
    with _serving(_tls(server)) as port:
        run = _tool(
            f"127.0.0.1:{port}",
            "--cafile",
            str(tmp_path / "ca.pem"),
            "--servername",
            pq_tls.SELF_TEST_HOST,
            isolated=True,
        )
    assert run.stderr == "" and f"chosen        {LOCAL.group}" in run.stdout


def test_check_tool_cannot_check_an_unreachable_endpoint():
    with socket.create_server(("127.0.0.1", 0)) as spare:
        port = spare.getsockname()[1]
    run = _tool(f"127.0.0.1:{port}", "--timeout", "2")
    assert run.returncode == 2
    assert "could not connect" in run.stdout and "NOT checked" in run.stdout


# ---- startup ----------------------------------------------------------------------------


@pytest.fixture
def fake_self_test(monkeypatch):
    def install(report: pq_tls.Report) -> None:
        monkeypatch.setattr(pq_tls, "self_test", lambda: report)

    return install


def _api(tmp_path, monkeypatch):
    monkeypatch.setenv("PV_DB_PATH", str(tmp_path / "pq.db"))
    monkeypatch.delenv("PV_API_KEYS_FILE", raising=False)
    import api.server as server

    importlib.reload(server)
    return TestClient(server.app)


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_startup_with_ml_kem_and_the_requirement(
    tmp_path, monkeypatch, fake_self_test, value
):
    fake_self_test(HYBRID)
    monkeypatch.setenv("PV_REQUIRE_PQ_TLS", value)
    with _api(tmp_path, monkeypatch) as client:
        assert client.get("/").json()["post_quantum_tls"] == {
            "ml_kem": True,
            "self_test_group": "X25519MLKEM768",
            "required": True,
        }
        entry = client.get("/v1/runtime").json()["composition"]["post_quantum_tls"]
    assert entry["status"] == "attached"
    assert entry["openssl"] == HYBRID.openssl
    assert entry["offered"] == "X25519MLKEM768, x25519, secp256r1"


def test_startup_refuses_without_ml_kem_when_required(
    tmp_path, monkeypatch, fake_self_test
):
    fake_self_test(CLASSICAL)
    monkeypatch.setenv("PV_REQUIRE_PQ_TLS", "1")
    with pytest.raises(RuntimeError) as refused:
        with _api(tmp_path, monkeypatch):
            pass
    message = str(refused.value)
    assert message.startswith("PrivateVault refuses to start: PV_REQUIRE_PQ_TLS=1, but")
    assert "OpenSSL 3.0.13 30 Jan 2024 offers no ML-KEM group" in message


def test_startup_refuses_a_self_test_that_could_not_run(
    tmp_path, monkeypatch, fake_self_test
):
    fake_self_test(pq_tls.Report(openssl="x", error="the self-test could not run: x"))
    monkeypatch.setenv("PV_REQUIRE_PQ_TLS", "1")
    with pytest.raises(RuntimeError, match="no TLS handshake"):
        with _api(tmp_path, monkeypatch):
            pass


@pytest.mark.parametrize("value", ["2", "ture", "required"])
def test_startup_refuses_a_value_that_is_not_0_or_1(
    tmp_path, monkeypatch, fake_self_test, value
):
    fake_self_test(HYBRID)
    monkeypatch.setenv("PV_REQUIRE_PQ_TLS", value)
    with pytest.raises(RuntimeError, match="PV_REQUIRE_PQ_TLS must be 0 or 1"):
        with _api(tmp_path, monkeypatch):
            pass


def test_startup_without_ml_kem_runs_and_says_so(
    tmp_path, monkeypatch, fake_self_test, capsys
):
    fake_self_test(CLASSICAL)
    with _api(tmp_path, monkeypatch) as client:
        root = client.get("/").json()["post_quantum_tls"]
    assert root == {"ml_kem": False, "self_test_group": "x25519", "required": False}
    banner = capsys.readouterr().err
    assert (
        "RUNTIME: post_quantum_tls not attached -- no post-quantum key exchange: "
        "OpenSSL 3.0.13 30 Jan 2024 offers no ML-KEM group" in banner
    )
    assert "PV_REQUIRE_PQ_TLS=1 refuses to start without it (ADR 0055)" in banner


def test_banner_names_the_group_when_ml_kem_is_on(
    tmp_path, monkeypatch, fake_self_test, capsys
):
    fake_self_test(HYBRID)
    with _api(tmp_path, monkeypatch):
        pass
    banner = capsys.readouterr().err
    assert (
        "RUNTIME: post_quantum_tls attached -- X25519MLKEM768 negotiated in a "
        "self-test handshake on OpenSSL 3.5.4 30 Sep 2025" in banner
    )
    assert "offers ML-KEM first; peers without ML-KEM fall back" in banner


def test_root_does_not_disclose_the_openssl_version(
    tmp_path, monkeypatch, fake_self_test
):
    fake_self_test(HYBRID)
    with _api(tmp_path, monkeypatch) as client:
        text = client.get("/").text
    assert "OpenSSL" not in text and "3.5.4" not in text


def test_root_reports_the_real_self_test(tmp_path, monkeypatch):
    with _api(tmp_path, monkeypatch) as client:
        root = client.get("/").json()["post_quantum_tls"]
    assert root["self_test_group"] == pq_tls.self_test().group
    assert root["ml_kem"] is (pq_tls.problem(pq_tls.self_test()) is None)


# ---- what the self-test stands for -----------------------------------------------------


def test_no_runtime_tls_context_chooses_its_own_groups():
    """The self-test measures the TLS library's defaults. A context that set
    its own groups would not be what it measured; extend the self-test with
    that context first (ADR 0055)."""
    offenders = [
        f"{path.relative_to(ROOT)}: {call}"
        for base in ("agent_dna", "api", "network")
        for path in (ROOT / base).rglob("*.py")
        if path.name != "pq_tls.py"
        for call in ("set_ecdh_curve(", "set_groups(", "OPENSSL_CONF")
        if call in path.read_text(encoding="utf-8")
    ]
    assert not offenders, offenders
