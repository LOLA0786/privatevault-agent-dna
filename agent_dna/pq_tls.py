"""Post-quantum key exchange in TLS: what this process offers and gets (ADR 0055).

ML-KEM (FIPS 203) in a TLS handshake keeps traffic recorded today from being
decrypted later by a quantum computer. PrivateVault does not implement it.
OpenSSL 3.5 and later offer the hybrid group X25519MLKEM768 by default, and
every TLS context this repository builds inherits that default: the client
contexts from ``ssl.create_default_context()`` (OPA, upstream APIs, the egress
gateway, revocation fetches) and uvicorn's server context for the receiver
gate. OpenSSL 3.0 has no ML-KEM group, and nothing in this repository adds one.

What this module adds is evidence. Python 3.12 can neither choose the
key-exchange group of a connection nor report which one was negotiated, so
the handshake is read instead: the ClientHello and the ServerHello travel
unencrypted and name the groups offered and the group chosen.

``self_test()`` runs a whole TLS 1.3 handshake inside the process, between a
client and a server context built the runtime's way, through memory buffers:
no socket, and nothing written to disk on Linux. ``probe(host, port)``
connects to an endpoint and reports what it chose. Both return a ``Report``;
``problem()`` says why a report does not show ML-KEM key exchange.

    python -m agent_dna.pq_tls             # this process's TLS stack
    python -m agent_dna.pq_tls --require   # exit 1 unless it negotiates ML-KEM
    python tools/check_pq_tls.py host:443  # what an endpoint chooses

Standard library only at import; the self-test's throwaway certificates are
made with ``cryptography`` when it runs.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import socket
import ssl
import sys
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

REQUIRE_ENV = "PV_REQUIRE_PQ_TLS"
SELF_TEST_HOST = "pq-tls-self-test.invalid"

# IANA TLS Supported Groups, named as OpenSSL names them.
GROUP_NAMES: dict[int, str] = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001A: "brainpoolP256r1",
    0x001B: "brainpoolP384r1",
    0x001C: "brainpoolP512r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    # Pre-standard Kyber, not FIPS 203: named so a report says what it is.
    0x6399: "X25519Kyber768Draft00",
}
HYBRID_ML_KEM = frozenset({"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})
ML_KEM = HYBRID_ML_KEM | {"MLKEM512", "MLKEM768", "MLKEM1024"}
_EC_GROUPS = frozenset({0x0017, 0x0018, 0x0019, 0x001A, 0x001B, 0x001C, 0x001D, 0x001E})

_VERSIONS = {0x0304: "TLSv1.3", 0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1.0"}
_ALERTS = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    22: "record_overflow",
    40: "handshake_failure",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    116: "certificate_required",
    120: "no_application_protocol",
}

_CHANGE_CIPHER_SPEC, _ALERT, _HANDSHAKE, _APPLICATION_DATA = 20, 21, 22, 23
_CLIENT_HELLO, _SERVER_HELLO = 1, 2
_SERVER_KEY_EXCHANGE, _SERVER_HELLO_DONE = 12, 14
_SUPPORTED_GROUPS, _SUPPORTED_VERSIONS, _KEY_SHARE = 10, 43, 51
# RFC 8446 section 4.1.3: a ServerHello with this random is a HelloRetryRequest.
_HELLO_RETRY_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
_MAX_HANDSHAKE_BYTES = 1 << 20


def group_name(code: int) -> str:
    """The IANA name of a TLS group code (``0x11ec`` is ``X25519MLKEM768``)."""
    if code & 0x0F0F == 0x0A0A and code >> 8 == code & 0xFF:
        return "GREASE"
    return GROUP_NAMES.get(code, f"0x{code:04x}")


@dataclass(frozen=True)
class Report:
    """What one TLS handshake showed.

    ``offered`` and ``key_shares`` come from this process's own ClientHello;
    ``group`` is the group the server chose, ``None`` when none was learned.
    ``error`` is why the handshake did not complete, if it did not.
    """

    openssl: str
    offered: tuple[str, ...] = ()
    key_shares: tuple[str, ...] = ()
    group: str | None = None
    tls_version: str | None = None
    hello_retry: bool = False
    client_hello_bytes: int = 0
    error: str | None = None

    @property
    def ml_kem(self) -> bool:
        """The server chose an ML-KEM group, hybrid or pure."""
        return self.group in ML_KEM

    @property
    def hybrid(self) -> bool:
        return self.group in HYBRID_ML_KEM

    @property
    def ml_kem_offered(self) -> bool:
        return any(group in ML_KEM for group in self.offered)

    @property
    def classical_offered(self) -> tuple[str, ...]:
        """Groups offered that a peer without ML-KEM can fall back to."""
        return tuple(g for g in self.offered if g not in ML_KEM and g != "GREASE")

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out.update(ml_kem=self.ml_kem, hybrid=self.hybrid, problem=problem(self))
        return out


def problem(report: Report) -> str | None:
    """Why ``report`` does not show a completed ML-KEM key exchange, or None."""
    if not report.offered and report.error:
        return f"no TLS handshake: {report.error}"
    if not report.ml_kem_offered:
        offered = ", ".join(report.offered) or "nothing"
        return (
            f"{report.openssl} offers no ML-KEM group (it offers {offered}); "
            "OpenSSL 3.5 and later offer X25519MLKEM768 by default unless "
            "their configuration removes it"
        )
    if report.group is None:
        return f"the server chose no group: {report.error or 'no ServerHello'}"
    if not report.ml_kem:
        retry = " (after a hello retry)" if report.hello_retry else ""
        return f"the server chose {report.group}, a classical key exchange{retry}"
    if report.error:
        return (
            f"the server chose {report.group}, but the handshake failed: {report.error}"
        )
    return None


def describe_group(report: Report) -> str:
    if report.group is None:
        return "none"
    if report.hybrid:
        kind = "hybrid ML-KEM"
    elif report.ml_kem:
        kind = "ML-KEM"
    else:
        kind = "classical"
    return f"{report.group} ({kind})"


# ---- reading the handshake --------------------------------------------------


class _Reader:
    """Bounds-checked reads over one TLS structure; a short read is malformed."""

    def __init__(self, data: bytes, what: str) -> None:
        self._data = data
        self._pos = 0
        self._what = what

    def take(self, count: int) -> bytes:
        if self._pos + count > len(self._data):
            raise ValueError(f"truncated {self._what}")
        out = self._data[self._pos : self._pos + count]
        self._pos += count
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def vector(self, length_bytes: int, what: str) -> _Reader:
        return _Reader(self.take(int.from_bytes(self.take(length_bytes), "big")), what)

    @property
    def done(self) -> bool:
        return self._pos == len(self._data)


def _events(stream: bytes) -> Iterator[tuple[str, int, bytes, int]]:
    """The stream's TLS records as events, in order.

    ``("handshake", type, body, end)`` for each whole handshake message,
    ``("alert", description, b"", end)``, ``("ccs", 0, b"", end)`` and
    ``("data", 0, b"", end)``; ``end`` is the offset just past the record
    that completed the event. A partial last record is left out. Bytes that
    are not TLS records raise ``ValueError``.
    """
    pending = b""
    pos = 0
    while len(stream) - pos >= 5:
        content_type, major = stream[pos], stream[pos + 1]
        if content_type not in (20, 21, 22, 23) or major != 3:
            raise ValueError("not TLS: the bytes are not a TLS record")
        end = pos + 5 + int.from_bytes(stream[pos + 3 : pos + 5], "big")
        if end > len(stream):
            return
        fragment = stream[pos + 5 : end]
        pos = end
        if content_type == _HANDSHAKE:
            pending += fragment
            while len(pending) >= 4:
                size = int.from_bytes(pending[1:4], "big")
                if len(pending) < 4 + size:
                    break
                yield "handshake", pending[0], pending[4 : 4 + size], end
                pending = pending[4 + size :]
        elif content_type == _ALERT:
            yield "alert", fragment[1] if len(fragment) >= 2 else -1, b"", end
        elif content_type == _CHANGE_CIPHER_SPEC:
            yield "ccs", 0, b"", end
        else:
            yield "data", 0, b"", end


def _client_hello(body: bytes) -> tuple[list[int], list[int]]:
    """(supported_groups, key_share groups) of a ClientHello."""
    hello = _Reader(body, "ClientHello")
    hello.take(2 + 32)  # legacy_version, random
    hello.vector(1, "session id")
    hello.vector(2, "cipher suites")
    hello.vector(1, "compression methods")
    groups: list[int] = []
    shares: list[int] = []
    if hello.done:
        return groups, shares
    extensions = hello.vector(2, "ClientHello extensions")
    while not extensions.done:
        kind = extensions.u16()
        data = extensions.vector(2, f"ClientHello extension {kind}")
        if kind == _SUPPORTED_GROUPS:
            listed = data.vector(2, "supported_groups")
            while not listed.done:
                groups.append(listed.u16())
        elif kind == _KEY_SHARE:
            entries = data.vector(2, "key_share")
            while not entries.done:
                shares.append(entries.u16())
                entries.vector(2, "client key share")
    return groups, shares


def _server_hello(body: bytes) -> tuple[bool, int, int | None]:
    """(is a HelloRetryRequest, version, key_share group) of a ServerHello."""
    hello = _Reader(body, "ServerHello")
    version = hello.u16()
    retry = hello.take(32) == _HELLO_RETRY_RANDOM
    hello.vector(1, "session id")
    hello.take(3)  # cipher suite, compression method
    group = None
    if hello.done:
        return retry, version, group
    extensions = hello.vector(2, "ServerHello extensions")
    while not extensions.done:
        kind = extensions.u16()
        data = extensions.vector(2, f"ServerHello extension {kind}")
        if kind == _SUPPORTED_VERSIONS:
            version = data.u16()
        elif kind == _KEY_SHARE:
            group = data.u16()
            if not retry:
                data.vector(2, "server key share")
    return retry, version, group


def _tls12_key_exchange(body: bytes) -> str:
    """What a TLS 1.2 ServerKeyExchange names: an ECDHE group, or DHE."""
    if len(body) >= 3 and body[0] == 3:  # ECParameters, named_curve
        code = int.from_bytes(body[1:3], "big")
        if code in _EC_GROUPS:
            return group_name(code)
    return "DHE"


@dataclass
class _ServerSide:
    version: str | None = None
    group: str | None = None
    hello_retry: bool = False
    failure: str | None = None


def _read_server(stream: bytes) -> _ServerSide:
    """The server's choices, read up to where its records turn encrypted."""
    seen = _ServerSide()
    tls12 = False
    for kind, code, body, _ in _events(stream):
        if kind == "alert":
            seen.failure = f"the server sent a {_ALERTS.get(code, str(code))} alert"
            break
        if kind == "data" or (kind == "ccs" and tls12):
            break
        if kind != "handshake":
            continue  # TLS 1.3's middlebox-compatibility ChangeCipherSpec
        if code == _SERVER_HELLO:
            retry, version, group = _server_hello(body)
            if retry:
                seen.hello_retry = True
                seen.group = None if group is None else group_name(group)
                continue
            seen.version = _VERSIONS.get(version, f"0x{version:04x}")
            if version == 0x0304:
                seen.group = None if group is None else group_name(group)
                break
            tls12 = True
        elif tls12 and code == _SERVER_KEY_EXCHANGE:
            seen.group = _tls12_key_exchange(body)
            break
        elif tls12 and code == _SERVER_HELLO_DONE:
            seen.group = "RSA key transport"
            break
    return seen


def _report(client_stream: bytes, server_stream: bytes, error: str | None) -> Report:
    """A ``Report`` from the bytes each side sent."""
    openssl = ssl.OPENSSL_VERSION
    try:
        first = next(_events(client_stream), None)
    except ValueError as exc:
        return Report(openssl=openssl, error=f"unreadable ClientHello: {exc}")
    if first is None or first[0] != "handshake" or first[1] != _CLIENT_HELLO:
        return Report(openssl=openssl, error=error or "no ClientHello was sent")
    try:
        groups, shares = _client_hello(first[2])
    except ValueError as exc:
        return Report(openssl=openssl, error=f"unreadable ClientHello: {exc}")
    try:
        server = _read_server(server_stream)
    except ValueError as exc:
        server = _ServerSide(failure=f"the answer is unreadable ({exc})")
    return Report(
        openssl=openssl,
        offered=tuple(group_name(g) for g in groups),
        key_shares=tuple(group_name(g) for g in shares),
        group=server.group,
        tls_version=server.version,
        hello_retry=server.hello_retry,
        client_hello_bytes=first[3],
        error=server.failure or error,
    )


def _ssl_reason(exc: ssl.SSLError) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"certificate verify failed: {exc.verify_message}"
    reason = getattr(exc, "reason", None)
    return reason.lower().replace("_", " ") if reason else str(exc)


# ---- the self-test ----------------------------------------------------------


def _throwaway_pki() -> tuple[str, bytes]:
    """A one-day CA (PEM, for the client to trust) and a server chain with its
    key (one PEM blob) for ``SELF_TEST_HOST``. Nothing is kept."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "PrivateVault TLS self-test CA")]
    )

    def usage(*, sign: bool, ca: bool) -> x509.KeyUsage:
        return x509.KeyUsage(
            digital_signature=sign,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=ca,
            crl_sign=ca,
            encipher_only=False,
            decipher_only=False,
        )

    def builder(subject: x509.Name, public: Any) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
        )

    ca = (
        builder(ca_name, ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(usage(sign=False, ca=True), True)
        .sign(ca_key, hashes.SHA256())
    )
    server = (
        builder(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SELF_TEST_HOST)]),
            server_key.public_key(),
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(usage(sign=True, ca=False), True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(SELF_TEST_HOST)]), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    chain = server.public_bytes(serialization.Encoding.PEM) + server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return ca.public_bytes(serialization.Encoding.PEM).decode(), chain


@contextmanager
def _readable_path(data: bytes) -> Iterator[str]:
    """A path OpenSSL can read ``data`` from: an anonymous in-memory file on
    Linux, so no key touches a disk; elsewhere a private temporary file."""
    memfd_create = getattr(os, "memfd_create", None)  # Linux only
    if memfd_create is not None and os.path.isdir("/proc/self/fd"):
        fd = memfd_create("pv-pq-tls-self-test", getattr(os, "MFD_CLOEXEC", 1))
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            yield f"/proc/self/fd/{fd}"
        finally:
            os.close(fd)
        return
    with tempfile.TemporaryDirectory(prefix="pv-pq-tls-") as directory:
        path = os.path.join(directory, "server.pem")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        yield path


def self_test_contexts() -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """A client and a server context built the way the runtime builds its own
    (library defaults, the client verifying), the server holding a fresh
    certificate that only this client trusts."""
    ca_pem, chain = _throwaway_pki()
    client = ssl.create_default_context(cadata=ca_pem)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with _readable_path(chain) as path:
        server.load_cert_chain(path)
    return client, server


def _in_memory_handshake(
    client_context: ssl.SSLContext, server_context: ssl.SSLContext
) -> tuple[bytes, bytes, str | None]:
    """Run one handshake between two contexts through memory buffers.

    Returns the bytes the client sent, the bytes the server sent, and the
    first error, if any.
    """
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    sides = {
        "client": client_context.wrap_bio(c_in, c_out, server_hostname=SELF_TEST_HOST),
        "server": server_context.wrap_bio(s_in, s_out, server_side=True),
    }
    to_server, to_client = bytearray(), bytearray()
    error = None
    for _ in range(16):
        for side, tls in list(sides.items()):
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                continue
            except ssl.SSLError as exc:
                error = f"{side}: {_ssl_reason(exc)}"
                break
            del sides[side]
        flight = c_out.read()
        to_server += flight
        s_in.write(flight)
        flight = s_out.read()
        to_client += flight
        c_in.write(flight)
        if error or not sides:
            break
    else:
        error = "the handshake did not finish"
    return bytes(to_server), bytes(to_client), error


def run_self_test(
    contexts: tuple[ssl.SSLContext, ssl.SSLContext] | None = None,
) -> Report:
    """One TLS handshake inside this process; see ``self_test_contexts``."""
    client, server = contexts or self_test_contexts()
    return _report(*_in_memory_handshake(client, server))


@functools.cache
def self_test() -> Report:
    """``run_self_test()``, once per process. A self-test that cannot run is
    reported as an error, never as ML-KEM."""
    try:
        return run_self_test()
    except Exception as exc:
        return Report(
            openssl=ssl.OPENSSL_VERSION, error=f"the self-test could not run: {exc}"
        )


# ---- an endpoint ------------------------------------------------------------


def probe(
    host: str,
    port: int = 443,
    *,
    server_hostname: str | None = None,
    context: ssl.SSLContext | None = None,
    timeout: float = 10.0,
) -> Report:
    """Handshake with ``host:port`` and report what it chose.

    The connection itself failing (DNS, refused, unreachable) raises
    ``OSError``. Anything after it, including a server that never answers the
    ClientHello, is reported in ``Report.error``.
    """
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = (context or ssl.create_default_context()).wrap_bio(
        incoming, outgoing, server_hostname=server_hostname or host
    )
    sent, received = bytearray(), bytearray()
    error = None
    with socket.create_connection((host, port), timeout=timeout) as connection:
        while True:
            try:
                tls.do_handshake()
                done = True
            except ssl.SSLWantReadError:
                done = False
            except ssl.SSLError as exc:
                error, done = _ssl_reason(exc), True
            flight = outgoing.read()
            try:
                if flight:
                    connection.sendall(flight)
                    sent += flight
                if done:
                    break
                answer = connection.recv(65536)
            except TimeoutError:
                error = (
                    f"no answer within {timeout:g}s to a {len(sent)}-byte ClientHello"
                )
                break
            except OSError as exc:
                error = f"the connection failed mid-handshake: {exc}"
                break
            if not answer:
                error = "the server closed the connection"
                break
            received += answer
            if len(received) > _MAX_HANDSHAKE_BYTES:
                error = "the server sent over 1 MiB without finishing the handshake"
                break
            incoming.write(answer)
    return _report(bytes(sent), bytes(received), error)


# ---- startup ----------------------------------------------------------------


def required(env: Mapping[str, str]) -> bool:
    """``PV_REQUIRE_PQ_TLS``. A value that is not plainly on or off is
    refused, so a typo cannot quietly turn the requirement off."""
    raw = env.get(REQUIRE_ENV, "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    raise ValueError(f"{REQUIRE_ENV} must be 0 or 1, not {raw!r}")


def manifest(report: Report, *, required: bool) -> dict[str, str]:
    """The composition-manifest entry for this process's TLS key exchange."""
    reason = problem(report)
    if reason is None:
        first = " first" if report.offered[0] in ML_KEM else ""
        detail = (
            f"{report.group} negotiated in a self-test handshake on "
            f"{report.openssl}: TLS this process opens or terminates offers "
            f"ML-KEM{first}"
            + (
                "; peers without ML-KEM fall back to classical key exchange"
                if report.classical_offered
                else "; no classical group is offered"
            )
            + "; TLS ended in front of this process (an ingress or load "
            "balancer) is configured there (ADR 0055)"
        )
    else:
        detail = (
            f"no post-quantum key exchange: {reason}"
            + ("" if required else f"; {REQUIRE_ENV}=1 refuses to start without it")
            + " (ADR 0055)"
        )
    return {
        "status": "attached" if reason is None else "not_available",
        "detail": detail,
        "group": report.group or "none",
        "required": "true" if required else "false",
        "openssl": report.openssl,
        "offered": ", ".join(report.offered),
    }


# ---- command line -----------------------------------------------------------


def render(
    report: Report,
    title: str,
    extra: Sequence[tuple[str, str]] = (),
    result: str | None = None,
) -> str:
    """The report as aligned lines for a terminal; ``result`` replaces the
    verdict line."""
    chosen = describe_group(report)
    if report.tls_version:
        chosen += f", {report.tls_version}"
    if report.hello_retry:
        chosen += ", after a hello retry"
    rows = [
        ("this OpenSSL", report.openssl),
        ("offered", ", ".join(report.offered) or "nothing"),
        ("key shares", ", ".join(report.key_shares) or "none"),
        ("ClientHello", f"{report.client_hello_bytes} bytes"),
        ("chosen", chosen),
        *extra,
    ]
    if report.error:
        rows.append(("error", report.error))
    if result is None:
        reason = problem(report)
        kind = "hybrid ML-KEM" if report.hybrid else "ML-KEM"
        if reason is None:
            result = f"post-quantum: {kind} key exchange"
        elif report.ml_kem:
            result = f"{kind} chosen, but the handshake did not complete"
        else:
            result = f"NOT post-quantum: {reason}"
    rows.append(("result", result))
    return "\n".join([title, *(f"  {name:<13} {value}" for name, value in rows)])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m agent_dna.pq_tls",
        description=(
            "Run a TLS handshake inside this process and report its key "
            "exchange (ADR 0055). For a remote endpoint use tools/check_pq_tls.py."
        ),
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="exit 1 unless the handshake negotiates an ML-KEM group",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    report = run_self_test()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render(report, "TLS self-test (client and server in this process)"))
    return 1 if args.require and problem(report) else 0


if __name__ == "__main__":
    sys.exit(main())
