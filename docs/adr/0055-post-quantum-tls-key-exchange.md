# 0055: Hybrid ML-KEM key exchange in TLS, checked at startup and per endpoint

Status:     proposed (2026-12-03). Accept on review.
Date:       2026-12-03
Pinned by:  tests/test_pq_tls.py::test_real_transcripts_read_as_recorded;
            tests/test_pq_tls.py::test_self_test_completes_a_real_handshake_on_this_openssl;
            tests/test_pq_tls.py::test_self_test_with_a_client_that_drops_ml_kem_is_not_ml_kem;
            tests/test_pq_tls.py::test_startup_refuses_without_ml_kem_when_required;
            tests/test_pq_tls.py::test_check_tool_require_fails_on_a_classical_server;
            tests/test_pq_tls.py::test_no_runtime_tls_context_chooses_its_own_groups;
            tests/network/test_receiver_hardened.py::test_require_pq_tls_needs_tls_and_ml_kem

## What forced the decision

ADRs 0050 to 0054 protect what PrivateVault signs against a future quantum
computer. Nothing protected what it sends. TLS carries tool arguments,
amounts and payees from agents to the API, permits from the sidecar to a
receiver gate, and calls to OPA and to upstream APIs. Someone who records
that traffic today can decrypt it once a quantum computer breaks the
elliptic-curve key exchange (X25519, P-256) that agreed its keys: "harvest
now, decrypt later". Signatures do not help: they say who wrote a message,
not who can read it.

ML-KEM (FIPS 203) closes this. In TLS 1.3 the hybrid group X25519MLKEM768
runs X25519 and ML-KEM-768 together, so the session key is safe if either
holds. OpenSSL 3.5 and later offer it first by default; OpenSSL 3.0 does not
have it. Every TLS context in this repository is a library default
(`ssl.create_default_context()` for clients, uvicorn's server context for
the receiver gate), so whether a deployment had post-quantum key exchange
depended on which OpenSSL its Python happened to link, and nothing said
which. Python 3.12 can neither choose a connection's key-exchange group nor
report it.

## The decision

Use OpenSSL's ML-KEM, do not implement it, and make its presence visible and
enforceable.

**Read the handshake** (`agent_dna/pq_tls.py`, standard library only). The
ClientHello and the ServerHello travel unencrypted: the first lists the
groups offered and key shares sent, the second names the group chosen (in a
HelloRetryRequest, the group the server wants instead). The module reads
them from the bytes each side sent, through TLS 1.2 (ServerKeyExchange),
alerts, fragmented records and a partial last record. Bytes that are not
TLS, or a truncated ServerHello, yield no group, never a guessed one.

**Self-test at startup.** `self_test()` runs one TLS 1.3 handshake inside
the process, between a default client context and a default server context,
through memory buffers. The server holds a one-day certificate from a
throwaway CA that only that client trusts; its key is held in an anonymous
memory file on Linux and never written to disk (on macOS, a 0600 file in a
private directory, removed at once). The result is the
composition manifest's `post_quantum_tls` entry (`GET /v1/runtime`, with the
OpenSSL version and the groups offered), a line in the startup banner either
way, and in `GET /` the group and whether it is ML-KEM, without the OpenSSL
version. The receiver gate's start-up summary has a `key exchange` line.

**`PV_REQUIRE_PQ_TLS=1`** refuses to start the API, or the receiver gate,
unless the self-test completes with an ML-KEM group (hybrid, or pure ML-KEM
where OpenSSL is configured for it, such as CNSA 2.0's ML-KEM-1024). A
self-test that cannot run, or a value other than 0 or 1, refuses too. The
gate also refuses it with plaintext.

**Check an endpoint** (`tools/check_pq_tls.py host[:port] ...`). It sends
this Python's ordinary ClientHello and reports the group the endpoint
chose, the TLS version, any hello retry, the ClientHello size and the
certificate check. `--require` exits 1 unless every endpoint completes a
handshake with ML-KEM; exit 2 means it could not tell: the endpoint was
unreachable, or this Python's OpenSSL offers no ML-KEM group. It loads
`pq_tls.py` on its own, so any Python 3.12+ runs it without the package's
dependencies.

**The image.** Both Python images (`Dockerfile`,
`network/receiver_kit/Dockerfile`) run `python -m agent_dna.pq_tls --require`
at build time, so a base on OpenSSL 3.0 (Debian 12) stops the build;
`--build-arg PV_PQ_TLS_CHECK=0` builds on a base chosen without it. CI starts
the image with `PV_REQUIRE_PQ_TLS=1` and requires `GET /` to name
X25519MLKEM768.

**The self-test stays representative.** It measures library defaults, which
is what the runtime's contexts use only while none of them chooses its own
groups. `tests/test_pq_tls.py::test_no_runtime_tls_context_chooses_its_own_groups`
fails if runtime code calls `set_ecdh_curve` or `set_groups`, or touches
`OPENSSL_CONF`.

## What this costs us

About 1 KB more in each direction and 0.2 ms of computation per handshake,
both sides together. Measured in one process on OpenSSL 3.5.9: the
ClientHello grows from 517 to 1,531 bytes, the server's first flight from
1,395 to 2,460, and a handshake from 0.57 ms to 0.76 ms. A ClientHello
longer than one packet is what some older middleboxes drop; the endpoint
check reports the size and names silence after it. Startup runs one extra
in-memory handshake.

## What this does not do

- TLS that ends in front of the runtime, at an ingress controller or a
  cloud load balancer, is outside this process. Configure ML-KEM there and
  check it with `tools/check_pq_tls.py`; the self-test says nothing about it.
- Python 3.12 cannot refuse a classical key exchange per connection. A peer
  without ML-KEM gets x25519 or another classical group, and the runtime
  cannot tell from inside that it did. `PV_REQUIRE_PQ_TLS=1` proves the
  runtime offers ML-KEM first and accepts it, not that every peer used it.
  An OpenSSL configuration that lists only ML-KEM groups (`Groups` in
  `openssl.cnf`) removes classical ECDHE fallback for every connection, but
  Python's default client still offers TLS 1.2 suites with finite-field DHE,
  so we do not claim it forbids a classical fallback.
- The peer must support ML-KEM. OPA, upstream APIs and a counterparty's
  receiver gate get post-quantum key exchange only where their own TLS
  stack offers it.
- The self-test uses the library's default contexts, not each runtime
  context object. That holds while no context chooses its own groups,
  which a test checks; it does not cover a context built by a library the
  runtime calls (an SDK's own HTTP client, for instance).
- ML-KEM protects session keys from a future quantum computer. It does not
  authenticate anyone: this changes no certificate, and authentication
  stays as classical as the certificates in use (ECDSA or RSA). A forged
  certificate matters only while a connection is live, not to recorded
  traffic.
- The implementation is OpenSSL's. We claim no FIPS 140-3 validation of it.

## What would make us revisit

A Python version the runtime can move to that chooses and reports the group
per connection (then the egress gateway can refuse a classical connection
per destination); post-quantum certificates from a CA our customers use; a
weakness found in ML-KEM or X25519MLKEM768; or a customer that needs
ML-KEM-1024 only (CNSA 2.0), which is an OpenSSL configuration the self-test
already reports.

Measured with `python -m agent_dna.pq_tls` and `tools/check_pq_tls.py`
against loopback servers on OpenSSL 3.0.13 and 3.5.9; `tests/pq_tls_handshakes.json`
holds the four transcripts the reader is tested on.
