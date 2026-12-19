"""
ML-DSA-65 keys that sign but never hand out their seed (ADR 0053).

A 64-hex seed in ``PV_RECEIPT_PQ_SIGNING_KEY`` is how the key is configured
by default, and it is exactly what an attacker in the API process would
copy: with it, checkpoints can be forged anywhere, for ever. Two custody
options keep the seed out of the API process. Both refuse rather than fall
back to Ed25519, and every signature they return is verified against the
key's public half before it is used.

    unix:/run/privatevault/pq-signer.sock
        A separate signer process (``python -m agent_dna.pq_custody serve``)
        holds the seed. It answers two requests -- its public key, and a
        signature over a BOUND hybrid message (ADR 0051) -- and has no
        request that returns the seed. Run it as another user than the API;
        the socket is created owner-only.

    awskms:arn:aws:kms:REGION:ACCOUNT:key/ID
        An ML_DSA_65 key in AWS KMS, signed with ML_DSA_SHAKE_256 over the
        RAW bound message. The key never leaves KMS.

``gcpkms:`` references are refused for ML-DSA until they are wired.

Both sign only the bound envelope: its ML-DSA half uses the empty FIPS 204
context, which is all AWS KMS offers. The parallel envelope's context
(``pv-hybrid-envelope/1``) is refused, not produced some other way.

    python -m agent_dna.pq_custody serve --seed-file /secure/pq-seed.hex \\
        --socket /run/privatevault/pq-signer.sock [--ed25519-public-key HEX]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import stat
import sys
from pathlib import Path
from typing import Any

from .pq_signing import (
    BOUND_MESSAGE_BYTES,
    BOUND_PREFIX,
    PQ_KEY_ENV,
    PQ_PUBLIC_KEY_BYTES,
    MLDSASigner,
    PQUnavailableError,
    pq_key_id,
    verify_pq_signature,
)

UNIX_PREFIX = "unix:"
AWS_PREFIX = "awskms:"
GCP_PREFIX = "gcpkms:"
AWS_KEY_SPEC = "ML_DSA_65"
AWS_ALGORITHM = "ML_DSA_SHAKE_256"
_MAX_REQUEST = 4096
_TIMEOUT = 10.0


class CustodyError(RuntimeError):
    """The custody signer could not produce a verified ML-DSA signature."""


def _bound_shape(message: bytes) -> bool:
    return len(message) == BOUND_MESSAGE_BYTES and message.startswith(BOUND_PREFIX)


def _require_bound(message: bytes, context: bytes) -> bytes:
    message = bytes(message)
    if context != b"":
        raise CustodyError(
            "custody ML-DSA keys sign the bound envelope only (empty context, "
            "ADR 0051); refusing the parallel envelope's context"
        )
    if not _bound_shape(message):
        raise CustodyError("custody ML-DSA keys sign bound hybrid messages only")
    return message


def _verified(public_key: bytes, message: bytes, signature: bytes, where: str) -> bytes:
    try:
        valid = verify_pq_signature(public_key, signature, message, b"")
    except PQUnavailableError as exc:
        raise CustodyError(str(exc)) from exc
    if not valid:
        raise CustodyError(f"{where} returned an ML-DSA signature that does not verify")
    return signature


# ---- the signer process ---------------------------------------------------


def _read_seed_file(path: str) -> str:
    info = os.stat(path)
    if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CustodyError(
            f"{path} is readable by group or others; chmod 600 it before serving"
        )
    return Path(path).read_text(encoding="ascii").strip()


class _Handler(socketserver.StreamRequestHandler):
    server: _SignerServer

    def handle(self) -> None:
        line = self.rfile.readline(_MAX_REQUEST + 1)
        try:
            reply = self.server.answer(line)
        except Exception as exc:  # noqa: BLE001 - every failure becomes a refusal
            reply = {"error": f"refused: {exc}"}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


class _SignerServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, key: MLDSASigner, ed25519_key: str | None):
        self.key = key
        self.ed25519_key = bytes.fromhex(ed25519_key) if ed25519_key else None
        old_umask = os.umask(0o177)  # the socket file is created owner-only
        try:
            super().__init__(path, _Handler)
        finally:
            os.umask(old_umask)

    def answer(self, line: bytes) -> dict[str, Any]:
        if len(line) > _MAX_REQUEST:
            raise CustodyError("request too large")
        request = json.loads(line)
        op = request.get("op") if isinstance(request, dict) else None
        if op == "public_key":
            return {"public_key": self.key.public_key.hex()}
        if op == "sign":
            message = bytes.fromhex(str(request.get("message", "")))
            if not _bound_shape(message):
                raise CustodyError("this signer signs bound hybrid messages only")
            named = message[len(BOUND_PREFIX) + 32 : len(BOUND_PREFIX) + 64]
            if self.ed25519_key is not None and named != self.ed25519_key:
                raise CustodyError("the bound message names another Ed25519 key")
            if message[-32:] != bytes.fromhex(self.key.key_id):
                raise CustodyError("the bound message names another ML-DSA key")
            return {"signature": self.key.sign(message, context=b"").hex()}
        raise CustodyError("unknown request; this signer has no way to export its key")


def serve(
    seed_file: str, socket_path: str, ed25519_public_key: str | None = None
) -> _SignerServer:
    """A signer server holding the key from ``seed_file`` (call
    ``serve_forever`` on it). Refuses a seed file others can read."""
    key = MLDSASigner(_read_seed_file(seed_file))
    path = Path(socket_path)
    if path.exists():
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise CustodyError(f"{socket_path} exists and is not a socket")
        path.unlink()  # a stale socket from a previous run
    return _SignerServer(socket_path, key, ed25519_public_key)


# ---- the clients --------------------------------------------------------------


class SocketMLDSASigner:
    """ML-DSA-65 signatures from the signer process at a Unix socket."""

    def __init__(self, path: str) -> None:
        if not path:
            raise CustodyError(f"{PQ_KEY_ENV}: unix: needs a socket path")
        self.path = path
        public = bytes.fromhex(
            str(self._ask({"op": "public_key"}).get("public_key", ""))
        )
        if len(public) != PQ_PUBLIC_KEY_BYTES:
            raise CustodyError(f"{path} did not return an ML-DSA-65 public key")
        self.public_key = public
        self.key_id = pq_key_id(public)

    @property
    def description(self) -> str:
        return f"ML-DSA signer process at {self.path}"

    def _ask(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(_TIMEOUT)
                conn.connect(self.path)
                conn.sendall(json.dumps(request).encode() + b"\n")
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
        except OSError as exc:
            raise CustodyError(f"ML-DSA signer at {self.path}: {exc}") from exc
        try:
            reply = json.loads(data)
        except ValueError as exc:
            raise CustodyError(f"ML-DSA signer at {self.path}: bad reply") from exc
        if not isinstance(reply, dict) or "error" in reply:
            error = reply.get("error") if isinstance(reply, dict) else "bad reply"
            raise CustodyError(f"ML-DSA signer at {self.path}: {error}")
        return reply

    def sign(self, message: bytes, context: bytes = b"pv-hybrid-envelope/1") -> bytes:
        message = _require_bound(message, context)
        reply = self._ask({"op": "sign", "message": message.hex()})
        signature = bytes.fromhex(str(reply.get("signature", "")))
        return _verified(self.public_key, message, signature, self.description)


class AwsKmsMLDSASigner:
    """An ML_DSA_65 key in AWS KMS, signing RAW bound messages."""

    def __init__(self, key_id: str, client: Any = None) -> None:
        if not key_id:
            raise CustodyError("AWS KMS key id or ARN is required")
        if client is None:
            try:
                import boto3
            except ImportError as exc:
                raise CustodyError(
                    "awskms: keys need boto3: pip install 'privatevault-agent-dna[kms-aws]'"
                ) from exc
            client = boto3.client("kms")
        self._client = client
        self._key_id = key_id
        try:
            info = client.get_public_key(KeyId=key_id)
        except Exception as exc:  # noqa: BLE001 - the SDK raises many types
            raise CustodyError(
                f"AWS KMS get_public_key failed: {type(exc).__name__}"
            ) from exc
        if info.get("KeySpec") != AWS_KEY_SPEC:
            raise CustodyError(
                f"AWS KMS key spec is {info.get('KeySpec')}, not {AWS_KEY_SPEC}"
            )
        if info.get("KeyUsage") != "SIGN_VERIFY":
            raise CustodyError("AWS KMS key usage must be SIGN_VERIFY")
        if AWS_ALGORITHM not in (info.get("SigningAlgorithms") or []):
            raise CustodyError(f"AWS KMS key does not offer {AWS_ALGORITHM}")
        self.public_key = _mldsa65_from_spki(bytes(info["PublicKey"]))
        self.key_id = pq_key_id(self.public_key)

    @property
    def description(self) -> str:
        return f"AWS KMS {self._key_id}"

    def sign(self, message: bytes, context: bytes = b"pv-hybrid-envelope/1") -> bytes:
        message = _require_bound(message, context)
        try:
            response = self._client.sign(
                KeyId=self._key_id,
                Message=message,
                MessageType="RAW",
                SigningAlgorithm=AWS_ALGORITHM,
            )
        except Exception as exc:  # noqa: BLE001 - the SDK raises many types
            raise CustodyError(f"AWS KMS sign failed: {type(exc).__name__}") from exc
        return _verified(
            self.public_key, message, bytes(response["Signature"]), "AWS KMS"
        )


def _mldsa65_from_spki(der: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        key = load_der_public_key(der)
    except (ImportError, ValueError) as exc:
        raise CustodyError("AWS KMS public key is not readable as ML-DSA-65") from exc
    if not isinstance(key, MLDSA65PublicKey):
        raise CustodyError("AWS KMS public key is not ML-DSA-65")
    return key.public_bytes_raw()


def pq_signer_from_reference(value: str) -> Any:
    """The ML-DSA signer a ``PV_RECEIPT_PQ_SIGNING_KEY`` value names: a Unix
    socket, an AWS KMS key, an envelope-custody name, or a local 64-hex seed."""
    value = value.strip()
    if value.startswith("custody:"):
        # Lazy: envelope_custody imports this module's signing types only
        # through pq_signing, but keep the import local so a custody store
        # is not required to import the signer.
        from .envelope_custody import mldsa_from_custody_ref

        return mldsa_from_custody_ref(value)
    if value.startswith(UNIX_PREFIX):
        return SocketMLDSASigner(value[len(UNIX_PREFIX) :])
    if value.startswith(AWS_PREFIX):
        return AwsKmsMLDSASigner(value[len(AWS_PREFIX) :])
    if value.startswith(GCP_PREFIX):
        raise ValueError(
            f"{PQ_KEY_ENV}: ML-DSA keys in Google Cloud KMS are not wired yet; "
            "use awskms:, unix:, custody: or a 64-hex seed "
            "(docs/adr/0053-ml-dsa-key-custody.md)"
        )
    return MLDSASigner(value)


def is_local_seed(value: str) -> bool:
    """True when the value is a seed held in this process."""
    return not value.strip().startswith(
        (UNIX_PREFIX, AWS_PREFIX, GCP_PREFIX, "custody:")
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ML-DSA-65 signer process (ADR 0053).")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("serve", help="hold the key and sign bound messages")
    run.add_argument(
        "--seed-file", required=True, help="0600 file with the 64-hex seed"
    )
    run.add_argument("--socket", required=True, help="Unix socket path to listen on")
    run.add_argument(
        "--ed25519-public-key",
        help="only co-sign bound messages naming this Ed25519 key (64 hex)",
    )
    args = parser.parse_args(argv)
    try:
        server = serve(args.seed_file, args.socket, args.ed25519_public_key)
    except (OSError, ValueError, CustodyError, PQUnavailableError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"serving ML-DSA-65 key {server.key.key_id} on {args.socket}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
