"""Encrypted custody for Ed25519 and ML-DSA-65 signing keys (ADR 0066).

AWS KMS and Cloud KMS can sign Ed25519 (ADR 0023). Neither one signs
ML-DSA-65, so a post-quantum seed cannot live as a KMS asymmetric key.
This module wraps the seed instead. The private key is encrypted at rest
and unwrapped only in this process, for as long as the signer object
lives. That is not HSM custody: a caller who can read process memory can
still copy the seed. What disk and logs never hold is the plaintext seed,
the passphrase, or the Vault token.

Backends, selected by ``PV_KEY_CUSTODY``:

    file:/var/lib/privatevault/keys.json
        AES-256-GCM. The key is scrypt of ``PV_KEY_CUSTODY_PASSPHRASE``.
        Development and single-host use. The file is mode 0600 and is
        refused if group or others can read it, or if it is a symlink.

    awskms:alias/privatevault-wrap
        Envelope encryption. KMS ``GenerateDataKey`` (AES_256) returns a
        data key; the seed is AES-256-GCM under that data key; KMS holds
        the wrapping key. The ciphertext file is ``PV_KEY_CUSTODY_STORE``.
        KMS is never asked to sign ML-DSA.

    vault:https://vault.example:8200
        HashiCorp Vault Transit ``encrypt`` / ``decrypt``. The token is
        ``PV_VAULT_TOKEN`` (never an argument, never logged). The Transit
        key name is ``PV_VAULT_TRANSIT_KEY`` (default ``privatevault``).

Signing keys then name a stored key, not a seed:

    PV_RECEIPT_SIGNING_KEY=custody:receipt-ed25519
    PV_RECEIPT_PQ_SIGNING_KEY=custody:receipt-ml-dsa

Rotation appends a new version and retires the previous one. Retired
private keys stay wrapped, and their public keys stay in the trust set,
so a record signed before the rotation still verifies. A version is not
removed here; dropping a public key from the trust set is a revocation,
which this module does not do.

    python -m agent_dna.envelope_custody generate \\
        --store /var/lib/privatevault/keys.json --backend file \\
        --name receipt-ed25519 --algorithm ed25519
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from nacl.signing import SigningKey

from .key_custody import Ed25519Signer, LocalSigner
from .pq_signing import PQ_PUBLIC_KEY_BYTES, MLDSASigner, pq_key_id

_log = logging.getLogger("agent_dna.envelope_custody")

FORMAT = "pv-envelope-custody/1"
CUSTODY_PREFIX = "custody:"
CUSTODY_ENV = "PV_KEY_CUSTODY"
PASSPHRASE_ENV = "PV_KEY_CUSTODY_PASSPHRASE"
STORE_ENV = "PV_KEY_CUSTODY_STORE"
VAULT_TOKEN_ENV = "PV_VAULT_TOKEN"
VAULT_KEY_ENV = "PV_VAULT_TRANSIT_KEY"
VAULT_MOUNT_ENV = "PV_VAULT_TRANSIT_MOUNT"
DEFAULT_VAULT_KEY = "privatevault"
DEFAULT_VAULT_MOUNT = "transit"

# scrypt N=2**15, r=8, p=1 is about 32 MiB. The parameters are stored
# with the file, so a later change does not make an existing file unreadable.
DEFAULT_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_CHECK_PLAIN = b"pv-envelope-custody-check"
_CHECK_AAD = b"pv-envelope-custody/1\x00store-check"
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
ALGORITHMS = ("ed25519", "ml-dsa-65")
_STATUSES = ("active", "retired")

Transport = Callable[[str, str, dict[str, str], bytes], tuple[int, bytes]]


class CustodyError(RuntimeError):
    """The wrapped key could not be stored, opened, or used. Fail closed."""


def _zero(buf: bytearray) -> None:
    for index in range(len(buf)):
        buf[index] = 0


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str, what: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        raise CustodyError(f"{what} is not valid base64") from None


def _aad(name: str, version: int, algorithm: str, key_id: str) -> bytes:
    return (
        b"pv-envelope-custody/1\x00"
        + name.encode("ascii")
        + b"\x00"
        + str(version).encode("ascii")
        + b"\x00"
        + algorithm.encode("ascii")
        + b"\x00"
        + key_id.encode("ascii")
    )


def encryption_context(aad: bytes) -> dict[str, str]:
    """KMS encryption context bound to the same bytes AES-GCM authenticates."""
    return {
        "purpose": FORMAT,
        "aad_sha256": hashlib.sha256(aad).hexdigest(),
    }


def _check_name(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise CustodyError(
            "key name must be 1-63 characters of lowercase letters, digits, '_' or '-'"
        )
    return name


def _assert_private_file(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise CustodyError(f"cannot stat {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise CustodyError(
            f"{path} is a symlink; refusing to read a key store through it"
        )
    if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CustodyError(
            f"{path} is readable by group or others; chmod 600 it before use"
        )


class WrappingBackend(Protocol):
    """Encrypts a seed. Implementations must not log ``plaintext``."""

    name: str

    def wrap(self, plaintext: bytes, aad: bytes) -> str: ...

    def unwrap(self, wrapped: str, aad: bytes) -> bytearray: ...


class FileBackend:
    """AES-256-GCM under scrypt(passphrase). The passphrase is not logged."""

    name = "file"

    def __init__(
        self,
        passphrase: str,
        *,
        salt: bytes | None = None,
        n: int = DEFAULT_SCRYPT_N,
    ) -> None:
        if not isinstance(passphrase, str) or passphrase == "":
            raise CustodyError(f"{PASSPHRASE_ENV} must be a non-empty passphrase")
        if n < 2 or n & (n - 1):
            raise CustodyError("scrypt N must be a power of two")
        self._passphrase = passphrase
        self.salt = salt if salt is not None else secrets.token_bytes(16)
        self.n = n

    def __repr__(self) -> str:
        return f"FileBackend(kdf=scrypt, n={self.n})"

    def kdf_header(self) -> dict[str, Any]:
        return {
            "name": "scrypt",
            "salt": _b64(self.salt),
            "n": self.n,
            "r": _SCRYPT_R,
            "p": _SCRYPT_P,
        }

    @classmethod
    def from_header(cls, passphrase: str, header: dict[str, Any]) -> FileBackend:
        if not isinstance(header, dict) or header.get("name") != "scrypt":
            raise CustodyError("key store KDF is not scrypt")
        try:
            n = int(header["n"])
            salt = _unb64(str(header["salt"]), "kdf salt")
        except (KeyError, TypeError, ValueError) as exc:
            raise CustodyError("key store KDF header is unreadable") from exc
        if int(header.get("r", 0)) != _SCRYPT_R or int(header.get("p", 0)) != _SCRYPT_P:
            raise CustodyError("key store KDF parameters are not r=8, p=1")
        return cls(passphrase, salt=salt, n=n)

    def _kek(self) -> bytearray:
        raw = hashlib.scrypt(
            self._passphrase.encode("utf-8"),
            salt=self.salt,
            n=self.n,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=32,
            maxmem=128 * 1024 * 1024,
        )
        return bytearray(raw)

    def wrap(self, plaintext: bytes, aad: bytes) -> str:
        kek = self._kek()
        try:
            nonce = secrets.token_bytes(12)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            ciphertext = AESGCM(bytes(kek)).encrypt(nonce, plaintext, aad)
        finally:
            _zero(kek)
        return json.dumps(
            {
                "scheme": "file-scrypt-aes-256-gcm/1",
                "nonce": _b64(nonce),
                "ciphertext": _b64(ciphertext),
            },
            separators=(",", ":"),
            sort_keys=True,
        )

    def unwrap(self, wrapped: str, aad: bytes) -> bytearray:
        try:
            blob = json.loads(wrapped)
            nonce = _unb64(str(blob["nonce"]), "nonce")
            ciphertext = _unb64(str(blob["ciphertext"]), "ciphertext")
            if blob.get("scheme") != "file-scrypt-aes-256-gcm/1":
                raise CustodyError("not a file-backend envelope")
        except CustodyError:
            raise
        except (KeyError, TypeError, ValueError):
            raise CustodyError("wrapped key is unreadable") from None
        kek = self._kek()
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            opened = AESGCM(bytes(kek)).decrypt(nonce, ciphertext, aad)
        except Exception:
            raise CustodyError("wrapped key does not open") from None
        finally:
            _zero(kek)
        return bytearray(opened)


class AwsKmsEnvelope:
    """AES-256-GCM under a KMS data key. The data key plaintext is wiped."""

    name = "awskms"

    def __init__(self, key_id: str, client: Any = None) -> None:
        if not key_id or not str(key_id).strip():
            raise CustodyError("AWS KMS wrapping key id or ARN is required")
        self.key_id = str(key_id).strip()
        if client is None:
            try:
                import boto3
            except ImportError as exc:
                raise CustodyError(
                    "awskms envelope keys need boto3: "
                    "pip install 'privatevault-agent-dna[kms-aws]'"
                ) from exc
            client = boto3.client("kms")
        self._client = client

    def __repr__(self) -> str:
        return f"AwsKmsEnvelope(key_id={self.key_id!r})"

    def wrap(self, plaintext: bytes, aad: bytes) -> str:
        context = encryption_context(aad)
        try:
            response = self._client.generate_data_key(
                KeyId=self.key_id,
                KeySpec="AES_256",
                EncryptionContext=context,
            )
        except CustodyError:
            raise
        except Exception as exc:
            raise CustodyError(
                f"AWS KMS GenerateDataKey failed: {type(exc).__name__}"
            ) from None
        dek = bytearray(response["Plaintext"])
        encrypted_dek = bytes(response["CiphertextBlob"])
        try:
            if len(dek) != 32:
                raise CustodyError("AWS KMS data key is not 32 bytes")
            nonce = secrets.token_bytes(12)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            ciphertext = AESGCM(bytes(dek)).encrypt(nonce, plaintext, aad)
        finally:
            _zero(dek)
        return json.dumps(
            {
                "scheme": "aws-kms-aes-256-gcm/1",
                "kms_key_id": self.key_id,
                "encrypted_dek": _b64(encrypted_dek),
                "nonce": _b64(nonce),
                "ciphertext": _b64(ciphertext),
            },
            separators=(",", ":"),
            sort_keys=True,
        )

    def unwrap(self, wrapped: str, aad: bytes) -> bytearray:
        try:
            blob = json.loads(wrapped)
            if blob.get("scheme") != "aws-kms-aes-256-gcm/1":
                raise CustodyError("not an AWS KMS envelope")
            if blob.get("kms_key_id") != self.key_id:
                raise CustodyError("envelope was wrapped by a different KMS key")
            encrypted_dek = _unb64(str(blob["encrypted_dek"]), "encrypted data key")
            nonce = _unb64(str(blob["nonce"]), "nonce")
            ciphertext = _unb64(str(blob["ciphertext"]), "ciphertext")
        except CustodyError:
            raise
        except (KeyError, TypeError, ValueError):
            raise CustodyError("wrapped key is unreadable") from None
        context = encryption_context(aad)
        try:
            response = self._client.decrypt(
                CiphertextBlob=encrypted_dek,
                EncryptionContext=context,
                KeyId=self.key_id,
            )
        except Exception as exc:
            raise CustodyError(
                f"AWS KMS Decrypt failed: {type(exc).__name__}"
            ) from None
        dek = bytearray(response["Plaintext"])
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            opened = AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)
        except Exception:
            raise CustodyError("wrapped key does not open") from None
        finally:
            _zero(dek)
        return bytearray(opened)


def _urllib_transport(
    method: str, url: str, headers: dict[str, str], body: bytes
) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(request, timeout=10) as response:
            return int(response.status), response.read()
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        return int(exc.code), payload if isinstance(payload, bytes) else b""
    except urllib.error.URLError:
        raise CustodyError("Vault transit unreachable") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        raise CustodyError(f"Vault transit refused a redirect: HTTP {code}")


class VaultTransit:
    """HashiCorp Vault Transit encrypt/decrypt. The token is not logged."""

    name = "vault"

    def __init__(
        self,
        address: str,
        token: str,
        key_name: str,
        *,
        mount: str = DEFAULT_VAULT_MOUNT,
        transport: Transport | None = None,
    ) -> None:
        if not token:
            raise CustodyError(f"{VAULT_TOKEN_ENV} is required for Vault transit")
        if not key_name or not _NAME.fullmatch(key_name):
            raise CustodyError(
                f"{VAULT_KEY_ENV} must be a Transit key name "
                "(lowercase letters, digits, '_' or '-')"
            )
        cleaned = _vault_address(address)
        self.address = cleaned
        self._token = token
        self.key_name = key_name
        self.mount = mount.strip("/") or DEFAULT_VAULT_MOUNT
        self._transport = transport or _urllib_transport

    def __repr__(self) -> str:
        return (
            f"VaultTransit(address={self.address!r}, mount={self.mount!r}, "
            f"key={self.key_name!r})"
        )

    def _request(self, op: str, payload: dict[str, str]) -> dict[str, Any]:
        url = f"{self.address}/v1/{self.mount}/{op}/{self.key_name}"
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "X-Vault-Token": self._token,
            "Content-Type": "application/json",
        }
        try:
            status, raw = self._transport("POST", url, headers, body)
        except CustodyError:
            raise
        except Exception as exc:
            raise CustodyError(
                f"Vault transit {op} failed: {type(exc).__name__}"
            ) from None
        if status != 200:
            raise CustodyError(f"Vault transit {op} failed: HTTP {status}")
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            raise CustodyError(f"Vault transit {op} returned a non-JSON body") from None
        if not isinstance(parsed, dict):
            raise CustodyError(f"Vault transit {op} returned an unexpected body")
        return parsed

    def wrap(self, plaintext: bytes, aad: bytes) -> str:
        parsed = self._request(
            "encrypt",
            {
                "plaintext": _b64(plaintext),
                "context": _b64(aad),
            },
        )
        data = parsed.get("data")
        ciphertext = data.get("ciphertext") if isinstance(data, dict) else None
        if not isinstance(ciphertext, str) or not ciphertext.startswith("vault:"):
            raise CustodyError("Vault transit encrypt returned no ciphertext")
        return json.dumps(
            {
                "scheme": "vault-transit/1",
                "key_name": self.key_name,
                "mount": self.mount,
                "ciphertext": ciphertext,
            },
            separators=(",", ":"),
            sort_keys=True,
        )

    def unwrap(self, wrapped: str, aad: bytes) -> bytearray:
        try:
            blob = json.loads(wrapped)
            if blob.get("scheme") != "vault-transit/1":
                raise CustodyError("not a Vault transit envelope")
            if blob.get("key_name") != self.key_name or blob.get("mount") != self.mount:
                raise CustodyError("envelope was wrapped by a different Transit key")
            ciphertext = str(blob["ciphertext"])
        except CustodyError:
            raise
        except (KeyError, TypeError, ValueError):
            raise CustodyError("wrapped key is unreadable") from None
        parsed = self._request(
            "decrypt",
            {"ciphertext": ciphertext, "context": _b64(aad)},
        )
        data = parsed.get("data")
        encoded = data.get("plaintext") if isinstance(data, dict) else None
        if not isinstance(encoded, str):
            raise CustodyError("Vault transit decrypt returned no plaintext")
        try:
            return bytearray(_unb64(encoded, "plaintext"))
        except CustodyError:
            raise CustodyError("Vault transit decrypt returned no plaintext") from None


def _vault_address(address: str) -> str:
    text = address.strip().rstrip("/")
    if not text.startswith(("https://", "http://")):
        raise CustodyError("Vault address must start with https:// or http://")
    if "@" in text.split("://", 1)[1]:
        raise CustodyError("Vault address must not embed credentials")
    return text


@dataclass
class KeyVersion:
    version: int
    algorithm: str
    key_id: str
    public_key: str
    wrapped: str
    status: str
    created_at: str

    def __repr__(self) -> str:
        return (
            f"KeyVersion(version={self.version}, algorithm={self.algorithm}, "
            f"key_id={self.key_id}, status={self.status})"
        )


@dataclass
class KeyRecord:
    name: str
    algorithm: str
    versions: list[KeyVersion]

    def active(self) -> KeyVersion:
        found = [item for item in self.versions if item.status == "active"]
        if len(found) != 1:
            raise CustodyError(f"{self.name} must have exactly one active version")
        return found[0]


class VersionedSigner:
    """Ed25519 signer plus the version metadata a verifier needs."""

    def __init__(
        self,
        inner: Ed25519Signer,
        *,
        key_id: str,
        version: int,
        retained_public_keys: tuple[str, ...],
    ) -> None:
        self._inner = inner
        self.key_id = key_id
        self.version = version
        self.retained_public_keys = retained_public_keys

    @property
    def public_key(self) -> bytes:
        return self._inner.public_key

    @property
    def description(self) -> str:
        return self._inner.description

    def sign(self, message: bytes) -> bytes:
        return self._inner.sign(message)


class VersionedPQSigner:
    """ML-DSA-65 signer plus the versions whose records must still verify."""

    def __init__(
        self,
        inner: MLDSASigner,
        *,
        version: int,
        retained_key_ids: tuple[str, ...],
    ) -> None:
        self._inner = inner
        self.public_key = inner.public_key
        self.key_id = inner.key_id
        self.backend = getattr(inner, "backend", "openssl")
        self.version = version
        self.retained_key_ids = retained_key_ids

    def sign(self, message: bytes, context: bytes = b"pv-hybrid-envelope/1") -> bytes:
        return self._inner.sign(message, context)


class EnvelopeStore:
    """Versioned wrapped keys in one file. The file holds ciphertext only."""

    def __init__(self, path: Path, backend: WrappingBackend) -> None:
        self.path = Path(path)
        self.backend = backend
        self._keys: dict[str, KeyRecord] = {}
        self._check: str | None = None

    def __repr__(self) -> str:
        names = ",".join(sorted(self._keys))
        return (
            f"EnvelopeStore(path={str(self.path)!r}, backend={self.backend.name}, "
            f"keys={names})"
        )

    def generate(self, name: str, algorithm: str) -> KeyVersion:
        name = _check_name(name)
        if algorithm not in ALGORITHMS:
            raise CustodyError(f"algorithm must be one of {ALGORITHMS}")
        if name in self._keys:
            raise CustodyError(f"{name} already exists; rotate it")
        created = self._append(name, algorithm)
        self.save()
        _log.info(
            "generated %s key %s version %s key_id=%s",
            algorithm,
            name,
            created.version,
            created.key_id,
        )
        return created

    def rotate(self, name: str) -> KeyVersion:
        name = _check_name(name)
        record = self._require(name)
        for item in record.versions:
            if item.status == "active":
                item.status = "retired"
        created = self._append(name, record.algorithm)
        self.save()
        _log.info(
            "rotated %s key %s to version %s key_id=%s",
            record.algorithm,
            name,
            created.version,
            created.key_id,
        )
        return created

    def public_keys(self, name: str) -> tuple[str, ...]:
        """Public keys of every retained version, oldest first.

        Retired versions stay here so records they signed still verify.
        """
        return tuple(item.public_key for item in self._require(name).versions)

    def key_ids(self, name: str) -> tuple[str, ...]:
        return tuple(item.key_id for item in self._require(name).versions)

    def open_ed25519(self, name: str, *, version: int | None = None) -> VersionedSigner:
        item = self._select(name, version, "ed25519")
        secret = self._unwrap(name, item)
        try:
            signer = LocalSigner(
                SigningKey(bytes(secret)),
                f"envelope custody {name} v{item.version} ({self.backend.name})",
            )
            if signer.public_key.hex() != item.public_key:
                raise CustodyError("unwrapped key does not match the stored public key")
        finally:
            _zero(secret)
        return VersionedSigner(
            signer,
            key_id=item.key_id,
            version=item.version,
            retained_public_keys=self.public_keys(name),
        )

    def open_mldsa(self, name: str, *, version: int | None = None) -> VersionedPQSigner:
        item = self._select(name, version, "ml-dsa-65")
        secret = self._unwrap(name, item)
        try:
            signer = MLDSASigner(bytes(secret).hex())
            if (
                signer.public_key.hex() != item.public_key
                or signer.key_id != item.key_id
            ):
                raise CustodyError("unwrapped key does not match the stored public key")
        finally:
            _zero(secret)
        return VersionedPQSigner(
            signer,
            version=item.version,
            retained_key_ids=self.key_ids(name),
        )

    def save(self) -> None:
        if self._check is None:
            self._check = self.backend.wrap(_CHECK_PLAIN, _CHECK_AAD)
        else:
            self._require_check()
        payload = {
            "format": FORMAT,
            "backend": self.backend.name,
            "kdf": self.backend.kdf_header()
            if isinstance(self.backend, FileBackend)
            else None,
            "check": self._check,
            "keys": {
                name: {
                    "algorithm": record.algorithm,
                    "versions": [
                        {
                            "version": item.version,
                            "algorithm": item.algorithm,
                            "key_id": item.key_id,
                            "public_key": item.public_key,
                            "wrapped": item.wrapped,
                            "status": item.status,
                            "created_at": item.created_at,
                        }
                        for item in record.versions
                    ],
                }
                for name, record in sorted(self._keys.items())
            },
        }
        _write_private(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    def load(self) -> None:
        _assert_private_file(self.path)
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise CustodyError(f"cannot read key store {self.path}") from exc
        self._load_document(document)
        self._require_check()

    def _append(self, name: str, algorithm: str) -> KeyVersion:
        record = self._keys.get(name)
        version = 1 if record is None else record.versions[-1].version + 1
        secret, public_key, key_id = _generate(algorithm)
        try:
            wrapped = self.backend.wrap(
                bytes(secret), _aad(name, version, algorithm, key_id)
            )
        finally:
            _zero(secret)
        created = KeyVersion(
            version=version,
            algorithm=algorithm,
            key_id=key_id,
            public_key=public_key,
            wrapped=wrapped,
            status="active",
            created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        if record is None:
            self._keys[name] = KeyRecord(
                name=name, algorithm=algorithm, versions=[created]
            )
        else:
            record.versions.append(created)
        return created

    def _require(self, name: str) -> KeyRecord:
        try:
            return self._keys[name]
        except KeyError:
            raise CustodyError(f"no key named {name}") from None

    def _select(self, name: str, version: int | None, algorithm: str) -> KeyVersion:
        record = self._require(name)
        if record.algorithm != algorithm:
            raise CustodyError(f"{name} is a {record.algorithm} key, not {algorithm}")
        if version is None:
            return record.active()
        found = next(
            (item for item in record.versions if item.version == version), None
        )
        if found is None:
            raise CustodyError(f"{name} has no version {version}")
        return found

    def _unwrap(self, name: str, item: KeyVersion) -> bytearray:
        return self.backend.unwrap(
            item.wrapped, _aad(name, item.version, item.algorithm, item.key_id)
        )

    def _require_check(self) -> None:
        if self._check is None:
            raise CustodyError("key store has no integrity check")
        try:
            opened = self.backend.unwrap(self._check, _CHECK_AAD)
        except CustodyError:
            raise
        try:
            if bytes(opened) != _CHECK_PLAIN:
                raise CustodyError("wrapped key does not open")
        finally:
            _zero(opened)

    def _load_document(self, document: Any) -> None:
        if not isinstance(document, dict) or document.get("format") != FORMAT:
            raise CustodyError(f"key store format is not {FORMAT}")
        if document.get("backend") != self.backend.name:
            raise CustodyError(
                f"key store backend is {document.get('backend')}, not {self.backend.name}"
            )
        check = document.get("check")
        if not isinstance(check, str):
            raise CustodyError("key store has no integrity check")
        keys: dict[str, KeyRecord] = {}
        raw_keys = document.get("keys")
        if not isinstance(raw_keys, dict):
            raise CustodyError("key store has no keys object")
        for name, raw in raw_keys.items():
            keys[name] = _parse_record(str(name), raw)
        self._check = check
        self._keys = keys


def _generate(algorithm: str) -> tuple[bytearray, str, str]:
    secret = bytearray(secrets.token_bytes(32))
    if algorithm == "ed25519":
        public = bytes(SigningKey(bytes(secret)).verify_key)
        return secret, public.hex(), hashlib.sha256(public).hexdigest()
    signer = MLDSASigner(bytes(secret).hex())
    if len(signer.public_key) != PQ_PUBLIC_KEY_BYTES:
        _zero(secret)
        raise CustodyError("ML-DSA-65 key generation returned a bad public key")
    return secret, signer.public_key.hex(), pq_key_id(signer.public_key)


def _parse_record(name: str, raw: Any) -> KeyRecord:
    _check_name(name)
    if not isinstance(raw, dict):
        raise CustodyError(f"{name} is not a key record")
    algorithm = raw.get("algorithm")
    if algorithm not in ALGORITHMS:
        raise CustodyError(f"{name} has an unknown algorithm")
    versions_raw = raw.get("versions")
    if not isinstance(versions_raw, list) or not versions_raw:
        raise CustodyError(f"{name} has no versions")
    versions = [_parse_version(name, algorithm, item) for item in versions_raw]
    numbers = [item.version for item in versions]
    if numbers != sorted(numbers) or len(set(numbers)) != len(numbers):
        raise CustodyError(f"{name} versions are missing, repeated, or out of order")
    if sum(item.status == "active" for item in versions) != 1:
        raise CustodyError(f"{name} must have exactly one active version")
    return KeyRecord(name=name, algorithm=str(algorithm), versions=versions)


def _parse_version(name: str, algorithm: str, raw: Any) -> KeyVersion:
    if not isinstance(raw, dict):
        raise CustodyError(f"{name} has a bad version")
    try:
        version = int(raw["version"])
        key_id = str(raw["key_id"])
        public_key = str(raw["public_key"])
        wrapped = str(raw["wrapped"])
        status = str(raw["status"])
        created_at = str(raw["created_at"])
        item_algorithm = str(raw["algorithm"])
    except (KeyError, TypeError, ValueError):
        raise CustodyError(f"{name} has a bad version") from None
    if version < 1 or item_algorithm != algorithm or status not in _STATUSES:
        raise CustodyError(f"{name} has a bad version")
    if not _HEX64.fullmatch(key_id):
        raise CustodyError(f"{name} key id is not 64 hex characters")
    expected = 64 if algorithm == "ed25519" else 2 * PQ_PUBLIC_KEY_BYTES
    if len(public_key) != expected or not re.fullmatch(r"[0-9a-f]+", public_key):
        raise CustodyError(f"{name} public key does not match {algorithm}")
    if (
        algorithm == "ml-dsa-65"
        and hashlib.sha256(bytes.fromhex(public_key)).hexdigest() != key_id
    ):
        raise CustodyError(f"{name} key id is not the ML-DSA public key hash")
    if (
        algorithm == "ed25519"
        and hashlib.sha256(bytes.fromhex(public_key)).hexdigest() != key_id
    ):
        raise CustodyError(f"{name} key id is not the Ed25519 public key hash")
    return KeyVersion(
        version=version,
        algorithm=algorithm,
        key_id=key_id,
        public_key=public_key,
        wrapped=wrapped,
        status=status,
        created_at=created_at,
    )


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def open_file_store(
    path: Path, passphrase: str, *, n: int = DEFAULT_SCRYPT_N
) -> EnvelopeStore:
    """Open or create a local encrypted store. A wrong passphrase fails closed."""
    path = Path(path)
    if path.exists():
        _assert_private_file(path)
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise CustodyError("key store is unreadable")
        backend = FileBackend.from_header(passphrase, document.get("kdf") or {})
        store = EnvelopeStore(path, backend)
        store._load_document(document)
        store._require_check()
        return store
    return EnvelopeStore(path, FileBackend(passphrase, n=n))


def open_wrapped_store(path: Path, backend: WrappingBackend) -> EnvelopeStore:
    """Open or create a store whose wrapping key is AWS KMS or Vault."""
    path = Path(path)
    store = EnvelopeStore(path, backend)
    if path.exists():
        store.load()
    return store


def store_from_env(
    *,
    aws_client: Any = None,
    vault_transport: Transport | None = None,
) -> EnvelopeStore:
    """The store ``PV_KEY_CUSTODY`` names. Secrets come from the environment."""
    ref = os.environ.get(CUSTODY_ENV, "").strip()
    if ref.startswith("file:"):
        return open_file_store(
            Path(ref[len("file:") :]), os.environ.get(PASSPHRASE_ENV, "")
        )
    if ref.startswith("awskms:"):
        store_path = os.environ.get(STORE_ENV, "").strip()
        if not store_path:
            raise CustodyError(f"{STORE_ENV} is required for AWS KMS envelope custody")
        return open_wrapped_store(
            Path(store_path),
            AwsKmsEnvelope(ref[len("awskms:") :], client=aws_client),
        )
    if ref.startswith("vault:"):
        store_path = os.environ.get(STORE_ENV, "").strip()
        if not store_path:
            raise CustodyError(f"{STORE_ENV} is required for Vault envelope custody")
        return open_wrapped_store(
            Path(store_path),
            VaultTransit(
                ref[len("vault:") :],
                os.environ.get(VAULT_TOKEN_ENV, ""),
                os.environ.get(VAULT_KEY_ENV, DEFAULT_VAULT_KEY),
                mount=os.environ.get(VAULT_MOUNT_ENV, DEFAULT_VAULT_MOUNT),
                transport=vault_transport,
            ),
        )
    raise CustodyError(
        f"{CUSTODY_ENV} must be file:<path>, awskms:<key id>, or vault:<url>"
    )


def _custody_name(ref: str) -> str:
    text = ref.strip()
    if not text.startswith(CUSTODY_PREFIX):
        raise CustodyError(f"not a custody reference: {text[:16]}")
    return _check_name(text[len(CUSTODY_PREFIX) :])


def ed25519_from_custody_ref(
    ref: str, *, store: EnvelopeStore | None = None
) -> VersionedSigner:
    """The active Ed25519 key ``custody:<name>`` names."""
    held = store if store is not None else store_from_env()
    return held.open_ed25519(_custody_name(ref))


def mldsa_from_custody_ref(
    ref: str, *, store: EnvelopeStore | None = None
) -> VersionedPQSigner:
    """The active ML-DSA-65 key ``custody:<name>`` names."""
    held = store if store is not None else store_from_env()
    return held.open_mldsa(_custody_name(ref))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Envelope custody for Ed25519 and ML-DSA-65 keys (ADR 0066). "
        "Passphrases and Vault tokens are read from the environment, never from arguments."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def add_common(command: argparse.ArgumentParser) -> None:
        command.add_argument("--store", required=True, help="ciphertext file")
        command.add_argument(
            "--backend",
            required=True,
            help="file, awskms:<key id>, or vault:<url>",
        )

    generate = commands.add_parser("generate", help="create version 1 of a key")
    add_common(generate)
    generate.add_argument("--name", required=True)
    generate.add_argument("--algorithm", required=True, choices=ALGORITHMS)
    rotate = commands.add_parser(
        "rotate", help="append a version; keep the old public key"
    )
    add_common(rotate)
    rotate.add_argument("--name", required=True)
    show = commands.add_parser("public-keys", help="print retained public keys")
    add_common(show)
    show.add_argument("--name", required=True)
    return parser


def _store_for_cli(args: argparse.Namespace) -> EnvelopeStore:
    backend = args.backend.strip()
    path = Path(args.store)
    if backend == "file":
        return open_file_store(path, os.environ.get(PASSPHRASE_ENV, ""))
    if backend.startswith("awskms:"):
        return open_wrapped_store(path, AwsKmsEnvelope(backend[len("awskms:") :]))
    if backend.startswith("vault:"):
        return open_wrapped_store(
            path,
            VaultTransit(
                backend[len("vault:") :],
                os.environ.get(VAULT_TOKEN_ENV, ""),
                os.environ.get(VAULT_KEY_ENV, DEFAULT_VAULT_KEY),
                mount=os.environ.get(VAULT_MOUNT_ENV, DEFAULT_VAULT_MOUNT),
            ),
        )
    raise CustodyError("--backend must be file, awskms:<key id>, or vault:<url>")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        store = _store_for_cli(args)
        if args.command == "generate":
            created = store.generate(args.name, args.algorithm)
            print(
                f"name={args.name} version={created.version} algorithm={created.algorithm}"
            )
            print(f"key_id={created.key_id}")
            print(f"public_key={created.public_key}")
            return 0
        if args.command == "rotate":
            created = store.rotate(args.name)
            print(
                f"name={args.name} version={created.version} algorithm={created.algorithm}"
            )
            print(f"key_id={created.key_id}")
            print(f"public_key={created.public_key}")
            print("retained_public_keys=" + ",".join(store.public_keys(args.name)))
            return 0
        if args.command == "public-keys":
            record = store._require(args.name)
            for item in record.versions:
                print(
                    f"version={item.version} status={item.status} "
                    f"key_id={item.key_id} public_key={item.public_key}"
                )
            if record.algorithm == "ed25519":
                print(
                    "PV_TRUSTED_PUBLIC_KEYS=" + ",".join(store.public_keys(args.name))
                )
            else:
                print("trusted_pq_key_ids=" + ",".join(store.key_ids(args.name)))
            return 0
    except (OSError, CustodyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    raise CustodyError(f"unknown command {args.command}")


if __name__ == "__main__":
    sys.exit(main())
