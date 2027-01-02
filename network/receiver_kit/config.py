"""Environment-driven configuration for the receiver gate.

Every value is read from the environment and validated before the gate is
built. Anything missing or malformed raises ``ConfigError`` and the process
does not start. There are no defaults for identities or keys.

The trust bundle the gate pins comes from one of two places. By default it
is built deterministically from ``PV_ISSUER_ORGANISATION`` and
``PV_ISSUER_KEYS`` so that an issuer holding the same two values computes the
same bundle digest (a permit names the digest of the bundle it was minted
under). With ``PV_TRUST_BUNDLE_FILE`` set, the gate pins that file's bytes
instead: this is how a deployment shares one bundle (signer and witness keys)
between the PrivateVault API, the sidecar and the gate. When both are given,
the file wins and the issuer values must agree with it, or the gate does not
start.

Hardened by default (external review, 19 October 2026): the gate serves only
mutual TLS, requires every permit to name its presenter, and refuses permits
unless a fresh signed revocation list is installed. Each relaxation is an
explicit flag for a local demo: ``PV_RECEIVER_ALLOW_PLAINTEXT=1``,
``PV_RECEIVER_REQUIRE_PRESENTER=0``, ``PV_RECEIVER_ALLOW_NO_REVOCATION=1``,
``PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1``.
The ledger is SQLite: run one receiver host. ``PV_REQUIRE_PQ_TLS=1`` refuses
to start unless the gate's TLS negotiates ML-KEM (ADR 0055).

Business transaction keys (ADR 0030): ``PV_RECEIVER_TRANSACTION_KEYS`` is a
JSON object from ``"METHOD PATH"`` to the dotted body field that identifies
the transaction, for example ``{"POST /api/v1/transfers": "invoice_id"}``.
Each key is admitted once; reconcile open claims with
``tools/receiver_transactions.py``. A key is required (ADR 0040): without one
a second decision for the same business transaction mints a second permit and
the gate admits both. ``PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1`` starts the
gate with none, for a local demo or an upstream that deduplicates itself. ``PV_RECEIVER_IDEMPOTENCY_HEADER`` (for
example ``Idempotency-Key``) also sends the transaction's opaque reference
upstream.

Bills (ADR 0082): ``PV_RECEIVER_BILL_OPERATIONS`` lists the operations that pay bills, such
as ``POST /api/v1/transfers; POST /v1/payouts``. They take a permit only when it names a bill
or a person's approval, and each bill gets in once over all operations of this gate. That is
a key too, so ``PV_RECEIVER_TRANSACTION_KEYS`` may then be left out.

Statements (ADR 0085): with ``PV_STATEMENTS_FILE``, and then ``PV_OPERATIONS_FILE``, the same
two files that the decision server has, the gate wants the signed word of each role itself, such
as that of the other bank of a loan. Roles and partners bring it to
``POST /.well-known/privatevault/statement``. The gate then lets in only what the operations
file has for it.

Guests (ADR 0087): with ``PV_GUESTS_FILE`` the agents of several companies come to this gate.
The file says for each company which keys sign its permits, until when that was agreed, where
its revocation list is, and what it may order here. ``pv guests show`` reads it back. The
settings of a gate for one company, and those for payments, are refused then.

``PV_RECEIVER_ENDS_LATER`` (ADR 0084) lists the operations whose answer is not the end of it,
such as those of a payment company, which says "received" and hours later how it ended. No
HTTP status finishes or frees what they claimed. An operator does, after a look there.
``PV_RECEIVER_LEDGER_RESTORED_AT`` (such as ``2026-12-30T10:00:00Z``) belongs there after the
ledger was started from a backup: the gate then lets no older permit in, and never says of one
that it did not get in, because it may have forgotten.

With ``PV_DATA_FILE`` the gate hands out personal data field by field (ADR 0080)
instead of passing requests on. It then needs ``PV_DATA_PERSON_KEY_FILE`` (``pv data
key`` makes one), and ``PV_DATA_GUARD_URL`` with ``PV_DATA_GUARD_KEY_FILE`` when an
agent of ours may read something after which its words are held. The file says where the
records are, so ``PV_UPSTREAM`` and the settings of a passing gate are refused.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from nacl.signing import SigningKey

from agent_dna import pq_tls
from agent_dna.authority_v01 import (
    CANONICALIZATION,
    TRUST_SPEC,
    AuthorityFormatError,
    _parse_timestamp,
    sha256_digest,
    validate_trust_bundle,
)
from agent_dna.bills.book import BillConfigError
from agent_dna.bills.gate import the_roles
from agent_dna.bills.statements import STATEMENTS_ENV
from agent_dna.data_gate.asgi import DataGateApp
from agent_dna.data_gate.calls import Records, TextHold
from agent_dna.data_gate.gate import DataGate, tally_for
from agent_dna.data_gate.ledger import DataLedger
from agent_dna.data_gate.people import PersonKeyError, load_people
from agent_dna.data_gate.rules import DataFileError, DataRules, load_data_rules
from agent_dna.key_custody import Ed25519Signer, SignerError, is_kms_ref, kms_signer
from agent_dna.operation_registry import (
    OperationRegistryError,
    load_operation_registry,
)
from agent_dna.receiver.asgi import ReceiverGateProxy
from agent_dna.receiver.gate import ReceiverGate
from agent_dna.receiver.guests import (
    GUESTS_ENV,
    Guests,
    GuestsFileError,
    load_guests,
)
from agent_dna.receiver.ledger import ReceiverLedger
from agent_dna.receiver.statements import GateStatements
from agent_dna.revocation_list import RevocationListCache

DEFAULT_BUNDLE_VERSION = 1
DEFAULT_PINNED_AT = "2026-01-01T00:00:00Z"
SIGNER_USAGE = "execution_authorization_signer"
OPERATIONS_ENV = "PV_OPERATIONS_FILE"

REQUIRED_VARS = (
    "PV_RECEIVER_ID",
    "PV_RECEIVER_DESTINATIONS",
    "PV_ISSUER_ORGANISATION",
    "PV_ISSUER_KEYS",
    "PV_RECEIPT_KEY_FILE",
    "PV_RECEIPT_KEY_ID",
    "PV_UPSTREAM",
    "PV_LEDGER_PATH",
)
# Only needed when PV_TRUST_BUNDLE_FILE is not set (the bundle is derived).
DERIVED_BUNDLE_VARS = ("PV_ISSUER_ORGANISATION", "PV_ISSUER_KEYS")
# Of a gate for one company. With PV_GUESTS_FILE each company has its own, and the settings for
# payments are not there yet.
ONE_COMPANY_VARS = (
    *DERIVED_BUNDLE_VARS,
    "PV_TRUST_BUNDLE_FILE",
    "PV_TRUST_BUNDLE_VERSION",
    "PV_TRUST_BUNDLE_PINNED_AT",
    "PV_REVOCATION_URL",
    "PV_REVOCATION_API_KEY_FILE",
    "PV_REVOCATION_CA_FILE",
    "PV_RECEIVER_TRANSACTION_KEYS",
    "PV_RECEIVER_BILL_OPERATIONS",
    "PV_RECEIVER_ENDS_LATER",
    "PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY",
    STATEMENTS_ENV,
)
# Of a gate that passes requests on. With PV_DATA_FILE nothing is passed on.
PASSING_VARS = (
    "PV_UPSTREAM",
    GUESTS_ENV,
    "PV_UNPROTECTED_OPERATIONS",
    "PV_RECEIVER_TRANSACTION_KEYS",
    "PV_RECEIVER_BILL_OPERATIONS",
    "PV_RECEIVER_ENDS_LATER",
    "PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY",
    "PV_RECEIVER_IDEMPOTENCY_HEADER",
    STATEMENTS_ENV,
)


class ConfigError(ValueError):
    """A required setting is missing or malformed. The gate does not start."""


def _require(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def _split_list(value: str, name: str) -> tuple[str, ...]:
    items = tuple(part.strip() for part in value.split(";") if part.strip())
    if not items:
        raise ConfigError(f"{name} must list at least one value")
    if len(set(items)) != len(items):
        raise ConfigError(f"{name} contains a duplicate")
    return items


def decode_public_key(text: str, name: str) -> str:
    """Return the base64 text if it is exactly one Ed25519 public key."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigError(f"{name}: public key is not valid base64") from exc
    if len(raw) != 32:
        raise ConfigError(f"{name}: public key must be 32 bytes")
    return base64.b64encode(raw).decode("ascii")


def parse_issuer_keys(
    value: str, name: str = "PV_ISSUER_KEYS"
) -> tuple[tuple[str, str], ...]:
    """``key_id=BASE64;key_id=BASE64`` to a tuple of (key_id, base64) pairs."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in _split_list(value, name):
        key_id, sep, public = item.partition("=")
        key_id = key_id.strip()
        if not sep or not key_id or not public.strip():
            raise ConfigError(f"{name}: expected key_id=BASE64, got {item!r}")
        if key_id in seen:
            raise ConfigError(f"{name}: duplicate key_id {key_id!r}")
        seen.add(key_id)
        pairs.append((key_id, decode_public_key(public.strip(), name)))
    return tuple(pairs)


def trust_bundle(
    organisation_id: str,
    issuer_keys: tuple[tuple[str, str], ...],
    *,
    bundle_version: int = DEFAULT_BUNDLE_VERSION,
    pinned_at: str = DEFAULT_PINNED_AT,
) -> dict[str, Any]:
    """Deterministic trust bundle: same inputs, same bytes, same digest.

    Keys are ordered by ``key_id`` so the order in ``PV_ISSUER_KEYS`` does not
    change the digest.
    """
    if not organisation_id:
        raise ConfigError("organisation_id is required")
    if not issuer_keys:
        raise ConfigError("at least one issuer key is required")
    return {
        "spec": TRUST_SPEC,
        "canonicalization": CANONICALIZATION,
        "organisation_id": organisation_id,
        "bundle_version": bundle_version,
        "pinned_at": pinned_at,
        "keys": [
            {
                "key_id": key_id,
                "principal": f"execution-runtime@{organisation_id}",
                "algorithm": "ed25519",
                "public_key": public,
                "usages": [SIGNER_USAGE],
            }
            for key_id, public in sorted(issuer_keys)
        ],
    }


def load_trust_bundle_file(
    path: Path,
    *,
    organisation_id: str = "",
    issuer_keys: tuple[tuple[str, str], ...] = (),
    name: str = "PV_TRUST_BUNDLE_FILE",
) -> dict[str, Any]:
    """Load a pinned trust bundle and refuse anything that is not one.

    The bundle must validate as ``pv-trust-bundle`` and carry at least one
    ``execution_authorization_signer`` key. If the issuer organisation or
    issuer keys are also configured, they must agree with the file: a bundle
    that names another organisation, or that lacks a configured issuer key
    with signer usage, is a configuration error, not a silent override.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{name}: cannot read {path}: {exc.strerror}") from exc
    try:
        bundle = json.loads(raw)
    except ValueError as exc:
        raise ConfigError(f"{name}: {path} is not valid JSON") from exc
    try:
        keys = validate_trust_bundle(bundle)
    except AuthorityFormatError as exc:
        raise ConfigError(f"{name}: {exc}") from exc
    if not any(SIGNER_USAGE in key["usages"] for key in keys.values()):
        raise ConfigError(f"{name}: bundle has no {SIGNER_USAGE} key")
    if organisation_id and bundle["organisation_id"] != organisation_id:
        raise ConfigError(
            f"{name}: bundle organisation {bundle['organisation_id']!r} differs "
            f"from PV_ISSUER_ORGANISATION {organisation_id!r}"
        )
    for key_id, public in issuer_keys:
        key = keys.get(key_id)
        if key is None or key["public_key"] != public:
            raise ConfigError(
                f"{name}: PV_ISSUER_KEYS names {key_id!r} but the bundle does "
                "not carry that key"
            )
        if SIGNER_USAGE not in key["usages"]:
            raise ConfigError(f"{name}: {key_id!r} lacks {SIGNER_USAGE} in the bundle")
    return bundle


def _key_ref(value: str) -> Path | str:
    return value if is_kms_ref(value) else Path(value)


def load_receipt_signer(
    ref: Path | str, name: str = "PV_RECEIPT_KEY_FILE"
) -> SigningKey | Ed25519Signer:
    """The receiver's receipt key: a local seed file, or a KMS key that the
    receiver operator controls (agent_dna.key_custody)."""
    if isinstance(ref, str) and is_kms_ref(ref):
        try:
            return kms_signer(ref)
        except SignerError as exc:
            raise ConfigError(f"{name}: {exc}") from exc
    return load_signing_key(Path(ref), name)


def load_signing_key(path: Path, name: str = "PV_RECEIPT_KEY_FILE") -> SigningKey:
    """Read a base64 Ed25519 seed from a file that only its owner can read."""
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise ConfigError(f"{name}: cannot read {path}: {exc.strerror}") from exc
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(
            f"{name}: {path} is readable by group or others; "
            "chmod 600 it (keygen.py writes it that way)"
        )
    try:
        text = path.read_text(encoding="ascii").strip()
    except PermissionError as exc:
        raise ConfigError(
            f"{name}: the gate user (uid {os.getuid()}) cannot read {path}. "
            "Inside the kit image the entrypoint copies the key for the gate "
            "user; outside it, make the file readable by the gate user only "
            "(mode 0400 or 0600)."
        ) from exc
    try:
        seed = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigError(f"{name}: key file is not valid base64") from exc
    if len(seed) != 32:
        raise ConfigError(f"{name}: key file must hold a 32-byte seed")
    return SigningKey(seed)


@dataclass(frozen=True)
class DataSettings:
    """ADR 0080: a gate that hands out personal data."""

    rules: DataRules
    file: Path
    person_key_file: Path
    guard_url: str | None = None
    guard_key_file: Path | None = None
    guard_ca_file: Path | None = None


@dataclass(frozen=True)
class GateSettings:
    receiver_id: str
    destinations: tuple[str, ...]
    organisation_id: str
    issuer_keys: tuple[tuple[str, str], ...]
    receipt_key_file: Path | str  # a seed file, or an awskms:/gcpkms: reference
    receipt_key_id: str
    upstream: str
    ledger_path: Path
    allow_http_upstream: bool = False
    unprotected_operations: tuple[str, ...] = ()
    bundle_version: int = DEFAULT_BUNDLE_VERSION
    pinned_at: str = DEFAULT_PINNED_AT
    max_body_bytes: int = 1_048_576
    trust_bundle_file: Path | None = None
    # mTLS (ADR 0022): served by network/receiver_kit/serve.py when set.
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None
    tls_client_ca_file: Path | None = None
    require_presenter: bool = False
    allow_plaintext: bool = False
    # Signed revocation list (pv-revocation-list/0.1) from the PrivateVault
    # API's GET /v1/revocations; None only with PV_RECEIVER_ALLOW_NO_REVOCATION.
    revocation_url: str | None = None
    revocation_api_key_file: Path | None = None
    revocation_ca_file: Path | None = None
    revocation_refresh_seconds: int = 10
    # ADR 0030
    transaction_keys: tuple[tuple[str, str], ...] = ()
    idempotency_header: str | None = None
    # ADR 0082
    bill_operations: tuple[str, ...] = ()
    # ADR 0084: the operations whose answer is not the end of it.
    ends_later: tuple[str, ...] = ()
    ledger_restored_at: datetime | None = None
    # ADR 0085: the operations file and the file of the roles.
    statement_files: tuple[Path, Path] | None = None
    # ADR 0040: True only with PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1.
    allow_no_transaction_key: bool = False
    # Tolerated clock difference with the permit issuer, applied to both
    # ends of a permit's window (0..30 s; ADR 0044). 0 unless set.
    clock_skew_seconds: int = 0
    # ADR 0055: refuse to start unless the gate's TLS negotiates ML-KEM.
    require_pq_tls: bool = False
    # ADR 0080: set with PV_DATA_FILE; ``upstream`` is empty then.
    data: DataSettings | None = None
    # ADR 0087: set with PV_GUESTS_FILE; then there is no single issuer organisation.
    guests: Guests | None = None

    @property
    def mtls(self) -> bool:
        return self.tls_cert_file is not None

    @property
    def trust_bundle(self) -> dict[str, Any]:
        if self.trust_bundle_file is not None:
            return load_trust_bundle_file(
                self.trust_bundle_file,
                organisation_id=self.organisation_id,
                issuer_keys=self.issuer_keys,
            )
        return trust_bundle(
            self.organisation_id,
            self.issuer_keys,
            bundle_version=self.bundle_version,
            pinned_at=self.pinned_at,
        )

    @property
    def trust_bundle_source(self) -> str:
        if self.trust_bundle_file is not None:
            return f"pinned file {self.trust_bundle_file}"
        return "derived from PV_ISSUER_ORGANISATION and PV_ISSUER_KEYS"

    @property
    def trust_bundle_digest(self) -> str:
        return sha256_digest(self.trust_bundle)


def _flag(env: Mapping[str, str], name: str) -> bool:
    value = env.get(name, "0").strip().lower()
    if value in {"0", "", "false", "no"}:
        return False
    if value in {"1", "true", "yes"}:
        return True
    raise ConfigError(f"{name} must be 0 or 1")


def _int(
    env: Mapping[str, str],
    name: str,
    default: int,
    minimum: int,
    maximum: int | None = None,
) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be <= {maximum}")
    return value


_TLS_VARS = ("PV_RECEIVER_TLS_CERT", "PV_RECEIVER_TLS_KEY", "PV_RECEIVER_CLIENT_CA")


def _tls_settings(env: Mapping[str, str]) -> dict[str, Any]:
    """mTLS is all three files or none, and none needs an explicit
    PV_RECEIVER_ALLOW_PLAINTEXT=1. With mTLS a presenter is required unless
    PV_RECEIVER_REQUIRE_PRESENTER=0; presenters need mTLS."""
    values = {name: env.get(name, "").strip() for name in _TLS_VARS}
    given = [name for name, value in values.items() if value]
    if given and len(given) != len(_TLS_VARS):
        missing = sorted(set(_TLS_VARS) - set(given))
        raise ConfigError(
            f"mTLS needs all of {', '.join(_TLS_VARS)}; missing {missing}"
        )
    allow_plaintext = _flag(env, "PV_RECEIVER_ALLOW_PLAINTEXT")
    if not given and not allow_plaintext:
        raise ConfigError(
            "the gate serves mutual TLS only: set PV_RECEIVER_TLS_CERT, "
            "PV_RECEIVER_TLS_KEY and PV_RECEIVER_CLIENT_CA, or "
            "PV_RECEIVER_ALLOW_PLAINTEXT=1 for a local demo (presenters cannot "
            "be authenticated without client certificates)"
        )
    if given and allow_plaintext:
        raise ConfigError(
            "PV_RECEIVER_ALLOW_PLAINTEXT=1 contradicts the TLS settings; set one"
        )
    explicit = env.get("PV_RECEIVER_REQUIRE_PRESENTER", "").strip()
    require_presenter = (
        _flag(env, "PV_RECEIVER_REQUIRE_PRESENTER") if explicit else bool(given)
    )
    if require_presenter and not given:
        raise ConfigError(
            "PV_RECEIVER_REQUIRE_PRESENTER=1 needs mTLS (PV_RECEIVER_TLS_CERT, "
            "PV_RECEIVER_TLS_KEY, PV_RECEIVER_CLIENT_CA): without a client "
            "certificate no presenter can be authenticated"
        )
    for name in given:
        if not Path(values[name]).is_file():
            raise ConfigError(f"{name}: {values[name]} is not a readable file")
    return {
        "tls_cert_file": Path(values["PV_RECEIVER_TLS_CERT"]) if given else None,
        "tls_key_file": Path(values["PV_RECEIVER_TLS_KEY"]) if given else None,
        "tls_client_ca_file": Path(values["PV_RECEIVER_CLIENT_CA"]) if given else None,
        "require_presenter": require_presenter,
        "allow_plaintext": allow_plaintext,
    }


def _revocation_settings(env: Mapping[str, str]) -> dict[str, Any]:
    """Where the signed revocation list comes from. Required unless
    PV_RECEIVER_ALLOW_NO_REVOCATION=1: without it a revoked permit is
    admitted until it expires."""
    url = env.get("PV_REVOCATION_URL", "").strip()
    allow_none = _flag(env, "PV_RECEIVER_ALLOW_NO_REVOCATION")
    if not url:
        if not allow_none:
            raise ConfigError(
                "PV_REVOCATION_URL is required (the PrivateVault API's "
                "GET /v1/revocations, with PV_REVOCATION_API_KEY_FILE): without "
                "it a revoked permit is admitted until it expires. Set "
                "PV_RECEIVER_ALLOW_NO_REVOCATION=1 only for a local demo"
            )
        return {}
    if allow_none:
        raise ConfigError(
            "PV_RECEIVER_ALLOW_NO_REVOCATION=1 contradicts PV_REVOCATION_URL; set one"
        )
    _check_list_url(env, url, "PV_REVOCATION_URL")
    key_file = _require(env, "PV_REVOCATION_API_KEY_FILE")
    if not Path(key_file).is_file():
        raise ConfigError(f"PV_REVOCATION_API_KEY_FILE: {key_file} is not a file")
    ca_file = env.get("PV_REVOCATION_CA_FILE", "").strip()
    if ca_file and not Path(ca_file).is_file():
        raise ConfigError(f"PV_REVOCATION_CA_FILE: {ca_file} is not a file")
    return {
        "revocation_url": url,
        "revocation_api_key_file": Path(key_file),
        "revocation_ca_file": Path(ca_file) if ca_file else None,
        "revocation_refresh_seconds": _refresh_seconds(env),
    }


def _check_list_url(env: Mapping[str, str], url: str, name: str) -> None:
    scheme = url.split("://", 1)[0].lower() if "://" in url else ""
    if scheme not in {"https", "http"}:
        raise ConfigError(f"{name} must be an https:// URL")
    if scheme == "http" and not _flag(env, "PV_ALLOW_HTTP_REVOCATION"):
        raise ConfigError(
            f"{name} is http://: the API key would travel in clear. "
            "Use https, or PV_ALLOW_HTTP_REVOCATION=1 inside one host"
        )


def _refresh_seconds(env: Mapping[str, str]) -> int:
    return _int(env, "PV_REVOCATION_REFRESH_SECONDS", 10, 1, 300)


def _guest_settings(env: Mapping[str, str]) -> Guests | None:
    if not env.get(GUESTS_ENV, "").strip():
        return None
    for_one = [name for name in ONE_COMPANY_VARS if env.get(name, "").strip()]
    if for_one:
        raise ConfigError(
            f"{GUESTS_ENV} says for each company what counts, and is not for payments; "
            f"unset {', '.join(for_one)}"
        )
    path = _file_of(env, GUESTS_ENV)
    try:
        guests = load_guests(path)
    except GuestsFileError as exc:
        raise ConfigError(f"{GUESTS_ENV}: {exc}") from exc
    for guest in guests.companies.values():
        if guest.stop_list is not None:
            where = f"{GUESTS_ENV}: revocations.url of {guest.company}"
            _check_list_url(env, guest.stop_list.url, where)
        elif not _flag(env, "PV_RECEIVER_ALLOW_NO_REVOCATION"):
            raise ConfigError(
                f"{GUESTS_ENV}: {guest.company} has no revocations. Without them what "
                "it has stopped gets in here until it expires. Set "
                "PV_RECEIVER_ALLOW_NO_REVOCATION=1 only for a local demo"
            )
    return guests


def _operations(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    raw = env.get(name, "").strip()
    return _split_list(raw, name) if raw else ()


def _statement_files(env: Mapping[str, str]) -> tuple[Path, Path] | None:
    """On with the file of the roles. The operations file alone may be there for a server that
    shares this environment."""
    if not env.get(STATEMENTS_ENV, "").strip():
        return None
    return _file_of(env, OPERATIONS_ENV), _file_of(env, STATEMENTS_ENV)


def _ledger_restored_at(env: Mapping[str, str]) -> datetime | None:
    raw = env.get("PV_RECEIVER_LEDGER_RESTORED_AT", "").strip()
    if not raw:
        return None
    try:
        return _parse_timestamp(raw, "PV_RECEIVER_LEDGER_RESTORED_AT")
    except AuthorityFormatError as exc:
        raise ConfigError(f"{exc}: write it like 2026-12-30T10:00:00Z") from exc


def _transaction_keys(env: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    """The business key per write operation (ADR 0030). Required unless
    PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1 (ADR 0040): permits are single-use,
    but two decisions for one refund are two permits, and without a key the
    gate admits both. The bill of a permit (ADR 0082) is a key as well."""
    raw = env.get("PV_RECEIVER_TRANSACTION_KEYS", "").strip()
    allow_none = _flag(env, "PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY")
    if raw and allow_none:
        raise ConfigError(
            "PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1 contradicts "
            "PV_RECEIVER_TRANSACTION_KEYS; set one"
        )
    if not raw:
        if not allow_none and not _operations(env, "PV_RECEIVER_BILL_OPERATIONS"):
            raise ConfigError(
                "PV_RECEIVER_TRANSACTION_KEYS is required: a JSON object from each "
                "write operation to the body field naming the transaction, e.g. "
                '{"POST /v1/refunds": "refund_id"}. Without it a second decision '
                "for the same transaction is admitted and paid again. Set "
                "PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY=1 only for a local demo or "
                "an upstream that deduplicates itself"
            )
        return ()
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise ConfigError(f"PV_RECEIVER_TRANSACTION_KEYS is not JSON: {exc}") from None
    if (
        not isinstance(value, dict)
        or not value
        or not all(
            isinstance(k, str) and isinstance(v, str) and k and v
            for k, v in value.items()
        )
    ):
        raise ConfigError(
            'PV_RECEIVER_TRANSACTION_KEYS must map "METHOD PATH" to a body field, '
            'e.g. {"POST /api/v1/transfers": "invoice_id"}'
        )
    return tuple(sorted(value.items()))


def _clock_skew(env: Mapping[str, str]) -> int:
    """PV_RECEIVER_CLOCK_SKEW_SECONDS: whole seconds, 0..30 (ADR 0044)."""
    raw = env.get("PV_RECEIVER_CLOCK_SKEW_SECONDS", "").strip()
    if not raw:
        return 0
    if not raw.isdigit() or not 0 <= int(raw) <= 30:
        raise ConfigError(
            "PV_RECEIVER_CLOCK_SKEW_SECONDS must be a whole number of seconds, 0..30"
        )
    return int(raw)


def _ledger_path(env: Mapping[str, str]) -> Path:
    raw = _require(env, "PV_LEDGER_PATH")
    if "://" in raw:
        # Path() would fold the URL into a local file name and the gate would
        # run on a private SQLite ledger while the operator believed it shared.
        # The value is not echoed: a database URL usually carries a password.
        raise ConfigError(
            "PV_LEDGER_PATH is a file path; it looks like a database URL, which "
            "would be read as a local file name rather than a shared ledger"
        )
    return Path(raw)


def _file_of(env: Mapping[str, str], name: str) -> Path:
    path = Path(_require(env, name))
    if not path.is_file():
        raise ConfigError(f"{name}: {path} is not a file")
    return path


def _data_settings(env: Mapping[str, str]) -> DataSettings | None:
    if not env.get("PV_DATA_FILE", "").strip():
        return None
    passing = [name for name in PASSING_VARS if env.get(name, "").strip()]
    if passing:
        raise ConfigError(
            f"PV_DATA_FILE hands out data and passes no request on; unset "
            f"{', '.join(passing)}"
        )
    path = _file_of(env, "PV_DATA_FILE")
    try:
        rules = load_data_rules(path)
    except DataFileError as exc:
        raise ConfigError(f"PV_DATA_FILE: {exc}") from exc
    key_file = _file_of(env, "PV_DATA_PERSON_KEY_FILE")
    url = env.get("PV_DATA_GUARD_URL", "").strip()
    if not url:
        return DataSettings(rules, path, key_file)
    parts = urlsplit(url)
    nearby = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme not in (("https", "http") if nearby else ("https",)):
        raise ConfigError("PV_DATA_GUARD_URL is https:// (http only to this computer)")
    ca_file = env.get("PV_DATA_GUARD_CA_FILE", "").strip()
    return DataSettings(
        rules,
        path,
        key_file,
        guard_url=url,
        guard_key_file=_file_of(env, "PV_DATA_GUARD_KEY_FILE"),
        guard_ca_file=_file_of(env, "PV_DATA_GUARD_CA_FILE") if ca_file else None,
    )


def settings_from_env(env: Mapping[str, str] | None = None) -> GateSettings:
    source = os.environ if env is None else env
    bundle_file = source.get("PV_TRUST_BUNDLE_FILE", "").strip()
    data = _data_settings(source)
    guests = _guest_settings(source)
    for name in REQUIRED_VARS:
        if (bundle_file or guests) and name in DERIVED_BUNDLE_VARS:
            continue
        if data and name in PASSING_VARS:
            continue
        _require(source, name)
    organisation_id = source.get("PV_ISSUER_ORGANISATION", "").strip()
    issuer_raw = source.get("PV_ISSUER_KEYS", "").strip()
    issuer_keys = parse_issuer_keys(issuer_raw) if issuer_raw else ()
    settings = GateSettings(
        receiver_id=_require(source, "PV_RECEIVER_ID"),
        destinations=_split_list(
            _require(source, "PV_RECEIVER_DESTINATIONS"), "PV_RECEIVER_DESTINATIONS"
        ),
        organisation_id=organisation_id,
        issuer_keys=issuer_keys,
        trust_bundle_file=Path(bundle_file) if bundle_file else None,
        receipt_key_file=_key_ref(_require(source, "PV_RECEIPT_KEY_FILE")),
        receipt_key_id=_require(source, "PV_RECEIPT_KEY_ID"),
        upstream="" if data else _require(source, "PV_UPSTREAM"),
        data=data,
        ledger_path=_ledger_path(source),
        allow_http_upstream=_flag(source, "PV_ALLOW_HTTP_UPSTREAM"),
        unprotected_operations=tuple(
            part.strip()
            for part in source.get("PV_UNPROTECTED_OPERATIONS", "").split(";")
            if part.strip()
        ),
        bundle_version=_int(
            source, "PV_TRUST_BUNDLE_VERSION", DEFAULT_BUNDLE_VERSION, 1
        ),
        pinned_at=source.get("PV_TRUST_BUNDLE_PINNED_AT", "").strip()
        or DEFAULT_PINNED_AT,
        max_body_bytes=_int(source, "PV_MAX_BODY_BYTES", 1_048_576, 0),
        transaction_keys=() if data or guests else _transaction_keys(source),
        bill_operations=()
        if data
        else _operations(source, "PV_RECEIVER_BILL_OPERATIONS"),
        ends_later=() if data else _operations(source, "PV_RECEIVER_ENDS_LATER"),
        ledger_restored_at=_ledger_restored_at(source),
        statement_files=None if data else _statement_files(source),
        idempotency_header=source.get("PV_RECEIVER_IDEMPOTENCY_HEADER", "").strip()
        or None,
        allow_no_transaction_key=_flag(source, "PV_RECEIVER_ALLOW_NO_TRANSACTION_KEY"),
        clock_skew_seconds=_clock_skew(source),
        require_pq_tls=_flag(source, pq_tls.REQUIRE_ENV),
        guests=guests,
        **_tls_settings(source),
        **(
            {"revocation_refresh_seconds": _refresh_seconds(source)}
            if guests
            else _revocation_settings(source)
        ),
    )
    # Fail at configuration time, not at the first request: a pinned bundle
    # file that cannot be loaded or disagrees with the issuer values refuses
    # to start the gate.
    if guests is None:
        _ = settings.trust_bundle
    _check_post_quantum_tls(settings)
    return settings


def _check_post_quantum_tls(settings: GateSettings) -> None:
    """ADR 0055: with PV_REQUIRE_PQ_TLS=1 the gate starts only if it serves
    TLS and a handshake inside this process negotiates an ML-KEM group."""
    if not settings.require_pq_tls:
        return
    if not settings.mtls:
        raise ConfigError(
            f"{pq_tls.REQUIRE_ENV}=1 needs TLS, and the gate serves plain HTTP "
            "(PV_RECEIVER_ALLOW_PLAINTEXT=1)"
        )
    reason = pq_tls.problem(pq_tls.self_test())
    if reason:
        raise ConfigError(f"{pq_tls.REQUIRE_ENV}=1, but {reason}")


def key_exchange_line(settings: GateSettings) -> str:
    """What the gate's TLS negotiates, for the startup summary."""
    if not settings.mtls:
        return "none: PLAINTEXT"
    report = pq_tls.self_test()
    reason = pq_tls.problem(report)
    if reason is None:
        line = f"{pq_tls.describe_group(report)} in a self-test handshake"
    elif not report.ml_kem_offered:
        line = f"classical only: {report.openssl} offers no ML-KEM group"
    else:
        line = f"NOT post-quantum: {reason}"
    return line + ("; required" if settings.require_pq_tls else "") + " (ADR 0055)"


def gate_statements(settings: GateSettings) -> GateStatements | None:
    if settings.statement_files is None:
        return None
    operations, roles_file = settings.statement_files
    try:
        registry = load_operation_registry(operations)
        roles = the_roles({STATEMENTS_ENV: str(roles_file)}, registry)
        return GateStatements(
            registry,
            roles or {},
            receiver_id=settings.receiver_id,
            organisation_id=settings.trust_bundle["organisation_id"],
        )
    except OperationRegistryError as exc:
        raise ConfigError(f"{OPERATIONS_ENV}: {exc}") from exc
    except (BillConfigError, ValueError) as exc:
        raise ConfigError(str(exc)) from exc


def build_gate(settings: GateSettings) -> ReceiverGate:
    """Build the gate. ``ReceiverGate`` itself refuses a receipt key that is
    also an issuer key, an unprotected write route, or a bundle without a
    signer key; those errors propagate unchanged."""
    signing_key = load_receipt_signer(settings.receipt_key_file)
    guests = settings.guests
    ledger = ReceiverLedger(settings.ledger_path, several_companies=guests is not None)
    return ReceiverGate(
        receiver_id=settings.receiver_id,
        destinations=frozenset(settings.destinations),
        trust_bundle=settings.trust_bundle if guests is None else None,
        guests=guests,
        ledger=ledger,
        receipt_signing_key=signing_key,
        receipt_key_id=settings.receipt_key_id,
        unprotected_operations=frozenset(settings.unprotected_operations),
        max_body_bytes=settings.max_body_bytes,
        require_presenter=settings.require_presenter,
        transaction_keys=dict(settings.transaction_keys),
        bill_operations=frozenset(settings.bill_operations),
        ends_later=frozenset(settings.ends_later),
        ledger_restored_at=settings.ledger_restored_at,
        statements=gate_statements(settings),
        clock_skew=timedelta(seconds=settings.clock_skew_seconds),
        # Fail closed: with a list source configured, nothing is admitted
        # until a fresh signed list is installed (network/receiver_kit/
        # revocations.py keeps it fresh).
        revocations=(
            RevocationListCache(settings.trust_bundle)
            if settings.revocation_url is not None
            else None
        ),
    )


def build_data_gate(settings: GateSettings, gate: ReceiverGate) -> DataGateApp:
    data = settings.data
    assert data is not None
    try:
        people = load_people(data.person_key_file)
    except PersonKeyError as exc:
        raise ConfigError(f"PV_DATA_PERSON_KEY_FILE: {exc}") from exc
    holds = None
    if data.guard_url is not None:
        assert data.guard_key_file is not None
        holds = TextHold(data.guard_url, data.guard_key_file, data.guard_ca_file)
        problem = holds.problem()
        if problem is not None and data.rules.text_is_held:
            # Not a refusal: the two may start at the same moment. Until it is true,
            # nothing goes to an agent of ours.
            print(f"data gate: {problem}", file=sys.stderr, flush=True)
        holds.start()
    ledger = DataLedger(
        settings.ledger_path,
        public_key=gate.receipt_public_key,
        signing_key=gate.receipt_signing_key,
        tally=tally_for(data.rules),
    )
    try:
        handing_out = DataGate(
            gate, data.rules, ledger, people, Records(data.rules), holds
        )
    except DataFileError as exc:
        raise ConfigError(f"PV_DATA_FILE: {exc}") from exc
    return DataGateApp(handing_out)


def build_app(
    settings: GateSettings, gate: ReceiverGate | None = None
) -> ReceiverGateProxy | DataGateApp:
    gate = gate or build_gate(settings)
    if settings.data is not None:
        return build_data_gate(settings, gate)
    return ReceiverGateProxy(
        gate,
        settings.upstream,
        allow_http_upstream=settings.allow_http_upstream,
        idempotency_header=settings.idempotency_header,
    )


def describe_data(data: DataSettings) -> list[str]:
    lines = [
        f"  data file            {data.file}, every answer after "
        f"{data.rules.answer_after:g}s",
        "  agents' words        "
        + (
            f"held by {data.guard_url} after they have read data"
            if data.guard_url
            else "not held: our agents may read nothing that would ask for it"
        ),
    ]
    for receiver in data.rules.receivers.values():
        for kind, share in receiver.may_have.items():
            lines.append(
                f"  {receiver.name:<20} may have of a {kind}: "
                f"{', '.join(sorted(share.fields))}; {share.most_fields} of them, "
                f"{share.most_people_a_day} people a day, "
                f"{share.most_people_a_year} a year"
            )
    return lines


def describe_issuer(settings: GateSettings) -> list[str]:
    return [
        f"  issuer organisation  {settings.trust_bundle['organisation_id']}",
        f"  issuer key ids       {', '.join(k for k, _ in settings.issuer_keys) or '(from bundle)'}",
        f"  trust bundle         {settings.trust_bundle_source}",
        f"  trust bundle digest  {settings.trust_bundle_digest}",
    ]


def describe(settings: GateSettings, gate: ReceiverGate) -> str:
    """Startup summary. Contains public material only."""
    guests = settings.guests
    lines = [
        "receiver gate",
        f"  receiver_id          {settings.receiver_id}",
        f"  destinations         {'; '.join(settings.destinations)}",
        *(
            [f"  {line}" for line in guests.summary()]
            if guests
            else describe_issuer(settings)
        ),
        f"  receipt key id       {settings.receipt_key_id}",
        f"  receipt public key   {gate.receipt_public_key}",
        f"  ledger               {settings.ledger_path}",
        *(
            describe_data(settings.data)
            if settings.data
            else [
                f"  upstream             {settings.upstream}",
                "  unprotected          "
                f"{'; '.join(settings.unprotected_operations) or '(none)'}",
            ]
        ),
        "  client TLS           "
        + (
            f"required, CA {settings.tls_client_ca_file}"
            if settings.mtls
            else "off: PLAINTEXT, local demo only (presenters cannot be authenticated)"
        ),
        f"  key exchange         {key_exchange_line(settings)}",
        f"  presenter            {'required' if settings.require_presenter else 'checked when a permit binds one'}",
        "  revocation list      "
        + (
            f"one of each company, refreshed every {settings.revocation_refresh_seconds}s; "
            "refuses its permits while stale"
            if guests
            else f"{settings.revocation_url}, refreshed every "
            f"{settings.revocation_refresh_seconds}s; refuses all permits while stale"
            if settings.revocation_url
            else "off (revoked permits are admitted until they expire)"
        ),
        *(
            []
            if settings.data or guests
            else [
                transaction_keys_line(settings),
                bills_line(settings),
                ends_later_line(settings),
                statements_line(gate),
            ]
        ),
        "  clock skew           "
        + (
            f"{settings.clock_skew_seconds}s tolerated at each end of a permit's window"
            if settings.clock_skew_seconds
            else "0s: a receiver clock behind the issuer's refuses fresh permits "
            "(PV_RECEIVER_CLOCK_SKEW_SECONDS)"
        ),
        "  ledger scope         this host only (SQLite): run one receiver host",
    ]
    return "\n".join(lines)


def bills_line(settings: GateSettings) -> str:
    return "  bills                " + (
        f"{'; '.join(settings.bill_operations)}; each bill once, over all operations"
        if settings.bill_operations
        else "not checked (PV_RECEIVER_BILL_OPERATIONS)"
    )


def statements_line(gate: ReceiverGate) -> str:
    """Who has to sign for what, and what takes from the same things without that."""
    if gate.statements is None:
        return (
            "  statements           taken from the permit, if it waits for any "
            f"({STATEMENTS_ENV})"
        )
    waiting = gate.statements.waiting
    lines = [f"{op} waits for {' and '.join(waiting[op])}" for op in sorted(waiting)]
    lines += [f"{op} does not" for op in sorted(gate.statements.counted - set(waiting))]
    return f"  statements           {'; '.join(lines)}"


def ends_later_line(settings: GateSettings) -> str:
    return "  ends later           " + (
        f"{'; '.join(settings.ends_later)}; held until an operator says how it ended"
        if settings.ends_later
        else "none: a 2xx finishes and a 4xx frees (PV_RECEIVER_ENDS_LATER)"
    )


def transaction_keys_line(settings: GateSettings) -> str:
    return "  transaction keys     " + (
        "; ".join(f"{op} -> {field}" for op, field in settings.transaction_keys)
        + (
            f" (sent upstream as {settings.idempotency_header})"
            if settings.idempotency_header
            else ""
        )
        if settings.transaction_keys
        else "none, and bills take their place"
        if settings.bill_operations
        else "off: LOCAL DEMO ONLY (a new permit for the same transaction "
        "is admitted and paid again)"
    )
