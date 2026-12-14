"""What a decoy value is, and how a value in an action is matched to one.

Each decoy is a value the bank owns: a phone number from a range it holds, an
email address on its domain, a UPI ID through its own payment provider, an
account number from a reserved series, a record ID, or a payout key. It is
stored only as a keyed hash of its normalized form, so the registry does not
say which values are fake to someone without the key.

Normalization is per family, so an agent that reformats a value still hits:

    phone    digits only; +91, 91 or a leading 0 before ten digits dropped
             ("+91 98990-10017", "098990 10017" and "9899010017" match)
    account  digits only, leading zeros dropped ("0050 9912 3456" matches
             "509912345")
    handle   emails and UPI IDs: lower case, "mailto:" and a "+tag" in the
             local part dropped
    token    record IDs and keys: letters and digits only, upper case
             ("ld-2026-7q4k" matches "LD20267Q4K")

``candidates`` pulls every phone-, account-, handle- and token-shaped piece
out of a string, so a value quoted inside a sentence, or one field of a
record, still matches. Names are never matched: a real person can share one.

The key. ``PV_DECOY_KEY`` names an Ed25519 key the way the signing keys are
named (a 64-hex seed, a seed file, ``custody:<name>``, ``awskms:``,
``gcpkms:``). The hashing key is derived from that key's deterministic
signature over a fixed label, so it never leaves the process in a form that
would let someone test values offline, and a KMS-held key is called once, at
start-up. A registry records which key minted it; the runtime refuses a
registry minted under another key, because every decoy in it would silently
stop matching. Do not rotate the decoy key: mint a new registry.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from agent_dna.key_custody import (
    Ed25519Signer,
    signer_from_hex_seed,
    signer_from_seed_file,
)

DECOY_SPEC = "pv-decoys/0.1"
KEY_ENV = "PV_DECOY_KEY"

# kind -> normalization family
KIND_FAMILY: Mapping[str, str] = {
    "phone": "phone",
    "account": "account",
    "email": "handle",
    "upi": "handle",
    "id": "token",
    "key": "token",
}
KINDS = frozenset(KIND_FAMILY)
FAMILIES = frozenset(KIND_FAMILY.values())

MIN_TOKEN = 8  # a shorter token is too likely to be something real
_LABEL = b"pv-decoys/0.1 hashing key"
_DOMAIN = b"pv-decoys/0.1\x00"

_HANDLE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9][A-Za-z0-9.\-]*")
_NUMBER = re.compile(r"\+?\d[\d \t().\-]{5,}\d")
_GROUP = re.compile(r"\d+")
_TOKEN = re.compile(rf"[A-Za-z0-9][A-Za-z0-9_\-]{{{MIN_TOKEN - 1},}}")
MAX_NUMBER = 20  # digits; no phone or account number is longer


def _phone(digits: str) -> str | None:
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits if len(digits) >= 7 else None


def normalize(kind: str, value: Any) -> str | None:
    """The form a value of this kind is hashed in, or None if it has none."""
    family = KIND_FAMILY.get(kind)
    if family is None:
        raise ValueError(f"unknown decoy kind {kind!r}")
    return _normalized(family, str(value))


def _normalized(family: str, text: str) -> str | None:
    if family == "phone":
        return _phone(re.sub(r"\D", "", text))
    if family == "account":
        digits = re.sub(r"\D", "", text).lstrip("0")
        return digits if len(digits) >= 6 else None
    if family == "handle":
        handle = text.strip().strip("<>\"'").lower()
        if handle.startswith("mailto:"):
            handle = handle[len("mailto:") :]
        local, at, domain = handle.rpartition("@")
        domain = domain.rstrip(".")
        local = local.split("+", 1)[0]
        if not at or not local or not domain:
            return None
        return f"{local}@{domain}"
    token = re.sub(r"[^0-9A-Za-z]", "", text).upper()
    return token if len(token) >= MIN_TOKEN else None


def _stretches(run: str) -> Iterator[str]:
    """ "pay 500 to 98990 10017" is one run of digits and separators: yield the
    digits of every stretch of up to six adjacent groups, not only the whole."""
    groups = _GROUP.findall(run)
    for start in range(len(groups)):
        joined = ""
        for group in groups[start : start + 6]:
            joined += group
            if len(joined) > MAX_NUMBER:
                break
            if len(joined) >= 7:
                yield joined


def candidates(
    text: str, wanted: Mapping[str, frozenset[int]] | None = None
) -> set[tuple[str, str]]:
    """Every (family, normalized form) a string could be hiding.

    ``wanted`` keeps only forms whose family and length some decoy has, so a
    large body of numbers costs string work, not a hash per fragment.
    """
    found: set[tuple[str, str]] = set()

    def add(family: str, raw: str) -> None:
        if wanted is not None and family not in wanted:
            return
        form = _normalized(family, raw)
        if form is None:
            return
        if wanted is None or len(form) in wanted[family]:
            found.add((family, form))

    for match in _HANDLE.finditer(text):
        add("handle", match.group())
    for match in _NUMBER.finditer(text):
        for joined in _stretches(match.group()):
            add("phone", joined)
            add("account", joined)
    for match in _TOKEN.finditer(text):
        add("token", match.group())
    return found


def strings_in(value: Any, *, depth: int = 0) -> Iterator[str]:
    """Every string and number inside a JSON value, keys included."""
    if depth > 32:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, bool) or value is None:
        return
    elif isinstance(value, (int, float)):
        yield str(value)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from strings_in(item, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings_in(item, depth=depth + 1)


def candidates_in(
    values: Iterable[Any], wanted: Mapping[str, frozenset[int]] | None = None
) -> set[tuple[str, str]]:
    """Candidates from every string in these JSON values. Nothing is skipped:
    a value past some limit would be a place to hide one."""
    found: set[tuple[str, str]] = set()
    seen: set[str] = set()
    for value in values:
        for text in strings_in(value):
            if text not in seen:
                seen.add(text)
                found |= candidates(text, wanted)
    return found


@dataclass(frozen=True)
class DecoyKey:
    """The keyed hash every decoy is stored under."""

    key_id: str
    _secret: bytes

    @classmethod
    def from_signer(cls, signer: Ed25519Signer) -> DecoyKey:
        signature = signer.sign(_LABEL)
        secret = hashlib.sha256(_DOMAIN + signature).digest()
        key_id = "sha256:" + hashlib.sha256(bytes(signer.public_key)).hexdigest()
        return cls(key_id, secret)

    @classmethod
    def from_ref(cls, ref: str) -> DecoyKey:
        """A key setting: 64-hex seed, seed file, custody:, awskms: or gcpkms:."""
        text = ref.strip()
        if not text:
            raise ValueError(f"{KEY_ENV} is empty")
        if text.startswith("custody:"):
            from agent_dna.envelope_custody import ed25519_from_custody_ref

            return cls.from_signer(ed25519_from_custody_ref(text))
        if re.fullmatch(r"[0-9a-fA-F]{64}", text):
            return cls.from_signer(signer_from_hex_seed(text))
        return cls.from_signer(signer_from_seed_file(text))

    def digest(self, family: str, form: str) -> str:
        if family not in FAMILIES:
            raise ValueError(f"unknown decoy family {family!r}")
        message = f"{family}:{form}".encode()
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def digest_value(self, kind: str, value: Any) -> str:
        form = normalize(kind, value)
        if form is None:
            raise ValueError(f"{kind} decoy {str(value)[:4]}... has no usable form")
        return self.digest(KIND_FAMILY[kind], form)

    def __repr__(self) -> str:  # never print the secret
        return f"DecoyKey({self.key_id})"
