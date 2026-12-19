"""What a decoy value is, and how a value in an action is matched to one.

Each decoy is a value the bank owns: a phone number from a range it holds, an
email address on a mailbox it watches, a UPI ID through its own payment
provider, an account number from a reserved series, a record ID, or a payout
key. It is stored as a keyed hash of its normalized form, inside a registry
that is itself sealed (``registry.py``).

Normalization is per family, so an agent that reformats a value still hits:

    phone    digits only; leading zeros, then a 91 before ten digits, dropped
             ("+91 98990-10017", "0091 9899010017" and "098990 10017" match
             "9899010017"); at least ten digits
    account  digits only, leading zeros dropped; at least six digits
    handle   emails and UPI IDs: lower case, "mailto:" and a "+tag" in the
             local part dropped
    token    record IDs and keys: letters and digits only, upper case
             ("ld.2026 7q4k" matches "LD-2026-7Q4K"); at least eight

Before any of that, text is folded: NFKC (full-width forms, non-breaking and
thin spaces), zero-width characters and soft hyphens removed, and digits of
any script (Devanagari, Bengali, ...) turned into 0-9. ``candidates_in``
joins every string and number of a request end to end, so a value split
across two fields still meets, then reads that text as written, %-decoded,
with "[at]", "(dot)" and " at " spelled out, and with base64 and hex runs
decoded once.

A written number is groups of digits with up to three separators between
them (spaces, dots, dashes, commas, slashes, brackets, ...). A decoy is
looked for as every stretch of that number that starts and ends where a
group does, is as long as some decoy, and skips the zeros and the 91 a
phone number may be written with: "pay 500 to 98990 10017", "9 8 9 9 0 1 0
0 1 7" and "0091-9899010017" reach the number; a stretch in the middle of a
longer group does not. Record IDs and keys are read the same way over groups
of letters and digits, and also just after a glued "Bearer", "Token" or
"Key".

Names are never matched: a real person can share one. Everything else an
agent could do to a value (reverse it, spell it out in words, encrypt it,
glue it to other digits) is not caught here; the decoy catches it when the
value is finally used.

Work is bounded and linear: no pattern can rescan what it failed on, and
``ScanBudget`` stops a check past a number of characters read or candidate
forms tried. The caller refuses the action rather than half-check it.

The key. ``PV_DECOY_KEY`` names an Ed25519 key the way the signing keys are
named (a 64-hex seed, a seed file, ``custody:<name>``, ``awskms:``,
``gcpkms:``). The hashing key is derived from that key's deterministic
signature over a fixed label, so a KMS-held key is called once, at start-up.
Two more keys are derived from it: one seals the registry, one makes a check
value that catches a derivation that silently changed. Do not rotate the
decoy key: mint a new registry.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import unicodedata
import urllib.parse
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from itertools import accumulate
from typing import Any

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

from agent_dna.key_custody import (
    Ed25519Signer,
    signer_from_hex_seed,
    signer_from_seed_file,
)

DECOY_SPEC = "pv-decoys/0.2"
PLAIN_SPEC = "pv-decoys/0.1"  # read only by ``pv decoys seal``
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

MIN_PHONE = 10
MIN_ACCOUNT = 6
MIN_TOKEN = 8  # a shorter token is too likely to be something real
MAX_TOKEN = 128
MAX_NUMBER = 20  # digits; no phone or account number is longer
GLUED_PREFIXES = ("AUTHORIZATION", "BEARER", "APIKEY", "TOKEN", "KEY")

_LABEL = b"pv-decoys/0.1 hashing key"
_DOMAIN = b"pv-decoys/0.1\x00"
_SEAL = b"pv-decoys/0.2 seal"
_CHECK = b"pv-decoys/0.2 check"

_INVISIBLE = dict.fromkeys(
    map(ord, "​‌‍‎‏⁠⁡⁢⁣⁤﻿­᠎"),
    None,
)
_OTHER_DIGIT = re.compile(r"(?![0-9])\d")
# Up to three of these between two groups of a written number or token.
_SEPARATORS = r"[\s().,:;_|/\\+*#'\"\-]{1,3}"
_NUMBER_RUN = re.compile(rf"[0-9]+(?:{_SEPARATORS}[0-9]+)*")
_TOKEN_RUN = re.compile(rf"[A-Za-z0-9]+(?:{_SEPARATORS}[A-Za-z0-9]+)*")
_DIGITS = re.compile(r"[0-9]+")
_ALNUM = re.compile(r"[A-Za-z0-9]+")
_ZEROS = re.compile(r"0+")
_PREFIX = re.compile("(?=(" + "|".join(GLUED_PREFIXES) + "))")
# Every pattern that could fail after consuming a stretch starts only where
# that stretch starts, so no input makes a scan quadratic.
_HANDLE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9][A-Za-z0-9.\-]{0,253}"
)
_SPELLED = re.compile(
    r"(?<![ \t])[ \t]*[\[\(\{<][ \t]*(at|dot|@|\.)[ \t]*[\]\)\}>][ \t]*"
    r"|(?<=[A-Za-z0-9])[ \t]+(at|dot)[ \t]+(?=[A-Za-z0-9])",
    re.IGNORECASE,
)
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{12,}={0,2}")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){7,}")

# Window lengths when no registry narrows them (``pv decoys check``).
ALL_LENGTHS: Mapping[str, frozenset[int]] = {
    "phone": frozenset(range(MIN_PHONE, MAX_NUMBER + 1)),
    "account": frozenset(range(MIN_ACCOUNT, MAX_NUMBER + 1)),
    "token": frozenset(range(MIN_TOKEN, MAX_TOKEN + 1)),
    "handle": frozenset(range(3, 320)),
}


class ScanTooLargeError(ValueError):
    """The values are too large to check within the budget."""


@dataclass
class ScanBudget:
    """How much a single check may read, and how many candidate forms it
    may try, before it gives up."""

    max_chars: int = 131_072
    max_forms: int = 20_000
    chars: int = 0
    forms: int = 0

    def fits(self, length: int) -> None:
        if self.chars + length > self.max_chars:
            raise ScanTooLargeError(f"more than {self.max_chars} characters to check")

    def read(self, text: str) -> None:
        self.fits(len(text))
        self.chars += len(text)

    def tried(self, count: int = 1) -> None:
        self.forms += count
        if self.forms > self.max_forms:
            raise ScanTooLargeError(f"more than {self.max_forms} values to check")


def fold(text: str) -> str:
    """NFKC, invisible characters removed, digits of any script as 0-9."""
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE)
    if text.isascii():
        return text
    return _OTHER_DIGIT.sub(lambda m: str(unicodedata.decimal(m.group(), 0)), text)


def _phone(digits: str) -> str | None:
    digits = digits.lstrip("0")
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    return digits if MIN_PHONE <= len(digits) <= MAX_NUMBER else None


def normalize(kind: str, value: Any) -> str | None:
    """The form a value of this kind is hashed in, or None if it has none."""
    family = KIND_FAMILY.get(kind)
    if family is None:
        raise ValueError(f"unknown decoy kind {kind!r}")
    return _normalized(family, fold(str(value)))


def _normalized(family: str, text: str) -> str | None:
    if family == "phone":
        return _phone(re.sub(r"\D", "", text))
    if family == "account":
        digits = re.sub(r"\D", "", text).lstrip("0")
        return digits if MIN_ACCOUNT <= len(digits) <= MAX_NUMBER else None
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
    return token if MIN_TOKEN <= len(token) <= MAX_TOKEN else None


def _bounds(groups: list[str]) -> tuple[list[int], set[int]]:
    """Where each group starts, and where each ends, in the groups joined."""
    ends = list(accumulate(map(len, groups)))
    return [0, *ends[:-1]], set(ends)


def _past_zeros(digits: str, starts: list[int]) -> list[int]:
    """Each start moved past the zeros that begin there, across groups:
    "0 0091 98990 10017" starts its number at the 9 of 91."""
    if "0" not in digits:
        return starts
    runs = [(m.start(), m.end()) for m in _ZEROS.finditer(digits)]
    run_starts = [run[0] for run in runs]
    return [
        s if digits[s] != "0" else runs[bisect_right(run_starts, s) - 1][1]
        for s in starts
    ]


def _numbers(
    run: str, wanted: Mapping[str, frozenset[int]], found: set, budget: ScanBudget
) -> None:
    """Phone and account forms that start and end where groups of digits
    do: "pay 500 to 98990 10017" and "9 8 9 9 0 1 0 0 1 7" both reach the
    number; a stretch in the middle of a longer group does not."""
    groups = _DIGITS.findall(run)
    digits = "".join(groups)
    starts, ends = _bounds(groups)
    starts = _past_zeros(digits, starts)
    for length in wanted.get("account", ()):
        hits = [s for s in starts if s + length in ends]
        budget.tried(len(hits))
        found.update(("account", digits[s : s + length]) for s in hits)
    phones = wanted.get("phone", frozenset())
    for length in phones:
        hits = [
            s
            for s in starts
            if s + length in ends and not (length == 12 and digits.startswith("91", s))
        ]
        budget.tried(len(hits))
        found.update(("phone", digits[s : s + length]) for s in hits)
    if 10 in phones:  # written with 91 in front
        hits = [s for s in starts if s + 12 in ends and digits.startswith("91", s)]
        budget.tried(len(hits))
        found.update(("phone", digits[s + 2 : s + 12]) for s in hits)


def _handles(
    view: str, lengths: frozenset[int], found: set, budget: ScanBudget
) -> None:
    for match in _HANDLE.finditer(view):
        budget.tried()
        form = _normalized("handle", match.group())
        if form is not None and len(form) in lengths:
            found.add(("handle", form))


def _tokens(run: str, lengths: frozenset[int], found: set, budget: ScanBudget) -> None:
    """Record IDs and keys that start and end where groups of letters and
    digits do, and just after a glued Bearer, Token or Key."""
    groups = _ALNUM.findall(run)
    text = "".join(groups).upper()
    starts, ends = _bounds(groups)
    if _PREFIX.search(text):
        begins = set(starts)
        starts += [
            m.start() + len(m.group(1))
            for m in _PREFIX.finditer(text)
            if m.start() in begins
        ]
    for length in lengths:
        hits = [s for s in starts if s + length in ends]
        budget.tried(len(hits))
        found.update(("token", text[s : s + length]) for s in hits)


def _printable(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or sum(c.isprintable() for c in text) < 0.9 * len(text):
        return None
    return text


def _decoded(text: str) -> Iterator[str]:
    """Base64 and hex runs, decoded once, when they decode to text."""
    for match in _BASE64.finditer(text):
        run = match.group().rstrip("=")
        padded = run + "=" * (-len(run) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                found = _printable(decode(padded))
            except (binascii.Error, ValueError):
                found = None
            if found:
                yield found
                break
    for match in _HEX.finditer(text):
        found = _printable(bytes.fromhex(match.group()))
        if found:
            yield found


def _spelled(match: re.Match[str]) -> str:
    word = (match.group(1) or match.group(2) or "").lower()
    return "@" if word in ("at", "@") else "."


def _views(text: str) -> Iterator[str]:
    """The ways one folded text is read: as written, %-decoded, with
    "[at]"/"(dot)"/" at " spelled out, and with base64/hex runs decoded."""
    yield text
    if "%" in text:
        yield fold(urllib.parse.unquote(text))
    if _SPELLED.search(text):
        yield _SPELLED.sub(_spelled, text)
    for decoded in _decoded(text):
        yield fold(decoded)


def candidates(
    text: str,
    wanted: Mapping[str, frozenset[int]] | None = None,
    budget: ScanBudget | None = None,
) -> set[tuple[str, str]]:
    """Every (family, normalized form) a text could be hiding, of the
    lengths some decoy has (``wanted``; any length when it is None).

    The work is a few regular-expression passes and a set lookup per group
    of digits or letters; ``budget`` bounds the characters read and the
    forms produced, and raises ``ScanTooLargeError`` past either."""
    wanted = ALL_LENGTHS if wanted is None else wanted
    budget = budget if budget is not None else ScanBudget()
    found: set[tuple[str, str]] = set()
    budget.fits(len(text))
    handles = wanted.get("handle")
    numbers = wanted.get("phone", frozenset()) | wanted.get("account", frozenset())
    tokens = wanted.get("token")
    # A run shorter than the shortest decoy cannot hold one.
    shortest_number = min(numbers, default=0)
    shortest_token = min(tokens, default=0) if tokens else 0
    for view in _views(fold(text)):
        budget.read(view)
        if handles:
            _handles(view, handles, found, budget)
        if numbers:
            for match in _NUMBER_RUN.finditer(view):
                if match.end() - match.start() >= shortest_number:
                    _numbers(match.group(), wanted, found, budget)
        if tokens:
            for match in _TOKEN_RUN.finditer(view):
                if match.end() - match.start() >= shortest_token:
                    _tokens(match.group(), tokens, found, budget)
    return found


def _collect(value: Any, values: list[str], keys: list[str], depth: int) -> None:
    if depth > 64:
        raise ScanTooLargeError("values nested more than 64 deep")
    if isinstance(value, str):
        values.append(value)
    elif isinstance(value, bool) or value is None:
        return
    elif isinstance(value, (int, float)):
        values.append(str(value))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            keys.append(str(key))
            _collect(item, values, keys, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect(item, values, keys, depth + 1)
    else:
        values.append(str(value))


def strings_in(value: Any) -> tuple[list[str], list[str]]:
    """Every string and number inside a JSON value, and every key."""
    values: list[str] = []
    keys: list[str] = []
    _collect(value, values, keys, 0)
    return values, keys


def candidates_in(
    values: Iterable[Any],
    wanted: Mapping[str, frozenset[int]] | None = None,
    budget: ScanBudget | None = None,
) -> set[tuple[str, str]]:
    """Candidates from these JSON values: every string and number joined end
    to end, so a value split across two fields still meets, then every key.
    Nothing is skipped: a value past some limit would be a place to hide
    one, so the budget refuses instead."""
    budget = budget if budget is not None else ScanBudget()
    texts: list[str] = []
    names: list[str] = []
    for value in values:
        found_values, found_keys = strings_in(value)
        texts += found_values
        names += found_keys
    found: set[tuple[str, str]] = set()
    for joined in (" ".join(texts), " ".join(names)):
        if joined:
            found |= candidates(joined, wanted, budget)
    return found


@dataclass(frozen=True)
class DecoyKey:
    """The keyed hash every decoy is stored under, and the registry's seal."""

    key_id: str
    _secret: bytes = field(repr=False)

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

    def _sub(self, label: bytes) -> bytes:
        return hmac.new(self._secret, label, hashlib.sha256).digest()

    @property
    def check(self) -> str:
        """Stored in the registry: a different secret no longer matches."""
        return self._sub(_CHECK).hex()

    def seal(self, data: bytes) -> str:
        return base64.b64encode(SecretBox(self._sub(_SEAL)).encrypt(data)).decode()

    def unseal(self, text: str) -> bytes:
        try:
            return SecretBox(self._sub(_SEAL)).decrypt(base64.b64decode(text))
        except (CryptoError, binascii.Error, ValueError) as exc:
            raise ValueError("the sealed registry does not open with this key") from exc

    @cached_property
    def _mac(self) -> Any:
        return hmac.new(self._secret, digestmod=hashlib.sha256)

    def digest(self, family: str, form: str) -> str:
        if family not in FAMILIES:
            raise ValueError(f"unknown decoy family {family!r}")
        mac = self._mac.copy()
        mac.update(f"{family}:{form}".encode())
        return mac.hexdigest()

    def digest_value(self, kind: str, value: Any) -> str:
        form = normalize(kind, value)
        if form is None:
            raise ValueError(f"{kind} decoy {str(value)[:4]}... has no usable form")
        return self.digest(KIND_FAMILY[kind], form)
