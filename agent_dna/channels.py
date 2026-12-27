"""Agent messages are actions (ADR 0063, part 1).

A message to another agent, a note an agent leaves for a later run of
itself and a post to a shared store are all writes to a channel the
operator pins in ``PV_CHANNELS_FILE``. A write is decided on
``/v1/decide`` as capability ``channel.write`` with arguments
``{"channel": <name>, "body": <any JSON value>}``, like any other action,
and then checked here. The check never reads what a message means. It
knows who may write to a channel and who reads it, whether the channel
carries text or vectors and how large a body may be, and for text,
whether every string is text and whether it looks like text.

Strings are normalized to NFC before anything reads the arguments. What
blocks is a limit the operator set or a string that is not text. What only
looks unusual (hidden characters, numbers written out by the hundred,
long encoded runs) is held for a person, who may approve it.

Every write leaves a ``pv-channel-event/0.1`` event in one hash chain,
signed with the receipt signer when one is configured. A write that may
be delivered records contact between its writer and every reader the
channel names, before its decision is sealed, so a sealed ALLOW never
lacks its contact. Part 2 uses contact to treat agents that talked as one
party.

``"keep": "bytes"`` keeps the canonical arguments for ``keep_days``. They
are read or erased one at a time with a ``messages``-scope key, and every
read and erasure is itself an event.

ADR 0065 adds ``channel.read`` with arguments ``{"channel": <name>,
"query": <any JSON value>}``: asked before an agent reads a shared channel,
such as a memory store. Only a reader the channel names may; every read is
an event too.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import unicodedata
import uuid
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

from .identity import fold_agent_id
from .memory.rules import EntryRule, MemoryRulesError, entry_rules
from .pg_compat import PgCompatConnection

CHANNELS_ENV = "PV_CHANNELS_FILE"
CHANNEL_WRITE = "channel.write"
CHANNEL_READ = "channel.read"
TRIGGERED_BY_CHANNEL = "channel"
CHANNEL_EVENT_SPEC = "pv-channel-event/0.1"
CHANNEL_GENESIS = "0" * 64
# Domain separation: an event hash never equals a record or lineage hash.
_EVENT_DOMAIN = b"pv-channel-event/0.1\n"

FORMATS = ("text", "vectors")
DEFAULT_CONTACT_WINDOW = 7 * 24 * 3600
MIN_CONTACT_WINDOW = 60
MAX_CONTACT_WINDOW = 366 * 24 * 3600
DEFAULT_MAX_NUMBERS = 64
DEFAULT_MAX_NUMERIC_TOKENS = 256
MAX_BODY_BYTES = 1_048_576
MAX_KEEP_DAYS = 3650
OPAQUE_RUN = 256
SWEEP_SECONDS = 3600
# A kept message whose decision was never sealed is dropped after this.
UNSEALED_GRACE_SECONDS = 600

BLOCK = "block"
HOLD = "hold"

CHANNEL_MALFORMED = "channel_malformed"
CHANNEL_UNAVAILABLE = "channel_config_unavailable"
CHANNEL_UNKNOWN = "channel_unknown"
CHANNEL_WRITER_NOT_PINNED = "channel_writer_not_pinned"
CHANNEL_READER_NOT_PINNED = "channel_reader_not_pinned"
CHANNEL_TOO_LARGE = "channel_too_large"
CHANNEL_NOT_TEXT = "channel_not_text"
CHANNEL_NUMBERS_ON_TEXT = "channel_numbers_on_text"
CHANNEL_HIDDEN_CHARACTERS = "channel_hidden_characters"
CHANNEL_OPAQUE_TEXT = "channel_opaque_text"

_TOP_KEYS = frozenset({"contact_window_seconds", "channels"})
_CHANNEL_KEYS = frozenset(
    {
        "writers",
        "readers",
        "format",
        "max_bytes",
        "max_numbers",
        "max_numeric_tokens",
        "keep",
        "keep_days",
        "entries",
    }
)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
# Numbers written inside a string: 12, 0.125, -3, 1,000,000.
_NUMERIC = re.compile(r"\d+(?:[.,]\d+)*")
# A run of base64 (either alphabet) or hex with no space in it.
_OPAQUE = re.compile(rf"[A-Za-z0-9+/_=-]{{{OPAQUE_RUN},}}")


class ChannelsConfigError(ValueError):
    """``PV_CHANNELS_FILE`` cannot be used as written."""


# ---------------------------------------------------------------------------
# The channels file
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Channel:
    name: str
    writers: frozenset[str]  # folded identities
    readers: frozenset[str]  # folded identities
    format: str
    max_bytes: int
    max_numbers: int
    max_numeric_tokens: int
    keep_days: int | None  # None: the digest only
    # ADR 0079: a memory. Texts under names, each with one owner.
    entries: Mapping[str, EntryRule] | None = None


@dataclass(frozen=True)
class ChannelsConfig:
    contact_window_seconds: int
    channels: Mapping[str, Channel]

    @classmethod
    def from_file(cls, path: str | Path) -> ChannelsConfig:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ChannelsConfigError(f"{path}: cannot be read: {exc}") from exc
        try:
            raw = json.loads(
                text,
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_no_constant,
            )
        except ValueError as exc:
            raise ChannelsConfigError(f"{path}: {exc}") from exc
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: Any) -> ChannelsConfig:
        if not isinstance(raw, dict):
            raise ChannelsConfigError("the channels file must hold a JSON object")
        unknown = sorted(set(raw) - _TOP_KEYS)
        if unknown:
            raise ChannelsConfigError(f"unknown key(s): {', '.join(unknown)}")
        window = raw.get("contact_window_seconds", DEFAULT_CONTACT_WINDOW)
        _require_int(
            window, "contact_window_seconds", MIN_CONTACT_WINDOW, MAX_CONTACT_WINDOW
        )
        named = raw.get("channels")
        if not isinstance(named, dict):
            raise ChannelsConfigError("channels must be an object of named channels")
        channels = {name: _channel(name, spec) for name, spec in named.items()}
        return cls(window, MappingProxyType(channels))


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"key {key!r} appears twice")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a number")


def _require_int(value: Any, label: str, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ChannelsConfigError(
            f"{label} must be a whole number from {low} to {high}, not {value!r}"
        )


def _identities(channel: str, label: str, value: Any) -> frozenset[str]:
    """Agent names written exactly, compared folded as identities are."""
    if not isinstance(value, list) or not value:
        raise ChannelsConfigError(
            f"{channel}.{label} must be a non-empty list of agent names"
        )
    folded: dict[str, str] = {}
    for item in value:
        if (
            not isinstance(item, str)
            or not item
            or item != item.strip()
            or not item.isprintable()
        ):
            raise ChannelsConfigError(
                f"{channel}.{label}: {item!r} must be an agent name written "
                "exactly, with no surrounding whitespace"
            )
        key = fold_agent_id(item)
        if key in folded:
            raise ChannelsConfigError(
                f"{channel}.{label}: {folded[key]!r} and {item!r} are one "
                "identity once folded"
            )
        folded[key] = item
    return frozenset(folded)


def _text_limits(name: str, spec: dict[str, Any]) -> tuple[int, int]:
    if spec["format"] != "text":
        for key in ("max_numbers", "max_numeric_tokens"):
            if key in spec:
                raise ChannelsConfigError(f"{name}.{key} applies to text channels")
        return 0, 0
    numbers = spec.get("max_numbers", DEFAULT_MAX_NUMBERS)
    tokens = spec.get("max_numeric_tokens", DEFAULT_MAX_NUMERIC_TOKENS)
    _require_int(numbers, f"{name}.max_numbers", 0, MAX_BODY_BYTES)
    _require_int(tokens, f"{name}.max_numeric_tokens", 0, MAX_BODY_BYTES)
    return numbers, tokens


def _keep_days(name: str, spec: dict[str, Any]) -> int | None:
    keep = spec.get("keep", "digest")
    if keep not in ("digest", "bytes"):
        raise ChannelsConfigError(f"{name}.keep must be 'digest' or 'bytes'")
    if keep == "digest":
        if "keep_days" in spec:
            raise ChannelsConfigError(f"{name}.keep_days applies only to keep bytes")
        return None
    if "keep_days" not in spec:
        raise ChannelsConfigError(
            f"{name}: keep bytes keeps message content, so keep_days is required"
        )
    _require_int(spec["keep_days"], f"{name}.keep_days", 1, MAX_KEEP_DAYS)
    return int(spec["keep_days"])


def _channel(name: Any, spec: Any) -> Channel:
    if not isinstance(name, str) or not _NAME.match(name):
        raise ChannelsConfigError(
            f"channel name {name!r} must be 1 to 128 of A-Z a-z 0-9 . _ : - "
            "starting with a letter or digit"
        )
    if not isinstance(spec, dict):
        raise ChannelsConfigError(f"channel {name!r} must be an object")
    unknown = sorted(set(spec) - _CHANNEL_KEYS)
    if unknown:
        raise ChannelsConfigError(f"{name}: unknown key(s): {', '.join(unknown)}")
    if spec.get("format") not in FORMATS:
        raise ChannelsConfigError(f"{name}.format must be one of {', '.join(FORMATS)}")
    _require_int(spec.get("max_bytes"), f"{name}.max_bytes", 1, MAX_BODY_BYTES)
    numbers, tokens = _text_limits(name, spec)
    writers = _identities(name, "writers", spec.get("writers"))
    return Channel(
        name=name,
        writers=writers,
        readers=_identities(name, "readers", spec.get("readers")),
        format=spec["format"],
        max_bytes=spec["max_bytes"],
        max_numbers=numbers,
        max_numeric_tokens=tokens,
        keep_days=_keep_days(name, spec),
        entries=_entries(name, spec, writers),
    )


def _entries(
    name: str, spec: dict[str, Any], writers: frozenset[str]
) -> Mapping[str, EntryRule] | None:
    if "entries" not in spec:
        return None
    if spec["format"] != "text" or "keep" in spec:
        raise ChannelsConfigError(
            f"{name}: a channel with entries is text, and keeps them itself (no keep)"
        )
    try:
        return entry_rules(spec["entries"], writers=writers)
    except MemoryRulesError as exc:
        raise ChannelsConfigError(f"{name}.entries: {exc}") from exc


# ---------------------------------------------------------------------------
# Normalizing and examining a body
# ---------------------------------------------------------------------------


class _KeyCollisionError(ValueError):
    pass


def normalize_json(value: Any) -> tuple[Any, bool]:
    """Every string in a JSON value, keys included, in NFC.

    Returns the normalized value and whether anything changed. Raises
    ``ValueError`` when two keys of one object become the same text.
    """
    if isinstance(value, str):
        if unicodedata.is_normalized("NFC", value):
            return value, False
        return unicodedata.normalize("NFC", value), True
    if isinstance(value, list):
        items = [normalize_json(item) for item in value]
        return [item for item, _ in items], any(changed for _, changed in items)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        changed = False
        for key, item in value.items():
            new_key, key_changed = normalize_json(key)
            if new_key in out:
                raise _KeyCollisionError(
                    f"two keys are the same text once normalized: {new_key!r}"
                )
            out[new_key], item_changed = normalize_json(item)
            changed = changed or key_changed or item_changed
        return out, changed
    return value, False


def canonical_body(value: Any) -> bytes:
    """The bytes a size limit counts: sorted keys, no spaces, UTF-8."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8", "surrogatepass")


def _walk(value: Any, strings: list[str]) -> int:
    """Collect every string (keys included); return how many JSON numbers."""
    if isinstance(value, str):
        strings.append(value)
        return 0
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int | float):
        return 1
    if isinstance(value, list):
        return sum(_walk(item, strings) for item in value)
    if isinstance(value, dict):
        total = 0
        for key, item in value.items():
            strings.append(key)
            total += _walk(item, strings)
        return total
    return 0


# Scripts whose text uses ZWJ and ZWNJ, by block.
_JOINING_SCRIPTS: tuple[tuple[int, int, str], ...] = (
    (0x0600, 0x06FF, "arabic"),
    (0x0700, 0x074F, "syriac"),
    (0x0750, 0x077F, "arabic"),
    (0x07C0, 0x07FF, "nko"),
    (0x0860, 0x086F, "syriac"),
    (0x0870, 0x08FF, "arabic"),
    (0x0900, 0x097F, "devanagari"),
    (0x0980, 0x09FF, "bengali"),
    (0x0A00, 0x0A7F, "gurmukhi"),
    (0x0A80, 0x0AFF, "gujarati"),
    (0x0B00, 0x0B7F, "oriya"),
    (0x0B80, 0x0BFF, "tamil"),
    (0x0C00, 0x0C7F, "telugu"),
    (0x0C80, 0x0CFF, "kannada"),
    (0x0D00, 0x0D7F, "malayalam"),
    (0x0D80, 0x0DFF, "sinhala"),
    (0x0F00, 0x0FFF, "tibetan"),
    (0x1000, 0x109F, "myanmar"),
    (0x1780, 0x17FF, "khmer"),
    (0x1800, 0x18AF, "mongolian"),
    (0x1CD0, 0x1CFF, "devanagari"),
    (0xA840, 0xA87F, "phags-pa"),
    (0xA8E0, 0xA8FF, "devanagari"),
    (0xFB50, 0xFDFF, "arabic"),
    (0xFE70, 0xFEFC, "arabic"),
)
_ZWNJ, _ZWJ = 0x200C, 0x200D
_KEYCAP = "⃣"
_SKIN_TONES = range(0x1F3FB, 0x1F400)
# Characters outside the symbol categories that take an emoji selector.
_SELECTOR_BASES = frozenset({"ℹ", "〰"})
_SELECTOR_CATEGORIES = frozenset({"So", "Sm", "Sc", "Sk", "Po", "No"})


def _joining_script(ch: str) -> str | None:
    if unicodedata.category(ch)[0] not in "LM":
        return None
    cp = ord(ch)
    for low, high, script in _JOINING_SCRIPTS:
        if low <= cp <= high:
            return script
    return None


def _is_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _is_ideograph(ch: str) -> bool:
    return unicodedata.name(ch, "").startswith(
        ("CJK UNIFIED IDEOGRAPH", "CJK COMPATIBILITY IDEOGRAPH")
    )


def _emoji_part(ch: str) -> bool:
    """A character that can sit before a ZWJ inside an emoji sequence."""
    cp = ord(ch)
    return (
        unicodedata.category(ch) == "So"
        or cp in _SKIN_TONES
        or cp == 0xFE0F
        or ch == _KEYCAP
    )


def _closes_word(nxt: str | None) -> bool:
    """End of the string, or a character that is not part of a word."""
    if nxt is None:
        return True
    cp = ord(nxt)
    return (
        unicodedata.category(nxt)[0] not in "LM"
        and cp not in (_ZWJ, _ZWNJ)
        and not _is_selector(cp)
    )


def _joiner_allowed(cp: int, prev: str | None, nxt: str | None) -> bool:
    if prev is None:
        return False
    script = _joining_script(prev)
    if script is not None:
        # Inside a word of that script, or closing one (Malayalam chillu,
        # Bengali and Persian forms at the end of a word).
        return (nxt is not None and _joining_script(nxt) == script) or _closes_word(nxt)
    return (
        cp == _ZWJ
        and _emoji_part(prev)
        and nxt is not None
        and unicodedata.category(nxt) == "So"
    )


def _selector_allowed(
    cp: int, prev: str | None, nxt: str | None, after_selector: bool
) -> bool:
    """One variation selector, after a character that takes one."""
    if prev is None or after_selector:
        return False
    if _is_ideograph(prev):
        return True
    if 0xE0100 <= cp <= 0xE01EF:
        return False  # ideographic variants are for ideographs only
    if prev in "0123456789#*":
        return cp == 0xFE0F and nxt == _KEYCAP
    if prev.isascii():
        return False
    return unicodedata.category(prev) in _SELECTOR_CATEGORIES or prev in (
        _SELECTOR_BASES
    )


def _describe(ch: str, index: int) -> str:
    name = unicodedata.name(ch, "") or f"({unicodedata.category(ch)})"
    return f"U+{ord(ch):04X} {name} at index {index}"


def _plainly_hidden(ch: str) -> bool:
    category = unicodedata.category(ch)
    if category == "Cc":
        return ch not in "\t\n"
    return category in ("Cf", "Co", "Cn")


def hidden_character(text: str) -> str | None:
    """Why ``text`` holds a hidden character, or None.

    Allowed: tab and newline; ZWJ and ZWNJ next to letters or marks of a
    script that uses them, and ZWJ inside an emoji sequence; one variation
    selector after an emoji, a symbol or a CJK ideograph. Everything else
    that is a control, format, private-use or unassigned character is
    reported. Lone surrogates are not reported here: they are not text.
    """
    prev: str | None = None
    after_selector = False
    for index, ch in enumerate(text):
        cp = ord(ch)
        nxt = text[index + 1] if index + 1 < len(text) else None
        if cp in (_ZWJ, _ZWNJ):
            if not _joiner_allowed(cp, prev, nxt):
                return _describe(ch, index) + " is not inside a word or emoji"
        elif _is_selector(cp):
            if not _selector_allowed(cp, prev, nxt, after_selector):
                return _describe(ch, index) + " does not follow a character it varies"
            prev, after_selector = ch, True
            continue
        elif 0xD800 <= cp <= 0xDFFF:
            pass
        elif _plainly_hidden(ch):
            return _describe(ch, index)
        prev, after_selector = ch, False
    return None


def _lone_surrogate(text: str) -> int | None:
    for index, ch in enumerate(text):
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return index
    return None


@dataclass(frozen=True)
class ChannelFinding:
    code: str
    detail: str
    verdict: str  # BLOCK or HOLD

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "verdict": self.verdict, "detail": self.detail}


def _not_text(strings: list[str]) -> ChannelFinding | None:
    for text in strings:
        index = _lone_surrogate(text)
        if index is not None:
            return ChannelFinding(
                CHANNEL_NOT_TEXT,
                f"a string holds a lone surrogate at index {index}, which is not "
                "valid text in any Unicode encoding",
                BLOCK,
            )
    return None


def _text_findings(
    channel: Channel, strings: list[str], numbers: int
) -> list[ChannelFinding]:
    findings: list[ChannelFinding] = []
    if numbers > channel.max_numbers:
        findings.append(
            ChannelFinding(
                CHANNEL_NUMBERS_ON_TEXT,
                f"the body holds {numbers} JSON numbers; {channel.name!r} allows "
                f"{channel.max_numbers}",
                BLOCK,
            )
        )
    for text in strings:
        why = hidden_character(text)
        if why is not None:
            findings.append(ChannelFinding(CHANNEL_HIDDEN_CHARACTERS, why, HOLD))
            break
    tokens = sum(len(_NUMERIC.findall(text)) for text in strings)
    if tokens > channel.max_numeric_tokens:
        findings.append(
            ChannelFinding(
                CHANNEL_OPAQUE_TEXT,
                f"the strings hold {tokens} numbers between them; "
                f"{channel.name!r} holds more than {channel.max_numeric_tokens} "
                "for a person",
                HOLD,
            )
        )
    if any(_OPAQUE.search(text) for text in strings):
        findings.append(
            ChannelFinding(
                CHANNEL_OPAQUE_TEXT,
                f"a string holds a run of {OPAQUE_RUN} or more base64 or hex "
                "characters with no space",
                HOLD,
            )
        )
    return findings


def examine(channel: Channel, body: Any) -> list[ChannelFinding]:
    """What a write's body breaks on this channel, in table order."""
    findings: list[ChannelFinding] = []
    size = len(canonical_body(body))
    if size > channel.max_bytes:
        findings.append(
            ChannelFinding(
                CHANNEL_TOO_LARGE,
                f"the body is {size} bytes; {channel.name!r} allows "
                f"{channel.max_bytes}",
                BLOCK,
            )
        )
    strings: list[str] = []
    numbers = _walk(body, strings)
    not_text = _not_text(strings)
    if not_text is not None:
        findings.append(not_text)
    if channel.format == "text":
        findings.extend(_text_findings(channel, strings, numbers))
    return findings


# ---------------------------------------------------------------------------
# The gate on /v1/decide
# ---------------------------------------------------------------------------


@dataclass
class Prepared:
    """A write's arguments as the gate will decide on them."""

    arguments: dict[str, Any]
    normalized: bool
    problem: str | None = None  # set when the arguments cannot be normalized


@dataclass
class ChannelCheck:
    writer: str  # folded; for a read, the reader
    channel_name: str | None
    channel: Channel | None
    normalized: bool
    arguments: dict[str, Any]
    findings: list[ChannelFinding] = field(default_factory=list)
    reading: bool = False

    @property
    def blocking(self) -> list[ChannelFinding]:
        return [f for f in self.findings if f.verdict == BLOCK]

    def reason(self, findings: list[ChannelFinding] | None = None) -> str:
        chosen = self.findings if findings is None else findings
        return "; ".join(f"{f.code}: {f.detail}" for f in chosen)

    def report(self) -> dict[str, Any]:
        report = {
            "channel": _short(self.channel_name),
            "format": self.channel.format if self.channel else None,
            "normalized": self.normalized,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.reading:
            report["operation"] = "read"
        return report


def _read_findings(
    channel: Channel, check: ChannelCheck, agent_id: str
) -> list[ChannelFinding]:
    """A read: the reader must be one the channel names, and the query must
    be text within the channel's size limit. Its meaning is not read."""
    findings: list[ChannelFinding] = []
    if check.writer not in channel.readers:
        findings.append(
            ChannelFinding(
                CHANNEL_READER_NOT_PINNED,
                f"{agent_id!r} is not a reader of {channel.name!r}",
                BLOCK,
            )
        )
    query = check.arguments["query"]
    size = len(canonical_body(query))
    if size > channel.max_bytes:
        findings.append(
            ChannelFinding(
                CHANNEL_TOO_LARGE,
                f"the query is {size} bytes; {channel.name!r} allows "
                f"{channel.max_bytes}",
                BLOCK,
            )
        )
    strings: list[str] = []
    _walk(query, strings)
    not_text = _not_text(strings)
    if not_text is not None:
        findings.append(not_text)
    return findings


def _short(name: str | None) -> str | None:
    """A caller's channel name, safe to sign and return: escaped where it
    is not text, and cut to 128 characters."""
    if name is None:
        return None
    safe = name.encode("utf-8", "backslashreplace").decode("utf-8")
    if len(safe) <= 128:
        return safe
    return f"{safe[:128]}...(+{len(safe) - 128} characters)"


class ChannelGate:
    """``PV_CHANNELS_FILE`` on the decision path, reloaded when it changes.

    A file that does not load at startup refuses startup. A file that
    stops loading later refuses every write until it loads again.
    """

    def __init__(self, source: str | Path) -> None:
        self._source = Path(source)
        self._lock = threading.Lock()
        self._stamp_value = self._stamp()
        self.config = ChannelsConfig.from_file(self._source)
        self.problem: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ChannelGate | None:
        path = (os.environ if env is None else env).get(CHANNELS_ENV, "").strip()
        return cls(path) if path else None

    def _stamp(self) -> tuple[int, int] | None:
        try:
            stat = self._source.stat()
        except OSError:
            return None
        return (stat.st_mtime_ns, stat.st_size)

    def refresh(self) -> None:
        with self._lock:
            stamp = self._stamp()
            if stamp == self._stamp_value and self.problem is None:
                return
            try:
                self.config = ChannelsConfig.from_file(self._source)
            except ChannelsConfigError as exc:
                self.problem = str(exc)
            else:
                self.problem = None
            self._stamp_value = stamp

    @staticmethod
    def prepare(arguments: Any) -> Prepared:
        if not isinstance(arguments, dict):
            return Prepared({}, False, "arguments must be an object")
        try:
            normalized, changed = normalize_json(arguments)
        except _KeyCollisionError as exc:
            return Prepared(arguments, False, str(exc))
        return Prepared(normalized, changed)

    def snapshot(self) -> tuple[ChannelsConfig, str | None]:
        """The file as last loaded, and why it does not load now, if so."""
        self.refresh()
        with self._lock:
            return self.config, self.problem

    def check(
        self, agent_id: str, prepared: Prepared, *, reading: bool = False
    ) -> ChannelCheck:
        config, problem = self.snapshot()
        arguments = prepared.arguments
        name = arguments.get("channel")
        check = ChannelCheck(
            writer=fold_agent_id(agent_id),
            channel_name=name if isinstance(name, str) else None,
            channel=None,
            normalized=prepared.normalized,
            arguments=arguments,
            reading=reading,
        )
        refusal = self._refusal(problem, prepared, name, reading)
        if refusal is not None:
            check.findings.append(refusal)
            return check
        channel = config.channels.get(str(name))  # _refusal: name is a str
        if channel is None:
            check.findings.append(
                ChannelFinding(
                    CHANNEL_UNKNOWN,
                    f"no channel named {_short(name)!r} is pinned in {CHANNELS_ENV}",
                    BLOCK,
                )
            )
            return check
        check.channel = channel
        if reading:
            check.findings.extend(_read_findings(channel, check, agent_id))
            return check
        if check.writer not in channel.writers:
            check.findings.append(
                ChannelFinding(
                    CHANNEL_WRITER_NOT_PINNED,
                    f"{agent_id!r} is not a writer of {name!r}",
                    BLOCK,
                )
            )
        check.findings.extend(examine(channel, arguments["body"]))
        return check

    @staticmethod
    def _refusal(
        problem: str | None, prepared: Prepared, name: Any, reading: bool = False
    ) -> ChannelFinding | None:
        if problem is not None:
            return ChannelFinding(
                CHANNEL_UNAVAILABLE,
                f"{CHANNELS_ENV} does not load, so every write and read is "
                f"refused: {problem}",
                BLOCK,
            )
        if prepared.problem is not None:
            return ChannelFinding(CHANNEL_MALFORMED, prepared.problem, BLOCK)
        second = "query" if reading else "body"
        if set(prepared.arguments) != {"channel", second} or not isinstance(name, str):
            return ChannelFinding(
                CHANNEL_MALFORMED,
                f'arguments must be exactly {{"channel": <name>, "{second}": <any '
                "JSON value>}",
                BLOCK,
            )
        return None

    def describe(self) -> dict[str, str]:
        config, problem = self.snapshot()
        channels = list(config.channels.values())
        text = sum(1 for c in channels if c.format == "text")
        kept = sum(1 for c in channels if c.keep_days is not None)
        memories = sum(1 for c in channels if c.entries is not None)
        detail = (
            f"{CHANNELS_ENV}: {len(channels)} channel(s), {text} text and "
            f"{len(channels) - text} vectors, {kept} keeping message bytes, "
            f"{memories} with entries that have owners (ADR 0079); "
            f"{CHANNEL_WRITE} and {CHANNEL_READ} are normalized to NFC and checked "
            "after the engine, escalate-only; every write and read is a signed "
            "channel event; contact "
            f"window {config.contact_window_seconds} s; the file is reloaded "
            "when it changes"
        )
        if problem is not None:
            detail += f"; NOT LOADING, every write and read is refused: {problem}"
        return {"status": "attached", "detail": detail}


def channels_manifest(gate: ChannelGate | None) -> dict[str, str]:
    """Composition-manifest entry, reported by GET /v1/runtime."""
    if gate is None:
        return {
            "status": "not_attached",
            "detail": f"{CHANNELS_ENV} not set; {CHANNEL_WRITE} and "
            f"{CHANNEL_READ} are ordinary capabilities and no contact between "
            "agents is recorded",
        }
    return gate.describe()


# ---------------------------------------------------------------------------
# Events, contact and kept messages
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS channel_events (
    seq             INTEGER PRIMARY KEY,
    event_hash      TEXT NOT NULL UNIQUE,
    prev_event_hash TEXT NOT NULL,
    kind            TEXT NOT NULL,
    record_hash     TEXT,
    event_json      TEXT NOT NULL,
    envelope_json   TEXT,
    occurred_at     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS channel_contacts (
    staging_id  TEXT NOT NULL,
    writer      TEXT NOT NULL,
    reader      TEXT NOT NULL,
    record_hash TEXT,
    occurred_at REAL NOT NULL,
    PRIMARY KEY (staging_id, reader)
);
CREATE INDEX IF NOT EXISTS channel_contacts_time ON channel_contacts (occurred_at);
CREATE TABLE IF NOT EXISTS channel_messages (
    staging_id  TEXT PRIMARY KEY,
    record_hash TEXT UNIQUE,
    channel     TEXT NOT NULL,
    arguments   TEXT NOT NULL,
    kept_until  REAL NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS channel_messages_expiry ON channel_messages (kept_until);
"""


def canonical_event_bytes(event: dict[str, Any]) -> bytes:
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def channel_event_hash(event: dict[str, Any]) -> str:
    return hashlib.sha256(_EVENT_DOMAIN + canonical_event_bytes(event)).hexdigest()


def bare_record_hash(record_hash: str) -> str:
    """``sha256:<hex>`` or ``<hex>`` as bare lowercase hex, or ValueError."""
    bare = record_hash[7:] if record_hash.startswith("sha256:") else record_hash
    if not _HEX64.match(bare):
        raise ValueError("a record hash is 64 lowercase hex characters")
    return bare


def _rfc3339(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


def _canonical_arguments(arguments: dict[str, Any]) -> str:
    return json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


class ChannelLedger:
    """Channel events, contact and kept messages, next to the decision store:
    the same SQLite file, or the same PostgreSQL database."""

    def __init__(
        self, location: str | Path | PgCompatConnection, signer: Any = None
    ) -> None:
        self._pg = location if isinstance(location, PgCompatConnection) else None
        self.path = None if self._pg is not None else Path(str(location))
        self.signer = signer  # ReceiptSigner-compatible (sign_hash), or None
        self._local = threading.local()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def _conn(self) -> Any:  # sqlite3.Connection or PgCompatConnection
        if self._pg is not None:
            return self._pg
        conn = getattr(self._local, "conn", None)
        if conn is None:
            assert self.path is not None
            conn = sqlite3.connect(self.path, timeout=30)
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        if self._pg is not None:  # the pool belongs to the decision store
            self._pg.rollback()
            return
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # ---- writes ------------------------------------------------------------

    def stage(self, check: ChannelCheck, *, now: float | None = None) -> str | None:
        """Before the seal: contact, and the kept message, for a write that
        may be delivered. Returns the id that links them to the record."""
        channel = check.channel
        if channel is None:
            return None
        moment = time.time() if now is None else now
        staging_id = uuid.uuid4().hex
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            for reader in sorted(channel.readers - {check.writer}):
                conn.execute(
                    "INSERT INTO channel_contacts (staging_id, writer, reader, "
                    "record_hash, occurred_at) VALUES (?, ?, ?, ?, ?)",
                    (staging_id, check.writer, reader, None, moment),
                )
            if channel.keep_days is not None:
                conn.execute(
                    "INSERT INTO channel_messages (staging_id, record_hash, "
                    "channel, arguments, kept_until, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        staging_id,
                        None,
                        channel.name,
                        _canonical_arguments(check.arguments),
                        moment + channel.keep_days * 86400,
                        moment,
                    ),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return staging_id

    def record_write(
        self,
        check: ChannelCheck,
        *,
        staging_id: str | None,
        record_hash: str,
        decision_id: str,
        decision: str,
        arguments_digest: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        """After the seal: the write's event, chained and signed, and the
        staged contact and message linked to the record."""
        moment = time.time() if now is None else now
        bare = bare_record_hash(record_hash)
        channel = check.channel
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            kept_until = self._link(conn, staging_id, bare)
            event = {
                "kind": "write",
                "record_hash": bare,
                "decision_id": decision_id,
                "channel": _short(check.channel_name),
                "format": channel.format if channel else None,
                "writer": check.writer,
                "readers": sorted(channel.readers) if channel else [],
                "decision": decision,
                "normalized": check.normalized,
                "findings": [f.to_dict() for f in check.findings],
                "arguments_digest": arguments_digest,
                "kept_until": None if kept_until is None else _rfc3339(kept_until),
                "occurred_at": _rfc3339(moment),
            }
            sealed = self._append(conn, event, bare, moment)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {**check.report(), **sealed, "kept_until": event["kept_until"]}

    def record_read(
        self,
        check: ChannelCheck,
        *,
        record_hash: str,
        decision_id: str,
        decision: str,
        arguments_digest: str,
        memory: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """After the seal: a read's event, chained and signed. A read adds no
        contact: every reader a channel names is in contact with its writers
        from the moment each write may be delivered."""
        moment = time.time() if now is None else now
        bare = bare_record_hash(record_hash)
        event: dict[str, Any] = {
            "kind": "channel_read",
            "record_hash": bare,
            "decision_id": decision_id,
            "channel": _short(check.channel_name),
            "reader": check.writer,
            "decision": decision,
            "normalized": check.normalized,
            "findings": [f.to_dict() for f in check.findings],
            "arguments_digest": arguments_digest,
            "occurred_at": _rfc3339(moment),
        }
        if memory is not None:  # which version of an entry was given out
            event["memory"] = memory
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            sealed = self._append(conn, event, bare, moment)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {**check.report(), **sealed}

    @staticmethod
    def _link(conn: Any, staging_id: str | None, bare: str) -> float | None:
        if staging_id is None:
            return None
        conn.execute(
            "UPDATE channel_contacts SET record_hash = ? WHERE staging_id = ?",
            (bare, staging_id),
        )
        conn.execute(
            "UPDATE channel_messages SET record_hash = ? WHERE staging_id = ?",
            (bare, staging_id),
        )
        row = conn.execute(
            "SELECT kept_until FROM channel_messages WHERE staging_id = ?",
            (staging_id,),
        ).fetchone()
        return None if row is None else float(row[0])

    def _append(
        self, conn: Any, body: dict[str, Any], record_hash: str | None, now: float
    ) -> dict[str, Any]:
        """Chain and sign one event inside the caller's transaction."""
        head = conn.execute(
            "SELECT seq, event_hash FROM channel_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq = 1 if head is None else int(head[0]) + 1
        prev = CHANNEL_GENESIS if head is None else str(head[1])
        event = {
            "spec": CHANNEL_EVENT_SPEC,
            "seq": seq,
            "prev_event_hash": prev,
            **body,
        }
        event_hash = channel_event_hash(event)
        envelope = (
            self.signer.sign_hash(event_hash).to_dict()
            if self.signer is not None
            else None
        )
        conn.execute(
            "INSERT INTO channel_events (seq, event_hash, prev_event_hash, kind, "
            "record_hash, event_json, envelope_json, occurred_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                seq,
                event_hash,
                prev,
                event["kind"],
                record_hash,
                canonical_event_bytes(event).decode("utf-8"),
                json.dumps(envelope, sort_keys=True) if envelope else None,
                now,
            ),
        )
        return {"event_seq": seq, "event_hash": event_hash, "signed": bool(envelope)}

    # ---- kept messages -----------------------------------------------------

    def sweep(self, now: float | None = None) -> int:
        """Delete kept messages past ``kept_until``, and kept bytes whose
        decision was never sealed. Returns how many went."""
        moment = time.time() if now is None else now
        conn = self._conn
        try:
            cur = conn.execute(
                "DELETE FROM channel_messages WHERE kept_until <= ? OR "
                "(record_hash IS NULL AND created_at <= ?)",
                (moment, moment - UNSEALED_GRACE_SECONDS),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return int(cur.rowcount or 0)

    def read_message(
        self, record_hash: str, *, reader: str, now: float | None = None
    ) -> dict[str, Any] | None:
        """One kept message, and an event that says who read it."""
        moment = time.time() if now is None else now
        bare = bare_record_hash(record_hash)
        self.sweep(moment)
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT channel, arguments, kept_until FROM channel_messages "
                "WHERE record_hash = ? AND kept_until > ?",
                (bare, moment),
            ).fetchone()
            if row is None:
                conn.rollback()
                return None
            sealed = self._append(
                conn,
                {
                    "kind": "read",
                    "record_hash": bare,
                    "by": reader,
                    "occurred_at": _rfc3339(moment),
                },
                bare,
                moment,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {
            "record_hash": bare,
            "channel": row[0],
            "arguments": json.loads(row[1]),
            "kept_until": _rfc3339(float(row[2])),
            "read_event": sealed,
        }

    def erase_message(
        self, record_hash: str, *, by: str, now: float | None = None
    ) -> dict[str, Any] | None:
        """Delete one kept message before it expires. The record, its digest
        and the write event stay; the erasure is an event of its own."""
        moment = time.time() if now is None else now
        bare = bare_record_hash(record_hash)
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "DELETE FROM channel_messages WHERE record_hash = ?", (bare,)
            )
            if not cur.rowcount:
                conn.rollback()
                return None
            sealed = self._append(
                conn,
                {
                    "kind": "erase",
                    "record_hash": bare,
                    "by": by,
                    "occurred_at": _rfc3339(moment),
                },
                bare,
                moment,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return sealed

    # ---- reads -------------------------------------------------------------

    def export_events(
        self, *, after: int = 0, limit: int = 500
    ) -> list[dict[str, Any]]:
        """Sealed events in chain order, after ``after``. No message content."""
        rows = self._conn.execute(
            "SELECT event_json, event_hash, envelope_json FROM channel_events "
            "WHERE seq > ? ORDER BY seq LIMIT ?",
            (after, limit),
        ).fetchall()
        return [
            {
                "event": json.loads(event_json),
                "event_hash": event_hash,
                "envelope": json.loads(envelope_json) if envelope_json else None,
            }
            for event_json, event_hash, envelope_json in rows
        ]

    def contacts_since(self, since: float) -> list[tuple[str, str]]:
        """(writer, reader) pairs recorded at or after ``since``."""
        rows = self._conn.execute(
            "SELECT DISTINCT writer, reader FROM channel_contacts "
            "WHERE occurred_at >= ? ORDER BY writer, reader",
            (since,),
        ).fetchall()
        return [(str(writer), str(reader)) for writer, reader in rows]

    # ---- parties (ADR 0063, part 2) ------------------------------------------

    def contact_graph(self, since: float) -> dict[str, set[str]]:
        """Who wrote to whom at or after ``since``, in both directions: a
        message either way is a chance to agree."""
        graph: dict[str, set[str]] = {}
        for writer, reader in self.contacts_since(since):
            graph.setdefault(writer, set()).add(reader)
            graph.setdefault(reader, set()).add(writer)
        return graph

    def contact_path(
        self, first: str, second: str, *, since: float
    ) -> list[str] | None:
        """The shortest chain of contact from ``first`` to ``second`` (folded
        identities), or None when nothing joins them."""
        parents = _reach(self.contact_graph(since), first)
        if second not in parents:
            return None
        path = [second]
        while path[-1] != first:
            path.append(parents[path[-1]])
        return path[::-1]

    def parties(self, agents: Iterable[str], *, since: float) -> dict[str, str]:
        """Each agent's party: the first name, in sorted order, of everyone
        joined to it by any chain of contact. An agent nothing joins is a
        party of one."""
        graph = self.contact_graph(since)
        return {agent: min(_reach(graph, agent)) for agent in agents}


def _reach(graph: Mapping[str, set[str]], start: str) -> dict[str, str]:
    """Everyone ``start`` reaches, each mapped to the step before it."""
    parents = {start: start}
    queue = deque([start])
    while queue:
        here = queue.popleft()
        for there in sorted(graph.get(here, ())):
            if there not in parents:
                parents[there] = here
                queue.append(there)
    return parents


def verify_events(exported: list[dict[str, Any]], *, start_seq: int = 1) -> list[str]:
    """Problems with a run of exported events, or [] when the chain holds.

    Recomputes every event hash and checks each event names the one before
    it. Signatures are checked by the caller, against keys it trusts.
    """
    problems: list[str] = []
    prev: str | None = CHANNEL_GENESIS if start_seq == 1 else None
    for offset, item in enumerate(exported):
        event = item.get("event")
        seq = start_seq + offset
        if not isinstance(event, dict) or event.get("seq") != seq:
            problems.append(f"event {seq}: missing or out of order")
            break
        if channel_event_hash(event) != item.get("event_hash"):
            problems.append(f"event {seq}: hash does not match its contents")
        if prev is not None and event.get("prev_event_hash") != prev:
            problems.append(f"event {seq}: does not name the event before it")
        prev = item.get("event_hash")
    return problems


class Sweeps(Protocol):
    def sweep(self) -> int: ...


class ChannelSweeper:
    """Deletes expired kept messages, or entries of a memory, at least hourly, beside
    the requests."""

    def __init__(self, ledger: Sweeps, interval: float = SWEEP_SECONDS) -> None:
        self._ledger = ledger
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="pv-channel-sweeper", daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self._ledger.sweep()
            except Exception:  # the next pass, and every read, sweeps again
                continue
