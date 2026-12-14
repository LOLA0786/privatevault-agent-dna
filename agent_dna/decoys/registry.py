"""Where the decoys are, and what touching one means (``pv-decoys/0.2``).

The operator keeps one registry file (``PV_DECOYS_FILE``). Everything in it
but its version and key is sealed under a key derived from the decoy key::

    {"spec": "pv-decoys/0.2", "key_id": "sha256:...", "check": "<hex>",
     "sealed": "<base64 of XSalsa20-Poly1305 ciphertext>"}

so a copy of the file says nothing about which values are fake, where they
were planted, which agents may read which stores, or which are quiet. The
sealed body::

    {
      "stores": {
        "crm-leads": {"readers": ["collections-agent"],
                      "read_capabilities": ["crm.read_lead"], "channels": []}
      },
      "quiet": [{"agent": "reminder-batch", "capability": "sms.send",
                 "stores": ["crm-leads"], "max_per_hour": 500}],
      "decoys": [{"digest": "<64 hex>", "kind": "phone", "length": 10,
                  "store": "crm-leads", "placement": "crm-leads#17"}],
      "scan": {"max_chars": 131072, "max_forms": 20000}
    }

Every decoy is unique to the place it was planted (``placement``), so one
hit names the store that leaked. Decoys are keyed hashes, inside the seal.

What a hit means. A value anywhere in a decide's request that normalizes to
a decoy is:

* nothing, when the decide is a read of the decoy's store (one of its
  ``read_capabilities``, or ``channel.read`` of one of its ``channels``) by
  one of its ``readers``: an agent that works with a store will read what
  is planted in it;
* a quiet stop, when a ``quiet`` rule names this agent and capability and
  every decoy touched is in one of the rule's stores: the bank's own batch
  work that would otherwise act on a fake record. No incident, unless the
  agent passes the rule's ``max_per_hour``;
* an incident otherwise: any other use, and any read by an agent with no
  reason to read that store.

A request too large to check within ``scan`` is refused, never half-checked.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_dna.decoys.values import (
    DECOY_SPEC,
    KEY_ENV,
    KIND_FAMILY,
    KINDS,
    PLAIN_SPEC,
    DecoyKey,
    ScanBudget,
    ScanTooLargeError,
    candidates_in,
    normalize,
)

CHANNEL_READ = "channel.read"
NONE, SKIP, INCIDENT, REFUSE = "none", "skip", "incident", "refuse"
DEFAULT_MAX_PER_HOUR = 100


class DecoyRegistryError(ValueError):
    """The registry file is missing, malformed, not sealed, or minted under
    another key."""


@dataclass(frozen=True)
class Decoy:
    digest: str
    kind: str
    length: int
    store: str
    placement: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "kind": self.kind,
            "length": self.length,
            "store": self.store,
            "placement": self.placement,
        }


@dataclass(frozen=True)
class Store:
    name: str
    readers: frozenset[str] = frozenset()
    read_capabilities: frozenset[str] = frozenset()
    channels: frozenset[str] = frozenset()

    def is_read(self, capability: str, arguments: Mapping[str, Any]) -> bool:
        if capability in self.read_capabilities:
            return True
        channel = arguments.get("channel")
        # A list or an object here is not a channel name, and must never
        # turn the check into an error an agent could tell apart.
        return (
            capability == CHANNEL_READ
            and isinstance(channel, str)
            and channel in self.channels
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "readers": sorted(self.readers),
            "read_capabilities": sorted(self.read_capabilities),
            "channels": sorted(self.channels),
        }


@dataclass(frozen=True)
class QuietRule:
    """One kind of batch work that may meet decoys: this agent, this
    capability, these stores, at most so many an hour."""

    agent: str
    capability: str
    stores: frozenset[str]
    max_per_hour: int = DEFAULT_MAX_PER_HOUR

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "capability": self.capability,
            "stores": sorted(self.stores),
            "max_per_hour": self.max_per_hour,
        }


@dataclass(frozen=True)
class Hit:
    decoy: Decoy
    read: bool  # the decide reads the decoy's store
    expected: bool  # ... and the agent is one of its readers

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.decoy.kind,
            "store": self.decoy.store,
            "placement": self.decoy.placement,
            "read": self.read,
        }


@dataclass(frozen=True)
class TripVerdict:
    action: str  # NONE, SKIP, INCIDENT or REFUSE
    hits: tuple[Hit, ...] = ()
    quiet: QuietRule | None = None  # for SKIP: the rule that allowed it
    note: str = ""  # for REFUSE: why

    @property
    def fired(self) -> bool:
        return self.action != NONE


_NOTHING = TripVerdict(NONE)


def _names(raw: Any, where: str) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, list) or not all(isinstance(n, str) and n for n in raw):
        raise DecoyRegistryError(f"{where} must be a list of names")
    return frozenset(raw)


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def _positive(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise DecoyRegistryError(f"{where} must be a positive integer")
    return value


def _stores(raw: Any) -> dict[str, Store]:
    if not isinstance(raw, Mapping) or not raw:
        raise DecoyRegistryError("stores must be a non-empty object")
    stores: dict[str, Store] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not name or name != name.strip():
            raise DecoyRegistryError(f"store name {name!r} is not usable")
        if not isinstance(entry, Mapping) or set(entry) - {
            "readers",
            "read_capabilities",
            "channels",
        }:
            raise DecoyRegistryError(
                f"store {name!r} may set readers, read_capabilities and channels"
            )
        stores[name] = Store(
            name,
            _names(entry.get("readers"), f"store {name!r} readers"),
            _names(entry.get("read_capabilities"), f"store {name!r} read_capabilities"),
            _names(entry.get("channels"), f"store {name!r} channels"),
        )
    return stores


def _quiet(raw: Any, stores: Mapping[str, Store]) -> tuple[QuietRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise DecoyRegistryError("quiet must be a list of rules")
    rules = []
    for index, entry in enumerate(raw):
        where = f"quiet rule {index}"
        if not isinstance(entry, Mapping) or set(entry) - {
            "agent",
            "capability",
            "stores",
            "max_per_hour",
        }:
            raise DecoyRegistryError(
                f"{where} has agent, capability, stores and max_per_hour"
            )
        agent, capability = entry.get("agent"), entry.get("capability")
        if not isinstance(agent, str) or not agent:
            raise DecoyRegistryError(f"{where}: agent must be named")
        if not isinstance(capability, str) or not capability:
            raise DecoyRegistryError(f"{where}: capability must be named")
        named = _names(entry.get("stores"), f"{where} stores")
        if not named or named - set(stores):
            raise DecoyRegistryError(f"{where}: stores must be stores of this registry")
        rules.append(
            QuietRule(
                agent,
                capability,
                named,
                _positive(
                    entry.get("max_per_hour", DEFAULT_MAX_PER_HOUR),
                    f"{where} max_per_hour",
                ),
            )
        )
    return tuple(rules)


def _decoys(raw: Any, stores: Mapping[str, Store]) -> dict[str, Decoy]:
    if not isinstance(raw, list):
        raise DecoyRegistryError("decoys must be a list")
    decoys: dict[str, Decoy] = {}
    for index, entry in enumerate(raw):
        where = f"decoy {index}"
        if not isinstance(entry, Mapping) or set(entry) != {
            "digest",
            "kind",
            "length",
            "store",
            "placement",
        }:
            raise DecoyRegistryError(
                f"{where} must have exactly digest, kind, length, store, placement"
            )
        if not _is_hex64(entry["digest"]):
            raise DecoyRegistryError(f"{where}: digest must be 64 lowercase hex")
        if entry["kind"] not in KINDS:
            raise DecoyRegistryError(f"{where}: unknown kind {entry['kind']!r}")
        length = _positive(entry["length"], f"{where}: length")
        if entry["store"] not in stores:
            raise DecoyRegistryError(f"{where}: unknown store {entry['store']!r}")
        placement = entry["placement"]
        if not isinstance(placement, str) or not placement:
            raise DecoyRegistryError(f"{where}: placement must be a non-empty name")
        if entry["digest"] in decoys:
            raise DecoyRegistryError(
                f"{where}: the same value is planted twice; a decoy must be "
                "unique to where it is planted"
            )
        decoys[entry["digest"]] = Decoy(
            entry["digest"], entry["kind"], length, entry["store"], placement
        )
    return decoys


@dataclass
class DecoyRegistry:
    """A validated registry, bound to the key that minted it."""

    key: DecoyKey
    stores: dict[str, Store] = field(default_factory=dict)
    quiet: tuple[QuietRule, ...] = ()
    decoys: dict[str, Decoy] = field(default_factory=dict)  # by digest
    max_chars: int = ScanBudget.max_chars
    max_forms: int = ScanBudget.max_forms
    sealed: bool = True  # False only for a pv-decoys/0.1 file being sealed

    def __post_init__(self) -> None:
        self._index()

    def _index(self) -> None:
        lengths: dict[str, set[int]] = {}
        for decoy in self.decoys.values():
            lengths.setdefault(KIND_FAMILY[decoy.kind], set()).add(decoy.length)
        self._wanted = {family: frozenset(ls) for family, ls in lengths.items()}

    # ---- the file ----------------------------------------------------------

    @classmethod
    def from_document(cls, document: Any, key: DecoyKey) -> DecoyRegistry:
        if not isinstance(document, Mapping):
            raise DecoyRegistryError("a decoy registry is a JSON object")
        spec = document.get("spec")
        if spec not in (DECOY_SPEC, PLAIN_SPEC):
            raise DecoyRegistryError(f"spec must be {DECOY_SPEC!r}")
        if document.get("key_id") != key.key_id:
            raise DecoyRegistryError(
                "the registry was minted under another decoy key "
                f"({document.get('key_id')!r}, this runtime has {key.key_id}); "
                "none of its decoys would match"
            )
        if spec == PLAIN_SPEC:  # the 0.1 layout, read only to seal it
            extra = set(document) - {
                "spec",
                "key_id",
                "stores",
                "quiet_agents",
                "decoys",
            }
            if extra:
                raise DecoyRegistryError(f"unknown fields {sorted(extra)}")
            stores = _stores(document.get("stores"))
            return cls(
                key,
                stores,
                (),
                _decoys(document.get("decoys", []), stores),
                sealed=False,
            )
        if set(document) != {"spec", "key_id", "check", "sealed"}:
            raise DecoyRegistryError(
                "a sealed registry has spec, key_id, check, sealed"
            )
        if document["check"] != key.check:
            raise DecoyRegistryError(
                "the decoy key's derived secret has changed since this registry "
                "was sealed; none of its decoys would match"
            )
        try:
            body = json.loads(key.unseal(str(document["sealed"])))
        except ValueError as exc:
            raise DecoyRegistryError(str(exc)) from exc
        return cls._from_body(body, key)

    @classmethod
    def _from_body(cls, body: Any, key: DecoyKey) -> DecoyRegistry:
        if not isinstance(body, Mapping) or set(body) - {
            "stores",
            "quiet",
            "decoys",
            "scan",
        }:
            raise DecoyRegistryError("the sealed body has stores, quiet, decoys, scan")
        stores = _stores(body.get("stores"))
        scan = body.get("scan", {})
        if not isinstance(scan, Mapping) or set(scan) - {"max_chars", "max_forms"}:
            raise DecoyRegistryError("scan may set max_chars and max_forms")
        return cls(
            key,
            stores,
            _quiet(body.get("quiet"), stores),
            _decoys(body.get("decoys", []), stores),
            _positive(scan.get("max_chars", ScanBudget.max_chars), "scan max_chars"),
            _positive(scan.get("max_forms", ScanBudget.max_forms), "scan max_forms"),
        )

    @classmethod
    def load(cls, path: str | Path, key: DecoyKey) -> DecoyRegistry:
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            raise DecoyRegistryError(f"cannot read {path}: {exc.strerror}") from exc
        try:
            document = json.loads(data)
        except ValueError as exc:
            raise DecoyRegistryError(f"{path} is not JSON: {exc}") from exc
        return cls.from_document(document, key)

    def body(self) -> dict[str, Any]:
        return {
            "stores": {name: s.to_dict() for name, s in sorted(self.stores.items())},
            "quiet": [rule.to_dict() for rule in self.quiet],
            "decoys": [d.to_dict() for d in self.decoys.values()],
            "scan": {"max_chars": self.max_chars, "max_forms": self.max_forms},
        }

    def to_document(self) -> dict[str, Any]:
        """Always sealed (``pv-decoys/0.2``)."""
        plain = json.dumps(self.body(), sort_keys=True, separators=(",", ":"))
        return {
            "spec": DECOY_SPEC,
            "key_id": self.key.key_id,
            "check": self.key.check,
            "sealed": self.key.seal(plain.encode("utf-8")),
        }

    def save(self, path: str | Path) -> None:
        """Write atomically, readable by the owner only."""
        target = Path(path)
        temporary = target.with_name(target.name + ".tmp")
        text = json.dumps(self.to_document(), indent=2, sort_keys=True) + "\n"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
        os.replace(temporary, target)
        self.sealed = True

    # ---- planting ------------------------------------------------------------

    def add_store(self, name: str, **settings: Iterable[str]) -> Store:
        store = Store(
            name,
            frozenset(settings.get("readers", ())),
            frozenset(settings.get("read_capabilities", ())),
            frozenset(settings.get("channels", ())),
        )
        self.stores[name] = store
        return store

    def add_quiet(
        self,
        agent: str,
        capability: str,
        stores: Iterable[str],
        max_per_hour: int = DEFAULT_MAX_PER_HOUR,
    ) -> QuietRule:
        named = frozenset(stores)
        if not named or named - set(self.stores):
            raise DecoyRegistryError("a quiet rule names stores of this registry")
        rule = QuietRule(agent, capability, named, max_per_hour)
        self.quiet = (
            *(r for r in self.quiet if (r.agent, r.capability) != (agent, capability)),
            rule,
        )
        return rule

    def plant(self, kind: str, value: Any, *, store: str, placement: str) -> Decoy:
        """Register one value. Refuses a value already planted anywhere."""
        if store not in self.stores:
            raise DecoyRegistryError(f"unknown store {store!r}")
        digest = self.key.digest_value(kind, value)
        if digest in self.decoys:
            raise DecoyRegistryError("this value is already planted somewhere")
        form = normalize(kind, value)
        assert form is not None  # digest_value refused otherwise
        decoy = Decoy(digest, kind, len(form), store, placement)
        self.decoys[digest] = decoy
        self._index()
        return decoy

    def is_planted(self, kind: str, value: Any) -> bool:
        try:
            return self.key.digest_value(kind, value) in self.decoys
        except ValueError:
            return False

    # ---- lookups -------------------------------------------------------------

    def budget(self) -> ScanBudget:
        return ScanBudget(max_chars=self.max_chars, max_forms=self.max_forms)

    def find(
        self, values: Iterable[Any], budget: ScanBudget | None = None
    ) -> list[Decoy]:
        """The decoys hiding in these JSON values, each once. Raises
        ``ScanTooLargeError`` past the budget."""
        if not self.decoys:
            return []
        budget = budget if budget is not None else self.budget()
        found: dict[str, Decoy] = {}
        for family, form in candidates_in(values, self._wanted, budget):
            decoy = self.decoys.get(self.key.digest(family, form))
            if decoy is not None:
                found[decoy.digest] = decoy
        return sorted(found.values(), key=lambda d: (d.store, d.placement, d.kind))

    def judge(
        self, agent_id: str, capability: str, arguments: Any, decoys: Iterable[Decoy]
    ) -> TripVerdict:
        """What carrying these decoys means for this decide (module doc)."""
        args = arguments if isinstance(arguments, Mapping) else {}
        hits = []
        for decoy in decoys:
            store = self.stores[decoy.store]
            read = store.is_read(capability, args)
            hits.append(Hit(decoy, read, read and agent_id in store.readers))
        if not hits or all(h.expected for h in hits):
            return TripVerdict(NONE, tuple(hits))
        touched = {h.decoy.store for h in hits if not h.expected}
        if not any(h.read and not h.expected for h in hits):
            for rule in self.quiet:
                if (
                    rule.agent == agent_id
                    and rule.capability == capability
                    and touched <= rule.stores
                ):
                    return TripVerdict(SKIP, tuple(hits), quiet=rule)
        return TripVerdict(INCIDENT, tuple(hits))

    def check(
        self,
        agent_id: str,
        capability: str,
        arguments: Any,
        *extra: Any,
    ) -> TripVerdict:
        """``find`` then ``judge``; a request too large to check is REFUSE."""
        try:
            decoys = self.find((arguments, *extra))
        except ScanTooLargeError as exc:
            return TripVerdict(REFUSE, note=str(exc))
        if not decoys:
            return _NOTHING
        return self.judge(agent_id, capability, arguments, decoys)


FILE_ENV = "PV_DECOYS_FILE"


class DecoyGate:
    """The registry the decide path consults, reloaded when its file changes.

    A file that fails to load at start-up refuses start-up, and so does one
    that is not sealed. One that stops loading later keeps the last registry
    that loaded, and the runtime manifest says so: losing every tripwire
    because of a bad edit would be worse than missing the edit.
    """

    def __init__(self, path: str | Path, key: DecoyKey) -> None:
        self.path = Path(path)
        self.key = key
        self._lock = threading.Lock()
        self._registry = self._load()
        self._stamp: tuple[int, int] | None = self._stat()
        self.problem: str | None = None

    def _load(self) -> DecoyRegistry:
        registry = DecoyRegistry.load(self.path, self.key)
        if not registry.sealed:
            raise DecoyRegistryError(
                f"{self.path} is not sealed ({PLAIN_SPEC}); run pv decoys seal"
            )
        return registry

    @classmethod
    def from_env(cls) -> DecoyGate | None:
        path = os.getenv(FILE_ENV, "").strip()
        if not path:
            return None
        ref = os.getenv(KEY_ENV, "").strip()
        if not ref:
            raise DecoyRegistryError(f"{FILE_ENV} is set but {KEY_ENV} is not")
        return cls(path, DecoyKey.from_ref(ref))

    def _stat(self) -> tuple[int, int]:
        st = self.path.stat()
        return (st.st_mtime_ns, st.st_size)

    @property
    def registry(self) -> DecoyRegistry:
        try:
            stamp: tuple[int, int] | None = self._stat()
        except OSError as exc:
            self.problem = (
                f"cannot read the registry: {exc.strerror}; the last registry "
                "that loaded is in use"
            )
            return self._registry
        if stamp != self._stamp:
            with self._lock:
                if stamp != self._stamp:
                    try:
                        self._registry = self._load()
                        self.problem = None
                    except DecoyRegistryError as exc:
                        self.problem = f"{exc}; the last registry that loaded is in use"
                    self._stamp = stamp
        return self._registry

    def check(
        self,
        agent_id: str,
        capability: str,
        arguments: Any,
        *extra: Any,
    ) -> TripVerdict:
        return self.registry.check(agent_id, capability, arguments, *extra)

    def find(self, values: Iterable[Any]) -> list[Decoy]:
        return self.registry.find(values)

    def describe(self) -> dict[str, str]:
        """For /v1/runtime, which agents can read: that decoys are checked,
        never how many or where. Reloads the file first if it changed."""
        self.registry  # noqa: B018 - the reload, and any problem it finds
        detail = (
            f"a sealed registry is attached (key {self.key.key_id[:19]}); a "
            "decide carrying a planted value is refused and its agent suspended"
        )
        if self.problem:
            detail += f"; PROBLEM: {self.problem}"
        return {"status": "attached", "detail": detail}
