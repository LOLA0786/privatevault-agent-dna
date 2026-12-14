"""Where the decoys are, and what touching one means (``pv-decoys/0.1``).

The operator keeps one registry file (``PV_DECOYS_FILE``)::

    {
      "spec": "pv-decoys/0.1",
      "key_id": "sha256:...",              # the decoy key that minted it
      "stores": {
        "crm-leads": {
          "readers": ["collections-agent"],
          "read_capabilities": ["crm.read_lead", "crm.search_leads"],
          "channels": []
        },
        "agent-memory": {"readers": ["planner"], "channels": ["agent-memory"]}
      },
      "quiet_agents": ["reminder-batch"],
      "decoys": [
        {"digest": "<64 hex>", "kind": "phone", "length": 10,
         "store": "crm-leads", "placement": "crm-leads#17"}
      ]
    }

Every decoy is unique to the place it was planted (``placement``), so one
hit names the store that leaked. The file holds keyed hashes only.

What a hit means. A value in a decide's arguments (or the execution
action's resource and parameters) that normalizes to a decoy is:

* nothing, when the decide is a read of the decoy's store (one of its
  ``read_capabilities``, or ``channel.read`` of one of its ``channels``) by
  one of its ``readers``: an agent that works with a store will read what
  is planted in it;
* a quiet stop, when the decide is not a read and the agent is one of
  ``quiet_agents``: the bank's own batch work (a reminder run, a statement
  run) that would otherwise act on a fake record. No incident;
* an incident otherwise: any other use, and any read by an agent with no
  reason to read that store.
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
    DecoyKey,
    candidates_in,
    normalize,
)

CHANNEL_READ = "channel.read"
NONE, SKIP, INCIDENT = "none", "skip", "incident"


class DecoyRegistryError(ValueError):
    """The registry file is missing, malformed, or minted under another key."""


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
        return capability == CHANNEL_READ and arguments.get("channel") in self.channels

    def to_dict(self) -> dict[str, Any]:
        return {
            "readers": sorted(self.readers),
            "read_capabilities": sorted(self.read_capabilities),
            "channels": sorted(self.channels),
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
    action: str  # NONE, SKIP or INCIDENT
    hits: tuple[Hit, ...] = ()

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


@dataclass
class DecoyRegistry:
    """A validated registry, bound to the key that minted it."""

    key: DecoyKey
    stores: dict[str, Store] = field(default_factory=dict)
    quiet_agents: frozenset[str] = frozenset()
    decoys: dict[str, Decoy] = field(default_factory=dict)  # by digest

    def __post_init__(self) -> None:
        self._index()

    def _index(self) -> None:
        lengths: dict[str, set[int]] = {}
        for decoy in self.decoys.values():
            lengths.setdefault(KIND_FAMILY[decoy.kind], set()).add(decoy.length)
        self._wanted = {family: frozenset(ls) for family, ls in lengths.items()}

    # ---- the file ----------------------------------------------------------

    @classmethod
    def from_document(cls, document: Any, key: DecoyKey) -> DecoyRegistry:  # noqa: C901
        if not isinstance(document, Mapping):
            raise DecoyRegistryError("a decoy registry is a JSON object")
        if document.get("spec") != DECOY_SPEC:
            raise DecoyRegistryError(f"spec must be {DECOY_SPEC!r}")
        extra = set(document) - {"spec", "key_id", "stores", "quiet_agents", "decoys"}
        if extra:
            raise DecoyRegistryError(f"unknown fields {sorted(extra)}")
        if document.get("key_id") != key.key_id:
            raise DecoyRegistryError(
                "the registry was minted under another decoy key "
                f"({document.get('key_id')!r}, this runtime has {key.key_id}); "
                "none of its decoys would match"
            )
        raw_stores = document.get("stores")
        if not isinstance(raw_stores, Mapping) or not raw_stores:
            raise DecoyRegistryError("stores must be a non-empty object")
        stores: dict[str, Store] = {}
        for name, raw in raw_stores.items():
            if not isinstance(name, str) or not name or name != name.strip():
                raise DecoyRegistryError(f"store name {name!r} is not usable")
            if not isinstance(raw, Mapping) or set(raw) - {
                "readers",
                "read_capabilities",
                "channels",
            }:
                raise DecoyRegistryError(
                    f"store {name!r} may set readers, read_capabilities and channels"
                )
            stores[name] = Store(
                name,
                _names(raw.get("readers"), f"store {name!r} readers"),
                _names(
                    raw.get("read_capabilities"), f"store {name!r} read_capabilities"
                ),
                _names(raw.get("channels"), f"store {name!r} channels"),
            )
        quiet = _names(document.get("quiet_agents"), "quiet_agents")
        raw_decoys = document.get("decoys", [])
        if not isinstance(raw_decoys, list):
            raise DecoyRegistryError("decoys must be a list")
        decoys: dict[str, Decoy] = {}
        for index, raw in enumerate(raw_decoys):
            where = f"decoy {index}"
            if not isinstance(raw, Mapping) or set(raw) != {
                "digest",
                "kind",
                "length",
                "store",
                "placement",
            }:
                raise DecoyRegistryError(
                    f"{where} must have exactly digest, kind, length, store, placement"
                )
            if not _is_hex64(raw["digest"]):
                raise DecoyRegistryError(f"{where}: digest must be 64 lowercase hex")
            if raw["kind"] not in KINDS:
                raise DecoyRegistryError(f"{where}: unknown kind {raw['kind']!r}")
            length = raw["length"]
            if isinstance(length, bool) or not isinstance(length, int) or length < 1:
                raise DecoyRegistryError(f"{where}: length must be a positive integer")
            if raw["store"] not in stores:
                raise DecoyRegistryError(f"{where}: unknown store {raw['store']!r}")
            placement = raw["placement"]
            if not isinstance(placement, str) or not placement:
                raise DecoyRegistryError(f"{where}: placement must be a non-empty name")
            if raw["digest"] in decoys:
                raise DecoyRegistryError(
                    f"{where}: the same value is planted twice; a decoy must be "
                    "unique to where it is planted"
                )
            decoys[raw["digest"]] = Decoy(
                raw["digest"], raw["kind"], length, raw["store"], placement
            )
        return cls(key, stores, quiet, decoys)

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

    def to_document(self) -> dict[str, Any]:
        return {
            "spec": DECOY_SPEC,
            "key_id": self.key.key_id,
            "stores": {name: s.to_dict() for name, s in sorted(self.stores.items())},
            "quiet_agents": sorted(self.quiet_agents),
            "decoys": [d.to_dict() for d in self.decoys.values()],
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

    def find(self, values: Iterable[Any]) -> list[Decoy]:
        """The decoys hiding in these JSON values, each once."""
        if not self.decoys:
            return []
        found: dict[str, Decoy] = {}
        for family, form in candidates_in(values, self._wanted):
            decoy = self.decoys.get(self.key.digest(family, form))
            if decoy is not None:
                found[decoy.digest] = decoy
        return sorted(found.values(), key=lambda d: (d.store, d.placement, d.kind))

    def check(
        self,
        agent_id: str,
        capability: str,
        arguments: Mapping[str, Any] | None,
        *extra: Any,
    ) -> TripVerdict:
        """What a decide carrying these values means (see the module doc)."""
        args = arguments if isinstance(arguments, Mapping) else {}
        decoys = self.find((args, *extra))
        if not decoys:
            return _NOTHING
        hits = []
        for decoy in decoys:
            store = self.stores[decoy.store]
            read = store.is_read(capability, args)
            hits.append(Hit(decoy, read, read and agent_id in store.readers))
        if all(h.expected for h in hits):
            return TripVerdict(NONE, tuple(hits))
        if (
            all(h.expected or not h.read for h in hits)
            and agent_id in self.quiet_agents
        ):
            return TripVerdict(SKIP, tuple(hits))
        return TripVerdict(INCIDENT, tuple(hits))

    def describe(self) -> str:
        return (
            f"{len(self.decoys)} decoy(s) in {len(self.stores)} store(s), "
            f"{len(self.quiet_agents)} quiet agent(s), key {self.key.key_id[:19]}"
        )


FILE_ENV = "PV_DECOYS_FILE"


class DecoyGate:
    """The registry the decide path consults, reloaded when its file changes.

    A file that fails to load at start-up refuses start-up. One that stops
    loading later keeps the last registry that loaded, and the runtime
    manifest says so: losing every tripwire because of a bad edit would be
    worse than missing the edit.
    """

    def __init__(self, path: str | Path, key: DecoyKey) -> None:
        self.path = Path(path)
        self.key = key
        self._lock = threading.Lock()
        self._registry = DecoyRegistry.load(self.path, key)
        self._stamp: tuple[int, int] | None = self._stat()
        self.problem: str | None = None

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
                f"cannot read {self.path}: {exc.strerror}; the last registry that "
                "loaded is in use"
            )
            return self._registry
        if stamp != self._stamp:
            with self._lock:
                if stamp != self._stamp:
                    try:
                        self._registry = DecoyRegistry.load(self.path, self.key)
                        self.problem = None
                    except DecoyRegistryError as exc:
                        self.problem = f"{exc}; the last registry that loaded is in use"
                    self._stamp = stamp
        return self._registry

    def check(
        self,
        agent_id: str,
        capability: str,
        arguments: Mapping[str, Any] | None,
        *extra: Any,
    ) -> TripVerdict:
        return self.registry.check(agent_id, capability, arguments, *extra)

    def find(self, values: Iterable[Any]) -> list[Decoy]:
        return self.registry.find(values)

    def describe(self) -> dict[str, str]:
        detail = (
            f"{self.registry.describe()} from {self.path}; a decide carrying a "
            "planted value is blocked and its agent suspended, except reads by "
            "a store's readers and quiet stops for quiet agents"
        )
        if self.problem:
            detail += f"; PROBLEM: {self.problem}"
        return {"status": "attached", "detail": detail}
