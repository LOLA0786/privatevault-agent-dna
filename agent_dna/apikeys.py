"""
API key auth for the pilot deployment. Deliberately minimal:

* Keys are NEVER stored — only SHA-256 hashes, loaded from a JSON file
  (PV_API_KEYS_FILE): {"<sha256-hex>": <name-or-entry>, ...}
* generate_key() prints the key ONCE and returns the hash to store.
* No JWT, no tenants — single-enterprise pilot scope. Multi-tenancy is
  not built.
* If PV_API_KEYS_FILE is unset, auth is DISABLED and the server says
  so loudly at startup — never silently open in a configured pilot.

SCOPE (added for third-party audit access):
* A key file entry can be a plain string (the key's name) -- this
  means scope="full", identical to every key before this feature
  existed. Fully backward compatible; no existing key file needs to
  change.
* A key file entry can instead be an object:
    {"name": "auditor-key-1", "scope": "audit"}
  scope="audit" means the key is valid ONLY for read-only audit
  endpoints (chain verification, audit export) -- never for
  /v1/decide or anything that exercises enforcement authority. This
  is the credential an operator hands to a third-party auditor who
  should be able to verify the audit trail without ever being able
  to act as (or impersonate the authority of) the runtime itself.
* scope="messages" (ADR 0063) is valid ONLY for reading and erasing
  kept channel messages, one at a time. It is the one scope a "full"
  key does not include: running the runtime is not a licence to read
  what agents said to each other, so the operator issues this key to
  whoever may.
* scope="decoys:report" (ADR 0068) is valid ONLY for reporting a decoy
  sighting, and the answer is the same whatever was reported: the key the
  payout simulator and the bank's mail, SMS and payment systems hold.
* scope="decoys:read" (ADR 0068) is valid ONLY for reading decoy incidents:
  the security team's key. A "full" key includes neither: an agent that
  could ask whether a value is planted could test what it stole before
  using it.
* scope="guards:report" (ADR 0078) is valid ONLY for a guard's reports; the
  key's name is the guard's id. scope="guards:read" is valid ONLY for listing
  open findings and handing in a person's signed approval to clear them. A
  "full" key includes neither: an agent does not learn whom a guard reported.
* scope="peers:exchange" (ADR 0072) is valid ONLY for exchanging signed
  checkpoints: the key another organisation holds. It reads no record.
* scope="revocations:read" (ADR 0087) is valid ONLY for the list of stopped
  agents and permits: the key of a gate at another company. An "audit" key
  opens that list too, and with it every record.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path

from agent_dna.identity import fold_agent_id, identity_collisions

KEYS_ENV = "PV_API_KEYS_FILE"
DECOYS_REPORT_SCOPE = "decoys:report"
DECOYS_READ_SCOPE = "decoys:read"
PEERS_SCOPE = "peers:exchange"
GUARDS_REPORT_SCOPE = "guards:report"
GUARDS_READ_SCOPE = "guards:read"
REVOCATIONS_SCOPE = "revocations:read"
VALID_SCOPES = {
    "full",
    "audit",
    "messages",
    DECOYS_REPORT_SCOPE,
    DECOYS_READ_SCOPE,
    PEERS_SCOPE,
    GUARDS_REPORT_SCOPE,
    GUARDS_READ_SCOPE,
    REVOCATIONS_SCOPE,
}
# PR 295 had one "decoys" scope; it answered whether a reported value was
# planted, so it is refused rather than mapped to either half.
_RETIRED_SCOPES = {
    "decoys": 'the "decoys" scope was split into "decoys:report" and '
    '"decoys:read" (ADR 0068); issue a new key for each use',
}


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def generate_key(name: str, scope: str = "full") -> dict[str, str]:
    """scope="full": normal operator key, all endpoints.
    scope="audit": read-only, verify/export endpoints only -- the
    credential to hand a third-party auditor.
    scope="messages": kept channel messages only (ADR 0063).
    scope="decoys:report" / "decoys:read": report decoy sightings / read
    decoy incidents, and nothing else (ADR 0068).
    scope="peers:exchange": exchange checkpoints with this organisation, and
    nothing else (ADR 0072).
    scope="guards:report" / "guards:read": a guard's reports / open findings and
    clearing them with a person's approval, and nothing else (ADR 0078).
    scope="revocations:read": the list of stopped agents, for a gate at another
    company, and nothing else (ADR 0087)."""
    if scope in _RETIRED_SCOPES:
        raise ValueError(_RETIRED_SCOPES[scope])
    if scope not in VALID_SCOPES:
        raise ValueError(f"scope must be one of {VALID_SCOPES}, got {scope!r}")
    key = f"pv_{secrets.token_urlsafe(32)}"
    return {"key": key, "hash": _hash(key), "name": name, "scope": scope}


def _normalize_entry(entry: str | dict) -> dict[str, str]:
    """A plain string entry means scope=full (backward compatible with
    every key file that predates the scope concept). A dict entry can
    declare an explicit scope."""
    if isinstance(entry, str):
        return {"name": entry, "scope": "full"}
    name = entry.get("name")
    scope = entry.get("scope", "full")
    if not name:
        raise ValueError(f"key entry missing 'name': {entry}")
    if scope in _RETIRED_SCOPES:
        raise ValueError(f"key entry {name!r}: {_RETIRED_SCOPES[scope]}")
    if scope not in VALID_SCOPES:
        raise ValueError(
            f"key entry {name!r} has invalid scope {scope!r}, "
            f"must be one of {VALID_SCOPES}"
        )
    return {"name": name, "scope": scope}


class ApiKeyRegistry:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.getenv(KEYS_ENV)
        self._entries: dict[str, dict[str, str]] = {}
        self.enabled = False
        if self.path:
            data = json.loads(Path(self.path).read_text())
            if not isinstance(data, dict) or not data:
                raise ValueError(f"{self.path}: expected non-empty hash->entry map")
            self._entries = {h: _normalize_entry(v) for h, v in data.items()}
            collisions = identity_collisions(e["name"] for e in self._entries.values())
            if collisions:
                # Two different names that are one identity after case and
                # Unicode folding would let one agent appear as two to the
                # maker != checker and separation-of-duties checks.
                raise ValueError(
                    f"{self.path}: key names collide after identity "
                    f"normalization: {collisions}"
                )
            self.enabled = True

    def scopes_by_name(self) -> dict[str, set[str]]:
        """What each key's holder may do, by folded name."""
        held: dict[str, set[str]] = {}
        for entry in self._entries.values():
            held.setdefault(fold_agent_id(entry["name"]), set()).add(entry["scope"])
        return held

    @staticmethod
    def fingerprint(key: str) -> str:
        """What the key file and the records know a key by. A plain hash is enough:
        generate_key makes keys of 32 random bytes, which nobody can guess."""
        return _hash(key)

    def verify(self, key: str | None) -> str | None:
        """Returns the key's name if valid, None otherwise. Unchanged
        behavior from before scope existed -- callers that only care
        about 'is this a valid key' are unaffected."""
        entry = self._verify_entry(key)
        return entry["name"] if entry else None

    def _verify_entry(self, key: str | None) -> dict[str, str] | None:
        if not key:
            return None
        return self._entries.get(_hash(key))

    def verify_scope(self, key: str | None, required_scope: str) -> str | None:
        """Returns the key's name if valid AND its scope satisfies the
        requirement, None otherwise. A "full" scope key satisfies any
        requirement (an operator can do everything an auditor can).
        An "audit" scope key satisfies ONLY an "audit" requirement --
        it must never be accepted where "full" (enforcement) access
        is required."""
        entry = self._verify_entry(key)
        if entry is None:
            return None
        if entry["scope"] == "full":
            return entry["name"]
        if entry["scope"] == required_scope:
            return entry["name"]
        return None

    def verify_exact_scope(self, key: str | None, scope: str) -> str | None:
        """The key's name if it is valid and its scope is exactly ``scope``.

        For the messages scope (ADR 0063): a "full" key does not satisfy it,
        unlike every other requirement."""
        entry = self._verify_entry(key)
        if entry is None or entry["scope"] != scope:
            return None
        return entry["name"]
