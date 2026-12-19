"""
Policy rule schema — the data shape a customer's policy file must
follow. Deliberately minimal: a rule matches on capability (required)
and optionally agent_id, then either always fires or evaluates one
condition against the action's arguments or supplied evidence.

Evidence-honesty rule, same as every other precedence level: if a
rule's condition references a field that isn't present, that rule is
SKIPPED -- never treated as passed or failed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

VALID_OPERATORS = {
    ">",
    ">=",
    "<",
    "<=",
    "==",
    "!=",
    "in",
    "not_in",
    # list fields (e.g. evidence.shell.executables):
    "any_in",  # some element is in value (blocklist)
    "any_not_in",  # some element is outside value (allowlist)
}
VALID_OUTCOMES = {"block", "require_approval"}


@dataclass
class PolicyCondition:
    field: str  # dotted path, e.g. "arguments.amount"
    operator: str
    value: Any

    def __post_init__(self):
        if self.operator not in VALID_OPERATORS:
            raise ValueError(
                f"invalid operator {self.operator!r}, must be one of "
                f"{sorted(VALID_OPERATORS)}"
            )


@dataclass
class PolicyRule:
    id: str
    capability: str  # exact match; "*" matches any capability
    outcome: str  # "block" or "require_approval"
    reason: str
    agent_id: str | None = None  # None = applies to all agents
    condition: PolicyCondition | None = None  # None = always fires
    # when capability/agent match

    def __post_init__(self):
        if self.outcome not in VALID_OUTCOMES:
            raise ValueError(
                f"invalid outcome {self.outcome!r} for rule {self.id!r}, "
                f"must be one of {sorted(VALID_OUTCOMES)}"
            )


@dataclass(frozen=True)
class NetworkPolicy:
    """SSRF guard settings from the policy file's ``network`` object.

    Absent means the default: deny URL targets that are private, loopback,
    link-local or cloud-metadata. ``block_internal_targets: false`` is the
    explicit opt-out. ``allow_targets`` names hosts, IPs or CIDRs that may
    be internal anyway.
    """

    block_internal_targets: bool = True
    allow_hosts: frozenset[str] = field(default_factory=frozenset)
    allow_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()


def _allow_entry(
    raw: object, index: int
) -> tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"network.allow_targets[{index}] must be a non-empty string")
    text = raw.strip().rstrip(".").lower()
    if "://" in text or ("/" in text and not _looks_like_cidr(text)):
        raise ValueError(
            f"network.allow_targets[{index}] must be a host, IP or CIDR, "
            f"not a URL ({raw!r})"
        )
    if _looks_like_cidr(text):
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"network.allow_targets[{index}] is not a CIDR ({raw!r})"
            ) from exc
        if network.prefixlen == 0:
            raise ValueError(
                f"network.allow_targets[{index}] covers every address ({raw!r}); "
                "set network.block_internal_targets to false to turn the guard off"
            )
        return "", network
    try:
        return str(ipaddress.ip_address(text)), None
    except ValueError:
        pass
    if any(c.isspace() or c in "@/\\" for c in text):
        raise ValueError(f"network.allow_targets[{index}] is not a host ({raw!r})")
    return text, None


def _looks_like_cidr(text: str) -> bool:
    if text.count("/") != 1:
        return False
    left, right = text.split("/", 1)
    return (
        bool(right)
        and right.isdigit()
        and (":" in left or "." in left or left.isdigit())
    )


def parse_network(raw: object) -> NetworkPolicy:
    """The ``network`` object, or the default when the key is absent."""
    if raw is None:
        return NetworkPolicy()
    if not isinstance(raw, dict):
        raise ValueError("network must be an object")
    unknown = set(raw) - {"block_internal_targets", "allow_targets"}
    if unknown:
        raise ValueError("network has unknown keys: " + ", ".join(sorted(unknown)))
    block = raw.get("block_internal_targets", True)
    if not isinstance(block, bool):
        raise ValueError("network.block_internal_targets must be true or false")
    allow = raw.get("allow_targets", [])
    if not isinstance(allow, list):
        raise ValueError("network.allow_targets must be a list")
    hosts: set[str] = set()
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for index, entry in enumerate(allow):
        host, network = _allow_entry(entry, index)
        if network is not None:
            networks.append(network)
        elif host:
            hosts.add(host)
    return NetworkPolicy(
        block_internal_targets=block,
        allow_hosts=frozenset(hosts),
        allow_networks=tuple(networks),
    )


@dataclass
class PolicyDocument:
    policies: list[PolicyRule] = field(default_factory=list)
    version: str = "1.0"
    network: NetworkPolicy = field(default_factory=NetworkPolicy)

    def validate_ids_unique(self) -> None:
        ids = [p.id for p in self.policies]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate policy IDs: {sorted(dupes)}")


def parse_policy_dict(raw: dict[str, Any]) -> PolicyDocument:
    """Parse a raw dict (loaded from YAML/JSON) into a validated
    PolicyDocument. Raises ValueError with a specific message on any
    malformed rule -- fails loudly at load time, never silently."""
    rules = []
    for i, p in enumerate(raw.get("policies", [])):
        if "id" not in p:
            raise ValueError(f"policy at index {i} missing required field 'id'")
        if "capability" not in p:
            raise ValueError(f"policy {p.get('id', f'#{i}')} missing 'capability'")
        if "outcome" not in p:
            raise ValueError(f"policy {p['id']} missing 'outcome'")
        if "reason" not in p:
            raise ValueError(f"policy {p['id']} missing 'reason'")

        condition = None
        if "condition" in p and p["condition"] is not None:
            c = p["condition"]
            for req in ("field", "operator", "value"):
                if req not in c:
                    raise ValueError(f"policy {p['id']}'s condition missing '{req}'")
            condition = PolicyCondition(
                field=c["field"], operator=c["operator"], value=c["value"]
            )

        rules.append(
            PolicyRule(
                id=p["id"],
                capability=p["capability"],
                outcome=p["outcome"],
                reason=p["reason"],
                agent_id=p.get("agent_id"),
                condition=condition,
            )
        )

    try:
        network = parse_network(raw.get("network"))
    except ValueError as exc:
        raise ValueError(f"policy network: {exc}") from exc
    doc = PolicyDocument(
        policies=rules, version=raw.get("version", "1.0"), network=network
    )
    doc.validate_ids_unique()
    return doc
