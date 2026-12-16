"""Deny URL targets that point at internal or cloud-metadata addresses.

The live monitor runs this before a tool call. A fetch whose argument is
``http://169.254.169.254/`` is a block, with the reason naming the address
class. Customer policy can name exceptions (``network.allow_targets``) or
turn the guard off (``network.block_internal_targets: false``).

Shell commands are left to the shell guard: a curl inside ``shell.exec``
is not classified again here.

What this does not see is stated in ``docs/WHAT-WE-DO-NOT-CLAIM.md``.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import unicodedata
import urllib.parse
from collections.abc import Mapping
from typing import Any

from agent_dna.advisory import Severity
from agent_dna.decision import Decision, DecisionResult
from agent_dna.policy.schema import NetworkPolicy
from agent_dna.trace import AgentAction

TRIGGERED_BY_URL = "url_guard"
# Whole-string keys that are a URL even without a scheme.
URL_KEYS = frozenset(
    {"url", "uri", "href", "endpoint", "target_url", "page_url", "fetch_url"}
)
METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
# Cloud metadata addresses that are not all inside a private range
# (100.100.100.200 is Alibaba's and is otherwise a public-looking address).
METADATA_IPS = frozenset(
    {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"}
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_6TO4 = ipaddress.ip_network("2002::/16")
# Proxies that answer every name from 198.18.0.0/15. A name resolving
# there is public; a URL written with that address is still private.
FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_CLASS_RANK = ("metadata", "link-local", "loopback", "private", "public")
_BLOCKED = frozenset(
    {"metadata", "link-local", "loopback", "private", "unresolved", "invalid"}
)
_CLASS_WORDS = {
    "metadata": "cloud-metadata",
    "link-local": "link-local",
    "loopback": "loopback",
    "private": "private",
    "unresolved": "unresolved",
    "invalid": "invalid",
}
DNS_TIMEOUT_S = 1.0
_MAX_TARGETS = 64
_MAX_DEPTH = 32


def resolve_host(host: str) -> list[str] | None:
    """Addresses for ``host``, or None when the lookup does not finish.

    None and an empty list are both treated as internal: a name whose
    address is unknown is not a public URL.
    """
    found: list[str] = []

    def run() -> None:
        try:
            for info in socket.getaddrinfo(host, None):
                found.append(str(info[4][0]).split("%", 1)[0])
        except (OSError, UnicodeError, ValueError):
            pass

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(DNS_TIMEOUT_S)
    if worker.is_alive():
        return None
    return list(dict.fromkeys(found))


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = host.split("%", 1)[0]
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(text)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.inet_aton(text))
        except (OSError, ValueError):
            return None
    if isinstance(ip, ipaddress.IPv6Address):
        return _embedded_ipv4(ip) or ip
    return ip


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """IPv4 address an IPv6 form stands for: mapped, compatible, NAT64, 6to4."""
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    value = int(ip)
    if ip in _NAT64 or (value >> 32 == 0 and value > 1):
        return ipaddress.IPv4Address(value & 0xFFFFFFFF)
    if ip in _6TO4:
        return ipaddress.IPv4Address((value >> 80) & 0xFFFFFFFF)
    return None


def _ip_class(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if str(ip) in METADATA_IPS:
        return "metadata"
    if ip.is_link_local:
        return "link-local"
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    if ip.is_private or ip.is_reserved or ip.is_multicast:
        return "private"
    return "public"


def _metadata_name(host: str) -> bool:
    return any(host == name or host.endswith("." + name) for name in METADATA_HOSTS)


def _loopback_name(host: str) -> bool:
    return host == "localhost" or host.endswith(".localhost")


def _clean(value: str) -> str:
    text = unicodedata.normalize("NFKC", value).strip()
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.replace("\\", "/")


def _host_of(value: str) -> str | None:
    text = _clean(value)
    if not text:
        return None
    if "://" not in text and not text.startswith("//"):
        text = "//" + text
    try:
        host = urllib.parse.urlsplit(text).hostname
    except ValueError:
        return None
    if not host:
        return None
    return host.rstrip(".").lower().split("%", 1)[0]


def _is_url(value: str) -> bool:
    """The whole string is a URL, not a sentence that mentions one."""
    text = value.strip()
    if text.startswith("//"):
        return True
    scheme, sep, _rest = text.partition("://")
    return (
        bool(sep)
        and " " not in scheme
        and scheme.replace("+", "").replace(".", "").isalnum()
    )


def _ip_shaped(value: str) -> bool:
    text = value.strip()
    if any(ch.isspace() for ch in text):
        return False
    return "." in text or ":" in text or text.lower().startswith("0x")


def _consider(node: str, field_name: str | None) -> bool:
    if _is_url(node):
        return True
    hostish = _clean(node).lower().rstrip(".")
    if not hostish or any(ch.isspace() for ch in hostish):
        return False
    named = _metadata_name(hostish) or _loopback_name(hostish)
    if field_name in URL_KEYS and (
        _ip_shaped(node) or "." in node or ":" in node or named
    ):
        return True
    return named and "." in hostish


def _children(node: Any, field_name: str | None) -> list[tuple[str | None, Any]] | None:
    if isinstance(node, Mapping):
        return [(str(key).lower(), child) for key, child in node.items()]
    if isinstance(node, list):
        return [(field_name, child) for child in node]
    return None


def _walk(
    found: list[tuple[str, bool]], node: Any, field_name: str | None, level: int
) -> None:
    if len(found) >= _MAX_TARGETS:
        return
    if level > _MAX_DEPTH:
        found.append(("", True))
        return
    if isinstance(node, str):
        if _consider(node, field_name):
            found.append((node, True))
        return
    children = _children(node, field_name)
    if children is None:
        return
    for name, child in children:
        _walk(found, child, name, level + 1)


def iter_targets(
    value: Any, key: str | None = None, depth: int = 0
) -> list[tuple[str, bool]]:
    """``(text, forced)`` URL targets under ``value``.

    A full list means the walk hit ``_MAX_TARGETS`` and stopped. The caller
    denies that action rather than ignoring the rest.
    """
    found: list[tuple[str, bool]] = []
    _walk(found, value, key, depth)
    return found


def _allowed(
    host: str,
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    policy: NetworkPolicy,
) -> bool:
    if host in policy.allow_hosts:
        return True
    if not ips:
        return False
    return all(_ip_allowed(ip, policy) for ip in ips)


def _ip_allowed(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, policy: NetworkPolicy
) -> bool:
    if str(ip) in policy.allow_hosts:
        return True
    return any(ip in network for network in policy.allow_networks)


def _note(
    parsed: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    classes: set[str],
) -> None:
    ips.append(parsed)
    if isinstance(parsed, ipaddress.IPv4Address) and parsed in FAKE_IP_NET:
        classes.add("public")
    else:
        classes.add(_ip_class(parsed))


def _worst(
    classes: set[str], ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address]
) -> tuple[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    if not ips:
        return "unresolved", []
    for kind in _CLASS_RANK:
        if kind in classes:
            return kind, ips
    return "unresolved", []


def _classify(
    host: str,
) -> tuple[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    if _metadata_name(host):
        return "metadata", []
    if _loopback_name(host):
        return "loopback", []
    literal = _ip(host)
    if literal is not None:
        return _ip_class(literal), [literal]
    resolved = resolve_host(host)
    # A name that does not resolve is not denied. Callbacks and sealed
    # service names often do not resolve from the decide host, and treating
    # them as internal would refuse ordinary work. A name that resolves to
    # an internal address is denied.
    if not resolved:
        return "unknown", []
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    classes: set[str] = set()
    for address in resolved:
        parsed = _ip(address)
        if parsed is not None:
            _note(parsed, ips, classes)
    return _worst(classes, ips)


def _show(raw: str) -> str:
    text = raw.strip()
    try:
        parts = urllib.parse.urlsplit(text if "://" in text else "//" + text)
    except ValueError:
        parts = None
    if parts is not None and parts.hostname:
        host = parts.hostname
        port = f":{parts.port}" if parts.port else ""
        path = parts.path or ""
        scheme = (parts.scheme + "://") if parts.scheme else ""
        text = f"{scheme}{host}{port}{path}"
    if len(text) > 180:
        return text[:177] + "..."
    return text


def _finding(
    raw: str,
    host: str,
    kind: str,
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> str:
    word = _CLASS_WORDS.get(kind, kind)
    where = host or _show(raw)
    if kind == "invalid":
        return f"{_show(raw)} is not a usable URL"
    if kind == "unresolved":
        return f"{_show(raw)} ({where}) did not resolve"
    via = ""
    if ips and str(ips[0]) != host:
        via = f" (resolves to {ips[0]})"
    return f"{_show(raw)} is a {word} address{via}"


def _bound_literals(evidence: Mapping[str, Any] | None) -> list[str]:
    """Sealed destinations that are already an address, with no DNS lookup.

    A hostname such as ``example.test`` is not checked here: resolving every
    sealed destination would turn an unknown name into a refusal. IP literals,
    metadata names and localhost are refused without a lookup.
    """
    if not isinstance(evidence, Mapping):
        return []
    bound = evidence.get("bound")
    if not isinstance(bound, Mapping):
        return []
    dest = bound.get("destination")
    if not isinstance(dest, str) or not dest.strip():
        return []
    host = _host_of(dest)
    if host is None:
        return []
    if _ip(host) is not None or _metadata_name(host) or _loopback_name(host):
        return [dest]
    return []


def _shell_capability(capability: str) -> bool:
    from agent_dna.shell_guard import shell_capabilities

    return capability in shell_capabilities()


def block_internal_targets(
    action: AgentAction,
    network: NetworkPolicy | None = None,
    evidence: Mapping[str, Any] | None = None,
) -> DecisionResult | None:
    """BLOCK when a URL argument targets an internal address, else None.

    None means the guard has nothing to add. An existing verdict is left
    to the caller. Shell capabilities are not scanned.
    """
    policy = network if network is not None else NetworkPolicy()
    if not policy.block_internal_targets or _shell_capability(action.capability):
        return None
    targets = iter_targets(action.arguments or {})
    targets += [(item, True) for item in _bound_literals(evidence)]
    if len(targets) >= _MAX_TARGETS:
        return _block(
            action,
            "more URL targets than the guard will check "
            f"({_MAX_TARGETS}); the action is denied",
        )
    findings: list[str] = []
    for raw, forced in targets:
        if not raw:
            return _block(
                action,
                "a URL target was nested too deeply to check; the action is denied",
            )
        host = _host_of(raw) if raw else None
        if host is None:
            if forced and raw.strip():
                findings.append(_finding(raw, "", "invalid", []))
            continue
        kind, ips = _classify(host)
        if kind not in _BLOCKED:
            continue
        if _allowed(host, ips, policy):
            continue
        findings.append(_finding(raw, host, kind, ips))
    if not findings:
        return None
    return _block(action, "; ".join(findings))


def _block(action: AgentAction, detail: str) -> DecisionResult:
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by=TRIGGERED_BY_URL,
        reason=(
            f"{TRIGGERED_BY_URL}: {detail}. Private, loopback, link-local and "
            "cloud-metadata URL targets are denied. Allow a host in the policy "
            "network.allow_targets list, or set network.block_internal_targets "
            "to false to turn this guard off"
        ),
        capability=action.capability,
        agent_id=action.agent_id,
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )
