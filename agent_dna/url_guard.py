"""Deny network URL targets that are internal or cloud-metadata addresses.

The live monitor runs this before a tool call. A fetch whose argument is
``http://169.254.169.254/`` is a block, and the reason names the class.
Decimal, hex and octal IPv4, IPv4 written inside IPv6, and the Node fetch
spellings ``http:/169.254.169.254`` and ``http:169.254.169.254`` are the
same address. The host is percent-decoded before it is read; ``%`` is a
zone id only inside IPv6 brackets.

Only network schemes are checked (http, https, ws, wss, ftp, gopher and
the same with a trailing s). ``file:`` and ``postgresql:`` are not.
Names are not resolved on the decide path: a hostname is denied only when
it is a known metadata or localhost name. Shell commands are left to the
shell guard. The sealed ``evidence.bound.destination`` is the system of
record and is not checked here.

The walk stops at 32 levels and does not treat that limit as a block.
What this does not see is stated in ``docs/WHAT-WE-DO-NOT-CLAIM.md``.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
import urllib.parse
from collections.abc import Mapping
from typing import Any

from agent_dna.advisory import Severity
from agent_dna.decision import Decision, DecisionResult
from agent_dna.policy.schema import NetworkPolicy
from agent_dna.trace import AgentAction

TRIGGERED_BY_URL = "url_guard"
# Fields that are a URL or a host even without a scheme.
URL_KEYS = frozenset(
    {
        "url",
        "uri",
        "href",
        "endpoint",
        "target_url",
        "page_url",
        "fetch_url",
        "host",
        "base_url",
        "webhook_url",
    }
)
# Scheme-less values are read as hosts only under these keys.
_SCHEMELESS_KEYS = frozenset(
    {
        "base_url",
        "webhook_url",
        "host",
        "url",
        "uri",
        "href",
        "endpoint",
        "target_url",
        "page_url",
        "fetch_url",
    }
)
NETWORK_SCHEMES = frozenset(
    {"http", "https", "ws", "wss", "ftp", "ftps", "gopher", "gophers"}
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
METADATA_IPS = frozenset(
    {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"}
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_SITE_LOCAL = ipaddress.ip_network("fec0::/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_6TO4 = ipaddress.ip_network("2002::/16")
_BLOCKED = frozenset({"metadata", "link-local", "loopback", "private", "invalid"})
_CLASS_WORDS = {
    "metadata": "cloud-metadata",
    "link-local": "link-local",
    "loopback": "loopback",
    "private": "private",
    "invalid": "invalid",
}
_MAX_TARGETS = 64
_MAX_DEPTH = 32
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$", re.DOTALL)


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = host
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
        if "%" in text:
            text = text.split("%", 1)[0]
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
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return "private"
    if isinstance(ip, ipaddress.IPv6Address) and ip in _SITE_LOCAL:
        return "private"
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


def _percent_decode(text: str) -> str:
    """Decode %XX a few times. A zone id is not decoded away first."""
    current = text
    for _ in range(4):
        decoded = urllib.parse.unquote(current)
        if decoded == current:
            return current
        current = decoded
    return current


def _scheme_and_rest(text: str) -> tuple[str | None, str]:
    match = _SCHEME.match(text)
    if match is None:
        return None, text
    return match.group(1).lower(), match.group(2)


def _hostport(rest: str) -> str:
    """The authority of a network URL, after ``http:``, ``http:/`` or ``http://``."""
    if rest.startswith("//"):
        rest = rest[2:]
    elif rest.startswith("/"):
        rest = rest[1:]
    rest = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in rest:
        rest = rest.rsplit("@", 1)[1]
    return rest


def _decode_host(hostport: str) -> str:
    """Percent-decode, then drop an IPv6 zone id inside brackets."""
    if hostport.startswith("["):
        end = hostport.find("]")
        inside = hostport[1:end] if end != -1 else hostport[1:]
        inside = _percent_decode(inside)
        if "%" in inside:
            inside = inside.split("%", 1)[0]
        return inside.rstrip(".").lower()
    host = _percent_decode(hostport)
    if host.startswith("[") and host.endswith("]"):
        return _decode_host(host)
    # A port stays; urlsplit-style: strip :port when it is numeric and not IPv6.
    if host.count(":") == 1:
        name, port = host.rsplit(":", 1)
        if port.isdigit():
            host = name
    return host.rstrip(".").lower()


def parse_target(value: str, field_name: str | None) -> tuple[str, str] | None:
    """``(host, kind)`` for a network target, or None when this value is not one.

    ``kind`` is ``invalid`` when the value is a network URL, or a URL field,
    whose host is empty or cannot be read. Non-network schemes are None.
    """
    text = _clean(value)
    if not text or any(ch.isspace() for ch in text):
        if field_name in URL_KEYS and value.strip() == "":
            return "", "invalid"
        return None
    scheme, rest = _scheme_and_rest(text)
    if scheme is not None and scheme not in NETWORK_SCHEMES:
        return None
    if scheme is None and field_name not in _SCHEMELESS_KEYS:
        return None
    if scheme is None and not (
        _ip(text.split("/")[0]) is not None
        or "." in text
        or ":" in text
        or _metadata_name(text.lower())
        or _loopback_name(text.lower())
    ):
        return None
    hostport = _hostport(rest) if scheme is not None else _hostport(text)
    if not hostport:
        return "", "invalid"
    host = _decode_host(hostport)
    if not host:
        return "", "invalid"
    return host, "host"


def _classify(host: str) -> str:
    """The class of a literal, an IP form, or a known internal name.

    Names are not resolved. A name that is not metadata or localhost is
    ``unknown`` and is not denied.
    """
    if not host:
        return "invalid"
    if _metadata_name(host):
        return "metadata"
    if _loopback_name(host):
        return "loopback"
    literal = _ip(host)
    if literal is None:
        return "unknown"
    return _ip_class(literal)


def _children(node: Any, field_name: str | None) -> list[tuple[str | None, Any]] | None:
    if isinstance(node, Mapping):
        return [(str(key).lower(), child) for key, child in node.items()]
    if isinstance(node, list):
        return [(field_name, child) for child in node]
    return None


def _walk(
    found: list[tuple[str, str]],
    node: Any,
    field_name: str | None,
    level: int,
    truncated: list[bool],
) -> None:
    if truncated[0] or len(found) >= _MAX_TARGETS:
        truncated[0] = len(found) >= _MAX_TARGETS
        return
    if level > _MAX_DEPTH:
        return
    if isinstance(node, str):
        parsed = parse_target(node, field_name)
        if parsed is not None:
            found.append((node, parsed[0]))
        return
    children = _children(node, field_name)
    if children is None:
        return
    for name, child in children:
        _walk(found, child, name, level + 1, truncated)


def iter_targets(value: Any) -> tuple[list[tuple[str, str]], bool]:
    """Network targets ``(raw, host)`` and whether the walk stopped early.

    Stopping at the depth limit is not a target and not a block. Stopping
    because there were more than ``_MAX_TARGETS`` is reported so the caller
    can deny rather than ignore the rest.
    """
    found: list[tuple[str, str]] = []
    truncated = [False]
    _walk(found, value, None, 0, truncated)
    return found, truncated[0]


def _allowed(
    host: str,
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    policy: NetworkPolicy,
) -> bool:
    if host in policy.allow_hosts:
        return True
    if ip is None:
        return False
    if str(ip) in policy.allow_hosts:
        return True
    return any(ip in network for network in policy.allow_networks)


def _show(raw: str) -> str:
    """The URL as it may appear in a reason: no user name or password."""
    text = raw.strip().replace("\n", " ")
    text = re.sub(r"(?<=//)[^/@\s]+@", "", text)
    if len(text) > 180:
        return text[:177] + "..."
    return text


def _finding(raw: str, host: str, kind: str) -> str:
    word = _CLASS_WORDS.get(kind, kind)
    if kind == "invalid":
        shown = _show(raw) or "(empty)"
        return f"{shown} has no usable host"
    return f"{_show(raw)} is a {word} address ({host or 'empty host'})"


def _shell_capability(capability: str) -> bool:
    from agent_dna.shell_guard import shell_capabilities

    return capability in shell_capabilities()


def network_policy_of(engine: object) -> NetworkPolicy:
    """The policy file's ``network`` object, or the deny-internal default."""
    core = getattr(engine, "engine", engine)
    checker = getattr(core, "policy", None)
    document = getattr(checker, "document", None)
    network = getattr(document, "network", None)
    if isinstance(network, NetworkPolicy):
        return network
    return NetworkPolicy()


def block_internal_targets(
    action: AgentAction,
    network: NetworkPolicy | None = None,
    evidence: Mapping[str, Any] | None = None,
) -> DecisionResult | None:
    """BLOCK when a network URL argument targets an internal address, else None.

    ``evidence`` is unused: the sealed bound destination is not a fetch target.
    Shell capabilities are not scanned.
    """
    del evidence
    policy = network if network is not None else NetworkPolicy()
    if not policy.block_internal_targets or _shell_capability(action.capability):
        return None
    targets, truncated = iter_targets(action.arguments or {})
    if truncated:
        return _block(
            action,
            "more URL targets than the guard will check "
            f"({_MAX_TARGETS}); the action is denied",
        )
    findings: list[str] = []
    for raw, host in targets:
        kind = _classify(host)
        if kind not in _BLOCKED:
            continue
        ip = _ip(host) if host else None
        if host and _allowed(host, ip, policy):
            continue
        findings.append(_finding(raw, host, kind))
    if not findings:
        return None
    return _block(action, "; ".join(findings))


def _block(action: AgentAction, detail: str) -> DecisionResult:
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by=TRIGGERED_BY_URL,
        reason=(
            f"{TRIGGERED_BY_URL}: {detail}. Private, loopback, link-local, "
            "shared-address and cloud-metadata network targets are denied. "
            "Allow a host in the policy network.allow_targets list, or set "
            "network.block_internal_targets to false to turn this guard off"
        ),
        capability=action.capability,
        agent_id=action.agent_id,
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )
