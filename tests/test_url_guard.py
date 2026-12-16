"""Network URL arguments that are internal addresses are denied.

Adversarial cases: decimal and hex IPs, octal, IPv4-mapped and compatible
IPv6, NAT64, 6to4, cloud-metadata names and the metadata IPv6 address,
Node fetch spellings, and a percent-encoded host. Names are not resolved.
An allowlist entry and ``network.block_internal_targets: false`` are the
only ways through.
"""

from __future__ import annotations

import time

import pytest

from agent_dna.advisory import AdvisorySignal, Severity
from agent_dna.decision import Decision, DecisionEngine
from agent_dna.grants import GrantRegistry
from agent_dna.policy.checker import PolicyChecker
from agent_dna.policy.schema import parse_policy_dict
from agent_dna.runtime import RuntimeMonitor
from agent_dna.trace import AgentAction
from agent_dna.url_guard import TRIGGERED_BY_URL, block_internal_targets


class _Scorer:
    def score(self, action, prev_capability=None):
        return AdvisorySignal(
            agent_id=action.agent_id,
            capability=action.capability,
            drift_score=0.0,
            severity=Severity.INFO,
            reasons=[],
        )


def _action(arguments, capability="web.fetch_page"):
    return AgentAction(
        agent_id="agent",
        capability=capability,
        timestamp=time.time(),
        arguments=arguments,
    )


def _monitor(policy=None):
    reg = GrantRegistry()
    reg.grant(agent_id="agent", capability="web.fetch_page", granted_by="t")
    reg.grant(agent_id="agent", capability="shell.exec", granted_by="t")
    checker = PolicyChecker(parse_policy_dict(policy)) if policy else None
    engine = DecisionEngine(scorer=_Scorer(), authorizer=reg, policy=checker)
    return RuntimeMonitor(engine)


@pytest.mark.parametrize(
    ("url", "word"),
    [
        ("http://169.254.169.254/latest/meta-data/", "cloud-metadata"),
        ("http://2852039166/latest/", "cloud-metadata"),
        ("http://0xa9fea9fe/latest/", "cloud-metadata"),
        ("http://0251.0376.0251.0376/latest/", "cloud-metadata"),
        ("http://[::ffff:169.254.169.254]/latest/", "cloud-metadata"),
        ("http://[::ffff:a9fe:a9fe]/latest/", "cloud-metadata"),
        ("http://[::169.254.169.254]/latest/", "cloud-metadata"),
        ("http://[64:ff9b::a9fe:a9fe]/latest/", "cloud-metadata"),
        ("http://[2002:a9fe:a9fe::]/", "cloud-metadata"),
        ("http://[fd00:ec2::254]/", "cloud-metadata"),
        ("http://169.254.170.2/", "cloud-metadata"),
        ("http://100.100.100.200/", "cloud-metadata"),
        ("http://metadata.google.internal/computeMetadata/v1/", "cloud-metadata"),
        ("http://metadata.goog./", "cloud-metadata"),
        ("http://127.0.0.1/", "loopback"),
        ("http://127.1/", "loopback"),
        ("http://2130706433/", "loopback"),
        ("http://0x7f000001/", "loopback"),
        ("http://[::1]/", "loopback"),
        ("http://localhost/admin", "loopback"),
        ("http://0.0.0.0/", "loopback"),
        ("http://10.1.2.3/secret", "private"),
        ("http://172.16.5.4/", "private"),
        ("http://192.168.1.9/", "private"),
        ("http://100.64.1.1/", "private"),
        ("http://[fc00::1]/", "private"),
        ("http://[fec0::1]/", "private"),
        ("http://[fe80::1]/", "link-local"),
        ("http:/169.254.169.254/latest/meta-data/", "cloud-metadata"),
        ("http:169.254.169.254/latest/meta-data/", "cloud-metadata"),
        ("http://%31%36%39.254.169.254/latest/", "cloud-metadata"),
        ("http://user:hunter2@169.254.169.254/", "cloud-metadata"),
        ("http://good.example@169.254.169.254/", "cloud-metadata"),
    ],
)
def test_internal_url_targets_are_denied(url, word):
    result = block_internal_targets(_action({"url": url}))
    assert result is not None
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == TRIGGERED_BY_URL
    assert word in result.reason
    assert "hunter2" not in result.reason


def test_a_hostname_is_not_resolved_on_decide():
    assert block_internal_targets(_action({"url": "https://docs.example/"})) is None
    assert block_internal_targets(_action({"page": "https://cdn.example/file"})) is None


def test_an_unresolved_name_is_not_denied():
    assert block_internal_targets(_action({"url": "https://missing.example/"})) is None


def test_a_url_buried_in_a_sentence_is_not_a_target():
    assert (
        block_internal_targets(
            _action({"query": "what is http://169.254.169.254/latest"})
        )
        is None
    )


def test_nested_url_field_is_a_target():
    result = block_internal_targets(
        _action({"tool": {"fetch_url": "http://192.168.0.4/a"}})
    )
    assert result is not None
    assert "private" in result.reason


def test_a_sealed_bound_destination_is_not_an_ssrf_target():
    for destination in (
        "http://10.1.2.3/v1/orders",
        "http://127.0.0.1:8080/pay",
        "http://169.254.169.254/latest",
        "example.test",
    ):
        assert (
            block_internal_targets(
                _action({"amount": 10}),
                evidence={"bound": {"destination": destination}},
            )
            is None
        )


def test_a_bound_private_destination_still_allows_and_can_mint():
    """The system of record is often on a private address. The guard must
    not turn that destination into a block, so an otherwise allowed action
    stays allow (the permit is minted from an allow)."""
    for destination in ("http://10.2.3.4/v1/refunds", "http://127.0.0.1:8443/pay"):
        result = _monitor().process(
            _action({"amount": 10}),
            evidence={"bound": {"destination": destination}},
        )
        assert result.decision is Decision.ALLOW, destination
        assert result.triggered_by != TRIGGERED_BY_URL


def test_the_guard_does_not_reclassify_shell_commands():
    action = _action(
        {"argv": ["curl", "http://127.0.0.1:8898/"]}, capability="shell.exec"
    )
    assert block_internal_targets(action) is None


def test_monitor_denies_before_an_allow():
    result = _monitor().process(_action({"url": "http://169.254.169.254/"}))
    assert result.decision is Decision.BLOCK
    assert result.triggered_by == TRIGGERED_BY_URL


def test_allowlist_lets_one_address_through_and_not_another():
    policy = {
        "network": {"allow_targets": ["10.1.2.3", "192.168.0.0/16"]},
        "policies": [],
    }
    monitor = _monitor(policy)
    allowed = monitor.process(_action({"url": "http://10.1.2.3/health"}))
    assert allowed.decision is Decision.ALLOW
    still = monitor.process(_action({"url": "http://192.168.4.4/"}))
    assert still.decision is Decision.ALLOW
    denied = monitor.process(_action({"url": "http://169.254.169.254/"}))
    assert denied.decision is Decision.BLOCK


def test_an_allowlisted_name_is_trusted():
    policy = {
        "network": {"allow_targets": ["metadata.google.internal"]},
        "policies": [],
    }
    result = _monitor(policy).process(
        _action({"url": "http://metadata.google.internal/"})
    )
    assert result.decision is Decision.ALLOW


def test_opt_out_allows_a_metadata_address():
    policy = {"network": {"block_internal_targets": False}, "policies": []}
    result = _monitor(policy).process(_action({"url": "http://169.254.169.254/"}))
    assert result.decision is Decision.ALLOW


def test_a_whole_internet_allow_entry_is_refused():
    with pytest.raises(ValueError, match="every address"):
        parse_policy_dict({"network": {"allow_targets": ["0.0.0.0/0"]}, "policies": []})


def test_non_network_schemes_are_not_blocked():
    assert block_internal_targets(_action({"uri": "file:///etc/passwd"})) is None
    assert block_internal_targets(_action({"url": "postgresql:///db"})) is None


def test_bare_ip_and_schemeless_url_fields_are_blocked():
    host = block_internal_targets(_action({"host": "169.254.169.254"}))
    assert host is not None and "cloud-metadata" in host.reason
    base = block_internal_targets(_action({"base_url": "10.1.2.3:8080/hook"}))
    assert base is not None and "private" in base.reason
    hook = block_internal_targets(_action({"webhook_url": "//192.168.0.9/cb"}))
    assert hook is not None and "private" in hook.reason


def test_an_empty_network_host_is_blocked():
    result = block_internal_targets(_action({"url": "http://"}))
    assert result is not None
    assert "no usable host" in result.reason


def test_a_url_deeper_than_the_walk_is_not_blocked_for_depth():
    node: dict = {"url": "http://169.254.169.254/"}
    for _ in range(40):
        node = {"child": node}
    assert block_internal_targets(_action(node)) is None


def test_a_url_in_the_allowlist_is_refused():
    with pytest.raises(ValueError, match="not a URL"):
        parse_policy_dict(
            {
                "network": {"allow_targets": ["http://10.0.0.1/"]},
                "policies": [],
            }
        )
