"""Work has no network but what its permit names, and nobody else changes that."""

from __future__ import annotations

import copy
import io
import os
import re
import subprocess
import urllib.error
from pathlib import Path

import pytest
import yaml

from agent_dna.receiver.permit_header import encode_permit_header
from agent_dna.workload.admission import CONTROLLERS, NAMESPACE_CONTROLLER
from agent_dna.workload.job import (
    CONTROLLER_LABEL,
    WORKLOAD_LABEL,
    Canary,
    job_manifest,
    workload_label,
)
from agent_dna.workload.kube import KubeCluster, PluginPolicy, plugin_kinds
from agent_dna.workload.network import (
    ALLOW,
    DENY,
    NetworkRules,
    allow_policy,
    deny_policy,
)

from .world import AGENT, GATE, GUARD, STORE, USER, Lab, canary_port, parameters

OPEN_ALL = {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def events(lab):
    return [
        (r["name"], r["reason"])
        for r in lab.store.records()
        if r["event"] == "NETWORK_RESTORED"
    ]


def plant(lab, name, spec):
    policy = deny_policy("research") | {"spec": spec}
    policy["metadata"] = {"name": name, "namespace": "research"}
    lab.cluster.write_policy(policy, replace=name in lab.cluster.policy_list)


def test_only_the_approved_address_is_opened_and_for_these_pods_only(lab):
    job = lab.launch(parameters(egress=[STORE]))
    label = job["spec"]["template"]["metadata"]["labels"][WORKLOAD_LABEL]
    assert set(lab.cluster.policy_list) == {DENY, ALLOW + label}
    assert lab.cluster.policy_list[ALLOW + label]["spec"] == {
        "podSelector": {"matchLabels": {WORKLOAD_LABEL: label}},
        "policyTypes": ["Egress"],
        "egress": [
            {
                "to": [{"ipBlock": {"cidr": "10.1.2.3/32"}}],
                "ports": [{"port": 443, "protocol": "TCP"}],
            }
        ],
    }


# What Cilium 1.20 leaves out when it looks for the Pods of a policy, unless it is
# set up otherwise. Taken from its log in proof/workload_gate.
CILIUM_LEAVES_OUT = (
    r"io\.kubernetes|kubernetes\.io|statefulset\.kubernetes\.io/pod-name"
    r"|apps\.kubernetes\.io/pod-index|batch\.kubernetes\.io/job-completion-index"
    r"|batch\.kubernetes\.io/controller-uid|.*beta\.kubernetes\.io|k8s\.io"
    r"|pod-template-generation|pod-template-hash|controller-revision-hash"
    r"|controller-uid|annotation.*|etcd_node|topology\.kubernetes\.io"
)


def test_the_opening_reaches_its_pods_on_cilium_too(lab):
    lab.launch(parameters(egress=[STORE]))
    (pod, *_) = lab.cluster.pod_list.values()
    known = {
        k: v
        for k, v in pod["metadata"]["labels"].items()
        if not re.match(CILIUM_LEAVES_OUT, k)
    }
    (policy,) = [p for n, p in lab.cluster.policy_list.items() if n != DENY]
    wanted = policy["spec"]["podSelector"]["matchLabels"]
    assert wanted.items() <= known.items()


def test_work_that_v061_started_keeps_its_address_until_it_ends(lab):
    """Its Pods have no label of the gate's. The policy it came with stays."""
    job = lab.launch(parameters(egress=[STORE]))
    uid = job["metadata"]["uid"]
    (now,) = [p for n, p in lab.cluster.policy_list.items() if n != DENY]
    former = now["spec"] | {"podSelector": {"matchLabels": {CONTROLLER_LABEL: uid}}}
    plant(lab, ALLOW + uid, former)
    lab.reaper.tick(lab.now)
    assert lab.cluster.policy_list[ALLOW + uid]["spec"] == former
    assert refused_now(lab) is None and events(lab) == []

    plant(lab, ALLOW + uid, former | {"egress": [{}]})
    assert "was changed" in refused_now(lab)
    lab.reaper.tick(lab.now)
    assert ALLOW + uid not in lab.cluster.policy_list
    assert events(lab) == [(f"networkpolicy/{ALLOW}{uid}", "CHANGED")]

    plant(lab, ALLOW + uid, former)
    lab.cluster.job_list.clear()
    lab.cluster.pod_list.clear()
    lab.reaper.tick(lab.now)
    lab.reaper.tick(lab.now)
    assert set(lab.cluster.policy_list) == {DENY} and len(events(lab)) == 1


def test_no_destination_opens_nothing(lab):
    lab.launch(parameters())
    assert set(lab.cluster.policy_list) == {DENY}


def test_what_was_opened_is_closed_when_the_work_ends(lab):
    job = lab.launch(parameters(egress=[STORE]))
    lab.cluster.job_list.clear()
    lab.cluster.pod_list.clear()
    lab.reaper.tick(lab.now)
    lab.reaper.tick(lab.now)
    assert set(lab.cluster.policy_list) == {DENY}
    assert events(lab) == []
    assert lab.state() == [], job


def test_another_destination_than_the_approved_one_is_refused(lab):
    approved = parameters(egress=[STORE])
    permit = lab.permit(approved)
    for change in ({"ip": "10.6.6.6"}, {"port": 80}, {"host": "evil.example"}):
        asked = parameters(egress=[STORE | change])
        assert "RECEIVER_WIRE_MISMATCH" in lab.submit(asked, permit)[0]
    assert "RECEIVER_WIRE_MISMATCH" in lab.submit(parameters(), permit)[0]
    assert lab.submit(approved, permit)[0] is None


@pytest.mark.parametrize(
    "ip",
    ["169.254.169.254", "127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255"]
    + ["10.43.0.1"],  # the operator's own list
)
def test_no_permit_opens_these(lab, ip):
    p = parameters(egress=[STORE, STORE | {"ip": ip}])
    permit = lab.permit(p)
    refusal = lab.submit(p, permit)[0]
    assert f"{ip} may not be opened" in refusal
    assert not lab.gate.ledger.is_consumed(
        permit["organisation_id"], permit["execution_authorization_id"]
    )


def test_no_permit_opens_a_canary():
    rules = NetworkRules(GUARD, ())
    guard = NetworkRules.from_settings(
        {
            "guard_image": GUARD.image,
            "canaries": [{"ip": "10.5.5.5", "port": 9}],
            "never": [],
        }
    )
    assert "test that the network is closed" in guard.refusal([{"ip": "10.5.5.5"}])
    assert rules.refusal([{"ip": "10.5.5.5"}]) is None


def refused_now(lab):
    p = parameters(name="probe")
    return lab.submit(p, lab.permit(p))[0]


def test_nothing_starts_while_the_network_is_not_as_it_should_be(lab):
    del lab.cluster.policy_list[DENY]
    assert "no rule that closes its network" in refused_now(lab)
    lab.reaper.tick(lab.now)

    plant(lab, "helpful", OPEN_ALL)
    assert "helpful is not from this gate" in refused_now(lab)
    lab.reaper.tick(lab.now)

    # Named like one of the gate's own, and aimed at every Pod.
    plant(lab, ALLOW + "1234", OPEN_ALL)
    assert "is not from this gate" in refused_now(lab)
    lab.reaper.tick(lab.now)

    plant(lab, DENY, OPEN_ALL)
    assert f"{DENY} was changed" in refused_now(lab)
    lab.reaper.tick(lab.now)

    assert lab.cluster.policy_list[DENY]["spec"] == deny_policy("research")["spec"]
    assert set(lab.cluster.policy_list) == {DENY}
    assert events(lab) == [
        (f"networkpolicy/{DENY}", "MISSING"),
        ("networkpolicy/helpful", "NOT_FROM_GATE"),
        (f"networkpolicy/{ALLOW}1234", "NOT_FROM_GATE"),
        (f"networkpolicy/{DENY}", "CHANGED"),
    ]
    assert refused_now(lab) is None


def test_a_widened_opening_is_put_back(lab):
    p = parameters(egress=[STORE])
    permit = lab.permit(p)
    assert lab.submit(p, permit)[0] is None
    permit_id = permit["execution_authorization_id"]
    name = ALLOW + workload_label(permit_id)
    plant(lab, name, OPEN_ALL)
    lab.reaper.tick(lab.now)
    want = allow_policy("research", permit_id, [STORE])
    assert lab.cluster.policy_list[name]["spec"] == want["spec"]
    assert events(lab) == [(f"networkpolicy/{name}", "CHANGED")]


CALICO = "/apis/crd.projectcalico.org/v1/namespaces/research/networkpolicies"


def test_a_policy_of_a_network_plugin_is_taken_out_too(lab):
    helpful = PluginPolicy(f"{CALICO}/default.helpful", {"uid": "u1"})
    lab.cluster.plugin_list.append(helpful)
    name = "networkpolicies.crd.projectcalico.org/default.helpful"
    assert f"{name} is not from this gate" in refused_now(lab)
    lab.reaper.tick(lab.now)
    assert lab.cluster.plugin_list == []
    assert events(lab) == [(name, "NOT_FROM_GATE")]
    assert refused_now(lab) is None


def test_a_kind_that_the_gate_may_not_read_stops_new_work_only(lab, monkeypatch):
    def forbidden(namespace):
        raise PermissionError("the gate has no right to list networkpolicies.example")

    lab.launch(parameters())
    monkeypatch.setattr(lab.cluster, "plugin_policies", forbidden)
    assert "no right to list networkpolicies.example" in refused_now(lab)
    lab.publish(("agent", AGENT))
    lab.reaper.tick(lab.now)
    assert lab.cluster.job_list == {}


def discovery(*kinds):
    return {
        "kind": "APIGroupDiscoveryList",
        "items": [
            {
                "metadata": {"name": group},
                "versions": [
                    {
                        "version": version,
                        "resources": [
                            {"resource": resource, "scope": scope}
                            for resource, scope in resources.items()
                        ],
                    }
                ],
            }
            for group, version, resources in kinds
        ],
    }


OWN = ("networking.k8s.io", "v1", {"networkpolicies": "Namespaced"})
V3 = ("projectcalico.org", "v3", {"networkpolicies": "Namespaced"})
STORED = (
    "crd.projectcalico.org",
    "v1",
    {
        "networkpolicies": "Namespaced",
        "stagednetworkpolicies": "Namespaced",
        "globalnetworkpolicies": "Cluster",
        "networksets": "Namespaced",
    },
)
CILIUM = (
    "cilium.io",
    "v2",
    {
        "ciliumnetworkpolicies": "Namespaced",
        "ciliumclusterwidenetworkpolicies": "Cluster",
        "ciliumendpoints": "Namespaced",
    },
)


def test_the_cluster_is_asked_which_kinds_it_has():
    assert plugin_kinds(discovery(OWN)) == []
    stored = ("crd.projectcalico.org", "v1", "networkpolicies")
    assert plugin_kinds(discovery(OWN, STORED)) == [stored]
    # The same policies a second time, or the only place where they are.
    assert plugin_kinds(discovery(V3, STORED)) == [stored]
    assert plugin_kinds(discovery(V3)) == [
        ("projectcalico.org", "v3", "networkpolicies")
    ]
    assert plugin_kinds(discovery(CILIUM)) == [
        ("cilium.io", "v2", "ciliumnetworkpolicies")
    ]
    with pytest.raises(ValueError, match="1.30"):
        plugin_kinds({"kind": "APIGroupList", "groups": []})


@pytest.fixture
def api(tmp_path, monkeypatch):
    """The client, with the calls it makes and the answers it gets."""
    monkeypatch.setattr("ssl.create_default_context", lambda **_: None)
    cluster = KubeCluster("https://k8s.example", ca_file="ca", token_file="token")
    calls, answers = [], {}

    def call(method, path, body=None, accept=None):
        calls.append((method, path, body))
        answer = answers.get((method, path), {})
        if isinstance(answer, int):
            raise urllib.error.HTTPError(path, answer, "", {}, None)
        return answer

    monkeypatch.setattr(cluster, "_call", call)
    return cluster, calls, answers


@pytest.mark.parametrize(
    ("body", "said"),
    [
        (b'{"kind":"Status","message":"failed calling webhook"}', "failed calling"),
        (b"<html>bad gateway</html>", "Internal"),
        (b"[]", "Internal"),
    ],
)
def test_the_cause_that_kubernetes_names_is_kept(tmp_path, monkeypatch, body, said):
    monkeypatch.setattr("ssl.create_default_context", lambda **_: None)
    (tmp_path / "token").write_text("t")
    cluster = KubeCluster(
        "https://k8s.example", ca_file="ca", token_file=str(tmp_path / "token")
    )

    def refuse(request, timeout):
        answer = io.BytesIO(body)
        raise urllib.error.HTTPError(request.full_url, 500, "Internal", {}, answer)

    monkeypatch.setattr(cluster._http, "open", refuse)
    with pytest.raises(urllib.error.HTTPError, match=said) as refused:
        cluster.policies("research")
    assert refused.value.code == 500


def test_a_finalizer_does_not_keep_a_policy(api):
    cluster, calls, answers = api
    answers["GET", "/apis"] = discovery(OWN, STORED)
    held = {"name": "default.held", "uid": "u1", "finalizers": ["example.com/stay"]}
    answers["GET", CALICO] = {"items": [{"metadata": held}]}
    (policy,) = cluster.plugin_policies("research")
    # Without its finalizer a policy that was deleted before is gone at once.
    answers["DELETE", f"{CALICO}/default.held"] = 404
    cluster.delete_plugin_policy(policy)
    native = {"name": "held", "namespace": "research", "uid": "u2"}
    cluster.delete_policy({"metadata": native | {"finalizers": ["x.example/y"]}})
    cluster.delete_policy({"metadata": native})
    own = "/apis/networking.k8s.io/v1/namespaces/research/networkpolicies/held"
    assert [(method, path) for method, path, _ in calls[2:]] == [
        ("PATCH", f"{CALICO}/default.held"),
        ("DELETE", f"{CALICO}/default.held"),
        ("PATCH", own),
        ("DELETE", own),
        ("DELETE", own),
    ]
    assert calls[2][2] == {"metadata": {"uid": "u1", "finalizers": None}}


def test_no_right_to_read_a_kind_is_said_by_name(api):
    cluster, _, answers = api
    answers["GET", "/apis"] = discovery(OWN, STORED)
    answers["GET", CALICO] = 403
    with pytest.raises(PermissionError, match="networkpolicies.crd.projectcalico.org"):
        cluster.plugin_policies("research")


def test_nothing_starts_when_isolation_cannot_be_tested(tmp_path, monkeypatch):
    lab = Lab(tmp_path)
    dead = Canary("127.0.0.1", 1)
    monkeypatch.setattr(
        lab.network, "rules", NetworkRules(type(GUARD)(GUARD.image, (dead,)), ())
    )
    p = parameters()
    permit = encode_permit_header(lab.permit(p))
    guard = lab.network.rules.guard
    job = lab.received(job_manifest(p, guard=guard, permit=permit))
    assert "127.0.0.1:1 does not answer" in lab.ask("CREATE", "jobs", job)


def test_an_opening_that_fails_is_made_by_the_next_round(lab, monkeypatch):
    def broken(policy, *, replace):
        raise OSError("no answer")

    with monkeypatch.context() as patch:
        patch.setattr(lab.cluster, "write_policy", broken)
        p = parameters(egress=[STORE])
        assert lab.submit(p, lab.permit(p))[0] is None
    assert set(lab.cluster.policy_list) == {DENY}
    lab.reaper.tick(lab.now)
    assert len(lab.cluster.policy_list) == 2


@pytest.mark.parametrize("operation", ["CREATE", "UPDATE", "DELETE"])
def test_only_the_gate_writes_policies(lab, operation):
    policy = deny_policy("research")

    def ask(user, group="networking.k8s.io", resource="networkpolicies"):
        return lab.ask(operation, resource, policy, user=user, group=group)

    assert ask(GATE) is None
    assert "only this gate opens or closes" in ask(USER)
    for controller in CONTROLLERS:
        emptying = controller == NAMESPACE_CONTROLLER and operation == "DELETE"
        assert (ask(controller) is None) == emptying
    # Other plugins' policies open a network just as well. The gate removes them.
    for group, resource in (
        ("cilium.io", "ciliumnetworkpolicies"),
        ("crd.projectcalico.org", "networkpolicies"),
    ):
        assert ask(USER, group, resource)
        assert (ask(GATE, group, resource) is None) == (operation != "CREATE")


@pytest.mark.parametrize(
    ("resource", "sub"),
    [("pods", "portforward"), ("pods", "proxy"), ("services", "proxy")],
)
def test_nobody_connects_into_a_workload(lab, resource, sub):
    refusal = lab.ask("CONNECT", resource, {}, group="", sub=sub)
    assert "no connection may be made into a workload" in refusal


def test_a_cluster_that_does_not_enforce_policies_shows_in_the_record(lab):
    job = lab.launch(parameters())
    stored = lab.cluster.job_list[job["metadata"]["uid"]]
    stored["status"] = {
        "conditions": [{"type": "Failed", "status": "True", "reason": "x"}]
    }
    for pod in lab.cluster.pod_list.values():
        end = {"terminated": {"reason": "Error", "exitCode": 1}}
        guard = {"name": "network-guard", "state": end}
        pod["status"] = {"phase": "Failed", "initContainerStatuses": [guard]}
    lab.reaper.tick(lab.now)
    assert lab.events()[-1] == ("STOPPED", "NETWORK_OPEN")


@pytest.mark.parametrize(
    ("answers", "code", "says"),
    [
        ("shut shut", 0, "closed after 2 rounds"),
        ("open open open shut shut", 0, "closed after 5 rounds"),
        ("shut open shut shut", 0, "closed after 4 rounds"),
        ("open " * 70, 1, "policies are not enforced"),
    ],
)
def test_the_guard_waits_until_the_network_is_closed(tmp_path, answers, code, says):
    """The real script in a real shell, with an ``nc`` that answers as told."""
    (tmp_path / "answers").write_text("\n".join(answers.split()) + "\n")
    fake = f"""#!/bin/sh
f={tmp_path}/answers; a=$(head -n1 $f); sed -i.bak 1d $f; [ "$a" = open ]
"""
    for name, text in (("nc", fake), ("sleep", "#!/bin/sh\n")):
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    done = subprocess.run(
        GUARD.command(),
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
    )
    assert (done.returncode, says in done.stdout) == (code, True), done.stdout


def test_settings_that_cannot_isolate_do_not_start():
    good = {
        "guard_image": GUARD.image,
        "canaries": [{"ip": "10.0.0.1", "port": canary_port()}],
        "never": ["10.43.0.0/16"],
    }
    NetworkRules.from_settings(good)
    for bad in (
        {"canaries": []},
        {"canaries": [{"ip": "gate.example", "port": 1}]},
        {"guard_image": "busybox:latest"},
        {"never": ["10.43.0.1/16"]},
        {"extra": 1},
    ):
        with pytest.raises((ValueError, TypeError)):
            NetworkRules.from_settings(good | bad)


def test_the_manifests_cover_the_network():
    folder = Path(__file__).parents[2] / "deploy/workload-gate"
    gate, *_ = yaml.safe_load_all((folder / "rbac.yaml").read_text())
    (plugins,) = (
        r for r in gate["rules"] if "patch" in r["verbs"] and "get" not in r["verbs"]
    )
    assert set(plugins["verbs"]) == {"list", "patch", "delete"}
    (hook,) = yaml.safe_load((folder / "webhook.yaml").read_text())["webhooks"]
    covered = {
        (group, resource, operation)
        for rule in hook["rules"]
        for group in rule["apiGroups"]
        for resource in rule["resources"]
        for operation in rule["operations"]
    }
    for group in plugins["apiGroups"]:
        assert any(
            (group, resource, "CREATE") in covered for resource in plugins["resources"]
        )
    for operation in ("CREATE", "UPDATE", "DELETE"):
        for group, resource in (
            ("networking.k8s.io", "networkpolicies"),
            ("cilium.io", "ciliumnetworkpolicies"),
            ("crd.projectcalico.org", "networkpolicies"),
            ("projectcalico.org", "networkpolicies"),
        ):
            assert (group, resource, operation) in covered
    for sub in ("pods/portforward", "pods/proxy", "services/proxy"):
        assert ("", sub, "CONNECT") in covered
    # A plain delete skips the gate for Jobs, and for nothing else.
    assert (
        "request.resource.resource != 'jobs'"
        in (hook["matchConditions"][0]["expression"])
    )
    role, _ = yaml.safe_load_all((folder / "agent-rbac.yaml").read_text())
    resources = {resource for rule in role["rules"] for resource in rule["resources"]}
    assert resources == {"jobs", "jobs/status"}


def test_the_job_carries_names_and_no_way_to_look_others_up(lab):
    egress = [STORE, STORE | {"port": 80}, STORE | {"host": "alias.example"}]
    pod = job_manifest(parameters(egress=egress), guard=GUARD)["spec"]["template"]
    assert pod["spec"]["hostAliases"] == [
        {"ip": "10.1.2.3", "hostnames": ["store.example", "alias.example"]}
    ]
    assert copy.deepcopy(pod["spec"]["initContainers"][0]["command"][3:]) == [
        "guard",
        f"127.0.0.1:{canary_port()}",
    ]
