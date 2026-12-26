"""A permit covers one exact Job. Every other field in it is refused."""

from __future__ import annotations

import copy

import pytest

from agent_dna.receiver.permit_header import encode_permit_header
from agent_dna.workload.job import (
    PERMIT_ANNOTATION,
    WORKLOAD_LABEL,
    UnboundFieldError,
    job_manifest,
    read_extension,
    read_job,
)

from .world import GUARD, STORE, Lab, parameters


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"gpus": 8, "parallelism": 1},
        {"cpu_millis": 2000, "memory_mib": 2048},
        {"cpu_millis": 1, "memory_mib": 1},
        {"memory_mib": 1024 * 1024 * 3},
        {"command": ["sh", "-c", "echo 'ü' $(date)"]},
        {"deadline_seconds": 600},
        {"egress": [STORE]},
        {"egress": [STORE, STORE | {"port": 80}, STORE | {"host": "other"}]},
        {"egress": [{"host": "", "ip": "10.9.9.9", "port": 1}]},
    ],
)
def test_a_job_reads_back_as_the_parameters_it_was_made_from(lab, changes):
    p = parameters(**changes)
    assert read_job(lab.received(job_manifest(p, guard=GUARD)), guard=GUARD) == p


@pytest.mark.parametrize(
    "changes",
    [
        {"image": "registry.example/train:latest"},
        {"command": []},
        {"command": "rm -rf /"},
        {"parallelism": 0},
        {"parallelism": True},
        {"name": "Not_A_Name"},
        {"name": "a" * 64},
        {"deadline_seconds": 601},
        {"gpus": -1},
        {"extra": 1},
        {"command": ["echo", "$$(HOME)"]},
        {"egress": [STORE | {"ip": "10.1.2.0/24"}]},
        {"egress": [STORE | {"ip": "10.1.2.03"}]},
        {"egress": [STORE | {"ip": "store.example"}]},
        {"egress": [STORE | {"port": 0}]},
        {"egress": [STORE | {"port": True}]},
        {"egress": [STORE | {"host": "a b"}]},
        {"egress": [STORE | {"protocol": "UDP"}]},
        {"egress": [STORE] * 33},
        {"egress": "10.1.2.3"},
    ],
)
def test_bad_parameters_make_no_job(changes):
    with pytest.raises(UnboundFieldError):
        job_manifest(parameters(**changes), guard=GUARD)


def _set(path: str, value):
    def change(job):
        *parents, last = [part.replace("~", "/") for part in path.split("/")]
        for part in parents:
            job = job[int(part)] if isinstance(job, list) else job.setdefault(part, {})
        job[int(last) if isinstance(job, list) else last] = value

    return change


POD = "spec/template/spec"
MAIN = f"{POD}/containers/0"
UNCOVERED = {
    "host processes": _set(f"{POD}/hostPID", True),
    "host network": _set(f"{POD}/hostNetwork", True),
    "host files": _set(f"{POD}/volumes", [{"name": "h", "hostPath": {"path": "/"}}]),
    "environment": _set(f"{MAIN}/env", [{"name": "A", "value": "1"}]),
    "arguments": _set(f"{MAIN}/args", ["--also"]),
    "privileged": _set(f"{MAIN}/securityContext/privileged", True),
    "capabilities": _set(
        f"{MAIN}/securityContext/capabilities", {"add": ["SYS_ADMIN"]}
    ),
    "life cycle hook": _set(f"{MAIN}/lifecycle", {"postStart": {"exec": {}}}),
    "service account": _set(f"{POD}/serviceAccountName", "admin"),
    "its token": _set(f"{POD}/automountServiceAccountToken", True),
    "init container": _set(f"{POD}/initContainers", [{"name": "i", "image": "x"}]),
    "node": _set(f"{POD}/nodeName", "control-plane"),
    "stop time": _set(f"{POD}/terminationGracePeriodSeconds", 86400),
    "restarts": _set(f"{POD}/restartPolicy", "OnFailure"),
    "retries": _set("spec/backoffLimit", 6),
    "completions": _set("spec/completions", 50),
    "suspended": _set("spec/suspend", True),
    "another selector": _set("spec/selector", {"matchLabels": {"a": "b"}}),
    "pod label": _set("spec/template/metadata/labels/team", "x"),
    "job label": _set("metadata/labels", {"team": "x"}),
    "annotation": _set("metadata/annotations/note", "x"),
    "finalizer": _set("metadata/finalizers", ["orphan"]),
    "owner": _set("metadata/ownerReferences", [{"kind": "CronJob"}]),
    "generated name": _set("metadata/generateName", "x-"),
    "request below limit": _set(f"{MAIN}/resources/requests/cpu", "1m"),
    "a number as text": _set("spec/parallelism", "2"),
    "no guard": _set(f"{POD}/initContainers", []),
    "a guard that does nothing": _set(f"{POD}/initContainers/0/command", ["true"]),
    "no watch": _set(f"{POD}/initContainers/1", None),
    "a watch that sees nothing": _set(f"{POD}/initContainers/1/command", ["true"]),
    "a watch that ends for good": _set(
        f"{POD}/initContainers/1/restartPolicy", "Never"
    ),
    "another guard image": _set(f"{POD}/initContainers/0/image", "x"),
    "ping": _set(f"{POD}/securityContext/sysctls", []),
    "a name for an address": _set(
        f"{POD}/hostAliases", [{"ip": "6.6.6.6", "hostnames": ["store.example"]}]
    ),
    "its own name servers": _set(f"{POD}/dnsConfig", {"nameservers": ["6.6.6.6"]}),
    "destinations as other text": _set(
        "metadata/annotations/privatevault.io~egress", "[ ]"
    ),
    "a field nobody knows": _set("spec/brandNew", 1),
}


@pytest.mark.parametrize("what", UNCOVERED)
def test_a_field_outside_the_permit_is_refused(lab, what):
    job = lab.received(job_manifest(parameters(), guard=GUARD))
    UNCOVERED[what](job)
    with pytest.raises(UnboundFieldError):
        read_job(job, guard=GUARD)


@pytest.mark.parametrize("what", UNCOVERED)
def test_nor_is_it_with_a_permit(lab, what):
    p = parameters(egress=[STORE])
    permit = encode_permit_header(lab.permit(p))
    job = lab.received(job_manifest(p, guard=GUARD, permit=permit))
    assert read_job(job, guard=GUARD) == p
    UNCOVERED[what](job)
    with pytest.raises(UnboundFieldError):
        read_job(job, guard=GUARD)


def test_the_label_of_the_pods_is_that_of_the_permit(lab):
    """The network is opened by this label. With that of other work a Job would
    get the other's addresses."""
    p = parameters(egress=[STORE])
    mine, other = (encode_permit_header(lab.permit(p)) for _ in range(2))
    for made_with, sent_with in (
        (other, mine),
        (None, mine),
        (mine, None),
        (mine, "x"),
    ):
        job = lab.received(job_manifest(p, guard=GUARD, permit=made_with))
        job["metadata"]["annotations"].pop(PERMIT_ANNOTATION, None)
        if sent_with:
            job["metadata"]["annotations"][PERMIT_ANNOTATION] = sent_with
        with pytest.raises(UnboundFieldError, match="metadata.labels"):
            read_job(job, guard=GUARD)
    labels = [
        job_manifest(p, guard=GUARD, permit=permit)["spec"]["template"]["metadata"]
        for permit in (mine, other)
    ]
    assert labels[0] != labels[1] and set(labels[0]["labels"]) == {WORKLOAD_LABEL}


def test_a_second_container_is_refused(lab):
    job = lab.received(job_manifest(parameters(), guard=GUARD))
    containers = job["spec"]["template"]["spec"]["containers"]
    containers.append(copy.deepcopy(containers[0]) | {"name": "side"})
    with pytest.raises(UnboundFieldError):
        read_job(job, guard=GUARD)


@pytest.mark.parametrize("what", ["host processes", "completions", "job label", "node"])
def test_an_update_may_only_move_the_deadline(lab, what):
    old = lab.received(job_manifest(parameters(), guard=GUARD))
    assert read_extension(old, copy.deepcopy(old)) == {}
    new = copy.deepcopy(old)
    new["spec"]["activeDeadlineSeconds"] = 90
    assert read_extension(old, new)["deadline_seconds"] == 90
    UNCOVERED[what](new)
    with pytest.raises(UnboundFieldError):
        read_extension(old, new)


def test_a_deadline_cannot_be_taken_off(lab):
    old = lab.received(job_manifest(parameters(), guard=GUARD))
    new = copy.deepcopy(old)
    del new["spec"]["activeDeadlineSeconds"]
    with pytest.raises(UnboundFieldError):
        read_extension(old, new)
