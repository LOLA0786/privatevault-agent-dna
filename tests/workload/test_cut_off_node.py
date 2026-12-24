"""A node that is cut off runs its Pods on. The node ends them by itself, and
the record does not say so before anyone knows."""

from __future__ import annotations

import pytest

from agent_dna.receiver.permit_header import encode_permit_header
from agent_dna.workload.job import GRACE_SECONDS, job_manifest
from agent_dna.workload.kube import KubeCluster
from agent_dna.workload.reaper import NODE_SLACK
from agent_dna.workload.store import stamp

from .test_reaper import finish, tick, verify
from .world import GUARD, Lab, parameters

MAX = parameters()["max_runtime_seconds"]
LONGEST = MAX + GRACE_SECONDS + NODE_SLACK.total_seconds()


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def hear(lab, node="node-2"):
    lab.cluster.heard[node] = stamp(lab.now)


def run_on_nodes(lab, *nodes, **changes):
    """Launch, and have each Pod run on a node that is in touch."""
    p = parameters(parallelism=len(nodes), **changes)
    refusal, job = lab.submit(p, lab.permit(p))
    assert refusal is None
    for pod, node in zip(lab.cluster.pod_list.values(), nodes, strict=True):
        pod["spec"] = {"nodeName": node}
        pod["status"]["containerStatuses"] = [{"state": {"running": {}}}]
        hear(lab, node)
    lab.reaper.tick(lab.now)
    return job


def force_delete(lab, job):
    """As an administrator can: nobody asks the node."""
    lab.cluster.job_list.pop(job["metadata"]["uid"], None)
    lab.cluster.pod_list.clear()


def test_the_node_has_a_limit_of_its_own():
    p = parameters(deadline_seconds=60, max_runtime_seconds=600)
    spec = job_manifest(p, guard=GUARD)["spec"]
    assert spec["activeDeadlineSeconds"] == 60
    assert spec["template"]["spec"]["activeDeadlineSeconds"] == 600


def test_a_job_without_that_limit_is_refused(lab):
    p = parameters()
    header = encode_permit_header(lab.permit(p))
    for value in (None, MAX + 1):
        job = lab.received(job_manifest(p, guard=GUARD, permit=header))
        pod = job["spec"]["template"]["spec"]
        del pod["activeDeadlineSeconds"]
        if value:
            pod["activeDeadlineSeconds"] = value
        assert "activeDeadlineSeconds" in lab.ask("CREATE", "jobs", job)


def test_a_pod_that_disappears_from_a_silent_node_is_not_called_stopped(lab, tmp_path):
    job = run_on_nodes(lab, "node-2")
    tick(lab, 30)
    force_delete(lab, job)
    tick(lab, 1)
    tick(lab, 60)
    assert lab.state() == [("train-1", "STOPPING")]
    assert lab.events() == [("STARTED", None)]
    # Its budget is still held and its name is still taken.
    assert "not ended yet" in lab.submit(parameters(), lab.permit(parameters()))[0]
    hear(lab)
    tick(lab)
    assert lab.events()[-1] == ("STOPPED", "DELETED")


def test_the_cluster_is_not_believed_about_a_silent_node(lab, tmp_path):
    job = run_on_nodes(lab, "node-2")
    tick(lab, 60)
    lab.cluster.pod_list.clear()
    finish(lab, job, "Failed", "DeadlineExceeded")
    tick(lab)
    lab.later(200)
    hear(lab)
    tick(lab)
    assert lab.events()[-1] == ("STOPPED", "RUNTIME_LIMIT")
    done = verify(lab, tmp_path)
    assert done.returncode == 1 and "after its permit expired" in done.stdout


def test_a_node_in_touch_confirms_within_seconds(lab, tmp_path):
    job = run_on_nodes(lab, "node-2")
    tick(lab, 100)
    hear(lab)
    force_delete(lab, job)
    tick(lab, 1)
    assert lab.events() == [("STARTED", None)]
    tick(lab, 9)
    assert lab.events() == [("STARTED", None)]
    hear(lab)
    tick(lab, 25)  # later than the permit, and the Pod was gone before
    assert lab.events()[-1] == ("STOPPED", "DELETED")
    done = verify(lab, tmp_path)
    assert done.returncode == 0 and "in time by the cluster's word" in done.stdout


def test_a_node_that_never_comes_back(lab, tmp_path):
    job = run_on_nodes(lab, "node-2")
    force_delete(lab, job)
    del lab.cluster.heard["node-2"]
    tick(lab, 1)
    tick(lab, LONGEST - 2)
    assert lab.events() == [("STARTED", None)]
    tick(lab, 1)
    assert lab.events()[1:] == [("NODE_SILENT", None), ("STOPPED", "DELETED")]
    assert "no node confirmed the end" in verify(lab, tmp_path).stdout


def test_a_phase_set_by_the_cluster_is_not_the_nodes_word(lab):
    """The cluster marks the Pods of a node that was taken off as failed."""
    job = run_on_nodes(lab, "node-2")
    finish(lab, job, "Failed", "BackoffLimitExceeded")
    tick(lab, 1)
    assert lab.events() == [("STARTED", None)]
    for pod in lab.cluster.pod_list.values():
        pod["status"]["containerStatuses"] = [{"state": {"terminated": {}}}]
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "FAILED")


def test_every_node_has_to_answer(lab):
    job = run_on_nodes(lab, "node-1", "node-2")
    force_delete(lab, job)
    tick(lab, 1)
    hear(lab, "node-1")
    tick(lab, 1)
    assert lab.events() == [("STARTED", None)]
    hear(lab, "node-2")
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "DELETED")


def test_a_restart_does_not_forget_the_node(lab):
    job = run_on_nodes(lab, "node-2")
    lab.store.close()
    lab.start()
    force_delete(lab, job)
    tick(lab, 1)
    tick(lab, 30)
    assert lab.events() == [("STARTED", None)]
    hear(lab)
    tick(lab)
    assert lab.events()[-1] == ("STOPPED", "DELETED")


@pytest.mark.parametrize("code", [403, 404])
def test_a_lease_that_cannot_be_read_is_silence(monkeypatch, code):
    import urllib.error

    monkeypatch.setattr("ssl.create_default_context", lambda **_: None)
    cluster = KubeCluster("https://k8s.example", ca_file="ca", token_file="token")

    def refuse(method, path, *_):
        raise urllib.error.HTTPError(path, code, "", {}, None)

    monkeypatch.setattr(cluster, "_call", refuse)
    assert cluster.node_heard("node-2") == ""
    monkeypatch.setattr(cluster, "_call", lambda *_: {"spec": {"renewTime": "now"}})
    assert cluster.node_heard("node-2") == "now"
