"""Work stops when its permission does, and the record says when it was gone."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agent_dna.workload.admission import CONTROLLERS
from agent_dna.workload.job import GRACE_SECONDS

from .world import AGENT, RECEIVER, Lab, parameters

VERIFIER = Path(__file__).parents[2] / "tools/verify_workload_records.py"


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def tick(lab, seconds=0.0):
    lab.later(seconds)
    lab.reaper.tick(lab.now)


def finish(lab, job, kind="Complete", reason=None):
    for pod in lab.cluster.pod_list.values():
        pod["status"]["phase"] = "Succeeded" if kind == "Complete" else "Failed"
    stored = lab.cluster.job_list[job["metadata"]["uid"]]
    stored["status"] = {
        "conditions": [
            {
                "type": kind,
                "status": "True",
                "reason": reason,
                "lastTransitionTime": lab.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        ]
    }


def verify(lab, tmp_path, *extra, receipts=None, records=None):
    paths = []
    for name, chain in (
        ("receipts", receipts or list(lab.gate.ledger.iter_receipts())),
        ("records", records or lab.store.records()),
    ):
        paths.append(tmp_path / f"{name}.jsonl")
        paths[-1].write_text("".join(json.dumps(r) + "\n" for r in chain))
    return subprocess.run(
        [sys.executable, "-I", str(VERIFIER), "--receipts", str(paths[0])]
        + ["--records", str(paths[1]), "--receiver-id", RECEIVER]
        + ["--receiver-key", f"gate-01={lab.gate.receipt_public_key}", *extra],
        capture_output=True,
        text=True,
    )


def test_work_is_stopped_so_that_it_is_gone_when_the_permit_expires(lab):
    lab.launch(parameters())  # the permit is good for 120 s
    tick(lab, 120 - GRACE_SECONDS - 1)
    assert lab.state() == [("train-1", "RUNNING")]
    tick(lab, 1)
    assert lab.state() == [("train-1", "STOPPING")]
    assert lab.cluster.job_list == {}
    # Asked is not gone. Nothing is recorded until the Pods are.
    tick(lab, 3)
    assert lab.events() == [("STARTED", None)]
    lab.cluster.exit()
    tick(lab)
    assert lab.state() == []
    assert lab.events()[-1] == ("STOPPED", "PERMIT_EXPIRED")


def test_an_extension_moves_the_end_and_no_further(lab):
    job = lab.launch(parameters())
    lab.later(50)
    assert lab.extend(job, 150) is None  # permit until 170 s
    tick(lab, 100)
    assert lab.state() == [("train-1", "RUNNING")]
    tick(lab, 16)
    assert lab.state() == [("train-1", "STOPPING")]


@pytest.mark.parametrize("scope", ["authorization", "agent", "organisation"])
def test_a_revocation_stops_running_work(lab, scope):
    permit = lab.permit(parameters())
    assert lab.submit(parameters(), permit)[0] is None
    tick(lab)
    target = {
        "authorization": permit["execution_authorization_id"],
        "agent": AGENT,
        "organisation": "lab.example",
    }[scope]
    lab.publish((scope, target))
    tick(lab, 1)
    lab.cluster.exit()
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "PERMIT_REVOKED")


def test_revoking_the_launch_permit_stops_extended_work(lab):
    permit = lab.permit(parameters())
    _, job = lab.submit(parameters(), permit)
    tick(lab)
    lab.later(50)
    assert lab.extend(job, 150) is None
    lab.publish(("authorization", permit["execution_authorization_id"]))
    tick(lab)
    assert lab.state() == [("train-1", "STOPPING")]


def test_a_stale_revocation_list_does_not_stop_running_work(lab):
    lab.launch(parameters(deadline_seconds=600), seconds=8000)
    tick(lab, 3700)  # the list was good for an hour
    assert lab.state() == [("train-1", "RUNNING")]


@pytest.mark.parametrize(
    ("kind", "reason", "recorded"),
    [
        ("Complete", None, "COMPLETED"),
        ("Failed", "BackoffLimitExceeded", "FAILED"),
        ("Failed", "DeadlineExceeded", "RUNTIME_LIMIT"),
    ],
)
def test_work_that_ends_by_itself(lab, kind, reason, recorded):
    job = lab.launch(parameters())
    finish(lab, job, kind, reason)
    tick(lab, 5)
    tick(lab, 1)
    assert lab.events() == [("STARTED", None), ("STOPPED", recorded)]


def test_a_job_that_says_complete_with_pods_alive_is_not_over(lab):
    job = lab.launch(parameters())
    lab.cluster.job_list[job["metadata"]["uid"]]["status"] = {
        "conditions": [{"type": "Complete", "status": "True"}]
    }
    tick(lab, 1)
    assert lab.state() == [("train-1", "STOPPING")]
    assert all(
        "deletionTimestamp" in p["metadata"] for p in lab.cluster.pod_list.values()
    )


def test_pods_left_behind_by_a_deleted_job_are_stopped(lab):
    job = lab.launch(parameters())
    del lab.cluster.job_list[job["metadata"]["uid"]]
    for pod in lab.cluster.pod_list.values():
        del pod["metadata"]["ownerReferences"]
    tick(lab, 1)
    assert lab.events() == [("STARTED", None)]
    lab.cluster.exit()
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "DELETED")


def test_work_with_no_permit_is_found_and_stopped(lab):
    mine = lab.launch(parameters())
    job = lab.received({"metadata": {"name": "rogue"}, "spec": {"template": {}}})
    job["metadata"]["namespace"] = "research"
    pod = lab.pod(job, "rogue-0")
    alone = lab.pod(job, "alone") | {
        "metadata": {"name": "alone", "namespace": "research", "uid": "u-1"}
    }
    lab.cluster.job_list[job["metadata"]["uid"]] = job
    lab.cluster.pod_list |= {pod["metadata"]["uid"]: pod, "u-1": alone}
    tick(lab, 1)
    assert list(lab.cluster.job_list) == [mine["metadata"]["uid"]]
    lab.cluster.exit()
    tick(lab, 1)
    strays = [r["name"] for r in lab.store.records() if r["event"] == "STRAY_STOPPED"]
    assert sorted(strays) == ["job/rogue", "pod/alone", "pod/rogue-0"]
    assert lab.state() == [("train-1", "RUNNING")]


def test_an_admitted_job_that_never_shows_is_closed(lab):
    p = parameters()
    assert lab.submit(p, lab.permit(p))[0] is None
    lab.cluster.job_list.clear()
    lab.cluster.pod_list.clear()
    tick(lab, 10)
    assert lab.state() == [("train-1", "ADMITTED")]
    tick(lab, 25)
    assert lab.events() == [("STOPPED", "NOT_SEEN")]


def test_a_restart_carries_on_where_it_was(lab):
    lab.launch(parameters())
    tick(lab, 116)
    assert lab.state() == [("train-1", "STOPPING")]
    lab.store.close()
    lab.start()
    lab.cluster.exit()
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "PERMIT_EXPIRED")


def test_the_evidence_verifies_offline_and_edits_show(lab, tmp_path):
    job = lab.launch(parameters())
    lab.later(50)
    assert lab.extend(job, 100) is None
    assert lab.submit(parameters(name="x"), None)[0]
    finish(lab, job)
    tick(lab, 1)
    assert verify(lab, tmp_path, "--none-open").returncode == 0
    out = verify(lab, tmp_path).stdout
    assert "research/train-1: COMPLETED, 1 extensions" in out

    records, receipts = lab.store.records(), list(lab.gate.ledger.iter_receipts())
    edited = [dict(r) for r in records]
    edited[-1]["reason"] = "PERMIT_EXPIRED"
    for bad in (
        {"records": edited},
        {"records": records[1:]},
        {"records": [records[0], records[2]]},
        {"receipts": receipts[1:]},
        # Whole chains, each fine alone, that do not belong together.
        {"receipts": receipts[:1]},
    ):
        done = verify(lab, tmp_path, **bad)
        assert done.returncode == 1 and "FAIL" in done.stdout, bad
    # The newest record cut off leaves a launch without an end.
    assert verify(lab, tmp_path, records=records[:-1]).returncode == 0
    assert verify(lab, tmp_path, "--none-open", records=records[:-1]).returncode == 1


def test_the_verifier_notices_work_that_outlived_its_permit(lab, tmp_path):
    lab.launch(parameters())
    tick(lab, 116)
    tick(lab, 60)  # the node never confirmed until now
    lab.cluster.exit()
    tick(lab)
    done = verify(lab, tmp_path)
    assert done.returncode == 1 and "after its permit expired" in done.stdout


@pytest.mark.parametrize("ended", ["in time", "late"])
def test_an_end_that_the_gate_was_not_there_to_see(lab, tmp_path, ended):
    """The gate was down when the work ended. The cluster's own time is used,
    and named as the cluster's."""
    job = lab.launch(parameters())
    lab.later(60 if ended == "in time" else 135)
    finish(lab, job, "Failed", "DeadlineExceeded")
    tick(lab, 900)
    done = verify(lab, tmp_path)
    if ended == "in time":
        assert done.returncode == 0
        assert "in time by the cluster's word" in done.stdout
    else:
        assert done.returncode == 1


def test_the_webhook_file_covers_what_the_gate_refuses():
    root = Path(__file__).parents[2]
    text = (root / "deploy/workload-gate/webhook.yaml").read_text()
    (hook,) = yaml.safe_load(text)["webhooks"]
    assert hook["failurePolicy"] == "Fail"
    assert hook["matchPolicy"] == "Equivalent"
    covered = {
        (resource, operation)
        for rule in hook["rules"]
        for resource in rule["resources"]
        for operation in rule["operations"]
    }
    for resource in (
        "pods",
        "jobs",
        "cronjobs",
        "deployments",
        "replicasets",
        "statefulsets",
        "daemonsets",
        "replicationcontrollers",
    ):
        assert (resource, "CREATE") in covered and (resource, "UPDATE") in covered
    for sub in ("exec", "attach"):
        assert (f"pods/{sub}", "CONNECT") in covered
    assert ("pods/ephemeralcontainers", "UPDATE") in covered
    assert ("jobs", "DELETE") in covered
    # What the API server skips is what the gate would let pass, for the same
    # parts of Kubernetes and nobody else.
    upkeep = hook["matchConditions"][1]["expression"]
    assert set(re.findall(r"system:[a-z:-]+", upkeep)) == CONTROLLERS


def test_the_gate_may_stop_work_and_not_start_it():
    root = Path(__file__).parents[2]
    text = (root / "deploy/workload-gate/rbac.yaml").read_text()
    role, _, lease, _, hook, _ = yaml.safe_load_all(text)
    assert [r["verbs"] for r in lease["rules"]] == [["get"]]
    # Whoever may write webhooks can see and block every request in the cluster.
    (rule,) = hook["rules"]
    assert rule["verbs"] == ["get"] and len(rule["resourceNames"]) == 1
    for rule in role["rules"]:
        if rule["resources"] == ["namespaces"]:
            assert rule["verbs"] == ["get"]
        elif "networkpolicies" not in rule["resources"]:
            assert set(rule["verbs"]) == {"get", "list", "delete"}
