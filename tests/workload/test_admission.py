"""The cluster's gate: what starts work, what may change it, what is refused."""

from __future__ import annotations

import copy
from concurrent.futures import ThreadPoolExecutor

import pytest
from nacl.signing import SigningKey

from agent_dna.receiver.permit_header import encode_permit_header
from agent_dna.workload.admission import (
    CONTROLLERS,
    EXTEND,
    JOB_CONTROLLER,
    MARGIN_SECONDS,
    job_path,
)
from agent_dna.workload.job import job_manifest

from .world import AGENT, GUARD, OTHER, OTHER_USER, Lab, parameters


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def test_an_approved_job_starts_once(lab):
    p = parameters()
    permit = lab.permit(p)
    assert lab.submit(p, permit)[0] is None
    assert lab.state() == [("train-1", "ADMITTED")]
    # The same permit again, for the same Job.
    assert "RECEIVER_PERMIT_CONSUMED" in lab.submit(p, permit)[0]
    assert lab.state() == [("train-1", "ADMITTED")]
    assert [r["outcome"] for r in lab.gate.ledger.iter_receipts()] == [
        "ADMITTED",
        "REFUSED",
    ]


WRONG = {  # reason: how the permit or its sender is wrong
    "RECEIVER_PERMIT_MISSING": (None, {}),
    "RECEIVER_WIRE_MISMATCH": ({"p": parameters(parallelism=1)}, {}),
    "RECEIVER_PERMIT_SIGNATURE_INVALID": ({"key": SigningKey.generate()}, {}),
    "RECEIVER_AUDIENCE_MISMATCH": ({"credential_audience": "other.example"}, {}),
    "RECEIVER_OPERATION_MISMATCH": ({"operation": "POST /pay"}, {}),
    "authenticated " + OTHER_USER: ({}, {"user": OTHER_USER}),
    "not cluster.launch_job": ({"capability": "payments.pay"}, {}),
    "could outlive its permit": ({"seconds": 60 + MARGIN_SECONDS - 1}, {}),
    "no budget is set for " + OTHER: ({"agent": OTHER}, {"user": OTHER_USER}),
}


@pytest.mark.parametrize("reason", WRONG)
def test_each_wrong_permit_is_refused_for_its_own_reason(lab, reason):
    wrong, extra = WRONG[reason]
    p = parameters()
    permit = None if wrong is None else lab.permit(**({"p": p} | wrong))
    refusal, _ = lab.submit(p, permit, **extra)
    assert reason in refusal
    assert lab.state() == [] and lab.cluster.job_list == {}
    (receipt,) = lab.gate.ledger.iter_receipts()
    assert receipt["outcome"] == "REFUSED"
    if permit is not None:  # refused before the permit was used up
        assert not lab.gate.ledger.is_consumed(
            permit["organisation_id"], permit["execution_authorization_id"]
        )


def test_time_and_revocation(lab):
    p = parameters()
    late, revoked, by_agent = lab.permit(p), lab.permit(p), lab.permit(p)
    lab.publish(("authorization", revoked["execution_authorization_id"]))
    assert "RECEIVER_PERMIT_REVOKED" in lab.submit(p, revoked)[0]
    lab.publish(("agent", AGENT))
    assert "RECEIVER_PERMIT_REVOKED" in lab.submit(p, by_agent)[0]
    lab.later(120)
    assert "RECEIVER_PERMIT_EXPIRED" in lab.submit(p, late)[0]
    lab.later(7200)
    assert "RECEIVER_REVOCATION_LIST_STALE" in lab.submit(p, lab.permit(p))[0]


def test_a_field_outside_the_permit_is_refused_with_a_receipt(lab):
    p = parameters()
    permit = lab.permit(p)
    job = lab.received(
        job_manifest(p, guard=GUARD, permit=encode_permit_header(permit))
    )
    job["spec"]["template"]["spec"]["hostPID"] = True
    refusal = lab.ask("CREATE", "jobs", job)
    assert "RECEIVER_WIRE_MISMATCH" in refusal and "hostPID" in refusal
    assert lab.submit(p, permit)[0] is None  # the permit was not used up


@pytest.mark.parametrize(
    ("group", "resource", "sub", "operation"),
    [
        ("", "pods", "", "CREATE"),
        ("", "pods", "exec", "CONNECT"),
        ("", "pods", "attach", "CONNECT"),
        ("", "pods", "ephemeralcontainers", "UPDATE"),
        ("", "pods", "", "UPDATE"),
        ("", "replicationcontrollers", "", "CREATE"),
        ("apps", "deployments", "", "CREATE"),
        ("apps", "statefulsets", "scale", "UPDATE"),
        ("apps", "daemonsets", "", "CREATE"),
        ("batch", "cronjobs", "", "CREATE"),
        ("example.com", "clusters", "", "CREATE"),
    ],
)
def test_no_other_way_in_works_even_with_a_good_permit(
    lab, group, resource, sub, operation
):
    permit = encode_permit_header(lab.permit(parameters()))
    obj = {"metadata": {"name": "x", "annotations": {"privatevault.io/permit": permit}}}
    refusal = lab.ask(operation, resource, obj, group=group, sub=sub)
    assert refusal and "only a Job with a permit" in refusal
    assert [r["outcome"] for r in lab.gate.ledger.iter_receipts()] == ["REFUSED"]


def test_an_agent_cannot_write_how_its_job_is_doing(lab):
    refusal = lab.ask("UPDATE", "jobs", {"metadata": {"name": "x"}}, sub="status")
    assert "only Kubernetes writes how a Job is doing" in refusal


def test_only_the_job_controller_makes_pods_and_only_for_admitted_jobs(lab):
    job = lab.launch(parameters())
    pod = lab.pod(job, "extra")
    assert lab.ask("CREATE", "pods", pod, user=JOB_CONTROLLER, group="") is None
    assert lab.ask("CREATE", "pods", pod, group="")
    stranger = copy.deepcopy(pod)
    stranger["metadata"]["ownerReferences"][0]["uid"] = "another-job"
    assert lab.ask("CREATE", "pods", stranger, user=JOB_CONTROLLER, group="")
    for controller in CONTROLLERS - {JOB_CONTROLLER}:
        assert lab.ask("CREATE", "pods", pod, user=controller, group="")


def test_a_longer_run_needs_a_new_permit(lab):
    job = lab.launch(parameters())
    longer = copy.deepcopy(job)
    longer["spec"]["activeDeadlineSeconds"] = 500
    refusal = lab.ask("UPDATE", "jobs", longer, old=job)
    assert (
        "RECEIVER_OPERATION_MISMATCH" in refusal
    )  # it still carries the launch permit
    lab.later(50)
    assert lab.extend(job, 100) is None
    (workload,) = lab.store.open()
    assert workload["ends_at"] == "2026-12-23T10:02:50Z"
    assert "above the approved maximum" in lab.extend(job, 601, seconds=900)
    assert "could outlive its permit" in lab.extend(job, 200)
    assert "authenticated" in lab.extend(job, 100, ask={"user": OTHER_USER})
    assert "another agent" in lab.extend(
        job, 100, agent=OTHER, ask={"user": OTHER_USER}
    )


def test_an_extension_permit_fits_one_job_and_starts_nothing(lab):
    first, second = lab.launch(parameters()), lab.launch(parameters(name="train-2"))
    asked = {
        "namespace": "research",
        "name": "train-1",
        "job_uid": first["metadata"]["uid"],
        "deadline_seconds": 100,
    }
    permit = encode_permit_header(
        lab.permit(
            asked,
            capability=EXTEND,
            operation="PATCH " + job_path("research", "train-1"),
        )
    )
    other = copy.deepcopy(second)
    other["spec"]["activeDeadlineSeconds"] = 100
    other["metadata"]["annotations"]["privatevault.io/permit"] = permit
    refusal = lab.ask("UPDATE", "jobs", other, old=second)
    assert "RECEIVER_OPERATION_MISMATCH" in refusal
    p = parameters(name="train-3")
    refusal, _ = lab.submit(p, lab.permit(p, capability=EXTEND))
    assert "not cluster.launch_job" in refusal


def test_a_job_cannot_be_deleted_without_its_pods(lab):
    job = lab.launch(parameters())
    for options in ({"propagationPolicy": "Orphan"}, {"orphanDependents": True}):
        refusal = lab.ask("DELETE", "jobs", None, old=job, options=options)
        assert "must also stop its Pods" in refusal
    assert lab.ask("DELETE", "jobs", None, old=job, options={}) is None


def test_the_budget_is_held_at_launch_and_a_refusal_gives_it_back(tmp_path):
    # One launch: 2 pods x 0.5 cores x 600 s = 600 core-seconds.
    lab = Lab(tmp_path, core_seconds=1300, gpu_seconds=100)
    lab.launch(parameters(name="one"))
    lab.launch(parameters(name="two"))
    p = parameters(name="three")
    permit = lab.permit(p)
    refusal = lab.submit(p, permit)[0]
    assert "600 core_seconds asked, 1200 of 1300 already used" in refusal
    small = parameters(name="four", parallelism=1, max_runtime_seconds=60, gpus=2)
    assert "120 gpu_seconds asked, 0 of 100" in lab.submit(small, lab.permit(small))[0]
    # The refused one held 30 core-seconds for a moment. They are free again.
    fits = parameters(
        name="five", parallelism=1, cpu_millis=1000, max_runtime_seconds=100
    )
    assert lab.submit(fits, lab.permit(fits))[0] is None


def test_a_name_in_use_is_refused_before_the_permit_is_used(lab):
    lab.launch(parameters())
    p = parameters(parallelism=1)
    permit = lab.permit(p)
    assert "has not ended yet" in lab.submit(p, permit)[0]
    assert not lab.gate.ledger.is_consumed(
        permit["organisation_id"], permit["execution_authorization_id"]
    )


def test_one_permit_starts_one_job_under_a_race(lab):
    p = parameters()
    header = encode_permit_header(lab.permit(p))
    jobs = [
        lab.received(job_manifest(p, guard=GUARD, permit=header)) for _ in range(24)
    ]
    with ThreadPoolExecutor(12) as pool:
        answers = list(pool.map(lambda job: lab.ask("CREATE", "jobs", job), jobs))
    winners = [j for j, refusal in zip(jobs, answers, strict=True) if refusal is None]
    assert len(winners) == 1
    (workload,) = lab.store.open()
    assert workload["state"] == "ADMITTED"
    assert workload["job_uid"] == winners[0]["metadata"]["uid"]


def test_a_dry_run_uses_nothing(lab):
    p = parameters()
    permit = lab.permit(p)
    assert "dry run" in lab.submit(p, permit, dryRun=True)[0]
    assert list(lab.gate.ledger.iter_receipts()) == []
    assert lab.submit(p, permit)[0] is None


@pytest.mark.parametrize(
    "document", [None, {}, {"request": {}}, {"request": {"uid": "u"}}, 5]
)
def test_what_cannot_be_read_is_refused(lab, document):
    assert lab.admission.review(document)["response"]["allowed"] is False


def test_a_broken_store_refuses(lab):
    p = parameters()
    lab.store.close()
    refusal, _ = lab.submit(p, lab.permit(p))
    assert refusal and lab.cluster.job_list == {}
