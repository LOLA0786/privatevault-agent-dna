"""The check for clusters that somebody else runs. CI runs it whole, on k3s."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from proof.workload_gate import cloud

HERE = Path(cloud.__file__).parent


@pytest.mark.parametrize(
    ("refusal", "network"),
    [
        (
            'error: failed to create ClusterIP service: Service "x" is invalid: '
            'spec.clusterIPs: Invalid value: ["1.1.1.1"]: failed to allocate IP '
            "1.1.1.1: the provided IP (1.1.1.1) is not in the valid range. The range "
            "of valid IPs is 10.43.0.0/16",
            "10.43.0.0/16",
        ),
        ("The range of valid IPs is 34.118.224.0/20.\nmore", "34.118.224.0/20"),
    ],
)
def test_the_service_range_is_read_from_the_refusal(refusal, network):
    assert cloud.service_range(refusal) == network


def test_another_answer_is_not_taken_for_a_range():
    with pytest.raises(RuntimeError, match="no service range"):
        cloud.service_range("Forbidden")


def test_the_canary_gets_an_address_that_nobody_has():
    used = ["10.43.0.1", "10.43.0.11", "None"]
    assert cloud.free_address("10.43.0.0/16", used) == "10.43.0.12"
    with pytest.raises(RuntimeError, match="no free address"):
        cloud.free_address("10.43.0.0/29", used)


def test_an_image_goes_to_the_chart_by_tag_or_digest():
    digest = "sha256:" + "a" * 64
    assert cloud.image_values(f"ghcr.io/x/y@{digest}") == {
        "repository": "ghcr.io/x/y",
        "digest": digest,
    }
    tagged = {"repository": "host:5000/y", "tag": "v1"}
    assert cloud.image_values("host:5000/y:v1") == tagged
    with pytest.raises(ValueError, match="tag or a digest"):
        cloud.image_values("host:5000/y")


def test_a_remark_of_kubectl_does_not_get_into_the_record():
    kube = cloud.Kube(["sh", "-c", """echo '{"a": 1}'; echo 'E1 EOF' >&2"""], {})
    assert kube("exec") == '{"a": 1}'
    assert kube.run("exec") == (0, '{"a": 1}\nE1 EOF')


def test_a_record_that_arrives_in_part_is_asked_for_again(tmp_path):
    with sqlite3.connect(tmp_path / "workloads.db") as db:
        db.execute("CREATE TABLE workload_records (sequence, record)")
        rows = [{"event": "STOPPED", "name": n, "reason": "X"} for n in ("a", "b")]
        for number, row in enumerate(rows):
            db.execute(
                "INSERT INTO workload_records VALUES (?,?)", (number, json.dumps(row))
            )
    script = cloud.EXPORT.replace("/data/", f"{tmp_path}/")
    asked = ["workloads", "workload_records", "record"]
    whole = subprocess.run(
        [sys.executable, "-c", script, *asked], capture_output=True, text=True
    ).stdout.strip()

    def check(*answers):
        left = list(answers)
        found = cloud.Check.__new__(cloud.Check)
        found.folder, found.kube = tmp_path, lambda *args: left.pop(0)
        return found

    assert check(whole[9:], whole[:-9], "", whole).ends() == {"a": "X", "b": "X"}
    with pytest.raises(RuntimeError, match="do not arrive in one piece"):
        check(*[whole[9:]] * 5).ends()


def test_the_report_names_the_network_plugin():
    def daemonset(name, image):
        spec = {"containers": [{"image": image}]}
        return {"metadata": {"name": name}, "spec": {"template": {"spec": spec}}}

    found = [
        daemonset("aws-node", "x.amazonaws.com/amazon-k8s-cni:v1.20.0@sha256:12"),
        daemonset("kube-proxy", "k:v1"),
    ]
    assert cloud.plugin(found) == "Amazon VPC CNI v1.20.0"
    assert cloud.plugin(found[1:]) == "not recognised"


def test_the_eks_cluster_enforces_network_policies():
    config = yaml.safe_load((HERE / "eks.yaml").read_text())
    (cni,) = [a for a in config["addons"] if a["name"] == "vpc-cni"]
    assert yaml.safe_load(cni["configurationValues"]) == {"enableNetworkPolicy": "true"}


# ------------------------------------------------------- the cluster is deleted

FAKE = """\
#!/bin/bash
echo "$(basename "$0") $*" >> "$FAKE/calls"
case "$(basename "$0") $*" in
  "gcloud config get-value project") echo a-project ;;
  "gcloud container clusters list"*) cat "$FAKE/state" 2>/dev/null; exit "${LIST:-0}" ;;
  "gcloud container clusters create"*) echo RUNNING > "$FAKE/state"; exit "${CREATE:-0}" ;;
  "gcloud container clusters delete"*) rm "$FAKE/state" ;;
  "aws sts"*) echo 123456789012 ;;
  "aws eks list-clusters"*) printf 'other\\t'; [ ! -f "$FAKE/state" ] || echo pv-gate-check ;;
  "aws eks describe-cluster"*) cat "$FAKE/state" ;;
  "eksctl create"*) cat > "$FAKE/config"; echo ACTIVE > "$FAKE/state" ;;
  "eksctl delete"*) rm "$FAKE/state" ;;
  "kubectl apply"*) cat > /dev/null ;;
  "kubectl config current-context") echo the-context ;;
  "uv run"*) exit "${CHECK:-0}" ;;
esac
"""


TOOLS = ("gcloud", "gke-gcloud-auth-plugin", "aws", "eksctl", "kubectl", "helm", "uv")


@pytest.fixture
def shell(tmp_path):
    folder = tmp_path / "bin"
    folder.mkdir()
    for tool in TOOLS:
        (folder / tool).write_text(FAKE)
        (folder / tool).chmod(0o755)

    def run(*args, answer="yes\n", **settings):
        (tmp_path / "calls").write_text("")
        env = {
            "PATH": f"{folder}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "FAKE": str(tmp_path),
        }
        done = subprocess.run(
            ["bash", str(HERE / "cloud.sh"), *args],
            input=answer,
            capture_output=True,
            text=True,
            env=env | settings,
        )
        calls = (tmp_path / "calls").read_text().splitlines()
        return done.returncode, done.stdout + done.stderr, calls

    run.state = tmp_path / "state"
    run.config = tmp_path / "config"
    return run


def order(calls, *wanted):
    """Where each of these happened, in the calls that were made."""
    return [next(i for i, c in enumerate(calls) if c.startswith(w)) for w in wanted]


GKE = ("gcloud container clusters create", "uv run", "gcloud container clusters delete")
EKS = ("eksctl create", "uv run", "eksctl delete")


@pytest.mark.parametrize(("name", "steps"), [("gke", GKE), ("eks", EKS)])
@pytest.mark.parametrize("check", ["0", "1"])
def test_the_cluster_is_deleted_whatever_the_result(shell, name, steps, check):
    code, _, calls = shell(name, CHECK=check)
    assert code == int(check) and not shell.state.exists()
    assert order(calls, *steps) == sorted(order(calls, *steps))
    assert "--context the-context" in next(c for c in calls if c.startswith("uv"))


def test_nothing_is_made_without_a_yes(shell):
    code, said, calls = shell("gke", answer="y\n")
    assert code == 1 and "Nothing was made" in said
    assert not [c for c in calls if "create" in c or "enable" in c]


def test_what_kubectl_needs_for_gke_is_asked_for_first(shell):
    """Without it the cluster is made, and paid for, and nobody can reach it."""
    (shell.state.parent / "bin/gke-gcloud-auth-plugin").unlink()
    code, said, calls = shell("gke")
    assert code == 1 and "gke-gcloud-auth-plugin" in said and not calls


def test_a_cluster_that_came_up_broken_is_deleted_too(shell):
    code, _, calls = shell("gke", CREATE="1")
    assert code == 1 and not shell.state.exists()
    assert not [c for c in calls if c.startswith("uv")]


def test_not_being_able_to_look_is_not_taken_for_no_cluster(shell):
    code, said, _ = shell("gke", "delete", LIST="1")
    assert code == 1 and "no cluster" not in said.lower()


def test_a_run_that_was_cut_off_is_cleaned_up(shell):
    shell.state.write_text("RUNNING\n")
    code, said, calls = shell("gke", "delete")
    assert code == 0 and "The cluster is deleted" in said
    volumes, cluster = order(calls, "kubectl delete namespace", GKE[2])
    assert volumes < cluster


def test_the_region_reaches_eksctl(shell):
    shell("eks", AWS_REGION="eu-west-1")
    assert "region: eu-west-1" in shell.config.read_text()
