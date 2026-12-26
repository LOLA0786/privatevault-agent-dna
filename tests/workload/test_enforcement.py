"""The gate notices when a network opens under a running program, and when the
cluster stops asking it."""

from __future__ import annotations

import copy
import http.server
import json
import os
import signal
import subprocess
import threading
import time
import urllib.error
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from agent_dna.workload.enforcement import Alarm, read_webhook
from agent_dna.workload.job import SAW_IT_OPEN, job_manifest

from .test_reaper import finish, tick, verify
from .world import GUARD, WEBHOOK, Lab, parameters

RUNNING = {"name": "main", "state": {"running": {}}}
DONE = {"name": "main", "state": {"terminated": {"exitCode": 0}}}


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def ended(code):
    return {"terminated": {"exitCode": code, "reason": "Error"}}


def watch(lab, main=RUNNING, **states):
    """What Kubernetes says about the watch of the first Pod."""
    pod = next(iter(lab.cluster.pod_list.values()))
    guard = {"name": "network-guard", "state": ended(0)}
    pod["status"] |= {
        "containerStatuses": [main],
        "initContainerStatuses": [guard, {"name": "network-watch", **states}],
    }


# ------------------------------------------------------------------ the watch


def run_watch(tmp_path, answers):
    """The real script in a real shell, with an ``nc`` that answers as told."""
    (tmp_path / "answers").write_text("\n".join(answers.split()) + "\n")
    fake = f"""#!/bin/sh
f={tmp_path}/answers; a=$(head -n1 $f); [ -n "$a" ] && sed -i.bak 1d $f; [ "$a" = open ]
"""
    (tmp_path / "nc").write_text(fake)
    (tmp_path / "nc").chmod(0o755)
    return subprocess.Popen(
        [*GUARD.watch_command()],
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}"},
        stdout=subprocess.PIPE,
        text=True,
    )


def test_the_watch_ends_at_the_first_canary_that_answers(tmp_path):
    watching = run_watch(tmp_path, "shut shut shut open")
    said, _ = watching.communicate(timeout=20)
    assert watching.returncode == SAW_IT_OPEN and "is open" in said


def test_the_watch_goes_on_while_the_network_is_closed_and_leaves_politely(tmp_path):
    watching = run_watch(tmp_path, "shut " * 50)
    time.sleep(3)
    assert watching.poll() is None
    watching.send_signal(signal.SIGTERM)
    assert watching.wait(timeout=5) == 0


def test_the_watch_runs_beside_the_program():
    pod = job_manifest(parameters(), guard=GUARD)["spec"]["template"]["spec"]
    guard, beside = pod["initContainers"]
    assert "restartPolicy" not in guard and beside["restartPolicy"] == "Always"
    assert beside["command"][4:] == guard["command"][4:]


@pytest.mark.parametrize(
    "states",
    [
        {"state": ended(SAW_IT_OPEN)},
        {"state": {"waiting": {}}, "lastState": ended(SAW_IT_OPEN)},
        {"state": {"running": {}}, "lastState": ended(SAW_IT_OPEN)},
    ],
)
def test_work_is_stopped_at_once_when_its_network_opens(lab, states):
    lab.launch(parameters())
    watch(lab, state={"running": {}})
    tick(lab, 1)
    assert lab.state() == [("train-1", "RUNNING")]
    watch(lab, **states)
    tick(lab, 1)
    assert lab.cluster.job_list == {} and set(lab.cluster.graces) == {1}
    lab.cluster.exit()
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "NETWORK_OPEN")


def test_a_program_that_ended_meanwhile_does_not_hide_it(lab):
    job = lab.launch(parameters())
    finish(lab, job)
    watch(lab, main=DONE, state=ended(SAW_IT_OPEN))
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "NETWORK_OPEN")


def test_work_without_a_watch_is_stopped(lab):
    lab.launch(parameters())
    watch(lab, state={"waiting": {}}, lastState=ended(137))
    tick(lab, 1)
    lab.cluster.exit()
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "NETWORK_UNWATCHED")


def test_a_watch_that_ends_after_the_program_means_nothing(lab):
    job = lab.launch(parameters())
    finish(lab, job)
    watch(lab, main=DONE, state=ended(137))
    tick(lab, 1)
    assert lab.events()[-1] == ("STOPPED", "COMPLETED")


# ------------------------------------------------------- is the gate asked


def gaps(lab):
    return [
        (r["event"], r["reason"], r["namespace"])
        for r in lab.store.records()
        if r["event"].startswith("ENFORCEMENT")
    ]


def look(lab, seconds=1):
    lab.later(seconds)
    lab.enforcement.tick(lab.now, lab.reaper.trouble)


def refused_now(lab):
    p = parameters(name="next")
    return lab.submit(p, lab.permit(p))[0]


def _ignore(hook):
    hook["failurePolicy"] = "Ignore"


def _skip(hook):
    hook["objectSelector"] = {"matchLabels": {"nobody": "has-this"}}


def _narrow(hook):
    hook["rules"].pop()


def _elsewhere(hook):
    hook["clientConfig"]["url"] = "https://yes.example/admit"


def _except(hook):
    hook["matchConditions"].append({"name": "x", "expression": "false"})


@pytest.mark.parametrize("change", [_ignore, _skip, _narrow, _elsewhere, _except])
def test_a_changed_webhook_is_noticed_and_stops_new_work(lab, change):
    change(lab.cluster.hook["webhooks"][0])
    look(lab)
    assert "WEBHOOK_CHANGED" in refused_now(lab)
    lab.cluster.hook = copy.deepcopy(WEBHOOK)
    look(lab)
    assert gaps(lab) == [
        ("ENFORCEMENT_OFF", "WEBHOOK_CHANGED", ""),
        ("ENFORCEMENT_ON", "WEBHOOK_CHANGED", ""),
    ]
    assert refused_now(lab) is None


def test_a_gap_is_recorded_once_and_survives_a_restart(lab, tmp_path):
    lab.cluster.hook = None
    lab.cluster.namespace_labels = {}
    look(lab)
    look(lab)
    lab.store.close()
    lab.start()
    both = [
        ("ENFORCEMENT_OFF", "LABEL_MISSING", "research"),
        ("ENFORCEMENT_OFF", "WEBHOOK_MISSING", ""),
    ]
    assert gaps(lab) == both
    lab.cluster.hook = copy.deepcopy(WEBHOOK)
    look(lab, 60)
    assert gaps(lab) == [*both, ("ENFORCEMENT_ON", "WEBHOOK_MISSING", "")]
    done = verify(lab, tmp_path)
    assert done.returncode == 0
    assert "WEBHOOK_MISSING: 2" in done.stdout and "for 61s" in done.stdout
    assert "LABEL_MISSING research" in done.stdout and "STILL OFF" in done.stdout


def test_a_canary_that_went_silent_is_a_gap(lab, monkeypatch):
    look(lab)
    monkeypatch.setattr("agent_dna.workload.network._answers", lambda _: False)
    look(lab, 60)
    assert gaps(lab) == [("ENFORCEMENT_OFF", "CANARY_SILENT", "")]


def test_a_canary_that_restarts_with_the_gate_is_no_alarm(lab, monkeypatch):
    """An upgrade gives both a new image. Nothing starts meanwhile."""
    monkeypatch.setattr("agent_dna.workload.network._answers", lambda _: False)
    look(lab)
    assert "CANARY_SILENT" in refused_now(lab)
    assert lab.enforcement.told == () and gaps(lab) == []
    look(lab, 60)
    assert gaps(lab) == [("ENFORCEMENT_OFF", "CANARY_SILENT", "")]


def test_a_network_that_cannot_be_kept_is_a_gap(lab, monkeypatch):
    def forbidden(namespace):
        raise PermissionError("no right")

    monkeypatch.setattr(lab.cluster, "policies", forbidden)
    lab.reaper.tick(lab.now)
    look(lab)
    assert gaps(lab) == [("ENFORCEMENT_OFF", "NETWORK_NOT_KEPT", "research")]
    monkeypatch.undo()
    lab.reaper.tick(lab.now)
    look(lab)
    assert gaps(lab)[-1] == ("ENFORCEMENT_ON", "NETWORK_NOT_KEPT", "research")


def unreached(policy, *, replace):
    """What the API server says while the gate's own webhook does not answer."""
    name = WEBHOOK["webhooks"][0]["name"]
    said = f'Internal error occurred: failed calling webhook "{name}": refused'
    raise urllib.error.HTTPError("https://k8s.example", 500, said, {}, None)


def test_the_first_seconds_of_an_install_are_no_alarm(lab, monkeypatch):
    lab.cluster.policy_list.clear()
    monkeypatch.setattr(lab.cluster, "write_policy", unreached)
    lab.reaper.tick(lab.now)
    look(lab)
    assert "GATE_NOT_REACHED" in refused_now(lab)
    assert lab.enforcement.told == () and gaps(lab) == []
    monkeypatch.undo()
    lab.reaper.tick(lab.now)
    look(lab)
    assert refused_now(lab) is None and gaps(lab) == []


def test_a_gate_that_stays_out_of_reach_is(lab, monkeypatch):
    lab.cluster.policy_list.clear()
    monkeypatch.setattr(lab.cluster, "write_policy", unreached)
    lab.reaper.tick(lab.now)
    look(lab, 59)
    assert lab.enforcement.told == ()
    look(lab)
    assert gaps(lab) == [("ENFORCEMENT_OFF", "GATE_NOT_REACHED", "research")]
    (told,) = lab.enforcement.told
    assert "failed calling webhook" in told.detail


def test_one_failed_look_is_no_alarm_and_three_are(lab, monkeypatch):
    def down(name):
        raise OSError("connection refused")

    monkeypatch.setattr(lab.cluster, "webhook", down)
    look(lab)
    look(lab)
    assert gaps(lab) == [] and refused_now(lab) is None
    look(lab)
    assert gaps(lab) == [("ENFORCEMENT_OFF", "NOT_CHECKED", "")]
    assert "NOT_CHECKED" in lab.submit(parameters(), lab.permit(parameters()))[0]


def test_nothing_starts_before_the_first_look(lab, monkeypatch):
    monkeypatch.setattr("agent_dna.workload.enforcement.Enforcement.tick", lambda *_: 0)
    lab.store.close()
    lab.start()
    assert "not looked at yet" in refused_now(lab)


def test_the_installed_file_leaves_nothing_to_default(tmp_path):
    (hook,) = WEBHOOK["webhooks"]
    assert set(hook) == {
        "name",
        "clientConfig",
        "admissionReviewVersions",
        "failurePolicy",
        "matchPolicy",
        "sideEffects",
        "timeoutSeconds",
        "namespaceSelector",
        "objectSelector",
        "matchConditions",
        "rules",
    }
    weak = copy.deepcopy(WEBHOOK)
    weak["webhooks"][0]["failurePolicy"] = "Ignore"
    (tmp_path / "weak.yaml").write_text(yaml.safe_dump(weak))
    with pytest.raises(ValueError, match="fail closed"):
        read_webhook(tmp_path / "weak.yaml")


# ------------------------------------------------------------------ the alarm


class _Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.got.append((self.headers["Authorization"], json.loads(body)))
        self.send_response(self.server.answer)
        self.end_headers()

    def log_message(self, *_):
        pass


@pytest.fixture
def receiver():
    with http.server.HTTPServer(("127.0.0.1", 0), _Receiver) as server:
        server.got, server.answer = [], 204
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()


def test_the_alarm_is_sent_until_it_arrives_and_then_once(lab, receiver, tmp_path):
    (tmp_path / "alarm.key").write_text("secret\n")
    url = f"http://127.0.0.1:{receiver.server_port}/alarm"
    alarm = Alarm(lab.enforcement, url, str(tmp_path / "alarm.key"))
    alarm.tick()
    assert receiver.got == []
    lab.cluster.hook = None
    look(lab)
    receiver.answer = 500
    with pytest.raises(OSError):
        alarm.tick()
    receiver.answer = 204
    alarm.tick()
    alarm.tick()
    assert len(receiver.got) == 2
    key, body = receiver.got[-1]
    assert key == "Bearer secret" and "WEBHOOK_MISSING" in body["text"]
    lab.cluster.hook = copy.deepcopy(WEBHOOK)
    look(lab)
    alarm.tick()
    assert receiver.got[-1][1]["text"].endswith("on again")


def test_the_alarm_does_not_leave_this_host_in_the_clear(lab):
    with pytest.raises(ValueError, match="https"):
        Alarm(lab.enforcement, "http://alarms.example/x", "key")


def test_the_status_page_says_so(lab, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from agent_dna.workload import server

    folder = Path(__file__).parents[2] / "deploy/workload-gate"
    monkeypatch.setattr(server, "KubeCluster", lambda **_: lab.cluster)
    (tmp_path / "trust.json").write_text(json.dumps(lab.bundle))
    (tmp_path / "key").write_bytes(b"k" * 32)
    (tmp_path / "key").chmod(0o600)
    (tmp_path / "data").mkdir()
    canary = GUARD.canaries[0]
    settings = {
        "receiver_id": "r",
        "destination": "https://k8s.example",
        "trust_bundle_file": str(tmp_path / "trust.json"),
        "receipt_key_file": str(tmp_path / "key"),
        "receipt_key_id": "gate-01",
        "data_directory": str(tmp_path / "data"),
        "namespaces": ["research"],
        "agents": {},
        "budgets": {},
        "revocations": {"url": "http://127.0.0.1:9/", "api_key_file": "none"},
        "kubernetes": {},
        "identity": "gate",
        "network": {
            "guard_image": GUARD.image,
            "canaries": [{"ip": canary.ip, "port": canary.port}],
            "never": [],
        },
        "canary_listen": {},
        "webhook_file": str(folder / "webhook.yaml"),
        "alarm": None,
        "listen": {},
        "interval_seconds": 1,
    }
    service = server.Service(settings)
    client = TestClient(service.app)
    assert client.get("/enforcement").status_code == 503  # nothing known yet
    service.step()
    assert client.get("/enforcement").json() == {"gaps": []}
    lab.cluster.namespace_labels = {}
    service.step()
    answer = client.get("/enforcement")
    assert answer.status_code == 503
    assert [g["reason"] for g in answer.json()["gaps"]] == ["LABEL_MISSING"]
    lab.cluster.namespace_labels = {"privatevault.io/governed": "true"}
    service.step()
    service._last_tick -= timedelta(seconds=60)
    assert "lately" in client.get("/enforcement").json()["gaps"][0]["detail"]
