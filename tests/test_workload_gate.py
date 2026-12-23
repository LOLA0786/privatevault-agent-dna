"""Control-plane and process-boundary checks for the managed Wasm runtime."""

from __future__ import annotations

import base64
import copy
import json
import signal
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from nacl.exceptions import CryptoError
from nacl.public import SealedBox
from pydantic import ValidationError
from wasmtime import wat2wasm

from agent_dna.enterprise.protocol import digest
from demos.workload_gate.auditor import current_head
from demos.workload_gate.lab import LOOP, NETWORK, WEIGHT, Lab, await_stop
from demos.workload_gate.ledger import initial
from demos.workload_gate.protocol import DeniedError, Policy, Ticket, now_ms, seal, sha
from demos.workload_gate.rules import reserve
from demos.workload_gate.runtime import Process, preflight
from demos.workload_gate.witness import ZERO_HASH, Witness
from tools.verify_workload import Review, verify


@pytest.fixture()
def lab(tmp_path):
    l0 = Lab(tmp_path)
    with l0.witness(), l0.broker() as broker:
        yield l0, broker


def test_direct_authority_and_policy_pins(lab):
    world, b = lab
    valid = world.launch()
    altered = copy.deepcopy(valid)
    altered["ticket"]["action"]["subject"] = "bob"
    for req in [
        altered,
        valid | {"presentation": valid["approval"]},
        valid | {"approval": valid["presentation"]},
    ]:
        assert b.submit(req)["reason"] == "invalid_signature"
    wrong = copy.deepcopy(valid)
    wrong["ticket"]["domain"] = "a" * 64
    assert b.submit(wrong)["reason"] == "wrong_domain"
    assert b.submit(world.launch(actor="bob"))["reason"] == "root_only"
    assert b.submit(world.launch(device="cuda"))["reason"] == "gpu_denied"
    assert not b.status()["jobs"]
    assert b.submit(valid)["ok"]
    assert b.submit(valid)["reason"] == "replay"
    assert len(b._workers) == 1
    step = world.compute("ordinary", 41)
    changed = copy.deepcopy(step)
    changed["ticket"]["action"]["value"] += 1
    assert b.submit(changed)["reason"] == "invalid_signature"
    assert b.submit(step)["output"] == 42
    assert b.submit(step)["reason"] == "replay"
    assert b.status()["spent"]["root"]["inferences"] == 0
    with pytest.raises(ValidationError):
        Policy.model_validate(
            world.policy.model_dump() | {"issuer": world.pub("broker")}
        )


def test_strict_types_and_time(lab):
    w, b = lab
    for bad in [False, -1, "1", 1.0]:
        req = w.launch()
        req["ticket"]["action"]["grant"]["ceiling"]["inferences"] = bad
        with pytest.raises(ValueError):
            b.submit(req)
    req = w.launch()
    req["ticket"]["action"]["network"] = True
    with pytest.raises(ValueError):
        b.submit(req)
    a = w.launch()["ticket"]["action"]
    for start in [now_ms() - 10000, now_ms() + 10000]:
        assert (
            b.submit(w.ticket("when", "controller", a, ttl=500, issued=start))["reason"]
            == "outside_window"
        )
    assert b.submit(w.launch(ttl=30001))["reason"] == "outside_window"
    assert not b.status()["spent"]["root"]["compute_ms"]


def test_imports_and_changed_module_refused(lab):
    w, b = lab
    if sys.platform == "linux":
        assert w.policy.isolation == "wasm+seccomp"
        # Apply only in a disposable process. Test both stream and datagram sockets.
        probe = """
import socket
from demos.workload_gate.worker import restrict_sockets
restrict_sockets()
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    try:
        with socket.socket(socket.AF_INET, kind):
            raise RuntimeError("worker could open a socket")
    except PermissionError:
        pass
"""
        subprocess.run([sys.executable, "-c", probe], check=True)
    else:
        assert w.policy.isolation == "wasm"
        w.policy = w.policy.model_copy(update={"isolation": "wasm+seccomp"})
        with pytest.raises(DeniedError, match="isolation_unavailable"):
            w.broker()
        w.policy = w.policy.model_copy(update={"isolation": "wasm"})
    assert b.submit(w.launch(raw=NETWORK))["reason"] == "imports_forbidden"
    assert b.submit(w.launch(raw=b"unapproved"))["reason"] == "widened"
    for host in ["sock_open", "path_open", "proc_spawn", "connect", "fd_write"]:
        raw = bytes(wat2wasm(f'(module (import "host" "{host}" (func)))'))
        with pytest.raises(DeniedError, match="imports_forbidden"):
            preflight(raw)
    with pytest.raises(DeniedError):
        preflight(bytes(wat2wasm('(module (func (export "run")))')))
    assert b.status()["used"] == {}
    assert not b._workers


def test_child_attenuation_and_revocation(lab):
    w, b = lab
    assert b.submit(w.launch(rights=["spawn", "infer.classifier"], inferences=2))["ok"]

    def child(**changes):
        options = dict(
            parent="main",
            actor="alice",
            subject="bob",
            ttl=7000,
            depth=1,
            rights=["infer.classifier"],
            inferences=1,
        )
        return w.launch("child", **(options | changes))

    for invalid in [
        child(actor="carol"),
        child(subject="alice"),
        child(subject="controller"),
        child(depth=2),
        child(ttl=24000),
        child(inferences=3),
        child(rights=["write.train"]),
    ]:
        assert not b.submit(invalid)["ok"]
    assert b.submit(child())["ok"]
    assert b.submit(w.compute("step", 0, "child", "bob"))["reason"] == "compute_denied"
    history = b.export()
    assert verify(
        w.policy.model_dump(),
        history,
        digest(w.policy),
        history["latest"]["head"]["event"],
    )["verified"]
    review = Review(w.policy.model_dump())
    for entry in history["records"]:
        event = entry["event"]
        if event["kind"] == "admitted":
            review.permit(event, event["charge"])
        review.transition(event)
    bad = w.launch(
        "extra",
        **dict(
            parent="main",
            actor="alice",
            subject="carol",
            ttl=3000,
            depth=1,
            rights=["write.train"],
        ),
    )
    with pytest.raises(ValueError, match="rights"):
        review.permit({"request": bad, "at": now_ms()}, {})
    assert b.submit(w.model("wrong", job="child"))["reason"] == "wrong_presenter"
    assert (
        b.submit(w.launch("orphan", "carol", "child", "bob", 3000, depth=0))["reason"]
        == "spawn_denied"
    )
    procs = [p.proc for p in b._workers.values()]
    assert b.submit(w.revoke())["ok"]
    assert all(p.poll() is not None for p in procs)
    assert await_stop(b, "child") == "revoked"
    assert b.submit(child())["reason"] == "replay"
    assert not b.submit(w.model("late", job="child", actor="bob"))["ok"]


def test_data_cas_no_plaintext_and_destination(lab):
    w, b = lab
    assert b.submit(w.launch())["ok"]
    first = b"confidential training example"
    req = w.write("one", first)
    assert not b.submit(req, b"wrong")["ok"]
    assert not b.status()["datasets"]
    assert b.submit(req, first)["version"] == sha(first)
    assert b.submit(req, first)["reason"] == "replay"
    assert b.submit(w.write("two", b"next"), b"next")["reason"] == "stale_dataset"
    assert b.submit(w.write("two", b"next", sha(first)), b"next")["ok"]
    assert b.status()["datasets"]["train"] == sha(b"next")
    assert (
        b.submit(w.model("wrong", "transfer", destination="other"))["reason"]
        == "model_denied"
    )
    assert (
        b.submit(w.model("bad", "read", content="a" * 64))["reason"]
        == "weight_mismatch"
    )
    for action, user in [
        (w.model("read", "read"), "alice"),
        (w.model("send", "transfer", destination="partner"), "partner"),
    ]:
        sealed = base64.b64decode(b.submit(action)["sealed"])
        with pytest.raises(CryptoError):
            SealedBox(w.keys["other"].to_curve25519_private_key()).decrypt(sealed)
        assert (
            SealedBox(w.keys[user].to_curve25519_private_key()).decrypt(sealed)
            == WEIGHT
        )
        assert b.submit(action)["reason"] == "replay"
    history = b.export()
    assert first not in json.dumps(history).encode()
    assert verify(
        w.policy.model_dump(),
        history,
        digest(w.policy),
        history["latest"]["head"]["event"],
    )["verified"]


def test_atomic_launch_and_sibling_caps(tmp_path):
    w = Lab(tmp_path, compute=40000, predictions=2)
    with w.witness(), w.broker() as b, ThreadPoolExecutor(8) as pool:
        valid = w.launch(compute_ms=33000, inferences=1)
        assert sum(x["ok"] for x in pool.map(b.submit, [valid] * 8)) == 1
        children = [
            w.launch(
                f"child{i}",
                "bob" if i % 2 else "carol",
                "main",
                "alice",
                5500,
                depth=1,
                compute_ms=5500,
                inferences=1,
            )
            for i in range(4)
        ]
        result = list(pool.map(b.submit, children))
        assert sum(x["ok"] for x in result) == 2
        assert sum(x.get("reason") == "budget_compute_ms" for x in result) == 2
        assert b.status()["spent"]["root"]["compute_ms"] == 31000
        calls = [
            w.model("a" + r["job"], "infer", r["job"], v["ticket"]["action"]["subject"])
            for r, v in zip(result, children, strict=True)
            if r["ok"]
        ]
        pred = list(pool.map(b.submit, calls))
        assert sum(x.get("prediction") == 21 for x in pred) == 1
        assert sum(x.get("reason") == "budget_inferences" for x in pred) == 1
        assert b.status()["spent"]["job:main"]["inferences"] == 1
        assert b.submit(w.revoke())["ok"]
        assert b.submit(w.launch("late", ttl=10000))["reason"] == "budget_compute_ms"


def test_gpu_charge_derived_from_lease_without_device(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from demos.workload_gate.worker import score_backend

    monkeypatch.setitem(
        sys.modules,
        "torch",
        SimpleNamespace(cuda=SimpleNamespace(is_available=lambda: False)),
    )
    with pytest.raises(RuntimeError, match="CUDA not available"):
        score_backend("cuda")
    w = Lab(tmp_path, gpu=5000)
    state = initial()

    def claim(n, ttl):
        t = Ticket.model_validate(w.launch(n, device="cuda", ttl=ttl)["ticket"])
        return reserve(w.policy, state, t, t.issued, b"")

    claim("first", 3500)
    assert state["spent"]["root"]["gpu_ms"] == 3500
    with pytest.raises(DeniedError, match="budget_gpu_ms"):
        claim("second", 1501)
    assert "second" not in state["used"]
    assert claim("second", 1500).charge.gpu_ms == 1500


def test_lease_timer_without_a_supervisor():
    proc = Process(now_ms() + 1600, time.monotonic_ns() + 1600000000)
    try:
        proc.start(LOOP, "cpu")
        assert proc.receive() == b"ready\n"
        proc._send(
            {
                "value": 3,
                "weight": 1,
                "expires": now_ms() + 10000,
                "mono": time.monotonic_ns() + 10000000000,
            }
        )
        assert proc.proc.wait(timeout=4) == -signal.SIGALRM
    finally:
        proc.kill()

    # An invocation with a tighter deadline also stops a busy worker.
    proc = Process(now_ms() + 10000, time.monotonic_ns() + 10000000000)
    try:
        proc.start(LOOP, "cpu")
        assert proc.receive() == b"ready\n"
        proc._send(
            {
                "value": 3,
                "weight": None,
                "expires": now_ms() + 300,
                "mono": time.monotonic_ns() + 300000000,
            }
        )
        assert proc.proc.wait(timeout=2) == -signal.SIGALRM
    finally:
        proc.kill()


def test_revocation_interrupts_an_inflight_worker(lab):
    w, b = lab
    assert b.submit(w.launch(raw=LOOP))["ok"]
    worker = b._workers["main"]
    with ThreadPoolExecutor(1) as pool:
        f = pool.submit(b.submit, w.model("work", ttl=10000))
        until = time.monotonic() + 3
        while not worker.busy.locked() and time.monotonic() < until:
            time.sleep(0.005)
        assert worker.busy.locked()
        assert b.submit(w.revoke())["ok"]
        assert not f.result(timeout=3)["ok"]
    assert worker.proc.poll() is not None
    assert b.status()["spent"]["root"]["inferences"] == 1


def test_expiry_and_restart_keeps_budget(tmp_path):
    w = Lab(tmp_path)
    with w.witness():
        with w.broker() as b:
            with pytest.raises(BlockingIOError):
                w.broker()
            p = w.launch(ttl=1500)
            assert b.submit(p)["ok"]
            proc = b._workers["main"].proc
            assert await_stop(b, "main") == "expired"
            assert proc.poll() is not None
            another = w.launch("again")
            assert b.submit(another)["ok"]
        with w.broker() as restart:
            assert not restart._workers
            assert restart.submit(another)["reason"] == "replay"
            assert restart.status()["spent"]["root"]["compute_ms"] == 21500


def test_witness_outage_cannot_start_or_continue(tmp_path):
    w = Lab(tmp_path)
    with w.witness() as witness, w.broker() as b:
        assert b.submit(w.launch())["ok"]
        proc = b._workers["main"].proc
        witness.terminate()
        witness.wait(timeout=4)
        with pytest.raises(httpx.HTTPError):
            b.submit(w.launch("second"))
        assert proc.poll() is not None
        with pytest.raises(RuntimeError):
            b.submit(w.launch("third"))


def test_signed_fork_rejected_and_rollback_detected(tmp_path):
    w = Lab(tmp_path)
    with w.witness(), w.broker() as b:
        assert not b.submit(w.launch(raw=NETWORK))["ok"]
        saved = w.path.read_bytes()
        assert b.submit(w.launch())["ok"]
        pack = b.export()
    witness = Witness(tmp_path / "witness.sqlite", w.policy, w.keys["witness"])
    head = pack["records"][0]["head"]
    fork = seal(w.keys["broker"], head | {"event": "b" * 64, "prev": ZERO_HASH})
    with pytest.raises(DeniedError, match="fork_or_gap"):
        witness.answer({"head": fork, "nonce": "d" * 64, "domain": digest(w.policy)})
    w.path.write_bytes(saved)
    with w.witness(), pytest.raises(DeniedError, match="witness_mismatch"):
        w.broker()


def test_corrupt_state_is_not_used(tmp_path):
    w = Lab(tmp_path)
    with w.witness(), w.broker() as b:
        assert b.submit(w.launch())["ok"]
        with sqlite3.connect(w.path) as c:
            c.execute("UPDATE workload_state SET body='{}'")
        with pytest.raises((TypeError, DeniedError)):
            b.submit(w.model("score"))
        assert not b._workers


def test_offline_verifier_rejects_changed_records_and_old_anchor(lab, tmp_path):
    w, b = lab
    assert b.submit(w.launch())["ok"]
    old = b.export()
    assert b.submit(w.model("a"))["ok"]
    log = b.export()
    policy = w.policy.model_dump()
    pin = digest(policy)
    head = log["latest"]["head"]["event"]
    assert verify(policy, log, pin, head)["verified"]
    bad = copy.deepcopy(log)
    bad["records"][0]["event"]["kind"] = "denied"
    with pytest.raises(ValueError):
        verify(policy, bad, pin, head)
    with pytest.raises(ValueError):
        verify(policy, old, pin, head)
    corrupt = copy.deepcopy(log)
    corrupt["records"][-1]["anchor"]["signature"] = log["records"][0]["anchor"][
        "signature"
    ]
    with pytest.raises(CryptoError):
        verify(policy, corrupt, pin, head)
    log_file = tmp_path / "log.json"
    log_file.write_text(json.dumps(log))
    script = Path(__file__).resolve().parents[1] / "tools" / "verify_workload.py"
    args = [
        sys.executable,
        "-I",
        str(script),
        str(tmp_path / "policy.json"),
        str(log_file),
        "--policy-sha256",
        pin,
        "--head",
        head,
    ]
    assert subprocess.run(args, check=False).returncode == 0
    log_file.write_text(json.dumps(bad))
    assert subprocess.run(args, check=False).returncode != 0


def test_broker_and_witness_in_separate_processes(tmp_path):
    w = Lab(tmp_path)
    folder = tmp_path / "broker"
    folder.mkdir()
    (folder / "modules").mkdir()
    (folder / "weights").mkdir()
    key = folder / "broker.seed"
    key.write_bytes(bytes(w.keys["broker"]))
    key.chmod(0o600)
    for h, raw in w.modules.items():
        (folder / "modules" / (h + ".wasm")).write_bytes(raw)
    for k, raw in w.weights.items():
        (folder / "weights" / k).write_bytes(raw)
    (folder / "policy.json").write_text(json.dumps(w.policy.model_dump()))
    out = tmp_path / "export.json"
    with w.witness():
        args = [
            sys.executable,
            "-m",
            "demos.workload_gate.serve",
            str(folder),
            str(w.path),
            w.url,
            "--export",
            str(out),
        ]
        ticket = w.launch()
        frame = json.dumps({"request": ticket, "payload": ""}) + "\n"
        proc = subprocess.run(
            args,
            input=frame * 2 + '{"request":{},"request":{}}\n',
            capture_output=True,
            text=True,
            timeout=12,
            check=True,
        )
        results = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
        assert sum(r["ok"] for r in results) == 1
        assert {r.get("reason") for r in results} == {None, "replay", "refused"}
        pack = json.loads(out.read_bytes())
        assert pack["records"][-1]["event"]["kind"] == "closed"
        head = current_head(w.policy, digest(w.policy), w.url)
        assert head == pack["latest"]["head"]["event"]
        with pytest.raises(DeniedError, match="policy_pin"):
            current_head(w.policy, "a" * 64, w.url)
        assert verify(
            w.policy.model_dump(),
            pack,
            digest(w.policy),
            pack["latest"]["head"]["event"],
        )["verified"]


def test_independent_brokers_one_realm_one_winner(tmp_path):
    w = Lab(tmp_path)
    with w.witness(), w.broker() as first:
        w.path = tmp_path / "other.sqlite"
        with w.broker() as second:
            req = w.launch()
            assert first.submit(req)["ok"]
            with pytest.raises(httpx.HTTPStatusError):
                second.submit(req)
            assert not second._workers


def test_ledger_failure_before_admission_leaves_no_process(lab):
    w, b = lab
    with sqlite3.connect(w.path) as c:
        c.execute(
            "CREATE TRIGGER stop BEFORE INSERT ON workload_history BEGIN SELECT RAISE(ABORT,'stop'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        b.submit(w.launch())
    assert not b._workers
    with pytest.raises(RuntimeError):
        b.submit(w.launch())
