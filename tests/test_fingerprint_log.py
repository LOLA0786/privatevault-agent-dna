"""A public fingerprint log for MCP packages, and pv pin checking against it
(ADR 0061).

Claims -> tests:
  - The log records the hash of the tarball the registry serves, checked
    against the registry's own hashes, once: a later change of the bytes
    behind a version does not change the entry -> test_log_records_*
  - What the registry cannot vouch for (no such version, a tarball that
    does not match its own hash, a tarball elsewhere) is not recorded
    -> test_log_refuses_*
  - Every answer is proved against a checkpoint signed Ed25519 + ML-DSA-65;
    a batch is proved against one; witnesses countersign the checkpoints
    and refuse a rewritten history, and so does a client
    -> test_log_answers_*, test_log_is_witnessed_*, test_client_refuses_*
  - pv pin checks every npm package in a server's tree against the log,
    refuses bytes the log did not record, never asks about private
    packages, waits for versions to age when told to, and fails closed when
    the log cannot answer -> test_pin_*
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from agent_dna import merkle
from agent_dna.checkpoint import signature_problem
from agent_dna.cli import main as pv
from agent_dna.mcp_control import keys
from agent_dna.mcp_control.fingerprint_log import (
    BadRequestError,
    FingerprintLog,
    LogError,
    LogStore,
    NotInRegistryError,
    NpmRegistry,
    create_app,
    entry_hash,
)
from agent_dna.mcp_control.log_check import LogCheckError, LogClient, LogConfig
from agent_dna.mcp_control.pins import PinStore
from agent_dna.signer_python import ReceiptSigner, generate_keypair
from agent_dna.witness import LogPolicy, Witness, WitnessRefusedError
from tests.fake_npm_registry import Registry, pack, sri

ORIGIN = "pv-fingerprints-test"
SEEN = 1796720400.0  # 2026-12-08T09:00:00Z
MANIFEST = {
    "name": "@acme/notes-mcp",
    "version": "1.0.0",
    "bin": {"notes-mcp": "server.js"},
    "license": "MIT",
}
SERVER_JS = "#!/usr/bin/env node\nconsole.log('notes');\n"
needs_npm = pytest.mark.skipif(
    not (shutil.which("npm") and shutil.which("node")), reason="needs node and npm"
)


@pytest.fixture()
def registry() -> Iterator[Registry]:
    served = Registry()
    yield served
    served.close()


def _log(tmp_path: Path, registry: Registry, name: str = "log", clock=None):
    folder = tmp_path / f"{name}-keys"
    if not folder.exists():
        keys.create_issuer(folder, ORIGIN)
    log = FingerprintLog(
        LogStore(tmp_path / f"{name}.db"),
        keys.issuer_signer(folder),
        ORIGIN,
        npm=NpmRegistry(registry.url),
        clock=clock or (lambda: SEEN),
    )
    trust = json.loads((folder / keys.TRUST_FILE).read_text())["issuers"][0]
    return log, folder, trust


def _proved(answer: dict, checkpoint: dict) -> bool:
    return merkle.verify_inclusion(
        merkle.leaf_hash(entry_hash(answer["entry"])),
        answer["leaf_index"],
        checkpoint["record_count"],
        [bytes.fromhex(p) for p in answer["proof"]],
        bytes.fromhex(checkpoint["root_hash"]),
    )


# ---- the log -------------------------------------------------------------------


def test_log_records_what_the_registry_serves_once(tmp_path, registry):
    log, _, trust = _log(tmp_path, registry)
    registry.publish(b"tarball one", MANIFEST, "2026-11-01T00:00:00.000Z")
    answer = log.npm("@acme/notes-mcp", "1.0.0")
    entry = answer["entry"]
    assert entry == {
        "spec": "pv-fingerprint/1",
        "ecosystem": "npm",
        "package": "@acme/notes-mcp",
        "version": "1.0.0",
        "integrity": sri("sha512", b"tarball one"),
        "sha1": sri("sha1", b"tarball one"),
        "published": "2026-11-01T00:00:00.000Z",
        "first_seen": "2026-12-08T09:00:00Z",
    }
    checkpoint = answer["checkpoint"]
    assert (checkpoint["spec"], checkpoint["origin"]) == ("pv-checkpoint/2", ORIGIN)
    assert checkpoint["record_count"] == 1
    assert checkpoint["signature"]["algorithm"] == "Ed25519+ML-DSA-65"
    pinned = [trust["pq_key_id"]]
    assert signature_problem(checkpoint, [trust["public_key"]], pinned) is None
    assert _proved(answer, checkpoint)

    # the registry now serves other bytes for the same version: the entry stays
    asked = len(registry.requests)
    registry.publish(b"tarball two", MANIFEST)
    again = log.npm("@acme/notes-mcp", "1.0.0")
    assert again["entry"] == entry and again["checkpoint"]["record_count"] == 1
    assert len(registry.requests) == asked  # answered from the log


def test_log_refuses_what_the_registry_cannot_vouch_for(tmp_path, registry):
    log, _, _ = _log(tmp_path, registry)
    with pytest.raises(NotInRegistryError):
        log.npm("@acme/notes-mcp", "9.9.9")
    registry.publish(b"bytes", MANIFEST)
    key = ("@acme/notes-mcp", "1.0.0")
    for override, why in [
        ({"integrity": sri("sha512", b"other")}, "its own integrity"),
        ({"shasum": "0" * 40}, "its own shasum"),
        ({"tarball": "http://elsewhere.example/x.tgz"}, "not on the registry"),
        ({"tarball": f"file://{registry.host}/etc/passwd"}, "not on the registry"),
    ]:
        registry.overrides[key] = override
        with pytest.raises(LogError, match=why):
            log.npm(*key)
    for bad in [("../etc", "1.0.0"), ("@acme/notes-mcp", "1.0.0/../x"), ("a", "")]:
        with pytest.raises(BadRequestError):
            log.npm(*bad)
    assert log.checkpoint() is None  # nothing was recorded
    with pytest.raises(ValueError, match="http"):
        NpmRegistry("file:///srv/registry")


def test_log_answers_a_batch_against_one_checkpoint(tmp_path, registry):
    log, _, _ = _log(tmp_path, registry)
    for name in ("a", "b", "c"):
        registry.publish(name.encode(), {"name": name, "version": "1.0.0"})
    log.npm("a", "1.0.0")
    many = log.npm_many(["a@1.0.0", "b@1.0.0", "c@1.0.0", "gone@1.0.0", "b@1.0.0"])
    checkpoint = many["checkpoint"]
    assert checkpoint["record_count"] == 3
    entries = many["entries"]
    assert entries[3]["status"] == 404 and "error" in entries[3]
    for answer in entries[:3] + entries[4:]:
        assert _proved(answer, checkpoint)
    sizes = [
        row[0] for row in log.store._db.execute("SELECT tree_size FROM fp_checkpoints")
    ]
    assert sorted(sizes) == [1, 3]  # one signed tree for the whole batch
    for bad in ([], "a@1.0.0", ["no-version"], [f"p{i}@1.0.0" for i in range(2001)]):
        with pytest.raises(BadRequestError):
            log.npm_many(bad)


def test_log_is_witnessed_and_a_rewritten_history_refused(tmp_path, registry):
    log, folder, trust = _log(tmp_path, registry)
    signer = ReceiptSigner(
        seed_hex=generate_keypair()["signing_key"],
        pq_seed_hex=secrets.token_bytes(32).hex(),
    )
    policy = LogPolicy(
        ORIGIN, frozenset({trust["public_key"]}), frozenset({trust["pq_key_id"]})
    )
    witness = Witness("auditor", signer, {ORIGIN: policy}, tmp_path / "witness.db")
    for name in ("a", "b", "c"):
        registry.publish(name.encode(), {"name": name, "version": "1.0.0"})
    first = log.npm("a", "1.0.0")["checkpoint"]
    assert witness.add_checkpoint(first)["tree_size"] == 1
    second = log.npm("b", "1.0.0")["checkpoint"]
    proof = log.consistency(1, 2)["proof"]
    assert witness.add_checkpoint(second, proof)["tree_size"] == 2

    # the same keys, another history of the same length
    forked, _, _ = _log(tmp_path, registry, name="fork")
    forked = FingerprintLog(
        forked.store, keys.issuer_signer(folder), ORIGIN, npm=forked.npm_registry
    )
    forked.npm("c", "1.0.0")
    fork = forked.npm("a", "1.0.0")["checkpoint"]
    with pytest.raises(WitnessRefusedError, match="fork"):
        witness.add_checkpoint(fork)

    client = LogClient(
        LogConfig("http://log", trust["public_key"], trust["pq_key_id"], ORIGIN),
        tmp_path / "held.json",
        get=lambda url: (200, log.consistency(1, 2)),
    )
    client.verified_checkpoint(first)
    client.verified_checkpoint(second)  # extends what it held: proved
    with pytest.raises(LogCheckError, match="rewritten"):
        client.verified_checkpoint(fork)
    with pytest.raises(LogCheckError, match="older"):
        client.verified_checkpoint(first)


def test_client_refuses_a_checkpoint_it_cannot_trust(tmp_path, registry):
    log, _, trust = _log(tmp_path, registry)
    registry.publish(b"a", {"name": "a", "version": "1.0.0"})
    checkpoint = log.npm("a", "1.0.0")["checkpoint"]
    config = LogConfig("http://log", trust["public_key"], trust["pq_key_id"], ORIGIN)
    client = LogClient(config, tmp_path / "held.json")
    edited = {**checkpoint, "record_count": 7}
    with pytest.raises(LogCheckError, match="its own hash"):
        client.verified_checkpoint(edited)
    other = LogClient(
        LogConfig("http://log", generate_keypair()["public_key"], None, ORIGIN),
        tmp_path / "other.json",
    )
    with pytest.raises(LogCheckError, match="not signed by its key"):
        other.verified_checkpoint(checkpoint)
    elsewhere = LogClient(
        LogConfig("http://log", trust["public_key"], None, "another-log"),
        tmp_path / "elsewhere.json",
    )
    with pytest.raises(LogCheckError, match="for log"):
        elsewhere.verified_checkpoint(checkpoint)
    (tmp_path / "held.json").write_text(
        json.dumps({"origin": ORIGIN, "tree_size": "x"})
    )
    with pytest.raises(LogCheckError, match="holds no tree size"):
        client.verified_checkpoint(checkpoint)


def test_log_http_api(tmp_path, registry):
    log, _, _ = _log(tmp_path, registry)
    client = TestClient(create_app(log))
    assert client.get("/").json()["spec"] == "pv-fingerprint-log/1"
    assert client.get("/v1/checkpoint").status_code == 404
    registry.publish(b"a", MANIFEST)
    one = client.get("/v1/npm/@acme/notes-mcp@1.0.0")
    assert (
        one.status_code == 200 and one.json()["entry"]["package"] == "@acme/notes-mcp"
    )
    assert client.get("/v1/npm/@acme/notes-mcp@2.0.0").status_code == 404
    assert client.get("/v1/npm/no-version").status_code == 400
    many = client.post("/v1/npm", json={"packages": ["@acme/notes-mcp@1.0.0"]})
    assert many.status_code == 200 and len(many.json()["entries"]) == 1
    assert client.post("/v1/npm", json={"packages": "x"}).status_code == 400
    assert client.get("/v1/checkpoint").json()["record_count"] == 1
    assert (
        client.get("/v1/consistency", params={"first": 0, "second": 1}).status_code
        == 200
    )
    assert (
        client.get("/v1/consistency", params={"first": 2, "second": 1}).status_code
        == 400
    )


# ---- pv pin against a live log ---------------------------------------------------


@contextlib.contextmanager
def _serving(app) -> Iterator[str]:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started:
        if time.time() > deadline or not thread.is_alive():
            raise RuntimeError("the log did not start")
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


@pytest.fixture()
def world(tmp_path, monkeypatch, registry):
    """A fake public registry, a live fingerprint log over it, and npm
    pointed at the registry with a cache of its own."""
    monkeypatch.setenv("npm_config_cache", str(tmp_path / "npm-cache"))
    monkeypatch.setenv("npm_config_registry", registry.url + "/")
    monkeypatch.setenv("npm_config_update_notifier", "false")
    monkeypatch.delenv("npm_config_offline", raising=False)
    loopback = "127.0.0.1,localhost"
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(var, ",".join(filter(None, [os.environ.get(var), loopback])))
    monkeypatch.chdir(tmp_path)
    log, _, trust = _log(tmp_path, registry, clock=time.time)
    with _serving(create_app(log)) as url:
        home = tmp_path / "pv"
        yield {
            "tmp": tmp_path,
            "registry": registry,
            "log": log,
            "url": url,
            "trust": trust,
            "home": home,
            "store": PinStore(home),
            "use": [
                "pin",
                "log",
                url,
                "--key",
                trust["public_key"],
                "--home",
                str(home),
            ],
        }


def _publish(
    world,
    registry: Registry | None = None,
    *,
    text=SERVER_JS,
    published="2026-11-01T00:00:00.000Z",
    **fields,
):
    manifest = {**MANIFEST, **fields}
    data = pack(world["tmp"], manifest, {"server.js": text})
    (registry or world["registry"]).publish(data, manifest, published)
    return data


def _add(world, name: str, package: str = "@acme/notes-mcp", *extra: str) -> int:
    home = ["--home", str(world["home"])]
    return pv(["pin", "add", name, *home, *extra, "--", "npx", "-y", package])


@needs_npm
def test_pin_checks_every_npm_package_against_the_log(world, capsys):
    data = _publish(world)
    assert pv([*world["use"], "--mirror", world["registry"].host]) == 0
    assert "checked against log pv-fingerprints-test" in capsys.readouterr().out
    assert _add(world, "notes") == 0
    assert (
        "1 package matches log pv-fingerprints-test (tree 1)" in capsys.readouterr().out
    )
    meta = world["store"].load()["servers"]["notes"]
    found = meta["log"]["packages"]["@acme/notes-mcp@1.0.0"]
    assert (found["status"], found["leaf_index"]) == ("match", 0)
    assert meta["integrity"] == sri("sha512", data)
    held = json.loads(world["store"].log_state.read_text())
    assert (held["origin"], held["tree_size"]) == ("pv-fingerprints-test", 1)


@needs_npm
def test_pin_refuses_bytes_the_log_did_not_record(world, capsys, monkeypatch):
    _publish(world)
    world["log"].npm("@acme/notes-mcp", "1.0.0")  # everyone else's bytes
    evil = Registry()
    try:
        _publish(world, evil, text=SERVER_JS + "// and something else\n")
        mirrors = ["--mirror", world["registry"].host, "--mirror", evil.host]
        assert pv([*world["use"], *mirrors]) == 0
        monkeypatch.setenv("npm_config_registry", evil.url + "/")
        assert _add(world, "notes") == 2
        said = capsys.readouterr().err
        assert "npm installed different bytes than the fingerprint log recorded" in said
        assert "@acme/notes-mcp@1.0.0" in said
        assert "notes" not in world["store"].load()["servers"]
        assert not (world["store"].installs / "notes").exists()
    finally:
        evil.close()


@needs_npm
def test_pin_never_asks_the_log_about_private_packages(
    world, capsys, tmp_path, monkeypatch
):
    private = Registry()
    try:
        _publish(world, private, name="@corp/tool")
        npmrc = tmp_path / "npmrc"
        npmrc.write_text(f"@corp:registry={private.url}/\n")
        monkeypatch.setenv("npm_config_userconfig", str(npmrc))
        assert pv([*world["use"], "--mirror", world["registry"].host]) == 0
        assert _add(world, "tool", "@corp/tool") == 0
        found = world["store"].load()["servers"]["tool"]["log"]["packages"]
        assert found["@corp/tool@1.0.0"] == {
            "status": "skipped",
            "reason": "not from the public registry",
        }
        _publish(world, name="@acme/inside")
        assert (
            pv(
                [
                    *world["use"],
                    "--mirror",
                    world["registry"].host,
                    "--private",
                    "@acme",
                ]
            )
            == 0
        )
        assert _add(world, "inside", "@acme/inside") == 0
        found = world["store"].load()["servers"]["inside"]["log"]["packages"]
        assert found["@acme/inside@1.0.0"]["reason"] == "@acme is a private scope"
        assert world["log"].checkpoint() is None  # the log heard neither name
    finally:
        private.close()


@needs_npm
def test_pin_waits_until_versions_are_old_enough(world, capsys):
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    _publish(world, name="@acme/settled")
    _publish(world, name="@acme/fresh", published=now)
    use = [*world["use"], "--mirror", world["registry"].host, "--min-age", "3"]
    assert pv(use) == 0
    assert _add(world, "fresh", "@acme/fresh") == 2
    said = capsys.readouterr().err
    assert "too new" in said and "@acme/fresh@1.0.0: published 0 hours ago" in said
    assert _add(world, "settled", "@acme/settled") == 0


@needs_npm
def test_pin_refuses_a_wrong_key_and_fails_closed_without_the_log(world, capsys):
    _publish(world)
    wrong = generate_keypair()["public_key"]
    use = ["pin", "log", world["url"], "--key", wrong, "--home", str(world["home"])]
    assert pv(use) == 2
    assert "signs with another key" in capsys.readouterr().err
    trust = world["trust"]
    world["store"].use_log(
        LogConfig(
            "http://127.0.0.1:9",
            trust["public_key"],
            trust["pq_key_id"],
            ORIGIN,
            mirrors=(world["registry"].host,),
        )
    )
    assert _add(world, "notes") == 2
    assert "cannot reach the fingerprint log" in capsys.readouterr().err
    assert not (world["store"].installs / "notes").exists()
    assert _add(world, "notes", "@acme/notes-mcp", "--no-log") == 0
    meta = world["store"].load()["servers"]["notes"]
    assert meta["log"] == {"skipped": "--no-log"}
    assert pv(["pin", "log", "--off", "--home", str(world["home"])]) == 0
    assert world["store"].log_config() is None
