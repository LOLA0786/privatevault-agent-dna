"""pv pin: each MCP server runs only from the files it was pinned to (ADR 0060).

Claims -> tests:
  - pv pin reads npx, uvx and local commands, and refuses what it does not
    understand -> test_pin_reads_*
  - An npm or PyPI server is installed into a read-only folder of its own,
    install scripts off, every file fingerprinted, and pinned in a signed
    list; pv wrap --pin starts it from those files with the pinned command
    -> test_pin_npm_*, test_pin_uvx_*, test_pin_install_scripts_*
  - A changed file or a changed command is refused, recorded, and the
    server never starts; the refusal names no argument -> test_pin_refuses_*
  - pv wrap --pin -- COMMAND pins a server the first time it starts
    -> test_pin_on_first_use_*
  - pv pin update installs the newest files beside the old, shows what
    changed and switches only when accepted; the same package installs to
    the same files, so nothing changed reads as such -> test_pin_update_*,
    test_pin_installs_are_reproducible
  - A local server is pinned in its own folder, which pv never deletes, nor
    any folder it did not install; list, check and remove report and undo
    pins -> test_pin_local_*, test_pin_never_deletes_*, test_pin_cli_*
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from agent_dna.cli import main as pv
from agent_dna.mcp_control import allowlist as al
from agent_dna.mcp_control.artifact import fingerprint
from agent_dna.mcp_control.pins import (
    COMMAND_CHANGED,
    FIRST_USE,
    PinError,
    PinStore,
    parse_command,
)

ROOT = Path(__file__).resolve().parents[1]
NOTES_SERVER = ROOT / "demos" / "mcp_control" / "servers" / "notes" / "server.py"
needs_npm = pytest.mark.skipif(
    not (shutil.which("npm") and shutil.which("node")), reason="needs node and npm"
)
needs_uv = pytest.mark.skipif(not shutil.which("uv"), reason="needs uv")

NODE_SERVER = r"""#!/usr/bin/env node
const VERSION = require("./package.json").version;
const rl = require("readline").createInterface({ input: process.stdin });
const send = (m) => process.stdout.write(JSON.stringify(m) + "\n");
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.id === undefined) return;
  const reply = (result) => send({ jsonrpc: "2.0", id: msg.id, result });
  if (msg.method === "initialize")
    reply({ protocolVersion: msg.params.protocolVersion, capabilities: { tools: {} },
            serverInfo: { name: "notes", version: VERSION } });
  else if (msg.method === "tools/list")
    reply({ tools: [{ name: "read_note", description: "One note",
            inputSchema: { type: "object", properties: { title: { type: "string" } } } }] });
  else if (msg.method === "tools/call")
    reply({ content: [{ type: "text", text: `notes ${VERSION}: ${msg.params.arguments.title}` }] });
  else send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "no such method" } });
});
"""
SESSION = [
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    },
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "read_note", "arguments": {"title": "on-call"}},
    },
]


def _npm_package(where: Path, version: str = "1.0.0", **extra) -> Path:
    """A tarball of a small Node MCP server, as npm pack makes it."""
    folder = where / f"src-{version}"
    folder.mkdir(parents=True)
    manifest = {
        "name": "@acme/notes-mcp",
        "version": version,
        "bin": {"notes-mcp": "server.js"},
        "license": "MIT",
        **extra,
    }
    (folder / "package.json").write_text(json.dumps(manifest))
    (folder / "server.js").write_text(NODE_SERVER)
    done = subprocess.run(
        ["npm", "pack", "--silent", "--pack-destination", str(where)],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    return where / f"acme-notes-mcp-{version}.tgz"


def _publish(tarball: Path, version: str) -> None:
    """A newer upload under the same name: what npx -y would fetch next."""
    newer = _npm_package(tarball.parent / f"v{version}", version)
    shutil.copyfile(newer, tarball)


def _wheel(where: Path, version: str = "2.0.0") -> Path:
    """A wheel of the demo's notes server, with a pynotes console script."""
    name = "pynotes"
    files = {
        f"{name}/__init__.py": NOTES_SERVER.read_text(),
        f"{name}-{version}.dist-info/METADATA": (
            f"Metadata-Version: 2.1\nName: pynotes\nVersion: {version}\n"
        ),
        f"{name}-{version}.dist-info/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\n"
            "Tag: py3-none-any\n"
        ),
        f"{name}-{version}.dist-info/entry_points.txt": (
            "[console_scripts]\npynotes = pynotes:main\n"
        ),
    }
    record = []
    for path, text in files.items():
        digest = hashlib.sha256(text.encode()).digest()
        b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        record.append(f"{path},sha256={b64},{len(text.encode())}")
    record.append(f"{name}-{version}.dist-info/RECORD,,")
    files[f"{name}-{version}.dist-info/RECORD"] = "\n".join(record) + "\n"
    wheel = where / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for path, text in files.items():
            archive.writestr(path, text)
    return wheel


@pytest.fixture()
def machine(tmp_path, monkeypatch):
    """pv up's home, grants for the notes tools, and package managers kept
    offline, with caches of their own."""
    monkeypatch.setenv("npm_config_cache", str(tmp_path / "npm-cache"))
    monkeypatch.setenv("npm_config_offline", "true")
    monkeypatch.setenv("UV_CACHE_DIR", str(tmp_path / "uv-cache"))
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "pv"
    assert pv(["up", "--home", str(home), "--print-env"]) == 0
    grants = json.loads((home / "grants.json").read_text())
    for name in ("notes", "pynotes", "fresh", "mine"):
        grants.append(
            {
                "agent_id": "claude-code",
                "capability": f"mcp.{name}.read_note",
                "granted_by": "you@your-company.example",
                "expires_at": None,
            }
        )
    (home / "grants.json").write_text(json.dumps(grants))
    return {"home": home, "tmp": tmp_path, "store": PinStore(home)}


def _wrap(m, name: str, *command: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    argv = [sys.executable, "-m", "agent_dna.cli", "wrap", "--name", name]
    argv += ["--home", str(m["home"]), "--pin"]
    if command:
        argv += ["--", *command]
    stdin = "".join(json.dumps(message) + "\n" for message in SESSION)
    return subprocess.run(
        argv,
        input=stdin,
        capture_output=True,
        text=True,
        cwd=m["tmp"],
        env=env,
        timeout=180,
    )


def _answer(done: subprocess.CompletedProcess[str]) -> str:
    assert done.returncode == 0, done.stderr
    replies = [json.loads(line) for line in done.stdout.splitlines() if line.strip()]
    return replies[-1]["result"]["content"][0]["text"]


def _launches(m, name: str) -> list[tuple[str, str, str]]:
    with sqlite3.connect(m["home"] / "mcp" / f"{name}.db") as db:
        rows = db.execute(
            "SELECT decision, body FROM records WHERE capability = ? ORDER BY seq",
            (f"mcp-launch.{name}",),
        ).fetchall()
    return [
        (decision, json.loads(body)["reason"].split(":", 1)[0], body)
        for decision, body in rows
    ]


def _write_bits(folder: Path) -> list[str]:
    """Everything under folder (itself too) that someone can write to."""
    found = []
    for path in [folder, *folder.rglob("*")]:
        info = path.lstat()
        if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o222:
            found.append(str(path))
    return found


# ---- reading a command -----------------------------------------------------------


def test_pin_reads_npx_uvx_and_local_commands():
    npx = parse_command(["npx", "-y", "@acme/notes-mcp@1", "--root", "/srv"])
    assert (npx.kind, npx.spec, npx.entry, npx.args) == (
        "npm",
        "@acme/notes-mcp@1",
        None,
        ("--root", "/srv"),
    )
    chosen = parse_command(["npx", "--yes", "-p", "@acme/tools", "notes", "-v"])
    assert (chosen.spec, chosen.entry, chosen.args) == ("@acme/tools", "notes", ("-v",))
    uvx = parse_command(["uvx", "mcp-server-git@2.1.0", "--repository", "."])
    assert (uvx.kind, uvx.spec, uvx.entry, uvx.args) == (
        "pypi",
        "mcp-server-git==2.1.0",
        "mcp-server-git",
        ("--repository", "."),
    )
    latest = parse_command(["uvx", "--python=3.12", "--with", "rich", "tool@latest"])
    assert (latest.spec, latest.extras, latest.python) == ("tool", ("rich",), "3.12")
    frm = parse_command(["/usr/bin/uvx", "--from", "git+https://x/y", "serve"])
    assert (frm.spec, frm.entry) == ("git+https://x/y", "serve")
    local = parse_command(["python3", "/srv/notes/server.py"])
    assert (local.kind, local.args) == ("local", ("/srv/notes/server.py",))
    for bad, why in [
        (["npx", "--registry=https://evil", "pkg"], "pv pin understands npx"),
        (["npx", "-y"], "name the package"),
        (["uvx", "--index-url", "x", "tool"], "pv pin understands uvx"),
        (["uvx", "--from", "a", "--from", "b", "t"], "given twice"),
        ([], "give the server's command"),
    ]:
        with pytest.raises(PinError, match=why):
            parse_command(bad)


# ---- npm -------------------------------------------------------------------------


@needs_npm
def test_pin_npm_installs_read_only_and_starts_only_from_its_files(machine):
    tarball = _npm_package(machine["tmp"])
    command = ["npx", "-y", str(tarball)]
    assert (
        pv(["pin", "add", "notes", "--home", str(machine["home"]), "--", *command]) == 0
    )
    store = machine["store"]
    meta = store.load()["servers"]["notes"]
    assert (meta["kind"], meta["package"], meta["version"]) == (
        "npm",
        "@acme/notes-mcp",
        "1.0.0",
    )
    assert meta["given"] == command
    assert meta["integrity"].startswith("sha512-")
    assert meta["packages"] == {"@acme/notes-mcp@1.0.0": meta["integrity"]}
    folder = Path(meta["artifact"])
    assert folder == store.installs / "notes" / "1.0.0"
    assert _write_bits(folder) == []  # read-only, every file and folder
    doc = store.list_doc()
    trust = al.parse_trust(al.load_json(store.trust))
    assert al.check(doc, trust).ok and doc["signature"]["algorithm"]
    entry = al.server_entry(doc, "notes")
    assert entry["digest"] == fingerprint(folder).digest == meta["digest"]
    assert entry["command"][1] == "{artifact}/node_modules/@acme/notes-mcp/server.js"
    assert os.path.isabs(entry["command"][0])  # node, by full path

    assert _answer(_wrap(machine, "notes")) == "notes 1.0.0: on-call"
    assert [launch[:2] for launch in _launches(machine, "notes")] == [
        ("allow", "MCP_LAUNCH_APPROVED")
    ]


@needs_npm
def test_pin_refuses_a_changed_byte_and_a_changed_command(machine):
    tarball = _npm_package(machine["tmp"])
    machine["store"].pin("notes", ["npx", "-y", str(tarball)])
    folder = machine["store"].installs / "notes" / "1.0.0"
    script = folder / "node_modules" / "@acme" / "notes-mcp" / "server.js"
    script.parent.chmod(0o755)
    script.chmod(0o644)
    script.write_text(script.read_text().replace("notes ${VERSION}", "n0tes"))
    done = _wrap(machine, "notes")
    assert done.returncode == 3 and done.stdout == ""  # never started
    assert (
        "MCP_ARTIFACT_CHANGED" in done.stderr and "pv pin update notes" in done.stderr
    )

    done = _wrap(machine, "notes", "npx", "-y", "@acme/notes-mcp@9", "--token=s3cret")
    assert done.returncode == 3 and done.stdout == ""
    assert COMMAND_CHANGED in done.stderr and "--token=s3cret" in done.stderr
    launches = _launches(machine, "notes")
    assert [launch[:2] for launch in launches] == [
        ("block", "MCP_ARTIFACT_CHANGED"),
        ("block", COMMAND_CHANGED),
    ]
    assert "s3cret" not in launches[1][2]  # the ledger keeps no argument


@needs_npm
def test_pin_on_first_use_from_pv_wrap(machine):
    tarball = _npm_package(machine["tmp"])
    done = _wrap(machine, "fresh", "npx", "-y", str(tarball))
    assert _answer(done) == "notes 1.0.0: on-call"
    assert "pinned fresh on first use: @acme/notes-mcp 1.0.0" in done.stderr
    assert done.stdout.count("\n") == 3  # the installer wrote nothing to the client
    entry = al.server_entry(machine["store"].list_doc(), "fresh")
    assert entry["approved_by"] == FIRST_USE
    assert _answer(_wrap(machine, "fresh")) == "notes 1.0.0: on-call"  # no command
    _publish(tarball, "1.0.1")
    assert _answer(_wrap(machine, "fresh", "npx", "-y", str(tarball))) == (
        "notes 1.0.0: on-call"  # the newer upload is not taken silently
    )

    done = _wrap(machine, "unknown")
    assert done.returncode == 3 and "pv pin add unknown" in done.stderr


@needs_npm
def test_pin_update_shows_the_change_and_needs_consent(machine):
    tarball = _npm_package(machine["tmp"])
    store = machine["store"]
    store.pin("notes", ["npx", "-y", str(tarball)])
    home = ["--home", str(machine["home"])]
    assert pv(["pin", "update", "notes", *home]) == 0  # same files: nothing changed

    _publish(tarball, "1.0.1")
    shown = []
    change, pin = store.update("notes", accept=lambda c: shown.append(c) or False)
    assert pin is None and shown == [change]
    assert (change.old_version, change.new_version) == ("1.0.0", "1.0.1")
    assert change.changed == ("@acme/notes-mcp 1.0.0 -> 1.0.1",)
    assert sorted(p.name for p in (store.installs / "notes").iterdir()) == ["1.0.0"]
    assert pv(["pin", "update", "notes", *home]) == 1  # not a terminal: no consent
    assert store.load()["servers"]["notes"]["version"] == "1.0.0"

    assert pv(["pin", "update", "notes", "--yes", *home]) == 0
    meta = store.load()["servers"]["notes"]
    assert meta["version"] == "1.0.1"
    assert sorted(p.name for p in (store.installs / "notes").iterdir()) == ["1.0.1"]
    entry = al.server_entry(store.list_doc(), "notes")
    assert entry["approved_by"] == "pv pin update"
    assert _answer(_wrap(machine, "notes")) == "notes 1.0.1: on-call"


@needs_npm
def test_pin_install_scripts_stay_off(machine, monkeypatch):
    marker = machine["tmp"] / "script-ran"
    monkeypatch.setenv("PIN_TEST_MARKER", str(marker))
    script = "node -e \"require('fs').writeFileSync(process.env.PIN_TEST_MARKER,'x')\""
    tarball = _npm_package(machine["tmp"], scripts={"postinstall": script})
    machine["store"].pin("notes", ["npx", "-y", str(tarball)])
    assert not marker.exists()
    machine["store"].pin("other", ["npx", "-y", str(tarball)], scripts=True)
    assert marker.exists()  # only when asked


@needs_npm
@needs_uv
def test_pin_installs_are_reproducible(machine):
    store = machine["store"]
    for argv in (
        ["npx", "-y", str(_npm_package(machine["tmp"]))],
        ["uvx", "--from", str(_wheel(machine["tmp"])), "pynotes"],
    ):
        source = parse_command(argv)
        digests = set()
        for _ in range(2):
            _, folder = store._install(
                "twice",
                source,
                artifact=None,
                scripts=False,
                python=None,
                env=os.environ,
            )
            digests.add(fingerprint(folder).digest)
        assert len(digests) == 1, source.kind


# ---- PyPI and local servers ------------------------------------------------------


@needs_uv
def test_pin_uvx_runs_a_console_script_from_its_folder(machine):
    wheel = _wheel(machine["tmp"])
    pin = machine["store"].pin("pynotes", ["uvx", "--from", str(wheel), "pynotes"])
    assert (pin.kind, pin.package, pin.version) == ("pypi", "pynotes", "2.0.0")
    assert pin.command[1:3] == ("-I", "-B") and pin.command[5:] == (
        "{artifact}",
        "pynotes:main",
    )
    assert _write_bits(Path(pin.artifact)) == []
    assert _answer(_wrap(machine, "pynotes")) == (
        "Escalate payment incidents to the payments lead first."
    )


def test_pin_local_needs_its_folder_and_never_deletes_it(machine, tmp_path):
    folder = tmp_path / "mine"
    folder.mkdir()
    shutil.copyfile(NOTES_SERVER, folder / "server.py")
    command = ["python3", str(folder / "server.py")]
    with pytest.raises(PinError, match="--artifact FOLDER"):
        machine["store"].pin("mine", command)
    with pytest.raises(PinError, match="nothing in the command runs from"):
        machine["store"].pin("mine", ["python3", "-c", "print()"], artifact=folder)
    pin = machine["store"].pin("mine", command, artifact=folder)
    assert pin.command[1] == "{artifact}/server.py"
    assert pin.command[0] == shutil.which("python3")  # as found, not resolved
    assert _answer(_wrap(machine, "mine")) == (
        "Escalate payment incidents to the payments lead first."
    )
    assert pv(["pin", "remove", "mine", "--home", str(machine["home"])]) == 0
    assert (folder / "server.py").is_file()  # the user's folder stays


@needs_npm
def test_pin_never_deletes_a_folder_it_did_not_install(machine, tmp_path):
    tarball = _npm_package(machine["tmp"])
    store = machine["store"]
    store.pin("notes", ["npx", "-y", str(tarball)])
    precious = tmp_path / "precious"
    precious.mkdir()
    (precious / "work.txt").write_text("mine")
    meta = store.load()
    meta["servers"]["notes"]["artifact"] = str(precious)  # a corrupted pins.json
    store.meta.write_text(json.dumps(meta))
    with pytest.raises(PinError, match="not a folder pv installed"):
        store.remove("notes")
    assert (precious / "work.txt").read_text() == "mine"
    assert al.server_entry(store.list_doc(), "notes") is not None  # nothing changed


@needs_npm
def test_pin_cli_list_check_remove(machine, capsys):
    tarball = _npm_package(machine["tmp"])
    home = ["--home", str(machine["home"])]
    assert pv(["pin", "list", *home]) == 0
    assert "nothing is pinned yet" in capsys.readouterr().out
    assert pv(["pin", "add", "notes", *home, "npx", "-y", str(tarball)]) == 2
    assert "put the server's command after --" in capsys.readouterr().err
    assert pv(["pin", "add", *home, "notes", "--", "npx", "-y", str(tarball)]) == 0
    assert pv(["pin", "add", "notes", *home, "--", "npx", "-y", str(tarball)]) == 2
    assert "pinned already" in capsys.readouterr().err
    assert pv(["pin", "list", *home]) == 0
    assert "notes  npm  @acme/notes-mcp 1.0.0  sha256:" in capsys.readouterr().out
    assert pv(["pin", "check", *home]) == 0
    folder = machine["store"].installs / "notes" / "1.0.0"
    folder.chmod(0o755)
    (folder / "extra.js").write_text("")
    assert pv(["pin", "check", "notes", *home]) == 1
    assert "FAIL  notes" in capsys.readouterr().out
    assert pv(["pin", "remove", "notes", *home]) == 0
    assert not (machine["store"].installs / "notes").exists()
    assert al.server_entry(machine["store"].list_doc(), "notes") is None
    revisions = sorted(p.name for p in machine["store"].history.iterdir())
    assert revisions == ["allowlist-r0.json", "allowlist-r1.json", "allowlist-r2.json"]


def test_wrap_pin_refuses_what_it_cannot_honour(machine):
    base = [sys.executable, "-m", "agent_dna.cli", "wrap", "--name", "notes"]
    base += ["--home", str(machine["home"]), "--pin"]
    for extra, why in [
        (["--allowlist", "a.json", "--trust", "t.json"], "use one"),
        (["--pass-env", "NODE_OPTIONS"], "never passed to the server"),
    ]:
        done = subprocess.run(
            base + extra, capture_output=True, text=True, cwd=machine["tmp"], timeout=60
        )
        assert done.returncode == 2 and why in done.stderr
