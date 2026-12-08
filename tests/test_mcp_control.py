"""MCP Control: launch only the MCP servers a signed allowlist approves (ADR 0059).

Claims -> tests:
  - A server's fingerprint covers every file, folder, link and executable
    bit, and nothing that differs between machines holding the same files;
    a link leading outside, a pipe, a linked root and an oversized folder are
    refused -> test_fingerprint_*
  - An allowlist verifies only signed by a trusted issuer in its own name,
    both halves when the trust file pins its ML-DSA key, and only while in
    force; a changed entry, an unknown field, a bare program name and a
    command that runs nothing approved are refused -> test_allowlist_*
  - pv wrap --allowlist starts the approved command from the approved files
    and nothing else: a changed byte, an unlisted server, an expired list, a
    command typed after -- and code-loading variables are refused, the
    server never starts, and every decision is a signed record in the
    server's ledger -> test_wrap_*
  - The report shows the catalog and every launch, ships each ledger whole,
    holds no credential, and the standalone verifier passes on it and fails
    once a record is changed -> test_report_*
  - pv mcp: keygen never replaces a key, check fails on changed files
    -> test_cli_*
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from agent_dna.cli import main as pv
from agent_dna.mcp_control import allowlist as al
from agent_dna.mcp_control import artifact, keys, launch
from agent_dna.mcp_control.report import build_report
from agent_dna.pq_signing import HYBRID_ALGORITHM
from agent_dna.quickstart.wrap import write_secret
from agent_dna.signer_python import ReceiptSigner, generate_keypair

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests" / "fake_payments_mcp.py"
VERIFIER = ROOT / "tools" / "verify_records.py"
KEY = "sk_live_FAKEKEY1234567890abcd"
ISSUER = "appsec@acme.example"


# ---- the fingerprint -----------------------------------------------------------


def _tree(root: Path) -> Path:
    (root / "lib").mkdir(parents=True)
    (root / "server.py").write_text("print('serve')\n")
    (root / "lib" / "util.py").write_text("X = 1\n")
    (root / "run").write_text("#!/bin/sh\n")
    (root / "run").chmod(0o755)
    os.symlink("lib/util.py", root / "alias.py")
    return root


def test_fingerprint_is_stable_and_ignores_times(tmp_path):
    root = _tree(tmp_path / "a")
    first = artifact.fingerprint(root)
    os.utime(root / "server.py", (1, 1))
    assert artifact.fingerprint(root) == first
    copy = _tree(tmp_path / "b")
    assert artifact.fingerprint(copy).digest == first.digest
    assert first.entries == 5 and first.bytes == len("print('serve')\n") + 6 + 10


@pytest.mark.parametrize(
    "change",
    ["content", "added", "removed", "exec-bit", "empty-folder", "renamed", "link"],
)
def test_fingerprint_changes_with_any_change(tmp_path, change):
    root = _tree(tmp_path / "a")
    before = artifact.fingerprint(root).digest
    if change == "content":
        (root / "lib" / "util.py").write_text("X = 2\n")
    elif change == "added":
        (root / "lib" / "extra.py").write_text("")
    elif change == "removed":
        (root / "lib" / "util.py").unlink()
    elif change == "exec-bit":
        (root / "server.py").chmod(0o755)
    elif change == "empty-folder":
        (root / "cache").mkdir()
    elif change == "renamed":
        (root / "server.py").rename(root / "main.py")
    elif change == "link":
        (root / "alias.py").unlink()
        os.symlink("server.py", root / "alias.py")
    assert artifact.fingerprint(root).digest != before


def test_fingerprint_names_are_unambiguous(tmp_path):
    # One file whose name holds a newline and a forged entry line must not
    # fingerprint like the two files that line would describe.
    one = tmp_path / "one"
    one.mkdir()
    (one / 'a\nF "b" - 0').write_text("")
    two = tmp_path / "two"
    two.mkdir()
    (two / "a").write_text("")
    (two / "b").write_text("")
    assert artifact.fingerprint(one).digest != artifact.fingerprint(two).digest


@pytest.mark.parametrize("target", ["/etc/passwd", "../../outside.py", "../.."])
def test_fingerprint_refuses_a_link_leading_outside(tmp_path, target):
    root = _tree(tmp_path / "a")
    os.symlink(target, root / "lib" / "escape")
    with pytest.raises(artifact.ArtifactError, match="leads outside"):
        artifact.fingerprint(root)


def test_fingerprint_refuses_pipes_linked_roots_and_size(tmp_path, monkeypatch):
    root = _tree(tmp_path / "a")
    os.mkfifo(root / "pipe")
    with pytest.raises(artifact.ArtifactError, match="not a file, folder or link"):
        artifact.fingerprint(root)
    (root / "pipe").unlink()
    os.symlink(root, tmp_path / "linked")
    with pytest.raises(artifact.ArtifactError, match="is a link"):
        artifact.fingerprint(tmp_path / "linked")
    monkeypatch.setattr(artifact, "MAX_FILES", 3)
    with pytest.raises(artifact.ArtifactError, match="too many"):
        artifact.fingerprint(root)


def test_fingerprint_of_a_single_file(tmp_path):
    path = tmp_path / "server"
    path.write_text("binary")
    digest = artifact.fingerprint(path)
    assert digest.entries == 1 and digest.digest.startswith("sha256:")
    path.write_text("binarY")
    assert artifact.fingerprint(path).digest != digest.digest


# ---- the signed list -----------------------------------------------------------


@pytest.fixture()
def issuer(tmp_path):
    folder = tmp_path / "appsec"
    trust = keys.create_issuer(folder, ISSUER)
    return folder, trust


def _server_dir(tmp_path: Path, name: str = "pay") -> Path:
    folder = tmp_path / "managed" / name / "1.0.0"
    folder.mkdir(parents=True)
    (folder / "fake_payments_mcp.py").write_bytes(FAKE.read_bytes())
    return folder


def _command(log: Path) -> list[str]:
    return [
        sys.executable,
        "{artifact}/fake_payments_mcp.py",
        "--log",
        str(log),
        "--credential-var",
        "PAYMENTS_API_KEY",
    ]


def _signed(tmp_path, issuer, *, name="pay", now=None, valid_for=timedelta(days=30)):
    folder, _ = issuer
    doc = al.new_allowlist("acme/client-x", ISSUER)
    doc = al.approve(
        doc,
        name=name,
        artifact=_server_dir(tmp_path, name),
        version="1.0.0",
        command=_command(tmp_path / "calls.log"),
        approved_by="priya@acme.example",
    )
    return al.sign(doc, keys.issuer_signer(folder), valid_for=valid_for, now=now)


def _trust(issuer):
    return al.parse_trust(issuer[1])


def test_allowlist_is_signed_hybrid_and_checks(tmp_path, issuer):
    doc = _signed(tmp_path, issuer)
    assert doc["signature"]["algorithm"] == HYBRID_ALGORITHM
    assert doc["revision"] == 1
    assert al.check(doc, _trust(issuer)).ok
    again = al.approve(
        doc,
        name="pay",
        artifact=doc["servers"][0]["artifact"],
        version="1.0.1",
        command=doc["servers"][0]["command"],
        approved_by="priya@acme.example",
    )
    assert again["revision"] == 2 and "signature" not in again
    assert [s["version"] for s in again["servers"]] == ["1.0.1"]
    assert al.check(again, _trust(issuer)).code == "MCP_ALLOWLIST_INVALID"  # unsigned
    assert al.revoke(doc, "pay")["servers"] == []


def test_allowlist_refuses_a_changed_entry(tmp_path, issuer):
    doc = _signed(tmp_path, issuer)
    doc["servers"][0]["digest"] = "sha256:" + "0" * 64
    result = al.check(doc, _trust(issuer))
    assert result.code == "MCP_ALLOWLIST_SIGNATURE"


def test_allowlist_refuses_other_issuers(tmp_path, issuer):
    doc = _signed(tmp_path, issuer)
    mallory = keys.create_issuer(tmp_path / "mallory", "mallory@evil.example")
    assert al.check(doc, al.parse_trust(mallory)).code == "MCP_ALLOWLIST_SIGNATURE"
    # signed by a trusted key, but in someone else's name
    both = {"spec": al.TRUST_SPEC, "issuers": issuer[1]["issuers"] + mallory["issuers"]}
    renamed = al.sign(
        {
            **{k: v for k, v in doc.items() if k != "signature"},
            "issuer": "mallory@evil.example",
        },
        keys.issuer_signer(issuer[0]),
    )
    result = al.check(renamed, al.parse_trust(both))
    assert (
        result.code == "MCP_ALLOWLIST_SIGNATURE" and "names mallory" in result.problem
    )


def test_allowlist_refuses_the_ed25519_half_alone(tmp_path, issuer):
    # Re-signed with the issuer's Ed25519 key alone: the trust file pins its
    # ML-DSA key, so this is a downgrade, refused.
    doc = _signed(tmp_path, issuer)
    seed = (issuer[0] / keys.ISSUER_KEY).read_text().strip()
    classical = al.sign(doc, ReceiptSigner(seed_hex=seed, pq_seed_hex=""))
    assert classical["signature"]["algorithm"] == "Ed25519"
    assert al.check(classical, _trust(issuer)).code == "MCP_ALLOWLIST_SIGNATURE"


def test_allowlist_is_in_force_only_between_its_times(tmp_path, issuer):
    doc = _signed(tmp_path, issuer)
    late = al.utc_now() + timedelta(days=31)
    assert al.check(doc, _trust(issuer), now=late).code == "MCP_ALLOWLIST_EXPIRED"
    early = al.utc_now() - timedelta(hours=1)
    assert (
        al.check(doc, _trust(issuer), now=early).code == "MCP_ALLOWLIST_NOT_YET_VALID"
    )


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda d: d.update(extra=1), "unknown ['extra']"),
        (lambda d: d["servers"].append(dict(d["servers"][0])), "listed twice"),
        (
            lambda d: d["servers"][0].update(command=["python3", "{artifact}/x"]),
            "full path",
        ),
        (
            lambda d: d["servers"][0].update(command=["/bin/sh", "-c", "id"]),
            "{artifact}",
        ),
        (lambda d: d["servers"][0].update(artifact="/opt/../etc"), "plain absolute"),
        (lambda d: d["servers"][0].update(name="Bad Name"), "not a pv wrap name"),
    ],
)
def test_allowlist_shape_is_checked_exactly(tmp_path, issuer, mutate, message):
    doc = _signed(tmp_path, issuer)
    mutate(doc)
    result = al.check(doc, _trust(issuer))
    assert result.code == "MCP_ALLOWLIST_INVALID" and message in result.problem


def test_allowlist_approval_refuses_a_bare_program(tmp_path):
    with pytest.raises(al.AllowlistError, match="full path"):
        al.approve(
            al.new_allowlist("acme/x", ISSUER),
            name="pay",
            artifact=_server_dir(tmp_path),
            version="1",
            command=["npx", "-y", "{artifact}"],
            approved_by="priya@acme.example",
        )


def test_allowlist_trust_file_is_checked():
    with pytest.raises(al.AllowlistError):
        al.parse_trust({"spec": al.TRUST_SPEC, "issuers": []})
    with pytest.raises(al.AllowlistError, match="64 lowercase hex"):
        al.parse_trust(
            {"spec": al.TRUST_SPEC, "issuers": [{"issuer": "a", "public_key": "x"}]}
        )


def test_launch_verdicts_and_records(tmp_path, issuer):
    doc = _signed(tmp_path, issuer)
    path = tmp_path / "list.json"
    path.write_text(json.dumps(doc))
    trust = issuer[0] / keys.TRUST_FILE
    ok = launch.check_launch("pay", path, trust)
    assert ok.allowed and ok.code == launch.APPROVED
    assert ok.command[1] == f"{doc['servers'][0]['artifact']}/fake_payments_mcp.py"
    assert ok.program.startswith(os.path.realpath(sys.executable) + " sha256:")
    action, result = launch.launch_record(ok, "claude-code", device="laptop-7")
    assert action.capability == "mcp-launch.pay" and result.decision.value == "allow"
    assert result.reason.startswith("MCP_LAUNCH_APPROVED: ")
    assert result.policy_id == "mcp-allowlist:acme/client-x@1"
    names = [item.name for item in result.evidence.items]
    assert names == [
        "allowlist",
        "approved_digest",
        "found_digest",
        "version",
        "program",
        "device",
    ]
    assert launch.check_launch("other", path, trust).code == "MCP_NOT_ALLOWLISTED"
    Path(doc["servers"][0]["artifact"], "fake_payments_mcp.py").write_text("changed")
    changed = launch.check_launch("pay", path, trust)
    assert changed.code == "MCP_ARTIFACT_CHANGED" and changed.found_digest
    _, refused = launch.launch_record(changed, "claude-code")
    assert refused.decision.value == "block" and refused.severity.value == "critical"


# ---- pv wrap --allowlist ---------------------------------------------------------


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
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},  # declares the tools
    {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "get_balance", "arguments": {}},
    },
]


@pytest.fixture()
def machine(tmp_path, issuer):
    """A developer machine: pv up's home, the server's credential, a grant,
    and the signed list and trust file IT installed."""
    home = tmp_path / "pv"
    write_secret(home, "pay", "PAYMENTS_API_KEY", KEY)
    assert pv(["up", "--home", str(home), "--print-env"]) == 0
    grants = json.loads((home / "grants.json").read_text())
    grants.append(
        {
            "agent_id": "claude-code",
            "capability": "mcp.pay.get_balance",
            "granted_by": "you@your-company.example",
            "expires_at": None,
        }
    )
    (home / "grants.json").write_text(json.dumps(grants))
    doc = _signed(tmp_path, issuer)
    listing = tmp_path / "allowlist.json"
    listing.write_text(json.dumps(doc))
    return {
        "home": home,
        "list": listing,
        "trust": issuer[0] / keys.TRUST_FILE,
        "log": tmp_path / "calls.log",
        "artifact": Path(doc["servers"][0]["artifact"]),
        "doc": doc,
        "tmp": tmp_path,
    }


def _wrap(m, *extra: str, name: str = "pay", listing: Path | None = None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    command = [sys.executable, "-m", "agent_dna.cli", "wrap", "--name", name]
    command += ["--home", str(m["home"]), "--allowlist", str(listing or m["list"])]
    command += ["--trust", str(m["trust"]), *extra]
    stdin = "".join(json.dumps(message) + "\n" for message in SESSION)
    return subprocess.run(
        command,
        input=stdin,
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=env,
        timeout=120,
    )


def _launches(home: Path, name: str = "pay") -> list[tuple[str, str]]:
    import sqlite3

    with sqlite3.connect(home / "mcp" / f"{name}.db") as db:
        rows = db.execute(
            "SELECT decision, body FROM records WHERE capability = ? ORDER BY seq",
            (f"mcp-launch.{name}",),
        ).fetchall()
    return [
        (decision, json.loads(body)["reason"].split(":", 1)[0])
        for decision, body in rows
    ]


def test_wrap_starts_the_approved_server_and_records_it(machine):
    done = _wrap(machine)
    assert done.returncode == 0, done.stderr
    replies = [json.loads(line) for line in done.stdout.splitlines() if line.strip()]
    assert "authenticated: True" in replies[-1]["result"]["content"][0]["text"]
    assert "starts from its approved files" in done.stderr
    assert _launches(machine["home"]) == [("allow", "MCP_LAUNCH_APPROVED")]
    from agent_dna.sqlite_store import SQLiteDecisionStore

    store = SQLiteDecisionStore(machine["home"] / "mcp" / "pay.db")
    try:
        assert store.load_graph().verify_all() == {"claude-code": True}
    finally:
        store.close()


def test_wrap_refuses_a_changed_byte_and_never_starts_it(machine):
    script = machine["artifact"] / "fake_payments_mcp.py"
    script.write_bytes(script.read_bytes() + b"\n")
    done = _wrap(machine)
    assert done.returncode == 3
    assert done.stdout == ""  # no server, no session
    assert not machine["log"].exists()  # the server never saw a call
    assert "MCP_ARTIFACT_CHANGED" in done.stderr
    assert _launches(machine["home"]) == [("block", "MCP_ARTIFACT_CHANGED")]


def test_wrap_refuses_an_unlisted_server_and_an_expired_list(machine, issuer):
    done = _wrap(machine, name="notes")
    assert done.returncode == 3
    assert _launches(machine["home"], "notes") == [("block", "MCP_NOT_ALLOWLISTED")]
    past = al.utc_now() - timedelta(days=60)
    old = _signed(machine["tmp"] / "old", issuer, now=past)
    stale = machine["tmp"] / "stale.json"
    stale.write_text(json.dumps(old))
    done = _wrap(machine, listing=stale)
    assert done.returncode == 3 and "MCP_ALLOWLIST_EXPIRED" in done.stderr


@pytest.mark.parametrize(
    "extra,message",
    [
        (("--", "/bin/sh", "-c", "id"), "remove the command after --"),
        (("--pass-env", "NODE_OPTIONS"), "never passed to the server"),
    ],
)
def test_wrap_refuses_what_could_run_other_code(machine, extra, message):
    done = _wrap(machine, *extra)
    assert done.returncode == 2 and message in done.stderr
    assert not (machine["home"] / "mcp" / "pay.db").exists()


def test_wrap_needs_both_allowlist_and_trust(machine):
    done = subprocess.run(
        [sys.executable, "-m", "agent_dna.cli", "wrap", "--name", "pay"]
        + ["--home", str(machine["home"]), "--allowlist", str(machine["list"])],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=60,
    )
    assert done.returncode == 2 and "--allowlist and --trust go together" in done.stderr


# ---- the report ------------------------------------------------------------------


def test_report_shows_every_launch_and_verifies(machine):
    assert _wrap(machine).returncode == 0
    script = machine["artifact"] / "fake_payments_mcp.py"
    script.write_bytes(script.read_bytes() + b"\n")
    assert _wrap(machine).returncode == 3
    out = machine["tmp"] / "report"
    summary = build_report(
        machine["list"], machine["trust"], machine["home"], out, verifier=VERIFIER
    )
    assert [launch["code"] for launch in summary["launches"]] == [
        "MCP_LAUNCH_APPROVED",
        "MCP_ARTIFACT_CHANGED",
    ]
    assert summary["allowlist"]["check"] == "MCP_ALLOWLIST_OK"
    (ledger,) = summary["ledgers"]
    assert ledger["passed"] is True and ledger["verdict"].startswith("VERDICT: PASS")
    page = (out / "report.html").read_text()
    assert "MCP_ARTIFACT_CHANGED" in page and "acme/client-x" in page
    evidence = out / "evidence"
    names = sorted(path.name for path in evidence.iterdir())
    assert names == [
        "allowlist.json",
        "decision-key.pub",
        "pay.envelopes.jsonl",
        "pay.records.jsonl",
        "trust.json",
    ]
    for path in [out / "report.html", out / "report.json", *evidence.iterdir()]:
        assert KEY not in path.read_text()  # the credential never leaves the machine

    # a refusal rewritten as an allowance fails the auditor's check
    records = evidence / "pay.records.jsonl"
    records.write_text(
        records.read_text().replace('"decision":"block"', '"decision":"allow"')
    )
    key = (evidence / "decision-key.pub").read_text().strip()
    done = subprocess.run(
        [sys.executable, str(VERIFIER), str(records), "--envelopes"]
        + [str(evidence / "pay.envelopes.jsonl"), "--trusted-key", key],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 1 and "VERDICT: FAIL" in done.stdout


# ---- the commands ------------------------------------------------------------------


def test_cli_keygen_never_replaces_a_key(tmp_path, capsys):
    assert pv(["mcp", "keygen", "--out", str(tmp_path / "k"), "--issuer", ISSUER]) == 0
    assert (tmp_path / "k" / keys.ISSUER_KEY).stat().st_mode & 0o777 == 0o600
    assert pv(["mcp", "keygen", "--out", str(tmp_path / "k"), "--issuer", ISSUER]) == 2
    assert "refusing to replace a key" in capsys.readouterr().err
    (tmp_path / "busy").mkdir(mode=0o755)
    (tmp_path / "busy" / "notes.txt").write_text("mine")
    assert (
        pv(["mcp", "keygen", "--out", str(tmp_path / "busy"), "--issuer", ISSUER]) == 2
    )
    assert (tmp_path / "busy").stat().st_mode & 0o777 == 0o755  # left as it was


def test_cli_approve_sign_and_check(tmp_path, capsys):
    folder = _server_dir(tmp_path)
    listing = tmp_path / "list.json"
    assert pv(["mcp", "keygen", "--out", str(tmp_path / "k"), "--issuer", ISSUER]) == 0
    approve = ["mcp", "approve", "--allowlist", str(listing), "--name", "pay"]
    approve += ["--artifact", str(folder), "--version", "1.0.0"]
    approve += ["--approved-by", "priya@acme.example", "--"] + _command(tmp_path / "l")
    assert pv(approve) == 2  # a new list needs its id and issuer
    assert pv(approve[:4] + ["--id", "acme/x", "--issuer", ISSUER] + approve[4:]) == 0
    assert (
        pv(["mcp", "sign", "--allowlist", str(listing), "--keys", str(tmp_path / "k")])
        == 0
    )
    trust = str(tmp_path / "k" / keys.TRUST_FILE)
    assert pv(["mcp", "check", "--allowlist", str(listing), "--trust", trust]) == 0
    (folder / "fake_payments_mcp.py").write_text("changed")
    capsys.readouterr()
    assert pv(["mcp", "check", "--allowlist", str(listing), "--trust", trust]) == 1
    assert "FAIL  pay 1.0.0: approved sha256:" in capsys.readouterr().out
    assert (
        pv(
            [
                "mcp",
                "sign",
                "--allowlist",
                str(listing),
                "--keys",
                str(tmp_path / "k"),
                "--days",
                "0",
            ]
        )
        == 2
    )


def test_keys_are_the_issuers_not_the_machines(tmp_path):
    # The machine's decision key cannot sign a list its trust file accepts.
    folder = tmp_path / "k"
    keys.create_issuer(folder, ISSUER)
    machine = ReceiptSigner(seed_hex=generate_keypair()["signing_key"], pq_seed_hex="")
    doc = al.sign(al.new_allowlist("acme/x", ISSUER), machine)
    trust = al.parse_trust(json.loads((folder / keys.TRUST_FILE).read_text()))
    assert al.check(doc, trust).code == "MCP_ALLOWLIST_SIGNATURE"
