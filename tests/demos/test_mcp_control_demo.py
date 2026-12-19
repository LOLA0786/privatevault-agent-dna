"""The MCP Control demo runs end to end and turns out as it says (ADR 0059).

Every launch in it goes through the real pv wrap, gateway and signed ledger;
demos/mcp_control/demo.py exits 0 only when the approved server started, the
four others were refused for their own reasons, the report's ledgers passed
the standalone verifier, and a rewritten refusal failed it. The report names
the copies the expired and edited refusals were checked against, says what
each ledger record is, points at every launch's record from launches.csv,
and shows no path or machine name of the machine that ran it. The report
check page (ADR 0062) finds the folder in order, and finds each change made
to a copy of it.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from nacl.signing import SigningKey

from agent_dna.mcp_control.verify_page import page
from tests.test_browser_check import folder_check

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    """One run of the demo for the tests here: (its output, its folder)."""
    tmp_path = tmp_path_factory.mktemp("mcp-demo")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    env["NO_COLOR"] = "1"
    done = subprocess.run(
        [sys.executable, "-m", "demos.mcp_control", "--out", str(tmp_path / "run")],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    return done, tmp_path


def test_the_demo_turns_out_as_it_says(demo):
    done, tmp_path = demo
    assert done.returncode == 0, done.stdout + done.stderr
    for line in (
        "approved files       ✓ started  MCP_LAUNCH_APPROVED",
        "one byte changed     ✗ refused  MCP_ARTIFACT_CHANGED",
        "unapproved server    ✗ refused  MCP_NOT_ALLOWLISTED",
        "expired allowlist    ✗ refused  MCP_ALLOWLIST_EXPIRED",
        "edited allowlist     ✗ refused  MCP_ALLOWLIST_SIGNATURE",
        "caught  VERDICT: FAIL",
    ):
        assert line in done.stdout
    report = tmp_path / "run" / "report"
    assert (report / "report.html").is_file()
    assert sorted(p.name for p in (report / "evidence").glob("*.records.jsonl")) == [
        "my-server.records.jsonl",
        "notes.records.jsonl",
        "weather.records.jsonl",
    ]
    assert (
        "notes: 5 records (3 launches, 1 tool-call decision, 1 execution); "
        "VERDICT: PASS" in done.stdout
    )
    copies = sorted(
        p.name for p in (report / "evidence" / "other-allowlists").iterdir()
    )
    assert copies == ["edited-allowlist.json", "expired-allowlist.json"]
    with (report / "launches.csv").open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["code"] for row in rows] == [
        "MCP_LAUNCH_APPROVED",
        "MCP_ARTIFACT_CHANGED",
        "MCP_NOT_ALLOWLISTED",
        "MCP_ALLOWLIST_EXPIRED",
        "MCP_ALLOWLIST_SIGNATURE",
    ]
    assert [row["allowlist_file"].rpartition("/")[2] for row in rows] == [
        "allowlist.json",
        "allowlist.json",
        "allowlist.json",
        "expired-allowlist.json",
        "edited-allowlist.json",
    ]
    page = (report / "report.html").read_text()
    assert "/opt/acme/mcp/notes/1.0.0" in page
    assert str(tmp_path) not in page and sys.executable not in page
    assert "3 launch decisions<br>1 tool-call decision (read_note)" in page


def test_the_report_check_page_finds_the_report_in_order(demo):
    done, tmp_path = demo
    assert done.returncode == 0, done.stdout + done.stderr
    report = tmp_path / "run" / "report"
    assert (report / "verify.html").read_text(encoding="utf-8") == page()
    checked = folder_check(report)
    assert checked["ok"] and checked["problems"] == [], checked["problems"]
    assert [ledger["verdict"] for ledger in checked["ledgers"]] == ["PASS"] * 3
    assert [launch["code"] for launch in checked["launches"]] == [
        "MCP_LAUNCH_APPROVED",
        "MCP_ARTIFACT_CHANGED",
        "MCP_NOT_ALLOWLISTED",
        "MCP_ALLOWLIST_EXPIRED",
        "MCP_ALLOWLIST_SIGNATURE",
    ]
    assert [other["atReport"]["code"] for other in checked["others"]] == [
        "MCP_ALLOWLIST_EXPIRED",
        "MCP_ALLOWLIST_SIGNATURE",
    ]
    key = (report / "evidence" / "decision-key.pub").read_text().strip()
    assert folder_check(report, {"decisionKey": key})["ok"]
    # a copy that went through a FAT drive or a Mac: metadata files are not ledgers
    copy = tmp_path / "copies" / "metadata" / "report"
    shutil.copytree(report, copy)
    (copy / "evidence" / "._notes.records.jsonl").write_bytes(b"\x00\x05\x16\x07junk")
    (copy / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")
    assert folder_check(copy)["ok"]


def test_the_report_check_page_finds_each_change(demo):
    done, tmp_path = demo
    report = tmp_path / "run" / "report"
    found: dict[str, list[tuple[str, str]]] = {}

    def problems(name, change, options=None):
        copy = tmp_path / "copies" / name / "report"
        shutil.copytree(report, copy)
        change(copy)
        checked = folder_check(copy, options)
        assert not checked["ok"], name
        found[name] = [(p["where"], p["what"]) for p in checked["problems"]]

    def recode(copy):
        listing = copy / "launches.csv"
        listing.write_text(
            listing.read_text().replace("MCP_NOT_ALLOWLISTED", "MCP_LAUNCH_APPROVED", 1)
        )

    def drop_row(copy):
        rows = (copy / "launches.csv").read_text().splitlines(keepends=True)
        (copy / "launches.csv").write_text("".join(rows[:2] + rows[3:]))

    def flip(copy):
        doc = json.loads((copy / "report.json").read_text())
        doc["ledgers"][1]["passed"] = False
        (copy / "report.json").write_text(json.dumps(doc, indent=2))

    def rekey(copy):
        other = SigningKey(bytes(range(32))).verify_key.encode().hex()
        (copy / "evidence" / "decision-key.pub").write_text(other + "\n")

    def rewrite(copy):
        ledger = copy / "evidence" / "notes.records.jsonl"
        text = ledger.read_text()
        ledger.write_text(text.replace('"decision":"block"', '"decision":"allow"', 1))

    problems("recode", recode)
    problems("drop_row", drop_row)
    problems("flip", flip)
    problems("rekey", rekey)
    problems("rewrite", rewrite)
    problems("issuer", lambda copy: None, {"issuerKey": "ab" * 32})
    assert found["recode"] == [
        (
            "launches.csv",
            "row 4: code is 'MCP_LAUNCH_APPROVED'; its record gives 'MCP_NOT_ALLOWLISTED'",
        )
    ]
    assert found["drop_row"] == [
        (
            "launches.csv",
            "has no entry for the launch recorded at evidence/notes.records.jsonl:4",
        )
    ]
    assert found["flip"] == [
        ("evidence/notes.records.jsonl", "verifies here; the report says it failed")
    ]
    assert found["rekey"][0] == (
        "report.json",
        "decision_key is not evidence/decision-key.pub",
    )
    assert [where for where, _ in found["rekey"][1:]] == [
        "evidence/my-server.records.jsonl",
        "evidence/notes.records.jsonl",
        "evidence/weather.records.jsonl",
    ]
    assert all(
        what.startswith("does not verify here")
        and what.endswith("the report says it passed")
        for _, what in found["rekey"][1:]
    )
    assert found["rewrite"][0][0] == "evidence/notes.records.jsonl"
    assert found["rewrite"][0][1].endswith("the report says it passed")
    assert found["issuer"][0] == (
        "evidence/trust.json",
        "does not hold the issuer key you entered; no issuer was trusted",
    )
