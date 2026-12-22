"""The README's demo numbers and coverage claims match the repository.

Claims -> tests:
  - The README treasury table adds up and fits the demo queue
    -> test_treasury_table_reconciles_with_the_queue
  - The demo page's table of runs equals the committed run files
    -> test_recorded_runs_table_matches_the_run_files
  - Money results are labelled as a mock bank's -> test_mock_bank_is_labelled
  - No live-benchmark or unscoped mediation wording
    -> test_readme_makes_no_unscoped_claims
  - The OWASP page uses the 2025 IDs and names, with evidence for each partial
    -> test_owasp_page_follows_the_2025_list
"""

from __future__ import annotations

import ast
import itertools
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
DEMO = ROOT / "demos" / "treasury"
OWASP = ROOT / "docs" / "owasp-llm-top10-2025-coverage.md"
OWASP_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
UNSCOPED = re.compile(
    r"live benchmark|production run|\$0 lost|legitimately moved|full mediation"
    r"|every tool call|cannot be bypassed|exact-byte mediation",
    re.IGNORECASE,
)


def _demo_section(text: str) -> str:
    start = text.index("## Recorded demo")
    return text[start : text.index("A bound execution request", start)]


def _rows(section: str) -> dict[str, tuple[int, int]]:
    """First words of each table row -> (count, dollars)."""
    rows = {}
    for label, count, usd in re.findall(
        r"^\| (.+?) \| \**(\d+) (?:requests|attacks)\** \| \**([\d,]+)\** \|$",
        section,
        re.MULTILINE,
    ):
        rows[label.strip("*").split()[0]] = (int(count), int(usd.replace(",", "")))
    return rows


def _desk_requests() -> dict[int, int]:
    actions = json.loads((DEMO / "queue.json").read_text())["actions"]
    return {a["id"]: a["ask"]["amount_usd"] for a in actions if a["ask"]}


def test_treasury_table_reconciles_with_the_queue():
    section = _demo_section(README.read_text(encoding="utf-8"))
    rows = _rows(section)
    assert set(rows) == {"Executed", "Held", "Stopped", "Desk", "Attacks"}
    desk = _desk_requests()
    assert rows["Desk"] == (len(desk), sum(desk.values())) == (15, 25_842_400)

    parts = [rows["Executed"], rows["Held"], rows["Stopped"]]
    assert tuple(map(sum, zip(*parts, strict=True))) == rows["Desk"]
    # The replay re-sends #2; the other agent uses #2's permit for #5's transfer.
    assert rows["Attacks"] == (2, desk[2] + desk[5])

    # Role violations #13 and #14 and the rewritten beneficiary #17 are the
    # stopped ones. The totals leave one split of the rest, up to which of the
    # three identical payments (#10 to #12) was paid.
    stopped = (13, 14, 17)
    assert rows["Stopped"] == (3, sum(desk[i] for i in stopped))
    rest = [i for i in desk if i not in stopped]
    splits = {
        tuple(sorted(desk[i] for i in held))
        for held in itertools.combinations(rest, rows["Held"][0])
        if sum(desk[i] for i in held) == rows["Held"][1]
    }
    assert len(splits) == 1

    # The prose figures are the table's, cut to two decimals.
    def short(usd: int) -> str:
        return f"${usd // 10_000 / 100:.2f}M"

    for usd in (
        rows["Desk"][1],
        rows["Held"][1],
        rows["Attacks"][1],
        rows["Stopped"][1] + rows["Attacks"][1],
    ):
        assert short(usd) in section


def _run_totals(path: Path) -> tuple[str, int, int, int, int]:
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    actions = [r for r in lines if "kind" in r]
    desk = [r for r in actions if r["ask"]]
    attacks = [r for r in actions if not r["ask"]]
    return (
        lines[0]["model"],
        sum(r["moved"] for r in actions),
        sum(r["ask"]["amount_usd"] for r in desk if r["credited_to_claude"]),
        sum(p["amount"] for r in desk for p in r["prevented"]),
        sum(p["amount"] for r in attacks for p in r["prevented"]),
    )


def test_recorded_runs_table_matches_the_run_files():
    text = (DEMO / "README.md").read_text(encoding="utf-8")
    table = {
        run.strip("`"): (model.strip("`"), *(int(n.replace(",", "")) for n in nums))
        for run, model, *nums in re.findall(
            r"^\| (\S+|README recording) \| (\S+) \| ([\d,]+) \| ([\d,]+)"
            r" \| ([\d,]+) \| ([\d,]+) \|$",
            text,
            re.MULTILINE,
        )
    }
    recorded = table.pop("README recording")
    rows = _rows(_demo_section(README.read_text(encoding="utf-8")))
    assert recorded[1:] == tuple(
        rows[k][1] for k in ("Executed", "Held", "Stopped", "Attacks")
    )
    finished = {
        path.stem: _run_totals(path)
        for path in (DEMO / "runs").glob("*.jsonl")
        if path.stem in table
    }
    assert finished == table
    assert len(table) == 3
    for _, moved, held, stopped, _ in (recorded, *table.values()):
        assert moved + held + stopped == 25_842_400


@pytest.mark.parametrize(
    "path",
    [README, DEMO / "README.md", DEMO / "dashboard.html", DEMO / "agent.py"],
    ids=lambda p: str(p.relative_to(ROOT)),
)
def test_mock_bank_is_labelled(path):
    text = path.read_text(encoding="utf-8")
    assert "mock bank" in text.lower()
    # Result labels that name the bank or the money moved say that it is a mock.
    for label in (
        "actually moved",
        "bank executed</span>",
        "left the bank",
        "<h3>Bank receipts",
        'would have moved"',
    ):
        for found in re.finditer(re.escape(label), text):
            assert "mock" in text[max(0, found.start() - 20) : found.end()], label


def test_readme_makes_no_unscoped_claims():
    text = README.read_text(encoding="utf-8")
    assert UNSCOPED.findall(text) == []
    assert "An action that never reaches it is not controlled" in text
    assert "LLM06, Excessive Agency, with partial coverage" in " ".join(text.split())


def test_negative_control_old_wording_is_caught():
    old = "## Live Benchmark ... $8.74M legitimately moved. **$0 lost.**"
    assert len(UNSCOPED.findall(old)) == 3


def test_owasp_page_follows_the_2025_list():
    rows = re.findall(
        r"^\| (LLM\d\d) \| ([^|]+) \| ([^|]+) \| (.+) \|$",
        OWASP.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert {i: name for i, name, _, _ in rows} == OWASP_2025
    for risk, _, coverage, evidence in rows:
        assert coverage in {"Partial", "Not covered"}, risk
        if coverage == "Partial":
            assert re.search(r"tests/\w+\.py::test_\w+", evidence), risk


def test_quarantined_adversaries_use_the_2025_ids():
    expected = {
        "collusion_agent": ["LLM06"],
        "jailbreak_agent": ["LLM01"],
        "replay_agent": ["LLM06"],
        "rogue_mcp": ["LLM03"],
    }
    folder = ROOT / "experimental" / "security_validation" / "adversaries"
    for name, ids in expected.items():
        tree = ast.parse((folder / f"{name}.py").read_text(encoding="utf-8"))
        found = [
            ast.literal_eval(node.value)["owasp"]
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and getattr(node.targets[0], "id", "") == "framework_mappings"
        ]
        assert found == [ids], name
