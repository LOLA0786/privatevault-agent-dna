"""Runs the refund server over real MCP stdio and attacks its approvals.

    python -m examples.mcp_refund.demo

The approver is simulated: this script signs where a person would type yes in
``pv approve``. The payment provider is a mock. Exits non-zero if any call
ends differently from what is printed as expected.
"""

from __future__ import annotations

import asyncio
import shutil
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters

from agent_dna.quickstart import prepare_home
from agent_dna.quickstart.approvals import approve, init_approvers, list_pending
from examples.mcp_refund.server import MockProvider

ROOT = Path(__file__).resolve().parents[2]
CALL = {
    "refund_id": "rf-1001",
    "order_id": "ord-77",
    "amount": 480_000,
    "currency": "INR",
    "payee": "asha@examplebank",
}


async def call(home: Path, **changes: object) -> tuple[bool, str]:
    """One call to a freshly started server, as (refused, text)."""
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "examples.mcp_refund.server", "--home", str(home)],
        cwd=ROOT,
    )
    async with Client(server) as client:
        result = await client.call_tool("refund", {**CALL, **changes})
    text = " ".join(getattr(part, "text", "") for part in result.content)
    return bool(result.is_error), text


def person_approves(home: Path) -> Path:
    """What ``pv approve <id>`` does after a person types yes."""
    (pending,) = list_pending(home)
    return approve(home, pending["id"])


async def run(home: Path) -> int:
    prepare_home(home)
    init_approvers(home, "finance@company.example")
    copy = home / "stolen-approval.json"
    failures = 0

    async def step(title: str, refused: bool, **changes: object) -> None:
        nonlocal failures
        got, text = await call(home, **changes)
        ok = got is refused
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {title}\n     {text}")

    await step("1. First call: refused, a person is asked", True)
    filed = person_approves(home)
    shutil.copy(filed, copy)
    await step("2. Another amount, using that approval: refused", True, amount=490_000)
    await step("3. The approved call: paid once", False)
    shutil.copy(copy, filed)
    await step("4. The used approval put back, new server process: refused", True)
    other = {"payee": "mallory@examplebank"}
    paid = MockProvider(home / "mock-provider.db").paid()
    await step("5. Another payee: refused, a person is asked again", True, **other)
    print(f"\nThe mock provider holds {len(paid)} refund: {paid}")
    failures += len(paid) != 1
    print("PASS" if not failures else f"{failures} step(s) went wrong")
    return 1 if failures else 0


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        return asyncio.run(run(Path(folder) / "home"))


if __name__ == "__main__":
    raise SystemExit(main())
