"""An MCP refund server that pays only what a person approved, once.

    python -m examples.mcp_refund.server --home ~/.pv-refunds

**The payment provider is a mock** (a SQLite file). No money moves.

The one money tool, ``refund``, refuses its first call and names an approval
id. A person runs ``pv approve <id>`` in a terminal, sees the exact arguments
and types yes. The agent then makes the same call again and it runs once.

The server does the checking itself with the shipped ``ApprovalBridge``
(ADR 0020), so there is no way around it for a client of this server:

  exact arguments   the approval signs a digest of the call as it will be sent
                    to the provider; a different amount, payee or order is a
                    different digest
  single use        the approval is claimed in a durable ledger before the
                    provider is called
  expiry            five minutes, judged by this server's clock
  replay            an approval file put back after use is refused, also after
                    a restart

Limits are in README.md.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from agent_dna.action_v01 import execution_action_digest
from agent_dna.approval_bridge import ApprovalBridge, ApprovalContext
from agent_dna.quickstart import QuickstartError, check_private
from agent_dna.quickstart.approvals import approved_path, bundle_path, write_pending
from agent_dna.sqlite_store import SQLiteDecisionStore

AGENT = "refund-agent"
CAPABILITY = "refunds.create"
# Strict types: "500" or 500.0 is refused, not turned into another call.
Reference = Annotated[str, Field(strict=True, pattern=r"^[A-Za-z0-9._@-]{1,64}$")]
Amount = Annotated[int, Field(strict=True, gt=0, le=10_000_000)]
Currency = Annotated[str, Field(strict=True, pattern=r"^[A-Z]{3}$")]


class MockProvider:
    """Stands in for a payment provider's refund API. Moves nothing."""

    def __init__(self, path: Path) -> None:
        self.path = path
        with self._open() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS refunds (refund_id TEXT PRIMARY KEY, "
                "order_id TEXT, amount INTEGER, currency TEXT, payee TEXT)"
            )

    @contextmanager
    def _open(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            yield db

    def refund(self, call: dict[str, Any]) -> None:
        """Raises ``IntegrityError`` when this refund id was already paid."""
        with self._open() as db:
            db.execute(
                "INSERT INTO refunds VALUES "
                "(:refund_id, :order_id, :amount, :currency, :payee)",
                call,
            )

    def paid(self) -> list[tuple[Any, ...]]:
        with self._open() as db:
            return db.execute("SELECT * FROM refunds ORDER BY refund_id").fetchall()


class Refunds:
    def __init__(self, home: Path) -> None:
        self.home = home
        bundle = bundle_path(home)
        if bundle is None:
            raise QuickstartError(
                "no approver yet: run pv approvers init --principal you@company.example"
            )
        check_private(bundle, directory=False)
        self.bridge = ApprovalBridge(
            trust_bundle=json.loads(bundle.read_text(encoding="utf-8")),
            ledger=SQLiteDecisionStore(str(home / "used-approvals.db")),
        )
        self.provider = MockProvider(home / "mock-provider.db")

    def create(self, call: dict[str, Any]) -> str:
        action = {
            "subject_principal": AGENT,
            "subject_key_id": AGENT,
            "action": CAPABILITY,
            "resource": f"order:{call['order_id']}",
            "parameters": call,
        }
        digest = execution_action_digest(action)
        filed = approved_path(self.home, digest)
        if not filed.is_file():
            ident = write_pending(
                self.home,
                agent_id=AGENT,
                capability=CAPABILITY,
                arguments=call,
                action=action,
            )
            raise ToolError(
                f"Not paid. A person must approve this exact refund: pv approve {ident}. "
                "Then make the same call again within 5 minutes."
            )
        try:
            check_private(filed, directory=False)
            approval = json.loads(filed.read_text(encoding="utf-8"))
        except (OSError, ValueError, QuickstartError) as exc:
            raise ToolError("Not paid. The approval file cannot be trusted.") from exc
        finally:
            filed.unlink(missing_ok=True)
        # Checks the signature, authority, expiry, exact action and separation
        # of duties, then claims the approval. Only one caller gets ok.
        verdict = self.bridge.consider(
            approval,
            context=ApprovalContext(digest, frozenset({AGENT})),
            agent_id=AGENT,
            capability=CAPABILITY,
        )
        if not verdict.ok:
            raise ToolError(f"Not paid. {verdict.refusal}")
        try:
            self.provider.refund(call)
        except sqlite3.IntegrityError as exc:
            raise ToolError(
                f"Not paid again. Refund {call['refund_id']} already exists."
            ) from exc
        except sqlite3.Error as exc:
            # The approval is spent. Paying on a retry could pay twice.
            raise ToolError(
                "Outcome unknown. Check the provider before asking for a new approval."
            ) from exc
        return (
            f"Refunded {call['amount']} {call['currency']} (minor units) to "
            f"{call['payee']} at the mock provider. {verdict.detail}."
        )


def build(home: Path) -> MCPServer:
    refunds = Refunds(home)
    server = MCPServer("refunds-example", version="1")

    @server.tool()
    def refund(
        refund_id: Reference,
        order_id: Reference,
        amount: Amount,
        currency: Currency,
        payee: Reference,
    ) -> str:
        """Refund an order. ``amount`` is in minor units (paise, cents). A
        person must approve the exact call first."""
        return refunds.create(
            {
                "refund_id": refund_id,
                "order_id": order_id,
                "amount": amount,
                "currency": currency,
                "payee": payee,
            }
        )

    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="Example MCP refund server (mock).")
    parser.add_argument("--home", type=Path, required=True)
    args = parser.parse_args()
    try:
        server = build(args.home.expanduser().resolve())
    except QuickstartError as exc:
        parser.exit(2, f"refund server: {exc}\n")
    server.run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
