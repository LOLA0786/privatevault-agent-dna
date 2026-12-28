"""A receiver that hands out personal data from a small customer database (ADR 0080)."""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from agent_dna.data_gate.asgi import DataGateApp
from agent_dna.data_gate.calls import Records
from agent_dna.data_gate.gate import DataGate, tally_for
from agent_dna.data_gate.ledger import DataLedger
from agent_dna.data_gate.people import People
from agent_dna.data_gate.rules import parse_data_rules
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from tests.receiver._world import World as ReceiverWorld
from tests.receiver._world import wire_for

PATH = "/v1/customer"
MEENA = {
    "customer_id": "C-7",
    "name": "Meena Kumari",
    "contact": {"address": "12 MG Road, Pune", "phone": 9820012345},
    "date_of_birth": "1990-01-01",
    "pan": "ABCDE1234F",
    "wants_offers": False,
    "notes": "divorced, born 1 Jan 1990",
    "balance": 12.5,
}
FIELDS: dict[str, Any] = {
    "name": {"is": "text", "most": 80},
    "address": {"is": "text", "most": 200, "at": "contact.address"},
    "phone": {"is": "digits", "most": 15, "at": "contact.phone"},
    "date_of_birth": {"is": "date", "ask": "always"},
    "is_adult": {
        "is": "at_least_years",
        "years": 18,
        "of": "date_of_birth",
        "text_may_follow": True,
    },
    "pan": {
        "is": "text",
        "most": 10,
        "pattern": "[A-Z]{5}[0-9]{4}[A-Z]",
        "ask": "always",
    },
    "wants_offers": {"is": "yes_no", "text_may_follow": True},
}
SWIFT, TAXES, SUPPORT = "swift-couriers", "tax-advisers", "support"


def share(fields: list[str], most: int | None = None, **limits: int) -> dict[str, Any]:
    return {
        "customer": {
            "fields": fields,
            "most_fields": len(fields) if most is None else most,
            "most_people_a_day": 1000,
            "most_people_a_year": 1000,
            **limits,
        }
    }


def other(agents: list[str], *fields: str, most: int | None = None, **limits: int):
    return {
        "company": "other",
        "agents": agents,
        "may_have": share(list(fields), most, **limits),
    }


def ours(agents: list[str], *fields: str, model: str | None = None, **limits: int):
    return {
        "company": "ours",
        "model": model,
        "agents": agents,
        "may_have": share(list(fields), **limits),
    }


class Database:
    """Answers with the whole record, as databases do."""

    def __init__(self) -> None:
        self.people: dict[str, Any] = {"C-7": MEENA}
        self.asked: list[str] = []
        self.waits = 0.0
        self.says: Any = None  # these bytes, to everybody
        self.status = 200
        database = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None: ...

            def do_GET(self) -> None:
                number = unquote(self.path.rsplit("/", 1)[1])
                database.asked.append(number)
                time.sleep(database.waits)
                record = database.people.get(number)
                status = database.status if record is not None else 404
                body = database.says or json.dumps(record).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.send_header("set-cookie", "session=of-the-database")
                self.send_header("x-total-customers", "48211")
                if status == 302:
                    self.send_header("location", "/customers/C-7")
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(
            target=self.server.serve_forever, args=(0.01,), daemon=True
        ).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}/customers/{{id}}"

    def add(self, number: str, **changes: Any) -> None:
        """Somebody else, unless the changes say otherwise."""
        contact = {"address": f"{number} Street", "phone": f"98{number[2:]:0>8}"}
        pan = f"ZZZZZ{int(number[2:]):04}Z"
        self.people[number] = {
            **MEENA,
            "customer_id": number,
            "contact": contact,
            "pan": pan,
            **changes,
        }


class Held:
    """PrivateVault's side of the words that are held, for tests without a server."""

    def __init__(self) -> None:
        self.told: list[tuple[str, ...]] = []
        self.says: str | None = None

    def problem(self, agents: Any = (), seconds: float = 5.0) -> str | None:
        self.told.append(tuple(agents))
        return self.says


class World:
    def __init__(self, folder: Path, log: str | Path | None = None) -> None:
        self.folder = folder
        self.log = log or folder / "receiver.db"
        self.database = Database()
        self.receiver = ReceiverWorld(folder)
        self.people = People(b"p" * 32)
        self.held = Held()
        self.file: dict[str, Any] = {
            "spec": "pv-data/0.1",
            "answer_after_ms": 30_000,
            "kinds": {
                "customer": {
                    "operation": f"POST {PATH}",
                    "read": self.database.url,
                    "id": {"name": "customer_id", "pattern": "C-[0-9]{1,9}"},
                    "fields": copy.deepcopy(FIELDS),
                    "same_person_by": ["pan"],
                    "never_together": [],
                    "outside": {"most_fields": 7},
                }
            },
            "receivers": {
                SWIFT: other(["swift-1", "swift-2"], "name", "address", "phone"),
                TAXES: other(["taxes-1"], "name", "pan", "date_of_birth"),
                SUPPORT: ours(["support-agent"], "name", "is_adult", "date_of_birth"),
            },
        }
        self.gates: list[DataGate] = []

    @property
    def kind(self) -> dict[str, Any]:
        kind: dict[str, Any] = self.file["kinds"]["customer"]
        return kind

    def start(self) -> DataGate:
        """A gate, started on what is in the file and in the log now."""
        rules = parse_data_rules(self.file)
        ledger = DataLedger(
            self.log,
            public_key=self.receiver.gate.receipt_public_key,
            signing_key=self.receiver.receipt_key,
            tally=tally_for(rules),
        )
        gate = DataGate(
            self.receiver.gate,
            rules,
            ledger,
            self.people,
            Records(rules),
            self.held,  # type: ignore[arg-type]
        )
        self.gates.append(gate)
        return gate

    @property
    def gate(self) -> DataGate:
        return self.gates[-1] if self.gates else self.start()

    # ---- a request -----------------------------------------------------------

    def permit(self, agent: str, parameters: dict[str, Any], **how: Any) -> Any:
        now = datetime.now(UTC)
        return self.receiver.permit(
            agent=agent,
            parameters=parameters,
            operation=f"POST {PATH}",
            not_before=_stamp(now - timedelta(seconds=5)),
            expires_at=_stamp(now + timedelta(seconds=50)),
            **how,
        )

    def send(self, gate: DataGate, permit: Any, parameters: Any) -> Any:
        decision = gate.gate.check(
            method="POST",
            path=PATH,
            headers=[(PERMIT_HEADER, encode_permit_header(permit))],
            body=wire_for(parameters),
        )
        return gate.hand_out(decision, PATH, begin=time.monotonic())

    def ask(
        self,
        agent: str,
        *fields: Any,
        of: Any = "C-7",
        gate: DataGate | None = None,
        **how: Any,
    ) -> dict[str, Any] | None:
        """What the agent gets for these fields, with a person's signature unless
        ``approval_artifact_digest=None``."""
        said = how.pop("parameters", {"customer_id": of, "fields": list(fields)})
        given: dict[str, Any] | None = self.send(
            gate or self.gate, self.permit(agent, said, **how), said
        )
        return given

    def app(self) -> DataGateApp:
        return DataGateApp(self.gate)

    # ---- the owner -------------------------------------------------------------

    def events(self) -> list[dict[str, Any]]:
        return self.gate.ledger.events()

    def why(self) -> str | None:
        said: str | None = self.events()[-1]["why"]
        return said

    def sql(self, statement: str) -> None:
        """Somebody who can write to the gate's database."""
        if "://" in str(self.log):
            import psycopg

            with psycopg.connect(str(self.log)) as conn:
                conn.execute(statement)
            return
        conn = sqlite3.connect(str(self.log), timeout=30)
        conn.execute(statement)
        conn.commit()
        conn.close()

    def close(self) -> None:
        for gate in self.gates:
            gate.ledger.close()
        self.database.server.shutdown()
        self.database.server.server_close()


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
