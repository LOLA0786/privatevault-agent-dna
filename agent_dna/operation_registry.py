"""Which operations a capability may perform (ADR 0025).

A grant says an agent holds a capability, such as ``crm.read_contact``. On
its own that label says nothing about the request the permit will carry:
before this registry, an agent granted ``crm.read_contact`` could obtain a
permit for ``POST /api/v1/transfers`` on a payment service, and the receiver
admitted it (external review, 19 October 2026, finding 1). Every check
passed because each one only compared the caller's values with each other.

The operator now declares, per capability, the exact operations it covers::

    {
      "spec": "pv-operations/0.1",
      "operations": [
        {
          "operation_id": "pay-invoice-v1",
          "capability": "payments.pay_invoice",
          "transport": "https",
          "destination": "payments.partner.example",
          "operation": "POST /api/v1/transfers",
          "resource_prefix": "vendor:",
          "parameters_schema": {"type": "object", "required": ["amount"]}
        }
      ]
    }

Optional per entry: ``action`` (the execution action name; defaults to the
capability), ``credential_audience`` (defaults to the destination),
``wire_content_type``, and either ``resource_prefix`` or ``resources`` (an
exact list). ``parameters_schema`` is required: a JSON Schema the action's
parameters must satisfy. ``{"type": "object"}`` accepts any parameters, and
says so in the file.

``moves`` (ADR 0077) says what the operation moves: ``false``, or which fields hold the
amount, the currency and the receiver (``agent_dna/money.py``). An operation that moves
money names every field it takes. The secure profile wants ``moves`` on each entry.

``bill`` (ADR 0082) says which field of a payment holds the ID that the company's own
books gave the bill: ``"bill": "bill_id"``. The server asks the bill book for it and
compares the amount and everybody whom the operation names, so ``moves`` then says ``to``
and ``to_kind``. ``"bill": false`` is for payments that have no bill, such as salaries: each
one waits for a person.

``total`` (ADR 0085) says what a payment is a part of: ``{"of": "order", "id": "order_id",
"part": "refund_id"}``. All parts of one thing together, over every operation that names it by
the same ``of``, are never more than the book says, and each part goes once. An operation with
a ``bill`` leaves out ``part``: the bill is the part. The secure profile wants a bill, a total
or ``"bill": false`` on each operation that moves money.

``statements`` (ADR 0085) lists the roles that have to say first how much may be paid for this
total, or for this bill when there is no total: ``["stores"]``. Who is in a role is in
``PV_STATEMENTS_FILE``.

``names`` (ADR 0078) says whom a request is about where ``moves`` does not, so that a
guard's finding can be held against it: ``{"bank account": ["account_number"]}``. Give the
account number alone: with the IFSC next to it, the code of another branch would make it
another account. The receiver of ``moves`` counts too, under its ``to_kind``.

An operation takes text (ADR 0080) when the schema leaves a field open for more than 20
characters: no ``enum``, no ``const``, and no ``maxLength`` that says otherwise. A guard
that covers ``"text"`` covers those.

One entry can cover many things (ADR 0087): ``POST /api/machines/{computer}/isolate``, with
``where`` for what may stand in the braces and ``resource`` for the name that belongs to it,
instead of ``resources`` (``operation_path``). Only for an operation that moves no money.

A bound request matches an entry when every declared field is equal (the
operation is ``METHOD path``, compared exactly) and its parameters validate.
No entry for the capability, or no entry that matches, is a refusal. The
file is loaded once at start-up and refused there if malformed; its digest
is reported by ``GET /v1/runtime`` and with every permit.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError  # type: ignore[import-untyped]

from agent_dna.advisory import Severity
from agent_dna.decision import Decision, DecisionResult
from agent_dna.money import (
    MoneyError,
    MovesRule,
    every_field_named,
    field_at,
    has_field,
    parse_moves,
    plain_id,
)
from agent_dna.operation_path import (
    OPERATION,
    OperationPath,
    OperationPathError,
    parse_operation_path,
    parts_of,
)

OPERATIONS_SPEC = "pv-operations/0.1"

OPERATION_NOT_DECLARED = "OPERATION_NOT_DECLARED"
OPERATION_MISMATCH = "OPERATION_MISMATCH"
OPERATION_AMBIGUOUS = "OPERATION_AMBIGUOUS"
NAMES_UNREADABLE = "NAMES_UNREADABLE"
AGENT_KIND = "agent"  # a finding about the agent itself needs no field
SHORT = 20  # characters: an account number, an IFSC or a PAN, and no sentence

_REQUIRED = ("operation_id", "capability", "transport", "destination", "operation")
_OPTIONAL = (
    "action",
    "credential_audience",
    "wire_content_type",
    "resource_prefix",
    "resources",
    "parameters_schema",
    "description",
    "moves",
    "bill",
    "total",
    "statements",
    "names",
    "where",
    "resource",
)
KIND = re.compile(r"[a-z][a-z0-9_-]{0,31}")


class OperationRegistryError(ValueError):
    """The operations file is malformed; the server refuses to start."""


def _room(schema: Any) -> float:
    """How many characters of its own choosing a caller can put into one field. What
    this does not know counts as endless."""
    if not isinstance(schema, Mapping):
        return 0 if schema is False else math.inf
    if "enum" in schema or "const" in schema:
        return 0
    bounds = [math.inf]
    kinds = schema.get("type")
    if kinds is not None:
        kinds = kinds if isinstance(kinds, list) else [kinds]
        bounds.append(max((_room_of(kind, schema) for kind in kinds), default=math.inf))
    for key in ("anyOf", "oneOf"):
        if schema.get(key):
            bounds.append(max(_room(one) for one in schema[key]))
    if schema.get("allOf"):
        bounds.append(min(_room(one) for one in schema["allOf"]))
    return min(bounds)


def _room_of(kind: str, schema: Mapping[str, Any]) -> float:
    if kind == "string":
        return float(schema.get("maxLength", math.inf))
    if kind == "array":
        one = _room(schema.get("items")) if "prefixItems" not in schema else math.inf
        return one * schema.get("maxItems", math.inf) if one else 0
    if kind == "object":
        if schema.get("additionalProperties") is not False or (
            "patternProperties" in schema
        ):
            return math.inf
        return max((_room(p) for p in schema.get("properties", {}).values()), default=0)
    return 0


def takes_text(schema: Mapping[str, Any]) -> bool:
    """Whether a request can carry words that the agent wrote."""
    return _room(schema) > SHORT


@dataclass(frozen=True)
class TotalRule:
    """What a payment is a part of (ADR 0085): a thing of the kind ``of``, the field with
    its ID, and the field with the ID of this part. With a bill, the bill is the part."""

    of: str
    id: str
    part: str | None


@dataclass(frozen=True)
class OperationRule:
    operation_id: str
    capability: str
    action: str
    transport: str
    destination: str
    credential_audience: str
    operation: str
    wire_content_type: str | None
    resource_prefix: str | None
    resources: frozenset[str] | None
    validator: Draft202012Validator
    moves: MovesRule | Literal[False] | None = None  # None: the file does not say
    bill: str | Literal[False] | None = None  # the field with its ID, or False for none
    total: TotalRule | None = None
    statements: tuple[str, ...] = ()  # the roles that have to say something first
    # Whom a request is about: a kind of ID, and the fields that hold it.
    names: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    text: bool = True  # an agent can write what it likes into one of its fields
    path: OperationPath | None = None  # None: one address, compared exactly

    def _about_something_else(self, operation: Any, resource: Any) -> str | None:
        if self.path is not None:
            return self.path.mismatch(operation, resource)
        if self.resources is not None and resource not in self.resources:
            return f"resource {resource!r} is not declared"
        if self.resource_prefix is not None and not (
            isinstance(resource, str) and resource.startswith(self.resource_prefix)
        ):
            return f"resource {resource!r} is outside {self.resource_prefix!r}"
        return None

    def mismatch(
        self,
        execution_action: Mapping[str, Any],
        dispatch: Mapping[str, Any],
    ) -> str | None:
        """The first field that differs from this rule, or None on a match.

        ``dispatch`` may be a decide-time dispatch context, which carries no
        credential audience; that field is then checked at mint.
        """
        checks: list[tuple[str, Any, Any]] = [
            ("action", execution_action.get("action"), self.action),
            ("transport", dispatch.get("transport"), self.transport),
            ("destination", dispatch.get("destination"), self.destination),
        ]
        operation = dispatch.get("operation")
        if self.path is None:
            checks.append(("operation", operation, self.operation))
        if "credential_audience" in dispatch:
            checks.append(
                (
                    "credential_audience",
                    dispatch.get("credential_audience"),
                    self.credential_audience,
                )
            )
        if self.wire_content_type is not None:
            checks.append(
                (
                    "wire_content_type",
                    dispatch.get("wire_content_type"),
                    self.wire_content_type,
                )
            )
        for name, got, want in checks:
            if got != want:
                return f"{name} {got!r} is not {want!r}"
        about = self._about_something_else(operation, execution_action.get("resource"))
        if about is not None:
            return about
        errors = sorted(
            self.validator.iter_errors(execution_action.get("parameters")),
            key=lambda e: list(e.path),
        )
        if errors:
            where = "/".join(str(p) for p in errors[0].path) or "parameters"
            return f"parameters do not match the declared schema ({where}: {errors[0].message})"
        return None


@dataclass(frozen=True)
class OperationMatch:
    ok: bool
    reason_code: str | None = None
    detail: str = ""
    operation_id: str | None = None
    moves: MovesRule | Literal[False] | None = None
    bill: str | Literal[False] | None = None
    total: TotalRule | None = None
    statements: tuple[str, ...] = ()
    operation_ids: tuple[str, ...] = ()  # every operation that covers the request
    names: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    text: bool = True

    def named(self, parameters: Any) -> dict[str, str]:
        """Whom this request is about, one ID of each kind the operation names,
        written the one way ``moves`` writes a receiver (ADR 0077)."""
        return {
            kind: "|".join(plain_id(field_at(parameters, f), f) for f in fields)
            for kind, fields in self.names.items()
        }


TRIGGERED_BY_OPERATION = "operation_registry"


def operation_block(
    capability: str, agent_id: str, match: OperationMatch
) -> DecisionResult:
    """The sealed BLOCK for a request its capability does not declare."""
    return DecisionResult(
        decision=Decision.BLOCK,
        triggered_by=TRIGGERED_BY_OPERATION,
        reason=f"{match.reason_code}: {match.detail}",
        capability=capability,
        agent_id=agent_id,
        drift_score=0.0,
        severity=Severity.CRITICAL,
    )


class OperationRegistry:
    def __init__(self, rules: list[OperationRule], digest: str) -> None:
        self._by_capability: dict[str, list[OperationRule]] = {}
        for rule in rules:
            self._by_capability.setdefault(rule.capability, []).append(rule)
        self.rules = tuple(rules)
        self.digest = digest
        self.size = len(rules)
        self.moving = [r.operation_id for r in rules if r.moves]
        self.silent = [r.operation_id for r in rules if r.moves is None]
        self.billed = [r.operation_id for r in rules if r.bill]
        self.without_bill = [r.operation_id for r in rules if r.bill is False]
        self.totalled = [r.operation_id for r in rules if r.total is not None]
        self.stated = {r.operation_id: r.statements for r in rules if r.statements}
        self.names = {r.operation_id: r.names for r in rules}

    def beside_statements(self) -> list[str]:
        """Operations that take from the same kind of total as one that waits for a role, and
        do not wait for it: an advance, or a way around."""
        rules = [rule for some in self._by_capability.values() for rule in some]
        waits = {
            (rule.total.of, role)
            for rule in rules
            if rule.total is not None
            for role in rule.statements
        }
        return sorted(
            rule.operation_id
            for rule in rules
            if rule.total is not None
            and any(
                of == rule.total.of and role not in rule.statements
                for of, role in waits
            )
        )

    def to_kind(self, operation_id: str) -> str | None:
        """What an operation says its receivers are named by."""
        return next(
            rule.moves.to_kind
            for rules in self._by_capability.values()
            for rule in rules
            if rule.operation_id == operation_id and rule.moves
        )

    def require_all_said(self) -> None:
        """The secure profile's rules: no operation leaves its money unsaid (ADR 0077),
        and each payment has a bill, is a part of a total, or waits for a person
        (ADR 0082, 0085)."""
        if self.silent:
            raise OperationRegistryError(
                'under PV_SECURE_PROFILE each operation says what it "moves": false for '
                "no money, or its amount, currency and receiver (ADR 0077). Missing in: "
                + ", ".join(self.silent)
            )
        said = {*self.billed, *self.totalled, *self.without_bill}
        if unsaid := [name for name in self.moving if name not in said]:
            raise OperationRegistryError(
                "under PV_SECURE_PROFILE each operation that moves money says which field "
                'has the ID of its "bill", what "total" it is a part of, or "bill": false '
                "when it has neither (ADR 0082, 0085). Missing in: " + ", ".join(unsaid)
            )

    def check(
        self,
        capability: str,
        execution_action: Mapping[str, Any],
        dispatch: Mapping[str, Any],
    ) -> OperationMatch:
        rules = self._by_capability.get(capability, [])
        if not rules:
            return OperationMatch(
                False,
                OPERATION_NOT_DECLARED,
                f"no operation is declared for capability {capability!r}",
            )
        reasons = []
        matches = []
        for rule in rules:
            why = rule.mismatch(execution_action, dispatch)
            if why is None:
                matches.append(rule)
            else:
                reasons.append(f"{rule.operation_id}: {why}")
        if matches:
            first = matches[0]
            covering = tuple(rule.operation_id for rule in matches)
            # One answer to what it moves, and for money one name: limits list names.
            if any(rule.moves != first.moves for rule in matches) or (
                first.moves and len(matches) > 1
            ):
                return OperationMatch(
                    False,
                    OPERATION_AMBIGUOUS,
                    f"the operations {', '.join(covering)} all cover this request, and "
                    "it moves money by one of them",
                )
            if any(rule.names != first.names for rule in matches):
                return OperationMatch(
                    False,
                    OPERATION_AMBIGUOUS,
                    f"the operations {', '.join(covering)} all cover this request, and "
                    "they do not agree whom it names",
                )
            return OperationMatch(
                True,
                operation_id=first.operation_id,
                moves=first.moves,
                bill=first.bill,
                total=first.total,
                statements=first.statements,
                operation_ids=covering,
                names=first.names,
                text=any(rule.text for rule in matches),
            )
        return OperationMatch(
            False,
            OPERATION_MISMATCH,
            f"capability {capability!r} does not cover this request ("
            + "; ".join(reasons)
            + ")",
        )


def _text(entry: Mapping[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise OperationRegistryError(f"{where}: {key} must be a non-empty string")
    return value


def _moves(
    entry: Mapping[str, Any], schema: Mapping[str, Any], where: str
) -> MovesRule | Literal[False] | None:
    if "moves" not in entry:
        return None
    try:
        return parse_moves(entry["moves"], schema, where)
    except MoneyError as exc:
        raise OperationRegistryError(str(exc)) from exc


def _bill(
    entry: Mapping[str, Any],
    moves: MovesRule | Literal[False] | None,
    schema: Mapping[str, Any],
    where: str,
) -> str | Literal[False] | None:
    if "bill" not in entry:
        return None
    path = entry["bill"]
    if not moves:
        raise OperationRegistryError(
            f"{where}: bill belongs to an operation that moves money"
        )
    if path is False:
        return False
    if not isinstance(path, str) or not path or not all(path.split(".")):
        raise OperationRegistryError(
            f"{where}: bill is false, or names its field as dotted text"
        )
    if moves.to_kind is None:
        raise OperationRegistryError(
            f"{where}: with a bill, moves says to and to_kind, so that the receiver can "
            "be compared with the bill book"
        )
    try:
        has_field(schema, path, where)
    except MoneyError as exc:
        raise OperationRegistryError(str(exc)) from exc
    return path


def _total(
    entry: Mapping[str, Any],
    moves: MovesRule | Literal[False] | None,
    bill: str | Literal[False] | None,
    schema: Mapping[str, Any],
    where: str,
) -> TotalRule | None:
    if "total" not in entry:
        return None
    said = entry["total"]
    example = '{"of": "order", "id": "order_id", "part": "refund_id"}'
    if not isinstance(said, Mapping) or not {"of", "id"} <= set(said) <= {
        "of",
        "id",
        "part",
    }:
        raise OperationRegistryError(f"{where}: total is an object such as {example}")
    if not all(isinstance(text, str) for text in said.values()) or not all(
        path and all(path.split(".")) for key, path in said.items() if key != "of"
    ):
        raise OperationRegistryError(
            f"{where}: total names its fields as dotted text, such as {example}"
        )
    if not KIND.fullmatch(said["of"]):
        raise OperationRegistryError(
            f"{where}: total.of is a short word, such as order, trip or loan"
        )
    if not moves or moves.to_kind is None:
        raise OperationRegistryError(
            f"{where}: with a total, moves says to and to_kind, so that the receiver can "
            "be compared with the book"
        )
    if bill is False or (bill is None) is ("part" not in said):
        raise OperationRegistryError(
            f"{where}: total has a part, the field with this payment's own ID, or the "
            "operation has a bill, which is the part then"
        )
    try:
        for key in ("id", "part"):
            if key in said:
                has_field(schema, said[key], where)
    except MoneyError as exc:
        raise OperationRegistryError(str(exc)) from exc
    return TotalRule(said["of"], said["id"], said.get("part"))


def _statements(
    entry: Mapping[str, Any],
    bill: str | Literal[False] | None,
    total: TotalRule | None,
    where: str,
) -> tuple[str, ...]:
    if "statements" not in entry:
        return ()
    roles = entry["statements"]
    if (
        not isinstance(roles, list)
        or not roles
        or not all(isinstance(role, str) and KIND.fullmatch(role) for role in roles)
        or len(set(roles)) != len(roles)
    ):
        raise OperationRegistryError(
            f'{where}: statements lists the roles, each once, such as ["stores"]'
        )
    if not bill and total is None:
        raise OperationRegistryError(
            f"{where}: statements are about the total or the bill of a payment, and this "
            "operation has neither"
        )
    return tuple(roles)


def _names(
    entry: Mapping[str, Any],
    moves: MovesRule | Literal[False] | None,
    schema: Mapping[str, Any],
    where: str,
) -> dict[str, tuple[str, ...]]:
    """The fields that say whom a request is about, with the receiver of ``moves``."""
    named: dict[str, tuple[str, ...]] = {}
    if moves and moves.to_kind is not None:
        named[moves.to_kind] = moves.to
    if "names" not in entry:
        return named
    said = entry["names"]
    if not isinstance(said, Mapping) or not said:
        raise OperationRegistryError(
            f"{where}: names is an object of a kind and its fields, such as "
            '{"bank account": ["account_number"]}'
        )
    for kind, fields in said.items():
        if not kind.strip() or kind == AGENT_KIND or kind in named:
            raise OperationRegistryError(
                f"{where}: names: {kind!r} is empty, taken, or said by moves.to_kind"
            )
        if (
            not isinstance(fields, list)
            or not fields
            or not all(isinstance(f, str) and f and all(f.split(".")) for f in fields)
        ):
            raise OperationRegistryError(
                f"{where}: names.{kind} lists its fields as dotted text"
            )
        named[kind] = tuple(fields)
    try:
        every_field_named(schema, f"{where}: parameters_schema")
        for path in (f for fields in named.values() for f in fields):
            has_field(schema, path, where)
    except MoneyError as exc:
        raise OperationRegistryError(str(exc)) from exc
    return named


def _path(
    entry: Mapping[str, Any],
    operation: str,
    moves: MovesRule | Literal[False] | None,
    where: str,
) -> OperationPath | None:
    if not parts_of(operation) and not {"where", "resource"} & set(entry):
        return None
    if moves:
        raise OperationRegistryError(
            f"{where}: an operation that moves money has one address, and no part of it "
            "varies"
        )
    if {"resources", "resource_prefix"} & set(entry):
        raise OperationRegistryError(
            f'{where}: with "where", the name of each thing comes from "resource"'
        )
    try:
        return parse_operation_path(
            operation, entry.get("where", {}), entry.get("resource"), where
        )
    except OperationPathError as exc:
        raise OperationRegistryError(str(exc)) from exc


def _rule(entry: Any, where: str) -> OperationRule:
    if not isinstance(entry, Mapping):
        raise OperationRegistryError(f"{where}: must be an object")
    unknown = set(entry) - set(_REQUIRED) - set(_OPTIONAL)
    if unknown:
        raise OperationRegistryError(f"{where}: unknown fields {sorted(unknown)}")
    fields = {key: _text(entry, key, where) for key in _REQUIRED}
    if not OPERATION.fullmatch(fields["operation"]):
        raise OperationRegistryError(f"{where}: operation must be 'METHOD /path'")
    if "parameters_schema" not in entry:
        raise OperationRegistryError(
            f'{where}: parameters_schema is required ({{"type": "object"}} accepts any)'
        )
    schema = entry["parameters_schema"]
    if not isinstance(schema, Mapping):
        raise OperationRegistryError(f"{where}: parameters_schema must be an object")
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise OperationRegistryError(
            f"{where}: parameters_schema: {exc.message}"
        ) from exc
    if "resource_prefix" in entry and "resources" in entry:
        raise OperationRegistryError(
            f"{where}: give resource_prefix or resources, not both"
        )
    resources = entry.get("resources")
    if resources is not None and (
        not isinstance(resources, list)
        or not resources
        or not all(isinstance(r, str) and r for r in resources)
    ):
        raise OperationRegistryError(
            f"{where}: resources must be a non-empty list of strings"
        )
    optional = {
        key: _text(entry, key, where)
        for key in (
            "action",
            "credential_audience",
            "wire_content_type",
            "resource_prefix",
        )
        if key in entry
    }
    moves = _moves(entry, schema, where)
    bill = _bill(entry, moves, schema, where)
    total = _total(entry, moves, bill, schema, where)
    return OperationRule(
        operation_id=fields["operation_id"],
        capability=fields["capability"],
        action=optional.get("action", fields["capability"]),
        transport=fields["transport"],
        destination=fields["destination"],
        credential_audience=optional.get("credential_audience", fields["destination"]),
        operation=fields["operation"],
        wire_content_type=optional.get("wire_content_type"),
        resource_prefix=optional.get("resource_prefix"),
        resources=frozenset(resources) if resources is not None else None,
        validator=Draft202012Validator(dict(schema)),
        moves=moves,
        bill=bill,
        total=total,
        statements=_statements(entry, bill, total, where),
        names=_names(entry, moves, schema, where),
        text=takes_text(schema),
        path=_path(entry, fields["operation"], moves, where),
    )


def parse_operation_registry(document: Any) -> OperationRegistry:
    if not isinstance(document, Mapping) or document.get("spec") != OPERATIONS_SPEC:
        raise OperationRegistryError(f"spec must be {OPERATIONS_SPEC!r}")
    if set(document) - {"spec", "operations"}:
        raise OperationRegistryError(
            "only spec and operations are allowed at the top level"
        )
    entries = document.get("operations")
    if not isinstance(entries, list):
        raise OperationRegistryError("operations must be a list")
    rules = [_rule(entry, f"operations[{i}]") for i, entry in enumerate(entries)]
    ids = [r.operation_id for r in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise OperationRegistryError(f"duplicate operation_id {duplicates}")
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    digest = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return OperationRegistry(rules, digest)


def load_operation_registry(path: str | Path) -> OperationRegistry:
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OperationRegistryError(f"cannot read {path}: {exc}") from exc
    return parse_operation_registry(document)
