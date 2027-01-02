"""One entry for many things: an operation with a part that varies (ADR 0087).

    "operation": "POST /api/machines/{computer}/isolate",
    "where": {"computer": {"pattern": "[0-9a-f]{40}", "not": ["c4c4..."]}},
    "resource": "machine:{computer}"

A request says twice what it is about: in its address, and by name in ``resource``, which is
what a person signs for. Both are made from this one entry and have to agree. Otherwise a yes
for laptop 7 could go to the address of laptop 8.

A part that varies is an ID: letters, digits and ``. _ ~ @ : -``. Anything else does not match,
a percent sign above all. The system behind it would read ``%2D`` as ``-``, and would act on
something that was never compared here.

``not`` compares letters and digits only, without upper and lower case and without zeros in front
of a number. To many systems ``PAY-01``, ``pay1`` and ``pay-01.`` are one computer.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

OPERATION = re.compile(r"[A-Z]+ /\S*")
MAX_ID = 200
_ID = r"[A-Za-z0-9._~@:-]"
_IDS = re.compile(rf"{_ID}{{1,{MAX_ID}}}")
_PART = re.compile(r"\{([^{}]*)\}")
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")


class OperationPathError(ValueError):
    """The entry does not say clearly what it covers."""


def without_zeros_in_front(name: str) -> str:
    """``PO-0077`` is ``PO-77``."""
    return re.sub(r"(?<![0-9])0+(?=[0-9])", "", name)


def _plain(name: str) -> str:
    """``PAY-01.`` is ``pay1``."""
    return re.sub(r"[^a-z0-9]", "", without_zeros_in_front(name.casefold()))


def parts_of(template: str) -> list[str]:
    """The names in braces, in their order."""
    return _PART.findall(template)


def fill(template: str, values: Mapping[str, str]) -> str:
    return _PART.sub(lambda part: values[part[1]], template)


@dataclass(frozen=True)
class _Allowed:
    """What may stand in one part."""

    pattern: re.Pattern[str]
    but_not: frozenset[str] = frozenset()

    def takes(self, value: str) -> bool:
        return (
            value not in {".", ".."}  # steps in a path, and no IDs
            and self.pattern.fullmatch(value) is not None
            and _plain(value) not in self.but_not
        )


@dataclass(frozen=True)
class OperationPath:
    operation: str
    resource: str
    _address: re.Pattern[str]
    _allowed: Mapping[str, _Allowed]

    def read(self, operation: Any) -> tuple[dict[str, str], str | None]:
        """What stands in each part of this operation, and why the entry does not cover it."""
        found = (
            self._address.fullmatch(operation) if isinstance(operation, str) else None
        )
        if found is None:
            return {}, f"{operation!r} is not {self.operation!r}"
        values = found.groupdict()
        for name, value in values.items():
            if not self._allowed[name].takes(value):
                return values, f"{value!r} may not stand for {{{name}}}"
        return values, None

    def named(self, operation: str) -> str | None:
        """The ``resource`` that belongs to this address. None when it is not covered."""
        values, differs = self.read(operation)
        return fill(self.resource, values) if differs is None else None

    def mismatch(self, operation: Any, resource: Any) -> str | None:
        """Why an order with this address and this name is not covered."""
        values, differs = self.read(operation)
        if differs is not None:
            return differs
        named = fill(self.resource, values)
        if resource != named:
            return f"resource {resource!r} is not {named!r}, whose address this is"
        return None


def _ids(said: Any, where: str) -> list[str]:
    if (
        not isinstance(said, list)
        or not said
        or not all(isinstance(one, str) and _IDS.fullmatch(one) for one in said)
        or len({one.casefold() for one in said}) != len(said)
    ):
        raise OperationPathError(
            f"{where} lists IDs, each once: letters, digits and . _ ~ @ : -"
        )
    return said


def _allowed(said: Any, where: str) -> _Allowed:
    if not isinstance(said, Mapping) or not (
        set(said) == {"one_of"} or {"pattern"} <= set(said) <= {"pattern", "not"}
    ):
        raise OperationPathError(
            f'{where} is {{"pattern": "[0-9a-f]{{40}}"}}, with "not": [...] if some are left '
            'out, or {"one_of": [...]}'
        )
    if "one_of" in said:
        names = _ids(said["one_of"], f"{where}.one_of")
        return _Allowed(re.compile("|".join(re.escape(name) for name in names)))
    if not isinstance(said["pattern"], str) or not said["pattern"]:
        raise OperationPathError(f"{where}.pattern is a regular expression")
    if re.search(r"\)[*+{]", said["pattern"]):
        raise OperationPathError(
            f"{where}.pattern repeats a group. Comparing one ID with that can take hours"
        )
    try:
        pattern = re.compile(said["pattern"])
    except re.error as exc:
        raise OperationPathError(f"{where}.pattern: {exc}") from exc
    but_not = _ids(said["not"], f"{where}.not") if "not" in said else []
    for one in but_not:
        # Left out of nothing: most likely typed wrong, and then it protects nobody.
        if not pattern.fullmatch(one):
            raise OperationPathError(f"{where}.not: {one!r} does not fit the pattern")
    return _Allowed(pattern, frozenset(map(_plain, but_not)))


def _parts(operation: str, where: str) -> list[str]:
    path, _, query = operation.partition("?")
    names = parts_of(path)
    if parts_of(query) or set(_PART.sub("", operation)) & set("{}"):
        raise OperationPathError(
            f"{where}: a part that varies is a {{name}} in the path, before any '?'"
        )
    if not all(_NAME.fullmatch(name) for name in names) or len(set(names)) != len(
        names
    ):
        raise OperationPathError(
            f"{where}: each part that varies has a short name of its own, such as {{order}}"
        )
    if any(len(parts_of(segment)) > 1 for segment in path.split("/")):
        raise OperationPathError(f"{where}: between two slashes only one part can vary")
    return names


def _resource(said: Any, names: list[str], where: str) -> str:
    if not isinstance(said, str) or not said.strip():
        raise OperationPathError(f"{where}: resource names what the order is about")
    if sorted(parts_of(said)) != sorted(names) or set(_PART.sub("", said)) & set("{}"):
        raise OperationPathError(
            f"{where}: resource has each part that varies once, and no other, so that the "
            "name a person signs for says which one it is"
        )
    between = _PART.split(said)[2:-1:2]
    if any(re.fullmatch(rf"{_ID}*", text) for text in between):
        raise OperationPathError(
            f"{where}: between two parts of resource stands something that no ID has, "
            "such as a slash"
        )
    return said


def parse_operation_path(
    operation: str, parts: Any, resource: Any, where: str
) -> OperationPath:
    """``parts`` is the ``where`` of the entry, and ``where`` the place of the entry in its
    file, for the message."""
    names = _parts(operation, where)
    if not isinstance(parts, Mapping) or set(parts) != set(names):
        raise OperationPathError(
            f'{where}: "where" says for each part of {operation!r} what may stand there'
        )
    allowed = {name: _allowed(parts[name], f"{where}.where.{name}") for name in names}
    address = "".join(
        f"(?P<{text}>{_IDS.pattern})" if at % 2 else re.escape(text)
        for at, text in enumerate(_PART.split(operation))
    )
    return OperationPath(
        operation, _resource(resource, names, where), re.compile(address), allowed
    )
