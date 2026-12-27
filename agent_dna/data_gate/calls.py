"""The two calls that the data gate makes: for the record, and to have words held."""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agent_dna.observability.logger import get_logger

from .codes import NO_ANSWER, NO_RECORD
from .rules import DataRules, Kind

HAS_READ_DATA = "HAS_READ_DATA"
MAX_RECORD = 1_048_576
HEARTBEAT_SECONDS = 60
_log = get_logger("pv.data")
# RecursionError: an answer that is nested too deep to read.
FAILED = (OSError, ValueError, RecursionError, http.client.HTTPException)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token is for this address, and so is the question."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _opener(ca_file: Path | None) -> urllib.request.OpenerDirector:
    tls = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls),
        _NoRedirect(),
    )


def _call(
    opener: urllib.request.OpenerDirector,
    request: urllib.request.Request,
    seconds: float,
    wanted: int,
) -> Any:
    end = time.monotonic() + seconds
    read = b""
    with opener.open(request, timeout=seconds) as answer:
        if answer.status != wanted:
            raise ValueError(f"status {answer.status}")
        while part := answer.read1(65_536):
            read += part
            if len(read) > MAX_RECORD or time.monotonic() > end:
                raise ValueError("too long")
    return json.loads(read, object_pairs_hook=_once)


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Two values under one name: nobody can say which one a person would see."""
    if len({name for name, _ in pairs}) != len(pairs):
        raise ValueError("a name is there twice")
    return dict(pairs)


class Records:
    """The database's own address for one record: ``GET .../customers/C-7``."""

    def __init__(self, rules: DataRules) -> None:
        self._openers = {k.name: _opener(k.ca_file) for k in rules.kinds.values()}

    def read(self, kind: Kind, person_id: str, seconds: float) -> dict[str, Any] | str:
        """The record, or why there is none."""
        url = kind.read.replace("{id}", urllib.parse.quote(person_id, safe=""))
        headers = {"Accept": "application/json"}
        try:
            if kind.token_file is not None:  # read each time, so it can be changed
                token = kind.token_file.read_text(encoding="ascii").strip()
                headers["Authorization"] = f"Bearer {token}"
            request = urllib.request.Request(url, headers=headers)
            record = _call(self._openers[kind.name], request, seconds, 200)
        except FAILED as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code in (404, 410):
                return NO_RECORD
            # Not the message: it can hold the address, and with it who was asked about.
            _log.warning("no record of a %s: %s", kind.name, type(exc).__name__)
            return NO_ANSWER
        return record if isinstance(record, dict) else NO_ANSWER


class TextHold:
    """PrivateVault holds the words of an agent that has read personal data.

    The data gate is a guard there (ADR 0078): it reports ``HAS_READ_DATA`` about the
    agent before the agent gets the data. PrivateVault answers with what that report does.
    Unless it holds every text, the data stays here."""

    def __init__(self, url: str, key_file: Path, ca_file: Path | None = None) -> None:
        self._url = url.rstrip("/") + "/v1/guards/findings"
        self._key_file = key_file
        self._opener = _opener(ca_file)
        self._stop = threading.Event()

    def _report(self, agents: Sequence[str], seconds: float) -> dict[str, Any]:
        found = [{"code": HAS_READ_DATA, "about": [agent]} for agent in agents]
        request = urllib.request.Request(
            self._url,
            data=json.dumps({"findings": found}).encode(),
            headers={
                "X-API-Key": self._key_file.read_text(encoding="ascii").strip(),
                "Content-Type": "application/json",
            },
        )
        said = _call(self._opener, request, seconds, 202)
        return said if isinstance(said, dict) else {}

    def problem(self, agents: Sequence[str] = (), seconds: float = 5.0) -> str | None:
        """Report about these agents, or that the gate is there. Why their words are not
        held, or None when they are."""
        try:
            said = self._report(agents, seconds)
        except FAILED as exc:
            return f"PrivateVault took no report: {type(exc).__name__}: {exc}"
        return not_held(said)

    def start(self) -> None:
        """Say in between that the gate is there, or PrivateVault holds everybody."""

        def run() -> None:
            while not self._stop.wait(HEARTBEAT_SECONDS):
                if problem := self.problem():
                    _log.warning("%s", problem)

        threading.Thread(target=run, name="pv-data-heartbeat", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()


def not_held(said: Mapping[str, Any]) -> str | None:
    """From what PrivateVault says about this guard: why it does not hold words."""
    codes = said.get("codes")
    code = codes.get(HAS_READ_DATA) if isinstance(codes, dict) else None
    if said.get("mode") != "enforce":
        return 'in PV_GUARDS_FILE this guard needs "mode": "enforce"'
    if said.get("covers") not in ("text", "*"):
        return 'in PV_GUARDS_FILE this guard needs "covers": "text"'
    if not isinstance(code, dict) or code.get("about") != "agent":
        return f'in PV_GUARDS_FILE this guard needs {HAS_READ_DATA} about "agent"'
    return None
