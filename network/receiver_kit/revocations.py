"""Keep the gate's revocation list fresh, and fail closed when it cannot.

The gate holds a ``RevocationListCache`` (``config.build_gate``). It refuses
every permit with 503 ``RECEIVER_REVOCATION_LIST_STALE`` until a signed list
from the PrivateVault API is installed, and again once that list passes its
``next_update``. This module fetches ``GET /v1/revocations`` every
``PV_REVOCATION_REFRESH_SECONDS``; a failed fetch changes nothing, so an
unreachable API ends in refusals, never in admitting a revoked permit.

The list is verified against the gate's pinned trust bundle before it is
installed, and an older list never replaces a newer one. The API key is read
from its file on every fetch (so it can be rotated) and never logged.

With guests (ADR 0087) each company's list comes from a server of that company, which may be
in the wrong hands. Such a server can stop its own company here, and nothing else. The gate
does not wait for it to start. An answer is read up to ``MAX_LIST_BYTES``, and a redirect,
which could send the gate's request to another system inside the house, is not followed.
"""

from __future__ import annotations

import json
import ssl
import sys
import threading
import urllib.request
from pathlib import Path
from typing import Any

from agent_dna.revocation_list import RevocationListCache, RevocationListError

FETCH_TIMEOUT_SECONDS = 5.0
MAX_LIST_BYTES = 2 * 1024 * 1024  # 40,000 stopped permits


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any) -> None:
        return None


class RevocationRefresher:
    def __init__(
        self,
        cache: RevocationListCache,
        *,
        url: str,
        api_key_file: Path,
        ca_file: Path | None = None,
        interval_seconds: int = 10,
        refused: str = "all permits",
    ) -> None:
        self.cache = cache
        self.refused = refused
        self.url = url
        self.api_key_file = api_key_file
        self.ca_file = ca_file
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_error: str | None = None

    def _opener(self) -> urllib.request.OpenerDirector:
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if self.url.lower().startswith("https://"):
            context = ssl.create_default_context(
                cafile=str(self.ca_file) if self.ca_file is not None else None
            )
            handlers.append(urllib.request.HTTPSHandler(context=context))
        return urllib.request.build_opener(*handlers)

    def refresh_once(self) -> bool:
        """Fetch, verify and install one list. False (and nothing changed)
        on any failure."""
        try:
            api_key = self.api_key_file.read_text(encoding="utf-8").strip()
            # The scheme is checked in config.
            request = urllib.request.Request(self.url, headers={"X-API-Key": api_key})
            with self._opener().open(
                request, timeout=FETCH_TIMEOUT_SECONDS
            ) as response:
                raw = response.read(MAX_LIST_BYTES + 1)
            if len(raw) > MAX_LIST_BYTES:
                raise RevocationListError(f"a list has at most {MAX_LIST_BYTES} bytes")
            self.cache.update(json.loads(raw.decode("utf-8")))
        except Exception as exc:  # whatever it sent, the next fetch has to come
            self.last_error = f"{type(exc).__name__}: {exc}"
            print(
                f"revocation list refresh failed ({self.last_error}); the gate "
                f"refuses {self.refused} once its current list expires",
                file=sys.stderr,
                flush=True,
            )
            return False
        self.last_error = None
        return True

    def _run(self, fetched: bool) -> None:
        if not fetched:
            self.refresh_once()
        while not self._stop.wait(self.interval_seconds):
            self.refresh_once()

    def start(self, *, wait: bool = True) -> None:
        """Fetch now, then keep fetching in a daemon thread. Without ``wait`` the first
        fetch is made there too."""
        if self._thread is not None:
            return
        if wait:
            self.refresh_once()
        self._thread = threading.Thread(
            target=self._run, args=(wait,), name="pv-revocation-refresh", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=FETCH_TIMEOUT_SECONDS + 1)
            self._thread = None


def start_refreshers(gate: Any, settings: Any) -> list[RevocationRefresher]:
    """Start keeping the gate's list fresh, or that of each guest."""
    seconds = settings.revocation_refresh_seconds
    if gate.guests is not None:
        refreshers = [
            RevocationRefresher(
                guest.revocations,
                url=guest.stop_list.url,
                api_key_file=guest.stop_list.api_key_file,
                ca_file=guest.stop_list.ca_file,
                interval_seconds=seconds,
                refused=f"the permits of {guest.company}",
            )
            for guest in gate.guests.companies.values()
            if guest.stop_list is not None
        ]
        for refresher in refreshers:
            refresher.start(wait=False)
        return refreshers
    if settings.revocation_url is None or gate.revocations is None:
        return []
    refresher = RevocationRefresher(
        gate.revocations,
        url=settings.revocation_url,
        api_key_file=settings.revocation_api_key_file,
        ca_file=settings.revocation_ca_file,
        interval_seconds=seconds,
    )
    refresher.start()
    return [refresher]
