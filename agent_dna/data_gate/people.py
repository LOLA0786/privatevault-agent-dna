"""People in the log are keyed numbers: only who has the key can work one out (ADR 0080).

The key is made once and never changed. With another one every person would be somebody
new, and every count would start again: the gate does not start then.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import unicodedata
from pathlib import Path

LEAST_BYTES = 32


class PersonKeyError(ValueError):
    """The key file cannot be used."""


class People:
    def __init__(self, key: bytes) -> None:
        if len(key) < LEAST_BYTES:
            raise PersonKeyError(f"the person key has {LEAST_BYTES} bytes or more")
        self._key = key

    def _number(self, *said: str) -> str:
        material = json.dumps(["pv-data-person/0.1", *said]).encode()
        return hmac.new(self._key, material, hashlib.sha256).hexdigest()[:32]

    @property
    def fingerprint(self) -> str:
        return self._number("the key itself")

    def person(self, kind: str, person_id: str) -> str:
        return self._number("person", kind, person_id)

    def same_as(self, field: str, value: str) -> str | None:
        """For a value that only one person has, such as a PAN, however it is typed."""
        folded = unicodedata.normalize("NFKC", value).casefold()
        plain = "".join(ch for ch in folded if ch.isalnum())
        return self._number("same", field, plain) if plain else None


def make_key(path: Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(secrets.token_hex(LEAST_BYTES) + "\n")


def load_people(path: Path) -> People:
    try:
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise PersonKeyError(f"{path} can be read by others; chmod 600 it")
        return People(bytes.fromhex(path.read_text(encoding="ascii").strip()))
    except PersonKeyError:
        raise
    except (OSError, ValueError) as exc:
        raise PersonKeyError(
            f"cannot read the person key {path}: {type(exc).__name__}. "
            "Make one with: pv data key <file>"
        ) from exc
