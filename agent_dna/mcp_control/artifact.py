"""The exact files an MCP server runs from, as one SHA-256 (ADR 0059).

An approved server is an install folder (an npm package with its
node_modules, a Python environment, a binary and what it ships with) or a
single file. Its fingerprint covers every entry, so a changed, added or
removed file, a changed executable bit or a changed link changes it:

    pv-artifact-tree/1
    D <path>                         a folder (so an empty one counts)
    F <path> <x|-> <sha256>          a regular file: executable?, its bytes
    L <path> <target>                a symbolic link, recorded, not followed

one line per entry, paths relative to the root and JSON-quoted (so spaces,
newlines and any other byte are unambiguous), sorted by their UTF-8 bytes;
the fingerprint is the SHA-256 of those lines, as ``sha256:<hex>``. A single
file is the one line ``F "." <x|-> <sha256>``.

Ownership, times and permissions other than the executable bit are left
out: they differ between machines that hold the same files. Refused rather
than fingerprinted: a link that leads outside the folder (its target's
bytes would not be covered), sockets, pipes and devices, and a folder too
large to check at every launch. A refused artifact never launches.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import stat
from dataclasses import dataclass
from pathlib import Path

HEADER = "pv-artifact-tree/1"
PREFIX = "sha256:"
MAX_FILES = 100_000
MAX_BYTES = 2 * 1024**3
_CHUNK = 1024 * 1024


class ArtifactError(ValueError):
    """The artifact cannot be fingerprinted, so it cannot be approved or run."""


@dataclass(frozen=True)
class ArtifactDigest:
    digest: str  # "sha256:<64 hex>"
    entries: int  # files, folders and links
    bytes: int  # the files' bytes


def _quoted(text: str) -> str:
    return json.dumps(text)


def _file_sha256(path: Path, expected: os.stat_result) -> str:
    """SHA-256 of a regular file's bytes, refusing one replaced since it
    was listed (a link put in its place, or another file)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ArtifactError(f"cannot read {path}: {exc.strerror}") from exc
    with os.fdopen(fd, "rb") as handle:
        now = os.fstat(handle.fileno())
        if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (
            expected.st_dev,
            expected.st_ino,
        ):
            raise ArtifactError(f"{path} changed while it was being checked")
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _executable(mode: int) -> str:
    return "x" if mode & 0o111 else "-"


def _inside(link_dir: str, target: str) -> bool:
    """Does a link at ``link_dir`` with this target stay inside the root?"""
    if not target or posixpath.isabs(target) or os.path.isabs(target):
        return False
    resolved = posixpath.normpath(posixpath.join(link_dir, target))
    return resolved != ".." and not resolved.startswith("../")


def _entry_line(
    root: Path, relative: str, entry: os.DirEntry, info: os.stat_result
) -> str:
    """The line for one entry of a folder, or ArtifactError."""
    path = f"{relative}/{entry.name}" if relative else entry.name
    if stat.S_ISDIR(info.st_mode):
        return f"D {_quoted(path)}"
    if stat.S_ISREG(info.st_mode):
        sha = _file_sha256(Path(entry.path), info)
        return f"F {_quoted(path)} {_executable(info.st_mode)} {sha}"
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(entry.path)
        if not _inside(relative, target):
            raise ArtifactError(
                f"{root}: the link {path} leads outside the artifact ({target}), "
                "so its target would not be checked"
            )
        return f"L {_quoted(path)} {_quoted(target)}"
    raise ArtifactError(f"{root}: {path} is not a file, folder or link")


def _walk(root: Path) -> tuple[list[tuple[bytes, str]], int, int]:
    """Every entry under ``root`` as (sort key, line), with the entry count
    and the files' bytes, refusing a folder too large to check."""
    lines: list[tuple[bytes, str]] = []
    count = total = 0
    pending = [""]
    while pending:
        relative = pending.pop()
        folder = root / relative if relative else root
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as exc:
            raise ArtifactError(f"cannot list {folder}: {exc.strerror}") from exc
        for entry in entries:
            path = f"{relative}/{entry.name}" if relative else entry.name
            info = entry.stat(follow_symlinks=False)
            count += 1
            total += info.st_size if stat.S_ISREG(info.st_mode) else 0
            if count > MAX_FILES:
                raise ArtifactError(
                    f"{root} holds more than {MAX_FILES} entries; too many to check "
                    "at every launch"
                )
            if total > MAX_BYTES:
                raise ArtifactError(
                    f"{root} is larger than {MAX_BYTES // 1024**3} GiB; too large to "
                    "check at every launch"
                )
            lines.append(
                (
                    path.encode("utf-8", "surrogateescape"),
                    _entry_line(root, relative, entry, info),
                )
            )
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
    return lines, count, total


def fingerprint(root: Path | str) -> ArtifactDigest:
    """The fingerprint of a folder or file (see the module docstring)."""
    root = Path(root)
    try:
        top = os.lstat(root)
    except OSError as exc:
        raise ArtifactError(f"cannot read {root}: {exc.strerror}") from exc
    if stat.S_ISLNK(top.st_mode):
        raise ArtifactError(f"{root} is a link; approve the folder or file itself")
    if stat.S_ISREG(top.st_mode):
        sha = _file_sha256(root, top)
        lines = [(b".", f"F {_quoted('.')} {_executable(top.st_mode)} {sha}")]
        count, total = 1, top.st_size
    elif stat.S_ISDIR(top.st_mode):
        lines, count, total = _walk(root)
    else:
        raise ArtifactError(f"{root} is not a file or folder")
    lines.sort(key=lambda line: line[0])
    body = "\n".join([HEADER, *(text for _, text in lines)]) + "\n"
    digest = (
        PREFIX + hashlib.sha256(body.encode("utf-8", "surrogateescape")).hexdigest()
    )
    return ArtifactDigest(digest=digest, entries=count, bytes=total)
