"""``pv verify``: check the decision log of a running ``pv up`` the way an
auditor would.

    pv verify [--url http://127.0.0.1:8000] [--home ~/.privatevault]

1. Fetches what an auditor would be handed into ``~/.privatevault/audit/``:
   the signed export (``GET /v1/audit/export/signed``: the records and a
   manifest of their SHA-256, signed Ed25519 + ML-DSA-65), the envelopes,
   and the newest scheduled checkpoint.
2. Runs the standalone verifier (``tools/verify_records.py``) over them,
   with this machine's keys pinned (``decision-key.pub`` and
   ``decision-pq-key.id``) and with the last checkpoint it verified, kept in
   ``verified-checkpoint.json``: a log that dropped or rewrote a record
   since then fails.
3. On a pass, keeps the newest checkpoint as the one verified.

Each run therefore checks that the log only grew since the one before:
a week of Claude Code sessions becomes a week-long test of the log.

From a clone the verifier is ``tools/verify_records.py``. An installed package
has a copy of that file, and says so: it came with the program it checks, so an
auditor takes their own copy and passes it with ``--verifier PATH``.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

VERIFIED_CHECKPOINT = "verified-checkpoint.json"
AUDIT_DIR = "audit"
# In an installed package only (setup.py): a copy of tools/verify_records.py.
PACKAGED = Path(__file__).resolve().with_name("verify_records.py")


class VerifyError(RuntimeError):
    """The log could not be fetched or checked; the message says why."""


def _opener(url: str) -> urllib.request.OpenerDirector:
    """No proxy for this machine: an HTTP(S)_PROXY in the shell must not
    carry a request for 127.0.0.1 somewhere else."""
    host = urllib.parse.urlsplit(url).hostname or ""
    if host in ("127.0.0.1", "localhost", "::1"):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


def _get(url: str, api_key: str | None, timeout_s: float = 30.0) -> bytes:
    headers = {"X-API-Key": api_key} if api_key else {}
    request = urllib.request.Request(url, headers=headers)
    with _opener(url).open(request, timeout=timeout_s) as response:
        data: bytes = response.read()
        return data


def _latest_checkpoint(url: str, api_key: str | None) -> dict[str, Any] | None:
    try:
        loaded: dict[str, Any] = json.loads(
            _get(url + "/v1/audit/checkpoint/latest", api_key)
        )
        return loaded
    except urllib.error.HTTPError as exc:
        if exc.code == 404:  # no scheduled checkpoint yet
            return None
        raise


def fetch(
    url: str, api_key: str | None, out: Path, *, wait_s: float = 5.0
) -> dict[str, Any]:
    """The auditor's files, and the newest checkpoint once it covers them all
    (or after ``wait_s``: a checkpoint is signed each second)."""
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        io.BytesIO(_get(url + "/v1/audit/export/signed", api_key))
    ) as z:
        for name in ("records.jsonl", "manifest.json"):
            (out / name).write_bytes(z.read(name))
    (out / "envelopes.jsonl").write_bytes(_get(url + "/v1/audit/envelopes", api_key))
    records = sum(
        1 for line in (out / "records.jsonl").read_text().splitlines() if line
    )
    deadline = time.monotonic() + wait_s
    checkpoint = _latest_checkpoint(url, api_key)
    while (checkpoint is None or checkpoint["record_count"] < records) and (
        time.monotonic() < deadline
    ):
        time.sleep(0.25)
        checkpoint = _latest_checkpoint(url, api_key)
    if checkpoint is not None:
        (out / "checkpoint.json").write_text(json.dumps(checkpoint, indent=2) + "\n")
    return {"records": records, "checkpoint": checkpoint, "dir": out}


def find_verifier(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser()
    here = Path(__file__).resolve()
    for path in (here.parents[2] / "tools" / PACKAGED.name, PACKAGED):
        if path.is_file():
            return path
    return None


def verifier_args(
    audit: Path,
    public_key: str,
    pq_key_id: str | None,
    *,
    previous: Path | None,
    has_checkpoint: bool,
) -> list[str]:
    args = [
        str(audit / "records.jsonl"),
        "--envelopes",
        str(audit / "envelopes.jsonl"),
        "--trusted-key",
        public_key,
        "--manifest",
        str(audit / "manifest.json"),
    ]
    if has_checkpoint:
        args += ["--checkpoint", str(audit / "checkpoint.json")]
    if previous is not None:
        args += ["--checkpoint", str(previous)]
    if pq_key_id:  # the manifest is always checked, so the pin always applies
        args += ["--trusted-pq-key-id", pq_key_id]
    return args


def _keep(home: Path, checkpoint: dict[str, Any]) -> None:
    """Write the newest verified checkpoint atomically."""
    target = home / VERIFIED_CHECKPOINT
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(checkpoint, indent=2) + "\n")
    tmp.chmod(0o644)
    os.replace(tmp, target)


def cmd_verify(args: argparse.Namespace) -> int:  # noqa: C901 - one message per outcome
    from agent_dna.quickstart import (
        PUBLIC_KEY_FILE,
        read_pq_signing_key,
        read_signing_key,
    )

    home = args.home.expanduser().resolve()
    url = args.url.rstrip("/")
    signing = read_signing_key(home)
    if signing is None:
        print(f"pv verify: no signing key in {home}; run pv up first", file=sys.stderr)
        return 2
    public_key = signing[1]
    pq = read_pq_signing_key(home)
    pq_key_id = pq[1] if pq else None
    api_key = os.environ.get(args.api_key_env) or None
    try:
        got = fetch(url, api_key, home / AUDIT_DIR, wait_s=args.wait)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"pv verify: cannot fetch the log from {url}: {exc}", file=sys.stderr)
        print("  is pv up running? start it with: pv up", file=sys.stderr)
        return 2
    if got["records"] == 0:
        print("pv verify: the log is empty; use Claude Code with the plugin first")
        return 2
    previous_path = home / VERIFIED_CHECKPOINT
    previous = (
        json.loads(previous_path.read_text()) if previous_path.is_file() else None
    )
    checkpoint = got["checkpoint"]
    args_list = verifier_args(
        got["dir"],
        public_key,
        pq_key_id,
        previous=previous_path if previous is not None else None,
        has_checkpoint=checkpoint is not None,
    )
    verifier = find_verifier(args.verifier)
    print(
        f"pv verify: {got['records']} records from {url}; keys pinned: Ed25519 "
        f"{public_key[:12]}… ({PUBLIC_KEY_FILE})"
        + (f", ML-DSA-65 key {pq_key_id[:12]}…" if pq_key_id else ", no ML-DSA key")
    )
    if checkpoint is not None:
        print(f"  newest checkpoint covers {checkpoint['record_count']} records")
    else:
        print("  no scheduled checkpoint: is PV_CHECKPOINT_EVERY set on the server?")
    if previous is not None:
        print(
            f"  the checkpoint verified last covers {previous.get('record_count')} "
            f"records ({previous_path})"
        )
    if verifier is None or not verifier.is_file():
        print()
        print(
            "The standalone verifier is not here (it ships in the repository, "
            "tools/verify_records.py). With a copy of it:"
        )
        print("  python3 verify_records.py " + " ".join(args_list))
        return 2
    if verifier == PACKAGED:
        print(
            "  checked with the verifier that came with this package; an auditor "
            "uses their own copy"
        )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    done = subprocess.run(
        [sys.executable, "-I", str(verifier), *args_list],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    print()
    print((done.stdout + done.stderr).rstrip())
    print()
    if done.returncode != 0:
        if previous is not None:
            print(
                "A failure against the checkpoint verified last means the log "
                "lost or changed a record since then, or its keys changed. If "
                f"you replaced the keys yourself, remove {previous_path}."
            )
        return 1
    if checkpoint is not None:
        _keep(home, checkpoint)
        grew = (
            f"the log only grew since your last check ({previous.get('record_count')} -> "
            f"{checkpoint['record_count']} records); "
            if previous is not None
            else ""
        )
        print(f"pv verify: PASS; {grew}kept the newest checkpoint as verified.")
    else:
        print("pv verify: PASS, without a checkpoint.")
    print(f"Files for an auditor: {got['dir']}")
    return 0


def add_parser(sub: argparse._SubParsersAction) -> None:
    verify = sub.add_parser(
        "verify",
        help="check a running pv up's decision log as an auditor would",
        description=__doc__.split("\n\n")[0] if __doc__ else None,
    )
    verify.add_argument("--url", default="http://127.0.0.1:8000")
    verify.add_argument(
        "--home",
        type=Path,
        default=Path.home() / ".privatevault",
        help="state folder with the keys (default ~/.privatevault)",
    )
    verify.add_argument("--verifier", help="your own copy of tools/verify_records.py")
    verify.add_argument(
        "--api-key-env",
        default="PV_API_KEY",
        help="environment variable with an audit key, for a server with API keys",
    )
    verify.add_argument(
        "--wait",
        type=float,
        default=5.0,
        help="seconds to wait for a checkpoint covering every record",
    )
    verify.set_defaults(func=cmd_verify)
