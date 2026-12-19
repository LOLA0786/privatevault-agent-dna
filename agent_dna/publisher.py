"""
Publish checkpoints on a schedule to witnesses and to storage the log's
operator cannot rewrite (ADR 0054).

Every record written after the newest checkpoint someone else holds has
only its Ed25519 envelope behind it: that is the window a future forger
can rewrite. The publisher shrinks it to the publishing interval:

    1. fetch a pv-checkpoint/2 from the log (GET /v1/audit/checkpoint?version=2)
       and check it is signed by the log's pinned keys;
    2. for each witness, fetch the consistency proof from the size that
       witness last saw and ask it to countersign;
    3. write {"checkpoint", "cosignatures"} as a new, never-overwritten
       object to every sink: a local directory (create-only files) or an S3
       bucket with Object Lock (a retention date plus a conditional write
       that refuses an existing key).

It writes the bundle even when too few witnesses answered -- a checkpoint
held outside the operator's reach shrinks the window on its own -- and
reports the shortfall as a failure.

    python -m agent_dna.publisher --log-url https://pv.internal \\
        --api-key-env PV_PUBLISHER_API_KEY --trusted-key <ed25519 hex> \\
        --trusted-pq-key-id <ml-dsa key id> \\
        --witness acme-audit=https://witness.acme.example=<ed25519 hex>:<pq key id> \\
        --min-witnesses 1 --sink dir:/var/lib/pv-checkpoints \\
        --sink s3://acme-pv-checkpoints/prod?retain_days=2555 --every 300

With ``PV_CHECKPOINT_EVERY=1`` on the log (ADR 0056), run it with
``--latest --every 1``: step 1 fetches the newest scheduled checkpoint
(GET /v1/audit/checkpoint/latest) instead of asking the log to sign one, and
a checkpoint already published is skipped. The window is then about a second.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from .checkpoint import signature_problem
from .pq_signing import parse_trusted_pq_key_ids
from .witness import cosignature_problem

# (method, url, headers, json body or None) -> (status, parsed json)
Http = Callable[[str, str, dict[str, str], Any], tuple[int, Any]]


class PublishError(RuntimeError):
    """The checkpoint could not be published as configured."""


def urllib_http(
    method: str, url: str, headers: dict[str, str], body: Any
) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    for name, value in {**headers, "Content-Type": "application/json"}.items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"null")
        except ValueError:
            return exc.code, None


class Sink(Protocol):
    def put(self, name: str, data: bytes) -> str: ...


class DirectorySink:
    """Create-only files: an existing name is never overwritten."""

    def __init__(self, path: str | Path) -> None:
        self.root = Path(path)

    def put(self, name: str, data: bytes) -> str:
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            if target.read_bytes() == data:
                return str(target)  # published before: same bytes
            raise PublishError(f"{target} exists with different contents") from None
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return str(target)


class S3ObjectLockSink:
    """An S3 bucket with Object Lock: each bundle is written once, with a
    retention date, by a conditional write that refuses an existing key."""

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        retain_days: int = 2555,
        mode: str = "COMPLIANCE",
        client: Any = None,
    ) -> None:
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("Object Lock mode is COMPLIANCE or GOVERNANCE")
        if retain_days < 1:
            raise ValueError("retain_days must be at least 1")
        if client is None:
            import boto3

            client = boto3.client("s3")
        self.client, self.bucket = client, bucket
        self.prefix = prefix.strip("/")
        self.retain_days, self.mode = retain_days, mode

    def put(self, name: str, data: bytes) -> str:
        key = f"{self.prefix}/{name}" if self.prefix else name
        until = datetime.now(UTC) + timedelta(days=self.retain_days)
        try:
            self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=data,
                ContentType="application/json",
                ObjectLockMode=self.mode,
                ObjectLockRetainUntilDate=until,
                IfNoneMatch="*",
                ChecksumAlgorithm="SHA256",
            )
        except Exception as exc:  # noqa: BLE001 - the SDK raises many types
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code != "PreconditionFailed":
                raise PublishError(
                    f"S3 put_object failed: {code or type(exc).__name__}"
                ) from exc
            held = self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()
            if hashlib.sha256(held).digest() != hashlib.sha256(data).digest():
                raise PublishError(
                    f"s3://{self.bucket}/{key} exists with different contents"
                ) from exc
        return f"s3://{self.bucket}/{key}"


def sink_from_spec(spec: str) -> Sink:
    """``dir:/path`` or ``s3://bucket/prefix?retain_days=N&mode=COMPLIANCE``."""
    if spec.startswith("dir:"):
        return DirectorySink(spec[len("dir:") :])
    if spec.startswith("s3://"):
        url = urllib.parse.urlsplit(spec)
        query = urllib.parse.parse_qs(url.query)
        return S3ObjectLockSink(
            url.netloc,
            url.path,
            int(query.get("retain_days", ["2555"])[0]),
            query.get("mode", ["COMPLIANCE"])[0],
        )
    raise ValueError(f"unknown sink {spec!r}: use dir:/path or s3://bucket/prefix")


@dataclass(frozen=True)
class WitnessTarget:
    name: str
    url: str
    ed25519_key: str
    pq_key_ids: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def parse(cls, spec: str) -> WitnessTarget:
        """``name=https://url=<ed25519 hex>[:<pq key id>]``."""
        name, rest = spec.split("=", 1)
        url, keys = rest.rsplit("=", 1)
        ed25519, _, pq = keys.partition(":")
        return cls(
            name, url.rstrip("/"), ed25519.lower(), parse_trusted_pq_key_ids(pq or ())
        )


@dataclass
class Publisher:
    log_url: str
    api_key: str
    trusted_keys: frozenset[str]
    trusted_pq_key_ids: frozenset[str]
    witnesses: list[WitnessTarget]
    sinks: list[Sink]
    min_witnesses: int = 0
    http: Http = urllib_http
    # ADR 0056: publish the log's newest scheduled checkpoint
    # (PV_CHECKPOINT_EVERY) instead of asking it to sign one per run.
    latest: bool = False
    _published: str | None = field(default=None, init=False, repr=False)

    def _log(self, path: str) -> Any:
        status, body = self.http(
            "GET", self.log_url.rstrip("/") + path, {"X-API-Key": self.api_key}, None
        )
        if status != 200:
            detail = body.get("detail") if isinstance(body, dict) else None
            raise PublishError(
                f"log answered {status} for {path}" + (f": {detail}" if detail else "")
            )
        return body

    def _cosign(
        self, target: WitnessTarget, checkpoint: dict[str, Any]
    ) -> dict[str, Any]:
        origin = urllib.parse.quote(str(checkpoint["origin"]), safe="")
        status, head = self.http(
            "GET", f"{target.url}/v1/witness/head/{origin}", {}, None
        )
        if status != 200:
            raise PublishError(f"witness {target.name} answered {status} for its head")
        held, size = int(head.get("tree_size", 0)), checkpoint["record_count"]
        proof: list[str] = []
        if 0 < held < size:
            proof = self._log(
                f"/v1/audit/proof/consistency?first={held}&second={size}"
            )["proof"]
        status, cosignature = self.http(
            "POST",
            f"{target.url}/v1/witness/add-checkpoint",
            {},
            {"checkpoint": checkpoint, "consistency_proof": proof},
        )
        if status != 200:
            detail = (
                cosignature.get("detail") if isinstance(cosignature, dict) else None
            )
            raise PublishError(f"witness {target.name} refused: {detail or status}")
        problem = cosignature_problem(
            cosignature, checkpoint, {target.ed25519_key}, target.pq_key_ids
        )
        if problem is not None:
            raise PublishError(f"witness {target.name}'s cosignature {problem}")
        return cosignature

    def publish_once(self) -> dict[str, Any]:
        path = (
            "/v1/audit/checkpoint/latest"
            if self.latest
            else "/v1/audit/checkpoint?version=2"
        )
        checkpoint = self._log(path)
        problem = signature_problem(
            checkpoint, self.trusted_keys, self.trusted_pq_key_ids
        )
        if problem is not None:
            raise PublishError(f"the log's checkpoint {problem}; not publishing it")
        if self.latest and checkpoint["checkpoint_hash"] == self._published:
            return {
                "tree_size": checkpoint["record_count"],
                "checkpoint_hash": checkpoint["checkpoint_hash"],
                "unchanged": True,
            }
        cosignatures, errors = [], []
        for target in self.witnesses:
            try:
                cosignatures.append(self._cosign(target, checkpoint))
            except PublishError as exc:
                errors.append(str(exc))
        bundle = {"checkpoint": checkpoint, "cosignatures": cosignatures}
        data = (json.dumps(bundle, sort_keys=True, indent=2) + "\n").encode()
        name = (
            f"{checkpoint['origin']}/{checkpoint['record_count']:012d}-"
            f"{checkpoint['checkpoint_hash'][:16]}.json"
        )
        locations = [sink.put(name, data) for sink in self.sinks]
        report = {
            "tree_size": checkpoint["record_count"],
            "checkpoint_hash": checkpoint["checkpoint_hash"],
            "witnessed_by": [c["witness"] for c in cosignatures],
            "written_to": locations,
            "errors": errors,
        }
        self._published = checkpoint["checkpoint_hash"]
        if len(cosignatures) < self.min_witnesses:
            raise PublishError(
                f"{len(cosignatures)} of {self.min_witnesses} required witnesses "
                f"countersigned (bundle written anyway): {'; '.join(errors)}"
            )
        return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Publish witnessed checkpoints (ADR 0054)."
    )
    parser.add_argument("--log-url", required=True)
    parser.add_argument(
        "--api-key-env",
        default="PV_PUBLISHER_API_KEY",
        help="environment variable holding an audit API key",
    )
    parser.add_argument("--trusted-key", action="append", required=True)
    parser.add_argument("--trusted-pq-key-id", action="append", default=[])
    parser.add_argument(
        "--witness",
        action="append",
        default=[],
        help="name=url=<ed25519 hex>[:<pq key id>]",
    )
    parser.add_argument("--min-witnesses", type=int, default=0)
    parser.add_argument(
        "--sink",
        action="append",
        required=True,
        help="dir:/path or s3://bucket/prefix?retain_days=N",
    )
    parser.add_argument("--every", type=float, default=0, help="seconds; 0 runs once")
    parser.add_argument(
        "--latest",
        action="store_true",
        help=(
            "publish the log's newest scheduled checkpoint (PV_CHECKPOINT_EVERY on "
            "the log, ADR 0056), each one once, instead of one signed per run"
        ),
    )
    args = parser.parse_args(argv)
    publisher = Publisher(
        log_url=args.log_url,
        api_key=os.getenv(args.api_key_env, ""),
        trusted_keys=frozenset(k.lower() for k in args.trusted_key),
        trusted_pq_key_ids=parse_trusted_pq_key_ids(args.trusted_pq_key_id),
        witnesses=[WitnessTarget.parse(spec) for spec in args.witness],
        sinks=[sink_from_spec(spec) for spec in args.sink],
        min_witnesses=args.min_witnesses,
        latest=args.latest,
    )
    while True:
        try:
            print(json.dumps(publisher.publish_once()), flush=True)
            status = 0
        except PublishError as exc:
            print(f"PUBLISH FAILED: {exc}", file=sys.stderr, flush=True)
            status = 1
        if not args.every:
            return status
        time.sleep(args.every)


if __name__ == "__main__":
    sys.exit(main())
