#!/usr/bin/env python3
"""Independent verifier for the workload gate's evidence (ADR 0073).

Does not import ``agent_dna``. Reads the receiver receipts and the workload
records, each as a SQLite file or as JSON lines, and the receiver operator's
published public key from the command line. Needs PyNaCl for signatures.

It checks that

- both chains are complete from their first entry, linked and signed;
- every start, extension and end names a receipt that admitted that permit;
- every admitted launch has one end, or is listed as still open;
- no workload was still there after its last permit expired, beyond the
  tolerance (the gate looks every few seconds). When the gate looked too late to
  see that, and the cluster itself says the work ended in time, it says so;
- an end that no node confirmed is named as such.

It lists the times in which enforcement was off, as the gate saw them. It cannot
list those in which the gate itself was down.

Work that ran with no permit and was stopped, and network policies that the gate
put back, are counted and are not failures of the evidence. The end of a chain can
be cut off without a trace: compare the last sequence and digest printed here with
a copy that somebody else kept.

Usage:
  verify_workload_records.py --receipts receipts.db --records workloads.db \\
      --receiver-id cluster.lab.example --receiver-key gate-01=BASE64PUBKEY

Exit 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_receiver_receipts import GENESIS, canonical, digest  # noqa: E402
from verify_receiver_receipts import verify as verify_receipts  # noqa: E402

SPEC = "pv-workload-record/0.1-experimental"
FIELDS = {
    "spec",
    "canonicalization",
    "receiver_id",
    "sequence",
    "previous_record_digest",
    "recorded_at",
    "event",
    "reason",
    "namespace",
    "name",
    "job_uid",
    "execution_authorization_id",
    "action_digest",
    "admission_receipt_digest",
    "permit_expires_at",
    "stop_asked_at",
    "cluster_ended_at",
    "record_key_id",
    "signature",
}
NOT_A_WORKLOAD = {
    "STRAY_STOPPED",
    "NETWORK_RESTORED",
    "ENFORCEMENT_OFF",
    "ENFORCEMENT_ON",
}
LAUNCH = re.compile(r"/apis/batch/v1/namespaces/[^/]+/jobs")
EXTEND = re.compile(r"/apis/batch/v1/namespaces/[^/]+/jobs/[^/]+")


def load(path: str, table: str, column: str) -> list[dict]:
    with open(path, "rb") as fh:
        is_db = fh.read(16) == b"SQLite format 3\0"
    if not is_db:
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = conn.execute(f"SELECT {column} FROM {table} ORDER BY sequence")  # noqa: S608
        return [json.loads(row[0]) for row in rows]
    finally:
        conn.close()


def _signature_problem(record: dict, keys: dict[str, str]) -> str | None:
    import base64

    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey

    public = keys.get(record["record_key_id"])
    if public is None:
        return "record_key_id is not a published receiver key"
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    try:
        kind, _, value = str(record["signature"]).partition(":")
        if kind != "ed25519":
            return "malformed signature"
        VerifyKey(base64.b64decode(public, validate=True)).verify(
            canonical(unsigned), base64.b64decode(value, validate=True)
        )
    except (BadSignatureError, ValueError):
        return "signature invalid"
    return None


def verify_chain(records: list[dict], receiver_id: str, keys: dict) -> list[str]:
    failures: list[str] = []
    previous, expected = GENESIS, 1
    for index, record in enumerate(records):
        where = f"record[{index}]"
        if set(record) != FIELDS or record["spec"] != SPEC:
            return [*failures, f"{where}: shape or spec invalid"]
        if record["receiver_id"] != receiver_id:
            failures.append(f"{where}: receiver_id differs")
        if record["sequence"] != expected:
            failures.append(f"{where}: sequence {record['sequence']} != {expected}")
        if record["previous_record_digest"] != previous:
            failures.append(f"{where}: previous_record_digest does not link")
        problem = _signature_problem(record, keys)
        if problem:
            failures.append(f"{where}: {problem}")
        previous, expected = digest(record), int(record["sequence"]) + 1
    return failures


def gaps(records: list[dict]) -> list[str]:
    """When the cluster did not ask the gate, or the gate could not tell."""
    lines, since = [], {}
    for record in records:
        key = (record["reason"], record["namespace"])
        if record["event"] == "ENFORCEMENT_OFF":
            since[key] = record["recorded_at"]
        elif record["event"] == "ENFORCEMENT_ON" and key in since:
            began, ended = since.pop(key), record["recorded_at"]
            lasted = _seconds_after(began, ended)
            lines.append(f"{' '.join(filter(None, key))}: {began}, for {lasted:.0f}s")
    for key, began in since.items():
        lines.append(f"{' '.join(filter(None, key))}: {began}, STILL OFF")
    return lines


def _seconds_after(expires: str, moment: str) -> float:
    after = datetime.fromisoformat(moment) - datetime.fromisoformat(expires)
    return after.total_seconds()


def compare(  # noqa: C901 - one pass over the records, then the launches
    receipts: list[dict], records: list[dict], tolerance: float
) -> tuple[list[str], list[dict]]:
    """What the two chains say about each other: (failures, workloads)."""
    failures: list[str] = []
    admitted = {digest(r): r for r in receipts if r["outcome"] == "ADMITTED"}
    workloads: dict[str, dict] = {}
    for key, receipt in admitted.items():
        if receipt["method"] == "POST" and LAUNCH.fullmatch(receipt["path"]):
            workloads[key] = {
                "permit": receipt["execution_authorization_id"],
                "launched_at": receipt["received_at"],
                "name": None,
                "extensions": 0,
                "end": None,
                "expires": None,
            }
    by_uid: dict[str, dict] = {}
    for record in records:
        where = f"record {record['sequence']} ({record['event']})"
        if record["event"] in NOT_A_WORKLOAD:
            continue
        receipt = admitted.get(record["admission_receipt_digest"])
        if (
            receipt is None
            or receipt["execution_authorization_id"]
            != record["execution_authorization_id"]
            or receipt["action_digest"] != record["action_digest"]
        ):
            failures.append(f"{where}: no receipt admitted this permit")
            continue
        if record["event"] == "EXTENDED":
            workload = by_uid.get(record["job_uid"])
            if workload is None or not EXTEND.fullmatch(receipt["path"]):
                failures.append(f"{where}: extends no known workload")
                continue
            workload["extensions"] += 1
            workload["expires"] = record["permit_expires_at"]
            continue
        workload = workloads.get(record["admission_receipt_digest"])
        if workload is None:
            failures.append(f"{where}: the receipt is not for a launch")
            continue
        by_uid[record["job_uid"]] = workload
        workload["name"] = f"{record['namespace']}/{record['name']}"
        workload["expires"] = workload["expires"] or record["permit_expires_at"]
        if record["event"] == "NODE_SILENT":
            workload["note"] = "no node confirmed the end"
        if record["event"] != "STOPPED":
            continue
        if workload["end"] is not None:
            failures.append(f"{where}: this workload already ended")
        workload["end"] = record["reason"]
        workload["ended_at"] = record["recorded_at"]
        late = _seconds_after(workload["expires"], record["recorded_at"])
        if late <= tolerance or record["reason"] == "NOT_SEEN":
            continue
        said = record["cluster_ended_at"]
        if said and _seconds_after(workload["expires"], said) <= tolerance:
            word = f"in time by the cluster's word, seen {late:.0f}s later"
            workload["note"] = workload.get("note") or word
            continue
        failures.append(f"{where}: still there {late:.1f}s after its permit expired")
    return failures, list(workloads.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--receipts", required=True)
    parser.add_argument("--records", required=True)
    parser.add_argument("--receiver-id", required=True)
    parser.add_argument("--receiver-key", action="append", required=True)
    parser.add_argument("--tolerance", type=float, default=10.0, help="seconds")
    parser.add_argument("--none-open", action="store_true", help="fail on open ones")
    args = parser.parse_args(argv)
    keys = dict(pair.split("=", 1) for pair in args.receiver_key)
    receipts = load(args.receipts, "receiver_receipts", "receipt_json")
    records = load(args.records, "workload_records", "record")

    failures = verify_receipts(receipts, receiver_id=args.receiver_id, keys=keys)
    failures += verify_chain(records, args.receiver_id, keys)
    workloads: list[dict] = []
    if not failures:
        failures, workloads = compare(receipts, records, args.tolerance)
    for one in workloads:
        end = one["end"] or "STILL OPEN"
        extra = f", {one['extensions']} extensions" if one["extensions"] else ""
        extra += f" ({one['note']})" if one.get("note") else ""
        print(f"  {one['name'] or one['permit']}: {end}{extra}")
        if args.none_open and one["end"] is None:
            failures.append(f"{one['permit']} has no end")
    for line in gaps(records):
        print(f"  enforcement off, {line}")
    strays = sum(r["event"] == "STRAY_STOPPED" for r in records)
    restored = sum(r["event"] == "NETWORK_RESTORED" for r in records)
    refused = sum(r["outcome"] == "REFUSED" for r in receipts)
    print(
        f"{len(receipts)} receipts ({refused} refused), {len(records)} records, "
        f"{len(workloads)} launches, {strays} stopped with no permit, "
        f"{restored} network changes put back"
    )
    for label, chain in (("receipt", receipts), ("record", records)):
        if chain and not failures:
            print(f"last {label}: {chain[-1]['sequence']} {digest(chain[-1])}")
    for failure in failures:
        print(f"FAIL {failure}")
    print("FAILED" if failures else "OK")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
