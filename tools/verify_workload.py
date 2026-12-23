"""Offline signature, continuity and quota verifier. Only PyNaCl and Python required."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from nacl.signing import VerifyKey


def check(valid, reason):
    if not valid:
        raise ValueError(reason)


def reject(_):
    raise ValueError("invalid number")


def keys(pairs):
    result = dict(pairs)
    check(
        len(result) == len(pairs) and all(k.isascii() for k in result),
        "ambiguous fields",
    )
    return result


def read(path):
    return json.loads(
        path.read_bytes(),
        object_pairs_hook=keys,
        parse_float=reject,
        parse_constant=reject,
    )


def wire(doc):
    return json.dumps(
        doc, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def sha(doc):
    return hashlib.sha256(wire(doc)).hexdigest()


def signed(doc, key):
    raw = doc["signature"]
    check(raw.startswith("ed25519:"), "algorithm")
    VerifyKey(base64.b64decode(key, validate=True)).verify(
        wire({k: v for k, v in doc.items() if k != "signature"}),
        base64.b64decode(raw[8:], validate=True),
    )


def verify_anchor(anchor, head, policy):
    signed(anchor, policy["witness"])
    check(
        anchor["spec"] == "pv-workload-anchor/1"
        and anchor["domain"] == sha(policy)
        and wire(anchor["head"]) == wire(head),
        "anchor",
    )


def check_request(event, policy, seen):
    req = event["request"]
    t = req["ticket"]
    check(
        t["spec"] == "pv-workload-ticket/1" and t["domain"] == sha(policy),
        "wrong realm",
    )
    signed(t | {"signature": req["approval"]}, policy["issuer"])
    signed(t | {"signature": req["presentation"]}, policy["agents"][t["actor"]])
    check(t["nonce"] not in seen, "nonce reused")
    seen.add(t["nonce"])
    check(
        t["issued"]
        <= event["at"]
        < t["expires"]
        <= t["issued"] + policy["max_lease_ms"],
        "invalid time",
    )
    a = t["action"]
    if a["kind"] == "revoke":
        check(
            event["kind"] == "revoked"
            and a["job"] in event["jobs"]
            and t["actor"] == policy["root"],
            "revoke",
        )
    else:
        check(event["ref"] == t["nonce"], "request binding")
    if a["kind"] in ("launch", "infer", "compute"):
        ms = t["expires"] - t["issued"] if a["kind"] == "launch" else 0
        want = {
            "compute_ms": ms,
            "gpu_ms": ms if a.get("device") == "cuda" else 0,
            "inferences": int(a["kind"] == "infer"),
        }
        check(
            event["kind"] == "admitted" and wire(want) == wire(event["charge"]),
            "charge",
        )
        return want
    if a["kind"] != "revoke":
        check(a["kind"] == event["kind"], "action")
    return {}


class Review:
    """Reconstruct live jobs, delegation and charges directly from signed events."""

    def __init__(self, policy):
        self.policy = policy
        self.jobs = {}
        self.live = set()
        self.running = set()
        self.pending = {}
        self.usage = {}
        self.datasets = {}

    def lineage(self, job):
        while job is not None:
            yield job
            job = self.jobs[job]["action"]["parent"]

    def check_launch(self, a, chain, outer):
        grant = a["grant"]
        people = {self.jobs[j]["action"]["subject"] for j in chain}
        check(
            a["subject"] in self.policy["agents"]
            and a["subject"] not in people | {self.policy["root"]},
            "identity",
        )
        check(len(self.live) < self.policy["max_workers"], "capacity")
        check(0 <= grant["depth"] <= outer["depth"], "depth")
        if chain:
            check(
                "spawn" in outer["rights"] and grant["depth"] < outer["depth"],
                "spawn",
            )
        check(set(grant["rights"]) <= set(outer["rights"]), "rights")
        check(
            a["module"] in grant["modules"]
            and set(grant["modules"]) <= set(outer["modules"]),
            "module",
        )
        check(
            a["device"] == "cpu"
            or (a["device"] == "cuda" and "cuda" in grant["rights"]),
            "device",
        )
        check(
            all(0 <= grant["ceiling"][k] <= v for k, v in outer["ceiling"].items()),
            "ceiling",
        )

    def permit(self, event, amounts):
        t = event["request"]["ticket"]
        a = t["action"]
        kind, nonce = a["kind"], t["nonce"]
        if kind == "revoke":
            family = {j for j in self.jobs if a["job"] in self.lineage(j)}
            check(
                a["job"] in self.jobs and family == set(event["jobs"]), "revoke scope"
            )
            return
        parent = a["parent"] if kind == "launch" else a["job"]
        chain = list(self.lineage(parent))
        outer = self.policy["limit"]
        for j in chain:
            check(
                j in self.running and t["expires"] <= self.jobs[j]["expires"],
                "inactive or expired grant",
            )
        if parent is not None:
            prior = self.jobs[parent]
            outer = prior["action"]["grant"]
            check(
                t["actor"] == prior["action"]["subject"]
                and t["issued"] >= prior["admitted"],
                "wrong parent",
            )
        else:
            check(
                kind == "launch" and t["actor"] == self.policy["root"], "root authority"
            )
        if kind == "launch":
            self.check_launch(a, chain, outer)
            self.live.add(nonce)
            self.jobs[nonce] = t | {"admitted": event["at"]}
            self.usage[nonce] = dict.fromkeys(amounts, 0)
            chain.append(nonce)
        elif kind == "compute":
            check("compute" in outer["rights"], "compute right")
            self.pending[nonce] = (parent, "computed")
        elif kind == "write":
            ds = a["dataset"]
            check("write." + ds in outer["rights"], "dataset")
            check(
                self.datasets.get(ds) == a["previous"]
                and a["content"] != a["previous"],
                "dataset version",
            )
            self.datasets[ds] = a["content"]
        else:
            right = kind + "." + a["model"]
            check(self.policy["weights"][a["model"]] == a["content"], "weight version")
            if kind == "transfer":
                check(a["destination"] in self.policy["recipients"], "destination")
                right += "." + a["destination"]
            check(right in outer["rights"], "model right")
            if kind == "infer":
                self.pending[nonce] = (parent, "inferred")
        self.charge(chain, amounts)

    def charge(self, chain, amounts):
        for j in chain:
            limit = self.jobs[j]["action"]["grant"]["ceiling"]
            for k, v in amounts.items():
                self.usage[j][k] += v
                check(self.usage[j][k] <= limit[k], "subtree budget")

    def transition(self, event):
        kind, ref = event["kind"], event["ref"]
        if kind == "started":
            check(ref in self.live and ref not in self.running, "invalid start")
            self.running.add(ref)
        elif kind in {"computed", "inferred"}:
            job, expected = self.pending.pop(ref)
            check(job in self.running and expected == kind, "invalid result")
        elif kind in {
            "lost",
            "revoked",
            "worker_lost",
            "worker_failed",
            "expired",
            "closed",
        }:
            affected = set(event["jobs"])
            check(affected and affected <= self.jobs.keys(), "unknown job")
            self.running.difference_update(affected)
            self.live.difference_update(affected)
            for j in self.live:
                check(set(self.lineage(j)) <= self.live, "orphan")


def verify(policy, pack, pin, last):
    check(sha(policy) == pin == pack["domain"], "policy")
    check(
        policy["spec"] == "pv-workload-policy/1"
        and pack["spec"] == "pv-workload-log/1",
        "format",
    )
    check(policy["broker"] != policy["witness"], "signer independence")
    history = Review(policy)
    prev = "0" * 64
    at = 0
    seen = set()
    totals = dict(compute_ms=0, gpu_ms=0, inferences=0)
    check(pack["records"], "empty history")
    for seq, r in enumerate(pack["records"], 1):
        head, event = r["head"], r["event"]
        signed(head, policy["broker"])
        check(
            head["spec"] == "pv-workload-head/1"
            and head["domain"] == event["domain"] == pin,
            "head",
        )
        check(
            head["seq"] == event["seq"] == seq
            and head["prev"] == event["previous"] == prev,
            "continuity",
        )
        check(head["event"] == sha(event) and event["at"] >= at, "event")
        verify_anchor(r["anchor"], head, policy)
        at = event["at"]
        prev = head["event"]
        if event["kind"] in ("admitted", "write", "transfer", "read", "revoked"):
            amounts = check_request(event, policy, seen)
            history.permit(event, amounts)
            for k, value in amounts.items():
                totals[k] += value
                check(totals[k] <= policy["limit"]["ceiling"][k], "over budget")
        else:
            check(
                event["kind"]
                in (
                    "started",
                    "inferred",
                    "computed",
                    "denied",
                    "closed",
                    "lost",
                    "expired",
                    "worker_failed",
                    "worker_lost",
                ),
                "unknown event",
            )
        history.transition(event)
        check(wire(event["used"]) == wire(totals), "ledger totals")
    verify_anchor(pack["latest"], pack["records"][-1]["head"], policy)
    check(prev == last, "wrong independent head")
    return dict(verified=True, events=len(pack["records"]), head=prev, charged=totals)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("policy", type=Path)
    p.add_argument("log", type=Path)
    p.add_argument("--policy-sha256", required=True)
    p.add_argument("--head", required=True)
    a = p.parse_args()
    try:
        print(
            json.dumps(
                verify(read(a.policy), read(a.log), a.policy_sha256, a.head),
                sort_keys=True,
            )
        )
    except Exception as e:
        print("REFUSED", type(e).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
