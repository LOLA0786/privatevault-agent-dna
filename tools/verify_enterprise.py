#!/usr/bin/env python3
"""Standalone evidence integrity check using Python and PyNaCl only.

Supply independently obtained pins. Checks the receiver's history and the
signatures behind successful operations. For full policy and budget replay
use the separate agent_dna.enterprise.audit command.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from nacl.signing import VerifyKey


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def pairs(items):
    obj = dict(items)
    check(len(obj) == len(items), "duplicate key")
    check(all(k.isascii() for k in obj), "non-ASCII field name")
    return obj


def reject_number(_):
    raise ValueError("unexpected number")


def load(path):
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=pairs,
        parse_float=reject_number,
        parse_constant=reject_number,
    )


def canonical(value):
    # Wire field names are ASCII. Both Unicode and UTF-16 order agree here.
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def signed(doc, key):
    label, raw = doc["signature"].split(":", 1)
    check(label == "ed25519", "signature algorithm")
    key.verify(
        canonical({k: v for k, v in doc.items() if k != "signature"}),
        base64.b64decode(raw, validate=True),
    )


def tree(hashes):
    if not hashes:
        return hashlib.sha256(b"").digest()
    if len(hashes) == 1:
        return hashlib.sha256(b"\x00" + bytes.fromhex(hashes[0])).digest()
    split = 1 << ((len(hashes) - 1).bit_length() - 1)
    return hashlib.sha256(
        b"\x01" + tree(hashes[:split]) + tree(hashes[split:])
    ).digest()


def checkpoint(raw, origin, key, hashes, expected):
    cp = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_number)
    check(json.dumps(cp, sort_keys=True, allow_nan=False) == raw, "checkpoint encoding")
    check(
        cp["spec"] == "pv-checkpoint/2" and cp["origin"] == origin, "checkpoint origin"
    )
    signature = cp.pop("signature")
    claimed = cp.pop("checkpoint_hash")
    actual = hashlib.sha256(b"pv-checkpoint/2:" + canonical(cp)).hexdigest()
    check(
        signature["algorithm"] == "Ed25519"
        and signature["public_key"] == bytes(key).hex(),
        "checkpoint signer",
    )
    check(actual == claimed == signature["signed_hash"] == expected, "checkpoint pin")
    key.verify(actual.encode(), bytes.fromhex(signature["signature"]))
    check(
        cp["record_count"] == len(hashes) and cp["root_hash"] == tree(hashes).hex(),
        "tree mismatch",
    )
    head = hashlib.sha256(b"pv-log/1").hexdigest()
    for h in hashes:
        head = hashlib.sha256((head + h).encode()).hexdigest()
    check(cp["log_head"] == head, "log head mismatch")


def participant(doc, role, policy, at):
    key = policy["registry"][doc["key_id"]]
    check(
        key["role"] == role and key["status"] in ("ACTIVE", "ROTATING"),
        "key role or status",
    )
    check(
        key["valid_from"] <= doc["issued"] <= at < key["valid_until"], "signing window"
    )
    check(doc["domain"] == fingerprint(policy), "document domain")
    signed(doc, VerifyKey(base64.b64decode(key["public_key"], validate=True)))
    return key


def quorum(request, policy, at, action_hash):
    approvals = {doc["organisation"]: doc for doc in request["approvals"]}
    votes = {doc["organisation"]: doc for doc in request["endorsements"]}
    orgs = policy["organisations"]
    check(
        len(request["approvals"])
        == len(request["endorsements"])
        == len(orgs)
        == len(set(orgs)),
        "repeated or missing organisation",
    )
    people = set()
    for org in orgs:
        approval, vote = approvals[org], votes[org]
        human = participant(approval, "approver", policy, at)
        issuer = participant(vote, "organisation", policy, at)
        check(
            issuer["organisation"] == human["organisation"] == org, "wrong organisation"
        )
        check(vote["decision"] == approval["decision"] == "ALLOW", "missing ALLOW")
        check(
            approval["approver"] == vote["approver"] == human["principal"],
            "wrong person",
        )
        check(vote["approval_digest"] == fingerprint(approval), "approval binding")
        check(
            vote["action_digest"] == approval["action_digest"] == action_hash,
            "action binding",
        )
        check(at < vote["expires"] <= approval["expires"], "expired approval")
        people.add(human["principal"])
    check(len(people) == len(orgs), "repeated approver")
    return sorted(people)


def admission(request, result, policy, at):
    action = request["action"]
    action_hash = fingerprint(action)
    check(
        action["domain"] == fingerprint(policy)
        and action["receiver"] == policy["receiver"],
        "audience",
    )
    check(action["issued"] <= at < action["expires"], "expired action")
    check(
        result["admitted"] is True and result["action_digest"] == action_hash,
        "wrong payload",
    )
    parent, tip = policy["root"], fingerprint(policy)
    for link in request["links"]:
        signer = participant(link, "agent", policy, at)
        check(
            signer["principal"] == parent and link["parent"] == tip,
            "unlinked delegation",
        )
        parent, tip = link["child"], fingerprint(link)
    presenter = request["presenter"]
    leaf = participant(presenter, "agent", policy, at)
    check(
        leaf["principal"] == action["subject"] == parent and action["chain_tip"] == tip,
        "presenter",
    )
    check(presenter["action_digest"] == action_hash, "presentation mismatch")
    check(
        result["approvers"] == quorum(request, policy, at, action_hash), "approver list"
    )
    return action["permit_id"], action_hash


def verify(policy, packet, policy_hash, head):
    check(
        policy_hash == fingerprint(policy)
        and policy["spec"] == "pv-enterprise-policy/1",
        "policy pin",
    )
    check(packet["spec"] == "pv-enterprise-export/1", "export version")
    key = VerifyKey(base64.b64decode(policy["log_key"], validate=True))
    hashes = []
    permits = {}
    last = 0
    for number, event in enumerate(packet["events"], 1):
        signed(event, key)
        check(
            event["domain"] == policy_hash and event["spec"] == "pv-enterprise-event/1",
            "event domain",
        )
        check(
            event["number"] == number
            and event["previous"] == (hashes[-1] if hashes else policy_hash),
            "chain",
        )
        hashes.append(fingerprint(event))
        now = event["at"]
        check(last <= now, "clock rollback")
        last = now
        result = event["result"]
        if result["ok"] is False:
            check(result["admitted"] is False, "inconsistent refusal")
            continue
        check(result["ok"] is True, "invalid result")
        _success(event, policy, permits)
    checkpoint(packet["checkpoint_json"], policy["receiver"], key, hashes, head)
    return {
        "integrity_verified": True,
        "events": len(hashes),
        "admitted": len(permits),
        "checkpoint": head,
    }


def _success(event, policy, permits):
    op, request, at = event["operation"], event["request"], event["at"]
    if op == "admit":
        pid, h = admission(request, event["result"], policy, at)
        check(pid not in permits, "permit reused")
        permits[pid] = h
    elif op == "outcome":
        participant(request, "executor", policy, at)
        check(
            permits[request["permit_id"]] == request["action_digest"],
            "unmatched receipt",
        )
    elif op == "revocations":
        publisher = participant(request, "revoker", policy, at)
        check(
            request["organisation"] == publisher["organisation"], "revocation publisher"
        )
    else:
        raise ValueError("unknown operation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("audit", type=Path)
    parser.add_argument("--policy-sha256", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    try:
        report = verify(
            load(args.policy), load(args.audit), args.policy_sha256, args.head
        )
    except Exception as error:
        print("REFUSED", type(error).__name__)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
