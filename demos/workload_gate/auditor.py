"""Obtain the latest signed head from the witness independently of the broker."""

from __future__ import annotations

import argparse
from pathlib import Path

from agent_dna.authority_v01 import strict_json_loads
from agent_dna.enterprise.protocol import digest

from .protocol import Policy, require
from .witness import Head, Remote


def current_head(policy: Policy, pin: str, endpoint: str) -> str:
    require(digest(policy) == pin, "policy_pin")
    reply = Remote(endpoint, policy).latest()
    require(reply["head"] is not None, "empty_witness")
    return Head.model_validate(reply["head"]).event


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("policy", type=Path)
    parser.add_argument("--policy-sha256", required=True)
    parser.add_argument("--witness", required=True)
    args = parser.parse_args()
    policy = Policy.model_validate(strict_json_loads(args.policy.read_bytes()))
    print(current_head(policy, args.policy_sha256, args.witness))
