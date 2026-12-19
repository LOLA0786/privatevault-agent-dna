"""python -m agent_dna.a2a gateway --config a2a.json | keygen (ADR 0065)."""

from __future__ import annotations

import argparse
import json
import sys

from .gateway import GatewayConfigError, create_gateway, load_config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_dna.a2a")
    sub = parser.add_subparsers(dest="command", required=True)
    gateway = sub.add_parser("gateway", help="serve the A2A gateway")
    gateway.add_argument("--config", required=True, help="the gateway's JSON file")
    gateway.add_argument("--host", default="127.0.0.1")
    gateway.add_argument("--port", type=int, default=8090)
    sub.add_parser(
        "keygen", help="a receiver's receipt key: PV_RECEIVER_KEY and its public key"
    )
    args = parser.parse_args(argv)
    if args.command == "keygen":
        from ..signer_python import generate_keypair

        pair = generate_keypair()
        print(
            json.dumps(
                {
                    "PV_RECEIVER_KEY": pair["signing_key"],
                    "public_key": pair["public_key"],
                },
                indent=2,
            )
        )
        return 0
    try:
        config = load_config(args.config)
    except GatewayConfigError as exc:
        print(f"a2a gateway: {exc}", file=sys.stderr)
        return 2
    import uvicorn

    uvicorn.run(create_gateway(config), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
