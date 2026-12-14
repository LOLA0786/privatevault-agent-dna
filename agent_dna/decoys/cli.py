"""``pv decoys``: plant decoys, check a value, run the payout simulator.

    pv decoys keygen --out /run/keys/decoy.key       # once; PV_DECOY_KEY
    pv decoys store  --registry decoys.json crm-leads \\
        --readers collections-agent --read-capabilities crm.read_lead
    pv decoys mint   --registry decoys.json --spec crm-leads.json --count 25 \\
        --out crm-leads.decoys.jsonl                  # load these into the store
    pv decoys key    --registry decoys.json --store config-repo \\
        --placement payments/.env                     # prints the key once
    pv decoys check  --registry decoys.json "+91 98990 10017"
    pv decoys simulator --port 8090                   # PV_URL, PV_DECOYS_API_KEY

Every command that hashes reads the key from ``PV_DECOY_KEY``. The minted
records file is the list of what is fake: it is written owner-only, and
belongs with whoever plants the records, not beside the agents.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from agent_dna.decoys.registry import DecoyRegistry, DecoyRegistryError
from agent_dna.decoys.values import KEY_ENV, DecoyKey


def _key() -> DecoyKey:
    ref = os.getenv(KEY_ENV, "").strip()
    if not ref:
        raise SystemExit(f"set {KEY_ENV} (pv decoys keygen makes one)")
    return DecoyKey.from_ref(ref)


def _open(path: str, key: DecoyKey) -> DecoyRegistry:
    if not Path(path).exists():
        return DecoyRegistry(key)
    return DecoyRegistry.load(path, key)


def _private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)


def _names(text: str | None) -> list[str]:
    return [n.strip() for n in (text or "").split(",") if n.strip()]


def cmd_keygen(args: argparse.Namespace) -> int:
    from nacl.signing import SigningKey

    if Path(args.out).exists():
        raise SystemExit(f"{args.out} exists; a new key would orphan its registry")
    _private(args.out, "")
    Path(args.out).write_bytes(bytes(SigningKey.generate()))
    print(f"wrote {args.out}; set {KEY_ENV}={args.out}")
    return 0


def cmd_store(args: argparse.Namespace) -> int:
    registry = _open(args.registry, _key())
    registry.add_store(
        args.name,
        readers=_names(args.readers),
        read_capabilities=_names(args.read_capabilities),
        channels=_names(args.channels),
    )
    if args.quiet_agents is not None:
        registry.quiet_agents = frozenset(_names(args.quiet_agents))
    registry.save(args.registry)
    print(f"store {args.name} saved in {args.registry}")
    return 0


def cmd_mint(args: argparse.Namespace) -> int:
    from agent_dna.decoys.mint import MintError, mint_records

    registry = _open(args.registry, _key())
    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    if Path(args.out).exists():
        raise SystemExit(f"{args.out} exists; mint into a new file")
    try:
        rows = mint_records(registry, spec, args.count)
    except MintError as exc:
        raise SystemExit(f"mint refused: {exc}") from exc
    _private(args.out, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    registry.save(args.registry)
    print(f"minted {len(rows)} record(s) for {spec['store']} into {args.out}")
    return 0


def cmd_key(args: argparse.Namespace) -> int:
    from agent_dna.decoys.mint import MintError, mint_key

    registry = _open(args.registry, _key())
    try:
        value = mint_key(
            registry, store=args.store, placement=args.placement, pattern=args.pattern
        )
    except MintError as exc:
        raise SystemExit(f"key refused: {exc}") from exc
    registry.save(args.registry)
    print(value)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    registry = DecoyRegistry.load(args.registry, _key())
    found = registry.find(args.values)
    for decoy in found:
        print(f"decoy {decoy.kind} planted at {decoy.store} / {decoy.placement}")
    if not found:
        print("no decoy")
    return 0 if found else 1


def cmd_simulator(args: argparse.Namespace) -> int:
    import uvicorn

    from agent_dna.decoys.simulator import create_simulator, http_reporter

    url, api_key = os.getenv("PV_URL", "").strip(), os.getenv("PV_DECOYS_API_KEY", "")
    if not url or not api_key.strip():
        raise SystemExit("set PV_URL and PV_DECOYS_API_KEY (a decoys-scope key)")
    app = create_simulator(http_reporter(url, api_key.strip()))
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def _refusing(command: Any) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            return int(command(args))
        except DecoyRegistryError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2

    return run


def add_parser(sub: Any) -> None:
    decoys = sub.add_parser("decoys", help="plant decoys and run the payout simulator")
    dsub = decoys.add_subparsers(dest="decoys_action", required=True)

    keygen = dsub.add_parser("keygen", help="write a new decoy key (32-byte seed)")
    keygen.add_argument("--out", required=True)
    keygen.set_defaults(func=_refusing(cmd_keygen))

    store = dsub.add_parser("store", help="add or change a store in a registry")
    store.add_argument("--registry", required=True)
    store.add_argument("name")
    store.add_argument(
        "--readers", help="agents with a reason to read it, comma-separated"
    )
    store.add_argument("--read-capabilities", help="capabilities that read it")
    store.add_argument("--channels", help="channels (channel.read) that read it")
    store.add_argument(
        "--quiet-agents", help="batch agents to stop quietly, for the whole registry"
    )
    store.set_defaults(func=_refusing(cmd_store))

    mint = dsub.add_parser("mint", help="mint fake records for one store")
    mint.add_argument("--registry", required=True)
    mint.add_argument(
        "--spec", required=True, help="mint spec JSON (see docs/DECOYS.md)"
    )
    mint.add_argument("--count", type=int, required=True)
    mint.add_argument(
        "--out", required=True, help="records file to load into the store"
    )
    mint.set_defaults(func=_refusing(cmd_mint))

    key = dsub.add_parser("key", help="mint one decoy payout key for one place")
    key.add_argument("--registry", required=True)
    key.add_argument("--store", required=True)
    key.add_argument("--placement", required=True, help="where it will sit")
    key.add_argument("--pattern", default="live_{lower:32}")
    key.set_defaults(func=_refusing(cmd_key))

    check = dsub.add_parser("check", help="is this value planted, and where")
    check.add_argument("--registry", required=True)
    check.add_argument("values", nargs="+")
    check.set_defaults(func=_refusing(cmd_check))

    simulator = dsub.add_parser("simulator", help="run the payout simulator")
    simulator.add_argument("--host", default="127.0.0.1")
    simulator.add_argument("--port", type=int, default=8090)
    simulator.set_defaults(func=_refusing(cmd_simulator))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pv")
    add_parser(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args(argv)
    return int(args.func(args))
