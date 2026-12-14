"""``pv decoys``: plant decoys, check a value, run the payout simulator.

    pv decoys keygen --out /run/keys/decoy.key       # once; PV_DECOY_KEY
    pv decoys store  --registry decoys.json crm-leads \\
        --readers collections-agent --read-capabilities crm.read_lead
    pv decoys quiet  --registry decoys.json --agent reminder-batch \\
        --capability sms.send --stores crm-leads --max-per-hour 200
    pv decoys mint   --registry decoys.json --spec crm-leads.json --count 25 \\
        --out crm-leads.decoys.jsonl                  # load these into the store
    pv decoys key    --registry decoys.json --store config-repo \\
        --placement payments/.env --simulator-keys sim-keys.txt
    pv decoys check  --registry decoys.json "+91 98990 10017"
    pv decoys show   --registry decoys.json
    pv decoys scan   --registry decoys.json --max-chars 262144
    pv decoys seal   --registry decoys.json           # a pv-decoys/0.1 file
    pv decoys simulator --keys sim-keys.txt --port 8090   # PV_URL, PV_DECOYS_API_KEY

Every command that hashes reads the key from ``PV_DECOY_KEY``. The registry
is sealed under that key, so these commands are the only way to read or
change it. The minted records file is the list of what is fake: it is
written owner-only, and belongs with whoever plants the records, not beside
the agents.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from agent_dna.decoys.registry import (
    DEFAULT_MAX_PER_HOUR,
    DecoyRegistry,
    DecoyRegistryError,
)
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


def _private(path: str, text: str, *, append: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "a" if append else "w", encoding="utf-8") as out:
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
    registry.save(args.registry)
    print(f"store {args.name} saved in {args.registry}")
    return 0


def cmd_quiet(args: argparse.Namespace) -> int:
    registry = _open(args.registry, _key())
    if args.remove:
        before = len(registry.quiet)
        registry.quiet = tuple(
            r
            for r in registry.quiet
            if (r.agent, r.capability) != (args.agent, args.capability)
        )
        if len(registry.quiet) == before:
            raise SystemExit(f"no quiet rule for {args.agent} {args.capability}")
        registry.save(args.registry)
        print(f"quiet rule for {args.agent} {args.capability} removed")
        return 0
    stores = _names(args.stores)
    if not stores:
        raise SystemExit("--stores names the stores the batch work reads")
    if args.max_per_hour < 1:
        raise SystemExit("--max-per-hour must be at least 1")
    registry.add_quiet(args.agent, args.capability, stores, args.max_per_hour)
    registry.save(args.registry)
    print(
        f"{args.agent} {args.capability} on {', '.join(stores)} is stopped quietly, "
        f"up to {args.max_per_hour} an hour"
    )
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    registry = _open(args.registry, _key())
    if args.max_chars is not None:
        registry.max_chars = args.max_chars
    if args.max_forms is not None:
        registry.max_forms = args.max_forms
    if registry.max_chars < 1 or registry.max_forms < 1:
        raise SystemExit("scan limits must be positive")
    registry.save(args.registry)
    print(f"scan: {registry.max_chars} characters, {registry.max_forms} forms")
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
    from agent_dna.decoys.simulator import key_hash

    registry = _open(args.registry, _key())
    try:
        value = mint_key(
            registry, store=args.store, placement=args.placement, pattern=args.pattern
        )
    except MintError as exc:
        raise SystemExit(f"key refused: {exc}") from exc
    registry.save(args.registry)
    if args.simulator_keys:
        _private(args.simulator_keys, key_hash(value) + "\n", append=True)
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


def cmd_show(args: argparse.Namespace) -> int:
    registry = DecoyRegistry.load(args.registry, _key())
    print(f"key {registry.key.key_id}; sealed: {'yes' if registry.sealed else 'no'}")
    for name, store in sorted(registry.stores.items()):
        planted = [d for d in registry.decoys.values() if d.store == name]
        places = {d.placement for d in planted}
        print(
            f"store {name}: {len(planted)} planted value(s) in {len(places)} place(s)"
        )
        print(f"  readers: {', '.join(sorted(store.readers)) or '-'}")
        print(
            f"  read capabilities: {', '.join(sorted(store.read_capabilities)) or '-'}"
        )
        print(f"  channels: {', '.join(sorted(store.channels)) or '-'}")
        if args.placements:
            for decoy in sorted(planted, key=lambda d: (d.placement, d.kind)):
                print(f"    {decoy.placement} ({decoy.kind})")
    for rule in registry.quiet:
        print(
            f"quiet: {rule.agent} {rule.capability} on {', '.join(sorted(rule.stores))}"
            f", up to {rule.max_per_hour} an hour"
        )
    print(f"scan: {registry.max_chars} characters, {registry.max_forms} forms")
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    registry = DecoyRegistry.load(args.registry, _key())
    was = "sealed" if registry.sealed else "plain (pv-decoys/0.1)"
    registry.save(args.registry)
    print(f"{args.registry} was {was}; it is sealed now")
    return 0


def cmd_simulator(args: argparse.Namespace) -> int:
    import uvicorn

    from agent_dna.decoys.simulator import (
        create_simulator,
        http_reporter,
        load_key_hashes,
    )

    url, api_key = os.getenv("PV_URL", "").strip(), os.getenv("PV_DECOYS_API_KEY", "")
    if not url or not api_key.strip():
        raise SystemExit("set PV_URL and PV_DECOYS_API_KEY (a decoys:report key)")
    app = create_simulator(
        http_reporter(url, api_key.strip()),
        keys=load_key_hashes(args.keys),
        state_file=args.state,
        bank_code=args.bank_code,
    )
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
    store.set_defaults(func=_refusing(cmd_store))

    quiet = dsub.add_parser(
        "quiet", help="stop one kind of the bank's batch work quietly on decoys"
    )
    quiet.add_argument("--registry", required=True)
    quiet.add_argument("--agent", required=True)
    quiet.add_argument("--capability", required=True)
    quiet.add_argument("--stores", help="the stores that batch work reads")
    quiet.add_argument(
        "--max-per-hour",
        type=int,
        default=DEFAULT_MAX_PER_HOUR,
        help="quiet stops an hour before an incident opens",
    )
    quiet.add_argument("--remove", action="store_true", help="remove the rule")
    quiet.set_defaults(func=_refusing(cmd_quiet))

    scan = dsub.add_parser("scan", help="how much one decide may make it read")
    scan.add_argument("--registry", required=True)
    scan.add_argument("--max-chars", type=int)
    scan.add_argument("--max-forms", type=int)
    scan.set_defaults(func=_refusing(cmd_scan))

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
    key.add_argument(
        "--simulator-keys", help="append the key's hash to the simulator's key file"
    )
    key.set_defaults(func=_refusing(cmd_key))

    check = dsub.add_parser("check", help="is this value planted, and where")
    check.add_argument("--registry", required=True)
    check.add_argument("values", nargs="+")
    check.set_defaults(func=_refusing(cmd_check))

    show = dsub.add_parser("show", help="what the sealed registry holds")
    show.add_argument("--registry", required=True)
    show.add_argument("--placements", action="store_true", help="list every place")
    show.set_defaults(func=_refusing(cmd_show))

    seal = dsub.add_parser("seal", help="seal a plain pv-decoys/0.1 registry")
    seal.add_argument("--registry", required=True)
    seal.set_defaults(func=_refusing(cmd_seal))

    simulator = dsub.add_parser("simulator", help="run the payout simulator")
    simulator.add_argument(
        "--keys", required=True, help="key file written by pv decoys key"
    )
    simulator.add_argument("--state", help="file that keeps payouts across restarts")
    simulator.add_argument(
        "--bank-code", default="BANK", help="the 4 letters references begin with"
    )
    simulator.add_argument("--host", default="127.0.0.1")
    simulator.add_argument("--port", type=int, default=8090)
    simulator.set_defaults(func=_refusing(cmd_simulator))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pv")
    add_parser(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args(argv)
    return int(args.func(args))
