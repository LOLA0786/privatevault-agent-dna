"""``pv pin``: pin MCP servers to the files they first ran from (ADR 0060).

    pv pin add notes -- npx -y @acme/notes-mcp     install, fingerprint, pin
    pv pin add git -- uvx mcp-server-git
    pv pin add mine --artifact ~/src/mine -- python3 ~/src/mine/server.py
    pv pin list                                    what is pinned
    pv pin check                                   every pinned server's files, now
    pv pin update notes                            newest files: shows what changed,
                                                   switches when you accept
    pv pin remove notes

Then start each one as ``pv wrap --name notes --pin``: it runs only from its
pinned files, with its pinned command. ``pv wrap --name notes --pin -- npx -y
@acme/notes-mcp`` also pins it the first time it starts. Exit codes as for
every pv command: 0 done, 1 a check failed or a change was not accepted,
2 usage.
"""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

from .allowlist import AllowlistError, check, load_json, parse_trust
from .artifact import ArtifactError, fingerprint
from .pins import MANAGED, Change, Pin, PinError, PinStore, check_name

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def _store(args: argparse.Namespace) -> PinStore:
    return PinStore(args.home.expanduser().resolve())


def _command(args: argparse.Namespace) -> list[str]:
    """The server command after ``--``. Options written between the server's
    name and ``--`` land in the command (argparse cannot mix options with a
    command that takes everything); they are read here instead. A command
    never starts with -, so what does is ours."""
    command = list(args.command)
    if not command or not command[0].startswith("-"):
        return command  # the command itself (argparse may have taken the --)
    if "--" in command:
        cut = command.index("--")
        before, command = command[:cut], command[cut + 1 :]
    else:
        before, command = command, []
    _, extra = args.options.parse_known_args(before, namespace=args)
    if extra:
        raise PinError(f"{shlex.join(extra)}: put the server's command after --")
    return command


def _show(pin: Pin, verb: str) -> None:
    print(f"{verb} {pin.name}: {pin.summary}")
    print(f"  runs: {shlex.join(pin.command)}")
    where = "(read-only, installed by pv)" if pin.kind in MANAGED else "(your folder)"
    print(f"  from: {pin.artifact} {where}")


def cmd_add(args: argparse.Namespace) -> int:
    command = _command(args)
    if not command:
        raise PinError("give the server's command after --")
    pin = _store(args).pin(
        check_name(args.name),
        command,
        artifact=args.artifact,
        scripts=args.allow_scripts,
        python=args.python,
    )
    _show(pin, "pinned")
    print(f"Start it as: pv wrap --name {pin.name} --pin")
    return EXIT_OK


def cmd_list(args: argparse.Namespace) -> int:
    pins = _store(args).pins()
    if not pins:
        print("nothing is pinned yet; pin a server with: pv pin add NAME -- COMMAND")
        return EXIT_OK
    for pin in pins:
        what = f"{pin.package} {pin.version}" if pin.kind in MANAGED else pin.artifact
        print(f"{pin.name}  {pin.kind}  {what}  {pin.digest}")
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    store = _store(args)
    if not store.allowlist.exists():
        if args.name is not None:
            raise PinError(f"{args.name} is not pinned")
        print("nothing is pinned yet; pin a server with: pv pin add NAME -- COMMAND")
        return EXIT_OK
    pins = [pin for pin in store.pins() if args.name in (None, pin.name)]
    if args.name is not None and not pins:
        raise PinError(f"{args.name} is not pinned")
    result = check(load_json(store.allowlist), parse_trust(load_json(store.trust)))
    failed = not result.ok
    if failed:
        print(f"FAIL  the pin list: {result.code}: {result.problem}")
    for pin in pins:
        try:
            found = fingerprint(pin.artifact).digest
        except ArtifactError as exc:
            found = f"unreadable ({exc})"
        if found == pin.digest:
            print(f"OK    {pin.name}  {pin.package} {pin.version}  {pin.digest}")
        else:
            failed = True
            print(f"FAIL  {pin.name}: pinned {pin.digest}, found {found}")
    return EXIT_FAIL if failed else EXIT_OK


def _accept(args: argparse.Namespace):
    def accept(change: Change) -> bool:
        if change.nothing:
            return False
        print("\n".join(change.lines()))
        if args.yes:
            return True
        if not sys.stdin.isatty():
            print(f"not switched: to accept, run: pv pin update {change.name} --yes")
            return False
        answer = input(f"switch {change.name} to these files? [y/N] ")
        return answer.strip().lower() in ("y", "yes")

    return accept


def cmd_update(args: argparse.Namespace) -> int:
    command = _command(args)  # first: it reads options written before --
    change, pin = _store(args).update(
        check_name(args.name),
        command or None,
        accept=_accept(args),
        scripts=args.allow_scripts,
        python=args.python,
    )
    if change.nothing:
        print(f"{change.name}: nothing changed ({change.new_digest})")
        return EXIT_OK
    if pin is None:
        return EXIT_FAIL
    _show(pin, "pinned")
    return EXIT_OK


def cmd_remove(args: argparse.Namespace) -> int:
    old = _store(args).remove(check_name(args.name))
    kept = "deleted" if old["kind"] in MANAGED else "left your folder"
    print(f"unpinned {args.name}; {kept} {old['artifact']}")
    return EXIT_OK


def _run(handler):
    def run(args: argparse.Namespace) -> int:
        try:
            return handler(args)
        except (PinError, AllowlistError, ArtifactError) as exc:
            print(f"pv pin: {exc}", file=sys.stderr)
            return EXIT_USAGE

    return run


def _home(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--home",
        type=Path,
        default=Path.home() / ".privatevault",
        help="state folder (default ~/.privatevault)",
    )


def _artifact(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--artifact",
        type=Path,
        help="for a command that is not npx or uvx: the folder it runs from",
    )


def _yes(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--yes", action="store_true", help="accept the change without asking"
    )


def _options(prog: str, *adders) -> argparse.ArgumentParser:
    """The options of ``prog`` alone, for those written before ``--``."""
    parser = argparse.ArgumentParser(prog=prog, add_help=False)
    for adder in adders:
        adder(parser)
    return parser


def _install_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--allow-scripts",
        action="store_true",
        help="let npm run the package's install scripts (off by default: they "
        "run as you, before anything is pinned)",
    )
    parser.add_argument(
        "--python",
        help="for uvx servers: the interpreter to install for (default: the "
        "one uv python find gives)",
    )


def add_parser(sub: argparse._SubParsersAction) -> None:
    pin = sub.add_parser(
        "pin",
        help="pin MCP servers to the files they first ran from",
        description="Pin MCP servers to the files they first ran from (ADR 0060).",
    )
    actions = pin.add_subparsers(dest="pin_action", required=True)

    add = actions.add_parser(
        "add", help="install a server into a folder of its own, and pin it"
    )
    add.add_argument("name", help="server name, as for pv wrap --name")
    for adder in (_artifact, _install_options, _home):
        adder(add)
    add.add_argument("command", nargs=argparse.REMAINDER, help="-- server command")
    add.set_defaults(
        func=_run(cmd_add),
        options=_options("pv pin add", _artifact, _install_options, _home),
    )

    listing = actions.add_parser("list", help="what is pinned")
    _home(listing)
    listing.set_defaults(func=_run(cmd_list))

    verify = actions.add_parser("check", help="check pinned servers' files now")
    verify.add_argument("name", nargs="?")
    _home(verify)
    verify.set_defaults(func=_run(cmd_check))

    update = actions.add_parser(
        "update",
        help="install a server's newest files, show what changed, switch if accepted",
    )
    update.add_argument("name")
    for adder in (_yes, _install_options, _home):
        adder(update)
    update.add_argument(
        "command", nargs=argparse.REMAINDER, help="-- a new command (optional)"
    )
    update.set_defaults(
        func=_run(cmd_update),
        options=_options("pv pin update", _yes, _install_options, _home),
    )

    remove = actions.add_parser(
        "remove", help="unpin a server (and delete the folder pv installed it in)"
    )
    remove.add_argument("name")
    _home(remove)
    remove.set_defaults(func=_run(cmd_remove))
