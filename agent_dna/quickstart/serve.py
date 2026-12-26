"""``pv init`` and ``pv serve``: the server a company runs, from the package alone.

    pv init --org acme.example --grant treasury-agent=payments.pay_invoice
    pv serve
    pv serve --host 0.0.0.0 --tls-cert server.pem --tls-key server.key

``pv serve`` takes its settings from the ``secure.env`` that ``pv init`` wrote, and
from the environment what that file does not say. A setting with two values stops
it. Without such a file, or with ``--environment``, the environment is all. API keys travel in a header, so an address that other machines
can reach needs TLS, here or in front of it.
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from collections.abc import Mapping
from pathlib import Path

from agent_dna.quickstart import QuickstartError, is_loopback
from agent_dna.quickstart.secure_profile import DEFAULT_FOLDER, add_arguments

SETTINGS_FILE = "secure.env"
NO_AUTH = "PV_ALLOW_NO_AUTH"


def read_settings(folder: Path) -> dict[str, str]:
    path = folder / SETTINGS_FILE
    try:
        text = path.read_text(encoding="utf-8")
        mode = path.stat().st_mode
    except OSError as exc:
        raise QuickstartError(
            f"cannot read {path}: {exc.strerror}. pv init writes it"
        ) from exc
    if mode & 0o077:
        raise QuickstartError(
            f"{path} holds secrets and others on this machine can open it. "
            f"Close it with: chmod 600 {path}"
        )
    settings: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        try:
            words = shlex.split(line, comments=True)
        except ValueError as exc:
            raise QuickstartError(f"{path}, line {number}: {exc}") from exc
        if not words:
            continue
        name, equals, value = words[0].partition("=")
        if len(words) > 1 or not equals or not name.startswith("PV_"):
            raise QuickstartError(f"{path}, line {number}: expected PV_NAME=value")
        settings[name] = value
    return settings


def chosen_settings(
    profile: Path | None, environ: Mapping[str, str], *, environment_only: bool = False
) -> tuple[Path | None, dict[str, str]]:
    """Which folder is used, if any, and what it adds to the environment."""
    if profile is None and not environment_only:
        if (DEFAULT_FOLDER / SETTINGS_FILE).is_file():
            profile = DEFAULT_FOLDER
    if profile is None:
        if environ.get("PV_API_KEYS_FILE") or environ.get(NO_AUTH) == "1":
            return None, {}
        raise QuickstartError(
            "no API keys. pv init writes them and the other settings of a server. "
            "For Claude Code on this machine, pv up needs none"
        )
    folder = profile.expanduser().resolve()
    settings = read_settings(folder)
    other = {n for n, v in settings.items() if environ.get(n, v) != v}
    if environ.get(NO_AUTH) == "1":
        other.add(NO_AUTH)
    if other:
        raise QuickstartError(
            f"your environment and {folder / SETTINGS_FILE} do not agree on "
            f"{', '.join(sorted(other))}. Unset what is left from before, or say "
            "--environment to use only your environment"
        )
    return folder, settings


def check_address(args: argparse.Namespace) -> None:
    if not 1 <= args.port <= 65535:
        raise QuickstartError(f"--port {args.port} is not a TCP port")
    if (args.tls_cert is None) != (args.tls_key is None):
        raise QuickstartError("--tls-cert and --tls-key go together")
    for path in (args.tls_cert, args.tls_key):
        if path is not None and not path.is_file():
            raise QuickstartError(f"{path} is not a file")
    if args.tls_cert or args.tls_in_front or is_loopback(args.host):
        return
    raise QuickstartError(
        f"other machines can reach {args.host}, and API keys would cross the "
        "network unencrypted. Give --tls-cert and --tls-key, or say "
        "--tls-in-front if a proxy or load balancer ends TLS"
    )


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        check_address(args)
        folder, settings = chosen_settings(
            args.profile, os.environ, environment_only=args.environment
        )
    except QuickstartError as exc:
        print(f"pv serve: {exc}", file=sys.stderr)
        return 2
    os.environ.update(settings)
    scheme = "https" if args.tls_cert else "http"
    print(f"PrivateVault is starting on {scheme}://{args.host}:{args.port}")
    print(f"  settings   {folder / SETTINGS_FILE if folder else 'your environment'}")
    print(flush=True)
    import uvicorn

    uvicorn.run(
        "agent_dna.api.server:app",
        host=args.host,
        port=args.port,
        ssl_certfile=args.tls_cert,
        ssl_keyfile=args.tls_key,
        timeout_graceful_shutdown=10,  # a line left open would hold up a restart
    )
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    init = sub.add_parser(
        "init", help="write the keys and settings of a server for your company"
    )
    add_arguments(init)
    serve = sub.add_parser(
        "serve",
        help="run that server",
        description=(__doc__ or "").split("\n\n")[0],
    )
    source = serve.add_mutually_exclusive_group()
    source.add_argument(
        "--profile",
        type=Path,
        help="folder pv init wrote (default: ~/.privatevault/server, if it is there)",
    )
    source.add_argument(
        "--environment",
        action="store_true",
        help="use only the PV_ settings of the environment",
    )
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--tls-cert", type=Path)
    serve.add_argument("--tls-key", type=Path)
    serve.add_argument(
        "--tls-in-front",
        action="store_true",
        help="a proxy or load balancer in front of this server ends TLS",
    )
    serve.set_defaults(func=cmd_serve)
