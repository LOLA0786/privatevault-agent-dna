"""``pv wrap``: run an MCP server behind the PrivateVault gateway.

    pv secret set stripe STRIPE_SECRET_KEY          # once; prompts, stores 0600
    claude mcp add stripe -- uvx --from git+https://github.com/LOLA0786/privatevault-agent-dna \\
        pv wrap --name stripe -- npx -y @stripe/mcp

Claude Code starts ``pv wrap`` as the MCP server. ``pv wrap`` starts the real
server as its child and sits between them (``agent_dna.gateway``):

- The server's credentials are read from ``~/.privatevault/mcp-secrets/<name>.env``
  and handed only to the child's environment. They are not in Claude Code's
  configuration; a credential value in anything the server sends back is
  redacted before Claude sees it, and the gateway stops rather than send
  one to the server inside a request.
- Every ``tools/call``, resource read and prompt is decided before a byte
  reaches the server, as ``mcp.<name>.<tool>``: the same capability name the
  plugin's hook uses, against the same ``policy.json`` and ``grants.json`` as
  ``pv up``. Only allow is forwarded; block is refused, and require-approval
  is refused until a person runs ``pv approve <id>`` for that exact call
  (ADR 0036, ``agent_dna/quickstart/approvals.py``).
- Tools the server did not declare are refused; unknown methods fail closed.
- Decisions are sealed in ``~/.privatevault/mcp/<name>.db``, one hash chain
  per server (one process writes each ledger).

With ``--allowlist`` and ``--trust`` (ADR 0059) the server starts only if a
list signed by a trusted issuer, and still in force, approves it and its files
on disk have the fingerprint they were approved with; then the approved
command runs, not one typed after ``--``. Every launch decision, allowed or
refused, is sealed in the same ledger as ``mcp-launch.<name>``, and variables
that change what code runs (NODE_OPTIONS, PYTHONPATH, LD_PRELOAD...) are never
passed to the server.

    pv wrap --name notes --allowlist /etc/pv/mcp-allowlist.json \
        --trust /etc/pv/mcp-trust.json

With ``--pin`` (ADR 0060) the same check runs against the developer's own
pins (``pv pin``): the server starts only from the files it was pinned to,
with the command it was pinned with. Given a command after ``--``, ``pv wrap``
pins the server the first time it starts, and refuses it, recorded, when the
command is later not the pinned one.

    pv wrap --name notes --pin -- npx -y @acme/notes-mcp

The child gets only a short list of ordinary variables (PATH, HOME, locale,
temp folders), the ones named with ``--pass-env`` (a proxy, a CA bundle) and
its credentials: not your shell's other secrets.

With ``--store`` (ADR 0065) the server is a store agents share, such as a
memory server or a vector store, and it becomes a channel: its writes and
reads are decided as ``channel.write`` and ``channel.read`` on your
PrivateVault (``PV_ENFORCE_URL``, ``PV_API_KEY``, ``PV_AGENT_ID``) before the
local decision, and any tool named neither a write nor a read is refused
(``agent_dna/quickstart/stores.py``).

    pv wrap --name memory --store store.memory --store-writes create_entities,add_observations \
        --store-reads read_graph,search_nodes,open_nodes -- npx -y @modelcontextprotocol/server-memory

With ``--server`` (ADR 0069) every call is decided on your PrivateVault
(``PV_ENFORCE_URL``, ``PV_API_KEY``, ``PV_AGENT_ID``) before anything else,
so its suspensions and its check for planted values (ADR 0068) apply here,
and its signed record is the call's one evidence trail: what became of the
call is reported there too. This machine's own decision then can only
refuse, and seals nothing. If that PrivateVault cannot be reached, calls
are refused; ``--if-server-unreachable local`` decides them here instead,
without its suspensions or planted-value check. Without ``--server``, calls
are decided on this machine only, and a suspension made on a PrivateVault
server does not reach them.

    pv wrap --name stripe --server -- npx -y @stripe/mcp
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

from agent_dna.gateway.credentials import UpstreamCredentials
from agent_dna.quickstart import (
    AGENT_ID,
    QuickstartError,
    prepare_home,
    server_environment,
)

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
SECRETS_DIR = "mcp-secrets"
LEDGER_DIR = "mcp"
MAX_SECRET_FILE_BYTES = 64 * 1024
PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")


def _check_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise QuickstartError(
            f"server name {name!r}: 1-40 of a-z, 0-9, '_' and '-', starting with a "
            "letter or digit (it becomes the mcp.<name>. capability prefix)"
        )
    return name


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def secret_file(home: Path, name: str) -> Path:
    return home / SECRETS_DIR / f"{_check_name(name)}.env"


def _owner_only_text(path: Path) -> str | None:
    """The file's text, if only its owner can read it. Missing: None."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise QuickstartError(f"cannot open {path}: {exc.strerror}") from exc
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise QuickstartError(f"{path} is not a regular file")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise QuickstartError(f"{path} belongs to another user")
        if st.st_nlink > 1:
            raise QuickstartError(
                f"{path} has other hard links; replace it with a file of its own"
            )
        if st.st_mode & 0o077:
            raise QuickstartError(
                f"{path} is readable by others; run: chmod 600 {path}"
            )
        data = fh.read(MAX_SECRET_FILE_BYTES + 1)
    if len(data) > MAX_SECRET_FILE_BYTES:
        raise QuickstartError(f"{path} is larger than 64 KiB")
    return data.decode("utf-8")


def _assignments(path: Path, text: str) -> list[tuple[str, str]]:
    """NAME=value lines, in order; blank lines and # comments skipped."""
    out: list[tuple[str, str]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        var, sep, rest = line.partition("=")
        var = var.strip()
        if not sep or not VAR_RE.fullmatch(var):
            raise QuickstartError(f"{path}:{number}: expected NAME=value")
        out.append((var, rest.strip()))
    return out


def read_secrets(path: Path) -> dict[str, str]:
    """KEY=VALUE lines from a file only its owner can read. Missing: none."""
    text = _owner_only_text(path)
    return {} if text is None else dict(_assignments(path, text))


def stored_names(path: Path) -> list[str]:
    """The names in a secret file, never the values (``pv secret list``)."""
    text = _owner_only_text(path)
    if text is None:
        return []
    return sorted({var for var, _ in _assignments(path, text)})


def write_secret(home: Path, name: str, var: str, value: str) -> None:
    """Set one NAME=value in the server's secret file (0600, atomic)."""
    if not VAR_RE.fullmatch(var):
        raise QuickstartError(f"{var!r} is not an environment variable name")
    if not value or "\n" in value or "\r" in value:
        raise QuickstartError("the value must be one non-empty line")
    path = secret_file(home, name)
    _private_dir(path.parent)
    secrets = read_secrets(path)
    secrets[var] = value
    body = "".join(f"{k}={v}\n" for k, v in sorted(secrets.items()))
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _agent_key_file(home: Path, name: str) -> tuple[str, Path]:
    """A fresh agent key for this run; only its hash is written down."""
    from agent_dna.apikeys import generate_key

    entry = generate_key(AGENT_ID)
    path = _private_dir(home / LEDGER_DIR) / f"{name}.keys.json"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({entry["hash"]: AGENT_ID}, fh)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return entry["key"], path


def _credentials(secrets: dict[str, str], pass_env: list[str]) -> UpstreamCredentials:
    names = set()
    for var in pass_env:
        if not VAR_RE.fullmatch(var) or var.upper().startswith("PV_"):
            raise QuickstartError(f"--pass-env {var!r} is not a variable you can pass")
        names.add(var)
    try:
        return UpstreamCredentials(env=secrets, passthrough=frozenset(names))
    except ValueError as exc:
        raise QuickstartError(
            f"--pass-env: {exc}; store secrets with: pv secret set"
        ) from exc


def gateway_environment(
    home: Path, name: str, keys_file: Path, environ: dict[str, str] | None = None
) -> dict[str, str]:
    """``pv up``'s settings, with API-key identity instead of no-auth and a
    ledger of this server's own."""
    env, _dropped = server_environment(home, Path.cwd(), environ)
    del env["PV_ALLOW_NO_AUTH"]
    env["PV_API_KEYS_FILE"] = str(keys_file)
    env["PV_DB_PATH"] = str(home / LEDGER_DIR / f"{name}.db")
    from agent_dna.quickstart.approvals import bundle_path

    bundle = bundle_path(home)
    if bundle is not None:  # ADR 0036: pv approve can satisfy require_approval
        env["PV_APPROVER_TRUST_BUNDLE"] = str(bundle)
    return env


def add_parsers(sub: argparse._SubParsersAction) -> None:
    wrap = sub.add_parser(
        "wrap",
        help="run an MCP server behind the PrivateVault gateway (stdio)",
        description="Run an MCP server behind the PrivateVault gateway.",
    )
    wrap.add_argument("--name", required=True, help="server name, e.g. stripe")
    wrap.add_argument(
        "--home",
        type=Path,
        default=Path.home() / ".privatevault",
        help="state folder (default ~/.privatevault)",
    )
    wrap.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="seconds to wait for each server answer (default 60)",
    )
    wrap.add_argument(
        "--pass-env",
        action="append",
        default=[],
        metavar="NAME",
        help="also give the server this variable from your environment, e.g. "
        "HTTPS_PROXY or NODE_EXTRA_CA_CERTS (not for secrets: use pv secret set)",
    )
    wrap.add_argument(
        "--allowlist",
        type=Path,
        help="start the server only as a signed MCP allowlist approves it, and run "
        "its approved command (ADR 0059); needs --trust",
    )
    wrap.add_argument(
        "--trust",
        type=Path,
        help="the allowlist issuers this machine accepts (trust.json from "
        "pv mcp keygen)",
    )
    wrap.add_argument(
        "--pin",
        action="store_true",
        help="start the server only from the files pinned for it (pv pin, ADR "
        "0060); with a command after --, pin it the first time it starts",
    )
    wrap.add_argument(
        "--store",
        metavar="CHANNEL",
        help="the server is a store agents share: decide its writes and reads "
        "as writes and reads of this channel on your PrivateVault "
        "(PV_ENFORCE_URL, PV_API_KEY, PV_AGENT_ID; ADR 0065)",
    )
    wrap.add_argument(
        "--store-writes",
        action="append",
        default=[],
        metavar="TOOLS",
        help="with --store: the tools that put things in the store (comma list)",
    )
    wrap.add_argument(
        "--store-reads",
        action="append",
        default=[],
        metavar="TOOLS",
        help="with --store: the tools that take things out (comma list); any "
        "other tool is refused",
    )
    wrap.add_argument(
        "--server",
        action="store_true",
        help="decide every call on your PrivateVault first (PV_ENFORCE_URL, "
        "PV_API_KEY, PV_AGENT_ID; ADR 0069): its suspensions and planted-value "
        "check apply, its record is the evidence, and this machine can only "
        "refuse",
    )
    wrap.add_argument(
        "--if-server-unreachable",
        choices=["refuse", "local"],
        default=None,
        help="with --server: when your PrivateVault cannot be reached, refuse "
        "calls (the default) or decide them on this machine alone",
    )
    wrap.add_argument("command", nargs=argparse.REMAINDER, help="-- server command")
    wrap.set_defaults(func=cmd_wrap)

    secret = sub.add_parser("secret", help="credentials for wrapped MCP servers")
    ssub = secret.add_subparsers(dest="secret_action", required=True)
    put = ssub.add_parser("set", help="store NAME for a server (prompts for it)")
    put.add_argument("server")
    put.add_argument("var", metavar="NAME")
    put.add_argument("--home", type=Path, default=Path.home() / ".privatevault")
    put.set_defaults(func=cmd_secret_set)
    names = ssub.add_parser("list", help="names stored for a server (never values)")
    names.add_argument("server")
    names.add_argument("--home", type=Path, default=Path.home() / ".privatevault")
    names.set_defaults(func=cmd_secret_list)


def cmd_secret_set(args: argparse.Namespace) -> int:
    try:
        home = args.home.expanduser().resolve()
        if sys.stdin.isatty():
            value = getpass.getpass(f"{args.var} for {args.server}: ")
        else:
            value = sys.stdin.readline().rstrip("\r\n")
        write_secret(home, args.server, args.var, value)
        where = secret_file(home, args.server)
    except QuickstartError as exc:
        print(f"pv secret: {exc}", file=sys.stderr)
        return 2
    print(f"stored {args.var} in {where} (owner-only)")
    return 0


def cmd_secret_list(args: argparse.Namespace) -> int:
    try:
        path = secret_file(args.home.expanduser().resolve(), args.server)
        for var in stored_names(path):
            print(var)
    except QuickstartError as exc:
        print(f"pv secret: {exc}", file=sys.stderr)
        return 2
    return 0


def _store(args: argparse.Namespace) -> tuple[Any, Any] | None:
    """ADR 0065: the store settings and the agent's own PrivateVault client,
    read before the PV_* environment is replaced with the gateway's."""
    from agent_dna.quickstart.stores import store_client, store_config

    settings = store_config(args.store, args.store_writes, args.store_reads)
    if settings is None:
        return None
    return settings, store_client()


def _wrap_store(gateway: Any, name: str, store: tuple[Any, Any] | None) -> None:
    if store is None:
        return
    from agent_dna.quickstart.stores import StoreChannelMiddleware

    settings, client = store
    gateway.wrap_middleware(
        lambda inner: StoreChannelMiddleware(
            inner, store=settings, messages=client, prefix=f"mcp.{name}."
        )
    )
    print(
        f"pv wrap: {name} is the store {settings.channel}: "
        f"{len(settings.writes)} write tool(s) and {len(settings.reads)} read "
        f"tool(s) decided on {client.shown_url} as {client.agent_id}; any other "
        "tool is refused",
        file=sys.stderr,
    )


def _server(args: argparse.Namespace) -> Any:
    """ADR 0069: the agent's own client to its PrivateVault, read before the
    PV_* environment is replaced with the gateway's; None without --server."""
    if args.if_server_unreachable is not None and not args.server:
        raise QuickstartError("--if-server-unreachable goes with --server")
    if not args.server:
        return None
    from agent_dna.messages import Messages

    try:
        return Messages.from_env(dict(os.environ))
    except ValueError as exc:
        raise QuickstartError(
            f"--server decides on your PrivateVault: {exc} (and PV_ENFORCE_URL "
            "if it is not http://127.0.0.1:8000)"
        ) from exc


def _wrap_server(
    gateway: Any, name: str, client: Any, on_unreachable: str | None
) -> None:
    if client is None:
        return
    on_unreachable = on_unreachable or "refuse"
    from agent_dna.gateway.server_decision import ServerDecisionMiddleware

    gateway.wrap_middleware(
        lambda inner: ServerDecisionMiddleware(
            inner,
            messages=client,
            gateway=f"pv wrap {name}",
            on_unreachable=on_unreachable,
            warn=lambda line: print(f"pv wrap: {name}: {line}", file=sys.stderr),
        )
    )
    if on_unreachable == "local":
        unreachable = (
            "if it cannot be reached, calls are decided on this machine alone, "
            "without its suspensions or planted-value check "
            "(--if-server-unreachable local)"
        )
    else:
        unreachable = (
            "if it cannot be reached, calls are refused (--if-server-unreachable "
            "refuse)"
        )
    print(
        f"pv wrap: {name}: every call is decided on {client.shown_url} as "
        f"{client.agent_id} and recorded there; this machine can only refuse; "
        f"{unreachable}",
        file=sys.stderr,
    )


def _started_line(name: str, env: dict[str, str], server: Any, given: int) -> str:
    """The startup line: where decisions are made and kept, and how many
    variables the wrapped server is given (a count; never their values)."""
    where = (
        f"launch decisions in {env['PV_DB_PATH']}"
        if server is not None
        else f"decisions in {env['PV_DB_PATH']}, on this machine only (a "
        "suspension made on a PrivateVault server does not reach them: --server)"
    )
    return (
        f"pv wrap: {name} behind PrivateVault; {where}; {given} credential(s) "
        "for the server only"
    )


def _check_wrap_usage(
    args: argparse.Namespace, command: list[str], pinned: bool
) -> None:
    """QuickstartError for a pv wrap command line that cannot run."""
    if args.pin and (pinned or args.trust is not None):
        raise QuickstartError(
            "--pin starts what you pinned, --allowlist what a signed list "
            "approves: use one"
        )
    if pinned != (args.trust is not None):
        raise QuickstartError("--allowlist and --trust go together")
    if pinned and command:
        raise QuickstartError(
            "with --allowlist the approved command runs; remove the command after --"
        )
    if not (pinned or args.pin) and not command:
        raise QuickstartError("give the server command after --")
    if pinned or args.pin:
        from agent_dna.mcp_control.launch import CODE_LOADING_VARS

        loaders = sorted(set(args.pass_env) & CODE_LOADING_VARS)
        if loaders:
            mode = "--pin" if args.pin else "--allowlist"
            raise QuickstartError(
                f"--pass-env {', '.join(loaders)}: with {mode}, variables that "
                "change what code runs are never passed to the server"
            )
    if not 0 < args.timeout <= 600:
        raise QuickstartError("--timeout must be between 0 and 600 seconds")


def _decided(runtime, verdict, env: dict[str, str]) -> bool:
    """Seal the launch decision in the server's ledger, then tell the person.
    True only for an allowed launch that was recorded: a launch that cannot
    be recorded does not happen."""
    from agent_dna.mcp_control.launch import launch_record

    action, result = launch_record(verdict, AGENT_ID)
    try:
        runtime.recorder.record(action, result)
    except Exception as exc:  # noqa: BLE001 - nothing launches unrecorded
        print(f"pv wrap: cannot record the launch decision: {exc}", file=sys.stderr)
        return False
    if not verdict.allowed:
        print(
            f"pv wrap: {verdict.server} refused: {verdict.code}: {verdict.message}\n"
            f"pv wrap: the refusal is recorded in {env['PV_DB_PATH']}",
            file=sys.stderr,
        )
    return verdict.allowed


def _pinned_command(
    runtime, name: str, allowlist: Path, trust: Path, env: dict[str, str]
) -> list[str] | None:
    """The approved command if the allowlist lets ``name`` start, else None.
    Either way the decision is sealed in the server's ledger first."""
    from agent_dna.mcp_control.launch import check_launch

    verdict = check_launch(name, allowlist.expanduser(), trust.expanduser())
    if not _decided(runtime, verdict, env):
        return None
    _started(verdict)
    return list(verdict.command)


def _started(verdict) -> None:
    print(
        f"pv wrap: {verdict.server} {verdict.version} starts from its approved "
        f"files ({verdict.approved_digest}) under allowlist {verdict.allowlist_id} "
        f"revision {verdict.revision}",
        file=sys.stderr,
    )


# What to do next, after a --pin launch is refused for these reasons.
PIN_HINTS = {
    "MCP_NOT_ALLOWLISTED": "to pin it: pv pin add {name} -- COMMAND, or give the "
    "command after -- to pin it the first time it starts",
    "MCP_ARTIFACT_CHANGED": "its pinned files changed on disk; to install them "
    "again and see what differs: pv pin update {name}",
    "MCP_ARTIFACT_UNREADABLE": "its pinned files cannot be read; to install them "
    "again: pv pin update {name}",
}


def _launch_command(
    runtime, args: argparse.Namespace, name: str, command: list[str], env, pins
) -> list[str] | None:
    """What starts: the command given, or with --allowlist or --pin the
    approved one, once its launch decision is recorded; None if refused."""
    if args.allowlist is not None:
        return _pinned_command(runtime, name, args.allowlist, args.trust, env)
    if not args.pin:
        return command
    store, refusal = pins
    if refusal is not None:
        verdict, lines = refusal
        _decided(runtime, verdict, env)
        print("\n".join(f"pv wrap:   {line}" for line in lines), file=sys.stderr)
        return None
    from agent_dna.mcp_control.launch import check_launch

    verdict = check_launch(name, store.allowlist, store.trust)
    if _decided(runtime, verdict, env):
        _started(verdict)
        return list(verdict.command)
    hint = PIN_HINTS.get(verdict.code)
    if hint:
        print(f"pv wrap: {hint.format(name=name)}", file=sys.stderr)
    return None


def _prepare_pins(home: Path, name: str, command: list[str]):
    """(the pin store, a refusal or None) for ``pv wrap --pin``, after pinning
    ``name`` on first use; None when it cannot be pinned."""
    from agent_dna.mcp_control.allowlist import AllowlistError
    from agent_dna.mcp_control.artifact import ArtifactError
    from agent_dna.mcp_control.pins import PinError, PinStore, prepare_launch

    store = PinStore(home)
    try:
        note, refusal = prepare_launch(store, name, command)
    except (PinError, AllowlistError, ArtifactError) as exc:
        print(f"pv wrap: cannot pin {name}: {exc}", file=sys.stderr)
        return None
    if note:
        print(
            f"pv wrap: {note}\npv wrap: from now on it starts only from these "
            f"files; to accept a change: pv pin update {name}",
            file=sys.stderr,
        )
    return store, refusal


def cmd_wrap(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command[:1] == ["--"]:
        command = command[1:]
    # stdout belongs to the MCP client. Keep a private handle to it and point
    # fd 1 at stderr, so nothing else (a library's print, a warning) can
    # corrupt the protocol stream.
    mcp_out = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    pinned = args.allowlist is not None
    try:
        _check_wrap_usage(args, command, pinned)
        name = _check_name(args.name)
        store = _store(args)
        server = _server(args)
        home = args.home.expanduser().resolve()
        prepare_home(home)
        secrets = read_secrets(secret_file(home, name))
        agent_key, keys_file = _agent_key_file(home, name)
        env = gateway_environment(home, name, keys_file)
        credentials = _credentials(secrets, args.pass_env)
    except QuickstartError as exc:
        print(f"pv wrap: {exc}", file=sys.stderr)
        return 2
    pins = _prepare_pins(home, name, command) if args.pin else None
    if args.pin and pins is None:
        return 1

    for var in [n for n in os.environ if n.startswith("PV_")]:
        del os.environ[var]
    os.environ.update({k: v for k, v in env.items() if k.startswith("PV_")})

    from agent_dna.composition import RuntimeConfig, build_production_runtime
    from agent_dna.gateway import GatewayConfig, McpGateway
    from agent_dna.gateway.errors import FramingProtocolError, GatewayStartupError
    from agent_dna.gateway.framing import FramingMode
    from agent_dna.gateway.stdio_proxy import serve_stdio

    try:
        runtime = build_production_runtime(RuntimeConfig.from_env())
    except (GatewayStartupError, RuntimeError, ValueError, OSError) as exc:
        print(f"pv wrap: gateway refused to start: {exc}", file=sys.stderr)
        return 1
    started = _launch_command(runtime, args, name, command, env, pins)
    if started is None:
        return 3
    command = started
    try:
        gateway = McpGateway.from_stdio_command(
            runtime,
            config=GatewayConfig(
                agent_api_key=agent_key,
                client_identity=AGENT_ID,
                transport="stdio",
                framing_mode=FramingMode.NEWLINE,
                upstream_timeout_s=args.timeout,
                capability_prefix=f"mcp.{name}.",
            ),
            credentials=credentials,
            command=command,
        )
    except (GatewayStartupError, RuntimeError, ValueError, OSError) as exc:
        print(f"pv wrap: gateway refused to start: {exc}", file=sys.stderr)
        return 1
    from agent_dna.quickstart.approvals import ApprovingMiddleware

    configured = "PV_APPROVER_TRUST_BUNDLE" in env
    gateway.wrap_middleware(
        lambda inner: ApprovingMiddleware(inner, home, configured=configured)
    )
    _wrap_server(gateway, name, server, args.if_server_unreachable)
    _wrap_store(gateway, name, store)
    unpassed = [
        v for v in PROXY_VARS if os.environ.get(v) and v not in credentials.passthrough
    ]
    if unpassed:
        print(
            f"pv wrap: note: {', '.join(unpassed)} set but not given to the server; "
            "if it needs the network through a proxy, add --pass-env for each",
            file=sys.stderr,
        )
    print(_started_line(name, env, server, len(secrets)), file=sys.stderr)
    try:
        serve_stdio(gateway, client_out=mcp_out)
    except FramingProtocolError as exc:
        print(f"pv wrap: session closed: {exc}", file=sys.stderr)
        return 1
    finally:
        gateway.upstream.close()
    return 0
