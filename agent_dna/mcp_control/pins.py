"""Pin each MCP server to the files it first ran from (``pv pin``, ADR 0060).

A server started as ``npx -y some-package`` or ``uvx some-tool`` runs
whatever the registry serves that day: a new version, a new dependency, or
a hijacked maintainer's upload, under the same name. ``pv pin`` gives one
developer, with no AppSec team and no keys to manage, what ADR 0059 gives a
managed fleet:

- When a server is pinned, pv installs it into a folder of its own,
  ``~/.privatevault/pins/installs/<name>/<version>/``, with install scripts
  off, fingerprints every file in it, its dependencies included, and makes
  the folder read-only.
- From then on ``pv wrap --name <name> --pin`` starts it only from those
  files, with the command it was pinned with. A changed file, a changed
  command or a newer upload is refused until it is accepted with
  ``pv pin update <name>``, which installs the new files next to the old
  ones and shows what changed before anything switches.
- The pins are an ADR 0059 allowlist, signed by keys pv makes for this
  machine (``~/.privatevault/pins/keys``), so every launch decision is the
  same signed record in the server's ledger, and ``pv mcp report`` works on
  a developer's own machine.

    pv pin add notes -- npx -y @acme/notes-mcp            # or pin on first use:
    pv wrap --name notes --pin -- npx -y @acme/notes-mcp

Commands it understands: ``npx [-y] PACKAGE [ARGS]``, ``npx [-y] -p PACKAGE
COMMAND [ARGS]``, ``uvx [--from SPEC] [--with SPEC] [--python VERSION]
TOOL[@VERSION] [ARGS]``, and any other command with ``--artifact FOLDER``
naming the folder it runs from (that folder is the user's: pv fingerprints
it but never installs into it or deletes it).

What it does not do: the first install is trusted as found (trust on first
use; the public fingerprint log is how a first install gets checked against
everyone else's). The signing keys sit in the same account as the pins, so
pins stop silent changes and other people's code, not someone who already
runs commands as you.
"""

from __future__ import annotations

import configparser
import contextlib
import fcntl
import json
import os
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .allowlist import (
    ARTIFACT_TOKEN,
    NAME_RE,
    approve,
    check,
    load_json,
    new_allowlist,
    parse_trust,
    revoke,
    server_entry,
    sign,
)
from .artifact import fingerprint
from .keys import ISSUER_KEY, TRUST_FILE, create_issuer, issuer_signer
from .launch import LaunchVerdict
from .log_check import LogCheckError, LogClient, LogConfig, Package

PINS_DIR = "pins"
META_SPEC = "pv-pins/0.1"
PIN_LIST_ID = "pins/local"
PIN_ISSUER = "pv-pin@this-machine"
PIN_VALIDITY = timedelta(days=3650)  # pins do not lapse; a change does
FIRST_USE = "pv pin, on first use"
ADDED = "pv pin add"
UPDATED = "pv pin update"
COMMAND_CHANGED = "MCP_PIN_COMMAND_CHANGED"
INSTALL_TIMEOUT = 900
MANAGED = ("npm", "pypi")  # kinds whose folder pv installed, and may delete
# Installs go to installs/<name>/.staging/pv-pin, a fixed path (installs run
# under the store's lock, one at a time), then move to installs/<name>/<version>.
# Fixed, because what is written there must not depend on the path: npm puts
# the folder's name in its lockfiles, and compiled Python records the path it
# was compiled at. With SOURCE_DATE_EPOCH set, Python compiles to hash-based
# bytecode, not to the time each file was unpacked. The same package then
# fingerprints the same on every install, and an update can say "nothing
# changed".
STAGING = ".staging"
STAGED = "pv-pin"
REPRODUCIBLE = {"SOURCE_DATE_EPOCH": "315532800"}

# Runs a console script from a --target install: python -I -B -c LAUNCHER
# <folder> <module:attr> ARGS. -I ignores PYTHONPATH, the user's site and the
# working folder; -B writes no bytecode into the read-only folder.
LAUNCHER = (
    "import sys,importlib,functools;d,t=sys.argv[1:3];del sys.argv[1:3];"
    "sys.path.insert(0,d);m,_,a=t.partition(':');"
    "sys.exit(functools.reduce(getattr,a.split('.'),importlib.import_module(m))())"
)
NPX_USAGE = "npx [-y] PACKAGE [ARGS] or npx [-y] -p PACKAGE COMMAND [ARGS]"
UVX_USAGE = "uvx [--from SPEC] [--with SPEC] [--python VERSION] TOOL[@VERSION] [ARGS]"


class PinError(ValueError):
    """A server that cannot be pinned, or a pin that cannot be used, as given."""


@dataclass(frozen=True)
class Source:
    """What a server command asks for, before anything is installed."""

    kind: str  # npm, pypi or local
    given: tuple[str, ...]  # the command as written
    spec: str = ""  # what npm or uv installs
    entry: str | None = None  # npm: the bin wanted; pypi: the console script
    args: tuple[str, ...] = ()  # the server's own arguments
    extras: tuple[str, ...] = ()  # uvx --with
    python: str | None = None  # uvx --python


@dataclass(frozen=True)
class Installed:
    version: str
    package: str
    command: tuple[str, ...]  # approved argv, with {artifact}
    packages: dict[str, str] = field(default_factory=dict)  # name@version -> integrity
    integrity: str | None = None  # the package's own, as its installer recorded it
    lock: tuple[Package, ...] = ()  # npm: each package with where it came from
    log: dict[str, Any] | None = None  # what the fingerprint log said (ADR 0061)
    log_summary: str | None = None


@dataclass(frozen=True)
class Pin:
    name: str
    kind: str
    package: str
    version: str
    digest: str
    entries: int
    artifact: str
    command: tuple[str, ...]
    packages: int
    log: str | None = None  # what the fingerprint log said, for the person

    @property
    def summary(self) -> str:
        what = (
            f"{self.package} {self.version} from {self.kind}"
            if self.kind in MANAGED
            else f"the files in {self.artifact}"
        )
        files = f"{self.entries} {'entry' if self.entries == 1 else 'entries'}"
        count = (
            f"{self.packages} {'package' if self.packages == 1 else 'packages'}, "
            if self.kind in MANAGED
            else ""
        )
        return f"{what}: {count}{files}, {self.digest}"


@dataclass(frozen=True)
class Change:
    """What ``pv pin update`` would switch to."""

    name: str
    old_version: str
    new_version: str
    old_digest: str
    new_digest: str
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]  # "name old -> new"
    command_changed: bool

    @property
    def nothing(self) -> bool:
        return self.old_digest == self.new_digest and not self.command_changed

    def lines(self) -> list[str]:
        out = [
            f"{self.name}: {self.old_version} -> {self.new_version}"
            if self.old_version != self.new_version
            else f"{self.name}: {self.new_version}, files changed"
        ]
        out.append(f"  files: {self.old_digest} -> {self.new_digest}")
        for label, items in (
            ("changed", self.changed),
            ("added", self.added),
            ("removed", self.removed),
        ):
            for item in items:
                out.append(f"  {label}: {item}")
        if self.command_changed:
            out.append("  the command changes too")
        return out


# ---- reading a command -------------------------------------------------------


def _one(current: str | None, value: str, flag: str) -> str:
    if current is not None:
        raise PinError(f"{flag} is given twice; pv pin pins one package per server")
    return value


def _parse_npx(argv: Sequence[str]) -> Source:
    rest = list(argv[1:])
    package: str | None = None
    while rest and rest[0].startswith("-"):
        flag = rest.pop(0)
        if flag in ("-y", "--yes"):
            continue
        if flag in ("-p", "--package"):
            if not rest:
                raise PinError(f"npx {flag} needs a package")
            package = _one(package, rest.pop(0), flag)
            continue
        if flag.startswith("--package="):
            package = _one(package, flag.split("=", 1)[1], "--package")
            continue
        if flag == "--":
            break
        raise PinError(f"npx {flag}: pv pin understands {NPX_USAGE}")
    if not rest:
        raise PinError(f"npx: name the package to run ({NPX_USAGE})")
    if package is None:
        return Source("npm", tuple(argv), spec=rest[0], args=tuple(rest[1:]))
    return Source("npm", tuple(argv), spec=package, entry=rest[0], args=tuple(rest[1:]))


UVX_FLAGS = {"--from": "from", "--with": "with", "--python": "python", "-p": "python"}


def _uvx_options(rest: list[str]) -> dict[str, list[str]]:
    """uvx's own options, taken off the front of ``rest``."""
    found: dict[str, list[str]] = {"from": [], "with": [], "python": []}
    while rest and rest[0].startswith("-"):
        given = rest.pop(0)
        if given == "--":
            break
        flag, eq, value = (
            given.partition("=") if given.startswith("--") else (given, "", "")
        )
        key = UVX_FLAGS.get(flag)
        if key is None:
            raise PinError(f"uvx {flag}: pv pin understands {UVX_USAGE}")
        if not eq:
            value = rest.pop(0) if rest else ""
        if not value:
            raise PinError(f"uvx {flag} needs a value")
        found[key].append(value)
    for key in ("from", "python"):
        if len(found[key]) > 1:
            raise PinError(
                f"uvx --{key} is given twice; pv pin pins one package per server"
            )
    return found


def _parse_uvx(argv: Sequence[str]) -> Source:
    rest = list(argv[1:])
    options = _uvx_options(rest)
    if not rest:
        raise PinError(f"uvx: name the tool to run ({UVX_USAGE})")
    tool = rest.pop(0)
    if options["from"]:
        spec = options["from"][0]
    else:
        name, at, version = tool.partition("@")
        spec = name if not at or version == "latest" else f"{name}=={version}"
        tool = name
    return Source(
        "pypi",
        tuple(argv),
        spec=spec,
        entry=tool,
        args=tuple(rest),
        extras=tuple(options["with"]),
        python=options["python"][0] if options["python"] else None,
    )


def parse_command(argv: Sequence[str]) -> Source:
    """What ``argv`` would run, as pv pin understands it."""
    if not argv or not argv[0]:
        raise PinError("give the server's command after --")
    program = posixpath.basename(argv[0])
    if program == "npx":
        return _parse_npx(argv)
    if program == "uvx":
        return _parse_uvx(argv)
    return Source("local", tuple(argv), args=tuple(argv[1:]))


# ---- installing --------------------------------------------------------------


def _tool(name: str, env: Mapping[str, str]) -> str:
    found = shutil.which(name, path=env.get("PATH", os.defpath))
    if not found:
        raise PinError(f"{name} is not on PATH; pv pin uses it to install the server")
    return os.path.abspath(found)


def _run(argv: list[str], env: Mapping[str, str], cwd: Path, what: str) -> str:
    # stdin is the MCP client's stream when pv wrap pins on first use: an
    # installer must never read it. Its output goes nowhere near stdout either.
    try:
        done = subprocess.run(
            argv,
            env=dict(env),
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=INSTALL_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PinError(f"{what} did not run: {exc}") from exc
    if done.returncode != 0:
        said = (done.stderr.strip() or done.stdout.strip()).splitlines()[-12:]
        raise PinError(
            f"{what} failed (exit {done.returncode}):\n  " + "\n  ".join(said or ["?"])
        )
    return done.stdout


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise PinError(f"cannot read {path}: {exc}") from exc


def _npm_bin(manifest: dict[str, Any], package: str, wanted: str | None) -> str:
    bins = manifest.get("bin")
    short = package.rsplit("/", 1)[-1]
    if isinstance(bins, str):
        bins = {short: bins}
    if not isinstance(bins, dict) or not bins:
        raise PinError(f"{package} has no command to run (no bin in its package.json)")
    if wanted is not None:
        if wanted not in bins:
            raise PinError(
                f"{package} has no command {wanted}; it has {', '.join(sorted(bins))}"
            )
        chosen = bins[wanted]
    elif len(bins) == 1:
        chosen = next(iter(bins.values()))
    elif short in bins:
        chosen = bins[short]
    else:
        raise PinError(
            f"{package} has several commands ({', '.join(sorted(bins))}); "
            f"run it as npx -p {package} COMMAND"
        )
    relative = posixpath.normpath(str(chosen))
    if relative.startswith("../") or relative == ".." or posixpath.isabs(relative):
        raise PinError(f"{package}'s command {chosen!r} points outside the package")
    return relative


def _lock_entries(lock: dict[str, Any]) -> tuple[Package, ...]:
    """Every package npm installed, with its hash and where it came from."""
    out = []
    for path, entry in (lock.get("packages") or {}).items():
        if not path or not isinstance(entry, dict) or "node_modules/" not in path:
            continue
        version = entry.get("version")
        if isinstance(version, str):
            out.append(
                Package(
                    name=str(entry.get("name") or path.rsplit("node_modules/", 1)[-1]),
                    version=version,
                    integrity=str(entry.get("integrity") or ""),
                    resolved=str(entry.get("resolved") or ""),
                )
            )
    return tuple(sorted(out, key=lambda p: (p.name, p.version)))


def _lock_packages(lock: dict[str, Any]) -> dict[str, str]:
    """name@version -> integrity for every package npm installed."""
    out = {}
    for path, entry in (lock.get("packages") or {}).items():
        if not path or not isinstance(entry, dict) or "node_modules/" not in path:
            continue
        name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
        version = entry.get("version")
        if isinstance(version, str):
            out[f"{name}@{version}"] = str(entry.get("integrity") or "")
    return dict(sorted(out.items()))


def _npm_name(name: str) -> bool:
    """name or @scope/name, nothing that could step out of node_modules."""
    parts = name.split("/")
    shaped = len(parts) == 1 or (len(parts) == 2 and parts[0].startswith("@"))
    return shaped and all(part not in ("", ".", "..", "@") for part in parts)


def _install_npm(
    source: Source, folder: Path, env: Mapping[str, str], scripts: bool
) -> Installed:
    npm, node = _tool("npm", env), _tool("node", env)
    command = [npm, "install", "--prefix", str(folder), "--no-audit", "--no-fund"]
    command += ["--install-links", "--loglevel=error"]
    if not scripts:
        command.append("--ignore-scripts")
    spec = source.spec  # a path is the server's own folder's, as npx reads it
    if spec in (".", "..") or spec.startswith(("./", "../")):
        spec = str(Path(spec).resolve())
    command.append(spec)
    quiet = {**env, **REPRODUCIBLE, "npm_config_update_notifier": "false"}
    _run(command, quiet, Path.cwd(), "npm")
    dependencies = _read_json(folder / "package.json").get("dependencies") or {}
    if len(dependencies) != 1:
        raise PinError(f"npm installed {len(dependencies)} packages for {source.spec}")
    package = next(iter(dependencies))
    if not _npm_name(package):
        raise PinError(f"npm installed a package named {package!r}")
    lock = _read_json(folder / "package-lock.json")
    top = (lock.get("packages") or {}).get(f"node_modules/{package}") or {}
    home = folder / "node_modules" / package
    manifest = _read_json(home / "package.json")
    version = str(top.get("version") or manifest.get("version") or "")
    if not version:
        raise PinError(f"npm recorded no version for {package}")
    relative = _npm_bin(manifest, package, source.entry)
    script = home / relative
    if not script.is_file():
        raise PinError(f"{package}'s command {relative} is not a file")
    with script.open("rb") as handle:
        first = handle.readline(256)
    if first.startswith(b"#!") and b"node" not in first:
        raise PinError(
            f"{package}'s command {relative} is not a Node script "
            f"({first.strip().decode(errors='replace')})"
        )
    return Installed(
        version=version,
        package=package,
        command=(node, f"{ARTIFACT_TOKEN}/node_modules/{package}/{relative}")
        + source.args,
        packages=_lock_packages(lock),
        integrity=top.get("integrity"),
        lock=_lock_entries(lock),
    )


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _metadata(dist: Path) -> tuple[str, str]:
    name = version = ""
    for line in (dist / "METADATA").read_text(errors="replace").splitlines():
        if not line.strip():
            break
        key, _, value = line.partition(":")
        if key == "Name":
            name = value.strip()
        elif key == "Version":
            version = value.strip()
    return name, version


def _console_scripts(dist: Path) -> dict[str, str]:
    path = dist / "entry_points.txt"
    if not path.is_file():
        return {}
    parser = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    try:
        parser.read_string(path.read_text())
    except configparser.Error as exc:
        raise PinError(f"cannot read {path}: {exc}") from exc
    if not parser.has_section("console_scripts"):
        return {}
    return dict(parser.items("console_scripts"))


def find_python(uv: str, request: str | None, env: Mapping[str, str], cwd: Path) -> str:
    """The interpreter uv would pick, found away from any project's virtual
    environment: a server must not depend on one."""
    quiet = {k: v for k, v in env.items() if k != "VIRTUAL_ENV"}
    found = _run(
        [uv, "python", "find", *([request] if request else [])], quiet, cwd, "uv"
    )
    path = (found.strip().splitlines() or [""])[-1]
    if not os.path.isabs(path) or not os.access(path, os.X_OK):
        raise PinError(f"uv python find gave {path!r}, not an interpreter")
    return path


def _install_pypi(
    source: Source,
    folder: Path,
    env: Mapping[str, str],
    python: str | None,
    neutral: Path,
) -> Installed:
    uv = _tool("uv", env)
    interpreter = python or find_python(uv, source.python, env, neutral)
    command = [uv, "pip", "install", "--target", str(folder), "--python", interpreter]
    command += ["--compile-bytecode", source.spec, *source.extras]
    _run(command, {**env, **REPRODUCIBLE}, Path.cwd(), "uv")
    dists = sorted(folder.glob("*.dist-info"))
    packages = {}
    provider = None
    for dist in dists:
        name, version = _metadata(dist)
        packages[f"{_norm(name)}@{version}"] = ""
        target = _console_scripts(dist).get(str(source.entry))
        if target is not None and provider is None:
            provider = (name, version, target)
    if provider is None:
        raise PinError(
            f"nothing {source.spec} installed provides the command {source.entry}"
        )
    name, version, target = provider
    target = target.split("[", 1)[0].strip()
    module, _, attr = target.partition(":")
    if not module or not attr:
        raise PinError(f"{source.entry} runs {target!r}, not module:function")
    return Installed(
        version=version,
        package=_norm(name),
        command=(interpreter, "-I", "-B", "-c", LAUNCHER, ARTIFACT_TOKEN, target)
        + source.args,
        packages=dict(sorted(packages.items())),
    )


def _local(source: Source, artifact: Path, env: Mapping[str, str]) -> Installed:
    root = str(artifact)
    program = source.given[0]
    if not os.path.isabs(program):
        found = shutil.which(program, path=env.get("PATH", os.defpath))
        if found is None:
            raise PinError(f"{program} is not on PATH")
        program = os.path.abspath(found)

    def templated(arg: str) -> str:
        flag, eq, value = arg.partition("=")
        if eq and flag.startswith("-"):  # --config=/path
            return f"{flag}={templated(value)}"
        path = Path(arg).expanduser()
        if path.is_absolute() or arg.startswith(("./", "../", "~")):
            with contextlib.suppress(OSError):
                if path.exists():
                    arg = str(path.resolve())
        if arg == root or arg.startswith(root + "/"):
            return ARTIFACT_TOKEN + arg[len(root) :]
        return arg

    # The program keeps the path it was found at: resolving a link like
    # python3 -> python3.13 would break the pin at the next upgrade. Only a
    # program inside the folder is written relative to it.
    inside = templated(str(Path(program).resolve()))
    first = inside if inside.startswith(ARTIFACT_TOKEN) else program
    command = (first, *(templated(arg) for arg in source.args))
    if not any(ARTIFACT_TOKEN in arg for arg in command):
        raise PinError(
            f"nothing in the command runs from {root}: give the server's own "
            "folder with --artifact"
        )
    return Installed(version="local", package=artifact.name, command=command)


# ---- the store -----------------------------------------------------------------


def _writable(path: Path, on: bool) -> None:
    """Add or remove every write bit under ``path``, never following a link."""
    for top, dirs, files in os.walk(path, topdown=not on):
        for name in [*dirs, *files]:
            target = os.path.join(top, name)
            info = os.lstat(target)
            if stat.S_ISLNK(info.st_mode):
                continue
            mode = stat.S_IMODE(info.st_mode)
            os.chmod(target, (mode | 0o200) if on else (mode & ~0o222))
    info = os.lstat(path)
    mode = stat.S_IMODE(info.st_mode)
    os.chmod(path, (mode | 0o200) if on else (mode & ~0o222))


def _remove(folder: Path) -> None:
    if folder.exists():
        _writable(folder, True)
        shutil.rmtree(folder)
    with contextlib.suppress(OSError):  # the server's folder, once empty
        if folder.parent.name != PINS_DIR and not any(folder.parent.iterdir()):
            folder.parent.rmdir()


def _write_atomic(path: Path, doc: dict[str, Any]) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(json.dumps(doc, indent=2) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class PinStore:
    """``<home>/pins``: the signed list, its keys, what each pin came from,
    and the folders pv installed servers into."""

    def __init__(self, home: Path) -> None:
        self.root = Path(home) / PINS_DIR
        self.keys = self.root / "keys"
        self.allowlist = self.root / "allowlist.json"
        self.trust = self.keys / TRUST_FILE
        self.meta = self.root / "pins.json"
        self.installs = self.root / "installs"
        self.history = self.root / "history"
        self.log_file = self.root / "log.json"  # the fingerprint log in use
        self.log_state = self.root / "log-state.json"  # its newest tree seen

    def log_config(self) -> LogConfig | None:
        if not self.log_file.exists():
            return None
        try:
            return LogConfig.from_dict(_read_json(self.log_file))
        except (KeyError, TypeError, ValueError) as exc:
            raise PinError(f"{self.log_file} is not a log setting: {exc}") from exc

    def use_log(self, config: LogConfig | None) -> None:
        """Check every npm install against ``config``'s log from now on (None:
        stop). The tree held is kept: a log that later shows this machine a
        shorter or different history is still refused."""
        self.root.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        if config is None:
            self.log_file.unlink(missing_ok=True)
        else:
            _write_atomic(self.log_file, config.to_dict())

    def log_client(self, config: LogConfig) -> LogClient:
        return LogClient(config, self.log_state)

    def _checked(self, installed: Installed, kind: str, use_log: bool) -> Installed:
        """``installed`` with what the log said; PinError when the log could
        not vouch for it or said otherwise."""
        config = self.log_config()
        if config is None:
            return installed
        if not use_log:
            return replace(
                installed,
                log={"skipped": "--no-log"},
                log_summary="not checked: --no-log",
            )
        if kind != "npm":
            note = "PyPI packages are not in the fingerprint log yet"
            return replace(
                installed, log={"skipped": note}, log_summary=f"not checked: {note}"
            )
        try:
            report = self.log_client(config).check_npm(installed.lock)
        except LogCheckError as exc:
            raise PinError(f"the fingerprint log refuses this install: {exc}") from exc
        return replace(installed, log=report.to_dict(), log_summary=report.summary())

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True)
        with open(self.root / ".lock", "a") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def ensure(self) -> None:
        """Keys and an empty signed list, the first time."""
        self.root.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        if not (self.keys / ISSUER_KEY).exists():
            create_issuer(self.keys, PIN_ISSUER)
        if not self.allowlist.exists():
            self._sign(new_allowlist(PIN_LIST_ID, PIN_ISSUER), None)
        if not self.meta.exists():
            _write_atomic(self.meta, {"spec": META_SPEC, "servers": {}})

    def load(self) -> dict[str, Any]:
        if not self.meta.exists():
            return {"spec": META_SPEC, "servers": {}}
        doc = _read_json(self.meta)
        if not isinstance(doc, dict) or doc.get("spec") != META_SPEC:
            raise PinError(f"{self.meta} is not a {META_SPEC} file")
        return doc

    def list_doc(self) -> dict[str, Any]:
        return load_json(self.allowlist)

    def _sign(self, draft: dict[str, Any], now: datetime | None) -> dict[str, Any]:
        signed = sign(draft, issuer_signer(self.keys), valid_for=PIN_VALIDITY, now=now)
        _write_atomic(self.allowlist, signed)
        self.history.mkdir(exist_ok=True)
        _write_atomic(self.history / f"allowlist-r{signed['revision']}.json", signed)
        return signed

    def _installed(self, folder: Path | str) -> Path:
        """``folder``, if it is one pv installed a server into: a pins.json
        that names another folder is refused, not obeyed."""
        path = Path(folder).resolve()
        installs = self.installs.resolve()
        if path == installs or installs not in path.parents:
            raise PinError(f"{path} is not a folder pv installed; not deleting it")
        return path

    def _discard(self, folder: Path | str) -> None:
        _remove(self._installed(folder))

    def _staging(self, name: str) -> Path:
        holder = self.installs / name / STAGING
        self._discard(holder)  # what an interrupted install left
        folder = holder / STAGED
        folder.mkdir(parents=True)
        return folder

    def _settle(self, staging: Path, name: str, version: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._+-]", "_", version) or "unknown"
        final = self.installs / name / safe
        number = 1
        while final.exists():
            number += 1
            final = self.installs / name / f"{safe}-{number}"
        staging.rename(final)
        staging.parent.rmdir()
        return final

    def _install(
        self,
        name: str,
        source: Source,
        *,
        artifact: Path | None,
        scripts: bool,
        python: str | None,
        env: Mapping[str, str],
        use_log: bool = True,
    ) -> tuple[Installed, Path]:
        if source.kind == "local":
            if artifact is None:
                raise PinError(
                    f"{source.given[0]} is not npx or uvx, so pv cannot install it: "
                    f"pin it with: pv pin add {name} --artifact FOLDER -- COMMAND"
                )
            folder = Path(artifact).expanduser().resolve()
            if not folder.exists():
                raise PinError(f"{folder} does not exist")
            return _local(source, folder, env), folder
        if artifact is not None:
            raise PinError(
                f"--artifact is for local commands; pv installs {source.kind}"
            )
        staging = self._staging(name)
        try:
            if source.kind == "npm":
                installed = _install_npm(source, staging, env, scripts)
            else:
                installed = _install_pypi(source, staging, env, python, self.root)
            installed = self._checked(installed, source.kind, use_log)
            folder = self._settle(staging, name, installed.version).resolve()
        except BaseException:
            self._discard(staging.parent)
            raise
        _writable(folder, False)
        return installed, folder

    def _approve(
        self,
        name: str,
        source: Source,
        installed: Installed,
        folder: Path,
        approved_by: str,
        now: datetime | None,
    ) -> Pin:
        draft = approve(
            self.list_doc(),
            name=name,
            artifact=folder,
            version=installed.version,
            command=list(installed.command),
            approved_by=approved_by,
            now=now,
        )
        signed = self._sign(draft, now)
        entry = server_entry(signed, name)
        if entry is None:  # approve put it there; a list without it is a bug
            raise PinError(f"{name} is missing from the list just signed")
        meta = self.load()
        meta["servers"][name] = {
            "given": list(source.given),
            "kind": source.kind,
            "package": installed.package,
            "version": installed.version,
            "integrity": installed.integrity,
            "artifact": str(folder),
            "digest": entry["digest"],
            "packages": installed.packages,
            "pinned_at": entry["approved_at"],
        }
        if installed.log is not None:
            meta["servers"][name]["log"] = installed.log
        _write_atomic(self.meta, meta)
        return replace(
            _pin(name, meta["servers"][name], entry), log=installed.log_summary
        )

    def pin(
        self,
        name: str,
        argv: Sequence[str],
        *,
        artifact: Path | None = None,
        scripts: bool = False,
        python: str | None = None,
        approved_by: str = ADDED,
        first_use: bool = False,
        use_log: bool = True,
        env: Mapping[str, str] | None = None,
        now: datetime | None = None,
    ) -> Pin:
        """Install (or take) the server and pin it. ``first_use``: another
        process pinning it meanwhile is not an error."""
        check_name(name)
        source = parse_command(argv)
        environ = dict(os.environ if env is None else env)
        with self.locked():
            self.ensure()
            existing = self.load()["servers"].get(name)
            if existing is not None:
                if first_use:
                    return _pin(name, existing, server_entry(self.list_doc(), name))
                raise PinError(
                    f"{name} is pinned already; to change it: pv pin update {name}"
                )
            installed, folder = self._install(
                name,
                source,
                artifact=artifact,
                scripts=scripts,
                python=python,
                env=environ,
                use_log=use_log,
            )
            try:
                return self._approve(name, source, installed, folder, approved_by, now)
            except BaseException:
                if source.kind in MANAGED:
                    self._discard(folder)
                raise

    def update(
        self,
        name: str,
        argv: Sequence[str] | None = None,
        *,
        accept: Callable[[Change], bool],
        scripts: bool = False,
        python: str | None = None,
        use_log: bool = True,
        env: Mapping[str, str] | None = None,
        now: datetime | None = None,
    ) -> tuple[Change, Pin | None]:
        """Install the server again (newest files its command asks for), show
        ``accept`` what would change, and switch only if it says yes."""
        environ = dict(os.environ if env is None else env)
        with self.locked():
            meta = self.load()
            old = meta["servers"].get(name)
            if old is None:
                raise PinError(f"{name} is not pinned; pin it with: pv pin add {name}")
            given = list(argv) if argv else list(old["given"])
            source = parse_command(given)
            artifact = Path(old["artifact"]) if source.kind == "local" else None
            installed, folder = self._install(
                name,
                source,
                artifact=artifact,
                scripts=scripts,
                python=python,
                env=environ,
                use_log=use_log,
            )
            managed = source.kind in MANAGED
            try:
                found = fingerprint(folder).digest
                change = _change(name, old, installed, found, given != old["given"])
                if change.nothing or not accept(change):
                    if managed:
                        self._discard(folder)
                    return change, None
                pin = self._approve(name, source, installed, folder, UPDATED, now)
            except BaseException:
                if managed:
                    self._discard(folder)
                raise
            if old["kind"] in MANAGED and old["artifact"] != str(folder):
                self._discard(old["artifact"])
            return change, pin

    def remove(self, name: str, *, now: datetime | None = None) -> dict[str, Any]:
        with self.locked():
            meta = self.load()
            old = meta["servers"].pop(name, None)
            if old is None:
                raise PinError(f"{name} is not pinned")
            if old["kind"] in MANAGED:
                self._installed(old["artifact"])  # before anything changes
            doc = self.list_doc()
            if server_entry(doc, name) is not None:
                self._sign(revoke(doc, name), now)
            _write_atomic(self.meta, meta)
            if old["kind"] in MANAGED:  # never a folder of the user's own
                self._discard(old["artifact"])
            return dict(old)

    def pins(self) -> list[Pin]:
        meta = self.load()["servers"]
        doc = self.list_doc() if self.allowlist.exists() else {"servers": []}
        return [
            _pin(name, meta[name], entry)
            for entry in doc.get("servers", [])
            if (name := entry.get("name")) in meta
        ]

    def changed_command(
        self, name: str, command: Sequence[str]
    ) -> tuple[LaunchVerdict, list[str]] | None:
        """For a launch: a refusal, and lines for the person, when ``command``
        is not what ``name`` was pinned with. The refusal names no argument:
        an argument can hold a credential and the ledger keeps none."""
        old = self.load()["servers"].get(name)
        if old is None or not command or list(command) == old["given"]:
            return None
        doc = self.list_doc()
        result = check(doc, parse_trust(load_json(self.trust)))
        listed: dict[str, Any] = (
            {
                "allowlist_id": doc.get("allowlist_id"),
                "revision": doc.get("revision"),
                "allowlist_hash": result.content_hash,
                "issuer": doc.get("issuer"),
                "expires_at": doc.get("expires_at"),
            }
            if result.content_hash
            else {}
        )
        verdict = LaunchVerdict(
            False,
            COMMAND_CHANGED,
            f"the command for {name} is not the one it was pinned with; to accept "
            f"the new one: pv pin update {name} -- COMMAND",
            name,
            version=old.get("version"),
            approved_digest=old.get("digest"),
            **listed,
        )
        lines = [
            f"pinned: {shlex.join(old['given'])}",
            f"now:    {shlex.join(command)}",
        ]
        return verdict, lines


def prepare_launch(
    store: PinStore,
    name: str,
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[str | None, tuple[LaunchVerdict, list[str]] | None]:
    """For ``pv wrap --pin``: pin ``name`` on first use when a command is
    given, or a refusal when the command is not the pinned one. Returns a
    note for the person and the refusal, either None."""
    with store.locked():
        store.ensure()
    if store.load()["servers"].get(name) is None:
        if not command:
            return None, None  # the launch check refuses it: not on the list
        pin = store.pin(name, command, approved_by=FIRST_USE, first_use=True, env=env)
        return f"pinned {name} on first use: {pin.summary}", None
    return None, store.changed_command(name, command)


def check_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise PinError(
            f"server name {name!r}: 1-40 of a-z, 0-9, '_' and '-', starting with a "
            "letter or digit (it becomes the mcp.<name>. capability prefix)"
        )
    return name


def _pin(name: str, meta: dict[str, Any], entry: dict[str, Any] | None) -> Pin:
    entry = entry or {}
    return Pin(
        name=name,
        kind=meta["kind"],
        package=meta["package"],
        version=meta["version"],
        digest=entry.get("digest", meta.get("digest", "?")),
        entries=int(entry.get("entries", 0)),
        artifact=meta["artifact"],
        command=tuple(entry.get("command", ())),
        packages=len(meta.get("packages") or {}),
    )


def _change(
    name: str,
    old: dict[str, Any],
    new: Installed,
    digest: str,
    command_changed: bool,
) -> Change:
    def by_name(packages: dict[str, str]) -> dict[str, str]:
        out = {}
        for key in packages:
            package, _, version = key.rpartition("@")
            out[package or key] = version
        return out

    before, after = by_name(old.get("packages") or {}), by_name(new.packages)
    return Change(
        name=name,
        old_version=old["version"],
        new_version=new.version,
        old_digest=old["digest"],
        new_digest=digest,
        added=tuple(f"{p} {after[p]}" for p in sorted(set(after) - set(before))),
        removed=tuple(f"{p} {before[p]}" for p in sorted(set(before) - set(after))),
        changed=tuple(
            f"{p} {before[p]} -> {after[p]}"
            for p in sorted(set(before) & set(after))
            if before[p] != after[p]
        ),
        command_changed=command_changed,
    )
