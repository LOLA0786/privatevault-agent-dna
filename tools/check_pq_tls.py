#!/usr/bin/env python3
"""Which key exchange does a TLS endpoint choose? (ADR 0055)

    python tools/check_pq_tls.py api.example.com
    python tools/check_pq_tls.py ingress.example.com:443 opa.internal:8181 --require

Connects, sends this Python's ordinary ClientHello and reads the group the
server chose from its ServerHello, which travels unencrypted. On OpenSSL 3.5
and later that ClientHello offers hybrid ML-KEM (X25519MLKEM768) first, so the
answer is what PrivateVault's own runtime gets from the endpoint. On an
OpenSSL without ML-KEM the check cannot tell whether the endpoint has it, and
says so.

Check where TLS ends in front of the API (an ingress or a cloud load
balancer, outside the runtime's process), each upstream the runtime calls,
OPA, and each receiver gate.

Exit status: 0 every endpoint was checked (with --require, every one
completed a handshake with ML-KEM); 1 with --require, some endpoint did not;
2 some endpoint could not be checked: it was unreachable, or this Python's
OpenSSL offers no ML-KEM group.

Needs only the standard library: it loads agent_dna/pq_tls.py on its own,
not the agent_dna package, so any Python 3.12+ with this checkout runs it.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import ssl
import sys
from pathlib import Path
from types import ModuleType


def _load_pq_tls() -> ModuleType:
    path = Path(__file__).resolve().parent.parent / "agent_dna" / "pq_tls.py"
    spec = importlib.util.spec_from_file_location("pq_tls", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up here
    spec.loader.exec_module(module)
    return module


pq_tls = _load_pq_tls()

CANNOT_TELL = (
    "CANNOT TELL: this Python's OpenSSL offers no ML-KEM group, so the "
    "endpoint never had the chance to choose one; run this with a Python "
    "on OpenSSL 3.5 or later"
)


def parse_target(text: str) -> tuple[str, int]:
    """``host``, ``host:port``, ``[v6]:port`` or a bare IPv6 address."""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.removeprefix(":") or "443"
    elif text.count(":") == 1:
        host, port = text.split(":")
    else:
        host, port = text, "443"
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"not host[:port]: {text!r}")
    return host, int(port)


def outcome(report: pq_tls.Report | None, *, require: bool) -> int:
    """The exit status one endpoint's report calls for."""
    if report is None or not report.ml_kem_offered:
        return 2
    return 1 if require and pq_tls.problem(report) else 0


def _context(cafile: str | None, insecure: bool) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cafile)
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _certificate(report: pq_tls.Report, name: str, insecure: bool) -> str | None:
    if insecure:
        return "not checked (--insecure)"
    if report.error is None:
        return f"verified for {name}"
    if report.error.startswith("certificate verify failed"):
        return "NOT verified: --cafile trusts a private CA, --insecure skips it"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Report the TLS key exchange an endpoint chooses (ADR 0055)."
    )
    parser.add_argument("targets", nargs="+", type=parse_target, metavar="host[:port]")
    parser.add_argument(
        "--servername", help="name sent in SNI and checked on the certificate"
    )
    parser.add_argument("--cafile", help="trust only the CAs in this PEM file")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="skip certificate checks; the key exchange is still read",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds")
    parser.add_argument(
        "--require",
        action="store_true",
        help="exit 1 unless every endpoint completes a handshake with ML-KEM",
    )
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    status = 0
    results = []
    for host, port in args.targets:
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        name = args.servername or host
        try:
            report = pq_tls.probe(
                host,
                port,
                server_hostname=args.servername,
                context=_context(args.cafile, args.insecure),
                timeout=args.timeout,
            )
            failure = None
        except OSError as exc:
            report, failure = None, f"could not connect: {exc}"
        code = outcome(report, require=args.require)
        status = max(status, code)
        if args.json:
            results.append(
                {
                    "target": target,
                    "report": report.to_dict() if report else None,
                    "error": failure,
                    "exit": code,
                }
            )
        elif report is None:
            print(f"{target}\n  error         {failure}\n  result        NOT checked")
        else:
            certificate = _certificate(report, name, args.insecure)
            print(
                pq_tls.render(
                    report,
                    target,
                    extra=[("certificate", certificate)] if certificate else [],
                    result=None if report.ml_kem_offered else CANNOT_TELL,
                )
            )
    if args.json:
        print(json.dumps(results, indent=2))
    return status


if __name__ == "__main__":
    sys.exit(main())
