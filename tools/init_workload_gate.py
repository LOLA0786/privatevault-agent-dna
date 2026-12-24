#!/usr/bin/env python3
"""Make the keys and certificate of a workload gate, for its Helm chart.

It writes into a new directory, and prints nothing secret:

  secret.yaml     0600  the Secret the chart mounts: the gate's signing key, its
                        TLS key and certificate, PrivateVault's trust bundle, and
                        the keys for the revocation list and the alarm
  values.yaml           the part of the chart's values that belongs to it
  receipt-key.txt       the public key for auditors, as
                        tools/verify_workload_records.py takes it

    python tools/init_workload_gate.py --out gate --namespace privatevault-gate \\
        --trust-bundle trust-bundle.json --revocations-key-file feed.key

The certificate is for the chart's Service and signed by an authority made for it
alone, whose key is thrown away. It ends after five years. Run this again then, or
when a key may be known to others.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402

from agent_dna.authority_v01 import encode_public_key  # noqa: E402

_NAME = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")


def certificate(names: list[str], days: int) -> tuple[bytes, bytes, bytes]:
    """(authority, certificate, key), all PEM."""
    now = datetime.now(UTC)
    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))

    def named(name: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])

    def build(subject: x509.Name, public: ec.EllipticCurvePublicKey):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(named("PrivateVault workload gate CA"))
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
        )

    ca = (
        build(named("PrivateVault workload gate CA"), ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        build(named("workload-gate"), key.public_key())
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    return (
        ca.public_bytes(pem),
        leaf.public_bytes(pem),
        key.private_bytes(
            pem,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def provision(args: argparse.Namespace) -> Path:
    for name in (args.release, args.namespace):
        if not _NAME.fullmatch(name):
            raise ValueError(f"{name!r} is not a Kubernetes name")
    service = f"{args.release}-workload-gate"
    if len(service) > 63:
        raise ValueError("the release name is too long")
    bundle = json.loads(args.trust_bundle.read_text(encoding="utf-8"))
    if not any(
        "execution_authorization_signer" in key.get("usages", [])
        for key in bundle.get("keys", [])
    ):
        raise ValueError("the trust bundle names no key that signs permits")
    args.out.mkdir(mode=0o700)
    host = f"{service}.{args.namespace}.svc"
    ca, leaf, key = certificate([host, f"{host}.cluster.local"], args.days)
    signing = SigningKey.generate()
    data = {
        "receipt.key": bytes(signing),
        "tls.crt": leaf,
        "tls.key": key,
        "trust-bundle.json": args.trust_bundle.read_bytes(),
        "revocations.key": args.revocations_key_file.read_bytes(),
    }
    if args.alarm_key_file:
        data["alarm.key"] = args.alarm_key_file.read_bytes()
    if args.alarm_ca_file:
        data["alarm-ca.pem"] = args.alarm_ca_file.read_bytes()
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": f"{service}-keys", "namespace": args.namespace},
        "type": "Opaque",
        "data": {name: base64.b64encode(raw).decode() for name, raw in data.items()},
    }
    # JSON is YAML, and needs no library to write.
    _write(args.out / "secret.yaml", json.dumps(secret, indent=2) + "\n", 0o600)
    values = {
        "caBundle": base64.b64encode(ca).decode(),
        "secretName": f"{service}-keys",
        "receiptKeyId": args.key_id,
    }
    _write(args.out / "values.yaml", json.dumps(values, indent=2) + "\n", 0o644)
    public = f"{args.key_id}={encode_public_key(signing)}\n"
    _write(args.out / "receipt-key.txt", public, 0o644)
    return Path(args.out)


def _write(path: Path, text: str, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        file.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True, help="a new directory")
    parser.add_argument("--release", default="pv", help="name of the Helm release")
    parser.add_argument("--namespace", required=True, help="where the gate will run")
    parser.add_argument("--trust-bundle", type=Path, required=True)
    parser.add_argument("--revocations-key-file", type=Path, required=True)
    parser.add_argument("--alarm-key-file", type=Path)
    parser.add_argument("--alarm-ca-file", type=Path, help="if its CA is a private one")
    parser.add_argument("--key-id", default="gate-01")
    parser.add_argument("--days", type=int, default=1825)
    args = parser.parse_args(argv)
    try:
        out = provision(args)
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {out}/secret.yaml, values.yaml and receipt-key.txt")
    print("give receipt-key.txt to whoever checks the records")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
