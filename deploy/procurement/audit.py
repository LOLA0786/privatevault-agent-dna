"""Sign both exports as one envelope. Verify against independent public keys."""

import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from nacl.signing import VerifyKey

from agent_dna.export_manifest import verify_export_manifest

from .store import encode, event, now


def combine(store, session, runtime, signer):
    with store.tx() as db:
        event(
            db,
            "audit_export",
            actor=store.users[session["uid"]],
            auth_time=session["auth"],
        )
        events = b"".join(
            (encode(dict(seq=n, **json.loads(data))) + "\n").encode()
            for n, data in db.execute("SELECT seq,data FROM events ORDER BY seq")
        )
    files = {"identity.jsonl": events, "runtime.zip": runtime}
    doc = encode(
        dict(
            spec="pv-pilot-export/1",
            at=now(),
            sha256={k: sha256(v).hexdigest() for k, v in files.items()},
        )
    ).encode()
    data = BytesIO()
    with ZipFile(data, "w", ZIP_DEFLATED) as out:
        out.writestr("manifest.json", doc)
        out.writestr("manifest.sig", signer.sign(doc).signature)
        for k, v in files.items():
            out.writestr(k, v)
    return data.getvalue()


def exact(z, names):
    if (
        sorted(z.namelist()) != sorted(names)
        or sum(i.file_size for i in z.infolist()) > 100_000_000
    ):
        raise ValueError("Unexpected or oversized archive")


def verify(source, identity_key, receipt_key):
    if len(bytes.fromhex(receipt_key)) != 32:
        raise ValueError("Pin a receipt key")
    with ZipFile(source) as z:
        exact(z, ["manifest.json", "manifest.sig", "runtime.zip", "identity.jsonl"])
        doc = z.read("manifest.json")
        VerifyKey(bytes.fromhex(identity_key)).verify(doc, z.read("manifest.sig"))
        manifest = json.loads(doc)
        if manifest["spec"] != "pv-pilot-export/1" or manifest["sha256"] != {
            k: sha256(z.read(k)).hexdigest() for k in ("identity.jsonl", "runtime.zip")
        }:
            raise ValueError("Unexpected manifest or content")
        rows = z.read("identity.jsonl").splitlines()
        if not rows or any(json.loads(r)["seq"] != i for i, r in enumerate(rows, 1)):
            raise ValueError("Event sequence missing")
        with (
            ZipFile(BytesIO(z.read("runtime.zip"))) as inner,
            TemporaryDirectory() as td,
        ):
            exact(inner, ["records.jsonl", "manifest.json"])
            path = Path(td) / "records.jsonl"
            path.write_bytes(inner.read("records.jsonl"))
            result = verify_export_manifest(
                json.loads(inner.read("manifest.json")),
                path,
                trusted_keys=[receipt_key],
            )
            if not result["custody_verified"]:
                raise ValueError("Runtime export refused")
        return len(rows)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("--identity-key", required=True)
    parser.add_argument("--receipt-key", required=True)
    args = parser.parse_args()
    print(
        "Both manifests verified. Identity events",
        verify(args.archive, args.identity_key, args.receipt_key),
    )
