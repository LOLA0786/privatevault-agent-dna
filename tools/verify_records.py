#!/usr/bin/env python3
"""
Independent verifier for decision/execution JSONL audit files.

Chain verification uses only the Python standard library and does not
import agent_dna. Trusted signature verification is optional and requires
PyNaCl, the same maintained Ed25519 implementation used by the signer.
Checking the post-quantum half of a hybrid checkpoint or manifest signature
(--trusted-pq-key-id) requires the cryptography package with ML-DSA, the
implementation the signer uses (ADR 0050).

Checks:
  1.  Every line is strict JSON (NaN/Infinity rejected).
  2.  Every record carries EXACTLY the DRP field set for its kind --
      unknown fields and missing fields both fail (a stripped-and-
      rehashed record is internally consistent; the field set is what
      catches it).
  3.  record_hash equals sha256 of the canonical payload (all fields
      except record_hash, sorted keys, compact separators), and both
      record_hash and prev_hash are 64 lowercase hex.
  4.  decision_id and event_id are unique file-wide (duplicates fail;
      references bind to the FIRST occurrence).
  5.  kind=="decision": per agent, in file order, prev_hash equals the
      previous decision's record_hash. The FIRST record of an agent
      establishes that agent's origin: 64 zeros = genesis, anything
      else = external provenance anchor (drp/0.1 anchor rule).
      Anchored agents are REPORTED -- the file proves continuity from
      the anchor; anchor authenticity is attested out of band.
  6.  Lineage: a non-null parent_decision must reference a decision
      seen EARLIER, belonging to the SAME agent, whose record_hash
      equals this record's prev_hash (i.e. the immediate prior
      decision), and exactly one "follows" edge must target it. A null
      parent_decision forbids "follows" edges.
  7.  Enums: decision in {allow, require_approval, block}; execution
      status in {ok, error, refused, indeterminate}.
      Optional response_digest (sha256:<hex>) is allowed on execution
      events and is hashed with the payload when present.
  8.  kind=="execution": prev_hash equals the referenced decision's
      record_hash; the decision must appear earlier; the execution's
      agent_id must equal the decision's; at most one execution per
      decision; "resulted_in" edges must target decision_ref.
  9.  ENFORCEMENT DIVERGENCE: an execution with status "ok" whose
      decision was "block" fails -- the runtime refused and the world
      executed anyway.
  10. When detached envelopes and trusted keys are supplied, every decision
      AND every execution event must have exactly one valid envelope signed
      by a trusted key. (--allow-unsigned-executions relaxes this for legacy
      exports; signed ones are still checked.) An envelope is Ed25519 over
      the ASCII hex of the record hash, or bound hybrid Ed25519+ML-DSA-65
      (binding "pv-hybrid-envelope/2", as in check 13): both halves over one
      message naming the hash and both keys, checked whole. With
      --trusted-pq-key-id a hybrid envelope's ML-DSA key must be pinned; with
      --require-hybrid-records every envelope must be hybrid.
  11. Duplicate JSON object keys are rejected, and an export with no
      records fails. A number that overflows to infinity (1e999) is
      rejected like the NaN/Infinity literals, and a line that is JSON
      but not an object fails with a message. JSON nested too deep to
      parse, in any input, fails as invalid rather than crashing.
  12. COMPLETENESS: with --checkpoint, the export must EXTEND the
      checkpoint -- its first record_count records must reproduce the
      checkpoint's log_head (sha256 accumulator over record hashes in
      file order), its counts and every agent's chain head. Checks 1-10
      cannot see a record removed from the END of a chain, a whole agent
      removed, or an execution event removed; this one does. With
      trusted keys the checkpoint must carry a valid Ed25519 signature
      from one of them. Without --checkpoint the output states that
      completeness was NOT verified.
  13. POST-QUANTUM ORIGIN: a checkpoint may carry a hybrid
      Ed25519+ML-DSA-65 signature. With --trusted-pq-key-id the checkpoint
      MUST be hybrid and BOTH halves must verify, the ML-DSA half under the
      context "pv-hybrid-envelope/1" and a pinned key id (sha256 of the raw
      public key); an Ed25519-only checkpoint then fails, which is what
      stops a signature stripped back to its classical half. Without
      --trusted-pq-key-id the Ed25519 half is checked and the output says
      the post-quantum half was NOT verified. A BOUND hybrid signature
      (binding "pv-hybrid-envelope/2") is checked whole, pinned or not: both
      halves sign "pv-hybrid-envelope/2" 0x00 || hash || Ed25519 key || ML-DSA
      key id, ML-DSA with an empty context, so a half stripped off or paired
      with another key fails; without a pin the output says the ML-DSA key
      is NOT PINNED.
  14. MERKLE ROOT: a pv-checkpoint/2 checkpoint also names its log
      ("origin") and commits to the RFC 9162 Merkle root of the same record
      hashes in the same order ("root_hash"); the first record_count records
      must reproduce it. That root is what inclusion proofs
      (verify_inclusion.py) and witnesses' consistency proofs check against.
  15. WITNESSES: --checkpoint may be a publisher bundle {"checkpoint",
      "cosignatures"}. With --witness-key name=<Ed25519>[:<ML-DSA key id>]
      and --min-witnesses K, at least K pinned witnesses must have
      countersigned exactly this checkpoint (origin, size, root, hash), each
      signature checked like a checkpoint's. A witness countersigns only a
      checkpoint that extends the last one it saw.
  16. CUSTODY: with --manifest (the manifest.json from GET
      /v1/audit/export/signed), the records file must be exactly the file the
      manifest describes: its SHA-256 and its record count. With trusted keys
      the manifest must be signed by one of them, checked like a checkpoint's
      signature, so --trusted-pq-key-id makes it a hybrid Ed25519+ML-DSA-65
      signature with both halves valid (ADR 0057). Custody says who exported
      this file and when; it does not replace origin (check 10) or
      completeness (check 12). --trusted-key may come with --manifest alone.

The output also states whether ORIGIN was verified: without envelopes and
a trusted key, a history rewritten and rehashed end to end is internally
consistent and passes checks 1-9.

Exit codes: 0 pass, 1 fail, 2 usage.
Usage:
  python3 verify_records.py <records.jsonl>
  python3 verify_records.py <records.jsonl> \
      --envelopes <envelopes.jsonl> --trusted-key <public-key-hex> \
      --checkpoint <checkpoint.json>
  python3 verify_records.py <records.jsonl> \
      --envelopes <envelopes.jsonl> --trusted-key <public-key-hex> \
      --checkpoint <checkpoint.json> --trusted-pq-key-id <ml-dsa-key-id>
  python3 verify_records.py records.jsonl --manifest manifest.json \
      --trusted-key <public-key-hex> --trusted-pq-key-id <ml-dsa-key-id>
  python3 verify_records.py <records.jsonl> \
      --envelopes <envelopes.jsonl> --trusted-key <public-key-hex> \
      --trusted-pq-key-id <ml-dsa-key-id> --require-hybrid-records
"""

import argparse
import hashlib
import json
import re
import sys
import time

GENESIS_HASH = "0" * 64
HEX64 = re.compile(r"[0-9a-f]{64}\Z")

DECISION_FIELDS_COMMON = frozenset(
    {
        "kind",
        "protocol_version",
        "decision_id",
        "parent_decision",
        "agent_id",
        "capability",
        "decision",
        "triggered_by",
        "reason",
        "severity",
        "drift_score",
        "evidence",
        "evidence_strength",
        "arguments_digest",
        "outcome",
        "request_id",
        "goal",
        "intent",
        "policy_id",
        "approval_ref",
        "receipt_ref",
        "edges",
        "timestamp",
        "prev_hash",
        "record_hash",
    }
)
# drp/0.1: audit-only; digests must be absent.
DECISION_FIELDS_V01 = DECISION_FIELDS_COMMON
# drp/0.2: mintable; both digests required (derive-only at seal time).
DECISION_FIELDS_V02 = DECISION_FIELDS_COMMON | {
    "action_digest",
    "dispatch_context_digest",
}
# Back-compat alias for importers/tests that still name DECISION_FIELDS.
DECISION_FIELDS = DECISION_FIELDS_V01
SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
EXECUTION_FIELDS = frozenset(
    {
        "kind",
        "protocol_version",
        "event_id",
        "agent_id",
        "decision_ref",
        "status",
        "detail",
        "edges",
        "timestamp",
        "prev_hash",
        "record_hash",
    }
)
DECISION_ENUM = {"allow", "require_approval", "block"}
STATUS_ENUM = {"ok", "error", "refused", "indeterminate"}
EXECUTION_OPTIONAL_FIELDS = frozenset({"response_digest"})
ENVELOPE_FIELDS = frozenset(
    {
        "envelope_id",
        "algorithm",
        "signed_hash",
        "signature",
        "public_key",
        "key_id",
    }
)
HEX128 = re.compile(r"[0-9a-f]{128}\Z")
# Hybrid checkpoint signatures (ADR 0050): the Ed25519 envelope plus an
# ML-DSA-65 half over the same signed_hash, under a fixed FIPS 204 context.
HYBRID_ALGORITHM = "Ed25519+ML-DSA-65"
PQ_CONTEXT = b"pv-hybrid-envelope/1"
HYBRID_ENVELOPE_FIELDS = ENVELOPE_FIELDS | {
    "pq_public_key",
    "pq_key_id",
    "pq_signature",
}
PQ_PUBLIC_KEY_HEX = re.compile(r"[0-9a-f]{3904}\Z")  # 1,952-byte ML-DSA-65 key
PQ_SIGNATURE_HEX = re.compile(r"[0-9a-f]{6618}\Z")  # 3,309-byte ML-DSA-65 sig
# Bound hybrid envelope (pv-hybrid-envelope/2): both halves sign
# BOUND_PREFIX || hash || Ed25519 key || ML-DSA key id, ML-DSA with an empty
# context, so neither half can be stripped off or re-paired with another key.
BOUND_BINDING = "pv-hybrid-envelope/2"
BOUND_ENVELOPE_FIELDS = HYBRID_ENVELOPE_FIELDS | {"binding"}
BOUND_PREFIX = BOUND_BINDING.encode() + b"\x00"


def _reject_nonfinite(token):
    raise ValueError(f"non-finite number {token!r} is not valid JSON")


def _finite_float(token):
    # "1e999" is valid JSON grammar but parses to inf; parse_constant only
    # sees the NaN/Infinity literals.
    value = float(token)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError(f"non-finite number {token!r} is not valid JSON")
    return value


CHECKPOINT_SPEC = "pv-checkpoint/1"
LOG_GENESIS = hashlib.sha256(b"pv-log/1").hexdigest()
CHECKPOINT_FIELDS = frozenset(
    {
        "spec",
        "checkpoint_id",
        "created_at",
        "record_count",
        "decision_count",
        "execution_count",
        "log_head",
        "agents",
        "checkpoint_hash",
        "signature",
    }
)


CHECKPOINT_SPEC_V2 = "pv-checkpoint/2"
CHECKPOINT_FIELDS_V2 = CHECKPOINT_FIELDS | {"origin", "root_hash"}
BUNDLE_FIELDS = frozenset({"checkpoint", "cosignatures"})
MANIFEST_FIELDS = frozenset(
    {
        "manifest_id",
        "exported_file_hash",
        "exported_at",
        "requested_by",
        "record_count",
        "signature",
    }
)
COSIGNATURE_SPEC = "pv-witness-cosignature/1"
COSIGNATURE_FIELDS = frozenset(
    {
        "spec",
        "witness",
        "origin",
        "tree_size",
        "root_hash",
        "checkpoint_hash",
        "witnessed_at",
        "cosignature_hash",
        "signature",
    }
)


def _merkle_leaf(record_hash: str) -> bytes:
    """RFC 9162 leaf: sha256(0x00 || the record_hash's 32 bytes)."""
    return hashlib.sha256(b"\x00" + bytes.fromhex(record_hash)).digest()


def _merkle_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 9162 MTH over leaf hashes; sha256("") for no leaves."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split << 1 < len(leaves):
        split <<= 1
    return _merkle_node(_merkle_root(leaves[:split]), _merkle_root(leaves[split:]))


def _merkle_verify_inclusion(
    leaf: bytes, index: int, size: int, proof: list[bytes], root: bytes
) -> bool:
    """RFC 9162 2.1.3.2 inclusion proof verification."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _merkle_node(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _merkle_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _load_checkpoint_file(path: str) -> tuple[dict, list | None]:
    """(checkpoint, cosignatures or None) from a checkpoint file or a
    publisher bundle {"checkpoint", "cosignatures"}. Raises ValueError."""
    with open(path, encoding="utf-8") as source:
        loaded = json.loads(
            source.read(),
            parse_constant=_reject_nonfinite,
            parse_float=_finite_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    if not isinstance(loaded, dict):
        raise ValueError("expected a JSON object")
    if "checkpoint" not in loaded:
        return loaded, None
    if set(loaded) != BUNDLE_FIELDS:
        raise ValueError("a bundle holds exactly checkpoint and cosignatures")
    checkpoint, cosignatures = loaded["checkpoint"], loaded["cosignatures"]
    if not isinstance(checkpoint, dict) or not isinstance(cosignatures, list):
        raise ValueError("a bundle's checkpoint is an object, cosignatures a list")
    return checkpoint, cosignatures


def _witness_key(value: str) -> tuple[str, tuple[str, frozenset]]:
    """name=<ed25519 hex>[:<ml-dsa key id>] for --witness-key."""
    name, _, keys = value.partition("=")
    ed25519, _, pq = keys.partition(":")
    if not name or not HEX64.match(ed25519) or (pq and not HEX64.match(pq)):
        raise argparse.ArgumentTypeError(
            "witness keys are name=<64 hex Ed25519 key>[:<64 hex ML-DSA key id>]"
        )
    return name, (ed25519, frozenset([pq]) if pq else frozenset())


def _cosignature_problem(cosignature, checkpoint: dict, keys) -> str | None:
    if not isinstance(cosignature, dict) or set(cosignature) != COSIGNATURE_FIELDS:
        return "is not a pv-witness-cosignature/1 object"
    if cosignature["spec"] != COSIGNATURE_SPEC:
        return f"spec is not {COSIGNATURE_SPEC}"
    if (
        cosignature["origin"] != checkpoint.get("origin")
        or cosignature["checkpoint_hash"] != checkpoint.get("checkpoint_hash")
        or cosignature["tree_size"] != checkpoint.get("record_count")
        or cosignature["root_hash"] != checkpoint.get("root_hash")
    ):
        return "countersigns another checkpoint"
    body = {
        k: v
        for k, v in cosignature.items()
        if k not in ("cosignature_hash", "signature")
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(
        COSIGNATURE_SPEC.encode() + b":" + canonical.encode()
    ).hexdigest()
    if cosignature["cosignature_hash"] != digest:
        return "cosignature_hash mismatch (contents were altered)"
    ed25519, pq_ids = keys
    problem, _ = _checkpoint_signature(
        {"checkpoint_hash": digest, "signature": cosignature["signature"]},
        frozenset([ed25519]),
        pq_ids,
    )
    return problem


def _witness_summary(
    checkpoint: dict, cosignatures, witness_keys: dict, min_witnesses: int
) -> tuple[list[str], str]:
    """(failures, summary): how many pinned witnesses countersigned exactly
    this checkpoint, against how many are required."""
    if checkpoint.get("spec") != CHECKPOINT_SPEC_V2:
        return [f"witnesses countersign {CHECKPOINT_SPEC_V2} checkpoints only"], ""
    valid, failures = [], []
    for cosignature in cosignatures or []:
        name = cosignature.get("witness") if isinstance(cosignature, dict) else None
        if name not in witness_keys:
            continue  # a witness nobody pinned counts for nothing
        if name in valid:
            continue
        problem = _cosignature_problem(cosignature, checkpoint, witness_keys[name])
        if problem is None:
            valid.append(name)
        else:
            failures.append(f"witness {name}'s cosignature {problem}")
    summary = f"{len(valid)} of {min_witnesses} required ({', '.join(valid) or 'none'})"
    if len(valid) < min_witnesses:
        failures.append(
            f"NOT WITNESSED -- {len(valid)} pinned witness(es) countersigned this "
            f"checkpoint, {min_witnesses} required"
        )
        return failures, summary
    return [], summary


def _manifest_shape_problem(manifest) -> str | None:
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        return "is not an export manifest (unexpected or missing fields)"
    if not isinstance(manifest["manifest_id"], str) or not manifest["manifest_id"]:
        return "has no manifest_id"
    if not isinstance(manifest["exported_file_hash"], str) or not HEX64.match(
        manifest["exported_file_hash"]
    ):
        return "exported_file_hash is not 64 lowercase hex"
    if not _is_count(manifest["record_count"]):
        return "record_count is not a count"
    exported_at = manifest["exported_at"]
    if isinstance(exported_at, bool) or not isinstance(exported_at, (int, float)):
        return "exported_at is not a number"
    if manifest["requested_by"] is not None and not isinstance(
        manifest["requested_by"], str
    ):
        return "requested_by is neither a string nor null"
    if manifest["signature"] is not None and not isinstance(
        manifest["signature"], dict
    ):
        return "signature is neither an object nor null"
    return None


def _manifest_hash(manifest: dict) -> str:
    # agent_dna.export_manifest.ExportManifest._content_hash: every field
    # but the signature, sorted keys, compact separators, untagged.
    body = {k: v for k, v in manifest.items() if k != "signature"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _utc(seconds) -> str:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))
    except (OverflowError, OSError, ValueError):
        return f"at {seconds!r}"


def _verify_manifest(
    path: str, records_path: str, total: int, trusted_keys, trusted_pq_key_ids
) -> tuple[list[str], str]:
    """Check 16, CUSTODY: (failures, summary) for one export manifest."""
    try:
        with open(path, encoding="utf-8") as source:
            manifest = json.loads(
                source.read(),
                parse_constant=_reject_nonfinite,
                parse_float=_finite_float,
                object_pairs_hook=_reject_duplicate_keys,
            )
    except (OSError, ValueError, RecursionError) as exc:
        return [f"manifest {path}: cannot be read ({exc})"], "manifest unreadable"
    problem = _manifest_shape_problem(manifest)
    if problem is not None:
        return [f"manifest {path} {problem}"], "not an export manifest"
    name = manifest["manifest_id"]
    failures = []
    matches = _file_sha256(records_path) == manifest["exported_file_hash"]
    if not matches:
        failures.append(
            f"manifest {name} describes another file: the records file's "
            "SHA-256 differs (altered after export, or a different export)"
        )
    if manifest["record_count"] != total:
        matches = False
        failures.append(
            f"manifest {name} lists {manifest['record_count']} records; "
            f"the file has {total}"
        )
    if not trusted_keys:
        signed = (
            "UNSIGNED -- it proves nothing about who exported the file"
            if manifest["signature"] is None
            else "signature NOT VERIFIED -- no --trusted-key supplied"
        )
    else:
        problem, how = _checkpoint_signature(
            {
                "checkpoint_hash": _manifest_hash(manifest),
                "signature": manifest["signature"],
            },
            trusted_keys,
            trusted_pq_key_ids,
        )
        if problem is not None:
            failures.append(f"manifest {name} {problem}")
            signed = "signature REFUSED"
        else:
            signed = "signed by a trusted key (" + (how or "Ed25519 only") + ")"
    who = manifest["requested_by"] or "an unnamed requester"
    summary = (
        f"manifest {name} ({manifest['record_count']} records, exported "
        f"{_utc(manifest['exported_at'])} for {who}): this file "
        + ("matches it" if matches else "does NOT match it")
        + f", {signed}"
    )
    return failures, summary


def _advance(head: str, record_hash: str) -> str:
    return hashlib.sha256((head + record_hash).encode()).hexdigest()


def _checkpoint_hash(checkpoint: dict) -> str:
    body = {
        k: v for k, v in checkpoint.items() if k not in ("checkpoint_hash", "signature")
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    spec = checkpoint.get("spec")
    tag = CHECKPOINT_SPEC_V2 if spec == CHECKPOINT_SPEC_V2 else CHECKPOINT_SPEC
    return hashlib.sha256(tag.encode() + b":" + canonical.encode()).hexdigest()


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _pq_half_problem(  # noqa: C901 - ordered validation checklist
    envelope: dict, trusted_pq_key_ids
) -> str | None:
    """None when the ML-DSA half of a hybrid signature is shaped right and,
    when keys are pinned, signed by one of them; else the reason."""
    expected = (
        BOUND_ENVELOPE_FIELDS if "binding" in envelope else HYBRID_ENVELOPE_FIELDS
    )
    if "binding" in envelope and envelope["binding"] != BOUND_BINDING:
        return f"hybrid signature has an unknown binding {envelope['binding']!r}"
    if set(envelope) != expected:
        return "hybrid signature has unexpected or missing fields"
    public_key = envelope.get("pq_public_key")
    signature = envelope.get("pq_signature")
    if not isinstance(public_key, str) or not PQ_PUBLIC_KEY_HEX.match(public_key):
        return "pq_public_key is not an ML-DSA-65 public key (3,904 lowercase hex)"
    if not isinstance(signature, str) or not PQ_SIGNATURE_HEX.match(signature):
        return "pq_signature is not an ML-DSA-65 signature (6,618 lowercase hex)"
    key_id = hashlib.sha256(bytes.fromhex(public_key)).hexdigest()
    if envelope.get("pq_key_id") != key_id:
        return "pq_key_id is not the sha256 of pq_public_key"
    if not trusted_pq_key_ids:
        return None  # shape only; the caller reports the half as not verified
    if key_id not in trusted_pq_key_ids:
        return f"is co-signed by untrusted ML-DSA key {key_id}"
    return _mldsa_problem(
        public_key, signature, envelope["signed_hash"].encode(), PQ_CONTEXT
    )


def _mldsa_problem(
    public_key: str, signature: str, message: bytes, context: bytes
) -> str | None:
    """None when the ML-DSA-65 signature verifies, else the reason."""
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        return (
            "cannot be checked: the post-quantum half requires the "
            "cryptography package with ML-DSA support"
        )
    try:
        verifier = MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public_key))
    except UnsupportedAlgorithm:
        return "cannot be checked: this cryptography build has no ML-DSA"
    except ValueError:
        return "pq_public_key is not a valid ML-DSA-65 public key"
    try:
        verifier.verify(bytes.fromhex(signature), message, context)
    except (InvalidSignature, ValueError):
        return "has an invalid ML-DSA-65 signature" + (
            " over the bound message" if not context else ""
        )
    return None


def _ed25519_problem(public_key: str, signature: str, message: bytes) -> str | None:
    """None when the Ed25519 signature verifies, else the reason."""
    try:
        from nacl.encoding import HexEncoder
        from nacl.exceptions import BadSignatureError
        from nacl.signing import VerifyKey
    except ImportError:
        return "cannot be checked: trusted signature verification requires PyNaCl"
    try:
        VerifyKey(public_key, encoder=HexEncoder).verify(
            message, bytes.fromhex(signature)
        )
    except (BadSignatureError, ValueError):
        return "has an invalid Ed25519 signature"
    return None


def _bound_signature(
    envelope: dict, covered_hash, trusted_keys, trusted_pq_key_ids
) -> tuple[str | None, str]:
    """Check a bound (pv-hybrid-envelope/2) signature whole: both halves over
    one message naming the hash and both keys, pinned or not."""
    problem = _pq_half_problem(envelope, frozenset())  # shape and key id only
    if problem is not None:
        return problem, ""
    signed_hash = envelope.get("signed_hash")
    if signed_hash != covered_hash or not HEX64.match(str(signed_hash)):
        return "signature covers a different hash", ""
    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    if not isinstance(public_key, str) or not HEX64.match(public_key):
        return "signature public_key is not 64 lowercase hex", ""
    if not isinstance(signature, str) or not HEX128.match(signature):
        return "signature is not 128 lowercase hex", ""
    if public_key not in trusted_keys:
        return f"is signed by untrusted key {public_key}", ""
    key_id = envelope["pq_key_id"]
    if trusted_pq_key_ids and key_id not in trusted_pq_key_ids:
        return f"is co-signed by untrusted ML-DSA key {key_id}", ""
    message = (
        BOUND_PREFIX
        + bytes.fromhex(signed_hash)
        + bytes.fromhex(public_key)
        + bytes.fromhex(key_id)
    )
    problem = _ed25519_problem(public_key, signature, message)
    if problem is not None:
        return problem + (" over the bound message" if "invalid" in problem else ""), ""
    problem = _mldsa_problem(
        envelope["pq_public_key"], envelope["pq_signature"], message, b""
    )
    if problem is not None:
        return problem, ""
    if trusted_pq_key_ids:
        return (
            None,
            f"{HYBRID_ALGORITHM} bound, both halves verified, ML-DSA key pinned",
        )
    return None, (
        f"{HYBRID_ALGORITHM} bound, both halves verified; the ML-DSA-65 key is "
        "NOT PINNED -- only the Ed25519 key vouches for it, so supply "
        "--trusted-pq-key-id for post-quantum assurance"
    )


def _checkpoint_signature(  # noqa: C901 - ordered validation checklist
    checkpoint: dict, trusted_keys, trusted_pq_key_ids=frozenset()
) -> tuple[str | None, str]:
    """(None, how it was signed) when valid and trusted, else (reason, "")."""
    envelope = checkpoint.get("signature")
    if not isinstance(envelope, dict):
        return "is unsigned", ""
    algorithm = envelope.get("algorithm")
    if algorithm == HYBRID_ALGORITHM and "binding" in envelope:
        return _bound_signature(
            envelope,
            checkpoint.get("checkpoint_hash"),
            trusted_keys,
            trusted_pq_key_ids,
        )
    if algorithm == "Ed25519":
        if trusted_pq_key_ids:
            return (
                "is signed with Ed25519 only; --trusted-pq-key-id requires a "
                f"hybrid {HYBRID_ALGORITHM} signature",
                "",
            )
    elif algorithm == HYBRID_ALGORITHM:
        problem = _pq_half_problem(envelope, frozenset())
        if problem is not None:
            return problem, ""
    else:
        return "has an unsupported signature algorithm", ""
    if envelope.get("signed_hash") != checkpoint.get("checkpoint_hash"):
        return "signature covers a different hash", ""
    public_key = envelope.get("public_key")
    signature = envelope.get("signature")
    if not isinstance(public_key, str) or not HEX64.match(public_key):
        return "signature public_key is not 64 lowercase hex", ""
    if not isinstance(signature, str) or not HEX128.match(signature):
        return "signature is not 128 lowercase hex", ""
    if public_key not in trusted_keys:
        return f"is signed by untrusted key {public_key}", ""
    problem = _ed25519_problem(public_key, signature, envelope["signed_hash"].encode())
    if problem is not None:
        return problem, ""
    if algorithm == "Ed25519":
        return None, ""
    if not trusted_pq_key_ids:
        return None, (
            "Ed25519 half only; the ML-DSA-65 half was NOT VERIFIED "
            "-- no --trusted-pq-key-id supplied"
        )
    problem = _pq_half_problem(envelope, trusted_pq_key_ids)
    if problem is not None:
        return problem, ""
    return None, f"{HYBRID_ALGORITHM}, both halves verified"


def _verify_checkpoint(  # noqa: C901 - ordered validation checklist
    path: str,
    log: list[tuple[str, str, str]],
    trusted_keys,
    trusted_pq_key_ids=frozenset(),
    witness_keys=None,
    min_witnesses: int = 0,
) -> tuple[list[str], str]:
    """Check that the export extends one checkpoint.

    ``log`` is (record_hash, kind, agent_id) for every record in file order.
    Returns (failures, one-line summary).
    """
    label = f"checkpoint {path}"
    try:
        checkpoint, cosignatures = _load_checkpoint_file(path)
    except (OSError, ValueError, RecursionError) as exc:
        return [f"{label}: unreadable ({exc})"], "unreadable"

    failures = []
    v2 = checkpoint.get("spec") == CHECKPOINT_SPEC_V2
    fields = CHECKPOINT_FIELDS_V2 if v2 else CHECKPOINT_FIELDS
    unknown = set(checkpoint) - fields
    missing = fields - set(checkpoint)
    if unknown:
        failures.append(f"{label}: unknown field(s) {sorted(unknown)}")
    if missing:
        failures.append(f"{label}: missing field(s) {sorted(missing)}")
        return failures, "malformed"
    if checkpoint["spec"] not in (CHECKPOINT_SPEC, CHECKPOINT_SPEC_V2):
        failures.append(
            f"{label}: spec {checkpoint['spec']!r} is not {CHECKPOINT_SPEC} "
            f"or {CHECKPOINT_SPEC_V2}"
        )
    if v2 and not (
        isinstance(checkpoint["origin"], str)
        and checkpoint["origin"]
        and isinstance(checkpoint["root_hash"], str)
        and HEX64.match(checkpoint["root_hash"])
    ):
        failures.append(f"{label}: malformed origin or root_hash")
        return failures, "malformed"
    counts = [
        checkpoint[k] for k in ("record_count", "decision_count", "execution_count")
    ]
    agents = checkpoint["agents"]
    if (
        not all(_is_count(c) for c in counts)
        or not isinstance(checkpoint["log_head"], str)
        or not HEX64.match(checkpoint["log_head"])
        or not isinstance(agents, dict)
        or not all(
            isinstance(a, dict)
            and set(a) == {"decisions", "head"}
            and _is_count(a["decisions"])
            and isinstance(a["head"], str)
            for a in agents.values()
        )
    ):
        failures.append(f"{label}: malformed counts, log_head or agents")
        return failures, "malformed"
    if _checkpoint_hash(checkpoint) != checkpoint["checkpoint_hash"]:
        failures.append(f"{label}: checkpoint_hash mismatch (contents were altered)")
        return failures, "altered"

    signed = "unsigned, origin not verified"
    if trusted_keys:
        problem, how = _checkpoint_signature(
            checkpoint, trusted_keys, trusted_pq_key_ids
        )
        if problem is not None:
            failures.append(f"{label}: {problem}")
        else:
            signed = "signed by a trusted key" + (f" ({how})" if how else "")

    count, decision_count, execution_count = counts
    cid = checkpoint["checkpoint_id"]
    if len(log) < count:
        failures.append(
            f"{label}: INCOMPLETE EXPORT -- checkpoint {cid} covers {count} "
            f"records, the export has {len(log)}; {count - len(log)} record(s) "
            "are missing"
        )
        return failures, "export is shorter than the checkpoint"

    head = LOG_GENESIS
    seen_decisions = seen_executions = 0
    seen_agents: dict[str, dict] = {}
    for record_hash, kind, agent in log[:count]:
        head = _advance(head, record_hash)
        if kind == "execution":
            seen_executions += 1
        else:
            seen_decisions += 1
            entry = seen_agents.setdefault(agent, {"decisions": 0, "head": ""})
            entry["decisions"] += 1
            entry["head"] = record_hash

    if head != checkpoint["log_head"]:
        failures.append(
            f"{label}: INCOMPLETE OR ALTERED EXPORT -- the first {count} records "
            f"do not reproduce checkpoint {cid} (log_head mismatch): records "
            "present at the checkpoint were removed, reordered or replaced"
        )
        for agent in sorted(set(agents) - set(seen_agents)):
            failures.append(
                f"{label}: agent {agent!r} is in the checkpoint, not the export"
            )
        for agent in sorted(set(agents) & set(seen_agents)):
            if agents[agent] != seen_agents[agent]:
                failures.append(
                    f"{label}: agent {agent!r} had {agents[agent]['decisions']} "
                    f"decision(s) at the checkpoint, the export shows "
                    f"{seen_agents[agent]['decisions']} in that range"
                )
        if seen_executions != execution_count:
            failures.append(
                f"{label}: {execution_count} execution event(s) at the "
                f"checkpoint, {seen_executions} in the export"
            )
    elif (
        seen_decisions != decision_count
        or seen_executions != execution_count
        or seen_agents != agents
    ):
        failures.append(f"{label}: counts or agent heads disagree with log_head")
    elif (
        v2
        and _merkle_root([_merkle_leaf(h) for h, _, _ in log[:count]]).hex()
        != checkpoint["root_hash"]
    ):
        failures.append(
            f"{label}: INCOMPLETE OR ALTERED EXPORT -- the first {count} records "
            f"do not reproduce checkpoint {cid}'s Merkle root"
        )

    beyond = len(log) - count
    summary = f"{cid} covers {count} record(s), {signed}" + (
        f"; {beyond} later record(s) not covered" if beyond else ""
    )
    if witness_keys or min_witnesses:
        witness_failures, witnessed = _witness_summary(
            checkpoint, cosignatures, witness_keys or {}, min_witnesses
        )
        failures.extend(f"{label}: {f}" for f in witness_failures)
        summary += f"; witnessed by {witnessed}"
    return failures, summary


def _reject_duplicate_keys(pairs):
    # json.loads keeps the LAST duplicate; grep/log viewers see the
    # first. One signature must never cover two readings of a line.
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def compute_hash(record: dict) -> str:
    payload = {k: v for k, v in record.items() if k != "record_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _trusted_key(value: str) -> str:
    if not HEX64.match(value):
        raise argparse.ArgumentTypeError(
            "trusted keys must be 64 lowercase hexadecimal characters"
        )
    return value


def _verify_envelopes(  # noqa: C901 - ordered validation checklist
    path: str,
    trusted_keys: frozenset[str],
    decision_hashes: set[str],
    execution_hashes: set[str] | None = None,
    require_execution_envelopes: bool = True,
    trusted_pq_key_ids: frozenset[str] = frozenset(),
    require_hybrid: bool = False,
) -> tuple[list[str], dict[str, int]]:
    execution_hashes = execution_hashes or set()
    failures = []
    stats = {
        "checked": 0,
        "valid": 0,
        "hybrid": 0,
        "missing": 0,
        "invalid": 0,
        "untrusted": 0,
        "unexpected": 0,
    }

    try:
        from nacl.encoding import HexEncoder
        from nacl.exceptions import BadSignatureError
        from nacl.signing import VerifyKey
    except ImportError:
        failures.append("trusted signature verification requires PyNaCl")
        return failures, stats

    seen_hashes = set()
    envelope_ids = set()

    with open(path, encoding="utf-8") as source:
        for lineno, line in enumerate(source, 1):
            line = line.strip()
            if not line:
                continue

            stats["checked"] += 1

            try:
                envelope = json.loads(
                    line,
                    parse_constant=_reject_nonfinite,
                    parse_float=_finite_float,
                    object_pairs_hook=_reject_duplicate_keys,
                )
            except (ValueError, RecursionError) as exc:
                failures.append(f"envelopes line {lineno}: invalid JSON ({exc})")
                stats["invalid"] += 1
                continue

            if not isinstance(envelope, dict):
                failures.append(f"envelopes line {lineno}: expected a JSON object")
                stats["invalid"] += 1
                continue

            hybrid = (
                envelope.get("algorithm") == HYBRID_ALGORITHM and "binding" in envelope
            )
            fields = BOUND_ENVELOPE_FIELDS if hybrid else ENVELOPE_FIELDS
            unknown = set(envelope) - fields
            missing = fields - set(envelope)

            if unknown:
                failures.append(
                    f"envelopes line {lineno}: unknown field(s) {sorted(unknown)}"
                )
            if missing:
                failures.append(
                    f"envelopes line {lineno}: missing field(s) {sorted(missing)}"
                )
                stats["invalid"] += 1
                continue

            envelope_id = envelope["envelope_id"]
            if not isinstance(envelope_id, str) or not envelope_id:
                failures.append(f"envelopes line {lineno}: invalid envelope_id")
                stats["invalid"] += 1
            elif envelope_id in envelope_ids:
                failures.append(
                    f"envelopes line {lineno}: duplicate envelope_id {envelope_id!r}"
                )
                stats["invalid"] += 1
            else:
                envelope_ids.add(envelope_id)

            if envelope["algorithm"] != "Ed25519" and not hybrid:
                failures.append(
                    f"envelopes line {lineno}: unsupported algorithm "
                    f"{envelope['algorithm']!r}"
                )
                stats["invalid"] += 1
                continue

            if require_hybrid and not hybrid:
                failures.append(
                    f"envelopes line {lineno}: signed with Ed25519 alone; "
                    f"--require-hybrid-records needs {HYBRID_ALGORITHM}"
                )
                stats["invalid"] += 1
                continue

            signed_hash = envelope["signed_hash"]
            if not isinstance(signed_hash, str) or not HEX64.match(signed_hash):
                failures.append(
                    f"envelopes line {lineno}: signed_hash is not 64 lowercase hex"
                )
                stats["invalid"] += 1
                continue

            if signed_hash in seen_hashes:
                failures.append(
                    f"envelopes line {lineno}: duplicate envelope for "
                    f"decision hash {signed_hash}"
                )
                stats["invalid"] += 1
                continue
            seen_hashes.add(signed_hash)

            if signed_hash not in decision_hashes | execution_hashes:
                failures.append(
                    f"envelopes line {lineno}: envelope references "
                    f"unknown decision hash {signed_hash}"
                )
                stats["unexpected"] += 1
                continue

            public_key = envelope["public_key"]
            signature = envelope["signature"]

            if not isinstance(public_key, str) or not HEX64.match(public_key):
                failures.append(
                    f"envelopes line {lineno}: public_key is not 64 lowercase hex"
                )
                stats["invalid"] += 1
                continue

            if not isinstance(signature, str) or not HEX128.match(signature):
                failures.append(
                    f"envelopes line {lineno}: signature is not 128 lowercase hex"
                )
                stats["invalid"] += 1
                continue

            key_id = envelope["key_id"]
            if key_id is not None and not isinstance(key_id, str):
                failures.append(
                    f"envelopes line {lineno}: key_id must be a string or null"
                )
                stats["invalid"] += 1
                continue

            if public_key not in trusted_keys:
                failures.append(
                    f"envelopes line {lineno}: untrusted public key {public_key}"
                )
                stats["untrusted"] += 1
                continue

            if hybrid:
                problem, _ = _bound_signature(
                    envelope, signed_hash, trusted_keys, trusted_pq_key_ids
                )
                if problem is not None:
                    failures.append(f"envelopes line {lineno}: {problem}")
                    stats["invalid"] += 1
                else:
                    stats["valid"] += 1
                    stats["hybrid"] += 1
                continue

            try:
                VerifyKey(
                    public_key,
                    encoder=HexEncoder,
                ).verify(
                    signed_hash.encode(),
                    bytes.fromhex(signature),
                )
            except (BadSignatureError, ValueError):
                failures.append(f"envelopes line {lineno}: invalid Ed25519 signature")
                stats["invalid"] += 1
            else:
                stats["valid"] += 1

    missing_hashes = sorted(decision_hashes - seen_hashes)
    missing_exec = (
        sorted(execution_hashes - seen_hashes) if require_execution_envelopes else []
    )
    stats["missing"] = len(missing_hashes) + len(missing_exec)

    for signed_hash in missing_hashes:
        failures.append(f"missing envelope for decision hash {signed_hash}")
    for signed_hash in missing_exec:
        failures.append(f"missing envelope for execution hash {signed_hash}")

    return failures, stats


def verify(  # noqa: C901 - mirrors the protocol check order
    path: str,
    *,
    envelopes_path: str | None = None,
    trusted_keys: frozenset[str] | None = None,
    allow_unsigned_executions: bool = False,
    checkpoint_paths: tuple[str, ...] = (),
    trusted_pq_key_ids: frozenset[str] = frozenset(),
    witness_keys: dict | None = None,
    min_witnesses: int = 0,
    manifest_path: str | None = None,
    require_hybrid_records: bool = False,
) -> int:
    failures = []
    log = []  # (record_hash, kind, agent_id) in file order, for checkpoints
    chains = {}  # agent_id -> expected prev_hash (decisions)
    anchored = {}  # agent_id -> anchor hash (non-genesis origins)
    decisions = {}  # decision_id -> {"hash","decision","agent"} (first occurrence)
    decision_hashes = set()  # hashes requiring signature envelopes
    execution_hashes = set()  # execution hashes (signed since v-next)
    event_ids = set()
    executed = set()  # decision_ids with an execution event
    total = 0

    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            total += 1

            try:
                rec = json.loads(
                    line,
                    parse_constant=_reject_nonfinite,
                    parse_float=_finite_float,
                    object_pairs_hook=_reject_duplicate_keys,
                )
            except (ValueError, RecursionError) as e:
                failures.append(f"line {lineno}: invalid JSON ({e})")
                continue
            if not isinstance(rec, dict):
                failures.append(f"line {lineno}: expected a JSON object")
                continue

            log.append(
                (
                    str(rec.get("record_hash", "")),
                    "execution" if rec.get("kind") == "execution" else "decision",
                    str(rec.get("agent_id")),
                )
            )
            pv = rec.get("protocol_version")
            kind = rec.get("kind", "decision")
            if kind == "decision":
                if pv == "drp/0.1":
                    expected_fields = DECISION_FIELDS_V01
                elif pv == "drp/0.2":
                    expected_fields = DECISION_FIELDS_V02
                else:
                    failures.append(
                        f"line {lineno}: protocol_version {pv!r} is not "
                        "drp/0.1 or drp/0.2"
                    )
                    expected_fields = DECISION_FIELDS_V01
            elif kind == "execution":
                extra = set(rec) - EXECUTION_FIELDS
                unknown = extra - EXECUTION_OPTIONAL_FIELDS
                missing = EXECUTION_FIELDS - set(rec)
                expected_fields = EXECUTION_FIELDS | (extra & EXECUTION_OPTIONAL_FIELDS)
                if pv != "drp/0.1":
                    failures.append(
                        f"line {lineno}: protocol_version {pv!r} is not drp/0.1"
                    )
                if unknown:
                    failures.append(
                        f"line {lineno}: unknown field(s) {sorted(unknown)}"
                    )
                if missing:
                    failures.append(
                        f"line {lineno}: missing field(s) {sorted(missing)}"
                    )
                    continue
                digest = rec.get("response_digest")
                if digest is not None and not SHA256_DIGEST.match(str(digest)):
                    failures.append(
                        f"line {lineno}: response_digest is not sha256:<64 hex>"
                    )
                # Skip the generic field-set check below; we already applied it.
                expected_fields = set(rec)
            else:
                expected_fields = None
            if expected_fields is None:
                failures.append(f"line {lineno}: unknown kind {kind!r}")
                continue

            unknown = set(rec) - expected_fields
            missing = expected_fields - set(rec)
            if unknown:
                failures.append(f"line {lineno}: unknown field(s) {sorted(unknown)}")
            if missing:
                failures.append(f"line {lineno}: missing field(s) {sorted(missing)}")
                continue

            if kind == "decision" and pv == "drp/0.2":
                for label in ("action_digest", "dispatch_context_digest"):
                    digest = rec.get(label)
                    if not isinstance(digest, str) or not SHA256_DIGEST.match(digest):
                        failures.append(
                            f"line {lineno}: {label} must be sha256:<64 hex>"
                        )

            stored = rec.get("record_hash", "")
            prev = rec.get("prev_hash", "")
            for label, value in (("record_hash", stored), ("prev_hash", prev)):
                if not isinstance(value, str) or not HEX64.match(value):
                    failures.append(f"line {lineno}: {label} is not 64 lowercase hex")

            computed = compute_hash(rec)
            if stored != computed:
                failures.append(
                    f"line {lineno}: record_hash mismatch "
                    f"(stored {stored[:12]}.., computed {computed[:12]}..)"
                )

            if kind == "decision":
                if isinstance(stored, str) and HEX64.match(stored):
                    decision_hashes.add(stored)

                rid = rec.get("decision_id", f"<line {lineno}>")
                agent = rec.get("agent_id", "<missing>")

                if rec.get("decision") not in DECISION_ENUM:
                    failures.append(
                        f"line {lineno} [{rid}]: decision "
                        f"{rec.get('decision')!r} not in {sorted(DECISION_ENUM)}"
                    )

                if rid in decisions:
                    failures.append(
                        f"line {lineno} [{rid}]: duplicate decision_id "
                        "(references bind to the first occurrence)"
                    )
                    continue

                if agent in chains:
                    if prev != chains[agent]:
                        failures.append(
                            f"line {lineno} [{rid}]: chain break for agent {agent!r}"
                        )
                else:
                    # first record for this agent establishes the origin
                    if prev != GENESIS_HASH:
                        anchored[agent] = prev  # drp/0.1 anchor rule
                chains[agent] = stored

                # ---- lineage (P0-4) ----
                parent = rec.get("parent_decision")
                follows = [
                    e
                    for e in rec.get("edges", [])
                    if isinstance(e, dict) and e.get("type") == "follows"
                ]
                if parent is None:
                    if follows:
                        failures.append(
                            f"line {lineno} [{rid}]: follows edge present "
                            "but parent_decision is null"
                        )
                else:
                    pinfo = decisions.get(parent)
                    if pinfo is None:
                        failures.append(
                            f"line {lineno} [{rid}]: parent_decision "
                            f"{parent!r} does not reference an earlier "
                            "decision"
                        )
                    else:
                        if pinfo["agent"] != agent:
                            failures.append(
                                f"line {lineno} [{rid}]: parent_decision "
                                f"{parent!r} belongs to agent "
                                f"{pinfo['agent']!r}, not {agent!r}"
                            )
                        if pinfo["hash"] != prev:
                            failures.append(
                                f"line {lineno} [{rid}]: parent is not the "
                                "immediate prior decision (prev_hash != "
                                "parent record_hash)"
                            )
                    if len(follows) != 1 or follows[0].get("target") != parent:
                        failures.append(
                            f"line {lineno} [{rid}]: exactly one follows "
                            "edge targeting parent_decision is required"
                        )

                decisions[rid] = {
                    "hash": stored,
                    "decision": rec.get("decision"),
                    "agent": agent,
                }

            else:  # execution
                if isinstance(stored, str) and HEX64.match(stored):
                    execution_hashes.add(stored)
                eid = rec.get("event_id", f"<line {lineno}>")
                dref = rec.get("decision_ref")

                if eid in event_ids:
                    failures.append(f"line {lineno} [{eid}]: duplicate event_id")
                event_ids.add(eid)

                if rec.get("status") not in STATUS_ENUM:
                    failures.append(
                        f"line {lineno} [{eid}]: status "
                        f"{rec.get('status')!r} not in {sorted(STATUS_ENUM)}"
                    )

                if dref not in decisions:
                    failures.append(
                        f"line {lineno} [{eid}]: execution references "
                        f"unknown/later decision {dref}"
                    )
                else:
                    dinfo = decisions[dref]
                    if prev != dinfo["hash"]:
                        failures.append(
                            f"line {lineno} [{eid}]: anchor mismatch — "
                            "prev_hash != decision record_hash"
                        )
                    if rec.get("agent_id") != dinfo["agent"]:
                        failures.append(
                            f"line {lineno} [{eid}]: execution agent_id "
                            f"{rec.get('agent_id')!r} != decision agent "
                            f"{dinfo['agent']!r}"
                        )
                    if dref in executed:
                        failures.append(
                            f"line {lineno} [{eid}]: duplicate execution "
                            f"event for decision {dref}"
                        )
                    executed.add(dref)

                    if dinfo["decision"] == "block" and rec.get("status") == "ok":
                        failures.append(
                            f"line {lineno} [{eid}]: ENFORCEMENT DIVERGENCE "
                            f"— decision {dref} was BLOCK but execution "
                            "status is ok"
                        )

                for edge in rec.get("edges", []):
                    if isinstance(edge, dict) and edge.get("type") == "resulted_in":
                        if edge.get("target") != dref:
                            failures.append(
                                f"line {lineno} [{eid}]: resulted_in edge "
                                "target != decision_ref"
                            )

    signature_stats = None
    if envelopes_path is not None:
        if not trusted_keys:
            failures.append("signature verification requires at least one trusted key")
        else:
            envelope_failures, signature_stats = _verify_envelopes(
                envelopes_path,
                trusted_keys,
                decision_hashes,
                execution_hashes,
                require_execution_envelopes=not allow_unsigned_executions,
                trusted_pq_key_ids=trusted_pq_key_ids,
                require_hybrid=require_hybrid_records,
            )
            failures.extend(envelope_failures)
            if (
                trusted_pq_key_ids
                and not checkpoint_paths
                and manifest_path is None
                and not signature_stats["hybrid"]
            ):
                failures.append(
                    "--trusted-pq-key-id: no record envelope here carries an "
                    "ML-DSA-65 half and no checkpoint or manifest was given, so "
                    "nothing post-quantum was verified"
                )

    checkpoint_summaries = []
    for checkpoint_path in checkpoint_paths:
        checkpoint_failures, summary = _verify_checkpoint(
            checkpoint_path,
            log,
            trusted_keys,
            trusted_pq_key_ids,
            witness_keys,
            min_witnesses,
        )
        failures.extend(checkpoint_failures)
        checkpoint_summaries.append(summary)

    custody = None
    if manifest_path is not None:
        manifest_failures, custody = _verify_manifest(
            manifest_path, path, total, trusted_keys, trusted_pq_key_ids
        )
        failures.extend(manifest_failures)

    if total == 0:
        failures.append("export contains no records")

    print(f"records checked : {total}")
    print(f"agents          : {len(chains)}")
    print(
        f"anchored agents : {len(anchored)}"
        + (f" ({', '.join(sorted(anchored))})" if anchored else "")
    )
    print(f"decisions       : {len(decisions)}")
    print(f"executions      : {len(executed)}")
    if signature_stats is not None:
        print(f"envelopes checked: {signature_stats['checked']}")
        print(f"trusted keys    : {len(trusted_keys or ())}")
        print(f"valid envelopes : {signature_stats['valid']}")
        print(f"hybrid envelopes: {signature_stats['hybrid']}")
        print(f"missing envelopes: {signature_stats['missing']}")
        print(f"invalid envelopes: {signature_stats['invalid']}")
        print(f"untrusted keys  : {signature_stats['untrusted']}")
        print(f"unexpected envs : {signature_stats['unexpected']}")
    print(
        "origin          : "
        + (
            "verified against trusted key(s)"
            + _hybrid_origin(signature_stats, trusted_pq_key_ids)
            if signature_stats is not None
            else "NOT VERIFIED -- no envelopes and trusted key supplied; a "
            "history rewritten and rehashed end to end passes"
        )
    )
    if checkpoint_summaries:
        for summary in checkpoint_summaries:
            print(f"completeness    : checkpoint {summary}")
    else:
        print(
            "completeness    : NOT VERIFIED -- no --checkpoint supplied; records "
            "removed from the end of a chain, whole agents and execution "
            "events can be missing"
        )
    if custody is not None:
        print(f"custody         : {custody}")
    print(f"failures        : {len(failures)}")
    for msg in failures:
        print(f"  FAIL {msg}")
    print("VERDICT:", "PASS" if not failures else "FAIL")
    return 0 if not failures else 1


def _hybrid_origin(stats: dict, trusted_pq_key_ids) -> str:
    """How many record envelopes carried the post-quantum half, and what of
    it was proven (check 10)."""
    if not stats["hybrid"]:
        return "; record envelopes Ed25519 only"
    pinned = (
        "ML-DSA key pinned"
        if trusted_pq_key_ids
        else "ML-DSA key NOT PINNED (supply --trusted-pq-key-id)"
    )
    return (
        f"; {stats['hybrid']} of {stats['checked']} record envelopes "
        f"{HYBRID_ALGORITHM} bound, both halves verified, {pinned}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a DRP audit record export.",
    )
    parser.add_argument("records", help="record JSONL export")
    parser.add_argument(
        "--envelopes",
        help="detached signature envelope JSONL export",
    )
    parser.add_argument(
        "--trusted-key",
        action="append",
        type=_trusted_key,
        default=[],
        help="trusted Ed25519 public key in hex; may be repeated",
    )
    parser.add_argument(
        "--allow-unsigned-executions",
        action="store_true",
        help="legacy exports only: do not require envelopes on execution "
        "events (ENFORCEMENT DIVERGENCE can then be erased by rehashing)",
    )
    parser.add_argument(
        "--checkpoint",
        action="append",
        default=[],
        help="signed log checkpoint (pv-checkpoint/1) the export must extend; "
        "may be repeated, one per checkpoint you hold",
    )
    parser.add_argument(
        "--trusted-pq-key-id",
        action="append",
        type=_trusted_key,
        default=[],
        help="pinned ML-DSA-65 key id (sha256 of the raw public key, hex); "
        "checkpoints must then carry a hybrid Ed25519+ML-DSA-65 signature "
        "with both halves valid; may be repeated",
    )
    parser.add_argument(
        "--witness-key",
        action="append",
        type=_witness_key,
        default=[],
        help="pinned witness: name=<Ed25519 hex>[:<ML-DSA key id>]; may be repeated",
    )
    parser.add_argument(
        "--min-witnesses",
        type=int,
        default=0,
        help="pinned witnesses that must have countersigned each checkpoint "
        "(a pv-checkpoint/2 bundle from the publisher)",
    )
    parser.add_argument(
        "--manifest",
        help="export manifest (manifest.json from GET /v1/audit/export/signed) "
        "the records file must match; signed by a --trusted-key when given",
    )
    parser.add_argument(
        "--require-hybrid-records",
        action="store_true",
        help="every record envelope must be hybrid Ed25519+ML-DSA-65 with a "
        "pinned ML-DSA key (needs --envelopes and --trusted-pq-key-id)",
    )
    args = parser.parse_args(argv)

    if args.min_witnesses > len(dict(args.witness_key)):
        parser.error("--min-witnesses is more than the --witness-key values given")
    if (args.witness_key or args.min_witnesses) and not args.checkpoint:
        parser.error("--witness-key and --min-witnesses check --checkpoint bundles")
    if (args.envelopes and not args.trusted_key) or (
        args.trusted_key and not (args.envelopes or args.manifest)
    ):
        parser.error(
            "--envelopes and --trusted-key must be supplied together "
            "(or --trusted-key with --manifest)"
        )
    if args.trusted_pq_key_id and not (
        args.trusted_key and (args.checkpoint or args.manifest or args.envelopes)
    ):
        parser.error(
            "--trusted-pq-key-id checks checkpoint, manifest and record signatures: "
            "supply it with --trusted-key and --checkpoint, --manifest or --envelopes"
        )
    if args.require_hybrid_records and not (args.envelopes and args.trusted_pq_key_id):
        parser.error(
            "--require-hybrid-records checks record envelopes against a pinned "
            "ML-DSA key: supply --envelopes and --trusted-pq-key-id"
        )

    return verify(
        args.records,
        envelopes_path=args.envelopes,
        trusted_keys=frozenset(args.trusted_key),
        allow_unsigned_executions=args.allow_unsigned_executions,
        checkpoint_paths=tuple(args.checkpoint),
        trusted_pq_key_ids=frozenset(args.trusted_pq_key_id),
        witness_keys=dict(args.witness_key),
        min_witnesses=args.min_witnesses,
        manifest_path=args.manifest,
        require_hybrid_records=args.require_hybrid_records,
    )


if __name__ == "__main__":
    sys.exit(main())
