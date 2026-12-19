"""The report check page answers as the Python does (ADR 0062).

agent_dna/mcp_control/browser/check.js carries tools/verify_records.py's
checks 1-11, allowlist.check and pv mcp report's reading of launches to
JavaScript, for a page a reviewer opens with nothing installed. These tests
run it under Node and the Python on the same inputs (the spec vectors,
signed ledgers, a few hundred fuzzed ones, and the pieces beneath them:
JSON reading, repr, Ed25519, ML-DSA-65, the allowlist rules, times) and
require the same verdict and the same output, character for character.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from agent_dna import pq_signing
from agent_dna.checkpoint import envelope_problem
from agent_dna.mcp_control import allowlist as al
from agent_dna.mcp_control import report as rp
from agent_dna.mcp_control import verify_page

ROOT = Path(__file__).resolve().parent.parent
BROWSER = ROOT / "agent_dna" / "mcp_control" / "browser"
RUNNER = Path(__file__).resolve().parent / "browser_check_runner.cjs"
VECTORS = ROOT / "spec" / "test-vectors"
NODE = shutil.which("node")

_spec = importlib.util.spec_from_file_location(
    "verify_records_for_browser_check", ROOT / "tools" / "verify_records.py"
)
assert _spec is not None and _spec.loader is not None
vr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vr)

GENESIS = "0" * 64
SEED = "5e" * 32  # test keys: they sign nothing but these tests
OTHER_SEED = "6f" * 32
PQ_SEED = "a7" * 32
OTHER_PQ_SEED = "b8" * 32
PUBLIC = SigningKey(bytes.fromhex(SEED)).verify_key.encode().hex()
OTHER_PUBLIC = SigningKey(bytes.fromhex(OTHER_SEED)).verify_key.encode().hex()


def js(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The page's code, under Node, on each case."""
    if NODE is None:
        if os.environ.get("CI"):
            pytest.fail("Node.js is needed to run the report check page's code")
        pytest.skip("Node.js is not installed")
    done = subprocess.run(
        [NODE, str(RUNNER), str(BROWSER)],
        input=json.dumps(cases),
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    answers: list[dict[str, Any]] = json.loads(done.stdout)
    for case, answer in zip(cases, answers, strict=True):
        assert "exception" not in answer, (case["op"], answer["exception"])
    return answers


def b64(data: bytes | None) -> str | None:
    return None if data is None else base64.b64encode(data).decode()


def python_verifier(
    tmp: Path, records: bytes, envelopes: bytes | None, keys: list[str]
) -> dict[str, Any]:
    """verify_records.py as the report runs it: verdict, and what it printed
    to a strict UTF-8 stdout before it finished or stopped."""
    (tmp / "records.jsonl").write_bytes(records)
    argv = [str(tmp / "records.jsonl")]
    if envelopes is not None:
        (tmp / "envelopes.jsonl").write_bytes(envelopes)
        argv += ["--envelopes", str(tmp / "envelopes.jsonl")]
    for key in keys:
        argv += ["--trusted-key", key]
    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="utf-8", errors="strict", write_through=True)
    code: object
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = vr.main(argv)
        except SystemExit as exc:
            code = exc.code
        except Exception:  # noqa: BLE001 - a traceback: the CLI exits 1
            code = "traceback"
    return {
        "verdict": "PASS" if code == 0 else "FAIL",
        "stopped": code not in (0, 1),
        "output": raw.getvalue().decode("utf-8"),
    }


def assert_same_ledgers(
    tmp_path: Path, ledgers: list[tuple[bytes, bytes | None, list[str]]]
) -> list[str]:
    """Both verifiers on each (records, envelopes, keys); their verdicts."""
    answers = js(
        [
            {"op": "ledger", "records": b64(r), "envelopes": b64(e), "keys": k}
            for r, e, k in ledgers
        ]
    )
    verdicts = []
    for n, ((records, envelopes, keys), answer) in enumerate(
        zip(ledgers, answers, strict=True)
    ):
        expected = python_verifier(tmp_path, records, envelopes, keys)
        got = {
            "verdict": answer["verdict"],
            "stopped": answer["stopped"] is not None,
            "output": answer["output"],
        }
        assert got == expected, (
            n,
            records[:600],
            envelopes[:300] if envelopes else None,
        )
        verdicts.append(expected["verdict"])
    return verdicts


# ---- signed ledgers ------------------------------------------------------------


def _decision(
    agent: str,
    n: int,
    prev: str,
    *,
    parent: str | None = None,
    verdict: str = "allow",
    version: str = "drp/0.1",
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "kind": "decision",
        "protocol_version": version,
        "decision_id": f"d-{n}",
        "parent_decision": parent,
        "agent_id": agent,
        "capability": "mcp-launch.notes" if n % 3 == 0 else "mcp.notes.search",
        "decision": verdict,
        "triggered_by": "policy",
        "reason": "MCP_LAUNCH_APPROVED: files match"
        if verdict == "allow"
        else "MCP_NOT_ALLOWLISTED: no",
        "severity": "low",
        "drift_score": 0.0,
        "evidence": [{"name": "device", "summary": "laptop-7"}],
        "evidence_strength": 0.5,
        "arguments_digest": hashlib.sha256(str(n).encode()).hexdigest(),
        "outcome": "pending",
        "request_id": None,
        "goal": None,
        "intent": "launch é ✓",
        "policy_id": "mcp-allowlist:acme@3",
        "approval_ref": None,
        "receipt_ref": None,
        "edges": [{"type": "follows", "target": parent}] if parent else [],
        "timestamp": 1765190400.25 + n,
        "prev_hash": prev,
    }
    if version == "drp/0.2":
        record["action_digest"] = "sha256:" + "a" * 64
        record["dispatch_context_digest"] = "sha256:" + "b" * 64
    record["record_hash"] = vr.compute_hash(record)
    return record


def _execution(decision: dict[str, Any], n: int) -> dict[str, Any]:
    record: dict[str, Any] = {
        "kind": "execution",
        "protocol_version": "drp/0.1",
        "event_id": f"e-{n}",
        "agent_id": decision["agent_id"],
        "decision_ref": decision["decision_id"],
        "status": "refused" if decision["decision"] == "block" else "ok",
        "detail": "returned 2 rows",
        "edges": [{"type": "resulted_in", "target": decision["decision_id"]}],
        "timestamp": decision["timestamp"] + 0.5,
        "prev_hash": decision["record_hash"],
    }
    if n % 2:
        record["response_digest"] = "sha256:" + "c" * 64
    record["record_hash"] = vr.compute_hash(record)
    return record


def signed_ledger(rng: random.Random) -> list[dict[str, Any]]:
    """Decisions of up to three agents, some following a parent, some
    executed, one agent possibly anchored to an earlier export."""
    records: list[dict[str, Any]] = []
    last: dict[str, dict[str, Any]] = {}
    for n in range(rng.randint(3, 8)):
        agent = rng.choice(["claude-code", "codex", "ops-bot"])
        before = last.get(agent)
        if before is None:
            prev = (
                GENESIS
                if rng.random() < 0.8
                else hashlib.sha256(agent.encode()).hexdigest()
            )
        else:
            prev = before["record_hash"]
        parent = before["decision_id"] if before and rng.random() < 0.5 else None
        made = _decision(
            agent,
            n,
            prev,
            parent=parent,
            verdict=rng.choice(["allow", "allow", "block", "require_approval"]),
            version=rng.choice(["drp/0.1", "drp/0.2"]),
        )
        records.append(made)
        last[agent] = made
        if rng.random() < 0.5:
            records.append(_execution(made, n))
    return records


_PQ: dict[str, pq_signing.MLDSASigner] = {}


def _pq(seed: str = PQ_SEED) -> pq_signing.MLDSASigner:
    if seed not in _PQ:
        _PQ[seed] = pq_signing.MLDSASigner(seed, backend="openssl")
    return _PQ[seed]


def envelope(
    signed_hash: str, n: int, kind: str = "ed25519", seed: str = SEED
) -> dict[str, Any]:
    key = SigningKey(bytes.fromhex(seed))
    public = key.verify_key.encode().hex()
    if kind == "bound":
        return pq_signing.bound_envelope(
            signed_hash,
            ed25519_sign=lambda message: key.sign(message).signature,
            ed25519_public_key=public,
            key_id=None,
            pq_signer=_pq(),
            envelope_id=f"sig-{n}",
        )
    made: dict[str, Any] = {
        "envelope_id": f"sig-{n}",
        "algorithm": "Ed25519",
        "signed_hash": signed_hash,
        "signature": key.sign(signed_hash.encode()).signature.hex(),
        "public_key": public,
        "key_id": None,
    }
    if kind == "parallel":
        signer = _pq()
        made["algorithm"] = pq_signing.HYBRID_ALGORITHM
        made["pq_public_key"] = signer.public_key.hex()
        made["pq_key_id"] = signer.key_id
        made["pq_signature"] = signer.sign(signed_hash.encode()).hex()
    return made


def jsonl(items: list[Any], rng: random.Random | None = None) -> bytes:
    rng = rng or random.Random(0)
    lines = []
    for item in items:
        sort_keys = rng.random() < 0.5
        separators = rng.choice([(",", ":"), (", ", ": ")])
        text = json.dumps(
            item,
            sort_keys=sort_keys,
            ensure_ascii=rng.random() < 0.5,
            separators=separators,
        )
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate: only its escape can be written
            text = json.dumps(item, sort_keys=sort_keys, separators=separators)
        lines.append(text)
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_the_spec_vectors_check_the_same(tmp_path):
    keys = json.loads((VECTORS / "hybrid" / "keys.json").read_text())
    cases = [
        ((VECTORS / f"{name}.jsonl").read_bytes(), None, [])
        for name in ("clean", "tampered_field", "deleted_record", "divergent")
    ]
    hybrid = VECTORS / "hybrid"
    cases.append(
        (
            (hybrid / "records.jsonl").read_bytes(),
            (hybrid / "envelopes.jsonl").read_bytes(),
            [keys["ed25519_public_key"]],
        )
    )
    assert_same_ledgers(tmp_path, cases)


def test_signed_ledgers_check_the_same(tmp_path):
    rng = random.Random(62)
    cases = []
    for n in range(12):
        records = signed_ledger(rng)
        kind = ["ed25519", "bound"][n % 2]
        envelopes = [envelope(r["record_hash"], k, kind) for k, r in enumerate(records)]
        cases.append((jsonl(records, rng), jsonl(envelopes, rng), [PUBLIC]))
        cases.append((jsonl(records, rng), None, []))
    assert set(assert_same_ledgers(tmp_path, cases)) == {"PASS"}


# ---- fuzzed ledgers -------------------------------------------------------------

TRICKY = [
    "",
    "a",
    "allow",
    "block",
    "ok",
    "refused",
    "decision",
    "execution",
    "drp/0.1",
    "drp/0.2",
    "follows",
    "resulted_in",
    "d-1",
    "e-2",
    GENESIS,
    "sha256:" + "a" * 64,
    "é",
    "😀",
    "\u2028",
    "\x00",
    "\x7f",
    "\x85",
    "\ud800",
    "\udcff",
    "'",
    '"',
    "\\",
    "a'b\"c",
    "it's",
    "\u200b",
    "\U0010ffff",
    "Ⅻ",
    "٣",
    "\xa0",
    "\t",
    " x ",
    "AB" * 32,
]
FIELDS = [
    "decision",
    "status",
    "agent_id",
    "decision_id",
    "event_id",
    "decision_ref",
    "parent_decision",
    "edges",
    "prev_hash",
    "record_hash",
    "kind",
    "protocol_version",
    "response_digest",
    "action_digest",
    "evidence",
    "timestamp",
]


def value(rng: random.Random, depth: int = 0) -> Any:
    roll = rng.random()
    if depth > 2 or roll < 0.6:
        return rng.choice(
            [
                None,
                True,
                False,
                0,
                1,
                -1,
                2**53 + 1,
                10**30,
                0.0,
                -0.0,
                1.0,
                1.5,
                1e16,
                1e-5,
                2.5e-7,
                1e300,
                5e-324,
                123456789.125,
                rng.choice(TRICKY),
                rng.choice(TRICKY) + rng.choice(TRICKY),
            ]
        )
    if roll < 0.8:
        return [value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    keys = TRICKY + ["type", "target"]
    return {rng.choice(keys): value(rng, depth + 1) for _ in range(rng.randint(0, 3))}


def _set_field(rng: random.Random, records: list[Any], k: int) -> None:
    if isinstance(records[k], dict):
        records[k][rng.choice(FIELDS)] = value(rng)


def _drop_field(rng: random.Random, records: list[Any], k: int) -> None:
    if isinstance(records[k], dict) and records[k]:
        del records[k][rng.choice(sorted(records[k]))]


def _add_field(rng: random.Random, records: list[Any], k: int) -> None:
    if isinstance(records[k], dict):
        records[k][rng.choice([*TRICKY, "extra"])] = value(rng)


def _swap(rng: random.Random, records: list[Any], k: int) -> None:
    j = rng.randrange(len(records))
    records[k], records[j] = records[j], records[k]


def _repeat(rng: random.Random, records: list[Any], k: int) -> None:
    records.insert(rng.randrange(len(records) + 1), copy.deepcopy(records[k]))


def _drop(rng: random.Random, records: list[Any], k: int) -> None:
    del records[k]


def _relink(rng: random.Random, records: list[Any], k: int) -> None:
    other = rng.choice(records)
    if isinstance(records[k], dict) and isinstance(other, dict):
        field = rng.choice(["prev_hash", "parent_decision", "decision_ref", "agent_id"])
        records[k][field] = other.get(
            rng.choice(["record_hash", "decision_id", "agent_id"])
        )


RECORD_CHANGES = [_set_field] * 4 + [
    _drop_field,
    _add_field,
    _swap,
    _repeat,
    _drop,
    _relink,
]


def mutate_records(rng: random.Random, records: list[Any]) -> list[Any]:
    """One to three changes, most of them re-hashed so later checks run."""
    records = copy.deepcopy(records)
    for _ in range(rng.randint(1, 3)):
        if not records:
            break
        k = rng.randrange(len(records))
        record = records[k]
        rng.choice(RECORD_CHANGES)(rng, records, k)
        if isinstance(record, dict) and rng.random() < 0.7:
            record["record_hash"] = vr.compute_hash(record)
    return records


RAW = [
    b"\r\n",
    b"\r",
    b"\n\n",
    b" \t\n",
    b"\x0c\n",
    "\u2028\n".encode(),
    "\x85\n".encode(),
    "\u3000\n".encode(),
    b"[1,2]\n",
    b"null\n",
    b'"text"\n',
    b"{}\n",
    b"NaN\n",
    b"1e999\n",
    b'{"a":1,"a":2}\n',
    b"{\n",
    b"\xff\n",
    "\ufeff".encode(),
    b'{"kind":"decision","x":' + b"[" * 50 + b"]" * 50 + b"}\n",
]


def mutate_text(rng: random.Random, data: bytes) -> bytes:
    roll = rng.randrange(6)
    if roll == 0:
        return data.replace(b"\n", rng.choice([b"\r\n", b"\r"]))
    if roll == 1:
        at = data.find(b"\n", rng.randrange(max(1, len(data))))
        at = len(data) if at < 0 else at + 1
        return data[:at] + rng.choice(RAW) + data[at:]
    if roll == 2:
        cut = rng.randrange(max(1, len(data)))
        return data[:cut] + data[cut + 1 :]
    if roll == 3:
        return data.replace(b'{"', b'{"agent_id": "x", "', 1)
    if roll == 4:
        return b"\xef\xbb\xbf" + data
    return data


def _flip(rng: random.Random, env: dict[str, Any]) -> None:
    signature = str(env.get("signature", "0"))
    at = rng.randrange(len(signature))
    swapped = "0" if signature[at] != "0" else "1"
    env["signature"] = signature[:at] + swapped + signature[at + 1 :]


def _upper(rng: random.Random, env: dict[str, Any]) -> None:
    env[rng.choice(["signature", "signed_hash"])] = str(
        env.get("signature", "")
    ).upper()


def _setting(field: str, choices: list[Any]):
    def change(rng: random.Random, env: dict[str, Any]) -> None:
        env[field] = copy.deepcopy(rng.choice(choices))

    return change


def _extra(rng: random.Random, env: dict[str, Any]) -> None:
    env[rng.choice(["extra", "binding", "pq_key_id"])] = value(rng)


def _without(rng: random.Random, env: dict[str, Any]) -> None:
    if env:
        del env[rng.choice(sorted(env))]


ENVELOPE_CHANGES = [
    _flip,
    _upper,
    _setting("public_key", [OTHER_PUBLIC]),
    _setting("algorithm", ["Ed448", pq_signing.HYBRID_ALGORITHM, 5, None]),
    _extra,
    _without,
    _setting("key_id", [5, "k-1", None, ["x"]]),
    _setting("signed_hash", [GENESIS, "x" * 64, 5]),
    _setting("envelope_id", ["", 5, "sig-0", None]),
]


def mutate_envelopes(
    rng: random.Random, envelopes: list[Any], records: list[Any]
) -> list[Any]:
    """Envelopes dropped, repeated, re-signed for another record, or changed."""
    envelopes = copy.deepcopy(envelopes)
    hashes = [r.get("record_hash") for r in records if isinstance(r, dict)]
    for _ in range(rng.randint(1, 2)):
        if not envelopes:
            break
        k = rng.randrange(len(envelopes))
        roll = rng.randrange(len(ENVELOPE_CHANGES) + 3)
        if roll == 0:
            del envelopes[k]
        elif roll == 1:
            envelopes.append(copy.deepcopy(envelopes[k]))
        elif roll == 2:
            fresh = rng.choice(hashes) if hashes else None
            if isinstance(fresh, str) and len(fresh) == 64:
                envelopes[k] = envelope(fresh, 900 + k)
        else:
            ENVELOPE_CHANGES[roll - 3](rng, envelopes[k])
    return envelopes


def test_fuzzed_ledgers_check_the_same(tmp_path):
    rng = random.Random(2026)
    cases = []
    for n in range(260):
        records = signed_ledger(rng)
        kind = "bound" if n % 13 == 0 else "ed25519"
        envelopes = [envelope(r["record_hash"], k, kind) for k, r in enumerate(records)]
        changed = mutate_records(rng, records) if rng.random() < 0.8 else records
        signed = rng.random() < 0.6
        if signed and rng.random() < 0.5:
            fresh = [
                envelope(r["record_hash"], k)
                for k, r in enumerate(changed)
                if isinstance(r, dict)
                and isinstance(r.get("record_hash"), str)
                and len(r["record_hash"]) == 64
                and set(r["record_hash"]) <= set("0123456789abcdef")
            ]
            envelopes = list({e["signed_hash"]: e for e in fresh}.values())
        if signed and rng.random() < 0.4:
            envelopes = mutate_envelopes(rng, envelopes, changed)
        data = jsonl(changed, rng)
        if rng.random() < 0.3:
            data = mutate_text(rng, data)
        cases.append(
            (
                data,
                jsonl(envelopes, rng) if signed else None,
                [PUBLIC] if signed else [],
            )
        )
    verdicts = assert_same_ledgers(tmp_path, cases)
    assert 20 < verdicts.count("PASS") < 200  # both kinds, many times over


# ---- the pieces underneath -----------------------------------------------------

ATOMS = [
    "{",
    "}",
    "[",
    "]",
    ",",
    ":",
    '"a"',
    '"',
    "\\",
    "\\u",
    "\\ud800",
    "\\udc00",
    "\\u00e9",
    "\\x",
    "null",
    "nul",
    "true",
    "tru",
    "false",
    "NaN",
    "Infinity",
    "-Infinity",
    "-Inf",
    "1",
    "-",
    "0",
    "01",
    "1.",
    "1.5",
    ".5",
    "1e",
    "1e5",
    "1e+",
    "1E-3",
    "1e999",
    "-0",
    " ",
    "\t",
    "\n",
    "\r",
    "\x0c",
    "\x00",
    "\x1f",
    "é",
    "😀",
    "\ufeff",
    '"a":1',
    '"k":',
    '{"a":1,"a":2}',
    '"\\"',
    '"\\\\"',
    '"x\\ny"',
    "1" * 4301,
    "-" + "1" * 4300,
]


def python_json(text: str) -> dict[str, str]:
    try:
        parsed = json.loads(
            text,
            parse_constant=vr._reject_nonfinite,
            parse_float=vr._finite_float,
            object_pairs_hook=vr._reject_duplicate_keys,
        )
    except (ValueError, RecursionError) as exc:
        return {"error": str(exc)}
    return {"value": json.dumps(parsed, sort_keys=True, separators=(",", ":"))}


def test_json_is_read_as_python_reads_it():
    rng = random.Random(7)
    texts = [
        "".join(rng.choice(ATOMS) for _ in range(rng.randint(1, 8)))
        for _ in range(1500)
    ]
    for _ in range(700):
        text = json.dumps(value(rng), ensure_ascii=rng.random() < 0.5)
        if rng.random() < 0.7:
            at = rng.randrange(len(text) + 1)
            text = text[:at] + rng.choice(ATOMS + [""]) + text[at + rng.randint(0, 2) :]
        texts.append(text)
    texts = [t for t in texts if "\ud800" not in t and "\udcff" not in t]
    answers = js([{"op": "json", "text": t} for t in texts])
    for text, answer in zip(texts, answers, strict=True):
        assert answer == python_json(text), text


def test_values_print_as_python_prints_them():
    rng = random.Random(11)
    values = [value(rng) for _ in range(600)] + [rng.choice(TRICKY) for _ in range(100)]
    texts = [json.dumps(v) for v in values]
    floats = [rng.getrandbits(64).to_bytes(8, "big") for _ in range(3000)]
    floats += [
        struct.pack(">d", x)
        for x in (
            1e16,
            1e17,
            9999999999999998.0,
            1e-4,
            1e-5,
            0.1,
            5e-324,
            1.7976931348623157e308,
            -0.0,
            2.0**53,
            123456789012345678.0,
        )
    ]
    floats = [
        b
        for b in floats
        if struct.unpack(">d", b)[0] == struct.unpack(">d", b)[0]
        and abs(struct.unpack(">d", b)[0]) != float("inf")
    ]
    answers = js(
        [{"op": "repr", "text": t} for t in texts]
        + [{"op": "float", "bits": b.hex()} for b in floats]
    )
    for text, answer in zip(texts, answers, strict=False):
        assert answer["repr"] == repr(python_json_value(text)), text
    for bits, answer in zip(floats, answers[len(texts) :], strict=True):
        assert answer["repr"] == repr(struct.unpack(">d", bits)[0])


def python_json_value(text: str) -> Any:
    return json.loads(text, object_pairs_hook=vr._reject_duplicate_keys)


# Ed25519 arithmetic (RFC 8032, 5.1), to build the signatures that only a
# strict verifier tells apart.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a: tuple, b: tuple) -> tuple:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    e1 = (y1 - x1) * (y2 - x2) % _P
    e2 = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = e2 - e1, d - c, d + c, e2 + e1
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, point: tuple) -> tuple:
    out = (0, 1, 1, 0)
    while s:
        if s & 1:
            out = _add(out, point)
        point = _add(point, point)
        s >>= 1
    return out


def _x(y: int, sign: int) -> int | None:
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if (x & 1) != sign else x


def _point(encoded: bytes) -> tuple:
    n = int.from_bytes(encoded, "little")
    y = (n & ((1 << 255) - 1)) % _P
    x = _x(y, n >> 255)
    assert x is not None
    return (x, y, 1, x * y % _P)


def _encode(point: tuple) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, _P - 2, _P)
    x, y = x * inverse % _P, y * inverse % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


_BASE = _point(int.to_bytes(4 * pow(5, _P - 2, _P) % _P, 32, "little"))
_EIGHT = _point(
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
)


def _k(r: bytes, a: bytes, message: bytes) -> int:
    return int.from_bytes(hashlib.sha512(r + a + message).digest(), "little") % _L


def _sign(
    secret: int, public: bytes, message: bytes, nonce: int, extra: tuple | None = None
) -> bytes:
    point = _mul(nonce, _BASE)
    if extra is not None:
        point = _add(point, extra)
    r = _encode(point)
    return r + int.to_bytes(
        (nonce + _k(r, public, message) * secret) % _L, 32, "little"
    )


def libsodium(signature: bytes, message: bytes, public: bytes) -> bool:
    try:
        VerifyKey(public).verify(message, signature)
    except (BadSignatureError, ValueError):
        return False
    return True


def test_ed25519_answers_as_libsodium():
    rng = random.Random(25519)
    assert _encode(_mul(8, _EIGHT)) == _encode((0, 1, 1, 0)) != _encode(_mul(4, _EIGHT))
    cases = []
    for n in range(24):
        secret = rng.randrange(1, _L)
        public = _encode(_mul(secret, _BASE))
        message = f"message {n}".encode()
        honest = _sign(secret, public, message, rng.randrange(1, _L))
        s = int.from_bytes(honest[32:], "little")
        cases += [
            (honest, message, public),
            (honest, message + b"!", public),
            (honest[:32] + int.to_bytes(s + _L, 32, "little"), message, public),
            # R with an order-8 part: the cofactored equation holds, libsodium's does not
            (
                _sign(secret, public, message, rng.randrange(1, _L), _EIGHT),
                message,
                public,
            ),
            # a small-order R that satisfies the equation
            (
                _encode((0, 1, 1, 0))
                + int.to_bytes(
                    _k(_encode((0, 1, 1, 0)), public, message) * secret % _L,
                    32,
                    "little",
                ),
                message,
                public,
            ),
            # a small-order key
            (_encode(_mul(s, _BASE)) + honest[32:], message, _encode((0, 1, 1, 0))),
            (honest, message, bytes(rng.getrandbits(8) for _ in range(32))),
        ]
        # a key with an order-8 part: valid exactly when k is 0 mod 8
        mixed = _encode(_add(_mul(secret, _BASE), _EIGHT))
        for m in range(6):
            text = f"mixed {n} {m}".encode()
            cases.append(
                (_sign(secret, mixed, text, rng.randrange(1, _L)), text, mixed)
            )
    for y in range(2, 19):  # a point with a small y, written as y + p: not canonical
        x = _x(y, 0)
        if x is not None:
            odd = int.to_bytes(y + _P, 32, "little")
            cases.append((odd + bytes(32), b"m", odd))
            cases.append((_sign(5, PUBLIC_BYTES, b"m", 7)[:32] + bytes(32), b"m", odd))
    answers = js(
        [
            {"op": "ed25519", "sig": s.hex(), "msg": m.hex(), "pub": p.hex()}
            for s, m, p in cases
        ]
    )
    got = [a["valid"] for a in answers]
    assert got == [libsodium(s, m, p) for s, m, p in cases]
    assert 24 < got.count(True) < len(cases) - 100


PUBLIC_BYTES = bytes.fromhex(PUBLIC)


def test_mldsa_answers_as_cryptography():
    rng = random.Random(204)
    signer = _pq()
    cases = []
    for context in (b"", pq_signing.PQ_CONTEXT):
        message = b"pv-hybrid-envelope/2\x00" + bytes(96) + context
        signature = signer.sign(message, context=context)
        cases += [
            (signature, message, context),
            (signature, message, b"other" if context else b"x"),
            (signature, message + b".", context),
        ]
        for n in range(40):
            flipped = bytearray(signature)
            at = rng.randrange(3248, 3309) if n % 2 else rng.randrange(len(signature))
            flipped[at] ^= 1 << rng.randrange(8)
            cases.append((bytes(flipped), message, context))
        hints = bytearray(signature)
        hints[3248:] = bytes(61)
        cases.append((bytes(hints), message, context))
        hints[3248:] = bytes(range(55)) + bytes([10, 9, 20, 30, 40, 55])
        cases.append((bytes(hints), message, context))
    answers = js(
        [
            {
                "op": "mldsa",
                "sig": s.hex(),
                "msg": m.hex(),
                "pub": signer.public_key.hex(),
                "ctx": c.hex(),
            }
            for s, m, c in cases
        ]
    )
    expected = [
        pq_signing.verify_pq_signature(signer.public_key, s, m, c) for s, m, c in cases
    ]
    assert [a["valid"] for a in answers] == expected
    assert expected.count(True) >= 2


# ---- allowlists ----------------------------------------------------------------

ISSUER = "appsec@acme.example"
WHEN = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)


def _server(name: str = "notes") -> dict[str, Any]:
    return {
        "name": name,
        "version": "1.0.0",
        "artifact": f"/opt/acme/mcp/{name}/1.0.0",
        "digest": "sha256:" + hashlib.sha256(name.encode()).hexdigest(),
        "entries": 3,
        "command": ["/usr/bin/python3", "{artifact}/server.py", "--stdio"],
        "approved_by": "priya@acme.example",
        "approved_at": "2026-12-01T09:00:00Z",
    }


def _list(rng: random.Random) -> dict[str, Any]:
    return {
        "spec": al.SPEC,
        "allowlist_id": "acme/client-x",
        "revision": 3,
        "issuer": ISSUER,
        "issued_at": "2026-12-07T10:00:00Z",
        "expires_at": "2027-01-06T10:00:00Z",
        "servers": [
            _server(name)
            for name in rng.sample(["notes", "weather", "pay"], rng.randint(0, 3))
        ],
    }


def _signed_list(doc: dict[str, Any], kind: str, seed: str = SEED) -> dict[str, Any]:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return {**body, "signature": envelope(al.content_hash(body), 0, kind, seed)}


ALLOWLIST_CHANGES = [
    ("spec", ["pv-mcp-allowlist/0.2", None]),
    ("allowlist_id", ["", "-x", "a" * 101, "acme client", 5, "acme/ok@2"]),
    ("revision", [-1, True, 1.0, "3", 10**30, 0]),
    ("issuer", ["", "x" * 201, "a\x00b", 5, "other@acme.example", "é" * 200]),
    (
        "issued_at",
        [
            "2026-12-07t10:00:00z",
            "2026-12- 7T10:00:00Z",
            "2026-02-30T10:00:00Z",
            "2027-01-06T10:00:00Z",
            "2026-12-07T10:00:60Z",
            5,
        ],
    ),
    (
        "expires_at",
        [
            "2026-12-07T10:00:00Z",
            "2026-12-07T09:59:59Z",
            "2026-12-07T10:05:01Z",
            "9999-12-31T23:59:59Z",
            "٢٠٢٧-01-06T10:00:00Z",
        ],
    ),
    ("servers", [None, {}, [1], [_server("notes"), _server("notes")]]),
    ("extra", [1]),
]
SERVER_CHANGES = [
    ("name", ["", "Notes", "a" * 41, "-x", 5, "ok_name-2"]),
    ("version", ["", "v" * 101, 5]),
    (
        "artifact",
        [
            "",
            "opt/x",
            "/opt/../x",
            "/opt/./x",
            "/opt//x",
            "/opt/x/",
            "//opt/x",
            "/opt/x/..",
            5,
        ],
    ),
    ("digest", ["sha256:" + "A" * 64, "sha256:abc", "md5:" + "a" * 64]),
    ("entries", [0, -1, True, 1.0, 2]),
    (
        "command",
        [
            [],
            ["python3", "{artifact}/s.py"],
            ["/usr/bin/python3", "s.py"],
            ["{artifact}/run"],
            ["/bin/x", ""],
            ["/bin/x"] * 65,
            "cmd",
            ["/bin/{artifact}", 5],
        ],
    ),
    ("approved_by", ["", None]),
    ("approved_at", ["2026-12-01", "2026-12-01T09:00:00Z", None]),
    ("extra", [1]),
]


def _allowlist_cases(rng: random.Random) -> list[tuple[dict, dict, datetime]]:
    signer = _pq()
    out = []
    for _ in range(220):
        doc = _list(rng)
        kind = rng.choice(["ed25519", "parallel", "bound"])
        roll = rng.random()
        if roll < 0.45:
            field, choices = rng.choice(ALLOWLIST_CHANGES)
            doc[field] = copy.deepcopy(rng.choice(choices))
        elif roll < 0.75 and doc["servers"]:
            field, choices = rng.choice(SERVER_CHANGES)
            doc["servers"][0][field] = copy.deepcopy(rng.choice(choices))
        signed = _signed_list(doc, kind, rng.choice([SEED, SEED, OTHER_SEED]))
        if rng.random() < 0.25:
            env = signed["signature"]
            field = rng.choice(
                [
                    "signature",
                    "signed_hash",
                    "algorithm",
                    "pq_key_id",
                    "binding",
                    "pq_signature",
                    "extra",
                ]
            )
            if field == "signature":
                env["signature"] = rng.choice(
                    [
                        env["signature"].upper(),
                        " ".join(env["signature"][i : i + 2] for i in range(0, 128, 2)),
                        env["signature"][:-2],
                        5,
                    ]
                )
            elif field == "pq_signature" and "pq_signature" in env:
                env["pq_signature"] = env["pq_signature"][:-4] + "0000"
            else:
                env[field] = value(rng)
        if rng.random() < 0.05:
            signed["signature"] = rng.choice([None, "sig", []])
        trust = {
            "spec": al.TRUST_SPEC,
            "issuers": [
                {"issuer": ISSUER, "public_key": PUBLIC}
                | (
                    {
                        "pq_key_id": rng.choice(
                            [
                                signer.key_id,
                                signer.key_id.upper(),
                                _pq(OTHER_PQ_SEED).key_id,
                            ]
                        )
                    }
                    if rng.random() < 0.6
                    else {}
                ),
            ],
        }
        if rng.random() < 0.3:
            trust["issuers"].append(
                {
                    "issuer": rng.choice([ISSUER, "ops@acme.example"]),
                    "public_key": rng.choice([PUBLIC, OTHER_PUBLIC]),
                }
            )
        moment = WHEN + timedelta(
            seconds=rng.choice(
                [-301, -300, 0, 86400, 30 * 86400 - 1, 30 * 86400, 40 * 86400]
            )
        )
        out.append((signed, trust, moment))
    return out


def test_allowlists_check_as_pv_mcp_check():
    cases = _allowlist_cases(random.Random(59))
    answers = js(
        [
            {
                "op": "allowlist",
                "doc": json.dumps(d),
                "trust": json.dumps(t),
                "moment": int(m.timestamp()),
            }
            for d, t, m in cases
        ]
    )
    codes = []
    for (doc, trust, moment), answer in zip(cases, answers, strict=True):
        checked = al.check(doc, al.parse_trust(trust), now=moment)
        expected = {
            "ok": checked.ok,
            "code": checked.code,
            "problem": checked.problem,
            "content_hash": checked.content_hash,
        }
        assert answer == expected, (doc, trust, moment)
        codes.append(checked.code)
    assert {code for code in codes} >= {
        "MCP_ALLOWLIST_OK",
        "MCP_ALLOWLIST_INVALID",
        "MCP_ALLOWLIST_SIGNATURE",
        "MCP_ALLOWLIST_EXPIRED",
        "MCP_ALLOWLIST_NOT_YET_VALID",
    }


def test_envelopes_check_as_envelope_problem():
    rng = random.Random(57)
    signer = _pq()
    cases = []
    for n in range(90):
        signed_hash = hashlib.sha256(str(n).encode()).hexdigest()
        env = envelope(signed_hash, n, rng.choice(["ed25519", "parallel", "bound"]))
        if rng.random() < 0.5:
            env[rng.choice(sorted(env) + ["extra"])] = value(rng)
        keys = rng.choice([[PUBLIC], [OTHER_PUBLIC], [PUBLIC, OTHER_PUBLIC]])
        pins = rng.choice([[], [signer.key_id], [_pq(OTHER_PQ_SEED).key_id]])
        cases.append((env, signed_hash if rng.random() < 0.9 else GENESIS, keys, pins))
    answers = js(
        [
            {
                "op": "envelope",
                "envelope": json.dumps(e),
                "signed_hash": h,
                "keys": k,
                "pins": p,
            }
            for e, h, k, p in cases
        ]
    )
    for (env, signed_hash, keys, pins), answer in zip(cases, answers, strict=True):
        assert answer["problem"] == envelope_problem(env, signed_hash, keys, pins), env


def test_years_before_1000_compare_as_either_platform_writes_them():
    pairs = [
        ("0001-01-01 00:00:00", "1-01-01 00:00:00", True),
        ("0999-12-31 23:59:59", "999-12-31 23:59:59", True),
        ("2026-12-08 10:41:30", "2026-12-08 10:41:30", True),
        ("?", "?", True),
        ("0001-01-01 00:00:00", "0002-01-01 00:00:00", False),
        ("1-01-01 00:00:00", "10-01-01 00:00:00", False),
        ("2026-12-08 10:41:30", "2026-12-08 10:41:31", False),
    ]
    answers = js([{"op": "sameWhen", "a": a, "b": b} for a, b, _ in pairs])
    assert [answer["same"] for answer in answers] == [same for _, _, same in pairs]


def years(when: str) -> str:
    """A time with its year's leading zeros dropped."""
    return re.sub(r"^0+(?=\d+-)", "", when)


def test_times_read_as_python_reads_them():
    rng = random.Random(3)
    texts = [
        "2026-12-07T10:00:00Z",
        "2026-12-07t10:00:00z",
        "2026-1-5T1:2:3Z",
        "2026-12- 7T10:00:00Z",
        "2024-02-29T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "0000-01-01T00:00:00Z",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
        "2026-12-07T10:00:60Z",
        "2026-12-07T10:00:61Z",
        "2026-12-07T24:00:00Z",
        "２０２６-12-07T10:00:00Z",
        "٢٠٢٦-12-07T10:00:00Z",
        "2026-12-07T1٩:00:00Z",
        "2026-12-07T10:00:00",
        "2026-12-07T10:00:00Z ",
        " 2026-12-07T10:00:00Z",
        "2026-12-07 10:00:00Z",
        "2026-13-07T10:00:00Z",
        "2026-00-07T10:00:00Z",
        "2026-12-07T10:00:00.5Z",
        "2026-12-07T10:00:00+00:00",
        "",
        "Z",
    ]
    for _ in range(300):
        text = list(rng.choice(texts[:9]))
        at = rng.randrange(len(text))
        text[at] = rng.choice("0123456789 -:TtZz9٣x")
        texts.append("".join(text))
    stamps = [
        1765190400.25,
        1765190400,
        -62135596800.0,
        -62135596801,
        -30610224000.0,
        253402300799.9999995,
        253402300800.0,
        1.9999995,
        0.5000005,
        -5e-07,
        1e10,
        2**63,
        -(2**63) - 1,
        10**30,
        1e308,
        True,
        False,
        None,
        "1765190400.5",
        " 12.5 ",
        "1_000.5",
        "1__0",
        "_1",
        "inf",
        "-Infinity",
        "nan",
        "1e400",
        "٣",
        "\u20031.5\u2003",
        "\x851",
        "\x1c1",
        "0x10",
        "",
        [],
        {},
        [1765190400],
        "12e",
        "+.5e-3",
    ]
    paths = [
        "/a/b",
        "//a",
        "///a",
        "/a/./b",
        "/a/../b",
        "/..",
        "/a//b/",
        "/a/b/..",
        "//",
        "/",
        "a/../..",
        "",
        "../a",
    ]
    for _ in range(200):
        paths.append(
            "".join(
                rng.choice(["/", "a", ".", "..", "b/", "//"])
                for _ in range(rng.randint(1, 6))
            )
        )
    answers = js(
        [{"op": "time", "text": t} for t in texts]
        + [{"op": "when", "json": json.dumps(s)} for s in stamps]
        + [{"op": "normpath", "text": p} for p in paths]
    )
    for text, answer in zip(texts, answers, strict=False):
        parsed = al.parse_time(text)
        assert answer["seconds"] == (
            None if parsed is None else int(parsed.timestamp())
        ), text
    rest = answers[len(texts) :]
    for stamp, answer in zip(stamps, rest, strict=False):
        # strftime's %Y is "1" in glibc and "0001" on macOS (and in Pythons
        # that pad it); the page writes "0001" and takes either
        assert years(answer["when"]) == years(rp._when(stamp)), stamp
        seconds = rp._seconds(stamp)
        assert answer["seconds"] == seconds or (
            seconds is None and answer["seconds"] is None
        ), stamp
    assert rest[stamps.index(-62135596800.0)]["when"] == "0001-01-01 00:00:00"
    for path, answer in zip(paths, rest[len(stamps) :], strict=True):
        import posixpath

        assert answer["path"] == posixpath.normpath(path), path


# ---- the page ------------------------------------------------------------------


def folder_check(folder: Path, options: dict[str, str] | None = None) -> dict[str, Any]:
    """checkFolder on a report folder, as the page runs it on a dropped one."""
    files = {
        f"{folder.name}/{path.relative_to(folder).as_posix()}": b64(path.read_bytes())
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }
    (answer,) = js([{"op": "folder", "files": files, "options": options or {}}])
    return answer


class _Page(HTMLParser):
    """The page as an HTML tokenizer reads it: every element with its
    attributes, and the text of each script and style element."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.texts: dict[str, list[str]] = {"script": [], "style": []}
        self._inside: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))
        if tag in self.texts:
            self._inside = tag
            self.texts[tag].append("")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))

    def handle_endtag(self, tag: str) -> None:
        if tag == self._inside:
            self._inside = None

    def handle_data(self, data: str) -> None:
        if self._inside:
            self.texts[self._inside][-1] += data


# attributes that load, link, submit or run something
LOADERS = {
    "src",
    "srcset",
    "srcdoc",
    "href",
    "action",
    "formaction",
    "data",
    "poster",
    "style",
}


def test_the_page_can_load_and_send_nothing():
    page = _Page()
    page.feed(verify_page.page())
    page.close()
    tags = [tag for tag, _ in page.elements]
    policies = [
        attrs.get("content") or ""
        for tag, attrs in page.elements
        if tag == "meta"
        and (attrs.get("http-equiv") or "").lower() == "content-security-policy"
    ]
    assert len(policies) == 1
    first = next(
        k
        for k, (tag, attrs) in enumerate(page.elements)
        if tag == "meta" and attrs.get("http-equiv")
    )
    assert first < tags.index("style") < tags.index("script")  # in force before either
    directives = dict(part.split(" ", 1) for part in policies[0].split("; "))
    assert set(directives) == {
        "default-src",
        "script-src",
        "style-src",
        "img-src",
        "base-uri",
        "form-action",
    }
    assert (
        directives["default-src"]
        == directives["base-uri"]
        == directives["form-action"]
        == "'none'"
    )
    assert (
        directives["img-src"] == "data:"
    )  # and no connect-src: fetch, XHR and sockets fall to 'none'

    def sha(text: str) -> str:
        return (
            "'sha256-"
            + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
            + "'"
        )

    scripts = page.texts["script"]
    assert len(scripts) == tags.count("script") == len(verify_page.SCRIPTS)
    assert directives["script-src"].split() == [sha(script) for script in scripts]
    (style,) = page.texts["style"]
    assert directives["style-src"] == sha(style)
    for tag, attrs in page.elements:
        for name in attrs:
            assert name not in LOADERS and not name.startswith("on"), (tag, name)
    for name in ("check.js", "page.js"):
        source = (BROWSER / name).read_text(encoding="utf-8")
        for word in (
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "import(",
            "eval(",
            "Function(",
            "innerHTML",
            "document.write",
            "sendBeacon",
        ):
            assert word not in source, (name, word)


def test_the_published_page_is_this_versions():
    published = ROOT / "docs" / "mcp-control" / verify_page.PAGE
    assert published.read_text(encoding="utf-8") == verify_page.page(), (
        "regenerate it: python -m agent_dna.mcp_control.verify_page --out docs/mcp-control/verify.html"
    )


def test_the_bundled_cryptography_is_pinned():
    build = ROOT / "tools" / "browser_check"
    package = json.loads((build / "package.json").read_text())
    lock = json.loads((build / "package-lock.json").read_text())
    pinned = package["dependencies"] | package["devDependencies"]
    for name, version in pinned.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", version), name
        assert lock["packages"][f"node_modules/{name}"]["version"] == version
    assert not [
        p for p in lock["packages"] if p.count("node_modules/") > 1
    ]  # one copy of each
    banner = (BROWSER / "crypto.js").read_text(encoding="utf-8").splitlines()[0]
    for name, version in pinned.items():
        assert f"{name} {version}" in banner
