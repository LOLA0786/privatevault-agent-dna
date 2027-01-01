"""The receiver's signed word: what became of a permit (ADR 0082, rule 3), and what a
statement that was brought to it means for the payments (ADR 0085, rule 5).

Two words free a bill: the permit has ended and never got in, or it got in and was not done.
The receiver signs either as a receipt. Anybody may carry it here, an agent too: what counts
is who signed it, for which permit, and when.

``bring_statement`` is for the other company. What it gets back is signed over the bytes that
it sent, so that nobody in between can say "it arrived" for the gate.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import ssl
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from nacl.exceptions import CryptoError

from agent_dna.authority_v01 import (
    AuthorityFormatError,
    _parse_timestamp,
    sha256_digest,
    verify_document_signature,
)
from agent_dna.receiver.permit_header import PERMIT_HEADER, encode_permit_header
from agent_dna.receiver.receipts import (
    LAST_WORDS,
    OUTCOME_METHOD,
    OUTCOME_PATH,
    RECEIVER_NEVER_ADMITTED,
    RECEIVER_STATEMENT_KEPT,
    RECEIVER_STATEMENT_LATE,
    RECEIVER_STATEMENT_OLD,
    STATEMENT_PATH,
    validate_receiver_receipt,
)

# receiver_id -> receipt_key_id -> public key, as the receiver's operator gave them.
Receivers = Mapping[str, Mapping[str, str]]
_MAX_ANSWER = 64 * 1024
_ABOUT_STATEMENTS = frozenset(
    {RECEIVER_STATEMENT_KEPT, RECEIVER_STATEMENT_LATE, RECEIVER_STATEMENT_OLD}
)


class WordRefusedError(ValueError):
    """This is no word that frees the bill of this permit."""


def check_word(receipt: Any, permit: Mapping[str, Any], receivers: Receivers) -> str:
    """The word, when the receiver that the permit is for has signed it for this permit."""
    try:
        said = validate_receiver_receipt(receipt)
    except AuthorityFormatError as exc:
        raise WordRefusedError(f"not a receipt: {exc}") from exc
    audience = permit["dispatch"]["credential_audience"]
    if said["receiver_id"] != audience:
        raise WordRefusedError(f"the permit is for {audience}, and another one signed")
    key = receivers.get(audience, {}).get(said["receipt_key_id"])
    if key is None:
        raise WordRefusedError(f"no key of {audience} is known by that name")
    try:
        verify_document_signature(said, signature_field="signature", public_key=key)
    except (AuthorityFormatError, CryptoError) as exc:
        raise WordRefusedError("the signature is not the receiver's") from exc
    if said["execution_authorization_digest"] != sha256_digest(permit):
        raise WordRefusedError("it is about another permit")
    word = str(said["reason_code"])
    asked = (said["method"], said["path"]) == (OUTCOME_METHOD, OUTCOME_PATH)
    if word not in LAST_WORDS or not asked:
        raise WordRefusedError("it does not say what became of the permit")
    if word == RECEIVER_NEVER_ADMITTED and not _ended(said, permit):
        raise WordRefusedError("the permit had not ended yet")
    return word


def _ended(said: Mapping[str, Any], permit: Mapping[str, Any]) -> bool:
    try:
        asked_at = _parse_timestamp(said["received_at"], "received_at")
        return asked_at >= _parse_timestamp(permit["expires_at"], "expires_at")
    except AuthorityFormatError as exc:
        raise WordRefusedError(str(exc)) from exc


def ask_receiver(
    url: str,
    permit: Mapping[str, Any],
    *,
    tls: ssl.SSLContext | None = None,
    timeout_seconds: float = 10,
) -> dict[str, Any]:
    """Ask a receiver what became of a permit. Nothing in the answer is checked here."""
    header = {PERMIT_HEADER: encode_permit_header(permit), "Content-Length": "0"}
    return _post(url, OUTCOME_PATH, header, None, tls, timeout_seconds)


def bring_statement(
    url: str,
    statement: Mapping[str, Any],
    *,
    receiver_id: str,
    keys: Mapping[str, str],
    tls: ssl.SSLContext | None = None,
    timeout_seconds: float = 10,
) -> dict[str, Any]:
    """Bring a signed statement to the gate that pays. Its answer, with the ``reason_code``
    that the gate has signed: RECEIVER_STATEMENT_KEPT, _LATE or _OLD. WordRefusedError when
    it does not take the statement, and when the answer is not signed with one of ``keys``:
    then nothing is known, and a yes is not taken back."""
    body = json.dumps({"statement": statement}).encode()
    header = {"Content-Type": "application/json"}
    answer = _post(url, STATEMENT_PATH, header, body, tls, timeout_seconds)
    try:
        said = validate_receiver_receipt(answer.get("receipt"))
    except AuthorityFormatError as exc:
        why = answer.get("detail") or exc
        raise WordRefusedError(f"the gate has signed nothing: {why}") from exc
    key = keys.get(str(said["receipt_key_id"]))
    if said["receiver_id"] != receiver_id or key is None:
        raise WordRefusedError(
            f"{said['receiver_id']} signed with {said['receipt_key_id']}, and that is no "
            f"known key of {receiver_id}"
        )
    try:
        verify_document_signature(said, signature_field="signature", public_key=key)
    except (AuthorityFormatError, CryptoError) as exc:
        raise WordRefusedError("the signature is not the receiver's") from exc
    sent = "sha256:" + hashlib.sha256(body).hexdigest()
    if said["wire_bytes_digest"] != sent:
        raise WordRefusedError("the gate signed that for something else")
    if said["reason_code"] not in _ABOUT_STATEMENTS:
        raise WordRefusedError(f"the gate does not take it: {answer.get('detail')}")
    return {**answer, "reason_code": said["reason_code"]}


def _post(
    url: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes | None,
    tls: ssl.SSLContext | None,
    timeout_seconds: float,
) -> dict[str, Any]:
    parts = urlsplit(url)
    nearby = parts.hostname in ("127.0.0.1", "::1", "localhost")
    if not parts.hostname or parts.scheme not in (
        ("https", "http") if nearby else ("https",)
    ):
        raise ValueError(f"{url}: https://host (http only to this same computer)")
    connection: http.client.HTTPConnection
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=timeout_seconds, context=tls
        )
    else:
        connection = http.client.HTTPConnection(
            parts.hostname, parts.port, timeout=timeout_seconds
        )
    try:
        connection.request(OUTCOME_METHOD, path, body=body, headers=dict(headers))
        answer = json.loads(connection.getresponse().read(_MAX_ANSWER))
    finally:
        connection.close()
    if not isinstance(answer, dict):
        raise ValueError("not an answer of a receiver")
    return answer
