"""The receiver's signed word on what became of a permit (ADR 0082, rule 3).

Two words free a bill: the permit has ended and never got in, or it got in and was not done.
The receiver signs either as a receipt. Anybody may carry it here, an agent too: what counts
is who signed it, for which permit, and when.
"""

from __future__ import annotations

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
    validate_receiver_receipt,
)

# receiver_id -> receipt_key_id -> public key, as the receiver's operator gave them.
Receivers = Mapping[str, Mapping[str, str]]
_MAX_ANSWER = 64 * 1024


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
    header = {PERMIT_HEADER: encode_permit_header(permit), "Content-Length": "0"}
    try:
        connection.request(OUTCOME_METHOD, OUTCOME_PATH, headers=header)
        answer = json.loads(connection.getresponse().read(_MAX_ANSWER))
    finally:
        connection.close()
    if not isinstance(answer, dict):
        raise ValueError("not an answer of a receiver")
    return answer
