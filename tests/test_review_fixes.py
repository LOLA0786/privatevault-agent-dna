"""Small fixes from the review of the URL guard and the no-approver hold."""

from __future__ import annotations

from agent_dna.decoys.ledger import SIGHTING_MEMORY_SECONDS, DecoyLedger
from agent_dna.messages import Messages


class _Boom:
    def post(self, url, json, headers):
        key = headers["X-API-Key"]
        raise RuntimeError(f"could not post {url} with key {key}")


def test_a_non_http_error_does_not_leak_the_api_key():
    key = "pv-secret-key-value"
    messages = Messages(
        "https://user:s3cret@pv.example/base",
        api_key=key,
        agent_id="agent",
        client=_Boom(),
    )
    status, text = messages._post("/v1/decide", {"a": 1})
    assert status is None
    assert key not in text
    assert "s3cret" not in text
    assert "<redacted>" in text
    assert "RuntimeError" in text


def test_a_sighting_id_is_remembered_for_thirty_days(tmp_path):
    ledger = DecoyLedger(tmp_path / "decoys.db")
    body = {"values": ["x"]}
    start = 1_700_000_000.0
    assert ledger.accept_sighting("sim", "s-1", body, now=start) is True
    ledger.finish_sighting("sim", "s-1")
    assert ledger.accept_sighting("sim", "s-1", body, now=start + 29 * 86_400) is False
    assert (
        ledger.accept_sighting(
            "sim", "s-1", body, now=start + SIGHTING_MEMORY_SECONDS + 1
        )
        is True
    )
