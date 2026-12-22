"""A suspension at one organisation reaches another organisation's receiver.

Two real API processes publish ``GET /v1/revocations``. A receiver that needs
both organisations keeps a verified copy of each list with the receiver kit's
own refresher. The claims:

  - a suspension is enforced at the receiver within one refresh
    -> test_a_suspension_reaches_the_receiver
  - an organisation that cannot be reached stops admission once its list
    expires, and admission resumes when it is back
    -> test_an_unreachable_organisation_stops_admission
  - one organisation cannot speak for another, and an older list never
    replaces a newer one -> test_lists_cannot_be_swapped_or_rolled_back
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from agent_dna.multi_org_revocation import MultiOrgRevocationCache
from agent_dna.revocation_list import (
    RECEIVER_PERMIT_REVOKED,
    RECEIVER_REVOCATION_LIST_STALE,
    RevocationListError,
)
from network.receiver_kit.revocations import RevocationRefresher
from tests.cross_org_world import Organisation
from tests.multi_instance.cluster import _free_ports

LIST_SECONDS = 4
REFRESH_SECONDS = 1
PERMIT = {
    "execution_authorization_id": "eauth-1",
    "action": {"subject_key_id": "buyer-agent"},
}


@pytest.fixture
def organisations(tmp_path):
    made = [
        Organisation(name, tmp_path / name, port, list_seconds=LIST_SECONDS)
        for name, port in zip(("org-buyer", "org-bank"), _free_ports(2), strict=True)
    ]
    try:
        yield [org.start() for org in made]
    finally:
        for org in made:
            org.stop()


@pytest.fixture
def receivers(organisations, tmp_path):
    """Two receivers, each with its own copies and its own refreshers."""
    caches, refreshers = [], []
    for _ in range(2):
        cache = MultiOrgRevocationCache([org.trust_bundle for org in organisations])
        caches.append(cache)
        for org in organisations:
            key_file = tmp_path / f"{org.name}.key"
            key_file.write_text(org.env["PV_AUDITOR_KEY"])
            refresher = RevocationRefresher(
                cache.cache_for(org.name),
                url=org.url + "/v1/revocations",
                api_key_file=key_file,
                interval_seconds=REFRESH_SECONDS,
            )
            refresher.start()
            refreshers.append(refresher)
    yield caches
    for refresher in refreshers:
        refresher.stop()


def _refusal(cache, *required: str) -> tuple[str, str] | None:
    needed = required or ("org-buyer", "org-bank")
    return cache.refusal(needed, PERMIT, now=datetime.now(UTC))


def _until(condition: Callable[[], bool], seconds: float) -> float:
    start = time.monotonic()
    while not condition():
        waited = time.monotonic() - start
        assert waited < seconds, f"not within {seconds} s"
        time.sleep(0.05)
    return time.monotonic() - start


def test_a_suspension_reaches_the_receiver(organisations, receivers):
    _, bank = organisations
    assert [_refusal(cache) for cache in receivers] == [None, None]
    bank.suspend("buyer-agent")
    # One refresh interval, plus time to fetch on a slow machine. It must not
    # take the expiry of the old list to get there.
    for cache in receivers:
        _until(lambda cache=cache: _refusal(cache) is not None, LIST_SECONDS - 1)
        code, detail = _refusal(cache)
        assert code == RECEIVER_PERMIT_REVOKED and "org-bank" in detail
        # The buyer did not suspend anyone: where only it is asked, no refusal.
        assert _refusal(cache, "org-buyer") is None


def test_an_unreachable_organisation_stops_admission(organisations, receivers):
    buyer, _ = organisations
    cache = receivers[0]
    assert _refusal(cache) is None
    buyer.stop()
    _until(lambda: _refusal(cache) is not None, LIST_SECONDS + 3)
    code, detail = _refusal(cache)
    assert code == RECEIVER_REVOCATION_LIST_STALE and "org-buyer" in detail
    assert _refusal(cache, "org-bank") is None
    buyer.start()
    _until(lambda: _refusal(cache) is None, 10)


def test_lists_cannot_be_swapped_or_rolled_back(organisations):
    buyer, bank = organisations
    cache = MultiOrgRevocationCache([buyer.trust_bundle, bank.trust_bundle])

    def fetch(org: Organisation) -> dict:
        return org.call("GET", "/v1/revocations", org.env["PV_AUDITOR_KEY"]).json()

    old, foreign = fetch(bank), fetch(buyer)
    cache.update("org-bank", old)
    with pytest.raises(RevocationListError):
        cache.update("org-bank", foreign)
    with pytest.raises(RevocationListError):
        cache.update("org-bank", foreign | {"organisation_id": "org-bank"})
    with pytest.raises(RevocationListError, match="untrusted organisation"):
        cache.update("org-other", old)

    bank.suspend("buyer-agent")
    time.sleep(1.1)  # lists are dated to the second
    cache.update("org-bank", fetch(bank))
    with pytest.raises(RevocationListError, match="rollback"):
        cache.update("org-bank", old)
    assert _refusal(cache, "org-bank")[0] == RECEIVER_PERMIT_REVOKED
