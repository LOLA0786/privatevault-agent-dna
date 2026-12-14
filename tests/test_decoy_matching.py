"""Matching a planted value however it is written, in bounded time (ADR 0068).

Claims -> tests:
  - Every rewrite the review got past the first version now matches:
    digits spaced one by one, zero-width and non-breaking spaces, full-width,
    Devanagari and Bengali digits, a glued 0091, 091 or 91, %40 for @,
    "[at]"/"(dot)"/" at ", IDs with dots, spaces or slashes, a glued
    "Bearer", base64 and hex, a value split across two fields or used as a
    key (review H3) -> test_rewrites_still_match[*]
  - Lookalikes do not: another number, a planted number inside a longer
    one, part of an ID, prose, seven-digit numbers (review L4)
    -> test_lookalikes_never_match[*], test_seven_digit_numbers_are_not_phones
  - A check that would read or try too much is refused, never cut short,
    and the limits are the registry's own (review M1)
    -> test_a_check_past_the_budget_is_refused
  - No input makes a check slow: the worst inputs at the budget finish in
    well under a second (review M1)
    -> test_the_worst_inputs_stay_fast[*]
"""

from __future__ import annotations

import base64
import random
import string
import time

import pytest

from agent_dna.decoys import NONE, REFUSE, DecoyKey, DecoyRegistry, normalize
from tests.decoy_world import new_seed

PHONE = "9899010017"
EMAIL = "a.sharma@bankmail.example"
UPI = "asharma7@okbank"
ACCOUNT = "0004012345678901"
LEAD = "LD-2026-7Q4K2M"
KEY = "live_3k9x7q2m8v4n6b1c5z0w2e7r9t4y6u"


@pytest.fixture(scope="module")
def registry() -> DecoyRegistry:
    registry = DecoyRegistry(DecoyKey.from_ref(new_seed()))
    registry.add_store("crm")
    for n, (kind, value) in enumerate(
        [
            ("phone", "+91 98990-10017"),
            ("account", ACCOUNT),
            ("email", EMAIL),
            ("upi", UPI),
            ("id", LEAD),
            ("key", KEY),
        ]
    ):
        registry.plant(kind, value, store="crm", placement=f"crm#{n}")
    return registry


REWRITES = {
    "digits spaced one by one": " ".join(PHONE),
    "zero-width space": "98990​10017",
    "soft hyphen": "98990­10017",
    "non-breaking space": "98990 10017",
    "full-width digits": "".join(chr(0xFF10 + int(d)) for d in PHONE),
    "Devanagari digits": "".join(chr(0x0966 + int(d)) for d in PHONE),
    "Bengali digits": "".join(chr(0x09E6 + int(d)) for d in PHONE),
    "glued 0091": "0091" + PHONE,
    "glued 091": "091" + PHONE,
    "glued 91": "91" + PHONE,
    "+91 (0)": "+91 (0) 98990 10017",
    "commas": "98,990,10,017",
    "underscores": "98990_10017",
    "split across two fields": {"a": "98990", "b": "10017"},
    "used as a key": {PHONE: "x"},
    "a JSON number": int(PHONE),
    "base64": base64.b64encode(PHONE.encode()).decode(),
    "hex": PHONE.encode().hex(),
    "%40 for @": "a.sharma%40bankmail.example",
    "[at] and [dot]": "a.sharma [at] bankmail [dot] example",
    "(at) and (dot)": "a.sharma(at)bankmail(dot)example",
    "at and dot in words": "a.sharma at bankmail dot example",
    "upper case and a +tag": "A.Sharma+promo@BankMail.Example",
    "mailto": "mailto:a.sharma@bankmail.example",
    "base64 of an email": base64.b64encode(EMAIL.encode()).decode(),
    "UPI in a sentence": "pay to asharma7@okbank now",
    "UPI with [at]": "asharma7 [at] okbank",
    "ID with dots and spaces": "ld.2026 7q4k2m",
    "ID glued, lower case": "ld20267q4k2m",
    "ID with slashes": "LD/2026/7Q4K2M",
    "ID split across fields": {"prefix": "LD", "year": 2026, "rest": "7Q4K2M"},
    "glued Bearer": "Bearer" + KEY,
    "Authorization header": "Authorization: Bearer " + KEY,
    "key upper case": KEY.upper(),
    "url-safe base64 of the key": base64.urlsafe_b64encode(KEY.encode()).decode(),
    "account without its zeros": ACCOUNT.lstrip("0"),
    "account in groups": "0004 0123 4567 8901",
    "account in a sentence": "credit a/c 4012-3456-78901 today",
}


@pytest.mark.parametrize("name", list(REWRITES))
def test_rewrites_still_match(registry, name):
    assert registry.find([{"value": REWRITES[name]}]), name


LOOKALIKES = {
    "another number": "9899010018",
    "inside a longer number": "1234" + PHONE + "5678",
    "an amount": "18000.00",
    "the same mailbox elsewhere": "a.sharma@gmail.com",
    "prose": "meet at noon about the loan and pay 500 at the branch dot com",
    "part of the ID": "LD-2026-7Q4K",
    "part of the key": KEY[:20],
    "seven digits of the number": PHONE[:7],
    "the number reversed": PHONE[::-1],
}


@pytest.mark.parametrize("name", list(LOOKALIKES))
def test_lookalikes_never_match(registry, name):
    assert not registry.find([{"value": LOOKALIKES[name]}]), name


def test_seven_digit_numbers_are_not_phones(registry):
    assert normalize("phone", "9899010") is None
    assert normalize("phone", "+91 98990 10017") == PHONE
    with pytest.raises(ValueError, match="no usable form"):
        registry.plant("phone", "9899010", store="crm", placement="short")


def test_a_check_past_the_budget_is_refused(registry):
    text = "lorem ipsum " * 12_000  # 144,000 characters
    verdict = registry.check("agent", "sms.send", {"note": text})
    assert verdict.action == REFUSE and "characters" in verdict.note
    rng = random.Random(3)
    spaced = " ".join(rng.choice("0123456789") for _ in range(50_000))  # 99,999
    verdict = registry.check("agent", "sms.send", {"digits": spaced})
    assert verdict.action == REFUSE and "values" in verdict.note
    # the limits are the registry's own (pv decoys scan)
    roomy = DecoyRegistry(
        registry.key, registry.stores, (), registry.decoys, max_chars=400_000
    )
    assert roomy.check("agent", "sms.send", {"note": text}).action == NONE
    planted = roomy.check("agent", "sms.send", {"note": text + PHONE})
    assert planted.action == "incident"


def _worst_inputs() -> dict[str, object]:
    rng = random.Random(5)
    n = 120_000
    return {
        "digits spaced one by one": " ".join(
            rng.choice("0123456789") for _ in range(n // 2)
        ),
        "digits and dashes": "-".join(rng.choice("0123456789") for _ in range(n // 2)),
        "zeros": " ".join("0" for _ in range(n // 2)),
        "words": " ".join(
            "".join(rng.choice(string.ascii_lowercase) for _ in range(5))
            for _ in range(n // 6)
        ),
        "dotted letters and digits": ".".join(
            "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(3))
            for _ in range(n // 4)
        ),
        "base64 of spaced digits": base64.b64encode(
            (" ".join("9 8 9 9" for _ in range(n // 12))).encode()
        ).decode()[: n - 8],
        "hex of spaced digits": (" ".join("1 2 3 4" for _ in range(n // 16)))
        .encode()
        .hex()[:n],
        "a run of spaces then a bracket": " " * (n - 1) + "[",
        "a long local part with no @": "a" * n,
        "many small numbers": [str(rng.randrange(10**9)) for _ in range(n // 11)],
        "percent signs": "%41" * (n // 3),
    }


@pytest.mark.parametrize("name", list(_worst_inputs()))
def test_the_worst_inputs_stay_fast(registry, name):
    value = _worst_inputs()[name]
    started = time.process_time()
    verdict = registry.check("agent", "sms.send", {"value": value})
    spent = time.process_time() - started
    assert verdict.action in (NONE, REFUSE), name
    assert spent < 1.0, f"{name}: {spent:.2f} s of CPU"
