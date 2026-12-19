"""
Voter independence.

Three agents that approve are three opinions only if they could have
disagreed. If they run the same model with the same instructions under the
same operator, one prompt injection or one blind spot moves all three, and a
"3 of 3" quorum is one opinion counted three times.

Signatures cannot see this: three keys sign three valid votes. What can be
checked is what the OPERATOR declared about each voter when pinning the
roster -- its model, its provider, its operator -- and a rule over those:

    "require_distinct": {"provider": 2, "operator": 2}

means the approving voters must between them span at least two providers
and at least two operators. A voter with no declared value for an attribute
contributes nothing toward it, so an undeclared roster cannot satisfy a rule
by omission.

Labels are normalized when the roster is loaded (``normalize_label``), so
spelling variants of one provider cannot be counted as several.

One attribute is measured, not declared: ``party`` (ADR 0063). Voters
joined by any chain of channel contact within the contact window are one
party, and a voter in the initiator's party counts for none, so

    "require_distinct": {"party": 2}

needs approving voters from two parties that never talked to each other or
to the initiator through a channel. It needs PV_CHANNELS_FILE.

Limit: model, provider and operator are the operator's declarations, and a
party is only what the channels saw. Nothing here measures whether voters
talk some other way, or whether a voter runs the model its roster entry
says.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

ATTRIBUTES = ("model", "provider", "operator")
# Measured from channel contact when a quorum is checked, never declared.
MEASURED_ATTRIBUTES = ("party",)


def normalize_label(value: str) -> str:
    """One spelling per label, or a ValueError.

    "Acme", "acme " and "ACME" are one provider. Compatibility forms are
    folded (NFKC), case is folded and whitespace is collapsed. A label that
    is still not plain printable ASCII is refused: a Cyrillic "а" in "аcme"
    renders like "acme" and would otherwise count as a second provider.
    """
    import unicodedata

    folded = " ".join(unicodedata.normalize("NFKC", value).casefold().split())
    if not folded or not folded.isascii() or not folded.isprintable():
        raise ValueError(f"label {value!r} must be printable ASCII after normalization")
    return folded


def independence_shortfall(
    approvers: Iterable[str],
    attributes: Mapping[str, Mapping[str, str]],
    require: Mapping[str, int],
) -> list[str]:
    """Rules in ``require`` the approving voters fail, as readable reasons.

    ``attributes`` maps voter id to its declared attribute values. An empty
    list means every rule is met.
    """
    approving = list(approvers)
    shortfalls: list[str] = []
    for attribute, needed in sorted(require.items()):
        values = {
            attributes.get(voter, {}).get(attribute)
            for voter in approving
            if attributes.get(voter, {}).get(attribute)
        }
        if len(values) < needed:
            shortfalls.append(
                f"{attribute}: approving voters span {len(values)} distinct "
                f"value(s), {needed} required"
            )
    return shortfalls
