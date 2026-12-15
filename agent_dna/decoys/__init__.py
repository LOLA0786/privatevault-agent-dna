"""Decoys on the agent's path (ADR 0068, "Maya").

Fake borrower records, contact details and payout keys the bank owns,
planted where agents look, each unique to its place. An action carrying one
that an agent asks PrivateVault to decide (``POST /v1/decide``) is refused
before it runs and the agent suspended, in the same request; a planted
value used elsewhere is recorded when a sighting reports it, and blocked
nowhere:

* ``values``     what a decoy is, normalization, the keyed hash
* ``registry``   where decoys are planted and what touching one means
* ``mint``       fake records and payout keys from the bank's own layout
* ``ledger``     chained, signed incident events
* ``report``     the six-hour incident report draft
* ``simulator``  the payout API decoy keys lead to
* ``cli``        ``pv decoys ...``
"""

from agent_dna.decoys.registry import (
    INCIDENT,
    NONE,
    REFUSE,
    SKIP,
    Decoy,
    DecoyGate,
    DecoyRegistry,
    DecoyRegistryError,
    Hit,
    QuietRule,
    Store,
    TripVerdict,
)
from agent_dna.decoys.values import (
    DECOY_SPEC,
    KINDS,
    DecoyKey,
    ScanBudget,
    ScanTooLargeError,
    candidates,
    normalize,
)

__all__ = [
    "DECOY_SPEC",
    "INCIDENT",
    "KINDS",
    "NONE",
    "REFUSE",
    "SKIP",
    "Decoy",
    "DecoyGate",
    "DecoyKey",
    "DecoyRegistry",
    "DecoyRegistryError",
    "Hit",
    "QuietRule",
    "ScanBudget",
    "ScanTooLargeError",
    "Store",
    "TripVerdict",
    "candidates",
    "normalize",
]
