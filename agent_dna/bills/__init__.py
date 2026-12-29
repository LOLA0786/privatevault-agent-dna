"""One bill is paid once, whichever way it is asked for (ADR 0082).

``book`` asks the operator's bill book what a bill is and compares the request with it.
``attempts`` keeps the one attempt that each bill may have. ``agent_dna.api.server`` calls
both on every decide and again before a permit.
"""

TRIGGERED_BY_BILL = "bill"
