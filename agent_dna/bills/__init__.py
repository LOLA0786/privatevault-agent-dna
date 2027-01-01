"""One bill is paid once, whichever way it is asked for (ADR 0082), and all parts of one
order, trip or loan together are never more than its total (ADR 0085).

``book`` asks the operator's bill book what a bill is and compares the request with it.
``totals`` does the same for what a payment is a part of, and ``statements`` has what each role
has signed about it. ``attempts`` keeps the one attempt
that each bill and each part may have. ``agent_dna.api.server`` calls them on every decide and
again before a permit.
"""

TRIGGERED_BY_BILL = "bill"
TRIGGERED_BY_TOTAL = "total"
TRIGGERED_BY_STATEMENT = "statement"
