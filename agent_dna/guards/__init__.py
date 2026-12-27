"""Guards: separate programs that watch and report (ADR 0078).

A guard sends codes about a bank account, a vendor or an agent. The server looks them up
by itself on every decide and again before a permit, and they can only make the answer
stricter. ``config`` reads the operator's ``PV_GUARDS_FILE``, ``ledger`` keeps findings
and their signed log, ``gate`` says which findings meet a request.
"""

TRIGGERED_BY_GUARD = "guard"
GUARDS_CLEAR = "guards.clear"  # what a person approves to end a finding
