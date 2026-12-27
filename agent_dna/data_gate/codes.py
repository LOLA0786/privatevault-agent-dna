"""Why nothing went out. For the owner's log; the caller is told no, and no reason."""

from __future__ import annotations

UNKNOWN_AGENT = "UNKNOWN_AGENT"
OTHER_PRESENTER = "OTHER_PRESENTER"
NOT_AN_OPERATION = "NOT_AN_OPERATION"
MALFORMED = "MALFORMED"
FIELD_NOT_ALLOWED = "FIELD_NOT_ALLOWED"
NOT_SIGNED = "NOT_SIGNED"
NO_ANSWER = "NO_ANSWER"
NO_RECORD = "NO_RECORD"
ANOTHER_RECORD = "ANOTHER_RECORD"
FIELD_EMPTY = "FIELD_EMPTY"
TOO_MANY_FIELDS = "TOO_MANY_FIELDS"
NEVER_TOGETHER = "NEVER_TOGETHER"
TOO_MUCH_OUTSIDE = "TOO_MUCH_OUTSIDE"
NEVER_TOGETHER_OUTSIDE = "NEVER_TOGETHER_OUTSIDE"
PEOPLE_TODAY = "PEOPLE_TODAY"
PEOPLE_THIS_YEAR = "PEOPLE_THIS_YEAR"
TOO_LATE = "TOO_LATE"
TEXT_NOT_HELD = "TEXT_NOT_HELD"

# Asking about somebody who is not there counts as asking about a person: otherwise
# numbers could be tried out until one gives an answer.
ASKED_ABOUT = frozenset({NO_RECORD, ANOTHER_RECORD, FIELD_EMPTY})

IN_WORDS = {
    UNKNOWN_AGENT: "the agent belongs to no receiver in the file",
    OTHER_PRESENTER: "the certificate is not one of this receiver's",
    NOT_AN_OPERATION: "this receiver may have nothing of that kind",
    MALFORMED: "the request is not one number and a list of fields",
    FIELD_NOT_ALLOWED: "a field that this receiver may not have",
    NOT_SIGNED: "no person has signed for it",
    NO_ANSWER: "the database gave no answer that can be used",
    NO_RECORD: "there is nobody with this number",
    ANOTHER_RECORD: "the database answered with another number",
    FIELD_EMPTY: "a field is empty, or not what the file says",
    TOO_MANY_FIELDS: "more fields of this person than this receiver may have",
    NEVER_TOGETHER: "fields that one receiver never has together",
    TOO_MUCH_OUTSIDE: "more fields of this person than may be outside",
    NEVER_TOGETHER_OUTSIDE: "fields that are never outside together",
    PEOPLE_TODAY: "too many people in one day",
    PEOPLE_THIS_YEAR: "too many people in one year",
    TOO_LATE: "it took too long",
    TEXT_NOT_HELD: "PrivateVault does not hold this agent's words",
}
