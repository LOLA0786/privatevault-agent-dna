"""The load harness builds a decide body and reads Locust's own CSV.

It does not start Locust. Measured latencies live in docs/benchmarks.md,
copied from a run, not from this test.
"""

from __future__ import annotations

from benchmarks.decide_load import decide_body, parse_locust_stats


def test_decide_body_is_a_mintable_read():
    body = decide_body()
    assert body["capability"] == "crm.read_contact"
    assert body["execution_action"]["action"] == "crm.read_contact"
    assert body["execution_action"]["parameters"] == body["arguments"]
    assert body["dispatch_context"]["serialization"] == "pv-json-parameters/0.1"
    assert body["request_id"]


def test_locust_stats_parser_reads_the_decide_row(tmp_path):
    path = tmp_path / "ed25519_stats.csv"
    path.write_text(
        "Type,Name,Request Count,Failure Count,Requests/s,50%,95%,99%\n"
        "POST,/v1/decide,100,0,10.5,4.0,9.0,12.0\n"
        "GET,Aggregated,100,0,10.5,4.0,9.0,12.0\n",
        encoding="utf-8",
    )
    stats = parse_locust_stats(path)
    assert stats == {
        "requests": 100.0,
        "failures": 0.0,
        "requests_per_s": 10.5,
        "p50_ms": 4.0,
        "p95_ms": 9.0,
        "p99_ms": 12.0,
    }
