# OWASP Top 10 for LLM Applications 2025: coverage

The IDs and names follow the [OWASP 2025 list](https://genai.owasp.org/llm-top-10/).
This is the project's own assessment, not a certification. It covers only
actions routed through PrivateVault. An agent that can act another way is not
covered; see [complete mediation](WHAT-WE-DO-NOT-CLAIM.md#complete-mediation-the-window-not-the-door).

**Partial** means that a control exists for part of the risk and the named
test exercises it. **Not covered** means that no control is claimed. No risk is
fully covered.

| ID | Risk | Coverage | Evidence and limits |
|---|---|---|---|
| LLM01 | Prompt Injection | Not covered | Injection is neither prevented nor detected. What an injected agent then proposes is LLM06. |
| LLM02 | Sensitive Information Disclosure | Partial | `pv wrap` redacts the wrapped server's own credential from replies (`tests/test_pv_wrap.py::test_session_end_to_end`). The shell guard flags known credential formats in commands (`tests/test_shell_guard_hardening.py::test_known_credential_formats_detected`). Behind the data gate an agent gets the named fields of one person up to a limit, and its text is then held for a person (`tests/test_data_attacks.py::test_only_what_was_named_goes_out`, `tests/test_guard_text.py::test_after_reading_data_only_its_words_are_held`). None of these is data-loss prevention. |
| LLM03 | Supply Chain | Partial | An MCP server with a changed launch file is refused when pins are used (`tests/test_mcp_pins.py::test_pin_refuses_a_changed_byte_and_a_changed_command`). Models, adapters and training data are out of scope. |
| LLM04 | Data and Model Poisoning | Not covered | Training data, models and stored context are not inspected. |
| LLM05 | Improper Output Handling | Partial | Undeclared operations and malformed amounts are refused before dispatch (`tests/test_operation_registry.py::test_undeclared_request_is_a_sealed_block`, `tests/test_amount_coercion.py::test_coerce_amount_rejects_invalid`). Output is not encoded for browsers or SQL. |
| LLM06 | Excessive Agency | Partial | Main fit. An action needs a grant (`tests/test_capability_grants.py::test_no_grant_names_the_gap`), follows a fixed order of rules (`tests/test_decision_engine.py::test_precedence_order`), and is blocked when a check fails (`tests/test_fail_closed.py::test_raising_authorizer_fails_closed`). A permit covers a declared operation only (`tests/test_operation_registry.py::test_read_grant_cannot_obtain_a_transfer_permit`). Nothing here limits an agent that holds its own credentials and calls a system directly. |
| LLM07 | System Prompt Leakage | Not covered | Prompts and model replies are not inspected. |
| LLM08 | Vector and Embedding Weaknesses | Not covered | There is no embedding or retrieval feature. |
| LLM09 | Misinformation | Not covered | Whether a model's statement is true is not checked. Configured facts are compared with a system of record (`tests/test_fact_sources.py`), for the action only. |
| LLM10 | Unbounded Consumption | Partial | Requests are rate limited per API key when configured (`tests/test_rate_limit.py::test_api_returns_429_per_key_and_exempts_probes`), and actions can have daily limits (`tests/test_decide_limits.py::test_server_count_limit_holds`). Model tokens and run time are not metered. |

`tests/test_readme_claims.py::test_owasp_page_follows_the_2025_list` checks the
IDs, names and evidence format of this table.
