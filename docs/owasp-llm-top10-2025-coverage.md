# OWASP LLM risk index for 2025

The IDs follow the [OWASP 2025 list](https://genai.owasp.org/llm-top-10/).
Rows without an assessment carry no coverage claim.

| ID | Risk | Evidence |
|---|---|---|
| LLM01 | Prompt Injection | Unassessed |
| LLM02 | Sensitive Information Disclosure | Unassessed |
| LLM03 | Supply Chain | Unassessed |
| LLM04 | Data and Model Poisoning | Unassessed |
| LLM05 | Improper Output Handling | Unassessed |
| LLM06 | Excessive Agency | [Decision precedence](../tests/test_decision_engine.py) and [failure handling](../tests/test_fail_closed.py) exercise specific controls for mediated actions. See [scope](WHAT-WE-DO-NOT-CLAIM.md). |
| LLM07 | System Prompt Leakage | Unassessed |
| LLM08 | Vector and Embedding Weaknesses | Unassessed |
| LLM09 | Misinformation | Unassessed |
| LLM10 | Unbounded Consumption | Unassessed |
