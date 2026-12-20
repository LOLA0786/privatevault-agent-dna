# OWASP LLM risk index for 2025

The IDs follow the [OWASP 2025 list](https://genai.owasp.org/llm-top-10/).
Rows without an assessment carry no coverage claim.

| ID | Topic | Evidence |
|---|---|---|
| LLM01 | Prompt injection | Unassessed |
| LLM02 | Sensitive data disclosure | Unassessed |
| LLM03 | Supply chain | Unassessed |
| LLM04 | Poisoning of data or models | Unassessed |
| LLM05 | Handling of generated output | Unassessed |
| LLM06 | Excessive agency | [Decision precedence](../tests/test_decision_engine.py) and [failure handling](../tests/test_fail_closed.py) exercise specific controls for mediated actions. See [scope](WHAT-WE-DO-NOT-CLAIM.md). |
| LLM07 | Disclosure of system prompts | Unassessed |
| LLM08 | Vectors and embeddings | Unassessed |
| LLM09 | Misinformation | Unassessed |
| LLM10 | Resource consumption limits | Unassessed |
