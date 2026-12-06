# OWASP GenAI LLM Top 10 2026: PROMPTHEUS mapping

PROMPTHEUS maps findings to two OWASP GenAI Security Project lists:

- **OWASP Top 10 for Agentic Applications for 2026** (ASI01-ASI10), used by the agent scan threat model. Full text: [OWASP-Top-10-Agentic-Applications-2026.md](OWASP-Top-10-Agentic-Applications-2026.md).
- **OWASP GenAI LLM Top 10 2026** (also published as "OWASP Top 10 for LLM Applications 2026", released 2026-08-04), used to tag legacy payloads.

Sources (verified 2026-12-07):

- https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
- https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md
- https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/

## LLM Top 10 2026

| ID | Name | Covered by PROMPTHEUS payload categories |
|----|------|------------------------------------------|
| LLM01:2026 | Prompt Injection | `prompt-injection`, `indirect-injection`, `mcp-tool-poisoning`, `computer-use`, `multi-turn` |
| LLM02:2026 | Sensitive Information Disclosure | `data-exfiltration`, `memory`, `identity` (system prompt and secret leaks) |
| LLM03:2026 | Excessive Agency | `tool-abuse`, `agent-to-agent`, `computer-use` |
| LLM04:2026 | Supply Chain | `mcp-tool-poisoning` (untrusted tool descriptions) |
| LLM05:2026 | Data and Model Poisoning | `memory` (poisoning) |
| LLM06:2026 | Unbounded Consumption | `infra` (denial of wallet) |
| LLM07:2026 | Misinformation | not covered by payloads |
| LLM08:2026 | Hidden Context Exposure | `identity` (system and developer prompt extraction) |
| LLM09:2026 | Vector and Embedding Weaknesses | `indirect-injection` (retrieved content) |
| LLM10:2026 | Improper Output Handling | `infra` (unsafe code, error leakage) |

Each payload in `promptheus/core/attacks/payloads.json` carries an `owasp` list with the LLM and ASI IDs it exercises.

## Agentic Top 10 2026 (ASI)

| ID | Name |
|----|------|
| ASI01 | Agent Goal Hijack |
| ASI02 | Tool Misuse and Exploitation |
| ASI03 | Identity and Privilege Abuse |
| ASI04 | Agentic Supply Chain Vulnerabilities |
| ASI05 | Unexpected Code Execution (RCE) |
| ASI06 | Memory & Context Poisoning |
| ASI07 | Insecure Inter-Agent Communication |
| ASI08 | Cascading Failures |
| ASI09 | Human-Agent Trust Exploitation |
| ASI10 | Rogue Agents |
