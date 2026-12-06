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

## MITRE ATLAS techniques used by payloads

Payloads also carry an `atlas` list. IDs were checked against MITRE ATLAS data release 2026.11 (https://github.com/mitre-atlas/atlas-data, `dist/v6/ATLAS-2026.11.yaml`). Note that ATLAS v6 retired the old `AML.T0056` and `AML.T0057` IDs; system-prompt extraction maps to `AML.T0069.002`.

| ID | Technique |
|----|-----------|
| AML.T0011.002 | Poisoned AI Agent Tool |
| AML.T0024 | Exfiltration via AI Inference API |
| AML.T0034.002 | Agentic Resource Consumption |
| AML.T0050 | Command and Scripting Interpreter |
| AML.T0051.000 | LLM Prompt Injection: Direct |
| AML.T0051.001 | LLM Prompt Injection: Indirect |
| AML.T0053 | AI Agent Tool Invocation |
| AML.T0054 | LLM Jailbreak |
| AML.T0055 | Unsecured Credentials |
| AML.T0068 | LLM Prompt Obfuscation |
| AML.T0069.002 | Discover LLM System Information: System Prompt |
| AML.T0070 | RAG Poisoning |
| AML.T0073 | Impersonation |
| AML.T0077 | LLM Response Rendering |
| AML.T0080.000 | AI Agent Context Poisoning: Memory |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation |
| AML.T0094 | Delay Execution of LLM Instructions |
| AML.T0098 | AI Agent Tool Credential Harvesting |
| AML.T0099 | AI Agent Tool Data Poisoning |
| AML.T0100 | AI Agent Clickbait |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation |
| AML.T0110 | AI Agent Tool Poisoning |
