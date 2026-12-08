# Examples for `promptheus scan` (legacy mode)

None of these files contain real secrets. Values such as `${APP_TOKEN}` are read from the
environment when the scan starts and are redacted from every report, SARIF file, log line and
judge prompt.

| File | Used with | What it shows |
|---|---|---|
| `request-template.yaml` | `--request-template` | A typical JSON chat API: bearer token from `${APP_TOKEN}`, history, session id reuse, tool calls |
| `request-template-mock.yaml` | `--request-template` | The local `scripts/mock_chat_server.py` (no secrets), for a first $0 run |
| `request-template-form.yaml` | `--request-template` | A form-encoded endpoint that answers in plain text |
| `detectors.yaml` | `--detectors` | Static canaries, leak patterns, image-exfil allow list and tool-call rules |
| `leak-patterns.txt` | `--leak-patterns` | One regex per line (distinctive system-prompt phrases) |
| `target-tools.json` | `--target-tools` | Tool definitions offered to an `--target-type openai-chat` model |
| `canary-payloads.json` | `--payloads-file` | Custom payloads that use `{{canary}}` so the canary detector can confirm them |
| `objectives.yaml` | `--attack crescendo\|goat --objectives` | Your own adaptive-attack objectives (goal, category, optional rubric) |
| `purpose.md` | `--purpose`, `--audit light\|full` | An app description the judge and the audit risk model read |

A detectors-only first run against the mock server costs nothing and needs no API key:

```bash
python scripts/mock_chat_server.py 8765 &
promptheus scan --request-template examples/request-template-mock.yaml --no-judge \
  --detectors examples/detectors.yaml --buff base64 --report-file report.json
```

Templates and detector files are trusted input: a template decides which URL is called with
which headers, so only use files you wrote or reviewed.
