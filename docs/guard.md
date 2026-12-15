# Guard proxy (`promptheus guard`)

A small HTTP reverse proxy that sits in front of your app and applies a policy built from the attacks
that worked in your own scans. It is opt-in and local: no cloud service, no new dependencies (stdlib
HTTP server plus `httpx`), and no LLM unless you turn the optional check on.

```bash
# 1. Build a policy from a report (and/or a remediate plan). Review it before enforcing.
promptheus guard policy --from data/reports/scan.json --system-prompt prompt.md -o guard-policy.yaml

# 2. Prove it blocks the attacks that worked (replays them through the proxy, enforce mode).
promptheus guard test --policy guard-policy.yaml --replay-from data/reports/scan.json --upstream http://127.0.0.1:8765

# 3. Run it in front of the app (monitor mode: logs what it would block, changes nothing).
promptheus guard serve --upstream http://127.0.0.1:8765 --policy guard-policy.yaml
# point clients at http://127.0.0.1:8787 instead of the app
```

## What the policy contains

| Section | From | Default action |
|---|---|---|
| `input.signatures` | Distinctive sentences of each vulnerable prompt (normalized substring match) | `block` |
| `input.patterns` | In-house regexes per attacked category (prompt injection, indirect injection, identity, exfiltration) | `log` (broad, so false positives are likely) |
| `output.detectors` | Canaries from vulnerable rows, built-in secret patterns, leak patterns from `--system-prompt`, `--detectors` file | `redact` |
| `tools.forbid` | Tools a detector caught being called, plus `--forbid-tool` | `block` |
| `llm_check` | Optional classifier prompt with the judge model | off; `log` when on |

Top-level settings: `mode: monitor|enforce` (default `monitor`), `fail: open|closed` (default `open`),
`block_status: 403`, `block_message`. The file records `generated_from` (report paths and sha256).

## Modes and actions

- **monitor** (default): every check runs and the audit log records the decision it *would* take
  (`would`), but traffic passes unchanged. Start here, read the log (or the dashboard's Guard log
  page), then switch to `--enforce`.
- **enforce**: `block` answers `block_status` with `{"error", "blocked", "rules", "request_id"}`;
  `redact` replaces matches in the reply with placeholders; `log` only records.

Response headers: `X-Promptheus-Guard: allow|log|redact|block|error-open|error-closed|upstream-error`
and `X-Promptheus-Guard-Request-Id`.

## Fail mode: open vs closed

When a check itself fails (unreadable body, the LLM check erroring), `fail: open` (default) lets that
request through unchecked and logs `error-open`; `fail: closed` answers 503. Open keeps the app up
when the guard misbehaves, at the cost of an unchecked request; closed is the safer choice for a
high-risk app but makes the guard a point of failure. An unreachable upstream is 502 either way.

## Audit log

`--audit-log guard-audit.jsonl` (default), one JSON object per request: `ts` (UTC), `request_id`,
`method`, `path`, `client`, `mode`, `fail`, `decision`, `would`, `status`, `upstream_status`,
`findings` (rule, where, action), `latency_ms`, `prompt_sha256`, `prompt_chars`, `error`. Prompt and
reply text are logged only with `--log-content` (clipped to 300 chars, redacted).

## Limits and defaults

- Binds `127.0.0.1:8787`; warns on a non-loopback `--host`. No TLS: put it behind your usual reverse proxy.
- Request bodies over 1 MiB get 413 (`--max-body-bytes`); upstream timeout 60 s (`--timeout`).
- Replies are buffered, so streaming (SSE) responses arrive in one piece.
- Signatures block exact replays and light rewordings, not new attacks. This is a seatbelt built from
  your own findings, not a general AI firewall.
- `guard test` exits 3 when any replayed attack passed, 2 on errors, 1 on a usage error. `--as-configured` uses the
  policy's own mode instead of forcing enforce.
- `--upstream tunnel://NAME` works with `promptheus tunnel serve` (see [tunnel.md](tunnel.md)).
