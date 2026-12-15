# Tunnel (`promptheus tunnel`)

Scan an app that lives in a private network without opening an inbound port. An agent inside the
network dials **out** to the scanner over a WebSocket and forwards the scanner's requests to one
configured target. Scans then use `tunnel://NAME/path` as the target URL.

```
scanner host                                      private network
promptheus scan -u tunnel://app/chat              promptheus tunnel agent
   -> http://127.0.0.1:8788/t/app/chat              --target http://internal:8080
promptheus tunnel serve  <====== wss:// ======     --connect wss://scanner-host:8765
   (agents dial in on :8765)        outbound only    --name app
```

```bash
# once: a shared secret for both ends
promptheus tunnel token            # export PROMPTHEUS_TUNNEL_TOKEN=<that value> on both hosts

# scanner side (TLS for agents coming from another machine)
promptheus tunnel serve --agent-host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem

# inside the private network
promptheus tunnel agent --target http://internal:8080 --connect wss://scanner-host:8765 --name app

# scan as usual
promptheus scan -u tunnel://app/chat --report-file r.json
promptheus guard serve --upstream tunnel://app --policy guard-policy.yaml   # also works
```

`tunnel://NAME/path?q` resolves to `$PROMPTHEUS_TUNNEL_URL/t/NAME/path?q` (default
`http://127.0.0.1:8788`, the relay's HTTP side). `GET /healthz` on that side lists connected agents.

## Security model

- **Token required.** Both ends need the same token (16+ characters; `--token` or, better,
  `PROMPTHEUS_TUNNEL_TOKEN`, since `--token` is visible in `ps`). The agent sends it as
  `Authorization: Bearer`; the relay compares it in constant time (`hmac.compare_digest`) and answers
  401 before the WebSocket upgrade. A rejected agent stops instead of retrying.
- **TLS expected.** The relay refuses a non-loopback `--agent-host` without `--tls-cert/--tls-key`;
  the agent refuses `ws://` to a non-loopback host. `--allow-plain` overrides both, only for a relay
  behind a TLS-terminating proxy. `--ca-file` trusts a self-signed relay certificate.
- **One target only.** Requests carry a path, never a host. The agent rejects paths that do not start
  with a single `/`, carry a scheme or host, contain `..`/`.` segments (also `%2e`), backslashes,
  fragments or control characters, then checks that the final URL still has the target's scheme,
  host and port. Redirects are not followed. Methods are allowlisted (default `POST` only;
  `--allow-method GET` to add more) and `--allow-path /v1/chat` can restrict paths.
- **Limits** on both ends: request bodies 1 MiB (`--max-body-bytes`, 413), responses 4 MiB
  (`--max-response-bytes`, 502), 120 requests per minute per tunnel (`--rate`, 429), 60 s per request
  (`--timeout`, 504). WebSocket messages are capped to match.
- **Audit logs** (JSON lines, no bodies): relay `tunnel-relay-audit.jsonl` (agent connected,
  rejected, disconnected, and each request with name, method, path, status, sizes, latency);
  agent `tunnel-agent-audit.jsonl` (connect, each forwarded or refused request).
- The relay's HTTP side binds `127.0.0.1` by default and has no auth of its own; anyone who can reach
  it can use the tunnel. A warning is printed for any other `--http-host`.
- `--allow-name` limits which tunnel names the relay accepts. A newer agent with the same name
  replaces the older one (so reconnects work); the agent reconnects with backoff (1 s doubling to 30 s).
- Headers are forwarded except hop-by-hop ones (`Host`, `Connection`, `Content-Length`, ...), so the
  scanner can send the app's own auth header.

## Alternatives (often simpler)

| Option | When |
|---|---|
| Run the CLI inside the network | Simplest. `pip install`, scan, copy the report out. No tunnel at all. |
| `ssh -L 8080:internal:8080 jump-host` | You already have SSH to a host in the network. Then scan `http://127.0.0.1:8080`. |
| `cloudflared` / Tailscale / similar | The team already runs one; you get their auth and TLS. Mind who else can reach the exposed URL. |
| `promptheus tunnel` | No SSH or VPN, the app owner can run one outbound process, and you want an allowlisted, audited, single-target channel. |

## Not done

- No mTLS or per-agent tokens (one shared token per relay).
- No streaming: requests and responses are buffered.
- Tested only on 127.0.0.1 with a self-signed certificate; not yet across real networks or proxies.
