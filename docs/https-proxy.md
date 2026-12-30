# Using Hosted HTTPS Models with SOCA

`soca-core` is intentionally **std-only** (zero external crates) so it cross-compiles cleanly to `aarch64-linux-android` inside AntiTox Code. Because Rust's standard library does not ship TLS, `HttpChatModel` rejects `https://` URLs loudly and talks plain HTTP to `127.0.0.1`.

This keeps hosted API keys **outside the SOCA process**, matching the separation between agent execution and host credentials.

## Quickstart with `scripts/model-proxy.py`

`scripts/model-proxy.py` uses only the Python standard library (`http.server`, `ssl`, `urllib.request`). It binds strictly to `127.0.0.1`, injects `UPSTREAM_API_KEY` as `Authorization: Bearer <key>`, and forwards `POST /v1/chat/completions` over verified TLS.

```bash
# 1. Start the local TLS-terminating proxy (API key stays in this process)
UPSTREAM_API_KEY="sk-your-key" python3 scripts/model-proxy.py \
  --upstream https://openrouter.ai/api/v1 \
  --port 8088

# 2. Point SOCA at the localhost proxy (no hosted key needed in SOCA)
SOCA_MODEL_URL=http://127.0.0.1:8088/v1 \
SOCA_MODEL=anthropic/claude-3.5-sonnet \
soca-server --device android \
  --android-url http://127.0.0.1:<bridge-port>/android \
  --browser-url http://127.0.0.1:<bridge-port>/browser
```

## Security Properties

- Listens on `127.0.0.1` only (never `0.0.0.0`).
- Rejects non-`https://` upstreams unless `--allow-insecure-http` is passed for local tests.
- Only proxies `POST */chat/completions` and `GET /health`.
- Caps request body size at 2 MiB and never logs request bodies or `Authorization` headers.
- Any other TLS-terminating localhost proxy (Caddy, stunnel, nginx, or AntiTox Code's Go bridge) works the same way.
