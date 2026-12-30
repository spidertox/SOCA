#!/usr/bin/env python3
"""Minimal stdlib-only localhost HTTP -> HTTPS OpenAI-compatible model proxy.

Keeps hosted API keys OUTSIDE the SOCA Rust process while allowing
std-only `HttpChatModel` (which speaks plain HTTP to 127.0.0.1) to use
any hosted HTTPS OpenAI-compatible endpoint (OpenRouter, DeepSeek,
OpenAI, Groq, etc.).

Usage:
  UPSTREAM_API_KEY="sk-..." python3 scripts/model-proxy.py \
      --upstream https://openrouter.ai/api/v1 \
      --port 8088

Then start soca-server with:
  SOCA_MODEL_URL=http://127.0.0.1:8088/v1 \
  SOCA_MODEL=anthropic/claude-3.5-sonnet \
  soca-server
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_BODY_BYTES = 2 * 1024 * 1024
ALLOWED_METHODS = {"POST", "GET"}


def build_upstream_url(base_url: str, req_path: str) -> str:
    base = base_url.rstrip("/")
    path = req_path.split("?", 1)[0]
    if base.endswith("/chat/completions"):
        return base
    if path.endswith("/chat/completions"):
        suffix = "/chat/completions"
    elif path.startswith("/v1/"):
        suffix = path[len("/v1") :]
    else:
        suffix = path
    return f"{base}{suffix}"


def make_handler(
    upstream_base: str,
    api_key: str,
    timeout_s: float,
    ssl_ctx: ssl.SSLContext | None,
):
    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # Never log Authorization headers or request bodies.
            sys.stderr.write(f"[model-proxy] {self.command} {self.path} {args[1] if len(args) > 1 else ''}\n")

        def _send_json(self, code: int, payload: dict) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] == "/health":
                self._send_json(200, {"ok": True, "service": "soca-model-proxy"})
                return
            self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if not path.endswith("/chat/completions"):
                self._send_json(404, {"ok": False, "error": "only /chat/completions is proxied"})
                return
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                return
            if content_len > MAX_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "request body too large"})
                return
            body = self.rfile.read(content_len) if content_len > 0 else b""
            target_url = build_upstream_url(upstream_base, path)
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            req = urllib.request.Request(target_url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=timeout_s, context=ssl_ctx) as resp:
                    resp_body = resp.read()
                    status = resp.status
            except urllib.error.HTTPError as exc:
                resp_body = exc.read()
                status = exc.code
            except Exception as exc:  # noqa: BLE001
                self._send_json(502, {"ok": False, "error": f"upstream error: {type(exc).__name__}"})
                return
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

    return ProxyHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Localhost HTTP->HTTPS OpenAI-compatible proxy for SOCA")
    parser.add_argument("--upstream", required=True, help="Upstream HTTPS base URL (e.g. https://openrouter.ai/api/v1)")
    parser.add_argument("--port", type=int, default=8088, help="Localhost port on 127.0.0.1 (default 8088)")
    parser.add_argument("--timeout", type=float, default=120.0, help="Upstream timeout seconds (default 120)")
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow http:// upstream (for local tests only)",
    )
    args = parser.parse_args()

    parsed = urllib.parse.urlparse(args.upstream)
    if parsed.scheme != "https" and not (args.allow_insecure_http and parsed.scheme == "http"):
        sys.stderr.write("error: --upstream must use https:// (pass --allow-insecure-http only for local tests)\n")
        return 2
    if not parsed.netloc:
        sys.stderr.write("error: --upstream missing host\n")
        return 2

    api_key = os.environ.get("UPSTREAM_API_KEY", "")
    ssl_ctx = ssl.create_default_context() if parsed.scheme == "https" else None
    handler = make_handler(args.upstream, api_key, args.timeout, ssl_ctx)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"soca-model-proxy listening on http://127.0.0.1:{server.server_address[1]} -> {parsed.scheme}://{parsed.netloc}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
