# SOCA — SpiderTox Labs Open Computer Agent

An open computer-use agent core written in **Rust + [KSHANA](https://github.com/spidertox/kshana)**,
inspired by NVIDIA NOCA's controller design and adapted for Android / [AntiTox Code](https://antitox-code.pages.dev/).

> We don't chase the future. We spin it. — SpiderTox Labs

## Components

- **`crates/soca-core`** (Rust, std-only, zero external crates)
  - Controller types for computer / browser / terminal actions and observations
  - Policy engine: banking, UPI and authenticator apps hard-blocked; OTP/PIN
    typing and Send/Pay/Delete taps require user approval; dangerous shell
    commands denied; filesystem path jail; strict mode; per-app allowlist
  - Strict JSON wire format, append-only audit log (secrets redacted)
  - Terminal controller: timeout, working-directory jail, environment
    scrubbing, output truncation, symlink-escape denial
  - Browser controller: Chrome DevTools Protocol client over a std-only
    WebSocket implementation, plus a mock for tests
  - Model planner: OpenAI-compatible client interface, prompt builder,
    strict action parser with repair loop, token budget tracking
  - Session state machine: step limits, backoff retry, approval flow, audit
  - Mock device for end-to-end tests without a phone
- **`crates/soca-server`** (Rust) — localhost-only HTTP API with token auth
  (constant-time compare): `/health`, `/observe`, `/action`, `/approve`,
  `/session`; policy responses 403/409, rate limit 429, body cap 413.
- **`kshana/agent.ksh`** ([KSHANA](https://github.com/spidertox/kshana)) —
  the agent decision loop in KSHANA's canonical symbol syntax: observe,
  policy check, decide, act, stop on approval/deny/stuck/max-steps.

## Verify

```bash
cargo test          # 47/47 tests
kshana check --canonical --strict kshana/agent.ksh
```

## Honest status

- Rust + KSHANA core is implemented and test-verified against a mock device.
- Not yet tested on a real phone.
- Hosted model APIs over HTTPS need a TLS feature or local proxy; localhost
  models (Ollama / llama.cpp) work with the std-only client.
- CDP browser control is not yet verified against real Chrome.
- The KSHANA loop is rule-based; the model planner lives in the Rust session.

## License

GPL-3.0. See [LICENSE](LICENSE).
