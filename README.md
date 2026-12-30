<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/soca-dark.svg">
    <img src="docs/readme/soca-light.svg" width="820" alt="SpiderTox Labs Open Computer Agent (SOCA)">
  </picture>
</p>

<h3 align="center">Run AI agents across your phone from one terminal.</h3>

<p align="center">
  <a href="https://spidertox-labs.pages.dev"><img src="https://img.shields.io/badge/SpiderTox-Labs-5B21B6?style=for-the-badge" alt="SpiderTox Labs"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-core-000000?style=for-the-badge&logo=rust&logoColor=white" alt="Rust"></a>
  <a href="https://github.com/spidertox/kshana"><img src="https://img.shields.io/badge/KSHANA-agent_loop-D4A017?style=for-the-badge" alt="KSHANA"></a>
  <a href="https://github.com/spidertox/SOCA/actions/workflows/ci.yml"><img src="https://github.com/spidertox/SOCA/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/tests-58%2F58_passing-B6FF3B?style=for-the-badge" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL_3.0-blue?style=for-the-badge" alt="License"></a>
</p>

<p align="center">
  <strong>
  <a href="#controllers-and-target-access">Controllers</a> &nbsp;·&nbsp;
  <a href="#execution-modes">Modes</a> &nbsp;·&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#security-model">Security</a> &nbsp;·&nbsp;
  <a href="#status">Status</a> &nbsp;·&nbsp;
  <a href="https://antitox-code.pages.dev/">AntiTox Code</a>
  </strong>
</p>

**SOCA** is an open toolkit for secure computer use by AI agents across
Android applications, browsers and terminals. Use it to run a task on a
linked phone, vary the models used for planning and execution, and inspect
tool approvals, recorded actions and outcomes.

<p align="center">
  <img src="docs/readme/hero-poster.svg" width="880" alt="SOCA — phone observation UI, controllers, and policy states">
</p>

# About SpiderTox Labs Open Computer Agent (SOCA)

SpiderTox Labs Open Computer Agent (SOCA) provides an agent runtime and
three target-side controllers for computer-use automation on Android. The
agent decides actions; the applications, screen, browser, and shell it
controls run on the linked phone. SOCA is written in **Rust** and
**[KSHANA](https://github.com/spidertox/kshana)**, and is built to run
inside [AntiTox Code](https://antitox-code.pages.dev/), the Android app for
AI coding agents on a phone.

> We don't chase the future. We spin it. — SpiderTox Labs

The **operator** is the agent session: it observes the target, plans with a
configured model route, and requests controller actions. The **target** is
the Android phone. Registering a target, starting a session, and approving
sensitive actions are separate operations, and every action passes the
policy engine before it reaches the phone.

**Start here:** [Controllers](#controllers-and-target-access) ·
[Execution modes](#execution-modes) · [Before you start](#before-you-start) ·
[Quickstart](#quickstart) · [Security model](#security-model) ·
[Status](#status)

## Controllers and target access

Each controller is reached through one authenticated local API. The agent
session sends controller requests directly to the target; a bearer token,
policy rules, and an append-only audit log govern every request.

| Controller | Operations | Implementation |
| --- | --- | --- |
| **Computer** | Capture screen observations, inspect accessible controls, and execute grounded actions: tap, long-press, swipe, type, back, home, open app | AntiTox Code `/android` MCP bridge (`AutomationAccessibilityService` + Android 11+ `takeScreenshot`, virtual screen support); Rust policy-checked action API |
| **Browser** | Read page state, navigate, interact with elements and tabs (including open/close/switch) | Std-only Rust Chrome DevTools Protocol (CDP) client (`ws://`), or AntiTox Code `/browser` MCP adapter via `--browser-url` |
| **Terminal** | Execute commands with timeouts, and read or write target files inside a jailed workspace | Persistent shell with working-directory jail, environment scrubbing, output truncation, and symlink-escape denial |

The controllers can run independently of the agent. A mock device with the
same controller interface is included, so the full observe → decide → act
loop can be tested without a phone.

## Execution modes

SOCA supports three execution modes:

| Mode | Who selects actions | Interface |
| --- | --- | --- |
| Native | The SOCA session plans and executes an autonomous task using a configured model route, with approvals for sensitive actions | Rust session state machine: step limits, backoff retry, approval flow, audit |
| KSHANA | The agent loop written in KSHANA observes, checks policy, decides, and acts in canonical symbol syntax | `kshana/agent.ksh` against the SOCA server API |
| Lite | An operator or external coding agent interprets observations and chooses each controller request directly | `GET /observe`, `POST /action`, `POST /approve` on the local server |

Direct Lite requests do not require a model route. Autonomous modes require
an OpenAI-compatible inference endpoint; localhost models (Ollama,
llama.cpp) work with the std-only client, and hosted HTTPS APIs use the
stdlib local TLS proxy ([`scripts/model-proxy.py`](scripts/model-proxy.py) —
see [docs/https-proxy.md](docs/https-proxy.md)).

## Common use cases

- **Phone application tasks:** Inspect accessible controls or screenshots,
  perform native input, and inspect the resulting state.
- **Browser tasks:** Navigate and interact with indexed page elements, then
  inspect page state.
- **Command and file tasks:** Run target-side commands in the AntiTox Linux
  environment or exchange task inputs and outputs through the file
  interface.
- **Coding-agent tasks:** Let an AI coding agent in AntiTox Code operate the
  phone it is building for — install, open, tap through, and verify.

## Before you start

| Requirement | Details |
| --- | --- |
| Operator platform | Rust toolchain for the core and server; KSHANA for the agent loop. The core is std-only with zero external crates. |
| Target device | An Android phone with the Accessibility Service enabled by the user in Settings, and screenshot permission granted for visual capture. |
| Model route | Optional for Lite mode. Native mode needs an OpenAI-compatible endpoint; localhost models work out of the box. |
| Approvals | Sensitive actions always wait for the user. There is no setting that removes approval for OTP/PIN entry or payment actions. |

## Quickstart

```bash
# Build and test the Rust core and server
cargo test --workspace

# Build Android ARM64 release binary (native on Termux or via NDK on host)
bash scripts/build-android.sh

# Check the KSHANA agent loop
kshana check --canonical --strict kshana/agent.ksh

# Run the local controller server against the mock device (127.0.0.1 only)
cargo run -p soca-server

# Run against AntiTox Code's local /android and /browser MCP bridge
SOCA_ANDROID_TOKEN="<key>" cargo run -p soca-server -- \
  --device android \
  --android-url http://127.0.0.1:<bridge-port>/android \
  --browser-url http://127.0.0.1:<bridge-port>/browser \
  --sandbox "$HOME/soca-sandbox" \
  --strict
```

Optional autonomous mode flags: `--screen virtual`, `--screenshot`,
`--model-url http://127.0.0.1:8088/v1`, `--model <name>`, `--max-steps <N>`,
`--token-budget <N>`, and `SOCA_MODEL_KEY` (env-only). For hosted HTTPS
endpoints, see [docs/https-proxy.md](docs/https-proxy.md).

Drive it in Lite mode (or request a proposal via `POST /plan` or run KSHANA
with `SOCA_PLANNER=model`):

```bash
curl -H "Authorization: Bearer <token>" http://127.0.0.1:8765/observe
curl -H "Authorization: Bearer <token>" -X POST http://127.0.0.1:8765/action \
  -d '{"kind":"open_app","package":"com.whatsapp"}'
curl -H "Authorization: Bearer <token>" -X POST http://127.0.0.1:8765/plan \
  -d '{"task":"tap Send","step":1,"max_steps":10}'
```

`POST /session/start` runs the autonomous Rust `Agent` loop on a background
thread when `--model-url` and `--model` are configured, pausing on
`awaiting_approval` until `POST /approve` or `POST /session/stop`.

Policy responses are explicit: `403` denied, `409` needs approval,
`429` rate limited, `413` body too large, `503` model not configured on `/plan`.

## Security model

Security is a controller-side property, not a prompt instruction. The Rust
policy engine checks every action before it reaches the target:

- **Hard-blocked apps:** banking, UPI/payment, and authenticator apps cannot
  be opened or operated, unless the user explicitly allowlists them.
- **Approval-gated actions:** typing OTP/PIN/password-like text and tapping
  Send, Pay, or Delete wait for user approval; a hard deny cannot be
  approved away.
- **Dangerous commands denied:** destructive shell patterns such as
  recursive force-delete of root paths, privilege escalation, and package
  uninstall are refused.
- **Filesystem jail:** terminal and file operations stay inside the
  workspace; symlink escapes are denied.
- **Audit log:** every action and policy decision is appended to a JSONL
  audit log with secrets redacted.
- **Local only:** the server binds `127.0.0.1`, requires a bearer token
  compared in constant time, and rate-limits requests.
- **Strict mode:** optionally require approval for every action.

## Status

- Rust core, server, Android/browser MCP adapters, autonomous session runner,
  `POST /plan`, HTTPS model proxy, and CI (`ubuntu-latest` +
  `aarch64-linux-android`) are implemented and verified: `cargo test --workspace`
  passes **58/58** (zero external crates).
- `CdpClientWs` tab operations (`list_tabs`, `open_tab`, `close_tab`,
  `switch_tab`) are wired and tested against a local RFC 6455 WebSocket mock
  server; verification against real Chrome is still pending.
- `kshana/agent.ksh` supports both rule-based mode (default) and
  `SOCA_PLANNER=model` (calling `POST /plan` with step history).
- Not yet tested live on a real phone against AntiTox Code's `/android` and
  `/browser` bridge; AntiTox Code UI integration (P2) is planned after the
  next AntiTox Code stable update.
- Hosted HTTPS models are supported via the stdlib local proxy
  ([`scripts/model-proxy.py`](scripts/model-proxy.py),
  [docs/https-proxy.md](docs/https-proxy.md)).
- KSHANA source (`.ksh`) is shown as Shell in GitHub's language bar because
  Linguist registers `.ksh` as KornShell. The agent logic is KSHANA.

## Next steps

- Validate `soca-server --device android` live on a real phone against
  AntiTox Code's `/android` and `/browser` MCP bridge.
- Integrate the Android UI (settings card, Approve/Deny dialog, Kill switch,
  audit viewer) into AntiTox Code (P2) after the next stable release.
- Run `kshana check --canonical --strict kshana/agent.ksh` on a host with the
  `kshana` CLI installed.
- Verify the CDP browser controller against real Chrome and
  `scripts/model-proxy.py` against a live hosted HTTPS API.

## License

GPL-3.0. See [LICENSE](LICENSE).

SOCA's design is inspired by NVIDIA-Labs Open Computer Agent (NOCA); the
code here is original SpiderTox Labs work for Android.
