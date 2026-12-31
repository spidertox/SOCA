<div align="center">

![SOCA — SpiderTox Labs Open Computer Agent](docs/readme/hero-poster.svg)

<h1><font color="#B6FF3B">S</font>piderTox Labs <font color="#B6FF3B">O</font>pen <font color="#B6FF3B">C</font>omputer <font color="#B6FF3B">A</font>gent</h1>

<<<<<<< HEAD
<h3>Run AI agents across your phone from one terminal.</h3>

[![SpiderTox Labs](https://img.shields.io/badge/SpiderTox-Labs-5B21B6?style=for-the-badge)](https://spidertox-labs.pages.dev)
[![Rust](https://img.shields.io/badge/Rust-core-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![KSHANA](https://img.shields.io/badge/KSHANA-agent_loop-D4A017?style=for-the-badge)](https://github.com/spidertox/kshana)
[![Tests](https://img.shields.io/badge/tests-47%2F47_passing-B6FF3B?style=for-the-badge)](#quickstart)
[![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=for-the-badge)](LICENSE)

**[Controllers](#controllers-and-target-access)** ·
**[Modes](#execution-modes)** ·
**[Quickstart](#quickstart)** ·
**[Security](#security-model)** ·
**[Status](#status)** ·
**[AntiTox Code](https://antitox-code.pages.dev/)**

</div>
=======
<p align="center">
  <strong>
  <a href="#controllers-and-target-access">Controllers</a> &nbsp;·&nbsp;
  <a href="#execution-modes">Modes</a> &nbsp;·&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#security-model">Security</a> &nbsp;·&nbsp;
  <a href="#status">Status</a> &nbsp;·&nbsp;
  <a href="https://antitox-code.pages.dev/">AntiTox Code</a> &nbsp;·&nbsp;
  <a href="https://spidertox-labs.pages.dev/wiki">Wiki</a> &nbsp;·&nbsp;
  <a href="https://www.reddit.com/user/spidertox/comments/1yx9rse/">Reddit</a>
  </strong>
</p>
>>>>>>> 826594a (docs: add SpiderTox Wiki, Linktree, Reddit & social SEO links)

**SOCA** is an open toolkit for secure computer use by AI agents across
Android applications, browsers and terminals. Use it to run a task on a
linked phone, vary the models used for planning and execution, and inspect
tool approvals, recorded actions and outcomes.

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
| **Computer** | Capture screen observations, inspect accessible controls, and execute grounded actions: tap, long-press, swipe, type, back, home, open app | Android Accessibility Service for the control tree and gestures, MediaProjection for screenshots; Rust policy-checked action API |
| **Browser** | Read indexed page state, navigate, interact with elements and tabs | Chrome DevTools Protocol (CDP) client written in std-only Rust (WebSocket, SHA-1, base64) |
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
llama.cpp) work with the std-only client, and hosted HTTPS APIs need a TLS
feature or local proxy.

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
cargo test

# Check the KSHANA agent loop
kshana check --canonical --strict kshana/agent.ksh

# Run the local controller server (127.0.0.1 only, token auth)
cargo run -p soca-server
```

Then drive it in Lite mode:

```bash
curl -H "Authorization: Bearer <token>" http://127.0.0.1:8765/observe
curl -H "Authorization: Bearer <token>" -X POST http://127.0.0.1:8765/action \
  -d '{"kind":"open_app","package":"com.whatsapp"}'
```

Policy responses are explicit: `403` denied, `409` needs approval,
`429` rate limited, `413` body too large.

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

- Rust core, server, and KSHANA agent loop are implemented and verified:
  `cargo test` passes 47/47, and the KSHANA loop completes a multi-step task
  against the server and mock device, including an approval-gated Send.
- Not yet tested on a real phone; Android integration into AntiTox Code is
  the next step.
- CDP browser control is not yet verified against real Chrome; close/switch
  tab return explicit not-wired errors.
- The KSHANA loop is rule-based; the model planner lives in the Rust
  session, and calling it from KSHANA is a next step.
- KSHANA source (`.ksh`) is shown as Shell in GitHub's language bar because
  Linguist registers `.ksh` as KornShell. The agent logic is KSHANA.

## Next steps

- Integrate the Android target side into AntiTox Code and test on a real
  phone.
- Verify the browser controller against real Chrome.
- Add TLS for hosted model APIs, or document the local-proxy route.
- Call the Rust model planner from the KSHANA loop.

## License

GPL-3.0. See [LICENSE](LICENSE).

SOCA is original SpiderTox Labs work for Android.

**Links:** [SpiderTox Labs](https://spidertox-labs.pages.dev) · [AntiTox Code](https://antitox-code.pages.dev) · [Wiki](https://spidertox-labs.pages.dev/wiki) · [Linktree](https://linktr.ee/spidertox) · [Reddit post](https://www.reddit.com/user/spidertox/comments/1yx9rse/) · [GitHub](https://github.com/spidertox) · [X](https://x.com/Krishna_slxy) · [Telegram](https://t.me/spidertoxlabs)
