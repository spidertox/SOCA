//! soca-server binary: localhost HTTP API driving mock or Android bridge.
//!
//! Usage:
//!   soca-server [--port 8765] [--device mock|android]
//!               [--android-url URL] [--android-token KEY]
//!               [--screen main|virtual] [--screenshot]
//!               [--model-url URL] [--model NAME]
//!               [--max-steps N] [--token-budget N]
//!               [--sandbox DIR] [--audit FILE]
//!               [--strict] [--allow PACKAGE]... [--rate-limit N]

use soca_core::android::{AndroidBridgeConfig, AndroidBridgeTransport};
use soca_server::{generate_token, Server, ServerConfig, DEFAULT_PORT};
use std::path::PathBuf;

fn print_help() {
    println!(
        "soca-server — SOCA (SpiderTox Labs Open Computer Agent) localhost API\n\
         \n\
         USAGE:\n    soca-server [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \x20   --port <N>           Port on 127.0.0.1 (env SOCA_PORT, default {DEFAULT_PORT})\n\
         \x20   --device <MODE>      mock | android (env SOCA_DEVICE, default mock)\n\
         \x20   --android-url <URL>  AntiTox /android MCP URL (env SOCA_ANDROID_URL)\n\
         \x20   --browser-url <URL>  AntiTox /browser MCP URL (env SOCA_BROWSER_URL)\n\
         \x20   --android-token <K>  AntiTox X-Device-Id key (prefer env SOCA_ANDROID_TOKEN)\n\
         \x20   --screen <NAME>      main | virtual (env SOCA_ANDROID_SCREEN)\n\
         \x20   --screenshot         Capture screenshot on /observe (env SOCA_SCREENSHOT=1)\n\
         \x20   --model-url <URL>    OpenAI-compatible http:// URL (env SOCA_MODEL_URL)\n\
         \x20   --model <NAME>       Model name for autonomous sessions (env SOCA_MODEL)\n\
         \x20   --max-steps <N>      Max autonomous steps (env SOCA_MAX_STEPS, default 50)\n\
         \x20   --token-budget <N>   Token budget, 0 = unlimited (env SOCA_TOKEN_BUDGET)\n\
         \x20   --sandbox <DIR>      Terminal sandbox dir (env SOCA_SANDBOX, default ./soca-sandbox)\n\
         \x20   --audit <FILE>       Audit JSONL path (env SOCA_AUDIT, default <sandbox>/audit.jsonl)\n\
         \x20   --strict             Strict policy: every mutating action needs approval\n\
         \x20   --allow <PKG>        Allowlist a package despite the blocklist (repeatable)\n\
         \x20   --rate-limit <N>     Requests per minute per IP (default 600, 0 = off)\n\
         \x20   --help               Show this help\n\
         \n\
         ENVIRONMENT:\n\
         \x20   SOCA_TOKEN           Auth token; generated and printed once if unset\n\
         \x20   SOCA_MODEL_KEY       Optional Bearer key for model endpoint (env only)\n\
         \n\
         ENDPOINTS (token via X-SOCA-Token or Authorization: Bearer):\n\
         \x20   GET  /health         liveness (no auth)\n\
         \x20   GET  /observe        current screen observation\n\
         \x20   POST /action         policy-checked action JSON\n\
         \x20   POST /approve        {{\"approve\": true|false}} for a pending action\n\
         \x20   GET  /session        session status\n\
         \x20   POST /session        {{\"command\": \"start\"|\"stop\", \"task\": \"...\"}}"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }

    let mut port: u16 = std::env::var("SOCA_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let mut device_mode =
        std::env::var("SOCA_DEVICE").unwrap_or_else(|_| "mock".to_string());
    let mut android_url = std::env::var("SOCA_ANDROID_URL").ok();
    let mut browser_url = std::env::var("SOCA_BROWSER_URL").ok();
    let mut android_token = std::env::var("SOCA_ANDROID_TOKEN").ok();
    let mut screen = std::env::var("SOCA_ANDROID_SCREEN").ok();
    let mut capture_screenshot = matches!(
        std::env::var("SOCA_SCREENSHOT").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    );
    let mut model_url = std::env::var("SOCA_MODEL_URL").ok();
    let mut model_name = std::env::var("SOCA_MODEL").ok();
    let model_api_key = std::env::var("SOCA_MODEL_KEY").ok().filter(|k| !k.is_empty());
    let mut max_steps: u64 = std::env::var("SOCA_MAX_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let mut token_budget: u64 = std::env::var("SOCA_TOKEN_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut sandbox = PathBuf::from(
        std::env::var("SOCA_SANDBOX").unwrap_or_else(|_| "soca-sandbox".to_string()),
    );
    let mut audit: Option<PathBuf> = std::env::var("SOCA_AUDIT").ok().map(PathBuf::from);
    let mut strict = false;
    let mut allowlist: Vec<String> = Vec::new();
    let mut rate_limit: u32 = soca_server::DEFAULT_RATE_LIMIT_PER_MIN;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let mut value = |name: &str| -> String {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| {
                eprintln!("soca-server: {name} needs a value (see --help)");
                std::process::exit(2);
            })
        };
        match arg.as_str() {
            "--port" => {
                let v = value("--port");
                port = v.parse().unwrap_or_else(|_| {
                    eprintln!("soca-server: bad --port '{v}'");
                    std::process::exit(2);
                });
            }
            "--device" => device_mode = value("--device"),
            "--android-url" => android_url = Some(value("--android-url")),
            "--browser-url" => browser_url = Some(value("--browser-url")),
            "--android-token" => {
                eprintln!(
                    "soca-server: WARNING --android-token is visible in process args; \
                     prefer SOCA_ANDROID_TOKEN env var"
                );
                android_token = Some(value("--android-token"));
            }
            "--screen" => screen = Some(value("--screen")),
            "--screenshot" => capture_screenshot = true,
            "--model-url" => model_url = Some(value("--model-url")),
            "--model" => model_name = Some(value("--model")),
            "--max-steps" => {
                let v = value("--max-steps");
                max_steps = v.parse().unwrap_or_else(|_| {
                    eprintln!("soca-server: bad --max-steps '{v}'");
                    std::process::exit(2);
                });
            }
            "--token-budget" => {
                let v = value("--token-budget");
                token_budget = v.parse().unwrap_or_else(|_| {
                    eprintln!("soca-server: bad --token-budget '{v}'");
                    std::process::exit(2);
                });
            }
            "--sandbox" => sandbox = PathBuf::from(value("--sandbox")),
            "--audit" => audit = Some(PathBuf::from(value("--audit"))),
            "--strict" => strict = true,
            "--allow" => allowlist.push(value("--allow")),
            "--rate-limit" => {
                let v = value("--rate-limit");
                rate_limit = v.parse().unwrap_or_else(|_| {
                    eprintln!("soca-server: bad --rate-limit '{v}'");
                    std::process::exit(2);
                });
            }
            other => {
                eprintln!("soca-server: unknown argument '{other}' (see --help)");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let (token, generated) = match std::env::var("SOCA_TOKEN") {
        Ok(t) if !t.is_empty() => (t, false),
        _ => {
            let (token, strong) = generate_token();
            if !strong {
                eprintln!(
                    "soca-server: WARNING /dev/urandom unavailable; \
                     generated token is not cryptographic"
                );
            }
            (token, true)
        }
    };

    let audit_path = audit.or_else(|| Some(sandbox.join("audit.jsonl")));
    let mut config = ServerConfig::new(token.clone(), sandbox.clone());
    config.port = port;
    config.audit_path = audit_path.clone();
    config.strict_mode = strict;
    config.allowlist = allowlist;
    config.rate_limit_per_min = rate_limit;
    config.model_url = model_url;
    config.model_name = model_name;
    config.model_api_key = model_api_key;
    config.max_steps = max_steps;
    config.token_budget = token_budget;

    let server = match device_mode.as_str() {
        "mock" => Server::new(config),
        "android" => {
            let url = android_url.unwrap_or_else(|| {
                eprintln!("soca-server: --device android requires --android-url or SOCA_ANDROID_URL");
                std::process::exit(2);
            });
            let dev_token = android_token.unwrap_or_else(|| {
                eprintln!("soca-server: --device android requires --android-token or SOCA_ANDROID_TOKEN");
                std::process::exit(2);
            });
            let mut bcfg = AndroidBridgeConfig::new(url, dev_token, sandbox.clone());
            bcfg.browser_url = browser_url;
            bcfg.screen = screen;
            bcfg.capture_screenshot = capture_screenshot;
            match AndroidBridgeTransport::new(bcfg) {
                Ok(tx) => {
                    config.sandbox_dir = tx.sandbox().to_path_buf();
                    Server::with_transport(config, Box::new(tx))
                }
                Err(e) => Err(e),
            }
        }
        other => {
            eprintln!("soca-server: unknown --device '{other}' (expected mock or android)");
            std::process::exit(2);
        }
    };

    let server = match server {
        Ok(s) => s,
        Err(e) => {
            eprintln!("soca-server: {e}");
            std::process::exit(1);
        }
    };
    let listener = match server.bind() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("soca-server: {e}");
            std::process::exit(1);
        }
    };
    println!("soca-server listening on http://127.0.0.1:{port} ({device_mode} device)");
    println!("sandbox: {}", sandbox.display());
    if let Some(path) = &audit_path {
        println!("audit log: {}", path.display());
    }
    if generated {
        println!("SOCA_TOKEN={token}");
        println!("(send it as X-SOCA-Token or Authorization: Bearer <token>)");
    }
    if let Err(e) = server.serve_listener(listener) {
        eprintln!("soca-server: {e}");
        std::process::exit(1);
    }
}
