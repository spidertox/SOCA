//! soca-server binary: localhost HTTP API driving the mock device.
//!
//! Usage:
//!   soca-server [--port 8765] [--sandbox DIR] [--audit FILE]
//!               [--strict] [--allow PACKAGE]... [--rate-limit N]
//! Environment:
//!   SOCA_PORT   port on 127.0.0.1 (default 8765)
//!   SOCA_TOKEN  auth token (default: generated and printed once)
//!   SOCA_SANDBOX / SOCA_AUDIT  sandbox dir / audit JSONL path

use soca_server::{generate_token, Server, ServerConfig, DEFAULT_PORT};
use std::path::PathBuf;

fn print_help() {
    println!(
        "soca-server — SOCA (SpiderTox Labs Open Computer Agent) localhost API\n\
         \n\
         USAGE:\n    soca-server [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \x20   --port <N>        Port on 127.0.0.1 (env SOCA_PORT, default {DEFAULT_PORT})\n\
         \x20   --sandbox <DIR>   Terminal sandbox dir (env SOCA_SANDBOX, default ./soca-sandbox)\n\
         \x20   --audit <FILE>    Audit JSONL path (env SOCA_AUDIT, default <sandbox>/audit.jsonl)\n\
         \x20   --strict          Strict policy: every mutating action needs approval\n\
         \x20   --allow <PKG>     Allowlist a package despite the blocklist (repeatable)\n\
         \x20   --rate-limit <N>  Requests per minute per IP (default 600, 0 = off)\n\
         \x20   --help            Show this help\n\
         \n\
         ENVIRONMENT:\n\
         \x20   SOCA_TOKEN        Auth token; generated and printed once if unset\n\
         \n\
         ENDPOINTS (token via X-SOCA-Token or Authorization: Bearer):\n\
         \x20   GET  /health      liveness (no auth)\n\
         \x20   GET  /observe     current screen observation\n\
         \x20   POST /action      policy-checked action JSON\n\
         \x20   POST /approve     {{\"approve\": true|false}} for a pending action\n\
         \x20   GET  /session     session status\n\
         \x20   POST /session     {{\"command\": \"start\"|\"stop\", \"task\": \"...\"}}"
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

    let server = match Server::new(config) {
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
    println!("soca-server listening on http://127.0.0.1:{port} (mock device)");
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
