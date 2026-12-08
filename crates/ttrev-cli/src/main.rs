//! `ttrev-cli`: inspect/diff X-Argus envelopes, list builds, sign requests, seal/open log frames.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

use base64::{engine::general_purpose, Engine as _};
use ttrev_core::{
    analyze_envelope, cipher::md5_raw, extract_tasks, open_log_gzip, seal_log_gzip, BuildSpec,
    CoreError, CoreResult, DeviceProfile, RequestSigner, SignParams,
};

fn help_text() -> &'static str {
    "Usage:
  ttrev-cli builds
  ttrev-cli envelope inspect <X-Argus-b64> [--build <id-or-path>] [--url <url>] [--body-b64 <b64>]
  ttrev-cli envelope diff <X-Argus-A> <X-Argus-B> [--build <id-or-path>]
  ttrev-cli sign <url> --device-id <did> --install-id <iid> [--build <id-or-path>] [--method <M>] [--body-b64 <b64>]
  ttrev-cli logcrypto <seal|open>"
}

fn opt_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn exec() -> CoreResult<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{}", help_text());
        return Ok(());
    }

    match args[0].as_str() {
        "builds" => {
            let items: Vec<_> = BuildSpec::builtin_ids()
                .iter()
                .map(|id| BuildSpec::builtin(id).expect("builtin").metadata_json())
                .collect();
            println!("{}", serde_json::to_string_pretty(&items)?);
        }
        "envelope" => match args.get(1).map(String::as_str) {
            Some("inspect") => {
                let token = args
                    .get(2)
                    .ok_or_else(|| CoreError::InvalidInput("missing X-Argus token".into()))?;
                let spec = BuildSpec::resolve(opt_flag(&args, "--build").as_deref())?;
                let report = analyze_envelope(&spec, token)?;
                let mut out = serde_json::to_value(&report)?;
                if let Some(url) = opt_flag(&args, "--url") {
                    let body = match opt_flag(&args, "--body-b64") {
                        Some(b64) => general_purpose::STANDARD.decode(b64)?,
                        None => Vec::new(),
                    };
                    let parsed = url::Url::parse(&url)?;
                    let query = parsed.query().unwrap_or("");
                    match extract_tasks(&spec, token, query, &md5_raw(&body)) {
                        Ok(tasks) => out["tasks"] = serde_json::to_value(&tasks)?,
                        Err(e) => out["tasks_error"] = serde_json::Value::String(e.to_string()),
                    }
                }
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
            Some("diff") => {
                let tok_a = args
                    .get(2)
                    .ok_or_else(|| CoreError::InvalidInput("missing first token".into()))?;
                let tok_b = args
                    .get(3)
                    .ok_or_else(|| CoreError::InvalidInput("missing second token".into()))?;
                let spec = BuildSpec::resolve(opt_flag(&args, "--build").as_deref())?;
                let a = analyze_envelope(&spec, tok_a)?;
                let b = analyze_envelope(&spec, tok_b)?;
                let diff = serde_json::json!({
                    "prefix_changed": a.prefix_hex != b.prefix_hex,
                    "prefix_a": a.prefix_hex,
                    "prefix_b": b.prefix_hex,
                    "suffix_changed": a.suffix_hex != b.suffix_hex,
                    "suffix_a": a.suffix_hex,
                    "suffix_b": b.suffix_hex,
                    "tags_a": a.tags,
                    "tags_b": b.tags,
                });
                println!("{}", serde_json::to_string_pretty(&diff)?);
            }
            _ => return Err(CoreError::InvalidInput(help_text().into())),
        },
        "sign" => {
            let url = args
                .get(1)
                .ok_or_else(|| CoreError::InvalidInput("missing url".into()))?;
            let spec = BuildSpec::resolve(opt_flag(&args, "--build").as_deref())?;
            let device_id = opt_flag(&args, "--device-id").unwrap_or_default();
            let install_id = opt_flag(&args, "--install-id").unwrap_or_default();
            let method = opt_flag(&args, "--method").unwrap_or_else(|| "GET".into());
            let body = match opt_flag(&args, "--body-b64") {
                Some(b64) => general_purpose::STANDARD.decode(b64)?,
                None => Vec::new(),
            };
            let dev = DeviceProfile {
                allow_unregistered: device_id.is_empty() && install_id.is_empty(),
                device_id,
                install_id,
                ..DeviceProfile::default()
            };
            let signer = RequestSigner::new(dev, spec)?;
            let out = signer.sign(
                url,
                &method,
                &BTreeMap::new(),
                &body,
                &SignParams::default(),
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        "logcrypto" => {
            let op = args
                .get(1)
                .ok_or_else(|| CoreError::InvalidInput("missing seal|open".into()))?;
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| CoreError::InvalidInput(format!("stdin error: {e}")))?;
            match op.as_str() {
                "seal" => println!("{}", general_purpose::STANDARD.encode(seal_log_gzip(&buf)?)),
                "open" => {
                    let raw =
                        general_purpose::STANDARD.decode(String::from_utf8_lossy(&buf).trim())?;
                    println!("{}", String::from_utf8_lossy(&open_log_gzip(&raw)?));
                }
                _ => return Err(CoreError::InvalidInput(help_text().into())),
            }
        }
        _ => return Err(CoreError::InvalidInput(help_text().into())),
    }
    Ok(())
}

fn main() -> ExitCode {
    match exec() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
