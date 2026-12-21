//! geode — owner-local credential store CLI.
//!
//! `geode ls` lists profiles (metadata only), `geode exec` leases a
//! credential into a command's environment, and `geode store` saves a
//! secret through the running geoded socket (hidden prompt or stdin), so
//! nobody needs a socket-client heredoc to paste a key. Secret values are
//! never printed, logged, or taken from argv.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

#[derive(Clone, Debug, Default)]
struct Profile {
    reference: String,
    purpose: String,
    env: String,
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn socket_path() -> PathBuf {
    std::env::var_os("GEODE_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".geode/geode.sock"))
}

fn load_profiles() -> (Option<String>, BTreeMap<String, Profile>) {
    let path = home().join(".config/geode/profiles.toml");
    let mut default = None;
    let mut profiles: BTreeMap<String, Profile> = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return (default, profiles);
    };
    let mut name: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[profiles.") {
            name = Some(rest.trim_end_matches(']').trim().to_string());
            if let Some(name) = &name {
                profiles.entry(name.clone()).or_default();
            }
            continue;
        }
        if line.starts_with('[') {
            name = None;
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim().trim_matches('"').to_string();
            match (&name, key.trim()) {
                (None, "default") => default = Some(value),
                (Some(name), "reference") => {
                    profiles.entry(name.clone()).or_default().reference = value
                }
                (Some(name), "purpose") => {
                    profiles.entry(name.clone()).or_default().purpose = value
                }
                (Some(name), "env") => profiles.entry(name.clone()).or_default().env = value,
                _ => {}
            }
        }
    }
    (default, profiles)
}

fn broker(request: &Value) -> Result<Value, String> {
    let socket = socket_path();
    let mut stream = UnixStream::connect(&socket)
        .map_err(|e| format!("connect geoded socket {}: {e}", socket.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    stream
        .write_all(format!("{request}\n").as_bytes())
        .map_err(|e| format!("write geoded request: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("read geoded response: {e}"))?;
    let value: Value =
        serde_json::from_str(&response).map_err(|e| format!("decode geoded response: {e}"))?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("geoded refused the request")
            .to_string());
    }
    Ok(value)
}

fn usage() -> &'static str {
    "geode — run a command with a leased credential in its environment\n\
     \n\
     \x20 geode ls\n\
     \x20 geode exec [--profile NAME] -- <command> [args...]\n\
     \x20 geode store <geode://reference> --purpose PURPOSE [--label LABEL]\n\
     \x20 geode store --profile NAME [--label LABEL]\n\
     \x20 geode delete <geode://reference>\n\
     \n\
     store prompts hidden on a terminal, or reads the secret from stdin when\n\
     piped. The secret is never taken from argv and never printed.\n\
     Profiles live in ~/.config/geode/profiles.toml; each names a\n\
     geode:// reference, the purpose the lease must carry, and the\n\
     environment variable the tool reads."
}

fn cmd_ls() -> Result<(), String> {
    let (default, profiles) = load_profiles();
    if profiles.is_empty() {
        println!("no profiles in ~/.config/geode/profiles.toml");
        return Ok(());
    }
    for (name, profile) in &profiles {
        let marker = if default.as_deref() == Some(name.as_str()) {
            "*"
        } else {
            " "
        };
        println!(
            "{marker} {name:<16} {:<28} {:<24} {}",
            profile.env, profile.purpose, profile.reference
        );
    }
    Ok(())
}

fn cmd_exec(args: &[String]) -> Result<ExitCode, String> {
    let (default, profiles) = load_profiles();
    let mut profile_name = default.clone();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--profile" => {
                profile_name = args.get(index + 1).cloned();
                index += 2;
            }
            "--" => {
                index += 1;
                break;
            }
            other if other.starts_with("--profile=") => {
                profile_name = Some(other.trim_start_matches("--profile=").to_string());
                index += 1;
            }
            _ => break,
        }
    }
    let command = args.get(index..).unwrap_or(&[]);
    if command.is_empty() {
        return Err(format!("exec needs a command\n\n{}", usage()));
    }
    let name = profile_name.ok_or("no profile given and no default profile")?;
    let profile = profiles
        .get(&name)
        .ok_or_else(|| format!("unknown profile {name}"))?;
    let response = broker(&json!({
        "op": "lease",
        "reference": profile.reference,
        "purpose": profile.purpose,
        "ttl_ms": 60000,
    }))?;
    let secret_b64 = response
        .get("secret_b64")
        .and_then(Value::as_str)
        .ok_or("geoded lease response omitted secret")?;
    let secret = STANDARD
        .decode(secret_b64)
        .map_err(|_| "geoded lease secret is not valid base64".to_string())?;
    let secret = String::from_utf8(secret).map_err(|_| "leased secret is not UTF-8".to_string())?;
    let status = std::process::Command::new(&command[0])
        .args(&command[1..])
        .env(&profile.env, secret)
        .status()
        .map_err(|e| format!("run {}: {e}", command[0]))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

fn read_secret() -> Result<String, String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        // Hidden prompt: disable echo via stty, restore after.
        eprint!("Paste secret (hidden): ");
        let _ = std::io::stderr().flush();
        let _ = std::process::Command::new("stty")
            .args(["-echo"])
            .stdin(std::process::Stdio::inherit())
            .status();
        let mut line = String::new();
        let read = std::io::stdin().read_line(&mut line);
        let _ = std::process::Command::new("stty")
            .args(["echo"])
            .stdin(std::process::Stdio::inherit())
            .status();
        eprintln!();
        read.map_err(|e| format!("read secret: {e}"))?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    } else {
        let mut secret = String::new();
        std::io::stdin()
            .read_to_string(&mut secret)
            .map_err(|e| format!("read secret from stdin: {e}"))?;
        Ok(secret.trim_end_matches(['\r', '\n']).to_string())
    }
}

fn cmd_store(args: &[String]) -> Result<(), String> {
    let (_, profiles) = load_profiles();
    let mut reference: Option<String> = None;
    let mut purpose: Option<String> = None;
    let mut label: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--purpose" => {
                purpose = args.get(index + 1).cloned();
                index += 2;
            }
            "--label" => {
                label = args.get(index + 1).cloned();
                index += 2;
            }
            "--profile" => {
                let name = args.get(index + 1).ok_or("--profile needs a value")?;
                let profile = profiles
                    .get(name)
                    .ok_or_else(|| format!("unknown profile {name}"))?;
                reference = Some(profile.reference.clone());
                purpose = Some(profile.purpose.clone());
                if label.is_none() {
                    label = Some(name.clone());
                }
                index += 2;
            }
            other if other.starts_with("--purpose=") => {
                purpose = Some(other.trim_start_matches("--purpose=").to_string());
                index += 1;
            }
            other if other.starts_with("--label=") => {
                label = Some(other.trim_start_matches("--label=").to_string());
                index += 1;
            }
            other if other.starts_with("--profile=") => {
                let name = other.trim_start_matches("--profile=");
                let profile = profiles
                    .get(name)
                    .ok_or_else(|| format!("unknown profile {name}"))?;
                reference = Some(profile.reference.clone());
                purpose = Some(profile.purpose.clone());
                if label.is_none() {
                    label = Some(name.to_string());
                }
                index += 1;
            }
            other if !other.starts_with('-') && reference.is_none() => {
                reference = Some(other.to_string());
                index += 1;
            }
            other => return Err(format!("unknown store argument {other}\n\n{}", usage())),
        }
    }
    let reference = reference.ok_or_else(|| format!("store needs a reference or --profile\n\n{}", usage()))?;
    let purpose = purpose.ok_or("store needs --purpose (or --profile)")?;
    if !reference.starts_with("geode://") {
        return Err("reference must start with geode://".into());
    }
    let secret = read_secret()?;
    if secret.is_empty() {
        return Err("refusing to store an empty secret".into());
    }
    if secret.chars().any(|c| c.is_control()) {
        return Err("secret must not contain control characters".into());
    }
    let mut request = json!({
        "op": "store",
        "reference": reference,
        "purpose": purpose,
        "secret_b64": STANDARD.encode(secret.as_bytes()),
    });
    if let Some(label) = &label {
        request["label"] = Value::String(label.clone());
    }
    let response = broker(&request)?;
    let handle = response
        .get("handle")
        .and_then(Value::as_str)
        .unwrap_or(&reference);
    let rotated = response
        .get("rotated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    println!(
        "stored {handle} ({})",
        if rotated { "rotated" } else { "new" }
    );
    Ok(())
}

fn cmd_delete(args: &[String]) -> Result<(), String> {
    let reference = args
        .first()
        .ok_or_else(|| format!("delete needs a reference\n\n{}", usage()))?;
    let response = broker(&json!({"op": "delete", "reference": reference}))?;
    let present = response
        .get("present")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    println!(
        "{} {reference}",
        if present { "not present:" } else { "deleted" }
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result: Result<ExitCode, String> = match args.first().map(String::as_str) {
        Some("ls") | Some("list") => cmd_ls().map(|()| ExitCode::SUCCESS),
        Some("exec") => cmd_exec(&args[1..]),
        Some("store") | Some("put") => cmd_store(&args[1..]).map(|()| ExitCode::SUCCESS),
        Some("delete") | Some("revoke") | Some("rm") => {
            cmd_delete(&args[1..]).map(|()| ExitCode::SUCCESS)
        }
        Some("--help") | Some("-h") | Some("help") | None => {
            println!("{}", usage());
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => Err(format!("unknown command {other}\n\n{}", usage())),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("geode: {error}");
            ExitCode::FAILURE
        }
    }
}
