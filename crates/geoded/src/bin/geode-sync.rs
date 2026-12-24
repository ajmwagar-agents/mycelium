//! `geode-sync` — desired-state Geode profile fanout host.
//!
//! Policy (registry, scope, generations, plan) lives in `geode::sync`;
//! this binary is the Rust host: store access, envelope seal/open, files.
//! Ciphertext envelopes and presence receipts are plain files so any
//! transport can carry them — VFS/Records in the fleet, a directory in
//! tests. No subcommand prints or logs a secret interior; `verify` prints
//! a boolean only.
//!
//! ```text
//! geode-sync keygen --out ~/.geode/replica.key        # print public hex
//! geode-sync plan --registry R.json [--receipts receipts.jsonl]
//! geode-sync observe --registry R.json --profile P --store S --key-file K
//! geode-sync seal-planned --registry R.json --host H --store S --key-file K \
//!     --receipts receipts.jsonl --out-dir envelopes/
//! geode-sync import-dir --registry R.json --host H --dir envelopes/ \
//!     --recipient-key-file ~/.geode/replica.key --store S --key-file K \
//!     --receipts receipts.jsonl
//! geode-sync verify --profile P --registry R.json --store S --key-file K
//! geode-sync observe-all --registry R.json --host H --store S --key-file K
//! geode-sync revoke --registry R.json --profile P --host H --store S \
//!     --key-file K --receipts receipts.jsonl
//! ```
//!
//! Import also upserts the consumer profile entry (canonical name plus
//! aliases, e.g. `command-code-goat` and the live `commandcode-goat`) into
//! `~/.config/geode/profiles.toml`, so a converged host can lease by profile
//! name immediately; revoke deletes the store record and those entries and
//! appends a `present:false` receipt. Desired-state revocation is removing
//! the profile from the registry — a local revoke of a still-desired profile
//! will be re-sealed by the next reconcile, by design.
//!
//! Envelope files are `<profile>:g<generation>.json` under
//! `envelopes/<target-host>/`. Import re-encrypts under the target store
//! key; with the FileBackend reload fix the running broker sees the entry
//! without a stop/start and cannot clobber it.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use geode::{
    sync_plan, Backend, FileBackend, GeodeRef, PresenceReceipt, Purpose, RecipientKey, Registry,
    ReplicaProfile, Store, SyncAction,
};
use rand_core::{OsRng, RngCore};

const DEFAULT_ENVELOPE_TTL_SECS: u64 = 72 * 3600;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex32(value: &str) -> Result<[u8; 32]> {
    let value = value.trim();
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected 32-byte hex");
    }
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(bytes)
}

struct Args(Vec<String>);

impl Args {
    fn flag(&self, name: &str) -> Option<String> {
        self.0
            .windows(2)
            .find(|pair| pair[0] == name)
            .map(|pair| pair[1].clone())
    }
    fn require(&self, name: &str) -> Result<String> {
        self.flag(name)
            .with_context(|| format!("{name} is required"))
    }
    fn path(&self, name: &str, default: &str) -> PathBuf {
        self.flag(name).map(PathBuf::from).unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_default();
            PathBuf::from(default.replacen('~', &home, 1))
        })
    }
}

fn load_registry(path: &Path) -> Result<Registry> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read registry {}", path.display()))?;
    let registry: Registry =
        serde_json::from_str(&text).context("parse registry (JSON, schema_version 1)")?;
    registry.validate()?;
    Ok(registry)
}

fn save_registry(path: &Path, registry: &Registry) -> Result<()> {
    let temporary = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&temporary, serde_json::to_vec_pretty(registry)?)?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

fn load_receipts(path: Option<&Path>) -> Result<Vec<PresenceReceipt>> {
    let Some(path) = path else { return Ok(vec![]) };
    if !path.exists() {
        return Ok(vec![]);
    }
    let text = std::fs::read_to_string(path)?;
    let mut receipts = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        receipts.push(serde_json::from_str(line).context("parse receipt line")?);
    }
    Ok(receipts)
}

fn append_receipt(path: &Path, receipt: &PresenceReceipt) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(file, "{}", serde_json::to_string(receipt)?)?;
    Ok(())
}

fn read_store_key(path: &Path) -> Result<[u8; 32]> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("read store key file {}", path.display()))?;
    if bytes.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    parse_hex32(std::str::from_utf8(&bytes).context("store key is not raw or hex")?)
}

fn open_backend(args: &Args) -> Result<FileBackend> {
    let store = args.path("--store", "~/.geode/store.db");
    let key_file = args.path("--key-file", "~/.geode/store.key");
    Ok(FileBackend::open(store, read_store_key(&key_file)?)?)
}

fn keygen(args: &Args) -> Result<()> {
    let out = args.path("--out", "~/.geode/replica.key");
    if out.exists() {
        // Idempotent enrollment: never overwrite, just re-print the public
        // half so registry publication can be re-run safely.
        let key = RecipientKey::from_bytes(parse_hex32(&std::fs::read_to_string(&out)?)?);
        println!(
            "{}",
            serde_json::json!({
                "recipient_public": key.public_hex(),
                "fingerprint": key.fingerprint(),
                "existing": true,
            })
        );
        return Ok(());
    }
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let key = RecipientKey::from_bytes(secret);
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&out)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    writeln!(file, "{}", hex(&secret))?;
    // Public material only: enroll this hex in the registry host entry.
    println!(
        "{}",
        serde_json::json!({
            "recipient_public": key.public_hex(),
            "fingerprint": key.fingerprint(),
        })
    );
    Ok(())
}

/// Consumer profile file (`profiles.toml`): one `[profiles.<name>]` section
/// per leasable name. Sync owns only the sections it upserts; every other
/// byte of the file is preserved.
fn profiles_path(args: &Args) -> PathBuf {
    args.path("--profiles", "~/.config/geode/profiles.toml")
}

fn check_toml_atom(value: &str, what: &str) -> Result<()> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
    {
        bail!("{what} {value:?} is not safe to write into profiles.toml");
    }
    Ok(())
}

fn profile_section(name: &str, reference: &str, purpose: &str, env: &str) -> Result<String> {
    check_toml_atom(name, "profile name")?;
    check_toml_atom(reference, "reference")?;
    check_toml_atom(purpose, "purpose")?;
    check_toml_atom(env, "env")?;
    Ok(format!(
        "[profiles.{name}]\nreference = \"{reference}\"\npurpose = \"{purpose}\"\nenv = \"{env}\"\n"
    ))
}

/// Split profiles.toml into (preamble, [(section_name, text)]) preserving
/// order and content. A section runs from its `[profiles.x]` header to the
/// next table header of any kind.
fn split_profiles(text: &str) -> (String, Vec<(String, String)>) {
    let mut preamble = String::new();
    let mut sections: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let header = trimmed
            .strip_prefix("[profiles.")
            .and_then(|rest| rest.strip_suffix(']'));
        match header {
            Some(name) => sections.push((name.to_string(), format!("{line}\n"))),
            None => {
                if trimmed.starts_with('[') && !sections.is_empty() {
                    // A non-profile table after profiles: keep it attached to
                    // the last section so nothing is dropped on rewrite.
                    sections.last_mut().expect("checked").1.push_str(line);
                    sections.last_mut().expect("checked").1.push('\n');
                } else if let Some((_, body)) = sections.last_mut() {
                    body.push_str(line);
                    body.push('\n');
                } else {
                    preamble.push_str(line);
                    preamble.push('\n');
                }
            }
        }
    }
    (preamble, sections)
}

fn write_profiles(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&temporary, text)?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

fn upsert_profile_entries(
    path: &Path,
    names: &[String],
    reference: &str,
    purpose: &str,
    env: &str,
) -> Result<()> {
    let text = if path.exists() {
        std::fs::read_to_string(path)?
    } else {
        String::new()
    };
    let (preamble, mut sections) = split_profiles(&text);
    for name in names {
        let section = profile_section(name, reference, purpose, env)?;
        match sections.iter_mut().find(|(existing, _)| existing == name) {
            Some((_, body)) => *body = section,
            None => sections.push((name.clone(), section)),
        }
    }
    let mut out = preamble;
    for (_, body) in &sections {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(body);
    }
    if out != text {
        write_profiles(path, &out)?;
    }
    Ok(())
}

fn remove_profile_entries(path: &Path, names: &[String]) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(path)?;
    let (preamble, sections) = split_profiles(&text);
    let kept: Vec<_> = sections
        .into_iter()
        .filter(|(name, _)| !names.iter().any(|n| n == name))
        .collect();
    let mut out = preamble;
    for (_, body) in &kept {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(body);
    }
    if out == text {
        return Ok(false);
    }
    write_profiles(path, &out)?;
    Ok(true)
}

fn plan_cmd(args: &Args) -> Result<()> {
    let registry = load_registry(&args.path("--registry", "~/.config/geode/registry.json"))?;
    let receipts = load_receipts(args.flag("--receipts").map(PathBuf::from).as_deref())?;
    println!("{}", serde_json::to_string_pretty(&sync_plan(&registry, &receipts))?);
    Ok(())
}

fn observe(args: &Args) -> Result<()> {
    let registry_path = args.path("--registry", "~/.config/geode/registry.json");
    let mut registry = load_registry(&registry_path)?;
    let profile = args.require("--profile")?;
    let canonical = registry
        .canonical_name(&profile)
        .with_context(|| format!("unknown profile {profile}"))?;
    let reference = GeodeRef::parse(&registry.profiles[&canonical].reference)?;
    let backend = open_backend(args)?;
    let record = backend
        .read(&reference)?
        .with_context(|| format!("profile {canonical} is missing on the source store"))?;
    let changed = registry.observe_rotation(&canonical, record.meta.rotated_at)?;
    if changed {
        save_registry(&registry_path, &registry)?;
    }
    println!(
        "{}",
        serde_json::json!({
            "profile": canonical,
            "generation": registry.profiles[&canonical].generation,
            "changed": changed,
        })
    );
    Ok(())
}

fn seal_planned(args: &Args) -> Result<()> {
    let registry = load_registry(&args.path("--registry", "~/.config/geode/registry.json"))?;
    let host = args.require("--host")?;
    let receipts = load_receipts(args.flag("--receipts").map(PathBuf::from).as_deref())?;
    let out_dir = args.path("--out-dir", "~/.local/state/geode-sync/envelopes");
    let ttl: u64 = args
        .flag("--ttl-secs")
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(DEFAULT_ENVELOPE_TTL_SECS);
    let backend = open_backend(args)?;
    let mut sealed = Vec::new();
    let mut blocked = Vec::new();
    for action in sync_plan(&registry, &receipts) {
        match action {
            SyncAction::Seal { profile, host: target, generation }
                if registry.profiles[&profile].source_host == host =>
            {
                let spec = &registry.profiles[&profile];
                let reference = GeodeRef::parse(&spec.reference)?;
                let record = backend.read(&reference)?.with_context(|| {
                    format!("profile {profile} missing on source host {host}")
                })?;
                let public = parse_hex32(
                    registry.hosts[&target]
                        .recipient_public
                        .as_deref()
                        .context("target has no recipient key")?,
                )?;
                let envelope = ReplicaProfile::seal_for_public(
                    format!("{profile}:g{generation}"),
                    &public,
                    vec![(reference, record)],
                    now(),
                    now() + ttl,
                )?;
                let dir = out_dir.join(&target);
                std::fs::create_dir_all(&dir)?;
                let file = dir.join(format!("{profile}:g{generation}.json"));
                let temporary = file.with_extension(format!("tmp.{}", std::process::id()));
                std::fs::write(&temporary, serde_json::to_vec(&envelope)?)?;
                std::fs::rename(&temporary, &file)?;
                sealed.push(serde_json::json!({
                    "profile": profile, "host": target, "generation": generation,
                    "envelope": file.display().to_string(),
                }));
            }
            SyncAction::Blocked { profile, host: target, generation, reason }
                if registry.profiles[&profile].source_host == host =>
            {
                blocked.push(serde_json::json!({
                    "profile": profile, "host": target,
                    "generation": generation, "reason": reason,
                }));
            }
            _ => {}
        }
    }
    println!("{}", serde_json::json!({ "sealed": sealed, "blocked": blocked }));
    Ok(())
}

fn import_dir(args: &Args) -> Result<()> {
    let registry = load_registry(&args.path("--registry", "~/.config/geode/registry.json"))?;
    let host = args.require("--host")?;
    let dir = args
        .path("--dir", "~/.local/state/geode-sync/envelopes")
        .join(&host);
    let recipient_path = args.path("--recipient-key-file", "~/.geode/replica.key");
    let recipient = RecipientKey::from_bytes(parse_hex32(&std::fs::read_to_string(
        &recipient_path,
    )?)?);
    let receipts_path = args.path("--receipts", "~/.local/state/geode-sync/receipts.jsonl");
    let receipts = load_receipts(Some(&receipts_path))?;
    let backend = open_backend(args)?;
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    if !dir.exists() {
        println!("{}", serde_json::json!({ "imported": imported, "skipped": skipped }));
        return Ok(());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    for file in files {
        let envelope: ReplicaProfile =
            serde_json::from_slice(&std::fs::read(&file)?).context("parse envelope")?;
        let Some((profile, generation)) = envelope
            .profile_id
            .rsplit_once(":g")
            .and_then(|(name, gen)| gen.parse::<u64>().ok().map(|gen| (name.to_string(), gen)))
        else {
            skipped.push(serde_json::json!({"file": file.display().to_string(), "reason": "bad-profile-id"}));
            continue;
        };
        // Scope/principal/gateway gate re-checked on the target, not
        // trusted from the source or the transport.
        if let Some(reason) = registry.target_block_reason(&profile, &host) {
            skipped.push(serde_json::json!({"profile": profile, "reason": reason}));
            continue;
        }
        if registry.hosts[&host].revoked {
            skipped.push(serde_json::json!({"profile": profile, "reason": "recipient-revoked"}));
            continue;
        }
        // Latest receipt wins, so a revoke (present:false) re-opens import
        // instead of an older present:true receipt masking it forever.
        let latest = receipts
            .iter()
            .filter(|receipt| receipt.profile == profile && receipt.host == host)
            .max_by_key(|receipt| receipt.at);
        let already = latest.is_some_and(|receipt| {
            receipt.present && receipt.generation >= generation
        });
        let spec = &registry.profiles[&profile];
        let mut names = vec![profile.clone()];
        names.extend(spec.aliases.iter().cloned());
        if already {
            // Idempotent for the store, but still heal the consumer profile
            // entry: store-present + profile-absent is not converged.
            upsert_profile_entries(
                &profiles_path(args),
                &names,
                &spec.reference,
                &spec.purpose,
                &spec.env,
            )?;
            continue;
        }
        let entries = envelope.open(&recipient, &BTreeSet::new(), now())?;
        let mut wrote = false;
        for (reference, record) in entries {
            if reference.as_reference() != registry.profiles[&profile].reference {
                bail!("envelope for {profile} carries unexpected reference {reference}");
            }
            // Downgrade guard: never overwrite a newer local rotation with
            // an older envelope replayed from the transport.
            if let Some(existing) = backend.read(&reference)? {
                if existing.meta.rotated_at > record.meta.rotated_at {
                    skipped.push(serde_json::json!({
                        "profile": profile, "reason": "local-rotation-newer",
                    }));
                    continue;
                }
            }
            backend.write(&reference, record)?;
            wrote = true;
        }
        if !wrote {
            continue;
        }
        upsert_profile_entries(
            &profiles_path(args),
            &names,
            &spec.reference,
            &spec.purpose,
            &spec.env,
        )?;
        let receipt = PresenceReceipt {
            profile: profile.clone(),
            host: host.clone(),
            generation,
            present: true,
            at: now(),
        };
        append_receipt(&receipts_path, &receipt)?;
        imported.push(serde_json::json!({
            "profile": profile, "host": host, "generation": generation,
        }));
    }
    println!("{}", serde_json::json!({ "imported": imported, "skipped": skipped }));
    Ok(())
}

fn observe_all(args: &Args) -> Result<()> {
    let registry_path = args.path("--registry", "~/.config/geode/registry.json");
    let mut registry = load_registry(&registry_path)?;
    let host = args.require("--host")?;
    let backend = open_backend(args)?;
    let sourced: Vec<String> = registry
        .profiles
        .iter()
        .filter(|(_, spec)| spec.source_host == host)
        .map(|(name, _)| name.clone())
        .collect();
    let mut observed = Vec::new();
    let mut missing = Vec::new();
    let mut changed_any = false;
    for profile in sourced {
        let reference = GeodeRef::parse(&registry.profiles[&profile].reference)?;
        match backend.read(&reference)? {
            Some(record) => {
                let changed = registry.observe_rotation(&profile, record.meta.rotated_at)?;
                changed_any |= changed;
                observed.push(serde_json::json!({
                    "profile": profile,
                    "generation": registry.profiles[&profile].generation,
                    "changed": changed,
                }));
            }
            // Source-missing is a plan-level block, not a reconcile failure:
            // import of other profiles must still run.
            None => missing.push(profile),
        }
    }
    if changed_any {
        save_registry(&registry_path, &registry)?;
    }
    println!(
        "{}",
        serde_json::json!({ "host": host, "observed": observed, "missing": missing })
    );
    Ok(())
}

fn revoke(args: &Args) -> Result<()> {
    let registry = load_registry(&args.path("--registry", "~/.config/geode/registry.json"))?;
    let profile = args.require("--profile")?;
    let canonical = registry
        .canonical_name(&profile)
        .with_context(|| format!("unknown profile {profile}"))?;
    let host = args.require("--host")?;
    let spec = &registry.profiles[&canonical];
    let backend = open_backend(args)?;
    let deleted = backend.delete(&GeodeRef::parse(&spec.reference)?)?;
    let mut names = vec![canonical.clone()];
    names.extend(spec.aliases.iter().cloned());
    let profiles_removed = remove_profile_entries(&profiles_path(args), &names)?;
    let receipts_path = args.path("--receipts", "~/.local/state/geode-sync/receipts.jsonl");
    append_receipt(
        &receipts_path,
        &PresenceReceipt {
            profile: canonical.clone(),
            host: host.clone(),
            generation: spec.generation,
            present: false,
            at: now(),
        },
    )?;
    println!(
        "{}",
        serde_json::json!({
            "profile": canonical, "host": host, "deleted": deleted,
            "profiles_removed": profiles_removed, "present": false,
        })
    );
    Ok(())
}

fn verify(args: &Args) -> Result<()> {
    let registry = load_registry(&args.path("--registry", "~/.config/geode/registry.json"))?;
    let profile = args.require("--profile")?;
    let canonical = registry
        .canonical_name(&profile)
        .with_context(|| format!("unknown profile {profile}"))?;
    let spec = &registry.profiles[&canonical];
    let store = Store::new(open_backend(args)?);
    let present = store
        .lease(
            &GeodeRef::parse(&spec.reference)?,
            &Purpose::parse(&spec.purpose)?,
            Duration::from_secs(5),
        )
        .is_ok();
    println!(
        "{}",
        serde_json::json!({ "profile": canonical, "present": present })
    );
    Ok(())
}

fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = argv.first() else {
        bail!("usage: geode-sync <keygen|plan|observe|observe-all|seal-planned|import-dir|verify|revoke> [flags]");
    };
    let args = Args(argv[1..].to_vec());
    match command.as_str() {
        "keygen" => keygen(&args),
        "plan" => plan_cmd(&args),
        "observe" => observe(&args),
        "observe-all" => observe_all(&args),
        "revoke" => revoke(&args),
        "seal-planned" => seal_planned(&args),
        "import-dir" => import_dir(&args),
        "verify" => verify(&args),
        other => bail!("unknown subcommand {other}"),
    }
}
