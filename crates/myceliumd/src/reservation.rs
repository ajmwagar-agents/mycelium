//! Durable Pulse integration for bounded resource reservation.
//!
//! `mycelium-service-lease::reservation::Ledger` is a pure planner. This module
//! is the only place that owns its file and clock. It adds no scheduler: the
//! existing Pulse action calls [`reconcile`] and records the returned actions in
//! Pulse's normal run history.
//!
//! The state file is intentionally small and inspectable. It contains the
//! policy and the planner ledger, never a second placement registry: epoch
//! fencing still belongs to `placement::Store`, and a drain still belongs to
//! `drain::Drain`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use mycelium_service_lease::reservation::{Action, Ledger, Policy};
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "mycelium.reservation/1";

/// The durable planner state Pulse reconciles.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct State {
    pub schema: String,
    pub updated_at_ms: u64,
    pub policy: Policy,
    pub ledger: Ledger,
    /// Optional executable invoked for each `Action::Migrate` returned by the
    /// Pulse step. The action JSON is written to stdin; the executable is
    /// responsible for performing the bounded migration and returning a JSON
    /// receipt on stdout. Absent means plan/record only, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_hook: Option<PathBuf>,
    /// Canonical executor receipts, keyed by `workload:source:epoch`. They
    /// live in this one state file so a successor daemon never replays a
    /// completed migration and never needs a second registry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub migration_receipts: BTreeMap<String, MigrationExecution>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            schema: SCHEMA.into(),
            updated_at_ms: 0,
            policy: Policy::default(),
            ledger: Ledger::new(),
            migration_hook: None,
            migration_receipts: BTreeMap::new(),
        }
    }
}

impl State {
    fn validate(&self) -> Result<(), String> {
        if self.schema != SCHEMA {
            return Err(format!(
                "reservation state schema {:?} is not {SCHEMA:?}; refusing to guess",
                self.schema
            ));
        }
        if self.policy.max_observation_age_secs == 0 {
            return Err("reservation policy max_observation_age_secs must be non-zero".into());
        }
        if let Some(hook) = &self.migration_hook {
            if !hook.is_absolute() || hook.as_os_str().is_empty() {
                return Err(
                    "reservation migration_hook must be an absolute executable path".into(),
                );
            }
        }
        Ok(())
    }

    fn load() -> Result<Self, String> {
        let path = path();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(error) => return Err(format!("read {}: {error}", path.display())),
        };
        let state: Self = serde_json::from_slice(&bytes)
            .map_err(|error| format!("parse {}: {error}", path.display()))?;
        state.validate()?;
        Ok(state)
    }

    fn save(&self) -> Result<(), String> {
        let path = path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create {}: {error}", parent.display()))?;
        }
        let temporary = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(|error| error.to_string())?;
        std::fs::write(&temporary, bytes)
            .map_err(|error| format!("write {}: {error}", temporary.display()))?;
        std::fs::rename(&temporary, &path)
            .map_err(|error| format!("install {}: {error}", path.display()))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MigrationExecution {
    pub workload: String,
    pub source: String,
    pub status: String,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReconcileReport {
    pub schema: String,
    pub at_ms: u64,
    pub path: String,
    pub actions: Vec<Action>,
    pub migrations: Vec<MigrationExecution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor: Option<String>,
    pub grants: usize,
    pub node_reservations: usize,
}

/// The bounded Pulse step. It expires grants and node reservations, records
/// migrations that must start, and emits a one-shot scale-down after supplier
/// TTL plus hysteresis. It spends nothing: a paid provider is never provisioned
/// here, only modelled by the planner and committed by a caller with verified
/// authorization.
pub fn reconcile(now_ms: u64) -> Result<ReconcileReport, String> {
    let mut state = State::load()?;
    // The planner's clock and deadlines are Unix seconds (the same unit as its
    // configuration and tests); Pulse supplies milliseconds for display.
    let now = now_ms / 1000;
    let actions = state.ledger.reconcile(now, &state.policy);
    let executor = resolve_executor(&state);
    let mut migrations = Vec::new();
    if let Some(hook) = executor.clone() {
        for action in &actions {
            if let Action::Migrate {
                workload,
                source,
                deadline,
                ..
            } = action
            {
                let epoch = state
                    .ledger
                    .grant(workload)
                    .map(|grant| grant.epoch)
                    .unwrap_or(0);
                let key = format!("{workload}:{source}:{epoch}");
                if state
                    .migration_receipts
                    .get(&key)
                    .is_some_and(|receipt| receipt.status == "ok")
                {
                    continue;
                }
                let timeout = deadline.saturating_sub(now).clamp(1, 3600);
                let receipt = run_migration_hook(&hook, action, workload, source, timeout);
                state.migration_receipts.insert(key, receipt.clone());
                migrations.push(receipt);
            }
        }
    }
    state.updated_at_ms = now_ms;
    state.save()?;
    Ok(ReconcileReport {
        schema: SCHEMA.into(),
        at_ms: now_ms,
        path: path().display().to_string(),
        actions,
        migrations,
        executor: executor.map(|path| path.display().to_string()),
        grants: state.ledger.grants().count(),
        node_reservations: state.ledger.node_reservations().count(),
    })
}

/// Resolve the canonical migration executor without requiring a manual
/// `migration_hook` in `reservation.json`.
///
/// Precedence: explicit state hook, `MYCELIUM_RESERVATION_EXECUTOR`, the
/// standard `$MYCELIUM_HOME/bin/mycelium-reservation-executor`, a sibling of
/// the running daemon binary, then `/usr/local/libexec/mycelium/...`. A
/// candidate is only accepted when it is an absolute executable file; absence
/// keeps the historical plan/record-only behaviour.
pub fn resolve_executor(state: &State) -> Option<PathBuf> {
    let home = crate::home_dir();
    let current = std::env::current_exe().ok();
    let env_path = std::env::var_os("MYCELIUM_RESERVATION_EXECUTOR").map(PathBuf::from);
    resolve_executor_from(
        state.migration_hook.as_deref(),
        &home,
        env_path.as_deref(),
        current.as_deref(),
    )
}

fn resolve_executor_from(
    explicit: Option<&Path>,
    home: &Path,
    env: Option<&Path>,
    current_exe: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return executable(path);
    }
    if let Some(path) = env {
        return executable(path);
    }
    let mut candidates = vec![home.join("bin/mycelium-reservation-executor")];
    if let Some(exe) = current_exe.and_then(Path::parent) {
        candidates.push(exe.join("mycelium-reservation-executor"));
    }
    candidates.push(PathBuf::from(
        "/usr/local/libexec/mycelium/mycelium-reservation-executor",
    ));
    candidates.into_iter().find_map(|path| executable(&path))
}

fn executable(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || !path.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode();
        if mode & 0o111 == 0 {
            return None;
        }
    }
    Some(path.to_path_buf())
}

fn run_migration_hook(
    hook: &Path,
    action: &Action,
    workload: &str,
    source: &str,
    timeout_secs: u64,
) -> MigrationExecution {
    let execute = || -> Result<String, String> {
        let mut child = Command::new(hook)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("spawn {}: {error}", hook.display()))?;
        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| "migration hook stdin unavailable".to_string())?;
            serde_json::to_writer(&mut *stdin, action)
                .map_err(|error| format!("write action: {error}"))?;
            stdin
                .write_all(b"\n")
                .and_then(|_| stdin.flush())
                .map_err(|error| format!("write action: {error}"))?;
        }
        child.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let output = child
                        .wait_with_output()
                        .map_err(|error| format!("wait {}: {error}", hook.display()))?;
                    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    if output.status.success() {
                        return Ok(if stdout.is_empty() { stderr } else { stdout });
                    }
                    return Err(format!(
                        "hook exited {}: {}",
                        output.status,
                        if stderr.is_empty() { stdout } else { stderr }
                    ));
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let output = child.wait_with_output().ok();
                    let detail = output
                        .map(|output| {
                            let text = String::from_utf8_lossy(&output.stderr).trim().to_string();
                            if text.is_empty() {
                                String::from_utf8_lossy(&output.stdout).trim().to_string()
                            } else {
                                text
                            }
                        })
                        .unwrap_or_default();
                    return Err(format!(
                        "hook timed out after {timeout_secs}s{}",
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(": {detail}")
                        }
                    ));
                }
                Ok(None) => sleep(Duration::from_millis(100)),
                Err(error) => return Err(format!("poll {}: {error}", hook.display())),
            }
        }
    };
    match execute() {
        Ok(detail) => MigrationExecution {
            workload: workload.to_string(),
            source: source.to_string(),
            status: "ok".into(),
            detail,
        },
        Err(detail) => MigrationExecution {
            workload: workload.to_string(),
            source: source.to_string(),
            status: "failed".into(),
            detail,
        },
    }
}

/// Read-only status for inspection without mutating the ledger.
pub fn status() -> Result<State, String> {
    State::load()
}

pub fn path() -> PathBuf {
    crate::home_dir().join("reservation.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_is_an_empty_ledger_not_an_error() {
        let state = State::default();
        assert_eq!(state.schema, SCHEMA);
        assert_eq!(state.ledger.grants().count(), 0);
    }

    #[test]
    fn a_foreign_schema_fails_closed() {
        let mut state = State::default();
        state.schema = "mycelium.reservation/999".into();
        assert!(state.validate().is_err());
    }

    #[test]
    fn a_migration_hook_must_be_an_absolute_path() {
        let mut state = State::default();
        state.migration_hook = Some(PathBuf::from("relative-hook"));
        assert!(state.validate().is_err());
        state.migration_hook = Some(PathBuf::from("/usr/local/bin/hook"));
        state.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_migration_hook_receives_the_action_and_reports_a_receipt() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "mycelium-reservation-hook-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hook = dir.join("hook.sh");
        std::fs::write(
            &hook,
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"status\":\"migrated\"}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let action = Action::Migrate {
            workload: "render".into(),
            source: "pris".into(),
            deadline: 160,
            target: None,
            source_epoch: 1,
            target_epoch: 2,
        };
        let result = run_migration_hook(&hook, &action, "render", "pris", 5);
        assert_eq!(result.status, "ok");
        assert!(result.detail.contains("migrated"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn canonical_executor_is_discovered_without_a_manual_hook() {
        use std::os::unix::fs::PermissionsExt;
        let home = std::env::temp_dir().join(format!(
            "mycelium-reservation-home-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let bin = home.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let executor = bin.join("mycelium-reservation-executor");
        std::fs::write(&executor, "#!/bin/sh\ncat >/dev/null\n").unwrap();
        std::fs::set_permissions(&executor, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = State::default();
        assert_eq!(state.migration_hook, None);
        assert_eq!(
            resolve_executor_from(None, &home, None, None),
            Some(executor.clone())
        );
        // An explicit hook still wins over discovery, but must be absolute.
        let explicit = bin.join("explicit-hook");
        std::fs::write(&explicit, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&explicit, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resolve_executor_from(Some(explicit.as_path()), &home, None, None),
            Some(explicit)
        );
        assert_eq!(
            resolve_executor_from(Some(Path::new("relative")), &home, None, None),
            None
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
