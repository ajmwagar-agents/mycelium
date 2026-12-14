//! The daemon's scheduled work.
//!
//! Pulse has two layers:
//!
//! - **System pulses** are built in. `system.ssh-renewal` is the first one.
//! - **User pulses** are records with a five-field cron schedule and a bounded
//!   shell command. They are stored in `$MYCELIUM_HOME/pulse.json` and run by
//!   the same scheduler.
//!
//! The daemon owns the clock, the startup jitter, the next-fire calculation and
//! the run history. The Pulse Spore and the `pulse` CLI are clients; neither
//! owns a store of its own.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::{sleep, Instant};

use crate::peer::Mesh;

type AnyError = Box<dyn std::error::Error + Send + Sync>;

mod cron;

pub use cron::{Problem, Schedule};

/// The timeout a pulse gets when it does not ask for one.
///
/// It was the only timeout there was, and 60 seconds is a fine ceiling for a
/// notification and a bad one for an audit: a scan that reads every repository
/// in two owners does not fit, so it gets killed with nothing to show. A
/// schedule that needs longer now says so.
const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// A pulse may ask for up to an hour. Longer than that is a service, not a
/// schedule, and a command that runs for an hour on a tick is a command that
/// blocks the ones behind it.
const MAX_TIMEOUT_SECS: u64 = 3600;
const TICK: Duration = Duration::from_secs(5);
const OVERDUE_GRACE_MS: u64 = 5 * 60 * 1000;
const MAX_COMMAND_BYTES: usize = 8192;
const MAX_DETAIL_BYTES: usize = 2_000;
const MAX_RUNS: usize = 10_000;

/// A built-in task the daemon runs on a fixed cadence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemPulse {
    pub id: &'static str,
    pub interval: Duration,
    pub action: SystemAction,
    pub startup: Startup,
}

/// How a pulse's first fire is scheduled after the daemon starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Startup {
    /// Spread the first fire across the fleet so a restart is not a herd. The
    /// offset is node-derived and bounded to five minutes.
    Jittered,
    /// Fire as soon as the daemon is up. Work that may already be due — an
    /// expired credential, a peer waiting for an answer — must not wait for
    /// the spread window, because the interval can be half an hour long.
    Immediate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemAction {
    /// Answer peer renewal requests and republish responses. This is a fast
    /// loop because the request acceptance window is five minutes.
    SshRenewalIssuer,
    /// Check this node's own certificate and create a renewal request when it
    /// reaches two thirds of its lifetime.
    SshRenewalCheck,
    /// Daily gateway TLS certificate check.
    GatewayCertificate,
    /// Daily peer mTLS certificate check.
    PeerCertificate,
    /// Daily trust-anchor report. Never rotates automatically.
    CaCertificate,
    /// Expire reservations and emit bounded migration/scale-down actions from
    /// the durable reservation ledger. This is the only reservation timer.
    ReservationReconcile,
}

/// System pulse config. User/desktop pulses are loaded beside this table.
pub const SYSTEM_PULSES: [SystemPulse; 6] = [
    SystemPulse {
        id: "system.ssh-renewal-issuer",
        interval: Duration::from_secs(30),
        action: SystemAction::SshRenewalIssuer,
        startup: Startup::Immediate,
    },
    SystemPulse {
        id: "system.ssh-renewal-check",
        interval: Duration::from_secs(30 * 60),
        action: SystemAction::SshRenewalCheck,
        startup: Startup::Immediate,
    },
    SystemPulse {
        id: "system.reservation-reconcile",
        interval: Duration::from_secs(5 * 60),
        action: SystemAction::ReservationReconcile,
        startup: Startup::Jittered,
    },
    SystemPulse {
        id: "system.gateway-certificate",
        interval: Duration::from_secs(24 * 60 * 60),
        action: SystemAction::GatewayCertificate,
        startup: Startup::Jittered,
    },
    SystemPulse {
        id: "system.peer-certificate",
        interval: Duration::from_secs(24 * 60 * 60),
        action: SystemAction::PeerCertificate,
        startup: Startup::Jittered,
    },
    SystemPulse {
        id: "system.ca-certificate",
        interval: Duration::from_secs(24 * 60 * 60),
        action: SystemAction::CaCertificate,
        startup: Startup::Jittered,
    },
];

/// A user-created pulse. The schedule is five-field cron; the command is run
/// with `/bin/sh -c` under a 60-second timeout.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserPulse {
    pub id: String,
    pub schedule: String,
    pub command: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    /// The last nominal fire, used to make restarts idempotent.
    #[serde(default)]
    pub last_fired_ms: u64,
    /// How long this pulse's command may run before it is killed.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PulseRun {
    pub id: String,
    pub pulse_id: String,
    pub scheduled_at_ms: u64,
    pub fired_at_ms: u64,
    pub finished_at_ms: u64,
    pub outcome: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PulseView {
    #[serde(flatten)]
    pub pulse: UserPulse,
    pub next_at_ms: Option<i64>,
}

/// A read-only system pulse as the console sees it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemPulseView {
    pub id: String,
    pub interval_secs: u64,
    pub description: String,
}

/// One response for the console: system pulses plus user pulses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PulseList {
    pub system: Vec<SystemPulseView>,
    pub user: Vec<PulseView>,
}

pub(crate) async fn list_all() -> PulseList {
    let store = store().lock().await;
    PulseList {
        system: SYSTEM_PULSES
            .iter()
            .map(|pulse| SystemPulseView {
                id: pulse.id.to_owned(),
                interval_secs: pulse.interval.as_secs(),
                description: match pulse.action {
                    SystemAction::SshRenewalIssuer => {
                        "answer peer SSH renewal requests inside the five-minute window".to_owned()
                    }
                    SystemAction::SshRenewalCheck => {
                        "check the node SSH certificate and renew at two thirds of its lifetime"
                            .to_owned()
                    }
                    SystemAction::GatewayCertificate => {
                        "check the gateway TLS leaf and report its renewal window; reissue needs the local CA key"
                            .to_owned()
                    }
                    SystemAction::PeerCertificate => {
                        "check the peer mTLS certificate and report its renewal window; renewal needs the mesh CA"
                            .to_owned()
                    }
                    SystemAction::CaCertificate => {
                        "report trust-anchor validity; CA rotation is a staged operation".to_owned()
                    }
                    SystemAction::ReservationReconcile => {
                        "expire reservation leases and emit bounded drain/scale actions; never provisions paid capacity"
                            .to_owned()
                    }
                },
            })
            .collect(),
        user: store.list(),
    }
}

pub(crate) struct Store {
    pulses_path: PathBuf,
    runs_path: PathBuf,
    pulses: BTreeMap<String, UserPulse>,
}

static STORE: OnceLock<Arc<Mutex<Store>>> = OnceLock::new();

/// The daemon-owned Pulse store. The scheduler and RPC use this one instance.
pub(crate) fn store() -> &'static Arc<Mutex<Store>> {
    STORE.get_or_init(|| Arc::new(Mutex::new(Store::load())))
}

impl Store {
    fn load() -> Self {
        let home = crate::home_dir();
        let pulses_path = home.join("pulse.json");
        let runs_path = home.join("pulse-runs.jsonl");
        let pulses = fs::read_to_string(&pulses_path)
            .ok()
            .and_then(|text| serde_json::from_str::<Vec<UserPulse>>(&text).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|pulse| (pulse.id.clone(), pulse))
            .collect();
        Self {
            pulses_path,
            runs_path,
            pulses,
        }
    }

    fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.pulses_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let pulses: Vec<&UserPulse> = self.pulses.values().collect();
        let bytes = serde_json::to_vec_pretty(&pulses).map_err(|e| e.to_string())?;
        let temporary = self.pulses_path.with_extension("json.tmp");
        fs::write(&temporary, bytes).map_err(|e| format!("write {}: {e}", temporary.display()))?;
        fs::rename(&temporary, &self.pulses_path)
            .map_err(|e| format!("install {}: {e}", self.pulses_path.display()))
    }

    pub(crate) fn list(&self) -> Vec<PulseView> {
        let now = now_ms() as i64;
        self.pulses
            .values()
            .map(|pulse| PulseView {
                pulse: pulse.clone(),
                next_at_ms: next_fire(pulse, now),
            })
            .collect()
    }

    pub(crate) fn put(&mut self, mut pulse: UserPulse) -> Result<UserPulse, String> {
        validate(&pulse)?;
        if pulse.id.trim().is_empty() {
            pulse.id = format!("pulse-{}", now_ms());
        }
        pulse.id = pulse.id.trim().to_owned();
        pulse.schedule = pulse.schedule.trim().to_owned();
        pulse.command = pulse.command.trim().to_owned();
        let now = now_ms();
        if let Some(existing) = self.pulses.get(&pulse.id) {
            pulse.created_at_ms = existing.created_at_ms;
            pulse.last_fired_ms = existing.last_fired_ms;
        } else if pulse.created_at_ms == 0 {
            pulse.created_at_ms = now;
        }
        pulse.updated_at_ms = now;
        self.pulses.insert(pulse.id.clone(), pulse.clone());
        self.save()?;
        Ok(pulse)
    }

    pub(crate) fn remove(&mut self, id: &str) -> Result<bool, String> {
        let existed = self.pulses.remove(id).is_some();
        if existed {
            self.save()?;
        }
        Ok(existed)
    }

    fn due(&mut self, now: u64) -> Vec<(UserPulse, u64)> {
        let mut due = Vec::new();
        let mut changed = false;
        for pulse in self.pulses.values_mut() {
            if !pulse.enabled {
                continue;
            }
            let Ok(schedule) = Schedule::parse(&pulse.schedule) else {
                continue;
            };
            let base = if pulse.last_fired_ms > 0 {
                pulse.last_fired_ms
            } else {
                pulse.created_at_ms.saturating_sub(1)
            };
            let Some(next) = schedule.next_after(base as i64) else {
                continue;
            };
            let fire_at = (next as u64).saturating_add(jitter_ms(&pulse.id));
            if fire_at.saturating_add(OVERDUE_GRACE_MS) < now {
                // Do not replay a backlog after a long stop. Move the cursor to
                // the skipped fire; the next future occurrence will run.
                pulse.last_fired_ms = fire_at;
                changed = true;
                continue;
            }
            if fire_at <= now {
                pulse.last_fired_ms = fire_at;
                changed = true;
                due.push((pulse.clone(), fire_at));
            }
        }
        if changed {
            let _ = self.save();
        }
        due
    }

    fn record_run(&mut self, run: PulseRun) -> Result<(), String> {
        if let Some(parent) = self.runs_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.runs_path)
            .map_err(|e| format!("open {}: {e}", self.runs_path.display()))?;
        let line = serde_json::to_vec(&run).map_err(|e| e.to_string())?;
        file.write_all(&line)
            .and_then(|_| file.write_all(b"\n"))
            .map_err(|e| format!("append {}: {e}", self.runs_path.display()))?;
        // Keep the file bounded without rewriting it on every run.
        if let Ok(metadata) = file.metadata() {
            if metadata.len() > 8 * 1024 * 1024 {
                prune_runs(&self.runs_path);
            }
        }
        Ok(())
    }

    pub(crate) fn runs(&self, pulse_id: Option<&str>, limit: usize) -> Vec<PulseRun> {
        let Ok(text) = fs::read_to_string(&self.runs_path) else {
            return Vec::new();
        };
        let mut runs: Vec<PulseRun> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<PulseRun>(line).ok())
            .filter(|run| pulse_id.is_none_or(|id| run.pulse_id == id))
            .collect();
        runs.reverse();
        runs.truncate(limit.clamp(1, MAX_RUNS));
        runs
    }
}

async fn reconcile_reservation_pulse(id: &str) -> Result<(), AnyError> {
    let at = now_ms();
    let (outcome, detail) =
        tokio::task::spawn_blocking(move || match crate::reservation::reconcile(at) {
            Ok(report) if report.actions.is_empty() => (
                "ok".to_owned(),
                format!(
                    "no actions; grants={} node_reservations={} state={}",
                    report.grants, report.node_reservations, report.path
                ),
            ),
            Ok(report) => (
                if report
                    .migrations
                    .iter()
                    .all(|migration| migration.status == "ok")
                {
                    "ok".to_owned()
                } else {
                    "failed".to_owned()
                },
                format!(
                    "{} action(s): {}; migrations: {}; grants={} node_reservations={} state={}",
                    report.actions.len(),
                    serde_json::to_string(&report.actions).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&report.migrations).unwrap_or_else(|_| "[]".into()),
                    report.grants,
                    report.node_reservations,
                    report.path
                ),
            ),
            Err(error) => ("failed".to_owned(), error),
        })
        .await?;
    if outcome != "ok" {
        eprintln!("myceliumd: pulse {id}: {detail}");
    }
    let run = PulseRun {
        id: format!("{id}-{at}"),
        pulse_id: id.to_owned(),
        scheduled_at_ms: at,
        fired_at_ms: at,
        finished_at_ms: now_ms(),
        outcome,
        detail: truncate(detail),
    };
    store()
        .lock()
        .await
        .record_run(run)
        .map_err(|error| -> AnyError { std::io::Error::other(error).into() })
}

async fn check_certificate_pulse(
    id: &str,
    path: &Path,
    renew_before_secs: u64,
) -> Result<(), AnyError> {
    let path = path.to_owned();
    let at = now_ms();
    let (outcome, detail) = tokio::task::spawn_blocking(move || {
        if !path.is_file() {
            return (
                "missing".to_owned(),
                format!("{} is not present", path.display()),
            );
        }
        let check = Command::new("openssl")
            .args([
                "x509",
                "-in",
                &path.display().to_string(),
                "-noout",
                "-checkend",
                &renew_before_secs.to_string(),
            ])
            .status();
        let dates = Command::new("openssl")
            .args([
                "x509",
                "-in",
                &path.display().to_string(),
                "-noout",
                "-enddate",
            ])
            .output();
        let dates = dates
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .unwrap_or_else(|| "enddate unavailable".into());
        match check {
            Ok(status) if status.success() => ("ok".to_owned(), dates),
            Ok(status) if status.code() == Some(1) => ("due".to_owned(), dates),
            Ok(status) => (
                "unknown".to_owned(),
                format!("openssl exited {status}: {dates}"),
            ),
            Err(error) => ("unknown".to_owned(), format!("openssl: {error}")),
        }
    })
    .await?;
    if outcome == "due" {
        eprintln!("myceliumd: pulse {id}: certificate is inside its renewal window ({detail})");
    }
    let run = PulseRun {
        id: format!("{id}-{at}"),
        pulse_id: id.to_owned(),
        scheduled_at_ms: at,
        fired_at_ms: at,
        finished_at_ms: now_ms(),
        outcome,
        detail,
    };
    store()
        .lock()
        .await
        .record_run(run)
        .map_err(|error| -> AnyError { std::io::Error::other(error).into() })
}

fn validate(pulse: &UserPulse) -> Result<(), String> {
    if pulse.id.len() > 128 {
        return Err("pulse id is longer than 128 bytes".into());
    }
    if !pulse.id.trim().is_empty()
        && !pulse
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err("pulse id may contain letters, digits, '-', '_', '.', ':'".into());
    }
    if pulse.command.trim().is_empty() {
        return Err("pulse command is empty".into());
    }
    if pulse.timeout_secs == 0 || pulse.timeout_secs > MAX_TIMEOUT_SECS {
        return Err(format!(
            "pulse timeout must be 1 to {MAX_TIMEOUT_SECS} seconds, got {}",
            pulse.timeout_secs
        ));
    }
    if pulse.command.len() > MAX_COMMAND_BYTES {
        return Err(format!(
            "pulse command is longer than {MAX_COMMAND_BYTES} bytes"
        ));
    }
    Schedule::parse(&pulse.schedule)
        .map(|_| ())
        .map_err(|problems| {
            problems
                .into_iter()
                .map(|problem| problem.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        })
}

fn next_fire(pulse: &UserPulse, now: i64) -> Option<i64> {
    let schedule = Schedule::parse(&pulse.schedule).ok()?;
    let mut base = if pulse.last_fired_ms > 0 {
        pulse.last_fired_ms
    } else {
        pulse.created_at_ms
    };
    loop {
        let at = schedule.next_after(base as i64)?;
        let fire = at.saturating_add(jitter_ms(&pulse.id) as i64);
        if fire > now {
            return Some(fire);
        }
        base = fire as u64;
    }
}

fn prune_runs(path: &std::path::Path) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let lines: Vec<&str> = text.lines().rev().take(5_000).collect();
    let temporary = path.with_extension("jsonl.tmp");
    let mut text = lines.into_iter().rev().collect::<Vec<_>>().join("\n");
    text.push('\n');
    if fs::write(&temporary, text).is_ok() {
        let _ = fs::rename(&temporary, path);
    }
}

/// Run system and user pulses until the daemon exits.
pub(crate) async fn run_system(mesh: Arc<Mesh>) {
    let seed = mesh.pulse_seed();
    for pulse in SYSTEM_PULSES {
        eprintln!(
            "myceliumd: system pulse {} every {:?}",
            pulse.id, pulse.interval
        );
    }
    let mut next: Vec<Instant> = SYSTEM_PULSES
        .iter()
        .map(|pulse| Instant::now() + startup_offset(seed, pulse))
        .collect();

    loop {
        let now = Instant::now();
        for (index, pulse) in SYSTEM_PULSES.iter().enumerate() {
            if now < next[index] {
                continue;
            }
            let result = match pulse.action {
                SystemAction::SshRenewalIssuer => mesh.serve_ssh_renewal().await,
                SystemAction::SshRenewalCheck => mesh.renew_ssh_credentials().await,
                SystemAction::GatewayCertificate => {
                    check_certificate_pulse(
                        pulse.id,
                        &crate::home_dir().join("gateway/server.pem"),
                        90 * 24 * 60 * 60,
                    )
                    .await
                }
                SystemAction::PeerCertificate => {
                    check_certificate_pulse(
                        pulse.id,
                        &crate::home_dir().join("pki/node.pem"),
                        90 * 24 * 60 * 60,
                    )
                    .await
                }
                SystemAction::CaCertificate => {
                    check_certificate_pulse(
                        pulse.id,
                        &crate::home_dir().join("pki/ca.pem"),
                        180 * 24 * 60 * 60,
                    )
                    .await
                }
                SystemAction::ReservationReconcile => reconcile_reservation_pulse(pulse.id).await,
            };
            if let Err(error) = result {
                eprintln!("myceliumd: pulse {}: {error}", pulse.id);
            }
            next[index] = now + pulse.interval;
        }

        let due = {
            let mut store = store().lock().await;
            store.due(now_ms())
        };
        for (pulse, scheduled_at_ms) in due {
            run_user_pulse(pulse, scheduled_at_ms).await;
        }
        sleep(TICK).await;
    }
}

async fn run_user_pulse(pulse: UserPulse, scheduled_at_ms: u64) {
    let fired_at_ms = now_ms();
    let timeout = Duration::from_secs(pulse.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));
    let result = tokio::time::timeout(
        timeout,
        tokio::process::Command::new("sh")
            .arg("-c")
            .arg(&pulse.command)
            .output(),
    )
    .await;

    let (outcome, detail) = match result {
        Ok(Ok(output)) => {
            let mut detail = String::new();
            if !output.stdout.is_empty() {
                detail.push_str(&String::from_utf8_lossy(&output.stdout));
            }
            if !output.stderr.is_empty() {
                if !detail.is_empty() {
                    detail.push_str("\n");
                }
                detail.push_str(&String::from_utf8_lossy(&output.stderr));
            }
            let outcome = if output.status.success() {
                "ok"
            } else {
                "failed"
            };
            (outcome.to_owned(), truncate(detail))
        }
        Ok(Err(error)) => ("failed".to_owned(), format!("spawn: {error}")),
        Err(_) => (
            "failed".to_owned(),
            format!("timeout after {} seconds", timeout.as_secs()),
        ),
    };
    let finished_at_ms = now_ms();
    let run = PulseRun {
        id: format!("{}-{fired_at_ms}", pulse.id),
        pulse_id: pulse.id.clone(),
        scheduled_at_ms,
        fired_at_ms,
        finished_at_ms,
        outcome: outcome.clone(),
        detail,
    };
    if let Err(error) = store().lock().await.record_run(run) {
        eprintln!("myceliumd: pulse {}: record run: {error}", pulse.id);
    }
    if outcome != "ok" {
        eprintln!("myceliumd: pulse {} failed", pulse.id);
    }
}

fn truncate(mut detail: String) -> String {
    if detail.len() > MAX_DETAIL_BYTES {
        detail.truncate(MAX_DETAIL_BYTES);
        detail.push_str("\n[truncated]");
    }
    if detail.trim().is_empty() {
        detail = "(no output)".into();
    }
    detail
}

/// The node-derived startup offset for a pulse. A pure function: the scheduler
/// is testable without a `Mesh`, a clock or a runtime.
///
/// Only jittered pulses are spread. A pulse whose work may already be due fires
/// at zero, because its interval can be half an hour and there is no second
/// chance until then.
pub(crate) fn startup_offset(seed: u64, pulse: &SystemPulse) -> Duration {
    match pulse.startup {
        Startup::Immediate => Duration::ZERO,
        // A 30-minute interval must not mean a 30-minute first check. Five
        // minutes is enough to spread a fleet across a restart.
        Startup::Jittered => Duration::from_secs(seed % pulse.interval.as_secs().min(300).max(1)),
    }
}

/// A stable 0..60s offset so two nodes do not fire the same user pulse on the
/// same second. It is deliberately not random: a restart must not move a fire.
pub fn jitter_ms(id: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 60_000
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::{
        jitter_ms, startup_offset, Startup, SystemAction, UserPulse, DEFAULT_TIMEOUT_SECS,
        MAX_TIMEOUT_SECS, SYSTEM_PULSES,
    };
    use std::time::Duration;

    fn user_pulse(timeout_secs: u64) -> UserPulse {
        UserPulse {
            id: "arborist.scan".into(),
            schedule: "0 6 * * *".into(),
            command: "true".into(),
            enabled: true,
            created_at_ms: 0,
            updated_at_ms: 0,
            last_fired_ms: 0,
            timeout_secs,
        }
    }

    #[test]
    fn a_pulse_that_never_asked_for_a_timeout_keeps_the_old_one() {
        // The stored schedules predate the field, so the default is not a
        // courtesy: it is what every existing pulse runs with after an upgrade.
        let stored: UserPulse =
            serde_json::from_str(r#"{"id":"a","schedule":"0 6 * * *","command":"true"}"#)
                .expect("an old schedule still parses");
        assert_eq!(stored.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(super::validate(&stored), Ok(()));
    }

    #[test]
    fn a_pulse_may_ask_for_longer_but_not_forever() {
        assert_eq!(super::validate(&user_pulse(300)), Ok(()));
        assert!(super::validate(&user_pulse(0)).is_err());
        assert!(super::validate(&user_pulse(MAX_TIMEOUT_SECS + 1)).is_err());
    }

    #[test]
    fn ssh_renewal_is_split_into_issuer_and_check() {
        assert!(SYSTEM_PULSES.iter().any(|pulse| {
            pulse.id == "system.ssh-renewal-issuer"
                && pulse.action == SystemAction::SshRenewalIssuer
        }));
        assert!(SYSTEM_PULSES.iter().any(|pulse| {
            pulse.id == "system.ssh-renewal-check"
                && pulse.interval == Duration::from_secs(30 * 60)
                && pulse.action == SystemAction::SshRenewalCheck
        }));
    }

    /// An expired credential is already due when the daemon starts, and the
    /// check only runs again in half an hour: the first fire cannot be jittered.
    #[test]
    fn renewal_pulses_fire_at_startup() {
        for pulse in SYSTEM_PULSES.iter().filter(|pulse| {
            matches!(
                pulse.action,
                SystemAction::SshRenewalIssuer | SystemAction::SshRenewalCheck
            )
        }) {
            assert_eq!(pulse.startup, Startup::Immediate, "{}", pulse.id);
            assert_eq!(
                startup_offset(u64::MAX, pulse),
                Duration::ZERO,
                "{}",
                pulse.id
            );
        }
    }

    #[test]
    fn reservation_reconciliation_is_a_bounded_system_pulse() {
        let pulse = SYSTEM_PULSES
            .iter()
            .find(|pulse| pulse.action == SystemAction::ReservationReconcile)
            .expect("reservation reconciliation is scheduled");
        assert_eq!(pulse.id, "system.reservation-reconcile");
        assert_eq!(pulse.interval, Duration::from_secs(5 * 60));
        assert_eq!(pulse.startup, Startup::Jittered);
    }

    #[test]
    fn startup_offset_is_bounded_and_node_derived() {
        let pulse = *SYSTEM_PULSES
            .iter()
            .find(|pulse| pulse.action == SystemAction::GatewayCertificate)
            .unwrap();
        assert_eq!(pulse.startup, Startup::Jittered);
        assert_eq!(startup_offset(0, &pulse), Duration::ZERO);
        assert_eq!(startup_offset(31, &pulse), Duration::from_secs(31));
        assert_eq!(startup_offset(255, &pulse), Duration::from_secs(255));
        assert!(startup_offset(u64::MAX, &pulse) < Duration::from_secs(300));
        assert!(startup_offset(u64::MAX, &pulse) < pulse.interval);
    }

    #[test]
    fn jitter_is_stable_and_bounded() {
        assert_eq!(jitter_ms("nightly"), jitter_ms("nightly"));
        assert!(jitter_ms("nightly") < 60_000);
        assert_ne!(jitter_ms("nightly"), jitter_ms("digest"));
    }
}
