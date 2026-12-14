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

use std::path::PathBuf;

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
}

impl Default for State {
    fn default() -> Self {
        Self {
            schema: SCHEMA.into(),
            updated_at_ms: 0,
            policy: Policy::default(),
            ledger: Ledger::new(),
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
pub struct ReconcileReport {
    pub schema: String,
    pub at_ms: u64,
    pub path: String,
    pub actions: Vec<Action>,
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
    let actions = state.ledger.reconcile(now_ms, &state.policy);
    state.updated_at_ms = now_ms;
    state.save()?;
    Ok(ReconcileReport {
        schema: SCHEMA.into(),
        at_ms: now_ms,
        path: path().display().to_string(),
        actions,
        grants: state.ledger.grants().count(),
        node_reservations: state.ledger.node_reservations().count(),
    })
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
}
