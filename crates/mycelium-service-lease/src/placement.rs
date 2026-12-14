//! Owner-scoped placement claims on the existing application-lease authority.
//!
//! This is deliberately not a second registry and not distributed consensus.
//! It stores one placement observation in the same `application-services.json`
//! catalog under the same transaction lock the service publisher uses. One
//! host is the authoritative transaction service; if the lock cannot be
//! acquired the caller fails closed. Epochs fence stale holders at the
//! side-effect sink (`with_current_claim`), and owner identity is supplied by
//! the caller from the verified FPL Auth/Mycelium identity, never invented here.

use std::collections::BTreeSet;
use std::io::Error;
use std::path::{Path, PathBuf};

use fpl_resource_observation::{
    Confidence, Provenance, Service, ServiceCatalog, ServiceId, ServiceObservation, SCHEMA_VERSION,
};

use crate::{unix_now, Publisher};

pub const PROVIDER: &str = "mycelium-placement-claim";
pub const KIND: &str = "placement";
pub const ACTIVE: &str = "active";
pub const WITHDRAWN: &str = "withdrawn";
pub const MAX_TTL_SECS: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub resource: String,
    pub owner: String,
    pub epoch: u64,
    pub endpoint: String,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub resource: String,
    pub owner: String,
    pub epoch: u64,
    pub endpoint: String,
    pub state: String,
    pub observed_at: u64,
    pub expires_at: u64,
}

impl Snapshot {
    pub fn active_at(&self, now: u64) -> bool {
        self.state == ACTIVE && self.observed_at <= now && now < self.expires_at
    }
}

#[derive(Clone, Debug)]
pub struct Store {
    publisher: Publisher,
}

impl Store {
    pub fn new(home: impl AsRef<Path>, node_id: impl Into<String>) -> Self {
        Self {
            publisher: Publisher::new(home, node_id),
        }
    }

    pub fn at(path: impl Into<PathBuf>, node_id: impl Into<String>) -> Self {
        Self {
            publisher: Publisher::at(path, node_id),
        }
    }

    pub fn path(&self) -> &Path {
        self.publisher.path()
    }

    fn id(&self, resource: &str) -> ServiceId {
        ServiceId(format!(
            "service/{}/placement/{resource}",
            self.publisher.node_id()
        ))
    }

    fn request(&self, claim: &Claim, now: u64) -> Result<ServiceObservation, Error> {
        if claim.resource.is_empty()
            || claim.resource.len() > 128
            || !claim
                .resource
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
        {
            return Err(invalid("resource must be 1..=128 safe ASCII characters"));
        }
        if claim.owner.is_empty() || claim.owner.len() > 200 {
            return Err(invalid("owner must be 1..=200 characters"));
        }
        if claim.endpoint.is_empty() || claim.endpoint.len() > 512 {
            return Err(invalid("placement endpoint must be 1..=512 bytes"));
        }
        if claim.ttl_secs == 0 || claim.ttl_secs > MAX_TTL_SECS {
            return Err(invalid(format!("ttl must be 1..={MAX_TTL_SECS} seconds")));
        }
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("resource".into(), claim.resource.clone());
        attributes.insert("owner".into(), claim.owner.clone());
        attributes.insert("epoch".into(), claim.epoch.to_string());
        attributes.insert("state".into(), ACTIVE.into());
        Ok(ServiceObservation {
            schema_version: SCHEMA_VERSION,
            service_id: self.id(&claim.resource),
            observed_at: now,
            expires_at: now + claim.ttl_secs,
            provenance: Provenance {
                provider: PROVIDER.into(),
                observer: self.publisher.node_id().to_string(),
                source_id: None,
            },
            confidence: Confidence::Strong,
            value: Service {
                kind: KIND.into(),
                names: Vec::new(),
                endpoints: BTreeSet::from([claim.endpoint.clone()]),
                protocols: BTreeSet::new(),
                formats: BTreeSet::new(),
                attributes,
            },
        })
    }

    fn parse(observation: &ServiceObservation) -> Option<Snapshot> {
        if observation.provenance.provider != PROVIDER || observation.value.kind != KIND {
            return None;
        }
        let resource = observation.value.attributes.get("resource")?.clone();
        let owner = observation.value.attributes.get("owner")?.clone();
        let epoch = observation.value.attributes.get("epoch")?.parse().ok()?;
        let state = observation.value.attributes.get("state")?.clone();
        let endpoint = observation.value.endpoints.iter().next()?.clone();
        Some(Snapshot {
            resource,
            owner,
            epoch,
            endpoint,
            state,
            observed_at: observation.observed_at,
            expires_at: observation.expires_at,
        })
    }

    fn current(&self, catalog: &ServiceCatalog, resource: &str) -> Option<Snapshot> {
        catalog
            .observations
            .iter()
            .find(|observation| observation.service_id == self.id(resource))
            .and_then(Self::parse)
    }

    /// Claim with the current host clock. `epoch` must be strictly greater than
    /// any existing claim for this resource; an active claim held by another
    /// owner is refused rather than overwritten.
    pub fn claim(&self, claim: &Claim) -> Result<Snapshot, Error> {
        self.claim_at(claim, unix_now())
    }

    pub fn claim_at(&self, claim: &Claim, now: u64) -> Result<Snapshot, Error> {
        let fresh = self.request(claim, now)?;
        self.publisher.with_lock(|| {
            let mut catalog = self.publisher.read()?;
            if let Some(existing) = self.current(&catalog, &claim.resource) {
                if existing.owner == claim.owner
                    && existing.epoch == claim.epoch
                    && existing.active_at(now)
                {
                    // Retry after a crash is idempotent while the exact claim
                    // is still live; it neither advances the epoch nor writes.
                    return Ok(existing);
                }
                if existing.epoch >= claim.epoch {
                    return Err(stale(format!(
                        "placement {} epoch {} is not newer than {}",
                        claim.resource, claim.epoch, existing.epoch
                    )));
                }
                if existing.owner != claim.owner && existing.active_at(now) {
                    return Err(Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "placement {} is held by owner {} until {}",
                            claim.resource, existing.owner, existing.expires_at
                        ),
                    ));
                }
                catalog
                    .observations
                    .retain(|observation| observation.service_id != self.id(&claim.resource));
            }
            catalog.observations.push(fresh.clone());
            catalog.normalize();
            self.publisher.write(&catalog)?;
            Self::parse(&fresh).ok_or_else(|| invalid("placement observation is malformed"))
        })
    }

    /// Refresh the exact owner/epoch claim. A stale, expired, revoked, or
    /// foreign claim is refused.
    pub fn renew(&self, resource: &str, owner: &str, epoch: u64) -> Result<Snapshot, Error> {
        self.renew_at(resource, owner, epoch, unix_now(), None)
    }

    pub fn renew_at(
        &self,
        resource: &str,
        owner: &str,
        epoch: u64,
        now: u64,
        ttl_secs: Option<u64>,
    ) -> Result<Snapshot, Error> {
        self.publisher.with_lock(|| {
            let mut catalog = self.publisher.read()?;
            let existing = self
                .current(&catalog, resource)
                .ok_or_else(|| stale("placement does not exist"))?;
            if existing.owner != owner || existing.epoch != epoch || !existing.active_at(now) {
                return Err(stale("placement owner/epoch is stale or inactive"));
            }
            let ttl = ttl_secs
                .unwrap_or_else(|| existing.expires_at.saturating_sub(existing.observed_at));
            if ttl == 0 || ttl > MAX_TTL_SECS {
                return Err(invalid(format!("ttl must be 1..={MAX_TTL_SECS} seconds")));
            }
            let mut updated = None;
            for observation in &mut catalog.observations {
                if observation.service_id == self.id(resource) {
                    observation.observed_at = now;
                    observation.expires_at = now + ttl;
                    updated = Self::parse(observation);
                }
            }
            self.publisher.write(&catalog)?;
            updated.ok_or_else(|| invalid("placement observation is malformed"))
        })
    }

    /// Revoke by owner/epoch. The withdrawn observation retains the epoch so a
    /// stale worker cannot reclaim it; a later owner must use a higher epoch.
    pub fn revoke(&self, resource: &str, owner: &str, epoch: u64) -> Result<Snapshot, Error> {
        self.revoke_at(resource, owner, epoch, unix_now())
    }

    pub fn revoke_at(
        &self,
        resource: &str,
        owner: &str,
        epoch: u64,
        now: u64,
    ) -> Result<Snapshot, Error> {
        self.publisher.with_lock(|| {
            let mut catalog = self.publisher.read()?;
            let existing = self
                .current(&catalog, resource)
                .ok_or_else(|| stale("placement does not exist"))?;
            if existing.owner != owner || existing.epoch != epoch {
                return Err(stale("placement owner/epoch is stale"));
            }
            let mut updated = None;
            for observation in &mut catalog.observations {
                if observation.service_id == self.id(resource) {
                    observation.observed_at = now;
                    observation.expires_at = now;
                    observation
                        .value
                        .attributes
                        .insert("state".into(), WITHDRAWN.into());
                    updated = Self::parse(observation);
                }
            }
            self.publisher.write(&catalog)?;
            updated.ok_or_else(|| invalid("placement observation is malformed"))
        })
    }

    pub fn check(&self, resource: &str, owner: &str, epoch: u64) -> Result<Snapshot, Error> {
        self.check_at(resource, owner, epoch, unix_now())
    }

    pub fn check_at(
        &self,
        resource: &str,
        owner: &str,
        epoch: u64,
        now: u64,
    ) -> Result<Snapshot, Error> {
        let catalog = self.publisher.read()?;
        let existing = self
            .current(&catalog, resource)
            .ok_or_else(|| stale("placement does not exist"))?;
        if existing.owner != owner || existing.epoch != epoch || !existing.active_at(now) {
            return Err(stale("placement owner/epoch is stale or inactive"));
        }
        Ok(existing)
    }

    /// The side-effect sink: verify the exact owner/epoch while holding the
    /// authority lock, then run the operation before releasing it. The
    /// operation must not call back into this store.
    pub fn with_current_claim<T>(
        &self,
        resource: &str,
        owner: &str,
        epoch: u64,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.with_current_claim_at(resource, owner, epoch, unix_now(), operation)
    }

    pub fn with_current_claim_at<T>(
        &self,
        resource: &str,
        owner: &str,
        epoch: u64,
        now: u64,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.publisher.with_lock(|| {
            let catalog = self.publisher.read()?;
            let existing = self
                .current(&catalog, resource)
                .ok_or_else(|| stale("placement does not exist"))?;
            if existing.owner != owner || existing.epoch != epoch || !existing.active_at(now) {
                return Err(stale("placement owner/epoch is stale or inactive"));
            }
            operation()
        })
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(std::io::ErrorKind::InvalidInput, message.into())
}

fn stale(message: impl Into<String>) -> Error {
    Error::new(std::io::ErrorKind::PermissionDenied, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn claim(owner: &str, epoch: u64) -> Claim {
        Claim {
            resource: "worker/one".into(),
            owner: owner.into(),
            epoch,
            endpoint: "tcp://127.0.0.1:9443".into(),
            ttl_secs: 60,
        }
    }

    #[test]
    fn a_newer_epoch_fences_the_old_owner_and_the_sink_refuses_stale_work() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "node");
        let old = store.claim_at(&claim("avery@fpl.dev", 1), 100).unwrap();
        assert!(old.active_at(101));
        let new = store.claim_at(&claim("avery@fpl.dev", 2), 200).unwrap();
        assert_eq!(new.epoch, 2);
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 1, 201)
            .is_err());
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 2, 201)
            .is_ok());
        let touched = std::cell::Cell::new(false);
        let stale = store.with_current_claim_at("worker/one", "avery@fpl.dev", 1, 201, || {
            touched.set(true);
            Ok(())
        });
        assert!(stale.is_err());
        assert!(!touched.get());
        store
            .with_current_claim_at("worker/one", "avery@fpl.dev", 2, 201, || {
                touched.set(true);
                Ok(())
            })
            .unwrap();
        assert!(touched.get());
    }

    #[test]
    fn another_owner_cannot_overwrite_a_live_claim() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "node");
        store.claim_at(&claim("avery@fpl.dev", 1), 100).unwrap();
        let denied = store.claim_at(&claim("other@fpl.dev", 2), 101);
        assert_eq!(
            denied.unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn renewal_extends_only_the_exact_live_owner_and_epoch() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "node");
        store.claim_at(&claim("avery@fpl.dev", 1), 100).unwrap();
        let renewed = store
            .renew_at("worker/one", "avery@fpl.dev", 1, 150, Some(30))
            .unwrap();
        assert_eq!(renewed.expires_at, 180);
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 1, 170)
            .is_ok());
        assert!(store
            .renew_at("worker/one", "avery@fpl.dev", 2, 151, Some(30))
            .is_err());
        assert!(store
            .renew_at("worker/one", "other@fpl.dev", 1, 151, Some(30))
            .is_err());
    }

    #[test]
    fn a_crash_retry_of_the_same_live_claim_is_idempotent() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "node");
        let first = store.claim_at(&claim("avery@fpl.dev", 1), 100).unwrap();
        let retry = store.claim_at(&claim("avery@fpl.dev", 1), 101).unwrap();
        assert_eq!(first.epoch, retry.epoch);
        assert_eq!(first.observed_at, retry.observed_at);
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 1, 101)
            .is_ok());
    }

    #[test]
    fn expiry_and_revocation_fail_closed_and_a_newer_epoch_can_recover() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "node");
        store.claim_at(&claim("avery@fpl.dev", 1), 100).unwrap();
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 1, 161)
            .is_err());
        assert!(store.claim_at(&claim("avery@fpl.dev", 1), 162).is_err());
        let revoked = store
            .revoke_at("worker/one", "avery@fpl.dev", 1, 120)
            .unwrap();
        assert_eq!(revoked.state, WITHDRAWN);
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 1, 121)
            .is_err());
        let recovered = store.claim_at(&claim("other@fpl.dev", 2), 130).unwrap();
        assert_eq!(recovered.owner, "other@fpl.dev");
        assert_eq!(recovered.epoch, 2);
    }

    #[test]
    fn concurrent_claims_have_exactly_one_winner() {
        let home = tempfile::tempdir().unwrap();
        let path = Arc::new(home.path().to_path_buf());
        let mut handles = Vec::new();
        for i in 0..2 {
            let path = Arc::clone(&path);
            handles.push(thread::spawn(move || {
                let store = Store::new(path.as_ref(), "node");
                store
                    .claim_at(
                        &claim(if i == 0 { "a@fpl.dev" } else { "b@fpl.dev" }, 1),
                        100,
                    )
                    .is_ok()
            }));
        }
        let mut winners = 0;
        for handle in handles {
            if handle.join().unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);
        thread::sleep(Duration::from_millis(1));
        let store = Store::new(home.path(), "node");
        let current = store
            .check_at("worker/one", "a@fpl.dev", 1, 101)
            .or_else(|_| store.check_at("worker/one", "b@fpl.dev", 1, 101))
            .unwrap();
        assert!(current.active_at(101));
    }
}
