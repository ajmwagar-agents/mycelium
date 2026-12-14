//! Durability-gated drain and emergency-loss state machine.
//!
//! This is a local, single-host contract on top of the existing placement
//! claim. It does not create a second scheduler, does not move workloads, and
//! does not claim that another host has taken over. A caller supplies evidence
//! from the existing Records/VFS owners; every gate is fail-closed and a phase
//! can only move forward after the preceding evidence has been verified.
//!
//! Emergency incidents carry the exact payload a caller must persist through
//! the existing Pulse or Unibus path. This module does not write to either
//! service itself, and a rejoin fence is never cleared without reconciliation.

use std::collections::BTreeSet;

use crate::placement::{Claim, Store};

pub type Digest = [u8; 32];

/// Two independent acknowledgements are the minimum before service leases may
/// be withdrawn. One replica is not independent policy verification.
pub const MIN_INDEPENDENT_REPLICAS: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Open,
    AdmissionsStopped,
    Checkpointed,
    Flushed,
    Verified,
    LeasesWithdrawn,
    Shutdown,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    AdmissionsUnavailable,
    CheckpointUnavailable,
    DirtyStore { vfs_dirty_bytes: u64 },
    OutboxNotEmpty,
    WatermarkUnavailable,
    ReplicaUnavailable,
    IndependentReplicaMissing,
    WatermarkBehind { local: u64, acknowledged: u64 },
    ForeignScope,
    StaleEvidence,
    MissingEvidence,
    RecordsMismatch,
    LeaseWithdrawUnavailable,
    UnsafeShutdown,
    Timeout,
    OutOfOrder { expected: Phase, actual: Phase },
    AlreadyFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointEvidence {
    pub preserved: bool,
    pub digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushEvidence {
    pub outbox_empty: bool,
    pub vfs_dirty_bytes: u64,
    pub records_watermark: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaAck {
    pub replica: String,
    pub independent: bool,
    pub acknowledged_watermark: u64,
    pub receipt: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseEvidence {
    pub resource: String,
    pub owner: String,
    pub epoch: u64,
    pub withdrawn: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawalEvidence {
    pub leases: Vec<LeaseEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownEvidence {
    pub all_leases_withdrawn: bool,
    pub protected_data_unsafe: bool,
}

/// One VFS replica receipt, scoped to the drain claim. The fields mirror the
/// VFS owner's `ReplicaReceipt` (content, destination, host, storage domain,
/// size, verification time) plus the drain scope and a receipt digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedReplicaReceipt {
    pub scope: String,
    pub content_id: String,
    pub destination: String,
    pub host: String,
    pub storage_domain: String,
    pub size: u64,
    pub verified_at_ms: u64,
    pub receipt: Digest,
}

/// Records evidence for the same scope. The checkpoint is the Records owner's
/// checkpoint digest, not a VFS snapshot digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedRecordsEvidence {
    pub scope: String,
    pub book: String,
    pub outbox_empty: bool,
    pub watermark: Option<u64>,
    pub checkpoint: Digest,
    pub observed_at_ms: u64,
}

/// Combined evidence for a drain. VFS retirement readiness must be true and
/// no present content may lack an independent verified receipt. At least two
/// independent replica domains are required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedDrainEvidence {
    pub scope: String,
    pub records: ScopedRecordsEvidence,
    pub vfs_can_retire: bool,
    pub unprotected_present: Vec<String>,
    pub replicas: Vec<ScopedReplicaReceipt>,
}

/// A planned drain for one placement claim. The identity is copied from the
/// placement contract so a drain cannot accidentally target a newer epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drain {
    resource: String,
    owner: String,
    epoch: u64,
    deadline: u64,
    phase: Phase,
    failure: Option<Failure>,
    checkpoint: Option<Digest>,
    records_watermark: Option<u64>,
}

impl Drain {
    pub fn new(claim: &Claim, deadline: u64) -> Self {
        Self {
            resource: claim.resource.clone(),
            owner: claim.owner.clone(),
            epoch: claim.epoch,
            deadline,
            phase: Phase::Open,
            failure: None,
            checkpoint: None,
            records_watermark: None,
        }
    }

    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    pub fn failure(&self) -> Option<&Failure> {
        self.failure.as_ref()
    }

    pub fn resource(&self) -> &str {
        &self.resource
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The checkpoint digest preserved at gate 2, once it exists.
    pub fn checkpoint_digest(&self) -> Option<Digest> {
        self.checkpoint
    }

    /// The Records watermark flushed at gate 3, once it exists.
    pub fn records_watermark(&self) -> Option<u64> {
        self.records_watermark
    }

    /// The scope string a VFS/Records evidence producer must bind to.
    pub fn scope(&self) -> String {
        format!("placement/{}/{}/{}", self.resource, self.owner, self.epoch)
    }

    fn fail(&mut self, failure: Failure) -> Failure {
        self.phase = Phase::Failed;
        self.failure = Some(failure.clone());
        failure
    }

    fn guard(&mut self, now: u64, expected: Phase) -> Result<(), Failure> {
        if self.phase == Phase::Failed {
            return Err(self.failure.clone().unwrap_or(Failure::AlreadyFailed));
        }
        if now > self.deadline {
            return Err(self.fail(Failure::Timeout));
        }
        if self.phase != expected {
            return Err(self.fail(Failure::OutOfOrder {
                expected,
                actual: self.phase.clone(),
            }));
        }
        Ok(())
    }

    /// Gate 1: no new admissions. A closed=false report is an unavailable
    /// admission gate, not a warning.
    pub fn stop_admissions(&mut self, now: u64, closed: bool) -> Result<(), Failure> {
        self.guard(now, Phase::Open)?;
        if !closed {
            return Err(self.fail(Failure::AdmissionsUnavailable));
        }
        self.phase = Phase::AdmissionsStopped;
        Ok(())
    }

    /// Gate 2: preserve the checkpoint before flushing. A zero digest is not a
    /// checkpoint receipt and is refused.
    pub fn preserve_checkpoint(
        &mut self,
        now: u64,
        evidence: &CheckpointEvidence,
    ) -> Result<(), Failure> {
        self.guard(now, Phase::AdmissionsStopped)?;
        if !evidence.preserved || evidence.digest == [0; 32] {
            return Err(self.fail(Failure::CheckpointUnavailable));
        }
        self.checkpoint = Some(evidence.digest);
        self.phase = Phase::Checkpointed;
        Ok(())
    }

    /// Gate 3: flush Records outbox and every dirty VFS byte. Dirty storage or
    /// an absent watermark blocks; there is no "mostly flushed" transition.
    pub fn flush(&mut self, now: u64, evidence: &FlushEvidence) -> Result<(), Failure> {
        self.guard(now, Phase::Checkpointed)?;
        if !evidence.outbox_empty {
            return Err(self.fail(Failure::OutboxNotEmpty));
        }
        if evidence.vfs_dirty_bytes != 0 {
            return Err(self.fail(Failure::DirtyStore {
                vfs_dirty_bytes: evidence.vfs_dirty_bytes,
            }));
        }
        let Some(watermark) = evidence.records_watermark else {
            return Err(self.fail(Failure::WatermarkUnavailable));
        };
        self.records_watermark = Some(watermark);
        self.phase = Phase::Flushed;
        Ok(())
    }

    /// Gate 4 variant for owner-produced VFS/Records evidence. It binds the
    /// VFS retirement readiness and scoped replica receipts to the Records
    /// checkpoint/watermark, rather than accepting caller-invented watermark
    /// fields. Freshness, scope, independent storage domains, unique receipt
    /// digests and absence of unprotected present content are all mandatory.
    pub fn verify_scoped_evidence(
        &mut self,
        now: u64,
        evidence: &ScopedDrainEvidence,
        max_age_ms: u64,
    ) -> Result<(), Failure> {
        self.guard(now, Phase::Flushed)?;
        let expected = self.scope();
        if evidence.scope != expected
            || evidence.records.scope != expected
            || evidence.records.book.is_empty()
        {
            return Err(self.fail(Failure::ForeignScope));
        }
        let Some(local) = self.records_watermark else {
            return Err(self.fail(Failure::WatermarkUnavailable));
        };
        let Some(records_watermark) = evidence.records.watermark else {
            return Err(self.fail(Failure::WatermarkUnavailable));
        };
        if records_watermark < local {
            return Err(self.fail(Failure::WatermarkBehind {
                local,
                acknowledged: records_watermark,
            }));
        }
        if !evidence.records.outbox_empty
            || evidence.records.checkpoint == [0; 32]
            || evidence.records.observed_at_ms > now
            || now.saturating_sub(evidence.records.observed_at_ms) > max_age_ms
        {
            return Err(self.fail(if !evidence.records.outbox_empty {
                Failure::OutboxNotEmpty
            } else if evidence.records.checkpoint == [0; 32] {
                Failure::WatermarkUnavailable
            } else {
                Failure::StaleEvidence
            }));
        }
        if !evidence.vfs_can_retire || !evidence.unprotected_present.is_empty() {
            return Err(self.fail(Failure::MissingEvidence));
        }
        let mut domains = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        for replica in &evidence.replicas {
            if replica.scope != expected
                || replica.content_id.is_empty()
                || replica.destination.is_empty()
                || replica.host.is_empty()
                || replica.storage_domain.is_empty()
                || replica.size == 0
                || replica.receipt == [0; 32]
            {
                return Err(self.fail(Failure::MissingEvidence));
            }
            if replica.verified_at_ms > now
                || now.saturating_sub(replica.verified_at_ms) > max_age_ms
            {
                return Err(self.fail(Failure::StaleEvidence));
            }
            if !receipts.insert(replica.receipt) {
                return Err(self.fail(Failure::ReplicaUnavailable));
            }
            domains.insert(replica.storage_domain.clone());
        }
        if domains.len() < MIN_INDEPENDENT_REPLICAS {
            return Err(self.fail(Failure::IndependentReplicaMissing));
        }
        self.phase = Phase::Verified;
        Ok(())
    }

    /// Gate 4: require at least two independent replicas to acknowledge a
    /// receipt at or beyond the flushed Records watermark. Replica names and
    /// receipts must be distinct; duplicates are not independent evidence.
    pub fn verify_replicas(&mut self, now: u64, acks: &[ReplicaAck]) -> Result<(), Failure> {
        self.guard(now, Phase::Flushed)?;
        let Some(local) = self.records_watermark else {
            return Err(self.fail(Failure::WatermarkUnavailable));
        };
        let mut names = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        let mut independent = 0usize;
        for ack in acks {
            if ack.replica.is_empty() || ack.receipt == [0; 32] {
                return Err(self.fail(Failure::ReplicaUnavailable));
            }
            if !names.insert(ack.replica.clone()) || !receipts.insert(ack.receipt) {
                return Err(self.fail(Failure::ReplicaUnavailable));
            }
            if !ack.independent {
                continue;
            }
            independent += 1;
            if ack.acknowledged_watermark < local {
                return Err(self.fail(Failure::WatermarkBehind {
                    local,
                    acknowledged: ack.acknowledged_watermark,
                }));
            }
        }
        if independent < MIN_INDEPENDENT_REPLICAS {
            return Err(self.fail(Failure::IndependentReplicaMissing));
        }
        self.phase = Phase::Verified;
        Ok(())
    }

    /// Gate 5: withdraw only the exact placement leases. A missing, foreign,
    /// or still-active lease blocks the transition.
    pub fn withdraw_leases(
        &mut self,
        now: u64,
        evidence: &WithdrawalEvidence,
    ) -> Result<(), Failure> {
        self.guard(now, Phase::Verified)?;
        for lease in &evidence.leases {
            if lease.resource != self.resource
                || lease.owner != self.owner
                || lease.epoch != self.epoch
                || !lease.withdrawn
            {
                return Err(self.fail(Failure::LeaseWithdrawUnavailable));
            }
        }
        self.phase = Phase::LeasesWithdrawn;
        Ok(())
    }

    /// Gate 5 against the actual local placement authority. This is still a
    /// single-host operation; it does not imply that a remote host has taken
    /// over. The exact owner/epoch must still be current when the transaction
    /// lock is held, so a newer claimant fenced by placement cannot be revoked
    /// by this drain.
    pub fn withdraw_from_store(&mut self, now: u64, store: &Store) -> Result<(), Failure> {
        self.guard(now, Phase::Verified)?;
        match store.revoke_at(&self.resource, &self.owner, self.epoch, now) {
            Ok(_) => {
                self.phase = Phase::LeasesWithdrawn;
                Ok(())
            }
            Err(_) => Err(self.fail(Failure::LeaseWithdrawUnavailable)),
        }
    }

    /// Gate 6: voluntary shutdown is safe only after every lease is withdrawn
    /// and no unique protected data remains unsafe.
    pub fn shut_down(&mut self, now: u64, evidence: &ShutdownEvidence) -> Result<(), Failure> {
        self.guard(now, Phase::LeasesWithdrawn)?;
        if !evidence.all_leases_withdrawn || evidence.protected_data_unsafe {
            return Err(self.fail(Failure::UnsafeShutdown));
        }
        self.phase = Phase::Shutdown;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncidentChannel {
    Pulse,
    Unibus,
}

/// Payload the caller must persist through the existing incident path. The
/// channel is explicit so an operator can see which durable system owns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub channel: IncidentChannel,
    pub resource: String,
    pub owner: String,
    pub epoch: u64,
    pub recorded_at: u64,
    pub last_checkpoint: Digest,
    pub last_records_watermark: u64,
    pub protected_cids: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceAvailability {
    Available,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryObservation {
    pub source: SourceAvailability,
    pub restored_checkpoint: bool,
    pub missing_cids: BTreeSet<String>,
    pub unacked_ranges: Vec<String>,
    pub reconciled_watermark: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmergencyState {
    Recorded,
    AwaitingSource,
    Reconciled,
    Escalated,
}

/// Abrupt loss is never silently green. The node stays fenced for rejoin until
/// deterministic recovery compares the last-known inventory and finds no
/// missing CID or unacknowledged Records range. Missing data is escalated to
/// the existing Theseus agent path; unavailable storage is not called loss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Emergency {
    pub incident: IncidentRecord,
    pub state: EmergencyState,
    pub escalation: Option<String>,
    fenced_rejoin: bool,
}

impl Emergency {
    pub fn record(incident: IncidentRecord) -> Self {
        Self {
            incident,
            state: EmergencyState::Recorded,
            escalation: None,
            fenced_rejoin: true,
        }
    }

    pub fn rejoin_allowed(&self) -> bool {
        self.state == EmergencyState::Reconciled && !self.fenced_rejoin
    }

    pub fn recover(&mut self, observed: &RecoveryObservation) {
        if observed.source == SourceAvailability::Unavailable {
            self.state = EmergencyState::AwaitingSource;
            self.fenced_rejoin = true;
            return;
        }
        if !observed.restored_checkpoint
            || !observed.missing_cids.is_empty()
            || !observed.unacked_ranges.is_empty()
            || observed.reconciled_watermark < self.incident.last_records_watermark
        {
            self.state = EmergencyState::Escalated;
            self.fenced_rejoin = true;
            self.escalation = Some("theseus-agent: reconcile missing CIDs/op ranges".into());
            return;
        }
        self.state = EmergencyState::Reconciled;
        self.fenced_rejoin = false;
        self.escalation = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(epoch: u64) -> Claim {
        Claim {
            resource: "worker/one".into(),
            owner: "avery@fpl.dev".into(),
            epoch,
            endpoint: "tcp://127.0.0.1:9443".into(),
            ttl_secs: 60,
        }
    }

    fn checkpoint() -> CheckpointEvidence {
        CheckpointEvidence {
            preserved: true,
            digest: [7; 32],
        }
    }

    fn flush() -> FlushEvidence {
        FlushEvidence {
            outbox_empty: true,
            vfs_dirty_bytes: 0,
            records_watermark: Some(41),
        }
    }

    fn ack(name: &str, independent: bool, watermark: u64) -> ReplicaAck {
        let mut receipt = [name.len() as u8; 32];
        receipt[0] = *name.as_bytes().last().unwrap();
        ReplicaAck {
            replica: name.into(),
            independent,
            acknowledged_watermark: watermark,
            receipt,
        }
    }

    fn to_verified(drain: &mut Drain) {
        drain.stop_admissions(10, true).unwrap();
        drain.preserve_checkpoint(11, &checkpoint()).unwrap();
        drain.flush(12, &flush()).unwrap();
        drain
            .verify_replicas(
                13,
                &[ack("replica-a", true, 41), ack("replica-b", true, 42)],
            )
            .unwrap();
    }

    #[test]
    fn happy_path_withdraws_only_after_independent_watermarks() {
        let mut drain = Drain::new(&claim(1), 100);
        to_verified(&mut drain);
        assert_eq!(drain.phase(), &Phase::Verified);
        drain
            .withdraw_leases(
                14,
                &WithdrawalEvidence {
                    leases: vec![LeaseEvidence {
                        resource: "worker/one".into(),
                        owner: "avery@fpl.dev".into(),
                        epoch: 1,
                        withdrawn: true,
                    }],
                },
            )
            .unwrap();
        drain
            .shut_down(
                15,
                &ShutdownEvidence {
                    all_leases_withdrawn: true,
                    protected_data_unsafe: false,
                },
            )
            .unwrap();
        assert_eq!(drain.phase(), &Phase::Shutdown);
    }

    #[test]
    fn dirty_store_fails_closed_and_never_withdraws() {
        let mut drain = Drain::new(&claim(1), 100);
        drain.stop_admissions(10, true).unwrap();
        drain.preserve_checkpoint(11, &checkpoint()).unwrap();
        let mut dirty = flush();
        dirty.vfs_dirty_bytes = 1;
        assert_eq!(
            drain.flush(12, &dirty),
            Err(Failure::DirtyStore { vfs_dirty_bytes: 1 })
        );
        assert_eq!(drain.phase(), &Phase::Failed);
        assert!(drain
            .withdraw_leases(
                13,
                &WithdrawalEvidence {
                    leases: vec![LeaseEvidence {
                        resource: "worker/one".into(),
                        owner: "avery@fpl.dev".into(),
                        epoch: 1,
                        withdrawn: true,
                    }],
                },
            )
            .is_err());
    }

    #[test]
    fn one_replica_or_short_watermark_cannot_verify() {
        let mut drain = Drain::new(&claim(1), 100);
        drain.stop_admissions(10, true).unwrap();
        drain.preserve_checkpoint(11, &checkpoint()).unwrap();
        drain.flush(12, &flush()).unwrap();
        assert_eq!(
            drain.verify_replicas(13, &[ack("replica-a", true, 41)]),
            Err(Failure::IndependentReplicaMissing)
        );
        assert_eq!(drain.phase(), &Phase::Failed);
    }

    #[test]
    fn duplicate_replica_identity_is_not_independence() {
        let mut drain = Drain::new(&claim(1), 100);
        drain.stop_admissions(10, true).unwrap();
        drain.preserve_checkpoint(11, &checkpoint()).unwrap();
        drain.flush(12, &flush()).unwrap();
        assert_eq!(
            drain.verify_replicas(
                13,
                &[ack("replica-a", true, 41), ack("replica-a", true, 41)]
            ),
            Err(Failure::ReplicaUnavailable)
        );
    }

    #[test]
    fn withdraw_from_store_revokes_the_exact_epoch_after_verification() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "node");
        let claim = claim(1);
        store.claim_at(&claim, 10).unwrap();
        let mut drain = Drain::new(&claim, 100);
        to_verified(&mut drain);
        drain.withdraw_from_store(14, &store).unwrap();
        assert_eq!(drain.phase(), &Phase::LeasesWithdrawn);
        assert!(store
            .check_at("worker/one", "avery@fpl.dev", 1, 15)
            .is_err());
    }

    fn scoped(scope: &str, domain: &str, receipt: u8, verified_at_ms: u64) -> ScopedDrainEvidence {
        ScopedDrainEvidence {
            scope: scope.into(),
            records: ScopedRecordsEvidence {
                scope: scope.into(),
                book: "fpl/avery/marbles".into(),
                outbox_empty: true,
                watermark: Some(41),
                checkpoint: [9; 32],
                observed_at_ms: verified_at_ms,
            },
            vfs_can_retire: true,
            unprotected_present: Vec::new(),
            replicas: vec![
                ScopedReplicaReceipt {
                    scope: scope.into(),
                    content_id: "blake3:one".into(),
                    destination: format!("{domain}-disk"),
                    host: format!("{domain}-host"),
                    storage_domain: domain.into(),
                    size: 10,
                    verified_at_ms,
                    receipt: [receipt; 32],
                },
                ScopedReplicaReceipt {
                    scope: scope.into(),
                    content_id: "blake3:one".into(),
                    destination: format!("{domain}-disk2"),
                    host: format!("{domain}-host2"),
                    storage_domain: domain.into(),
                    size: 10,
                    verified_at_ms,
                    receipt: [receipt.wrapping_add(1); 32],
                },
            ],
        }
    }

    fn to_flushed() -> Drain {
        let mut drain = Drain::new(&claim(1), 100);
        drain.stop_admissions(10, true).unwrap();
        drain.preserve_checkpoint(11, &checkpoint()).unwrap();
        drain.flush(12, &flush()).unwrap();
        drain
    }

    #[test]
    fn scoped_vfs_and_records_evidence_binds_and_verifies() {
        let mut drain = to_flushed();
        let scope = drain.scope();
        let mut evidence = scoped(&scope, "disk-a", 20, 13);
        evidence.replicas[1].storage_domain = "disk-b".into();
        evidence.replicas[1].host = "disk-b-host".into();
        drain.verify_scoped_evidence(14, &evidence, 60).unwrap();
        assert_eq!(drain.phase(), &Phase::Verified);
    }

    #[test]
    fn scoped_missing_foreign_or_stale_receipts_fail_closed() {
        let mut missing = to_flushed();
        let scope = missing.scope();
        let mut evidence = scoped(&scope, "disk-a", 20, 13);
        evidence.replicas.pop();
        assert_eq!(
            missing.verify_scoped_evidence(14, &evidence, 60),
            Err(Failure::IndependentReplicaMissing)
        );

        let mut foreign = to_flushed();
        let mut evidence = scoped("placement/other", "disk-a", 20, 13);
        evidence.replicas[1].storage_domain = "disk-b".into();
        assert_eq!(
            foreign.verify_scoped_evidence(14, &evidence, 60),
            Err(Failure::ForeignScope)
        );

        let mut stale = to_flushed();
        let mut evidence = scoped(&stale.scope(), "disk-a", 20, 1);
        evidence.replicas[1].storage_domain = "disk-b".into();
        assert_eq!(
            stale.verify_scoped_evidence(14, &evidence, 5),
            Err(Failure::StaleEvidence)
        );
    }

    #[test]
    fn timeout_fails_closed_even_after_verified_durability() {
        let mut drain = Drain::new(&claim(1), 13);
        to_verified(&mut drain);
        assert_eq!(
            drain.withdraw_leases(
                14,
                &WithdrawalEvidence {
                    leases: vec![LeaseEvidence {
                        resource: "worker/one".into(),
                        owner: "avery@fpl.dev".into(),
                        epoch: 1,
                        withdrawn: true,
                    }],
                },
            ),
            Err(Failure::Timeout)
        );
        assert_eq!(drain.phase(), &Phase::Failed);
    }

    #[test]
    fn foreign_epoch_lease_cannot_be_withdrawn_as_ours() {
        let mut drain = Drain::new(&claim(1), 100);
        to_verified(&mut drain);
        assert_eq!(
            drain.withdraw_leases(
                14,
                &WithdrawalEvidence {
                    leases: vec![LeaseEvidence {
                        resource: "worker/one".into(),
                        owner: "avery@fpl.dev".into(),
                        epoch: 2,
                        withdrawn: true,
                    }],
                },
            ),
            Err(Failure::LeaseWithdrawUnavailable)
        );
    }

    fn incident() -> IncidentRecord {
        IncidentRecord {
            incident_id: "inc-1".into(),
            channel: IncidentChannel::Unibus,
            resource: "worker/one".into(),
            owner: "avery@fpl.dev".into(),
            epoch: 1,
            recorded_at: 20,
            last_checkpoint: [7; 32],
            last_records_watermark: 41,
            protected_cids: BTreeSet::from(["cid:one".into()]),
        }
    }

    #[test]
    fn abrupt_loss_fences_rejoin_until_deterministic_reconciliation() {
        let mut emergency = Emergency::record(incident());
        assert!(!emergency.rejoin_allowed());
        emergency.recover(&RecoveryObservation {
            source: SourceAvailability::Available,
            restored_checkpoint: true,
            missing_cids: BTreeSet::new(),
            unacked_ranges: Vec::new(),
            reconciled_watermark: 41,
        });
        assert_eq!(emergency.state, EmergencyState::Reconciled);
        assert!(emergency.rejoin_allowed());
    }

    #[test]
    fn unavailable_source_is_not_called_loss_and_stays_fenced() {
        let mut emergency = Emergency::record(incident());
        emergency.recover(&RecoveryObservation {
            source: SourceAvailability::Unavailable,
            restored_checkpoint: false,
            missing_cids: BTreeSet::new(),
            unacked_ranges: Vec::new(),
            reconciled_watermark: 0,
        });
        assert_eq!(emergency.state, EmergencyState::AwaitingSource);
        assert!(!emergency.rejoin_allowed());
        assert!(emergency.escalation.is_none());
    }

    #[test]
    fn missing_cids_escalate_to_agent_and_keep_rejoin_fenced() {
        let mut emergency = Emergency::record(incident());
        emergency.recover(&RecoveryObservation {
            source: SourceAvailability::Available,
            restored_checkpoint: true,
            missing_cids: BTreeSet::from(["cid:missing".into()]),
            unacked_ranges: Vec::new(),
            reconciled_watermark: 41,
        });
        assert_eq!(emergency.state, EmergencyState::Escalated);
        assert_eq!(
            emergency.escalation.as_deref(),
            Some("theseus-agent: reconcile missing CIDs/op ranges")
        );
        assert!(!emergency.rejoin_allowed());
    }
}
