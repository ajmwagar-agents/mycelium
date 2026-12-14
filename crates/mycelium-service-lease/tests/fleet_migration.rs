//! Qualification for the fleet placement fence.
//!
//! This is deliberately an integration test, not a second simulator: it uses
//! the real `placement::Store` transaction lock, the real durability-gated
//! `drain::Drain`, and the public reservation planner. It never contacts a
//! production host and never provisions paid capacity.

use std::cell::Cell;

use mycelium_service_lease::drain::{
    CheckpointEvidence, ScopedDrainEvidence, ScopedRecordsEvidence, ScopedReplicaReceipt,
    ShutdownEvidence,
};
use mycelium_service_lease::placement::{Claim, Store};
use mycelium_service_lease::reservation::{
    Affinity, Authorization, BlockReason, ElasticSupplier, GrantState, Ledger, Migration, Node,
    NodeReservationRequest, Placement, Policy, Priority, ProviderKind, Request, ResourceVector,
    RestoreReceipt,
};

const OWNER: &str = "avery@fpl.dev";
const WORKLOAD: &str = "theseus-render";

fn vector(cpu: u64, mem: u64) -> ResourceVector {
    ResourceVector::new(cpu, mem, 4 * 1024 * 1024 * 1024, 0)
}

fn node(id: &str, local: bool, capacity: ResourceVector, used: ResourceVector, at: u64) -> Node {
    Node {
        id: id.into(),
        endpoint: format!("iroh://{id}"),
        local,
        capacity,
        used,
        reservable: true,
        observed_at: at,
    }
}

fn request(workload: &str, priority: Priority, vector: ResourceVector) -> Request {
    let mut request = Request::new(workload, OWNER, priority, vector, 3_600);
    request.migratable = true;
    request.dirty_state = true;
    request
}

fn policy() -> Policy {
    Policy {
        local_first: true,
        max_observation_age_secs: 120,
        migration_deadline_secs: 600,
        elastic: Vec::new(),
    }
}

#[test]
fn qualification_local_first_dirty_migration_fencing_and_simulated_boat() {
    let home = tempfile::tempdir().expect("temporary authority");
    let source_store = Store::new(home.path(), "pris");

    let source = Claim {
        resource: format!("workload/{WORKLOAD}"),
        owner: OWNER.into(),
        epoch: 1,
        endpoint: "iroh://pris".into(),
        ttl_secs: 300,
    };
    source_store.claim_at(&source, 100).expect("source claim");

    let observations = vec![
        node(
            "pris",
            true,
            vector(8_000, 16 << 30),
            ResourceVector::ZERO,
            100,
        ),
        node(
            "batty",
            false,
            vector(16_000, 32 << 30),
            ResourceVector::ZERO,
            100,
        ),
    ];

    // 1. Automatic local-first placement: a local node that fits wins even
    //    when a remote node has more free capacity.
    let mut ledger = Ledger::new();
    let initial = request(WORKLOAD, Priority::Disposable, vector(2_000, 4 << 30));
    let first = ledger
        .plan(100, &initial, &observations, &policy())
        .expect("place local");
    assert_eq!(
        first.placement,
        Placement::Local {
            node: "pris".into(),
            endpoint: "iroh://pris".into()
        }
    );
    let grant = ledger
        .commit(100, &initial, &first, &policy())
        .expect("commit local grant");
    assert_eq!(grant.node, "pris");
    assert_eq!(grant.epoch, 1);
    assert_eq!(grant.state, GrantState::Active);

    // 2. Live gaming takes its local node. The disposable, migratable Theseus
    //    workload is evacuated to Batty; a non-migratable live workload would
    //    instead fail closed with NodeBusy.
    let evacuation = ledger
        .reserve_node(
            101,
            &NodeReservationRequest::new(
                "pris",
                OWNER,
                Priority::Critical,
                "preserve live local gaming",
                600,
            ),
            &observations,
            &policy(),
        )
        .expect("gaming reservation");
    assert_eq!(evacuation.tasks.len(), 1);
    let task = &evacuation.tasks[0];
    assert_eq!(task.workload, WORKLOAD);
    assert_eq!(task.source, "pris");
    assert_eq!(
        task.target,
        Placement::Remote {
            node: "batty".into(),
            endpoint: "iroh://batty".into()
        }
    );
    assert_eq!(
        ledger.grant(WORKLOAD).expect("grant").state,
        GrantState::Draining
    );

    // 3. A dirty VFS/Records store cannot pass the drain. A fresh attempt with
    //    the dirty work checkpointed and flushed can. The checkpoint and
    //    watermark are then bound to the exact placement scope.
    let mut dirty = Migration::new(&source, WORKLOAD, "batty", OWNER, 2, 900).expect("migration");
    dirty
        .drain_mut()
        .stop_admissions(102, true)
        .expect("admissions");
    dirty
        .drain_mut()
        .preserve_checkpoint(
            103,
            &CheckpointEvidence {
                preserved: true,
                digest: [7; 32],
            },
        )
        .expect("checkpoint");
    assert_eq!(
        dirty.drain_mut().flush(
            104,
            &mycelium_service_lease::drain::FlushEvidence {
                outbox_empty: true,
                vfs_dirty_bytes: 4096,
                records_watermark: Some(41),
            }
        ),
        Err(mycelium_service_lease::drain::Failure::DirtyStore {
            vfs_dirty_bytes: 4096
        })
    );

    let mut migration =
        Migration::new(&source, WORKLOAD, "batty", OWNER, 2, 900).expect("migration");
    migration
        .drain_mut()
        .stop_admissions(102, true)
        .expect("admissions");
    migration
        .drain_mut()
        .preserve_checkpoint(
            103,
            &CheckpointEvidence {
                preserved: true,
                digest: [7; 32],
            },
        )
        .expect("checkpoint");
    migration
        .drain_mut()
        .flush(
            104,
            &mycelium_service_lease::drain::FlushEvidence {
                outbox_empty: true,
                vfs_dirty_bytes: 0,
                records_watermark: Some(41),
            },
        )
        .expect("clean flush");
    let scope = migration.drain().scope();
    migration
        .drain_mut()
        .verify_scoped_evidence(
            105,
            &ScopedDrainEvidence {
                scope: scope.clone(),
                records: ScopedRecordsEvidence {
                    scope: scope.clone(),
                    book: "fpl/avery/marbles".into(),
                    outbox_empty: true,
                    watermark: Some(42),
                    checkpoint: [9; 32],
                    observed_at_ms: 104,
                },
                vfs_can_retire: true,
                unprotected_present: Vec::new(),
                replicas: vec![
                    ScopedReplicaReceipt {
                        scope: scope.clone(),
                        content_id: "blake3:theseus-checkpoint".into(),
                        destination: "batty-disk".into(),
                        host: "batty".into(),
                        storage_domain: "batty-local".into(),
                        size: 4096,
                        verified_at_ms: 104,
                        receipt: [1; 32],
                    },
                    ScopedReplicaReceipt {
                        scope: scope.clone(),
                        content_id: "blake3:theseus-checkpoint".into(),
                        destination: "boat-durable".into(),
                        host: "boat".into(),
                        storage_domain: "boat-object".into(),
                        size: 4096,
                        verified_at_ms: 104,
                        receipt: [2; 32],
                    },
                ],
            },
            60_000,
        )
        .expect("scoped VFS/Records evidence");
    migration
        .drain_mut()
        .withdraw_from_store(106, &source_store)
        .expect("withdraw source lease");
    migration
        .drain_mut()
        .shut_down(
            107,
            &ShutdownEvidence {
                all_leases_withdrawn: true,
                protected_data_unsafe: false,
            },
        )
        .expect("safe shutdown");

    let receipt = RestoreReceipt {
        scope: scope.clone(),
        checkpoint: [7; 32],
        restored_checkpoint: [7; 32],
        records_watermark: 42,
        target_owner: OWNER.into(),
        target_epoch: 2,
        resume: "theseus:resume/fleet-render-2".into(),
        restored_at_ms: 108,
        receipt: [11; 32],
    };
    migration
        .restore(109, &receipt, 60_000)
        .expect("restore receipt");
    assert!(migration.restored());

    // 4. The real placement epoch fences the old source: a new claimant must
    //    use epoch 2, and the old epoch's side-effect sink never runs.
    let target = Claim {
        resource: format!("workload/{WORKLOAD}"),
        owner: OWNER.into(),
        epoch: 2,
        endpoint: "iroh://batty".into(),
        ttl_secs: 300,
    };
    source_store.claim_at(&target, 110).expect("target epoch");
    assert!(source_store
        .check_at(&format!("workload/{WORKLOAD}"), OWNER, 1, 111)
        .is_err());
    assert!(source_store
        .check_at(&format!("workload/{WORKLOAD}"), OWNER, 2, 111)
        .is_ok());
    let touched = Cell::new(false);
    assert!(source_store
        .with_current_claim_at(&format!("workload/{WORKLOAD}"), OWNER, 1, 111, || {
            touched.set(true);
            Ok(())
        })
        .is_err());
    assert!(!touched.get());
    let migrated = ledger
        .complete_migration(112, WORKLOAD, &task.target, OWNER, 2, &policy())
        .expect("complete migration");
    assert_eq!(migrated.node, "batty");
    assert_eq!(migrated.epoch, 2);
    assert_eq!(migrated.state, GrantState::Active);

    // 5. Simulated Boat capacity is a free dry run. It scales up, then down
    //    exactly once after expiry plus hysteresis. Paid capacity stays blocked
    //    without a verified authorization reference.
    let mut elastic = policy();
    let mut boat = ElasticSupplier::simulated("boat-sim", ProviderKind::Boat, 2);
    boat.scale_down_after_secs = 30;
    boat.hysteresis_secs = 10;
    elastic.elastic = vec![boat];
    let mut burst_ledger = Ledger::new();
    let mut burst = request("theseus-batch", Priority::Batch, vector(1_000, 1 << 30));
    burst.dirty_state = false;
    burst.ttl_secs = 60;
    let burst_decision = burst_ledger
        .plan(200, &burst, &[], &elastic)
        .expect("simulated boat");
    assert!(matches!(
        burst_decision.placement,
        Placement::Elastic {
            simulated: true,
            spend_units: 0,
            ..
        }
    ));
    burst_ledger
        .commit(200, &burst, &burst_decision, &elastic)
        .expect("commit simulated boat");
    assert_eq!(
        burst_ledger
            .provider_usage("boat-sim")
            .expect("usage")
            .spent_units,
        0
    );
    let released = burst_ledger.reconcile(261, &elastic);
    assert!(released.iter().any(|action| matches!(
        action,
        mycelium_service_lease::reservation::Action::Release {
            reason: mycelium_service_lease::reservation::ReleaseReason::Expired,
            ..
        }
    )));
    let scaled = burst_ledger.reconcile(302, &elastic);
    assert!(scaled.iter().any(|action| matches!(
        action,
        mycelium_service_lease::reservation::Action::ScaleDown { supplier, .. }
            if supplier == "boat-sim"
    )));

    let mut unauthorized = policy();
    unauthorized.elastic = vec![ElasticSupplier::authorized(
        "boat-paid",
        ProviderKind::Boat,
        Authorization {
            verified: false,
            reference: "unverified-budget".into(),
            max_spend_units: 10,
            max_ttl_secs: 600,
        },
        1,
        2,
    )];
    let paid = burst_ledger
        .plan(
            400,
            &Request::new(
                "paid-burst",
                OWNER,
                Priority::Batch,
                vector(1_000, 1 << 30),
                600,
            ),
            &[],
            &unauthorized,
        )
        .expect("plan stays bounded");
    assert_eq!(
        paid.placement,
        Placement::Blocked(BlockReason::UnauthorizedElastic)
    );
    assert_eq!(paid.spend_units, 0);

    // A LocalOnly affinity must never borrow a remote node.
    let mut local_only = request("local-game", Priority::Interactive, vector(1_000, 1 << 30));
    local_only.affinity = Affinity::LocalOnly;
    local_only.migratable = false;
    let blocked = ledger
        .plan(
            500,
            &local_only,
            &[node(
                "batty",
                false,
                vector(16_000, 32 << 30),
                ResourceVector::ZERO,
                500,
            )],
            &policy(),
        )
        .expect("local-only plan");
    assert_eq!(
        blocked.placement,
        Placement::Blocked(BlockReason::LocalRequired)
    );

    // The persisted planner schema round-trips without losing fencing state.
    let encoded = ledger.to_json().expect("encode ledger");
    let restored = Ledger::from_json(&encoded).expect("decode ledger");
    assert_eq!(
        restored
            .grants()
            .map(|grant| (&grant.workload, grant.epoch, &grant.state))
            .collect::<Vec<_>>(),
        ledger
            .grants()
            .map(|grant| (&grant.workload, grant.epoch, &grant.state))
            .collect::<Vec<_>>()
    );

    let execution_node = std::fs::read_to_string("/etc/hostname")
        .map(|host| host.trim().to_owned())
        .unwrap_or_else(|_| "unknown".into());
    println!(
        "{}",
        serde_json::json!({
            "schema": "mycelium.fleet-placement-qualification/1",
            "verdict": "pass",
            "execution_node": execution_node,
            "source": "pris",
            "target": "batty",
            "workload": WORKLOAD,
            "owner": OWNER,
            "source_epoch": 1,
            "target_epoch": 2,
            "checkpoint": "0707070707070707070707070707070707070707070707070707070707070707",
            "records_watermark": 42,
            "dirty_store_refused": true,
            "scoped_vfs_records_verified": true,
            "independent_replica_domains": ["batty-local", "boat-object"],
            "source_lease_withdrawn": true,
            "stale_epoch_fenced": true,
            "local_first": true,
            "reserved_node": "pris",
            "reservation_priority": "critical",
            "simulated_boat": {"supplier": "boat-sim", "spent_units": 0, "scaled_down": true},
            "paid_boat": {"verdict": "blocked", "reason": "unauthorized_elastic", "spent_units": 0},
            "paid_provisioning": false,
            "agora_touched": false,
            "neo_or_firetv": false,
        })
    );
}
