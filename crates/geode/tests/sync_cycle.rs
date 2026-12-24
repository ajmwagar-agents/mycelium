//! Throwaway-profile cycle: create on source -> plan -> seal -> import on
//! target -> receipt -> noop -> rotate -> re-fanout. No real credential is
//! involved; the secret is a test string and never leaves the process
//! except as envelope ciphertext.

use std::collections::BTreeMap;

use geode::{
    sync_plan, Backend, FileBackend, GeodeRef, HostSpec, NewCredential, PresenceReceipt,
    ProfileSpec, Purpose, RecipientKey, Registry, ReplicaProfile, Scope, SecretBytes, Store,
    SyncAction,
};

fn host(recipient_public: Option<String>) -> HostSpec {
    HostSpec {
        desktop: "fpl".into(),
        principal: "avery".into(),
        gateway_only: false,
        revoked: false,
        recipient_public,
    }
}

#[test]
fn throwaway_profile_fans_out_and_converges() {
    let dir = tempfile::tempdir().unwrap();
    let source = FileBackend::open(dir.path().join("source.db"), [9u8; 32]).unwrap();
    let target = FileBackend::open(dir.path().join("target.db"), [8u8; 32]).unwrap();
    let recipient = RecipientKey::generate();
    let reference = GeodeRef::parse("geode://test/throwaway/key").unwrap();
    let purpose = Purpose::parse("throwaway.test").unwrap();

    let mut hosts = BTreeMap::new();
    hosts.insert("pris".to_string(), host(None));
    hosts.insert("boat".to_string(), host(Some(recipient.public_hex())));
    let mut profiles = BTreeMap::new();
    profiles.insert(
        "throwaway".to_string(),
        ProfileSpec {
            reference: reference.as_reference(),
            purpose: purpose.as_str().into(),
            env: "THROWAWAY_KEY".into(),
            scope: Scope::Fpl,
            source_host: "pris".into(),
            targets: vec!["pris".into(), "boat".into()],
            aliases: vec![],
            generation: 1,
            rotated_at: None,
        },
    );
    let mut registry = Registry {
        schema_version: 1,
        owner_principal: "avery".into(),
        hosts,
        profiles,
    };
    registry.validate().unwrap();

    // Create the throwaway profile on the source only.
    let store = Store::new(FileBackend::open(dir.path().join("source.db"), [9u8; 32]).unwrap());
    store
        .insert(
            &reference,
            NewCredential::opaque(SecretBytes::from("throwaway-v1")).with_purpose(purpose.clone()),
        )
        .unwrap();
    let record = source.read(&reference).unwrap().unwrap();
    registry
        .observe_rotation("throwaway", record.meta.rotated_at)
        .unwrap();

    // Plan wants exactly one seal, for boat.
    let actions = sync_plan(&registry, &[]);
    assert_eq!(
        actions
            .iter()
            .filter(|a| matches!(a, SyncAction::Seal { host, .. } if host == "boat"))
            .count(),
        1
    );

    // Seal with only the target's public key; ciphertext carries no secret.
    let envelope = ReplicaProfile::seal_for_public(
        "throwaway:g1",
        &recipient.public_bytes(),
        vec![(reference.clone(), record)],
        1_000,
        2_000,
    )
    .unwrap();
    let wire = serde_json::to_string(&envelope).unwrap();
    assert!(!wire.contains("throwaway-v1"));

    // Target imports: re-encrypted under the target store key.
    for (reference, record) in envelope
        .open(&recipient, &Default::default(), 1_500)
        .unwrap()
    {
        target.write(&reference, record).unwrap();
    }
    let target_store = Store::new(target);
    assert!(target_store
        .lease(&reference, &purpose, std::time::Duration::from_secs(5))
        .is_ok());

    // Receipt at generation 1 converges the plan.
    let receipts = vec![PresenceReceipt {
        profile: "throwaway".into(),
        host: "boat".into(),
        generation: 1,
        present: true,
        at: 1_600,
    }];
    assert!(sync_plan(&registry, &receipts)
        .iter()
        .all(|a| matches!(a, SyncAction::Noop { .. })));

    // Rotation on the source bumps the generation and re-plans the seal.
    assert!(registry.observe_rotation("throwaway", u64::MAX - 1).unwrap());
    assert_eq!(registry.profiles["throwaway"].generation, 2);
    assert!(sync_plan(&registry, &receipts).iter().any(|a| matches!(
        a,
        SyncAction::Seal { host, generation: 2, .. } if host == "boat"
    )));
}
