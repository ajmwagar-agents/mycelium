//! Desired-state Geode profile sync: registry, generations, and the plan.
//!
//! This module is pure policy. It never sees a secret interior: the registry
//! names profiles, references, purposes, scopes, source/target hosts and a
//! monotonic generation; presence receipts name only profile, host,
//! generation and time. The host binary (`geode-sync`) does the IO and
//! cryptography: it seals a [`crate::ReplicaProfile`] envelope per planned
//! target on the source host, the ciphertext travels over VFS/Records, and
//! the target imports it into its own store (re-encrypted under the target
//! store key) and emits a receipt. Re-running the plan against fresh
//! receipts is a no-op, which is what makes the loop idempotent.
//!
//! Scope is the security boundary, enforced here rather than by convention:
//! a `personal` profile may only land on a personal-desktop host of the
//! registry owner, an `fpl` profile only on an fpl-desktop host, and a host
//! owned by another principal (Titan/JM) or a gateway-only host with no
//! store (Neo, the Muse sandbox) is always blocked, never silently skipped.
//!
//! Language-policy note: this is the policy core. It is deliberately free of
//! IO so it can move to Soil on Loam unchanged; the Rust host keeps crypto,
//! store access and process supervision.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{GeodeError, GeodeRef, Purpose};

pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

fn sync_error(message: impl Into<String>) -> GeodeError {
    GeodeError::Replica(format!("sync: {}", message.into()))
}

/// Canonical profile name. Name drift is real in the fleet
/// (`commandcode-goat` the profile vs `command-code-goat` the Bifrost
/// backend and reference); the registry keys on one canonical spelling and
/// every other spelling is an alias that must resolve to it.
pub fn canonical_profile_name(name: &str) -> String {
    let normalized = name.trim().to_ascii_lowercase().replace('_', "-");
    match normalized.as_str() {
        "commandcode-goat" | "command-code" | "goat" => "command-code-goat".to_string(),
        _ => normalized,
    }
}

/// Which desktop a profile may land on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Owner's personal desktop only. Never FPL/shared surfaces.
    Personal,
    /// FPL desktop only.
    Fpl,
    /// Either desktop of the same principal.
    Shared,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSpec {
    /// Desktop this host belongs to: `personal`, `fpl`, or another label
    /// (any other label receives nothing).
    pub desktop: String,
    /// Owning principal. Anything other than the registry owner is blocked.
    pub principal: String,
    /// Gateway-client hosts hold no store and lease via a home broker;
    /// they can never be a sync target.
    #[serde(default)]
    pub gateway_only: bool,
    #[serde(default)]
    pub revoked: bool,
    /// X25519 recipient public key, 32-byte hex. Public material; the
    /// secret half never leaves the host. `None` until the host enrolls.
    #[serde(default)]
    pub recipient_public: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSpec {
    pub reference: String,
    pub purpose: String,
    pub env: String,
    pub scope: Scope,
    /// Host whose store is authoritative for this profile. New profiles and
    /// rotations are secure-saved here; sync fans them out.
    pub source_host: String,
    pub targets: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Monotonic desired-state generation. Bumped when the source entry is
    /// created or rotated; receipts carry the generation they installed.
    pub generation: u64,
    /// Source entry `rotated_at` last observed, for change detection.
    #[serde(default)]
    pub rotated_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub schema_version: u32,
    pub owner_principal: String,
    pub hosts: BTreeMap<String, HostSpec>,
    pub profiles: BTreeMap<String, ProfileSpec>,
}

/// Names, generation, host and time only. Safe for VFS/Records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceReceipt {
    pub profile: String,
    pub host: String,
    pub generation: u64,
    pub present: bool,
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SyncAction {
    /// Source should seal an envelope for this target at this generation.
    Seal {
        profile: String,
        host: String,
        generation: u64,
    },
    /// Target already holds the desired generation.
    Noop {
        profile: String,
        host: String,
        generation: u64,
    },
    /// Desired but not allowed/possible; surfaced, never dropped.
    Blocked {
        profile: String,
        host: String,
        generation: u64,
        reason: String,
    },
}

impl Registry {
    pub fn validate(&self) -> Result<(), GeodeError> {
        if self.schema_version != REGISTRY_SCHEMA_VERSION {
            return Err(sync_error("unsupported registry schema version"));
        }
        if self.owner_principal.is_empty() {
            return Err(sync_error("registry owner_principal is empty"));
        }
        for (name, profile) in &self.profiles {
            if canonical_profile_name(name) != *name {
                return Err(sync_error(format!(
                    "profile key {name} is not canonical (want {})",
                    canonical_profile_name(name)
                )));
            }
            for alias in &profile.aliases {
                if canonical_profile_name(alias) != *name {
                    return Err(sync_error(format!(
                        "alias {alias} does not canonicalize to {name}"
                    )));
                }
            }
            GeodeRef::parse(&profile.reference)?;
            Purpose::parse(&profile.purpose)?;
            if profile.env.is_empty()
                || !profile
                    .env
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || profile.env.as_bytes()[0].is_ascii_digit()
            {
                return Err(sync_error(format!("profile {name} has invalid env name")));
            }
            if profile.generation == 0 {
                return Err(sync_error(format!("profile {name} generation starts at 1")));
            }
            if !self.hosts.contains_key(&profile.source_host) {
                return Err(sync_error(format!(
                    "profile {name} source host {} is not in the registry",
                    profile.source_host
                )));
            }
            for target in &profile.targets {
                if !self.hosts.contains_key(target) {
                    return Err(sync_error(format!(
                        "profile {name} target {target} is not in the registry"
                    )));
                }
            }
        }
        for (host, spec) in &self.hosts {
            if let Some(public) = &spec.recipient_public {
                if public.len() != 64 || !public.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(sync_error(format!(
                        "host {host} recipient_public is not 32-byte hex"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Resolve any spelling to the canonical registry key.
    pub fn canonical_name(&self, name: &str) -> Option<String> {
        let canonical = canonical_profile_name(name);
        if self.profiles.contains_key(&canonical) {
            return Some(canonical);
        }
        self.profiles
            .iter()
            .find(|(_, profile)| profile.aliases.iter().any(|alias| alias == name))
            .map(|(key, _)| key.clone())
    }

    /// Change detection: record the source entry's `rotated_at`. A newer
    /// rotation bumps the generation, which is what re-fans the profile
    /// out. First observation only records; creation is the registry entry
    /// itself at generation 1 with no receipts yet.
    /// Returns true when the registry changed and must be republished.
    pub fn observe_rotation(&mut self, profile: &str, rotated_at: u64) -> Result<bool, GeodeError> {
        let canonical = self
            .canonical_name(profile)
            .ok_or_else(|| sync_error(format!("unknown profile {profile}")))?;
        let spec = self.profiles.get_mut(&canonical).expect("resolved above");
        match spec.rotated_at {
            None => {
                spec.rotated_at = Some(rotated_at);
                Ok(true)
            }
            Some(previous) if rotated_at > previous => {
                spec.rotated_at = Some(rotated_at);
                spec.generation += 1;
                Ok(true)
            }
            Some(_) => Ok(false),
        }
    }

    /// Why this profile may not land on this host, if it may not.
    pub fn target_block_reason(&self, profile: &str, host: &str) -> Option<String> {
        let Some(spec) = self.profiles.get(profile) else {
            return Some("unknown-profile".into());
        };
        let Some(host_spec) = self.hosts.get(host) else {
            return Some("unknown-host".into());
        };
        if host_spec.principal != self.owner_principal {
            return Some("other-principal".into());
        }
        if host_spec.gateway_only {
            return Some("gateway-only-no-store".into());
        }
        if host_spec.revoked {
            return Some("recipient-revoked".into());
        }
        let desktop_ok = match spec.scope {
            Scope::Personal => host_spec.desktop == "personal",
            Scope::Fpl => host_spec.desktop == "fpl",
            Scope::Shared => matches!(host_spec.desktop.as_str(), "personal" | "fpl"),
        };
        if !desktop_ok {
            return Some("scope-desktop-mismatch".into());
        }
        None
    }
}

/// Diff desired state against presence receipts. Latest receipt per
/// (profile, host) wins; a receipt at or beyond the desired generation is
/// a noop, anything older or absent is a seal, and a disallowed target is
/// blocked with the reason. The source host is never sealed to itself: it
/// is a noop when present and blocked when a receipt says it is missing
/// (that needs a secure-save, not a fanout).
pub fn plan(registry: &Registry, receipts: &[PresenceReceipt]) -> Vec<SyncAction> {
    let mut latest: BTreeMap<(&str, &str), &PresenceReceipt> = BTreeMap::new();
    for receipt in receipts {
        let key = (receipt.profile.as_str(), receipt.host.as_str());
        let replace = latest
            .get(&key)
            .is_none_or(|current| receipt.at >= current.at);
        if replace {
            latest.insert(key, receipt);
        }
    }
    let mut actions = Vec::new();
    for (name, profile) in &registry.profiles {
        for host in &profile.targets {
            let generation = profile.generation;
            if let Some(reason) = registry.target_block_reason(name, host) {
                actions.push(SyncAction::Blocked {
                    profile: name.clone(),
                    host: host.clone(),
                    generation,
                    reason,
                });
                continue;
            }
            let receipt = latest.get(&(name.as_str(), host.as_str())).copied();
            if host == &profile.source_host {
                match receipt {
                    Some(receipt) if !receipt.present => actions.push(SyncAction::Blocked {
                        profile: name.clone(),
                        host: host.clone(),
                        generation,
                        reason: "source-missing-secure-save-required".into(),
                    }),
                    _ => actions.push(SyncAction::Noop {
                        profile: name.clone(),
                        host: host.clone(),
                        generation,
                    }),
                }
                continue;
            }
            match receipt {
                Some(receipt) if receipt.present && receipt.generation >= generation => {
                    actions.push(SyncAction::Noop {
                        profile: name.clone(),
                        host: host.clone(),
                        generation,
                    })
                }
                _ => {
                    if registry.hosts[host].recipient_public.is_none() {
                        actions.push(SyncAction::Blocked {
                            profile: name.clone(),
                            host: host.clone(),
                            generation,
                            reason: "no-recipient-key-enrolled".into(),
                        });
                    } else {
                        actions.push(SyncAction::Seal {
                            profile: name.clone(),
                            host: host.clone(),
                            generation,
                        });
                    }
                }
            }
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(desktop: &str, principal: &str) -> HostSpec {
        HostSpec {
            desktop: desktop.into(),
            principal: principal.into(),
            gateway_only: false,
            revoked: false,
            recipient_public: Some("ab".repeat(32)),
        }
    }

    fn registry() -> Registry {
        let mut hosts = BTreeMap::new();
        hosts.insert("pris".into(), host("fpl", "avery"));
        hosts.insert("boat".into(), host("fpl", "avery"));
        hosts.insert("batty".into(), host("fpl", "avery"));
        hosts.insert("studio".into(), host("personal", "avery"));
        hosts.insert("titan".into(), host("fpl", "jm"));
        let mut neo = host("personal", "avery");
        neo.gateway_only = true;
        neo.recipient_public = None;
        hosts.insert("neo".into(), neo);
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "command-code-goat".into(),
            ProfileSpec {
                reference: "geode://fungos/command-code-goat/key".into(),
                purpose: "commandcode.goat".into(),
                env: "COMMANDCODE_API_KEY".into(),
                scope: Scope::Fpl,
                source_host: "pris".into(),
                targets: vec!["pris".into(), "boat".into(), "batty".into()],
                aliases: vec!["commandcode-goat".into()],
                generation: 1,
                rotated_at: Some(100),
            },
        );
        Registry {
            schema_version: 1,
            owner_principal: "avery".into(),
            hosts,
            profiles,
        }
    }

    fn receipt(profile: &str, host: &str, generation: u64, at: u64) -> PresenceReceipt {
        PresenceReceipt {
            profile: profile.into(),
            host: host.into(),
            generation,
            present: true,
            at,
        }
    }

    #[test]
    fn throwaway_profile_cycle_create_fanout_noop_rotate_refanout() {
        let mut registry = registry();
        registry.validate().unwrap();
        // Created on pris, no receipts: seal for boat+batty, noop source.
        let actions = plan(&registry, &[]);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, SyncAction::Seal { .. }))
                .count(),
            2
        );
        // Targets import and receipt generation 1: fully converged.
        let receipts = vec![
            receipt("command-code-goat", "boat", 1, 10),
            receipt("command-code-goat", "batty", 1, 10),
        ];
        assert!(plan(&registry, &receipts)
            .iter()
            .all(|a| matches!(a, SyncAction::Noop { .. })));
        // Rotation on the source bumps the generation and re-fans out.
        assert!(registry.observe_rotation("commandcode-goat", 200).unwrap());
        assert_eq!(registry.profiles["command-code-goat"].generation, 2);
        let actions = plan(&registry, &receipts);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, SyncAction::Seal { generation: 2, .. }))
                .count(),
            2
        );
        // Same rotation observed again: no change, idempotent.
        assert!(!registry.observe_rotation("command-code-goat", 200).unwrap());
        assert_eq!(registry.profiles["command-code-goat"].generation, 2);
    }

    #[test]
    fn scope_principal_and_gateway_blocks_are_explicit() {
        let mut registry = registry();
        // Personal profile aimed at fpl + titan + neo: all blocked, named.
        registry.profiles.insert(
            "personal-thing".into(),
            ProfileSpec {
                reference: "geode://personal/thing/key".into(),
                purpose: "personal.thing".into(),
                env: "PERSONAL_THING".into(),
                scope: Scope::Personal,
                source_host: "studio".into(),
                targets: vec![
                    "studio".into(),
                    "pris".into(),
                    "titan".into(),
                    "neo".into(),
                ],
                aliases: vec![],
                generation: 1,
                rotated_at: None,
            },
        );
        registry.validate().unwrap();
        let blocked: Vec<_> = plan(&registry, &[])
            .into_iter()
            .filter_map(|a| match a {
                SyncAction::Blocked { host, reason, .. } => Some((host, reason)),
                _ => None,
            })
            .collect();
        assert!(blocked.contains(&("pris".into(), "scope-desktop-mismatch".into())));
        assert!(blocked.contains(&("titan".into(), "other-principal".into())));
        assert!(blocked.contains(&("neo".into(), "gateway-only-no-store".into())));
    }

    #[test]
    fn name_drift_canonicalizes_and_noncanonical_keys_are_refused() {
        assert_eq!(canonical_profile_name("commandcode-goat"), "command-code-goat");
        assert_eq!(canonical_profile_name("Command_Code_Goat"), "command-code-goat");
        let registry = registry();
        assert_eq!(
            registry.canonical_name("commandcode-goat").as_deref(),
            Some("command-code-goat")
        );
        let mut bad = registry.clone();
        let profile = bad.profiles.remove("command-code-goat").unwrap();
        bad.profiles.insert("commandcode-goat".into(), profile);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn unenrolled_target_blocks_instead_of_sealing() {
        let mut registry = registry();
        registry.hosts.get_mut("batty").unwrap().recipient_public = None;
        let actions = plan(&registry, &[]);
        assert!(actions.iter().any(|a| matches!(
            a,
            SyncAction::Blocked { host, reason, .. }
                if host == "batty" && reason == "no-recipient-key-enrolled"
        )));
    }
}
