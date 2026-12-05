//! Portable fleet membership and transport identity verification.
//!
//! No daemon, OIDC, discovery, ALPN or ACL dependency. Membership identifies
//! the actual gossip signing key; transport records reuse the existing
//! credential binding. Successful verification authenticates a machine,
//! never a human or permission to perform an operation.
use crate::{
    decode_array, encode_hex, TransportCredentialBinding, TransportKind, PROTOCOL_VERSION,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const DOMAIN: &str = "mycelium/fleet-identity";

/// Distinct records allow policy changes without reissuing endpoint identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityStatement {
    Membership {
        credential_id: String,
        peer_id: String,
        generation: u64,
        not_before: u64,
        not_after: u64,
    },
    Endpoint {
        credential_id: String,
        credential: TransportCredentialBinding,
        not_before: u64,
    },
    /// Permanent tombstone. Retain it even after the target credential expires.
    Revoke {
        peer_id: String,
        credential_id: String,
        revoked_at: u64,
    },
}

/// A standalone proof, suitable for carriage over any authenticated transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRecord {
    pub protocol_version: u16,
    pub fleet_id: String,
    pub signer: String,
    pub statement: IdentityStatement,
    pub signature: String,
}

#[derive(Serialize)]
struct Signable<'a> {
    domain: &'static str,
    protocol_version: u16,
    fleet_id: &'a str,
    signer: &'a str,
    statement: &'a IdentityStatement,
}

fn label(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
    {
        return Err("identity labels must be bounded ASCII identifiers".into());
    }
    Ok(())
}

/// A stable, opaque fleet identifier.
///
/// The same fleet ID may appear in many signed records; it is never inferred
/// from a site, hostname, tailnet or certificate name. Validation is
/// intentionally identical to other identity labels: bounded ASCII, no
/// implicit case folding or Unicode normalization.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FleetId(String);

impl FleetId {
    pub fn parse(value: impl Into<String>) -> Result<Self, String> {
        let value = value.into();
        label(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The scope form used by grants until the grant schema owns a fleet field.
    pub fn scope(&self) -> String {
        format!("{FLEET_SCOPE_PREFIX}{}", self.0)
    }
}

impl TryFrom<String> for FleetId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<FleetId> for String {
    fn from(value: FleetId) -> Self {
        value.0
    }
}

impl std::fmt::Display for FleetId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

pub const FLEET_SCOPE_PREFIX: &str = "fleet:";

/// Build the one canonical fleet scope this credential contract understands.
pub fn fleet_scope(fleet_id: &str) -> Result<String, String> {
    FleetId::parse(fleet_id).map(|fleet| fleet.scope())
}

/// Read a fleet scope, returning `None` for a non-fleet scope.
pub fn fleet_from_scope(scope: &str) -> Result<Option<FleetId>, String> {
    let Some(value) = scope.strip_prefix(FLEET_SCOPE_PREFIX) else {
        return Ok(None);
    };
    FleetId::parse(value).map(Some)
}

fn hex(value: &str, bytes: usize) -> Result<(), String> {
    if value.len() != bytes * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("identity keys/signatures must be canonical lowercase hex".into());
    }
    Ok(())
}

fn key(value: &str) -> Result<VerifyingKey, String> {
    hex(value, 32)?;
    let key = VerifyingKey::from_bytes(&decode_array(value)?).map_err(|e| e.to_string())?;
    if key.is_weak() {
        return Err("weak identity public key".into());
    }
    Ok(key)
}

fn interval(start: u64, end: u64) -> Result<(), String> {
    if start >= end {
        return Err("identity validity interval is empty".into());
    }
    Ok(())
}

impl IdentityRecord {
    fn bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&Signable {
            domain: DOMAIN,
            protocol_version: self.protocol_version,
            fleet_id: &self.fleet_id,
            signer: &self.signer,
            statement: &self.statement,
        })
        .map_err(|e| e.to_string())
    }

    fn validate(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err("unsupported identity protocol".into());
        }
        label(&self.fleet_id)?;
        key(&self.signer)?;
        match &self.statement {
            IdentityStatement::Membership {
                credential_id,
                peer_id,
                generation,
                not_before,
                not_after,
            } => {
                label(credential_id)?;
                key(peer_id)?;
                if *generation == 0 {
                    return Err("membership generation must be positive".into());
                }
                interval(*not_before, *not_after)?;
            }
            IdentityStatement::Endpoint {
                credential_id,
                credential,
                not_before,
            } => {
                label(credential_id)?;
                credential.validate_for(&self.signer)?;
                key(&credential.node_id)?;
                if credential.kind != TransportKind::Iroh {
                    return Err("unsupported endpoint identity kind".into());
                }
                key(&credential.public_key)?;
                if credential.generation == 0 {
                    return Err("endpoint generation must be positive".into());
                }
                interval(
                    *not_before,
                    credential
                        .valid_until
                        .ok_or("endpoint identity requires expiry")?,
                )?;
            }
            IdentityStatement::Revoke {
                peer_id,
                credential_id,
                ..
            } => {
                key(peer_id)?;
                label(credential_id)?;
            }
        }
        Ok(())
    }

    pub fn sign(
        key: &SigningKey,
        fleet_id: String,
        statement: IdentityStatement,
    ) -> Result<Self, String> {
        let mut record = Self {
            protocol_version: PROTOCOL_VERSION,
            fleet_id,
            signer: encode_hex(key.verifying_key().as_bytes()),
            statement,
            signature: String::new(),
        };
        record.validate()?;
        record.signature = encode_hex(&key.sign(&record.bytes()?).to_bytes());
        Ok(record)
    }

    /// Signature validity alone is not fleet membership or authorization.
    pub fn verify_signature(&self) -> Result<(), String> {
        self.validate()?;
        hex(&self.signature, 64)?;
        let signature = Signature::from_bytes(&decode_array(&self.signature)?);
        key(&self.signer)?
            .verify_strict(&self.bytes()?, &signature)
            .map_err(|e| e.to_string())
    }
}

/// Trusted local state, not claims accepted from the connecting peer.
///
/// The consumer must validate its policy snapshot's freshness separately,
/// retain revocations and persist generation floors across reboot. Authority
/// delegation can resolve into this issuer set without coupling to a daemon.
pub struct IdentityTrust<'a> {
    pub fleet_id: &'a str,
    pub membership_issuers: &'a BTreeSet<String>,
    pub revocations: &'a [IdentityRecord],
    pub minimum_membership_generation: u64,
    pub minimum_endpoint_generation: u64,
    pub now: u64,
}

/// Trust state for one fleet in a multi-fleet authentication.
pub struct FleetTrust<'a> {
    pub fleet_id: &'a str,
    pub membership_issuers: &'a BTreeSet<String>,
    pub revocations: &'a [IdentityRecord],
    pub minimum_membership_generation: u64,
    pub minimum_endpoint_generation: u64,
}

/// Trusted local state for every fleet a peer may present.
pub struct MultiFleetTrust<'a> {
    pub fleets: &'a [FleetTrust<'a>],
    pub now: u64,
}

/// One fleet's membership and endpoint records. Both records must name the
/// same fleet; the endpoint key is checked against the real handshake key.
#[derive(Clone, Copy, Debug)]
pub struct FleetProof<'a> {
    pub membership: &'a IdentityRecord,
    pub endpoint: &'a IdentityRecord,
}

/// The stable machine identity plus the fleets it authenticated for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeer {
    pub peer_id: String,
    pub fleets: BTreeSet<String>,
}

fn verify_fleet_proof(
    membership: &IdentityRecord,
    endpoint: &IdentityRecord,
    remote_endpoint_key: &str,
    fleet: &FleetTrust<'_>,
    now: u64,
) -> Result<String, String> {
    membership.verify_signature()?;
    endpoint.verify_signature()?;
    if membership.fleet_id != fleet.fleet_id
        || endpoint.fleet_id != fleet.fleet_id
        || !fleet.membership_issuers.contains(&membership.signer)
    {
        return Err("untrusted fleet membership issuer or fleet".into());
    }
    let IdentityStatement::Membership {
        credential_id: membership_id,
        peer_id,
        generation,
        not_before,
        not_after,
    } = &membership.statement
    else {
        return Err("expected fleet membership".into());
    };
    let IdentityStatement::Endpoint {
        credential_id: endpoint_id,
        credential,
        not_before: endpoint_start,
    } = &endpoint.statement
    else {
        return Err("expected endpoint binding".into());
    };
    if membership_id == endpoint_id {
        return Err("membership and endpoint credential IDs must be distinct".into());
    }
    if endpoint.signer != *peer_id
        || credential.node_id != *peer_id
        || credential.public_key != remote_endpoint_key
    {
        return Err("handshake endpoint does not represent enrolled peer".into());
    }
    if *generation < fleet.minimum_membership_generation
        || credential.generation < fleet.minimum_endpoint_generation
    {
        return Err("retired identity generation".into());
    }
    if now < *not_before
        || now >= *not_after
        || now < *endpoint_start
        || now >= credential.valid_until.ok_or("missing endpoint expiry")?
    {
        return Err("identity is not currently valid".into());
    }
    for revocation in fleet.revocations {
        revocation.verify_signature()?;
        if revocation.fleet_id != fleet.fleet_id {
            return Err("revocation belongs to another fleet".into());
        }
        let IdentityStatement::Revoke {
            peer_id: revoked_peer,
            credential_id,
            revoked_at,
        } = &revocation.statement
        else {
            return Err("expected revocation tombstone".into());
        };
        let authority = fleet.membership_issuers.contains(&revocation.signer);
        let peer = revocation.signer == *revoked_peer;
        if !authority && !peer {
            return Err("untrusted revocation signer".into());
        }
        if revoked_peer != peer_id {
            continue;
        }
        if *revoked_at <= now
            && ((authority && credential_id == membership_id)
                || ((authority || peer) && credential_id == endpoint_id))
        {
            return Err("identity credential revoked".into());
        }
    }
    Ok(peer_id.clone())
}

/// Trust state for a gossip membership proof.
///
/// Gossip envelopes are signed by the peer key itself, so the membership
/// record — not an Iroh endpoint record — binds that key to a fleet. This is
/// the same signed authority graph used by `verify_iroh_peer`; no separate
/// fleet allowlist or release-key trust root is introduced.
pub struct GossipFleetTrust<'a> {
    pub fleet_id: &'a str,
    pub membership_issuers: &'a BTreeSet<String>,
    pub revocations: &'a [IdentityRecord],
    pub minimum_membership_generation: u64,
    pub now: u64,
}

/// Verify that `record` is a live membership for the gossip signing key
/// `peer_id` in the trusted fleet. Endpoint binding is intentionally not used
/// here: the caller already authenticated the envelope key.
pub fn verify_gossip_membership(
    record: &IdentityRecord,
    peer_id: &str,
    trust: &GossipFleetTrust<'_>,
) -> Result<String, String> {
    record.verify_signature()?;
    if record.fleet_id != trust.fleet_id || !trust.membership_issuers.contains(&record.signer) {
        return Err("untrusted fleet membership issuer or fleet".into());
    }
    let IdentityStatement::Membership {
        credential_id,
        peer_id: member_peer,
        generation,
        not_before,
        not_after,
    } = &record.statement
    else {
        return Err("expected fleet membership".into());
    };
    if member_peer != peer_id {
        return Err("membership does not name the gossip signing key".into());
    }
    if *generation < trust.minimum_membership_generation {
        return Err("retired identity generation".into());
    }
    if trust.now < *not_before || trust.now >= *not_after {
        return Err("membership is not currently valid".into());
    }
    for revocation in trust.revocations {
        revocation.verify_signature()?;
        if revocation.fleet_id != trust.fleet_id {
            return Err("revocation belongs to another fleet".into());
        }
        let IdentityStatement::Revoke {
            peer_id: revoked_peer,
            credential_id: revoked_credential,
            revoked_at,
        } = &revocation.statement
        else {
            return Err("expected revocation tombstone".into());
        };
        let authority = trust.membership_issuers.contains(&revocation.signer);
        let peer = revocation.signer == *revoked_peer;
        if !authority && !peer {
            return Err("untrusted revocation signer".into());
        }
        if *revoked_at <= trust.now
            && revoked_peer == member_peer
            && revoked_credential == credential_id
        {
            return Err("membership credential revoked".into());
        }
    }
    Ok(member_peer.clone())
}

/// Authenticate the key obtained from the actual Iroh handshake, not from
/// discovery or an unverified payload. ACL evaluation follows this function.
pub fn verify_iroh_peer(
    membership: &IdentityRecord,
    endpoint: &IdentityRecord,
    remote_endpoint_key: &str,
    trust: &IdentityTrust<'_>,
) -> Result<String, String> {
    verify_fleet_proof(
        membership,
        endpoint,
        remote_endpoint_key,
        &FleetTrust {
            fleet_id: trust.fleet_id,
            membership_issuers: trust.membership_issuers,
            revocations: trust.revocations,
            minimum_membership_generation: trust.minimum_membership_generation,
            minimum_endpoint_generation: trust.minimum_endpoint_generation,
        },
        trust.now,
    )
}

/// Authenticate a stable machine across several fleets.
///
/// Every presented proof must be valid and every proof must resolve to the
/// same peer key and handshake endpoint key. An invalid, duplicate, unknown or
/// revoked fleet rejects the whole proof; a caller must not silently drop a
/// failing fleet and keep a weaker success.
pub fn verify_iroh_peer_fleets(
    proofs: &[FleetProof<'_>],
    remote_endpoint_key: &str,
    trust: &MultiFleetTrust<'_>,
) -> Result<VerifiedPeer, String> {
    if proofs.is_empty() {
        return Err("multi-fleet proof is empty".into());
    }
    let mut configured = BTreeSet::new();
    for fleet in trust.fleets {
        FleetId::parse(fleet.fleet_id)
            .map_err(|error| format!("invalid trusted fleet: {error}"))?;
        if !configured.insert(fleet.fleet_id) {
            return Err("duplicate fleet trust configuration".into());
        }
    }

    let mut seen = BTreeSet::new();
    let mut verified_peer: Option<String> = None;
    let mut fleets = BTreeSet::new();
    for proof in proofs {
        let fleet_id = proof.membership.fleet_id.as_str();
        if !seen.insert(fleet_id.to_string()) {
            return Err("duplicate fleet membership proof".into());
        }
        let fleet = trust
            .fleets
            .iter()
            .find(|fleet| fleet.fleet_id == fleet_id)
            .ok_or_else(|| format!("fleet `{fleet_id}` is not trusted"))?;
        let peer_id = verify_fleet_proof(
            proof.membership,
            proof.endpoint,
            remote_endpoint_key,
            fleet,
            trust.now,
        )?;
        if let Some(expected) = &verified_peer {
            if expected != &peer_id {
                return Err("fleet proofs do not share one machine identity".into());
            }
        } else {
            verified_peer = Some(peer_id);
        }
        fleets.insert(fleet_id.to_string());
    }
    Ok(VerifiedPeer {
        peer_id: verified_peer.ok_or("multi-fleet proof has no peer")?,
        fleets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(key: &SigningKey) -> String {
        encode_hex(key.verifying_key().as_bytes())
    }

    fn fixture() -> (
        SigningKey,
        SigningKey,
        IdentityRecord,
        IdentityRecord,
        BTreeSet<String>,
    ) {
        let authority = SigningKey::from_bytes(&[1; 32]);
        let peer = SigningKey::from_bytes(&[2; 32]);
        let endpoint_key = SigningKey::from_bytes(&[3; 32]);
        let membership = IdentityRecord::sign(
            &authority,
            "fleet".into(),
            IdentityStatement::Membership {
                credential_id: "membership".into(),
                peer_id: public(&peer),
                generation: 2,
                not_before: 10,
                not_after: 100,
            },
        )
        .unwrap();
        let endpoint = IdentityRecord::sign(
            &peer,
            "fleet".into(),
            IdentityStatement::Endpoint {
                credential_id: "endpoint".into(),
                credential: TransportCredentialBinding {
                    node_id: public(&peer),
                    kind: TransportKind::Iroh,
                    public_key: public(&endpoint_key),
                    generation: 2,
                    valid_until: Some(90),
                },
                not_before: 20,
            },
        )
        .unwrap();
        let issuers = BTreeSet::from([public(&authority)]);
        (authority, peer, membership, endpoint, issuers)
    }

    fn verify(
        m: &IdentityRecord,
        e: &IdentityRecord,
        issuers: &BTreeSet<String>,
        revocations: &[IdentityRecord],
        now: u64,
        floor: u64,
    ) -> Result<String, String> {
        let IdentityStatement::Endpoint { credential, .. } = &e.statement else {
            panic!()
        };
        verify_iroh_peer(
            m,
            e,
            &credential.public_key,
            &IdentityTrust {
                fleet_id: "fleet",
                membership_issuers: issuers,
                revocations,
                minimum_membership_generation: floor,
                minimum_endpoint_generation: floor,
                now,
            },
        )
    }

    type MultiFixture = (
        SigningKey,
        SigningKey,
        Vec<IdentityRecord>,
        Vec<IdentityRecord>,
        BTreeSet<String>,
        BTreeSet<String>,
        String,
    );

    fn multi_fixture() -> MultiFixture {
        let authority_a = SigningKey::from_bytes(&[1; 32]);
        let authority_b = SigningKey::from_bytes(&[11; 32]);
        let peer = SigningKey::from_bytes(&[2; 32]);
        let endpoint_key = SigningKey::from_bytes(&[3; 32]);
        let peer_id = public(&peer);
        let endpoint_public = public(&endpoint_key);
        let membership = |authority: &SigningKey, fleet: &str, id: &str| {
            IdentityRecord::sign(
                authority,
                fleet.into(),
                IdentityStatement::Membership {
                    credential_id: id.into(),
                    peer_id: peer_id.clone(),
                    generation: 2,
                    not_before: 10,
                    not_after: 100,
                },
            )
            .unwrap()
        };
        let endpoint = |fleet: &str, id: &str| {
            IdentityRecord::sign(
                &peer,
                fleet.into(),
                IdentityStatement::Endpoint {
                    credential_id: id.into(),
                    credential: TransportCredentialBinding {
                        node_id: peer_id.clone(),
                        kind: TransportKind::Iroh,
                        public_key: endpoint_public.clone(),
                        generation: 2,
                        valid_until: Some(90),
                    },
                    not_before: 20,
                },
            )
            .unwrap()
        };
        let memberships = vec![
            membership(&authority_a, "fleet-a", "membership-a"),
            membership(&authority_b, "fleet-b", "membership-b"),
        ];
        let endpoints = vec![
            endpoint("fleet-a", "endpoint-a"),
            endpoint("fleet-b", "endpoint-b"),
        ];
        let issuers_a = BTreeSet::from([public(&authority_a)]);
        let issuers_b = BTreeSet::from([public(&authority_b)]);
        (
            authority_a,
            peer,
            memberships,
            endpoints,
            issuers_a,
            issuers_b,
            endpoint_public,
        )
    }

    #[test]
    fn multi_fleet_keeps_one_stable_machine_identity() {
        let (_, peer, memberships, endpoints, issuers_a, issuers_b, endpoint_key) = multi_fixture();
        let fleet_a = FleetTrust {
            fleet_id: "fleet-a",
            membership_issuers: &issuers_a,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleet_b = FleetTrust {
            fleet_id: "fleet-b",
            membership_issuers: &issuers_b,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleets = [fleet_a, fleet_b];
        let trust = MultiFleetTrust {
            fleets: &fleets,
            now: 30,
        };
        let proofs = [
            FleetProof {
                membership: &memberships[0],
                endpoint: &endpoints[0],
            },
            FleetProof {
                membership: &memberships[1],
                endpoint: &endpoints[1],
            },
        ];
        let verified = verify_iroh_peer_fleets(&proofs, &endpoint_key, &trust).unwrap();
        assert_eq!(verified.peer_id, public(&peer));
        assert_eq!(
            verified.fleets,
            BTreeSet::from(["fleet-a".to_string(), "fleet-b".to_string()])
        );
    }

    #[test]
    fn multi_fleet_rejects_cross_fleet_endpoint_and_duplicate_proofs() {
        let (_, _, memberships, endpoints, issuers_a, issuers_b, endpoint_key) = multi_fixture();
        let fleet_a = FleetTrust {
            fleet_id: "fleet-a",
            membership_issuers: &issuers_a,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleet_b = FleetTrust {
            fleet_id: "fleet-b",
            membership_issuers: &issuers_b,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleets = [fleet_a, fleet_b];
        let trust = MultiFleetTrust {
            fleets: &fleets,
            now: 30,
        };
        let cross = [FleetProof {
            membership: &memberships[0],
            endpoint: &endpoints[1],
        }];
        assert!(verify_iroh_peer_fleets(&cross, &endpoint_key, &trust).is_err());
        let duplicate = [
            FleetProof {
                membership: &memberships[0],
                endpoint: &endpoints[0],
            },
            FleetProof {
                membership: &memberships[0],
                endpoint: &endpoints[0],
            },
        ];
        assert!(verify_iroh_peer_fleets(&duplicate, &endpoint_key, &trust).is_err());
    }

    #[test]
    fn multi_fleet_revocation_and_floor_are_fleet_scoped_but_fail_closed() {
        let (authority_a, peer, memberships, endpoints, issuers_a, issuers_b, endpoint_key) =
            multi_fixture();
        let revoke = IdentityRecord::sign(
            &authority_a,
            "fleet-a".into(),
            IdentityStatement::Revoke {
                peer_id: public(&peer),
                credential_id: "membership-a".into(),
                revoked_at: 25,
            },
        )
        .unwrap();
        let fleet_a = FleetTrust {
            fleet_id: "fleet-a",
            membership_issuers: &issuers_a,
            revocations: &[revoke],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleet_b = FleetTrust {
            fleet_id: "fleet-b",
            membership_issuers: &issuers_b,
            revocations: &[],
            minimum_membership_generation: 3,
            minimum_endpoint_generation: 1,
        };
        let fleets = [fleet_a, fleet_b];
        let trust = MultiFleetTrust {
            fleets: &fleets,
            now: 30,
        };
        let proofs = [
            FleetProof {
                membership: &memberships[0],
                endpoint: &endpoints[0],
            },
            FleetProof {
                membership: &memberships[1],
                endpoint: &endpoints[1],
            },
        ];
        assert!(verify_iroh_peer_fleets(&proofs, &endpoint_key, &trust).is_err());

        // The same fleet-B proof is valid against fleet-B trust alone; the
        // multi-fleet API refuses to silently drop the failing fleet A.
        let only_b = [FleetProof {
            membership: &memberships[1],
            endpoint: &endpoints[1],
        }];
        let fleet_b_floor_one = FleetTrust {
            fleet_id: "fleet-b",
            membership_issuers: &issuers_b,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let only_b_trust = MultiFleetTrust {
            fleets: &[fleet_b_floor_one],
            now: 30,
        };
        assert!(verify_iroh_peer_fleets(&only_b, &endpoint_key, &only_b_trust).is_ok());
    }

    #[test]
    fn multi_fleet_rejects_unknown_fleet_and_different_machine() {
        let (_, peer, mut memberships, endpoints, issuers_a, issuers_b, endpoint_key) =
            multi_fixture();
        let fleet_a = FleetTrust {
            fleet_id: "fleet-a",
            membership_issuers: &issuers_a,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleet_b = FleetTrust {
            fleet_id: "fleet-b",
            membership_issuers: &issuers_b,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
        };
        let fleets = [fleet_a, fleet_b];
        let trust = MultiFleetTrust {
            fleets: &fleets,
            now: 30,
        };
        let unknown = [FleetProof {
            membership: &memberships[0],
            endpoint: &endpoints[0],
        }];
        let only_b = MultiFleetTrust {
            fleets: &fleets[1..],
            now: 30,
        };
        assert!(verify_iroh_peer_fleets(&unknown, &endpoint_key, &only_b).is_err());

        let other = SigningKey::from_bytes(&[8; 32]);
        if let IdentityStatement::Membership { peer_id, .. } = &mut memberships[1].statement {
            *peer_id = public(&other);
        }
        let mixed = [
            FleetProof {
                membership: &memberships[0],
                endpoint: &endpoints[0],
            },
            FleetProof {
                membership: &memberships[1],
                endpoint: &endpoints[1],
            },
        ];
        assert!(verify_iroh_peer_fleets(&mixed, &endpoint_key, &trust).is_err());
        let _ = peer;
    }

    #[test]
    fn fleet_id_and_scope_are_canonical_and_fail_closed() {
        let fleet = FleetId::parse("fleet-a").unwrap();
        assert_eq!(fleet.as_str(), "fleet-a");
        assert_eq!(fleet.scope(), "fleet:fleet-a");
        assert_eq!(fleet_scope("fleet-a").unwrap(), "fleet:fleet-a");
        assert_eq!(
            fleet_from_scope("fleet:fleet-a").unwrap().unwrap().as_str(),
            "fleet-a"
        );
        assert!(fleet_from_scope("role:viewer").unwrap().is_none());
        assert!(fleet_from_scope("fleet:").is_err());
        assert!(FleetId::parse("bad fleet").is_err());
        let encoded = serde_json::to_string(&fleet).unwrap();
        assert_eq!(encoded, "\"fleet-a\"");
        assert!(serde_json::from_str::<FleetId>("\"bad fleet\"").is_err());
    }

    #[test]
    fn authenticates_machine_without_permissions() {
        let (_, peer, m, e, issuers) = fixture();
        assert_eq!(verify(&m, &e, &issuers, &[], 30, 2).unwrap(), public(&peer));
        let json = serde_json::to_string(&e).unwrap();
        for field in ["alpn", "role", "oidc", "permission"] {
            assert!(!json.contains(field));
        }
    }

    #[test]
    fn rejects_unknown_issuer_tampering_and_key_substitution() {
        let (_, _, mut m, e, issuers) = fixture();
        assert!(verify(&m, &e, &BTreeSet::new(), &[], 30, 1).is_err());
        let trust = IdentityTrust {
            fleet_id: "fleet",
            membership_issuers: &issuers,
            revocations: &[],
            minimum_membership_generation: 1,
            minimum_endpoint_generation: 1,
            now: 30,
        };
        assert!(
            verify_iroh_peer(&m, &e, &public(&SigningKey::from_bytes(&[4; 32])), &trust).is_err()
        );
        m.fleet_id = "other".into();
        assert!(verify(&m, &e, &issuers, &[], 30, 1).is_err());
    }

    #[test]
    fn enforces_validity_boundaries_and_generation_floors() {
        let (_, _, m, e, issuers) = fixture();
        for now in [0, 19, 90, 100] {
            assert!(verify(&m, &e, &issuers, &[], now, 1).is_err());
        }
        for now in [20, 89] {
            assert!(verify(&m, &e, &issuers, &[], now, 2).is_ok());
        }
        assert!(verify(&m, &e, &issuers, &[], 30, 3).is_err());
    }

    #[test]
    fn authority_revokes_membership_peer_only_revokes_own_endpoint() {
        let (authority, peer, m, e, issuers) = fixture();
        for (signer, id, rejected) in [
            (&authority, "membership", true),
            (&peer, "membership", false),
            (&peer, "endpoint", true),
        ] {
            let revocation = IdentityRecord::sign(
                signer,
                "fleet".into(),
                IdentityStatement::Revoke {
                    peer_id: public(&peer),
                    credential_id: id.into(),
                    revoked_at: 25,
                },
            )
            .unwrap();
            assert_eq!(
                verify(&m, &e, &issuers, &[revocation], 30, 1).is_err(),
                rejected
            );
        }
        let other = SigningKey::from_bytes(&[4; 32]);
        let revocation = IdentityRecord::sign(
            &authority,
            "fleet".into(),
            IdentityStatement::Revoke {
                peer_id: public(&other),
                credential_id: "endpoint".into(),
                revoked_at: 25,
            },
        )
        .unwrap();
        assert!(verify(&m, &e, &issuers, &[revocation], 30, 1).is_ok());
    }

    #[test]
    fn supports_independent_endpoint_slots() {
        let (_, peer, m, mut e, issuers) = fixture();
        if let IdentityStatement::Endpoint {
            credential_id,
            credential,
            ..
        } = &mut e.statement
        {
            *credential_id = "unibus-endpoint".into();
            credential.public_key = public(&SigningKey::from_bytes(&[5; 32]));
        }
        let e = IdentityRecord::sign(&peer, "fleet".into(), e.statement).unwrap();
        assert!(verify(&m, &e, &issuers, &[], 30, 2).is_ok());
    }

    #[test]
    fn malformed_keys_and_unknown_policy_fields_fail_closed() {
        let (_, _, mut m, e, _) = fixture();
        m.signer = "é".repeat(32);
        assert!(m.verify_signature().is_err());
        m.signer = "00".repeat(32);
        assert!(m.verify_signature().is_err());
        let mut json = serde_json::to_value(&e).unwrap();
        json["statement"]["alpn"] = "unibus".into();
        assert!(serde_json::from_value::<IdentityRecord>(json).is_err());
    }

    #[test]
    fn rejects_validly_signed_wrong_fleet_and_unrelated_peer() {
        let (authority, _, m, e, issuers) = fixture();
        let other_fleet =
            IdentityRecord::sign(&authority, "other".into(), m.statement.clone()).unwrap();
        assert!(verify(&other_fleet, &e, &issuers, &[], 30, 1).is_err());
        let mut statement = m.statement;
        if let IdentityStatement::Membership { peer_id, .. } = &mut statement {
            *peer_id = public(&SigningKey::from_bytes(&[6; 32]));
        }
        let unrelated = IdentityRecord::sign(&authority, "fleet".into(), statement).unwrap();
        assert!(verify(&unrelated, &e, &issuers, &[], 30, 1).is_err());
    }

    #[test]
    fn revocations_require_authority_and_take_effect_at_signed_time() {
        let (_, peer, m, e, issuers) = fixture();
        let statement = IdentityStatement::Revoke {
            peer_id: public(&peer),
            credential_id: "endpoint".into(),
            revoked_at: 40,
        };
        let own = IdentityRecord::sign(&peer, "fleet".into(), statement.clone()).unwrap();
        assert!(verify(&m, &e, &issuers, &[own.clone()], 39, 1).is_ok());
        assert!(verify(&m, &e, &issuers, &[own], 40, 1).is_err());
        let stranger =
            IdentityRecord::sign(&SigningKey::from_bytes(&[7; 32]), "fleet".into(), statement)
                .unwrap();
        assert!(verify(&m, &e, &issuers, &[stranger], 30, 1).is_err());
    }

    #[test]
    fn rejects_missing_expiry_empty_intervals_and_colliding_ids() {
        let (_, peer, m, mut e, issuers) = fixture();
        if let IdentityStatement::Endpoint { credential_id, .. } = &mut e.statement {
            *credential_id = "membership".into();
        }
        e = IdentityRecord::sign(&peer, "fleet".into(), e.statement).unwrap();
        assert!(verify(&m, &e, &issuers, &[], 30, 1).is_err());
        if let IdentityStatement::Endpoint { credential, .. } = &mut e.statement {
            credential.valid_until = None;
        }
        assert!(IdentityRecord::sign(&peer, "fleet".into(), e.statement.clone()).is_err());
        if let IdentityStatement::Endpoint { credential, .. } = &mut e.statement {
            credential.valid_until = Some(20);
        }
        assert!(IdentityRecord::sign(&peer, "fleet".into(), e.statement).is_err());
    }
}
