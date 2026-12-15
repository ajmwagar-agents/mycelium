//! Bounded resource reservation and reconciliation.
//!
//! This module is a policy layer over contracts that already exist:
//!
//! - `placement::Store` remains the only owner/epoch lease authority and the
//!   side-effect fence. A reservation never invents an identity or a second
//!   registry.
//! - `drain::Drain` remains the only durability-gated drain state machine. A
//!   migration must pass its checkpoint/flush/replica/withdraw gates before a
//!   restore receipt is accepted.
//! - Pulse remains the only periodic scheduler. `Ledger::reconcile` is a pure
//!   step that a Pulse action calls; it starts no timer, daemon, or thread.
//! - Bob/Boat remain external providers. They are selected only through an
//!   explicit `ElasticSupplier` whose authorization is verified, budgeted, and
//!   TTL-bounded. Simulated capacity spends nothing and can be used first.
//!
//! The ledger is deliberately conservative. It only preempts workloads it
//! granted itself, only when the victim is lower priority and `migratable`,
//! and it never reports a node as evacuated until the caller presents the
//! matching restore receipt.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::drain::{Digest, Drain, Failure, Phase};
use crate::placement::Claim;

/// A reservation is a lease, not a promise forever. The upper bound keeps a
/// forgotten reservation from becoming a second, permanent capacity plan.
pub const MAX_RESERVATION_TTL_SECS: u64 = 86_400;

/// Migration deadlines are shorter than ordinary reservations because a drain
/// that cannot finish promptly must fail closed instead of blocking a node.
pub const MAX_MIGRATION_SECS: u64 = 3_600;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResourceVector {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    pub accelerators: u32,
}

impl ResourceVector {
    pub const ZERO: Self = Self {
        cpu_millis: 0,
        memory_bytes: 0,
        disk_bytes: 0,
        accelerators: 0,
    };

    pub const fn new(
        cpu_millis: u64,
        memory_bytes: u64,
        disk_bytes: u64,
        accelerators: u32,
    ) -> Self {
        Self {
            cpu_millis,
            memory_bytes,
            disk_bytes,
            accelerators,
        }
    }

    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            cpu_millis: self.cpu_millis.checked_add(other.cpu_millis)?,
            memory_bytes: self.memory_bytes.checked_add(other.memory_bytes)?,
            disk_bytes: self.disk_bytes.checked_add(other.disk_bytes)?,
            accelerators: self.accelerators.checked_add(other.accelerators)?,
        })
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            cpu_millis: self.cpu_millis.checked_sub(other.cpu_millis)?,
            memory_bytes: self.memory_bytes.checked_sub(other.memory_bytes)?,
            disk_bytes: self.disk_bytes.checked_sub(other.disk_bytes)?,
            accelerators: self.accelerators.checked_sub(other.accelerators)?,
        })
    }

    pub fn covers(self, needed: Self) -> bool {
        self.cpu_millis >= needed.cpu_millis
            && self.memory_bytes >= needed.memory_bytes
            && self.disk_bytes >= needed.disk_bytes
            && self.accelerators >= needed.accelerators
    }

    /// Capacity minus used, clamped to zero. An observation that reports more
    /// use than capacity is treated as full, not as negative free space.
    pub fn free(self, used: Self) -> Self {
        self.checked_sub(used).unwrap_or(Self::ZERO)
    }
}

/// Higher priority is more protected. Migration is only allowed from a lower
/// priority to a strictly higher one, never between equals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Disposable,
    Batch,
    Standard,
    Interactive,
    Critical,
}

impl Priority {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disposable => "disposable",
            Self::Batch => "batch",
            Self::Standard => "standard",
            Self::Interactive => "interactive",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Affinity {
    /// The workload must stay on the node that observed it.
    LocalOnly,
    /// Prefer a local node, but a remote node is acceptable.
    PreferLocal,
    /// Any fresh node is acceptable.
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub workload: String,
    pub owner: String,
    pub priority: Priority,
    pub vector: ResourceVector,
    pub ttl_secs: u64,
    pub affinity: Affinity,
    pub preferred_node: Option<String>,
    pub migratable: bool,
    /// If true the workload has unflushed state and migration must carry the
    /// checkpoint through the existing VFS/Records drain path.
    pub dirty_state: bool,
}

impl Request {
    pub fn new(
        workload: impl Into<String>,
        owner: impl Into<String>,
        priority: Priority,
        vector: ResourceVector,
        ttl_secs: u64,
    ) -> Self {
        Self {
            workload: workload.into(),
            owner: owner.into(),
            priority,
            vector,
            ttl_secs,
            affinity: Affinity::PreferLocal,
            preferred_node: None,
            migratable: false,
            dirty_state: false,
        }
    }

    fn validate(&self) -> Result<(), ReservationError> {
        if self.workload.is_empty()
            || self.workload.len() > 128
            || !self
                .workload
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
        {
            return Err(ReservationError::InvalidRequest(
                "workload must be 1..=128 safe ASCII characters".into(),
            ));
        }
        if self.owner.is_empty() || self.owner.len() > 200 {
            return Err(ReservationError::InvalidRequest(
                "owner must be 1..=200 characters".into(),
            ));
        }
        if self.vector.is_zero() {
            return Err(ReservationError::InvalidRequest(
                "resource vector must not be zero".into(),
            ));
        }
        if self.ttl_secs == 0 || self.ttl_secs > MAX_RESERVATION_TTL_SECS {
            return Err(ReservationError::InvalidRequest(format!(
                "ttl must be 1..={MAX_RESERVATION_TTL_SECS} seconds"
            )));
        }
        Ok(())
    }
}

/// One observation of a node. `used` includes every workload the reporter can
/// see, including reservations granted by this ledger. A stale observation is
/// never used for placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub endpoint: String,
    pub local: bool,
    pub capacity: ResourceVector,
    pub used: ResourceVector,
    pub reservable: bool,
    pub observed_at: u64,
}

impl Node {
    pub fn free(&self) -> ResourceVector {
        self.capacity.free(self.used)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Bob,
    Boat,
    Runpod,
    Other,
}

/// The evidence that paid capacity was explicitly authorized. An empty
/// reference or unverified flag is never enough to spend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub verified: bool,
    pub reference: String,
    pub max_spend_units: u64,
    pub max_ttl_secs: u64,
}

impl Authorization {
    pub fn is_valid(&self) -> bool {
        self.verified
            && !self.reference.trim().is_empty()
            && self.max_ttl_secs > 0
            && self.max_ttl_secs <= MAX_RESERVATION_TTL_SECS
    }
}

/// A Bob dynamic-builder, Boat sandbox, or RunPod GPU provider, bounded by an
/// existing authorization. `simulated` capacity is a dry-run observation and
/// spends nothing; it is the correct first step before any real provider is
/// enabled. RunPod in particular must stay simulated until an explicit budget
/// reference and TTL are approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElasticSupplier {
    pub id: String,
    pub provider: ProviderKind,
    pub simulated: bool,
    pub authorization: Option<Authorization>,
    pub unit_cost_units: u64,
    pub slot_limit: u32,
    pub scale_down_after_secs: u64,
    pub hysteresis_secs: u64,
}

impl ElasticSupplier {
    pub fn simulated(id: impl Into<String>, provider: ProviderKind, slot_limit: u32) -> Self {
        Self {
            id: id.into(),
            provider,
            simulated: true,
            authorization: None,
            unit_cost_units: 0,
            slot_limit,
            scale_down_after_secs: 300,
            hysteresis_secs: 120,
        }
    }

    pub fn authorized(
        id: impl Into<String>,
        provider: ProviderKind,
        authorization: Authorization,
        unit_cost_units: u64,
        slot_limit: u32,
    ) -> Self {
        Self {
            id: id.into(),
            provider,
            simulated: false,
            authorization: Some(authorization),
            unit_cost_units,
            slot_limit,
            scale_down_after_secs: 300,
            hysteresis_secs: 120,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderUsage {
    pub spent_units: u64,
    pub active_slots: u32,
    pub last_used_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub local_first: bool,
    /// Ignore node observations older than this. Zero is rejected by `plan`.
    pub max_observation_age_secs: u64,
    pub migration_deadline_secs: u64,
    pub elastic: Vec<ElasticSupplier>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            local_first: true,
            max_observation_age_secs: 120,
            migration_deadline_secs: 600,
            elastic: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    NoCapacity,
    LocalRequired,
    NoFreshObservation,
    UnauthorizedElastic,
    BudgetExhausted,
    ElasticTtlExceeded,
    NoElasticSlot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    Local {
        node: String,
        endpoint: String,
    },
    Remote {
        node: String,
        endpoint: String,
    },
    Elastic {
        supplier: String,
        provider: ProviderKind,
        simulated: bool,
        spend_units: u64,
        ttl_secs: u64,
    },
    Blocked(BlockReason),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preemption {
    pub workload: String,
    pub priority: Priority,
    pub vector: ResourceVector,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub placement: Placement,
    pub preempt: Vec<Preemption>,
    pub spend_units: u64,
}

impl Decision {
    fn blocked(reason: BlockReason) -> Self {
        Self {
            placement: Placement::Blocked(reason),
            preempt: Vec::new(),
            spend_units: 0,
        }
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self.placement, Placement::Blocked(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Active,
    Draining,
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub workload: String,
    pub owner: String,
    pub priority: Priority,
    pub vector: ResourceVector,
    pub node: String,
    pub endpoint: String,
    pub epoch: u64,
    pub granted_at: u64,
    pub expires_at: u64,
    pub provider: Option<String>,
    pub migratable: bool,
    pub state: GrantState,
    /// Target chosen when a higher-priority node reservation evacuates this
    /// grant. Pulse's canonical executor reads this from the one reservation
    /// state file; it is not a second placement registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_target: Option<Placement>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReservation {
    pub node: String,
    pub owner: String,
    pub priority: Priority,
    pub reason: String,
    pub granted_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReservationRequest {
    pub node: String,
    pub owner: String,
    pub priority: Priority,
    pub reason: String,
    pub ttl_secs: u64,
}

impl NodeReservationRequest {
    pub fn new(
        node: impl Into<String>,
        owner: impl Into<String>,
        priority: Priority,
        reason: impl Into<String>,
        ttl_secs: u64,
    ) -> Self {
        Self {
            node: node.into(),
            owner: owner.into(),
            priority,
            reason: reason.into(),
            ttl_secs,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvacuationTask {
    pub workload: String,
    pub source: String,
    pub target: Placement,
    pub deadline: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evacuation {
    pub node: String,
    pub reservation: NodeReservation,
    pub tasks: Vec<EvacuationTask>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseReason {
    Expired,
    Released,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Release {
        workload: String,
        reason: ReleaseReason,
    },
    Migrate {
        workload: String,
        source: String,
        deadline: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<Placement>,
        #[serde(default)]
        source_epoch: u64,
        #[serde(default)]
        target_epoch: u64,
    },
    NodeAvailable {
        node: String,
    },
    ScaleDown {
        supplier: String,
        idle_secs: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReservationError {
    InvalidRequest(String),
    DuplicateWorkload,
    PreemptionRequired,
    NodeBusy {
        node: String,
        workloads: Vec<String>,
    },
    UnknownGrant(String),
    GrantNotDraining(String),
    StaleEpoch {
        current: u64,
        offered: u64,
    },
    UnauthorizedElastic(String),
    BudgetExhausted(String),
    ElasticTtlExceeded(String),
    NoElasticSlot(String),
}

impl fmt::Display for ReservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(f, "invalid reservation: {message}"),
            Self::DuplicateWorkload => write!(f, "workload already has a live reservation"),
            Self::PreemptionRequired => {
                write!(f, "capacity requires preemption; migrate victims first")
            }
            Self::NodeBusy { node, workloads } => write!(
                f,
                "node {node} still has protected workloads: {}",
                workloads.join(", ")
            ),
            Self::UnknownGrant(workload) => write!(f, "no reservation for {workload}"),
            Self::GrantNotDraining(workload) => {
                write!(f, "reservation for {workload} is not draining")
            }
            Self::StaleEpoch { current, offered } => write!(
                f,
                "target epoch {offered} is not newer than current epoch {current}"
            ),
            Self::UnauthorizedElastic(id) => {
                write!(f, "elastic supplier {id} has no verified authorization")
            }
            Self::BudgetExhausted(id) => write!(f, "elastic supplier {id} budget is exhausted"),
            Self::ElasticTtlExceeded(id) => {
                write!(
                    f,
                    "requested ttl exceeds elastic supplier {id} authorization"
                )
            }
            Self::NoElasticSlot(id) => write!(f, "elastic supplier {id} has no free slot"),
        }
    }
}

impl std::error::Error for ReservationError {}

/// A local, deterministic planning ledger. It does not run anything itself;
/// a Pulse action (or an operator command) calls `reconcile` and executes the
/// returned actions. The ledger only knows about workloads it granted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ledger {
    grants: BTreeMap<String, Grant>,
    next_epoch: BTreeMap<String, u64>,
    nodes: BTreeMap<String, NodeReservation>,
    providers: BTreeMap<String, ProviderUsage>,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serialize the durable planner state. Pulse owns the file and the clock;
    /// this module owns only the schema so a reconciliation can resume after a
    /// daemon restart without inventing a second scheduler or registry.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants.values()
    }

    pub fn node_reservations(&self) -> impl Iterator<Item = &NodeReservation> {
        self.nodes.values()
    }

    pub fn grant(&self, workload: &str) -> Option<&Grant> {
        self.grants.get(workload)
    }

    pub fn node_reservation(&self, node: &str) -> Option<&NodeReservation> {
        self.nodes.get(node)
    }

    pub fn provider_usage(&self, supplier: &str) -> Option<&ProviderUsage> {
        self.providers.get(supplier)
    }

    /// Plan a placement without mutating the ledger. Local nodes are considered
    /// before remote ones. A remote node that already fits is preferred over
    /// preempting a local workload, so migration is not used as an optimization.
    pub fn plan(
        &self,
        now: u64,
        request: &Request,
        nodes: &[Node],
        policy: &Policy,
    ) -> Result<Decision, ReservationError> {
        request.validate()?;
        if policy.max_observation_age_secs == 0 {
            return Err(ReservationError::InvalidRequest(
                "max_observation_age_secs must be non-zero".into(),
            ));
        }

        let mut candidates: Vec<&Node> = nodes
            .iter()
            .filter(|node| node.reservable)
            .filter(|node| node.observed_at <= now)
            .filter(|node| now.saturating_sub(node.observed_at) <= policy.max_observation_age_secs)
            .filter(|node| request.affinity != Affinity::LocalOnly || node.local)
            .collect();
        candidates.sort_by(|left, right| {
            let left_preferred = request.preferred_node.as_deref() != Some(left.id.as_str());
            let right_preferred = request.preferred_node.as_deref() != Some(right.id.as_str());
            left_preferred
                .cmp(&right_preferred)
                .then_with(|| {
                    if policy.local_first {
                        (!left.local).cmp(&(!right.local))
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| left.id.cmp(&right.id))
        });

        let mut preemption: Option<(&Node, Vec<Preemption>)> = None;
        for node in &candidates {
            if node.free().covers(request.vector) {
                return Ok(Decision {
                    placement: node_placement(node),
                    preempt: Vec::new(),
                    spend_units: 0,
                });
            }
            if preemption.is_none() {
                if let Some(victims) = self.preemption_for(node, request) {
                    preemption = Some((node, victims));
                }
            }
        }

        if let Some((node, victims)) = preemption {
            return Ok(Decision {
                placement: node_placement(node),
                preempt: victims,
                spend_units: 0,
            });
        }

        if candidates.is_empty() {
            if request.affinity == Affinity::LocalOnly {
                return Ok(Decision::blocked(BlockReason::LocalRequired));
            }
            if !nodes.is_empty()
                && nodes.iter().all(|node| {
                    node.observed_at > now
                        || now.saturating_sub(node.observed_at) > policy.max_observation_age_secs
                        || !node.reservable
                })
            {
                return Ok(Decision::blocked(BlockReason::NoFreshObservation));
            }
        }

        if request.affinity == Affinity::LocalOnly {
            return Ok(Decision::blocked(BlockReason::LocalRequired));
        }

        Ok(self.elastic_plan(request, policy))
    }

    fn preemption_for(&self, node: &Node, request: &Request) -> Option<Vec<Preemption>> {
        let free = node.free();
        let needed = request.vector.checked_sub(free)?;
        if needed.is_zero() {
            return None;
        }
        let mut victims: Vec<&Grant> = self
            .grants
            .values()
            .filter(|grant| grant.node == node.id)
            .filter(|grant| grant.state == GrantState::Active)
            .filter(|grant| grant.priority < request.priority)
            .filter(|grant| grant.migratable)
            .collect();
        victims.sort_by(|left, right| {
            left.priority
                .cmp(&right.priority)
                .then_with(|| left.expires_at.cmp(&right.expires_at))
                .then_with(|| left.workload.cmp(&right.workload))
        });
        let mut reclaimed = ResourceVector::ZERO;
        let mut chosen = Vec::new();
        for victim in victims {
            reclaimed = reclaimed.checked_add(victim.vector)?;
            chosen.push(Preemption {
                workload: victim.workload.clone(),
                priority: victim.priority,
                vector: victim.vector,
            });
            if reclaimed.covers(needed) {
                return Some(chosen);
            }
        }
        None
    }

    fn elastic_plan(&self, request: &Request, policy: &Policy) -> Decision {
        let mut unauthorized = false;
        let mut budget = false;
        let mut ttl = false;
        let mut slots = false;

        // Simulated capacity is a free dry run and is always preferred over a
        // paid provider. Real capacity is considered only when the simulation
        // has no slot, and then only with verified authorization and budget.
        for supplier in &policy.elastic {
            if !supplier.simulated {
                continue;
            }
            let usage = self.providers.get(&supplier.id);
            if usage.map_or(0, |usage| usage.active_slots) >= supplier.slot_limit {
                slots = true;
                continue;
            }
            return Decision {
                placement: Placement::Elastic {
                    supplier: supplier.id.clone(),
                    provider: supplier.provider,
                    simulated: true,
                    spend_units: 0,
                    ttl_secs: request.ttl_secs,
                },
                preempt: Vec::new(),
                spend_units: 0,
            };
        }

        for supplier in &policy.elastic {
            if supplier.simulated {
                continue;
            }
            let Some(authorization) = supplier.authorization.as_ref() else {
                unauthorized = true;
                continue;
            };
            if !authorization.is_valid() {
                unauthorized = true;
                continue;
            }
            if request.ttl_secs > authorization.max_ttl_secs {
                ttl = true;
                continue;
            }
            let usage = self
                .providers
                .get(&supplier.id)
                .cloned()
                .unwrap_or_default();
            if usage.active_slots >= supplier.slot_limit {
                slots = true;
                continue;
            }
            if usage.spent_units.saturating_add(supplier.unit_cost_units)
                > authorization.max_spend_units
            {
                budget = true;
                continue;
            }
            return Decision {
                placement: Placement::Elastic {
                    supplier: supplier.id.clone(),
                    provider: supplier.provider,
                    simulated: false,
                    spend_units: supplier.unit_cost_units,
                    ttl_secs: request.ttl_secs,
                },
                preempt: Vec::new(),
                spend_units: supplier.unit_cost_units,
            };
        }
        let reason = if unauthorized {
            BlockReason::UnauthorizedElastic
        } else if budget {
            BlockReason::BudgetExhausted
        } else if ttl {
            BlockReason::ElasticTtlExceeded
        } else if slots {
            BlockReason::NoElasticSlot
        } else {
            BlockReason::NoCapacity
        };
        Decision::blocked(reason)
    }

    /// Commit a non-preempting decision. A decision with victims is refused;
    /// the caller must drain and restore them, then plan again.
    pub fn commit(
        &mut self,
        now: u64,
        request: &Request,
        decision: &Decision,
        policy: &Policy,
    ) -> Result<Grant, ReservationError> {
        request.validate()?;
        if !decision.preempt.is_empty() {
            return Err(ReservationError::PreemptionRequired);
        }
        if self
            .grants
            .get(&request.workload)
            .is_some_and(|grant| grant.state != GrantState::Released)
        {
            return Err(ReservationError::DuplicateWorkload);
        }

        let (node, endpoint, provider) = match &decision.placement {
            Placement::Local { node, endpoint } | Placement::Remote { node, endpoint } => {
                (node.clone(), endpoint.clone(), None)
            }
            Placement::Elastic {
                supplier,
                spend_units,
                ..
            } => {
                let supplier_config = policy
                    .elastic
                    .iter()
                    .find(|candidate| &candidate.id == supplier)
                    .ok_or_else(|| ReservationError::UnauthorizedElastic(supplier.clone()))?;
                if supplier_config.simulated {
                    if *spend_units != 0 {
                        return Err(ReservationError::UnauthorizedElastic(supplier.clone()));
                    }
                } else {
                    if *spend_units != supplier_config.unit_cost_units {
                        return Err(ReservationError::UnauthorizedElastic(supplier.clone()));
                    }
                    self.authorize_elastic(now, request, supplier_config)?;
                }
                let usage = self.providers.entry(supplier.clone()).or_default();
                usage.spent_units = usage.spent_units.saturating_add(*spend_units);
                usage.active_slots = usage.active_slots.saturating_add(1);
                usage.last_used_at = Some(now);
                (
                    supplier.clone(),
                    format!("elastic://{supplier}"),
                    Some(supplier.clone()),
                )
            }
            Placement::Blocked(reason) => {
                return Err(ReservationError::InvalidRequest(format!(
                    "cannot commit a blocked placement: {reason:?}"
                )));
            }
        };

        let epoch = self.next_epoch.entry(request.workload.clone()).or_insert(0);
        *epoch = epoch.saturating_add(1);
        let grant = Grant {
            workload: request.workload.clone(),
            owner: request.owner.clone(),
            priority: request.priority,
            vector: request.vector,
            node,
            endpoint,
            epoch: *epoch,
            granted_at: now,
            expires_at: now.saturating_add(request.ttl_secs),
            provider,
            migratable: request.migratable,
            state: GrantState::Active,
            migration_target: None,
        };
        self.grants.insert(request.workload.clone(), grant.clone());
        Ok(grant)
    }

    fn authorize_elastic(
        &self,
        _now: u64,
        request: &Request,
        supplier: &ElasticSupplier,
    ) -> Result<(), ReservationError> {
        let Some(authorization) = supplier.authorization.as_ref() else {
            return Err(ReservationError::UnauthorizedElastic(supplier.id.clone()));
        };
        if !authorization.is_valid() {
            return Err(ReservationError::UnauthorizedElastic(supplier.id.clone()));
        }
        if request.ttl_secs > authorization.max_ttl_secs {
            return Err(ReservationError::ElasticTtlExceeded(supplier.id.clone()));
        }
        let usage = self
            .providers
            .get(&supplier.id)
            .cloned()
            .unwrap_or_default();
        if usage.active_slots >= supplier.slot_limit {
            return Err(ReservationError::NoElasticSlot(supplier.id.clone()));
        }
        if usage.spent_units.saturating_add(supplier.unit_cost_units)
            > authorization.max_spend_units
        {
            return Err(ReservationError::BudgetExhausted(supplier.id.clone()));
        }
        Ok(())
    }

    /// Reserve a node for a higher-priority workload (for example a live game).
    /// Only lower-priority, migratable grants owned by this ledger are
    /// evacuated. Anything protected or non-migratable blocks the reservation
    /// instead of being silently ignored.
    pub fn reserve_node(
        &mut self,
        now: u64,
        request: &NodeReservationRequest,
        nodes: &[Node],
        policy: &Policy,
    ) -> Result<Evacuation, ReservationError> {
        let NodeReservationRequest {
            node,
            owner,
            priority,
            reason,
            ttl_secs,
        } = request;
        if owner.is_empty() || owner.len() > 200 {
            return Err(ReservationError::InvalidRequest(
                "owner must be 1..=200 characters".into(),
            ));
        }
        if reason.trim().is_empty() {
            return Err(ReservationError::InvalidRequest(
                "node reservation needs a reason".into(),
            ));
        }
        if *ttl_secs == 0 || *ttl_secs > MAX_RESERVATION_TTL_SECS {
            return Err(ReservationError::InvalidRequest(format!(
                "ttl must be 1..={MAX_RESERVATION_TTL_SECS} seconds"
            )));
        }
        if self
            .nodes
            .get(node)
            .is_some_and(|reservation| reservation.expires_at > now)
        {
            return Err(ReservationError::NodeBusy {
                node: node.clone(),
                workloads: vec!["node already reserved".into()],
            });
        }

        let live: Vec<Grant> = self
            .grants
            .values()
            .filter(|grant| grant.node == *node && grant.state != GrantState::Released)
            .cloned()
            .collect();
        let mut blocked = Vec::new();
        let mut victims = Vec::new();
        for grant in live {
            if grant.priority < *priority && grant.migratable {
                victims.push(grant);
            } else {
                blocked.push(grant.workload);
            }
        }
        if !blocked.is_empty() {
            blocked.sort();
            return Err(ReservationError::NodeBusy {
                node: node.clone(),
                workloads: blocked,
            });
        }

        let filtered: Vec<Node> = nodes
            .iter()
            .filter(|candidate| &candidate.id != node)
            .cloned()
            .collect();
        let mut tasks = Vec::new();
        let mut targets: BTreeMap<String, Placement> = BTreeMap::new();
        for victim in &victims {
            let remaining = victim.expires_at.saturating_sub(now).max(1);
            let request = Request {
                workload: victim.workload.clone(),
                owner: victim.owner.clone(),
                priority: victim.priority,
                vector: victim.vector,
                ttl_secs: remaining.clamp(1, MAX_MIGRATION_SECS),
                affinity: Affinity::Any,
                preferred_node: None,
                migratable: true,
                dirty_state: false,
            };
            let decision = self.plan(now, &request, &filtered, policy)?;
            if decision.is_blocked() || !decision.preempt.is_empty() {
                blocked.push(victim.workload.clone());
                continue;
            }
            targets.insert(victim.workload.clone(), decision.placement.clone());
            tasks.push(EvacuationTask {
                workload: victim.workload.clone(),
                source: node.clone(),
                target: decision.placement,
                deadline: now.saturating_add(policy.migration_deadline_secs),
            });
        }
        if !blocked.is_empty() {
            blocked.sort();
            return Err(ReservationError::NodeBusy {
                node: node.clone(),
                workloads: blocked,
            });
        }

        let reservation = NodeReservation {
            node: node.clone(),
            owner: owner.clone(),
            priority: *priority,
            reason: reason.clone(),
            granted_at: now,
            expires_at: now.saturating_add(*ttl_secs),
        };
        for victim in &victims {
            if let Some(grant) = self.grants.get_mut(&victim.workload) {
                grant.state = GrantState::Draining;
                grant.migration_target = targets.get(&victim.workload).cloned();
            }
        }
        self.nodes.insert(node.into(), reservation.clone());
        Ok(Evacuation {
            node: node.clone(),
            reservation,
            tasks,
        })
    }

    /// Complete a migration only after the caller has restored the workload.
    /// The target epoch must advance, so an old source cannot reacquire the
    /// reservation after the placement claim has been fenced. If the target is
    /// an elastic supplier, its authorization/budget/TTL is checked again here
    /// and the slot is charged only on completion.
    pub fn complete_migration(
        &mut self,
        now: u64,
        workload: &str,
        target: &Placement,
        target_owner: &str,
        target_epoch: u64,
        policy: &Policy,
    ) -> Result<Grant, ReservationError> {
        let current = self
            .grants
            .get(workload)
            .cloned()
            .ok_or_else(|| ReservationError::UnknownGrant(workload.into()))?;
        if current.state != GrantState::Draining {
            return Err(ReservationError::GrantNotDraining(workload.into()));
        }
        if target_epoch <= current.epoch {
            return Err(ReservationError::StaleEpoch {
                current: current.epoch,
                offered: target_epoch,
            });
        }

        let remaining = current
            .expires_at
            .saturating_sub(now)
            .max(1)
            .clamp(1, MAX_MIGRATION_SECS);
        let (node, endpoint, provider, spend_units) = match target {
            Placement::Local { node, endpoint } | Placement::Remote { node, endpoint } => {
                (node.clone(), endpoint.clone(), None, 0)
            }
            Placement::Elastic {
                supplier,
                spend_units,
                ..
            } => {
                let supplier_config = policy
                    .elastic
                    .iter()
                    .find(|candidate| &candidate.id == supplier)
                    .ok_or_else(|| ReservationError::UnauthorizedElastic(supplier.clone()))?;
                if supplier_config.simulated {
                    if *spend_units != 0 {
                        return Err(ReservationError::UnauthorizedElastic(supplier.clone()));
                    }
                } else {
                    if *spend_units != supplier_config.unit_cost_units {
                        return Err(ReservationError::UnauthorizedElastic(supplier.clone()));
                    }
                    let request = Request {
                        workload: current.workload.clone(),
                        owner: target_owner.into(),
                        priority: current.priority,
                        vector: current.vector,
                        ttl_secs: remaining,
                        affinity: Affinity::Any,
                        preferred_node: None,
                        migratable: current.migratable,
                        dirty_state: false,
                    };
                    self.authorize_elastic(now, &request, supplier_config)?;
                }
                (
                    supplier.clone(),
                    format!("elastic://{supplier}"),
                    Some(supplier.clone()),
                    *spend_units,
                )
            }
            Placement::Blocked(_) => {
                return Err(ReservationError::InvalidRequest(
                    "cannot migrate to a blocked placement".into(),
                ));
            }
        };

        // Leave the old elastic supplier before charging the new one. If the
        // target is the same supplier, the existing slot is retained.
        if let Some(old) = current.provider.as_ref() {
            if Some(old) != provider.as_ref() {
                if let Some(usage) = self.providers.get_mut(old) {
                    usage.active_slots = usage.active_slots.saturating_sub(1);
                    if usage.active_slots == 0 {
                        usage.last_used_at = Some(now);
                    }
                }
            }
        }
        if let Some(new) = provider.as_ref() {
            if current.provider.as_ref() != Some(new) {
                let usage = self.providers.entry(new.clone()).or_default();
                usage.spent_units = usage.spent_units.saturating_add(spend_units);
                usage.active_slots = usage.active_slots.saturating_add(1);
                usage.last_used_at = Some(now);
            }
        }

        let grant = self
            .grants
            .get_mut(workload)
            .ok_or_else(|| ReservationError::UnknownGrant(workload.into()))?;
        grant.owner = target_owner.into();
        grant.node = node;
        grant.endpoint = endpoint;
        grant.epoch = target_epoch;
        grant.provider = provider;
        grant.state = GrantState::Active;
        grant.migration_target = None;
        grant.expires_at = now.saturating_add(grant.expires_at.saturating_sub(now).max(1));
        self.next_epoch.insert(workload.into(), target_epoch);
        Ok(grant.clone())
    }

    pub fn release(
        &mut self,
        now: u64,
        workload: &str,
        reason: ReleaseReason,
    ) -> Result<Action, ReservationError> {
        let grant = self
            .grants
            .get_mut(workload)
            .ok_or_else(|| ReservationError::UnknownGrant(workload.into()))?;
        if grant.state == GrantState::Released {
            return Ok(Action::Release {
                workload: workload.into(),
                reason,
            });
        }
        grant.state = GrantState::Released;
        let provider = grant.provider.clone();
        if let Some(provider) = provider {
            let usage = self.providers.entry(provider).or_default();
            usage.active_slots = usage.active_slots.saturating_sub(1);
            if usage.active_slots == 0 {
                usage.last_used_at = Some(now);
            }
        }
        Ok(Action::Release {
            workload: workload.into(),
            reason,
        })
    }

    /// The bounded Pulse step. It expires leases, starts drain actions for
    /// reservations whose node was taken, and only scales an elastic supplier
    /// down after its TTL plus hysteresis has elapsed with no active slots.
    pub fn reconcile(&mut self, now: u64, policy: &Policy) -> Vec<Action> {
        let mut actions = Vec::new();

        let expired: Vec<String> = self
            .grants
            .values()
            .filter(|grant| grant.state != GrantState::Released && grant.expires_at <= now)
            .map(|grant| grant.workload.clone())
            .collect();
        for workload in expired {
            if self.release(now, &workload, ReleaseReason::Expired).is_ok() {
                actions.push(Action::Release {
                    workload,
                    reason: ReleaseReason::Expired,
                });
            }
        }

        let expired_nodes: Vec<String> = self
            .nodes
            .iter()
            .filter(|(_, reservation)| reservation.expires_at <= now)
            .map(|(node, _)| node.clone())
            .collect();
        for node in expired_nodes {
            self.nodes.remove(&node);
            actions.push(Action::NodeAvailable { node });
        }

        let migrations: Vec<(String, String, u64, Option<Placement>, u64, u64)> = self
            .grants
            .values()
            .filter(|grant| matches!(grant.state, GrantState::Active | GrantState::Draining))
            .filter_map(|grant| {
                let reservation = self.nodes.get(&grant.node)?;
                if reservation.expires_at <= now
                    || reservation.priority <= grant.priority
                    || !grant.migratable
                {
                    return None;
                }
                Some((
                    grant.workload.clone(),
                    grant.node.clone(),
                    now.saturating_add(policy.migration_deadline_secs),
                    grant.migration_target.clone(),
                    grant.epoch,
                    grant.epoch.saturating_add(1),
                ))
            })
            .collect();
        for (workload, source, deadline, target, source_epoch, target_epoch) in migrations {
            if let Some(grant) = self.grants.get_mut(&workload) {
                grant.state = GrantState::Draining;
                actions.push(Action::Migrate {
                    workload,
                    source,
                    deadline,
                    target,
                    source_epoch,
                    target_epoch,
                });
            }
        }

        let suppliers: Vec<ElasticSupplier> = policy.elastic.clone();
        for supplier in suppliers {
            let usage = self.providers.entry(supplier.id.clone()).or_default();
            if usage.active_slots != 0 {
                continue;
            }
            let Some(last_used_at) = usage.last_used_at else {
                continue;
            };
            let idle = now.saturating_sub(last_used_at);
            if idle
                >= supplier
                    .scale_down_after_secs
                    .saturating_add(supplier.hysteresis_secs)
            {
                usage.last_used_at = None;
                actions.push(Action::ScaleDown {
                    supplier: supplier.id,
                    idle_secs: idle,
                });
            }
        }

        actions
    }
}

fn node_placement(node: &Node) -> Placement {
    if node.local {
        Placement::Local {
            node: node.id.clone(),
            endpoint: node.endpoint.clone(),
        }
    } else {
        Placement::Remote {
            node: node.id.clone(),
            endpoint: node.endpoint.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReceipt {
    pub scope: String,
    pub checkpoint: Digest,
    pub restored_checkpoint: Digest,
    pub records_watermark: u64,
    pub target_owner: String,
    pub target_epoch: u64,
    /// The Theseus resume token or equivalent durable resume identity.
    pub resume: String,
    pub restored_at_ms: u64,
    pub receipt: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreFailure {
    DrainNotShutdown,
    AlreadyRestored,
    CheckpointMissing,
    ForeignScope,
    CheckpointMismatch,
    TargetMismatch,
    WatermarkBehind { local: u64, restored: u64 },
    ResumeMissing,
    MissingReceipt,
    StaleReceipt,
}

/// A migration binds one drained source to one restored target. The drain
/// state machine owns every durability gate; this wrapper only adds the target
/// restore proof and refuses to call the migration complete before both exist.
#[derive(Clone, Debug)]
pub struct Migration {
    pub workload: String,
    pub source: String,
    pub target: String,
    pub target_owner: String,
    pub target_epoch: u64,
    pub deadline: u64,
    drain: Drain,
    restore: Option<RestoreReceipt>,
}

impl Migration {
    pub fn new(
        claim: &Claim,
        workload: impl Into<String>,
        target: impl Into<String>,
        target_owner: impl Into<String>,
        target_epoch: u64,
        deadline: u64,
    ) -> Result<Self, ReservationError> {
        if target_epoch <= claim.epoch {
            return Err(ReservationError::StaleEpoch {
                current: claim.epoch,
                offered: target_epoch,
            });
        }
        Ok(Self {
            workload: workload.into(),
            source: claim.endpoint.clone(),
            target: target.into(),
            target_owner: target_owner.into(),
            target_epoch,
            deadline,
            drain: Drain::new(claim, deadline),
            restore: None,
        })
    }

    pub fn drain(&self) -> &Drain {
        &self.drain
    }

    pub fn drain_mut(&mut self) -> &mut Drain {
        &mut self.drain
    }

    pub fn restored(&self) -> bool {
        self.restore.is_some()
    }

    /// Accept a restore only after a completed drain and only when the restored
    /// checkpoint, scope, target owner/epoch, Records watermark, freshness, and
    /// resume identity all match. A dirty store cannot reach this gate because
    /// the underlying drain refuses to flush it.
    pub fn restore(
        &mut self,
        now: u64,
        receipt: &RestoreReceipt,
        max_age_ms: u64,
    ) -> Result<(), RestoreFailure> {
        if self.restore.is_some() {
            return Err(RestoreFailure::AlreadyRestored);
        }
        if self.drain.phase() != &Phase::Shutdown {
            return Err(RestoreFailure::DrainNotShutdown);
        }
        let checkpoint = self
            .drain
            .checkpoint_digest()
            .ok_or(RestoreFailure::CheckpointMissing)?;
        if receipt.scope != self.drain.scope() {
            return Err(RestoreFailure::ForeignScope);
        }
        if receipt.checkpoint != checkpoint
            || receipt.restored_checkpoint != checkpoint
            || checkpoint == [0; 32]
        {
            return Err(RestoreFailure::CheckpointMismatch);
        }
        if receipt.target_owner != self.target_owner || receipt.target_epoch != self.target_epoch {
            return Err(RestoreFailure::TargetMismatch);
        }
        let local = self
            .drain
            .records_watermark()
            .ok_or(RestoreFailure::CheckpointMissing)?;
        if receipt.records_watermark < local {
            return Err(RestoreFailure::WatermarkBehind {
                local,
                restored: receipt.records_watermark,
            });
        }
        if receipt.resume.trim().is_empty() {
            return Err(RestoreFailure::ResumeMissing);
        }
        if receipt.receipt == [0; 32] {
            return Err(RestoreFailure::MissingReceipt);
        }
        if receipt.restored_at_ms > now || now.saturating_sub(receipt.restored_at_ms) > max_age_ms {
            return Err(RestoreFailure::StaleReceipt);
        }
        self.restore = Some(receipt.clone());
        Ok(())
    }
}

impl From<Failure> for RestoreFailure {
    fn from(_: Failure) -> Self {
        RestoreFailure::DrainNotShutdown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drain::{
        CheckpointEvidence, FlushEvidence, LeaseEvidence, ReplicaAck, ShutdownEvidence,
        WithdrawalEvidence,
    };
    use crate::placement::{Claim, Store};

    fn vector(cpu: u64, mem: u64) -> ResourceVector {
        ResourceVector::new(cpu, mem, 0, 0)
    }

    fn node(id: &str, local: bool, capacity: ResourceVector, used: ResourceVector) -> Node {
        Node {
            id: id.into(),
            endpoint: format!("iroh://{id}"),
            local,
            capacity,
            used,
            reservable: true,
            observed_at: 100,
        }
    }

    fn request(workload: &str, priority: Priority, vector: ResourceVector) -> Request {
        Request::new(workload, "avery@fpl.dev", priority, vector, 60)
    }

    fn policy() -> Policy {
        Policy {
            local_first: true,
            max_observation_age_secs: 120,
            migration_deadline_secs: 600,
            elastic: Vec::new(),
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

    #[test]
    fn resource_vectors_reject_overflow_and_treat_overcommit_as_full() {
        assert_eq!(vector(1, 1).checked_add(vector(u64::MAX, 0)), None);
        assert_eq!(vector(0, 0).free(vector(1, 1)), ResourceVector::ZERO);
        assert!(vector(2, 2).covers(vector(2, 1)));
        assert!(!vector(2, 1).covers(vector(2, 2)));
        assert_eq!(vector(4, 4).checked_sub(vector(1, 2)), Some(vector(3, 2)));
    }

    #[test]
    fn local_first_avoids_remote_when_local_capacity_fits() {
        let ledger = Ledger::new();
        let nodes = vec![
            node("remote-more-free", false, vector(64, 64), vector(0, 0)),
            node("local-tight", true, vector(8, 8), vector(6, 6)),
        ];
        let decision = ledger
            .plan(
                101,
                &request("build", Priority::Batch, vector(1, 1)),
                &nodes,
                &policy(),
            )
            .unwrap();
        assert_eq!(
            decision.placement,
            Placement::Local {
                node: "local-tight".into(),
                endpoint: "iroh://local-tight".into()
            }
        );
    }

    #[test]
    fn local_only_fails_closed_instead_of_using_a_remote_node() {
        let ledger = Ledger::new();
        let nodes = vec![node("remote", false, vector(64, 64), vector(0, 0))];
        let mut request = request("game", Priority::Critical, vector(1, 1));
        request.affinity = Affinity::LocalOnly;
        let decision = ledger.plan(101, &request, &nodes, &policy()).unwrap();
        assert_eq!(
            decision.placement,
            Placement::Blocked(BlockReason::LocalRequired)
        );
    }

    #[test]
    fn stale_observations_are_never_used() {
        let ledger = Ledger::new();
        let mut stale = node("stale", true, vector(64, 64), vector(0, 0));
        stale.observed_at = 1;
        let decision = ledger
            .plan(
                301,
                &request("work", Priority::Batch, vector(1, 1)),
                &[stale],
                &policy(),
            )
            .unwrap();
        assert_eq!(
            decision.placement,
            Placement::Blocked(BlockReason::NoFreshObservation)
        );
    }

    #[test]
    fn preemption_never_evicts_equal_or_higher_priority_work() {
        let mut ledger = Ledger::new();
        let mut victim = request("batch", Priority::Batch, vector(4, 4));
        victim.migratable = true;
        let capacity = vec![node("agora-one", true, vector(4, 4), vector(0, 0))];
        ledger
            .commit(
                101,
                &victim,
                &ledger.plan(101, &victim, &capacity, &policy()).unwrap(),
                &policy(),
            )
            .unwrap();
        let nodes = vec![node("agora-one", true, vector(4, 4), vector(4, 4))];

        let equal = ledger
            .plan(
                101,
                &request("other-batch", Priority::Batch, vector(1, 1)),
                &nodes,
                &policy(),
            )
            .unwrap();
        assert_eq!(equal.placement, Placement::Blocked(BlockReason::NoCapacity));
        assert!(equal.preempt.is_empty());

        let critical = request("game", Priority::Critical, vector(3, 3));
        let decision = ledger.plan(101, &critical, &nodes, &policy()).unwrap();
        assert_eq!(decision.preempt.len(), 1);
        assert_eq!(decision.preempt[0].workload, "batch");
    }

    #[test]
    fn protected_non_migratable_work_blocks_node_reservation() {
        let mut ledger = Ledger::new();
        let nodes = vec![
            node("agora-one", true, vector(8, 8), vector(4, 4)),
            node("batty", false, vector(16, 16), vector(0, 0)),
        ];
        let mut live = request("live-service", Priority::Interactive, vector(2, 2));
        live.migratable = false;
        ledger
            .commit(
                101,
                &live,
                &ledger.plan(101, &live, &nodes, &policy()).unwrap(),
                &policy(),
            )
            .unwrap();

        let error = ledger
            .reserve_node(
                101,
                &NodeReservationRequest::new(
                    "agora-one",
                    "avery@fpl.dev",
                    Priority::Critical,
                    "local gaming relief",
                    600,
                ),
                &nodes,
                &policy(),
            )
            .unwrap_err();
        assert_eq!(
            error,
            ReservationError::NodeBusy {
                node: "agora-one".into(),
                workloads: vec!["live-service".into()]
            }
        );
    }

    #[test]
    fn reserving_a_gaming_node_evacuates_only_disposable_work() {
        let mut ledger = Ledger::new();
        let nodes = vec![
            node("agora-one", true, vector(16, 16), vector(8, 8)),
            node("batty", false, vector(16, 16), vector(0, 0)),
        ];
        let mut disposable = request("render", Priority::Disposable, vector(4, 4));
        disposable.migratable = true;
        disposable.dirty_state = true;
        ledger
            .commit(
                101,
                &disposable,
                &ledger.plan(101, &disposable, &nodes, &policy()).unwrap(),
                &policy(),
            )
            .unwrap();

        let evacuation = ledger
            .reserve_node(
                101,
                &NodeReservationRequest::new(
                    "agora-one",
                    "avery@fpl.dev",
                    Priority::Critical,
                    "local gaming relief",
                    600,
                ),
                &nodes,
                &policy(),
            )
            .unwrap();
        assert_eq!(evacuation.tasks.len(), 1);
        assert_eq!(evacuation.tasks[0].workload, "render");
        assert!(matches!(
            evacuation.tasks[0].target,
            Placement::Remote { .. }
        ));
        assert_eq!(ledger.grant("render").unwrap().state, GrantState::Draining);
        assert!(matches!(
            ledger.grant("render").unwrap().migration_target,
            Some(Placement::Remote { .. })
        ));

        // A successor daemon reloads the same durable state and Pulse still
        // emits the migration with the recorded target; draining grants are
        // not stranded on restart.
        let mut successor =
            Ledger::from_json(&ledger.to_json().unwrap()).expect("reload reservation ledger");
        let actions = successor.reconcile(102, &policy());
        let migrate = actions
            .iter()
            .find_map(|action| match action {
                Action::Migrate {
                    workload,
                    source,
                    target,
                    ..
                } => Some((workload.clone(), source.clone(), target.clone())),
                _ => None,
            })
            .expect("successor reconcile emits pending migration");
        assert_eq!(migrate.0, "render");
        assert_eq!(migrate.1, "agora-one");
        assert!(matches!(migrate.2, Some(Placement::Remote { .. })));
    }

    #[test]
    fn dirty_disposable_state_survives_a_full_drain_and_restore() {
        let home = tempfile::tempdir().unwrap();
        let source_store = Store::new(home.path(), "agora-one");
        let source_claim = Claim {
            resource: "workload/render".into(),
            owner: "avery@fpl.dev".into(),
            epoch: 1,
            endpoint: "iroh://agora-one".into(),
            ttl_secs: 60,
        };
        source_store.claim_at(&source_claim, 100).unwrap();

        let mut migration =
            Migration::new(&source_claim, "render", "batty", "avery@fpl.dev", 2, 700).unwrap();
        migration.drain_mut().stop_admissions(101, true).unwrap();
        migration
            .drain_mut()
            .preserve_checkpoint(102, &checkpoint())
            .unwrap();

        let mut dirty = flush();
        dirty.vfs_dirty_bytes = 4096;
        assert_eq!(
            migration.drain_mut().flush(103, &dirty),
            Err(Failure::DirtyStore {
                vfs_dirty_bytes: 4096
            })
        );
        assert_eq!(
            migration
                .drain_mut()
                .withdraw_from_store(104, &source_store),
            Err(Failure::DirtyStore {
                vfs_dirty_bytes: 4096
            })
        );

        // A fresh attempt with the dirty bytes flushed can complete.
        let mut clean =
            Migration::new(&source_claim, "render", "batty", "avery@fpl.dev", 2, 700).unwrap();
        clean.drain_mut().stop_admissions(101, true).unwrap();
        clean
            .drain_mut()
            .preserve_checkpoint(102, &checkpoint())
            .unwrap();
        clean.drain_mut().flush(103, &flush()).unwrap();
        clean
            .drain_mut()
            .verify_replicas(
                104,
                &[
                    ReplicaAck {
                        replica: "disk-a".into(),
                        independent: true,
                        acknowledged_watermark: 41,
                        receipt: [1; 32],
                    },
                    ReplicaAck {
                        replica: "disk-b".into(),
                        independent: true,
                        acknowledged_watermark: 42,
                        receipt: [2; 32],
                    },
                ],
            )
            .unwrap();
        clean
            .drain_mut()
            .withdraw_from_store(105, &source_store)
            .unwrap();
        clean
            .drain_mut()
            .shut_down(
                106,
                &ShutdownEvidence {
                    all_leases_withdrawn: true,
                    protected_data_unsafe: false,
                },
            )
            .unwrap();
        let receipt = RestoreReceipt {
            scope: clean.drain().scope(),
            checkpoint: [7; 32],
            restored_checkpoint: [7; 32],
            records_watermark: 42,
            target_owner: "avery@fpl.dev".into(),
            target_epoch: 2,
            resume: "theseus:run/render2".into(),
            restored_at_ms: 107,
            receipt: [9; 32],
        };
        clean.restore(108, &receipt, 60_000).unwrap();
        assert!(clean.restored());

        let mut ledger = Ledger::new();
        ledger
            .commit(
                100,
                &request("render", Priority::Disposable, vector(1, 1)),
                &Decision {
                    placement: Placement::Local {
                        node: "agora-one".into(),
                        endpoint: "iroh://agora-one".into(),
                    },
                    preempt: Vec::new(),
                    spend_units: 0,
                },
                &policy(),
            )
            .unwrap();
        // Complete only the target that the restore receipt proved.
        let mut grant = ledger.grant("render").unwrap().clone();
        grant.state = GrantState::Draining;
        ledger.grants.insert("render".into(), grant);
        let migrated = ledger
            .complete_migration(
                109,
                "render",
                &Placement::Remote {
                    node: "batty".into(),
                    endpoint: "iroh://batty".into(),
                },
                "avery@fpl.dev",
                2,
                &policy(),
            )
            .unwrap();
        assert_eq!(migrated.node, "batty");
        assert_eq!(migrated.epoch, 2);
    }

    #[test]
    fn restore_rejects_foreign_scope_stale_target_and_short_watermark() {
        let claim = Claim {
            resource: "workload/render".into(),
            owner: "avery@fpl.dev".into(),
            epoch: 1,
            endpoint: "iroh://agora-one".into(),
            ttl_secs: 60,
        };
        let mut migration =
            Migration::new(&claim, "render", "batty", "avery@fpl.dev", 2, 700).unwrap();
        migration.drain_mut().stop_admissions(101, true).unwrap();
        migration
            .drain_mut()
            .preserve_checkpoint(102, &checkpoint())
            .unwrap();
        migration.drain_mut().flush(103, &flush()).unwrap();
        migration
            .drain_mut()
            .verify_replicas(
                104,
                &[
                    ReplicaAck {
                        replica: "a".into(),
                        independent: true,
                        acknowledged_watermark: 41,
                        receipt: [1; 32],
                    },
                    ReplicaAck {
                        replica: "b".into(),
                        independent: true,
                        acknowledged_watermark: 42,
                        receipt: [2; 32],
                    },
                ],
            )
            .unwrap();
        migration
            .drain_mut()
            .withdraw_leases(
                105,
                &WithdrawalEvidence {
                    leases: vec![LeaseEvidence {
                        resource: "workload/render".into(),
                        owner: "avery@fpl.dev".into(),
                        epoch: 1,
                        withdrawn: true,
                    }],
                },
            )
            .unwrap();
        migration
            .drain_mut()
            .shut_down(
                106,
                &ShutdownEvidence {
                    all_leases_withdrawn: true,
                    protected_data_unsafe: false,
                },
            )
            .unwrap();

        let good = RestoreReceipt {
            scope: migration.drain().scope(),
            checkpoint: [7; 32],
            restored_checkpoint: [7; 32],
            records_watermark: 42,
            target_owner: "avery@fpl.dev".into(),
            target_epoch: 2,
            resume: "theseus:run/render2".into(),
            restored_at_ms: 107,
            receipt: [9; 32],
        };
        let mut foreign = good.clone();
        foreign.scope = "placement/other".into();
        assert_eq!(
            migration.restore(108, &foreign, 60_000),
            Err(RestoreFailure::ForeignScope)
        );
        let mut stale = good.clone();
        stale.restored_at_ms = 1;
        assert_eq!(
            migration.restore(108, &stale, 5),
            Err(RestoreFailure::StaleReceipt)
        );
        let mut short = good.clone();
        short.records_watermark = 40;
        assert_eq!(
            migration.restore(108, &short, 60_000),
            Err(RestoreFailure::WatermarkBehind {
                local: 41,
                restored: 40
            })
        );
        migration.restore(108, &good, 60_000).unwrap();
        assert_eq!(
            migration.restore(108, &good, 60_000),
            Err(RestoreFailure::AlreadyRestored)
        );
    }

    #[test]
    fn placement_epochs_fence_the_old_source_after_restore() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::new(home.path(), "agora-one");
        let source = Claim {
            resource: "workload/render".into(),
            owner: "avery@fpl.dev".into(),
            epoch: 1,
            endpoint: "iroh://agora-one".into(),
            ttl_secs: 60,
        };
        store.claim_at(&source, 100).unwrap();
        let target = Claim {
            resource: "workload/render".into(),
            owner: "avery@fpl.dev".into(),
            epoch: 2,
            endpoint: "iroh://batty".into(),
            ttl_secs: 60,
        };
        store.claim_at(&target, 110).unwrap();
        assert!(store
            .check_at("workload/render", "avery@fpl.dev", 1, 111)
            .is_err());
        assert!(store
            .check_at("workload/render", "avery@fpl.dev", 2, 111)
            .is_ok());
        let touched = std::cell::Cell::new(false);
        assert!(store
            .with_current_claim_at("workload/render", "avery@fpl.dev", 1, 111, || {
                touched.set(true);
                Ok(())
            })
            .is_err());
        assert!(!touched.get());
    }

    #[test]
    fn unauthorized_or_over_budget_paid_capacity_is_never_planned() {
        let mut policy = policy();
        policy.elastic = vec![ElasticSupplier::authorized(
            "boat-paid",
            ProviderKind::Boat,
            Authorization {
                verified: false,
                reference: "unaudited".into(),
                max_spend_units: 10,
                max_ttl_secs: 600,
            },
            1,
            2,
        )];
        let ledger = Ledger::new();
        let decision = ledger
            .plan(
                101,
                &request("burst", Priority::Batch, vector(1, 1)),
                &[],
                &policy,
            )
            .unwrap();
        assert_eq!(
            decision.placement,
            Placement::Blocked(BlockReason::UnauthorizedElastic)
        );
        assert_eq!(decision.spend_units, 0);

        policy.elastic = vec![ElasticSupplier::authorized(
            "boat-budgeted",
            ProviderKind::Boat,
            Authorization {
                verified: true,
                reference: "budget://approved-2026-12".into(),
                max_spend_units: 1,
                max_ttl_secs: 600,
            },
            1,
            2,
        )];
        let mut ledger = Ledger::new();
        let first = request("burst", Priority::Batch, vector(1, 1));
        let decision = ledger.plan(101, &first, &[], &policy).unwrap();
        assert!(matches!(
            decision.placement,
            Placement::Elastic {
                simulated: false,
                ..
            }
        ));
        ledger.commit(101, &first, &decision, &policy).unwrap();

        let second = request("burst-2", Priority::Batch, vector(1, 1));
        let blocked = ledger.plan(101, &second, &[], &policy).unwrap();
        assert_eq!(
            blocked.placement,
            Placement::Blocked(BlockReason::BudgetExhausted)
        );
    }

    #[test]
    fn runpod_dry_run_spends_nothing_and_unapproved_runpod_is_blocked() {
        let mut policy = policy();
        policy.elastic = vec![ElasticSupplier::simulated(
            "runpod-dryrun",
            ProviderKind::Runpod,
            1,
        )];
        let mut ledger = Ledger::new();
        let burst = request("gpu-burst", Priority::Batch, vector(1, 1));
        let decision = ledger.plan(101, &burst, &[], &policy).unwrap();
        assert_eq!(
            decision.placement,
            Placement::Elastic {
                supplier: "runpod-dryrun".into(),
                provider: ProviderKind::Runpod,
                simulated: true,
                spend_units: 0,
                ttl_secs: burst.ttl_secs,
            }
        );
        ledger.commit(101, &burst, &decision, &policy).unwrap();
        assert_eq!(
            ledger.provider_usage("runpod-dryrun").unwrap().spent_units,
            0
        );

        policy.elastic = vec![ElasticSupplier::authorized(
            "runpod-unapproved",
            ProviderKind::Runpod,
            Authorization {
                verified: false,
                reference: "budget://not-approved".into(),
                max_spend_units: 10,
                max_ttl_secs: 600,
            },
            1,
            1,
        )];
        let blocked = Ledger::new().plan(101, &burst, &[], &policy).unwrap();
        assert_eq!(
            blocked.placement,
            Placement::Blocked(BlockReason::UnauthorizedElastic)
        );
        assert_eq!(blocked.spend_units, 0);
    }

    #[test]
    fn simulated_capacity_spends_nothing_and_is_chosen_first() {
        let mut policy = policy();
        policy.elastic = vec![
            ElasticSupplier::authorized(
                "boat-real",
                ProviderKind::Boat,
                Authorization {
                    verified: true,
                    reference: "budget://approved".into(),
                    max_spend_units: 5,
                    max_ttl_secs: 600,
                },
                3,
                2,
            ),
            ElasticSupplier::simulated("bob-sim", ProviderKind::Bob, 2),
        ];
        let mut ledger = Ledger::new();
        let request = request("burst", Priority::Batch, vector(1, 1));
        let decision = ledger.plan(101, &request, &[], &policy).unwrap();
        assert!(matches!(
            decision.placement,
            Placement::Elastic {
                simulated: true,
                spend_units: 0,
                ..
            }
        ));
        ledger.commit(101, &request, &decision, &policy).unwrap();
        assert_eq!(ledger.provider_usage("bob-sim").unwrap().spent_units, 0);
        assert!(ledger.provider_usage("boat-real").is_none());
    }

    #[test]
    fn ttl_scale_down_waits_for_hysteresis_and_is_emitted_once() {
        let mut policy = policy();
        let mut supplier = ElasticSupplier::simulated("bob-sim", ProviderKind::Bob, 2);
        supplier.scale_down_after_secs = 30;
        supplier.hysteresis_secs = 10;
        policy.elastic = vec![supplier];
        let mut ledger = Ledger::new();
        let request = request("burst", Priority::Batch, vector(1, 1));
        let decision = ledger.plan(100, &request, &[], &policy).unwrap();
        ledger.commit(100, &request, &decision, &policy).unwrap();

        assert!(ledger.reconcile(105, &policy).is_empty());
        let expired = ledger.reconcile(161, &policy);
        assert!(expired.iter().any(|action| matches!(
            action,
            Action::Release {
                reason: ReleaseReason::Expired,
                ..
            }
        )));
        assert!(ledger.reconcile(200, &policy).is_empty());
        let scaled = ledger.reconcile(202, &policy);
        assert!(scaled.iter().any(|action| matches!(
            action,
            Action::ScaleDown { supplier, .. } if supplier == "bob-sim"
        )));
        assert!(ledger.reconcile(230, &policy).is_empty());
    }

    #[test]
    fn node_evacuation_can_scale_a_simulated_provider_without_spend() {
        let mut policy = policy();
        policy.elastic = vec![ElasticSupplier::simulated("bob-sim", ProviderKind::Bob, 2)];
        let mut ledger = Ledger::new();
        let nodes = vec![node("agora-one", true, vector(8, 8), vector(0, 0))];
        let mut disposable = request("render", Priority::Disposable, vector(2, 2));
        disposable.migratable = true;
        ledger
            .commit(
                100,
                &disposable,
                &ledger.plan(100, &disposable, &nodes, &policy).unwrap(),
                &policy,
            )
            .unwrap();

        let evacuation = ledger
            .reserve_node(
                100,
                &NodeReservationRequest::new(
                    "agora-one",
                    "avery@fpl.dev",
                    Priority::Critical,
                    "gaming",
                    600,
                ),
                &nodes,
                &policy,
            )
            .unwrap();
        let target = evacuation.tasks[0].target.clone();
        assert!(matches!(
            target,
            Placement::Elastic {
                simulated: true,
                spend_units: 0,
                ..
            }
        ));
        let migrated = ledger
            .complete_migration(101, "render", &target, "avery@fpl.dev", 2, &policy)
            .unwrap();
        assert_eq!(migrated.node, "bob-sim");
        assert_eq!(migrated.provider.as_deref(), Some("bob-sim"));
        let usage = ledger.provider_usage("bob-sim").unwrap();
        assert_eq!(usage.spent_units, 0);
        assert_eq!(usage.active_slots, 1);
    }

    #[test]
    fn reserving_a_node_expires_and_returns_it_to_placement() {
        let mut ledger = Ledger::new();
        let nodes = vec![node("agora-one", true, vector(8, 8), vector(0, 0))];
        ledger
            .reserve_node(
                100,
                &NodeReservationRequest::new(
                    "agora-one",
                    "avery@fpl.dev",
                    Priority::Critical,
                    "gaming",
                    10,
                ),
                &nodes,
                &policy(),
            )
            .unwrap();
        assert!(ledger.reconcile(109, &policy()).is_empty());
        let actions = ledger.reconcile(111, &policy());
        assert!(actions.iter().any(|action| matches!(
            action,
            Action::NodeAvailable { node } if node == "agora-one"
        )));
        assert!(ledger.node_reservation("agora-one").is_none());
    }
}
