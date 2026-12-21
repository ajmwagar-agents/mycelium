use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const POLICY_SCHEMA: u16 = 1;
pub const MAX_UNAVAILABLE: u32 = 1;
pub const DEFAULT_EVIDENCE_MAX_AGE_SECS: u64 = 600;

pub fn default_max_unavailable() -> u32 {
    MAX_UNAVAILABLE
}

pub fn default_evidence_max_age_secs() -> u64 {
    DEFAULT_EVIDENCE_MAX_AGE_SECS
}

pub fn default_rollback_on_failure() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateWave {
    pub name: String,
    /// Site label selected by this wave; `*` matches every site.
    pub site: String,
    /// Optional explicit hostnames/node ids. Empty means every node at `site`.
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Hostnames/node ids skipped by this wave (for example the recovery anchor).
    #[serde(default)]
    pub exclude: Vec<String>,
    pub soak_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePolicy {
    pub enabled: bool,
    pub channel: String,
    pub minimum_age_secs: u64,
    pub rollout_window_secs: u64,
    pub retry_backoff_secs: u64,
    #[serde(default = "default_max_unavailable")]
    pub max_unavailable: u32,
    #[serde(default = "default_evidence_max_age_secs")]
    pub evidence_max_age_secs: u64,
    #[serde(default = "default_rollback_on_failure")]
    pub rollback_on_failure: bool,
    /// Ordered serial promotion waves. Empty means the legacy single-node
    /// policy that uses only the hash offset (kept for JSON compatibility).
    #[serde(default)]
    pub waves: Vec<UpdateWave>,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: "canary".into(),
            minimum_age_secs: 900,
            rollout_window_secs: 1800,
            retry_backoff_secs: 3600,
            max_unavailable: MAX_UNAVAILABLE,
            evidence_max_age_secs: DEFAULT_EVIDENCE_MAX_AGE_SECS,
            rollback_on_failure: true,
            waves: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicySource {
    ConfigImage(PathBuf),
    LegacyJson(PathBuf),
    Default,
}

impl PolicySource {
    pub fn describe(&self) -> String {
        match self {
            Self::ConfigImage(path) => format!("config image {}", path.display()),
            Self::LegacyJson(path) => format!("legacy JSON {}", path.display()),
            Self::Default => "built-in disabled default".into(),
        }
    }
}

fn safe_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

fn safe_site(label: &str) -> bool {
    label == "*" || safe_label(label)
}

impl UpdatePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.channel.trim().is_empty()
            || self
                .channel
                .bytes()
                .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
        {
            return Err("update channel contains unsafe characters".into());
        }
        if self.minimum_age_secs < 60 {
            return Err("automatic update minimum age must be at least 60 seconds".into());
        }
        if self.retry_backoff_secs < 300 {
            return Err("automatic update retry backoff must be at least 5 minutes".into());
        }
        if self.rollout_window_secs < 300 {
            return Err("automatic update rollout window must be at least 5 minutes".into());
        }
        if self.max_unavailable != MAX_UNAVAILABLE {
            return Err(format!(
                "update policy max_unavailable must be {MAX_UNAVAILABLE} (one node at a time)"
            ));
        }
        if self.evidence_max_age_secs < 60 || self.evidence_max_age_secs > 86_400 {
            return Err("update policy evidence_max_age must be between 60s and 24h".into());
        }
        if self.enabled && !self.rollback_on_failure {
            return Err("automatic update policy must enable rollback_on_failure".into());
        }
        let mut names = BTreeSet::new();
        for wave in &self.waves {
            if !safe_label(&wave.name) {
                return Err(format!("invalid update wave name `{}`", wave.name));
            }
            if !names.insert(wave.name.as_str()) {
                return Err(format!("duplicate update wave `{}`", wave.name));
            }
            if !safe_site(&wave.site) {
                return Err(format!(
                    "invalid site `{}` in wave `{}`",
                    wave.site, wave.name
                ));
            }
            if wave.soak_secs < 60 || wave.soak_secs > 30 * 86_400 {
                return Err(format!(
                    "wave `{}` soak must be between 60s and 30d",
                    wave.name
                ));
            }
            let mut nodes = BTreeSet::new();
            for node in &wave.nodes {
                if !safe_label(node) {
                    return Err(format!("invalid node `{node}` in wave `{}`", wave.name));
                }
                if !nodes.insert(node.as_str()) {
                    return Err(format!("duplicate node `{node}` in wave `{}`", wave.name));
                }
            }
            let mut excluded = BTreeSet::new();
            for node in &wave.exclude {
                if !safe_label(node) {
                    return Err(format!(
                        "invalid excluded node `{node}` in wave `{}`",
                        wave.name
                    ));
                }
                if !excluded.insert(node.as_str()) {
                    return Err(format!(
                        "duplicate excluded node `{node}` in wave `{}`",
                        wave.name
                    ));
                }
                if nodes.contains(node.as_str()) {
                    return Err(format!(
                        "node `{node}` is both selected and excluded in wave `{}`",
                        wave.name
                    ));
                }
            }
        }
        Ok(())
    }
}

/// A node observation used by the pure rollout gate. It intentionally contains
/// only evidence already gossiped or locally owned; policy evaluation never
/// mutates a host or invokes a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutNode {
    pub node_id: String,
    pub hostname: String,
    pub site: String,
    pub installed_digest: Option<String>,
    pub activation_state: Option<String>,
    pub activated_at: Option<u64>,
    pub last_seen: u64,
    /// Release target, e.g. `x86_64-unknown-linux-gnu` or
    /// `aarch64-apple-darwin`. A candidate digest only identifies one target's
    /// binary, so rollout gates compare digests only within the local target.
    #[serde(default)]
    pub release_target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RolloutGate {
    Disabled,
    Ready {
        wave: String,
    },
    NotTarget {
        reason: String,
    },
    Waiting {
        wave: Option<String>,
        reason: String,
    },
    Halted {
        wave: Option<String>,
        reason: String,
    },
}

impl RolloutGate {
    pub fn ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }

    pub fn reason(&self) -> String {
        match self {
            Self::Disabled => "automatic updates disabled".into(),
            Self::Ready { wave } => format!("wave `{wave}` is eligible"),
            Self::NotTarget { reason } => reason.clone(),
            Self::Waiting { reason, .. } => reason.clone(),
            Self::Halted { reason, .. } => reason.clone(),
        }
    }
}

fn matches_node_name(node: &RolloutNode, name: &str) -> bool {
    node.hostname == name || node.node_id == name
}

fn wave_selects(wave: &UpdateWave, node: &RolloutNode) -> bool {
    let site = wave.site == "*" || wave.site == node.site;
    let node_ok =
        wave.nodes.is_empty() || wave.nodes.iter().any(|name| matches_node_name(node, name));
    site && node_ok
}

fn wave_excludes(wave: &UpdateWave, node: &RolloutNode) -> bool {
    wave.exclude
        .iter()
        .any(|name| matches_node_name(node, name))
}

fn wave_matches(wave: &UpdateWave, node: &RolloutNode) -> bool {
    wave_selects(wave, node) && !wave_excludes(wave, node)
}

fn wave_targets<'a>(
    wave: &UpdateWave,
    nodes: &'a [RolloutNode],
) -> Result<Vec<&'a RolloutNode>, String> {
    if wave.nodes.is_empty() {
        return Ok(nodes
            .iter()
            .filter(|node| wave_matches(wave, node))
            .collect());
    }
    let mut selected = Vec::new();
    for name in &wave.nodes {
        let node = nodes
            .iter()
            .find(|node| matches_node_name(node, name))
            .ok_or_else(|| format!("wave `{}` names missing node `{name}`", wave.name))?;
        if wave.site != "*" && node.site != wave.site {
            return Err(format!(
                "wave `{}` node `{name}` is at site `{}` not `{}`",
                wave.name, node.site, wave.site
            ));
        }
        if wave_excludes(wave, node) {
            return Err(format!(
                "wave `{}` node `{name}` is both selected and excluded",
                wave.name
            ));
        }
        selected.push(node);
    }
    Ok(selected)
}

fn stale_evidence(node: &RolloutNode, now: u64, max_age_secs: u64) -> bool {
    node.last_seen == 0 || now.saturating_sub(node.last_seen) > max_age_secs
}

fn peer_target(node: &RolloutNode) -> Option<&str> {
    node.release_target
        .as_deref()
        .filter(|target| !target.is_empty())
}

/// Whether this peer must match the candidate digest exactly. A peer that has
/// not gossiped its target yet is treated as same-target only when its installed
/// digest already equals the candidate; otherwise there is not enough evidence
/// to rule out an unupdated same-target node, so the gate fails closed.
fn compares_to_candidate(
    node: &RolloutNode,
    local_target: &str,
    candidate_digest: &str,
) -> Result<bool, String> {
    match peer_target(node) {
        Some(target) => Ok(target == local_target),
        None if node.installed_digest.as_deref() == Some(candidate_digest) => Ok(true),
        None => Err(format!(
            "node `{}` has no release target evidence",
            node.hostname
        )),
    }
}

/// Evaluate the serial rollout policy for one local node.
///
/// Earlier waves must be fresh, active on the candidate digest, and soaked.
/// Within the local wave nodes are ordered by node id; a node waits for every
/// earlier-ranked node and refuses to overlap another activating node, which
/// gives `max_unavailable = 1` without a second scheduler.
pub fn evaluate_rollout(
    policy: &UpdatePolicy,
    nodes: &[RolloutNode],
    local_node_id: &str,
    candidate_digest: &str,
    now: u64,
) -> RolloutGate {
    if !policy.enabled {
        return RolloutGate::Disabled;
    }
    if policy.waves.is_empty() {
        return RolloutGate::Ready {
            wave: "legacy".into(),
        };
    }
    let Some(local) = nodes.iter().find(|node| node.node_id == local_node_id) else {
        return RolloutGate::Halted {
            wave: None,
            reason: format!("local node `{local_node_id}` is missing from rollout observations"),
        };
    };
    let Some(local_target) = peer_target(local) else {
        return RolloutGate::Halted {
            wave: None,
            reason: format!(
                "local node `{}` has no release target evidence",
                local.hostname
            ),
        };
    };
    let local_wave = policy
        .waves
        .iter()
        .enumerate()
        .find(|(_, wave)| wave_selects(wave, local));
    let Some((local_index, local_wave)) = local_wave else {
        return RolloutGate::NotTarget {
            reason: format!(
                "policy has no wave for site `{}` (node `{}`)",
                local.site, local.hostname
            ),
        };
    };
    if wave_excludes(local_wave, local) {
        return RolloutGate::NotTarget {
            reason: format!(
                "node `{}` is excluded from wave `{}`",
                local.hostname, local_wave.name
            ),
        };
    }

    for wave in policy.waves.iter().take(local_index) {
        let targets = match wave_targets(wave, nodes) {
            Ok(targets) => targets,
            Err(reason) => {
                return RolloutGate::Halted {
                    wave: Some(wave.name.clone()),
                    reason,
                }
            }
        };
        if targets.is_empty() {
            return RolloutGate::Halted {
                wave: Some(wave.name.clone()),
                reason: format!("earlier wave `{}` has no observed nodes", wave.name),
            };
        }
        let mut newest_activation = 0u64;
        for node in targets {
            if stale_evidence(node, now, policy.evidence_max_age_secs) {
                return RolloutGate::Halted {
                    wave: Some(wave.name.clone()),
                    reason: format!(
                        "wave `{}` node `{}` has stale evidence",
                        wave.name, node.hostname
                    ),
                };
            }
            let state = node.activation_state.as_deref().unwrap_or("");
            if state == "failed" {
                return RolloutGate::Halted {
                    wave: Some(wave.name.clone()),
                    reason: format!(
                        "wave `{}` node `{}` reported failed activation",
                        wave.name, node.hostname
                    ),
                };
            }
            let same_target = match compares_to_candidate(node, local_target, candidate_digest) {
                Ok(value) => value,
                Err(reason) => {
                    return RolloutGate::Halted {
                        wave: Some(wave.name.clone()),
                        reason: format!("wave `{}` {reason}", wave.name),
                    }
                }
            };
            if same_target {
                if node.installed_digest.as_deref() != Some(candidate_digest) || state != "active" {
                    return RolloutGate::Waiting {
                        wave: Some(wave.name.clone()),
                        reason: format!(
                            "wave `{}` node `{}` is not active on the candidate",
                            wave.name, node.hostname
                        ),
                    };
                }
            } else if state != "active" {
                // Another target cannot run this candidate digest. It still has
                // to be fresh, healthy and settled before this wave advances.
                return RolloutGate::Waiting {
                    wave: Some(wave.name.clone()),
                    reason: format!(
                        "wave `{}` node `{}` (target `{}`) is not active",
                        wave.name,
                        node.hostname,
                        peer_target(node).unwrap_or("unknown")
                    ),
                };
            }
            let Some(activated_at) = node.activated_at else {
                return RolloutGate::Halted {
                    wave: Some(wave.name.clone()),
                    reason: format!(
                        "wave `{}` node `{}` has no activated_at evidence",
                        wave.name, node.hostname
                    ),
                };
            };
            if activated_at > now {
                return RolloutGate::Halted {
                    wave: Some(wave.name.clone()),
                    reason: format!(
                        "wave `{}` node `{}` has a future activation timestamp",
                        wave.name, node.hostname
                    ),
                };
            }
            newest_activation = newest_activation.max(activated_at);
        }
        let ready_at = newest_activation.saturating_add(wave.soak_secs);
        if now < ready_at {
            return RolloutGate::Waiting {
                wave: Some(wave.name.clone()),
                reason: format!(
                    "wave `{}` soak has {}s remaining",
                    wave.name,
                    ready_at - now
                ),
            };
        }
    }

    let targets = match wave_targets(local_wave, nodes) {
        Ok(targets) => targets,
        Err(reason) => {
            return RolloutGate::Halted {
                wave: Some(local_wave.name.clone()),
                reason,
            }
        }
    };
    if !targets.iter().any(|node| node.node_id == local_node_id) {
        return RolloutGate::NotTarget {
            reason: format!(
                "node `{}` is not selected by wave `{}`",
                local.hostname, local_wave.name
            ),
        };
    }
    let mut ordered = targets;
    ordered.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    let local_rank = ordered
        .iter()
        .position(|node| node.node_id == local_node_id)
        .unwrap_or(ordered.len());
    for (rank, node) in ordered.iter().enumerate() {
        if node.node_id == local_node_id {
            continue;
        }
        if stale_evidence(node, now, policy.evidence_max_age_secs) {
            return RolloutGate::Halted {
                wave: Some(local_wave.name.clone()),
                reason: format!(
                    "wave `{}` peer `{}` has stale evidence",
                    local_wave.name, node.hostname
                ),
            };
        }
        let state = node.activation_state.as_deref().unwrap_or("");
        if state == "failed" {
            return RolloutGate::Halted {
                wave: Some(local_wave.name.clone()),
                reason: format!(
                    "wave `{}` peer `{}` reported failed activation",
                    local_wave.name, node.hostname
                ),
            };
        }
        let same_target = match compares_to_candidate(node, local_target, candidate_digest) {
            Ok(value) => value,
            Err(reason) => {
                return RolloutGate::Halted {
                    wave: Some(local_wave.name.clone()),
                    reason: format!("wave `{}` {reason}", local_wave.name),
                }
            }
        };
        if rank < local_rank {
            let ready = if same_target {
                node.installed_digest.as_deref() == Some(candidate_digest) && state == "active"
            } else {
                state == "active"
            };
            if !ready {
                return RolloutGate::Waiting {
                    wave: Some(local_wave.name.clone()),
                    reason: format!(
                        "waiting for earlier node `{}` in wave `{}`",
                        node.hostname, local_wave.name
                    ),
                };
            }
        } else if state == "activating" {
            return RolloutGate::Waiting {
                wave: Some(local_wave.name.clone()),
                reason: format!(
                    "node `{}` is already activating in wave `{}` (max_unavailable=1)",
                    node.hostname, local_wave.name
                ),
            };
        }
    }
    RolloutGate::Ready {
        wave: local_wave.name.clone(),
    }
}

// ---------------------------------------------------------------------------
// Declarative Soil config image parser (data only; never evaluated)

#[derive(Clone, Debug, PartialEq, Eq)]
enum Sexp {
    Atom(String),
    Str(String),
    List(Vec<Sexp>),
}

impl Sexp {
    fn atom(&self) -> Option<&str> {
        match self {
            Self::Atom(value) => Some(value),
            _ => None,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Atom(value) | Self::Str(value) => Some(value),
            _ => None,
        }
    }
}

struct SoilParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SoilParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn skip_space_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.bytes.get(self.pos) == Some(&b';') {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.bytes.get(self.pos) == Some(&b'#')
                && self.bytes.get(self.pos + 1) == Some(&b'|')
            {
                self.pos += 2;
                let mut depth = 1usize;
                while self.pos < self.bytes.len() && depth > 0 {
                    if self.bytes.get(self.pos) == Some(&b'#')
                        && self.bytes.get(self.pos + 1) == Some(&b'|')
                    {
                        depth += 1;
                        self.pos += 2;
                    } else if self.bytes.get(self.pos) == Some(&b'|')
                        && self.bytes.get(self.pos + 1) == Some(&b'#')
                    {
                        depth -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                if depth != 0 {
                    return Err("unterminated #| ... |# block comment".into());
                }
                continue;
            }
            return Ok(());
        }
    }

    fn parse_forms(mut self) -> Result<Vec<Sexp>, String> {
        let mut forms = Vec::new();
        loop {
            self.skip_space_and_comments()?;
            if self.pos >= self.bytes.len() {
                return Ok(forms);
            }
            forms.push(self.parse_expr()?);
        }
    }

    fn parse_expr(&mut self) -> Result<Sexp, String> {
        self.skip_space_and_comments()?;
        let Some(byte) = self.bytes.get(self.pos).copied() else {
            return Err("unexpected end of Soil form".into());
        };
        match byte {
            b'(' => self.parse_list(),
            b')' => Err("unexpected `)`".into()),
            b'"' => self.parse_string(),
            _ => self.parse_atom(),
        }
    }

    fn parse_list(&mut self) -> Result<Sexp, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_space_and_comments()?;
            match self.bytes.get(self.pos).copied() {
                None => return Err("unterminated Soil list".into()),
                Some(b')') => {
                    self.pos += 1;
                    return Ok(Sexp::List(items));
                }
                _ => items.push(self.parse_expr()?),
            }
        }
    }

    fn parse_string(&mut self) -> Result<Sexp, String> {
        self.pos += 1;
        let mut value = String::new();
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            self.pos += 1;
            match byte {
                b'"' => return Ok(Sexp::Str(value)),
                b'\\' => {
                    let Some(escaped) = self.bytes.get(self.pos).copied() else {
                        return Err("unterminated string escape".into());
                    };
                    self.pos += 1;
                    match escaped {
                        b'"' => value.push('"'),
                        b'\\' => value.push('\\'),
                        b'n' => value.push('\n'),
                        b'r' => value.push('\r'),
                        b't' => value.push('\t'),
                        other => {
                            return Err(format!("unsupported string escape \\{}", other as char))
                        }
                    }
                }
                other if other.is_ascii_control() => {
                    return Err("control character in Soil string".into())
                }
                _ => {
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len() {
                        let b = self.bytes[end];
                        if b == b'"' || b == b'\\' || b.is_ascii_control() {
                            break;
                        }
                        end += 1;
                    }
                    value.push_str(&self.text[start..end]);
                    self.pos = end;
                }
            }
        }
        Err("unterminated Soil string".into())
    }

    fn parse_atom(&mut self) -> Result<Sexp, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            if byte.is_ascii_whitespace() || matches!(byte, b'(' | b')' | b'"' | b';') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err("empty Soil atom".into());
        }
        Ok(Sexp::Atom(self.text[start..self.pos].to_owned()))
    }
}

fn parse_soil_forms(text: &str) -> Result<Vec<Sexp>, String> {
    SoilParser::new(text).parse_forms()
}

fn parse_u64(value: &Sexp, label: &str) -> Result<u64, String> {
    let text = value
        .atom()
        .ok_or_else(|| format!("{label} must be a bare integer"))?;
    text.parse::<u64>()
        .map_err(|_| format!("{label} must be a non-negative integer, got `{text}`"))
}

fn parse_bool(value: &Sexp, label: &str) -> Result<bool, String> {
    match value.atom() {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(format!("{label} must be true or false")),
    }
}

fn parse_string(value: &Sexp, label: &str) -> Result<String, String> {
    match value {
        Sexp::Str(value) => Ok(value.clone()),
        _ => Err(format!("{label} must be a quoted string")),
    }
}

pub fn parse_duration(value: &str) -> Result<u64, String> {
    if value.is_empty() {
        return Err("duration is empty".into());
    }
    if let Ok(seconds) = value.parse::<u64>() {
        return Ok(seconds);
    }
    let split = value
        .find(|character: char| !character.is_ascii_digit())
        .ok_or_else(|| format!("duration `{value}` needs an s, m, h, or d suffix"))?;
    let amount = value[..split]
        .parse::<u64>()
        .map_err(|_| format!("invalid duration `{value}`"))?;
    let multiplier = match &value[split..] {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("duration `{value}` needs an s, m, h, or d suffix")),
    };
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("duration `{value}` is too large"))
}

fn parse_duration_value(value: &Sexp, label: &str) -> Result<u64, String> {
    let raw = value
        .text()
        .ok_or_else(|| format!("{label} must be a duration string"))?;
    parse_duration(raw).map_err(|error| format!("{label}: {error}"))
}

fn parse_string_list(value: &Sexp, label: &str) -> Result<Vec<String>, String> {
    let Sexp::List(items) = value else {
        return Err(format!("{label} must be a list of strings"));
    };
    let mut result = Vec::new();
    for item in items {
        result.push(parse_string(item, label)?);
    }
    Ok(result)
}

fn entries<'a>(list: &'a [Sexp], context: &str) -> Result<Vec<(&'a str, &'a Sexp)>, String> {
    let mut result = Vec::new();
    for item in list {
        let Sexp::List(pair) = item else {
            return Err(format!("{context}: expected ( :key value ) entries"));
        };
        if pair.len() != 2 {
            return Err(format!(
                "{context}: each entry needs exactly one key and value"
            ));
        }
        let key = pair[0]
            .atom()
            .filter(|key| key.starts_with(':'))
            .ok_or_else(|| format!("{context}: entry key must be a :keyword"))?;
        result.push((key, &pair[1]));
    }
    Ok(result)
}

fn parse_wave_fields(fields: &[Sexp], index: usize) -> Result<UpdateWave, String> {
    let context = format!("wave {index}");
    let mut name = None;
    let mut site = None;
    let mut nodes = Vec::new();
    let mut exclude = Vec::new();
    let mut soak_secs = None;
    let mut seen = BTreeSet::new();
    for (key, value) in entries(fields, &context)? {
        if !seen.insert(key) {
            return Err(format!("{context}: duplicate {key}"));
        }
        match key {
            ":name" => name = Some(parse_string(value, &format!("{context} :name"))?),
            ":site" => site = Some(parse_string(value, &format!("{context} :site"))?),
            ":nodes" => nodes = parse_string_list(value, &format!("{context} :nodes"))?,
            ":exclude" => exclude = parse_string_list(value, &format!("{context} :exclude"))?,
            ":soak" => soak_secs = Some(parse_duration_value(value, &format!("{context} :soak"))?),
            other => return Err(format!("{context}: unknown key {other}")),
        }
    }
    let name = name.ok_or_else(|| format!("{context}: missing :name"))?;
    let site = site.ok_or_else(|| format!("{context}: missing :site"))?;
    let soak_secs = soak_secs.ok_or_else(|| format!("{context}: missing :soak"))?;
    Ok(UpdateWave {
        name,
        site,
        nodes,
        exclude,
        soak_secs,
    })
}

fn parse_wave_entry(pair: &[Sexp], index: usize) -> Result<UpdateWave, String> {
    if pair.len() == 2 {
        if let Sexp::List(inner) = &pair[1] {
            // Accept both compact `(:wave (:name "fpl") (:site "fpl") ...)`
            // and wrapped `(:wave ((:name "fpl") (:site "fpl") ...))` forms.
            if inner
                .first()
                .is_some_and(|item| matches!(item, Sexp::List(_)))
            {
                return parse_wave_fields(inner, index);
            }
        }
    }
    if pair.len() < 2 {
        return Err(format!("wave {index}: missing fields"));
    }
    parse_wave_fields(&pair[1..], index)
}

fn parse_policy_form(form: &Sexp) -> Result<UpdatePolicy, String> {
    let Sexp::List(items) = form else {
        return Err("update policy form must be a list".into());
    };
    let Some(head) = items.first().and_then(Sexp::atom) else {
        return Err("update policy form needs a head symbol".into());
    };
    if head != "update-policy" {
        return Err(format!("unknown Soil config form `{head}`"));
    }
    let mut policy = UpdatePolicy::default();
    let mut seen = BTreeSet::new();
    let mut schema = None;
    for item in &items[1..] {
        let Sexp::List(pair) = item else {
            return Err("update-policy: expected ( :key value ) entries".into());
        };
        let key = pair
            .first()
            .and_then(Sexp::atom)
            .filter(|key| key.starts_with(':'))
            .ok_or_else(|| "update-policy: entry key must be a :keyword".to_string())?;
        if key == ":wave" {
            policy
                .waves
                .push(parse_wave_entry(pair, policy.waves.len())?);
            continue;
        }
        if pair.len() != 2 {
            return Err(format!(
                "update-policy: each {key} entry needs exactly one value"
            ));
        }
        if !seen.insert(key) {
            return Err(format!("update-policy: duplicate {key}"));
        }
        let value = &pair[1];
        match key {
            ":schema" => schema = Some(parse_u64(value, "update-policy :schema")?),
            ":enabled" => policy.enabled = parse_bool(value, "update-policy :enabled")?,
            ":channel" => policy.channel = parse_string(value, "update-policy :channel")?,
            ":minimum-age" => {
                policy.minimum_age_secs = parse_duration_value(value, "update-policy :minimum-age")?
            }
            ":rollout-window" => {
                policy.rollout_window_secs =
                    parse_duration_value(value, "update-policy :rollout-window")?
            }
            ":retry-backoff" => {
                policy.retry_backoff_secs =
                    parse_duration_value(value, "update-policy :retry-backoff")?
            }
            ":max-unavailable" => {
                policy.max_unavailable = parse_u64(value, "update-policy :max-unavailable")?
                    .try_into()
                    .map_err(|_| "update-policy :max-unavailable is too large")?
            }
            ":evidence-max-age" => {
                policy.evidence_max_age_secs =
                    parse_duration_value(value, "update-policy :evidence-max-age")?
            }
            ":rollback-on-failure" => {
                policy.rollback_on_failure =
                    parse_bool(value, "update-policy :rollback-on-failure")?
            }
            other => return Err(format!("update-policy: unknown key {other}")),
        }
    }
    if schema != Some(u64::from(POLICY_SCHEMA)) {
        return Err(format!("update policy requires :schema {POLICY_SCHEMA}"));
    }
    for required in [
        ":enabled",
        ":channel",
        ":minimum-age",
        ":retry-backoff",
        ":rollout-window",
        ":max-unavailable",
        ":evidence-max-age",
        ":rollback-on-failure",
    ] {
        if !seen.contains(required) {
            return Err(format!("update-policy: missing required {required}"));
        }
    }
    if policy.waves.is_empty() {
        return Err("update-policy: at least one :wave is required".into());
    }
    policy.validate()?;
    Ok(policy)
}

fn parse_policy_text(text: &str, label: &str) -> Result<UpdatePolicy, String> {
    let forms = parse_soil_forms(text).map_err(|error| format!("{label}: {error}"))?;
    if forms.is_empty() {
        return Err(format!("{label}: no update-policy form"));
    }
    let mut policy = None;
    for form in &forms {
        let parsed = parse_policy_form(form).map_err(|error| format!("{label}: {error}"))?;
        if policy.is_some() {
            return Err(format!("{label}: more than one update-policy form"));
        }
        policy = Some(parsed);
    }
    policy.ok_or_else(|| format!("{label}: no update-policy form"))
}

fn soil_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let metadata =
        std::fs::symlink_metadata(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    if !metadata.file_type().is_dir() {
        return Err(format!("{} is not a config image directory", dir.display()));
    }
    let mut paths = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("soil") {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if !metadata.file_type().is_file() {
            return Err(format!(
                "{}: config image .soil entry must be a regular file",
                path.display()
            ));
        }
        paths.push(path);
    }
    paths.sort();
    if paths.is_empty() {
        return Err(format!(
            "{}: config image has no .soil files",
            dir.display()
        ));
    }
    Ok(paths)
}

pub fn load_image_dir(dir: &Path) -> Result<UpdatePolicy, String> {
    let files = soil_files(dir)?;
    let mut combined = String::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("{}: {error}", file.display()))?;
        let forms =
            parse_soil_forms(&text).map_err(|error| format!("{}: {error}", file.display()))?;
        if forms.is_empty() {
            return Err(format!("{}: no update-policy form", file.display()));
        }
        for form in forms {
            // Every top-level form must be one policy form; parsing now gives
            // precise file-level errors, while the combined pass catches a
            // second policy form split across files.
            let _ =
                parse_policy_form(&form).map_err(|error| format!("{}: {error}", file.display()))?;
        }
        combined.push_str(&text);
        combined.push('\n');
    }
    parse_policy_text(&combined, &dir.display().to_string())
}

pub fn load_source(path: &Path) -> Result<(UpdatePolicy, PolicySource), String> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.file_type().is_dir() {
        let policy = load_image_dir(path)?;
        return Ok((policy, PolicySource::ConfigImage(path.to_path_buf())));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{} is not a regular file or config image directory",
            path.display()
        ));
    }
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let policy = parse_policy_text(&text, &path.display().to_string())?;
    Ok((policy, PolicySource::ConfigImage(path.to_path_buf())))
}

/// Copy and validate a `.soil` policy file or config-image directory into the
/// host's authoritative config image directory. The previous image is retained
/// until the new directory is atomically renamed into place.
pub fn install_image(source: &Path, destination: &Path) -> Result<UpdatePolicy, String> {
    let (policy, _) = load_source(source)?;
    let dest_meta = std::fs::symlink_metadata(destination).ok();
    if let Some(meta) = &dest_meta {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "{} must be a real directory, not a file or symlink",
                destination.display()
            ));
        }
    }
    let parent = destination
        .parent()
        .ok_or_else(|| "update policy image destination has no parent".to_string())?;
    std::fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    let nonce = format!("{}-{}", std::process::id(), unix_nanos());
    let temp = parent.join(format!(".update-policy.tmp-{nonce}"));
    let backup = parent.join(format!(".update-policy.bak-{nonce}"));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir(&temp).map_err(|error| format!("{}: {error}", temp.display()))?;
    let copy_result = (|| -> Result<(), String> {
        let meta = std::fs::symlink_metadata(source)
            .map_err(|error| format!("{}: {error}", source.display()))?;
        if meta.file_type().is_dir() {
            for file in soil_files(source)? {
                let name = file
                    .file_name()
                    .ok_or_else(|| "config image .soil entry has no file name".to_string())?;
                let target = temp.join(name);
                std::fs::copy(&file, &target)
                    .map_err(|error| format!("{}: {error}", target.display()))?;
                set_owner_only(&target)?;
            }
        } else {
            let target = temp.join("policy.soil");
            std::fs::copy(source, &target)
                .map_err(|error| format!("{}: {error}", target.display()))?;
            set_owner_only(&target)?;
        }
        load_image_dir(&temp)?;
        Ok(())
    })();
    if let Err(error) = copy_result {
        let _ = std::fs::remove_dir_all(&temp);
        return Err(error);
    }
    let had_previous = destination.exists();
    if had_previous {
        if let Err(error) = std::fs::rename(destination, &backup) {
            let _ = std::fs::remove_dir_all(&temp);
            return Err(format!(
                "could not retain previous policy image {}: {error}",
                destination.display()
            ));
        }
    }
    if let Err(error) = std::fs::rename(&temp, destination) {
        if had_previous {
            let _ = std::fs::rename(&backup, destination);
        }
        let _ = std::fs::remove_dir_all(&temp);
        return Err(format!(
            "could not install policy image {}: {error}",
            destination.display()
        ));
    }
    if had_previous {
        let _ = std::fs::remove_dir_all(&backup);
    }
    Ok(policy)
}

fn set_owner_only(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(())
}

fn unix_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_policy() -> UpdatePolicy {
        let (policy, _) = load_source(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/examples/update-policy.soil"
        )))
        .unwrap();
        policy
    }

    fn node(
        id: &str,
        hostname: &str,
        site: &str,
        digest: Option<&str>,
        state: Option<&str>,
        activated_at: Option<u64>,
        last_seen: u64,
    ) -> RolloutNode {
        RolloutNode {
            node_id: id.into(),
            hostname: hostname.into(),
            site: site.into(),
            installed_digest: digest.map(str::to_owned),
            activation_state: state.map(str::to_owned),
            activated_at,
            last_seen,
            release_target: Some("x86_64-unknown-linux-gnu".into()),
        }
    }

    #[test]
    fn parses_declarative_soil_policy_example() {
        let policy = example_policy();
        assert!(policy.enabled);
        assert_eq!(policy.channel, "canary");
        assert_eq!(policy.max_unavailable, 1);
        assert!(policy.rollback_on_failure);
        assert_eq!(policy.waves.len(), 3);
        assert_eq!(policy.waves[0].name, "fpl");
        assert_eq!(policy.waves[0].exclude, vec!["pris"]);
        assert_eq!(policy.waves[1].name, "wagar-house");
        assert_eq!(policy.waves[2].name, "boat");
    }

    #[test]
    fn rejects_unknown_or_unsafe_soil_fields() {
        let base = r#"
(update-policy
  (:schema 1) (:enabled true) (:channel "canary")
  (:minimum-age "15m") (:rollback-window "30m") (:retry-backoff "1h")
  (:max-unavailable 1) (:evidence-max-age "10m") (:rollback-on-failure true)
  (:wave (:name "fpl") (:site "fpl") (:soak "1h")))
"#;
        assert!(parse_policy_text(base, "test").is_err());
        let no_wave = r#"
(update-policy
  (:schema 1) (:enabled true) (:channel "canary")
  (:minimum-age "15m") (:rollout-window "30m") (:retry-backoff "1h")
  (:max-unavailable 1) (:evidence-max-age "10m") (:rollback-on-failure true))
"#;
        assert!(parse_policy_text(no_wave, "test").is_err());
        let two = base
            .replace(":rollback-window", ":rollout-window")
            .replace("(:max-unavailable 1)", "(:max-unavailable 2)");
        assert!(parse_policy_text(&two, "test").is_err());
    }

    #[test]
    fn legacy_json_defaults_are_conservative_and_compatible() {
        let policy: UpdatePolicy = serde_json::from_str(
            r#"{"enabled":false,"channel":"canary","minimum_age_secs":900,"rollout_window_secs":1800,"retry_backoff_secs":3600}"#,
        )
        .unwrap();
        assert!(!policy.enabled);
        assert_eq!(policy.max_unavailable, 1);
        assert!(policy.waves.is_empty());
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn wave_evaluator_enforces_serial_soak_and_fresh_evidence() {
        let policy = example_policy();
        let digest = "a".repeat(64);
        let local = node(
            "000",
            "studio",
            "wagar-house",
            Some(&"b".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        let batty = node("111", "batty", "fpl", None, None, None, 5000);
        let agora = node("222", "agora", "wagar-house", None, None, None, 5000);
        let nodes = vec![local.clone(), batty.clone(), agora];
        let gate = evaluate_rollout(&policy, &nodes, "000", &digest, 5000);
        assert!(matches!(gate, RolloutGate::Waiting { .. }), "{gate:?}");

        let mut active_batty = batty.clone();
        active_batty.installed_digest = Some(digest.clone());
        active_batty.activation_state = Some("active".into());
        active_batty.activated_at = Some(900);
        let nodes = vec![
            local.clone(),
            active_batty.clone(),
            node("222", "agora", "wagar-house", None, None, None, 5000),
        ];
        let gate = evaluate_rollout(&policy, &nodes, "000", &digest, 1000);
        assert!(
            matches!(gate, RolloutGate::Waiting { .. }),
            "soak not elapsed: {gate:?}"
        );
        let gate = evaluate_rollout(&policy, &nodes, "000", &digest, 900 + 3600);
        assert!(
            matches!(gate, RolloutGate::Ready { .. }),
            "after soak: {gate:?}"
        );

        let mut stale = active_batty;
        stale.last_seen = 1;
        let gate = evaluate_rollout(&policy, &[local, stale], "000", &digest, 5000);
        assert!(matches!(gate, RolloutGate::Halted { .. }), "{gate:?}");
    }

    #[test]
    fn wave_evaluator_serializes_same_wave_and_skips_anchor() {
        let policy = example_policy();
        let digest = "c".repeat(64);
        let local = node("bbb", "agora", "wagar-house", None, None, None, 5000);
        let earlier = node("aaa", "studio", "wagar-house", None, None, None, 5000);
        let batty = node(
            "ddd",
            "batty",
            "fpl",
            Some(&digest),
            Some("active"),
            Some(100),
            5000,
        );
        let pris = node(
            "eee",
            "pris",
            "fpl",
            Some(&"d".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        let nodes = vec![local.clone(), earlier.clone(), batty, pris];
        let gate = evaluate_rollout(&policy, &nodes, "bbb", &digest, 5000);
        assert!(matches!(gate, RolloutGate::Waiting { .. }), "{gate:?}");

        let mut earlier_active = earlier;
        earlier_active.installed_digest = Some(digest.clone());
        earlier_active.activation_state = Some("active".into());
        earlier_active.activated_at = Some(100);
        let nodes = vec![
            local.clone(),
            earlier_active,
            node(
                "ddd",
                "batty",
                "fpl",
                Some(&digest),
                Some("active"),
                Some(100),
                5000,
            ),
            node(
                "eee",
                "pris",
                "fpl",
                Some(&"d".repeat(64)),
                Some("active"),
                Some(100),
                5000,
            ),
        ];
        let gate = evaluate_rollout(&policy, &nodes, "bbb", &digest, 5000);
        assert!(matches!(gate, RolloutGate::Ready { .. }), "{gate:?}");

        // A lower-ranked node activating, not yet active, blocks the higher one.
        let mut activating = nodes[1].clone();
        activating.activation_state = Some("activating".into());
        activating.installed_digest = None;
        let gate = evaluate_rollout(
            &policy,
            &[
                local.clone(),
                activating,
                node(
                    "ddd",
                    "batty",
                    "fpl",
                    Some(&digest),
                    Some("active"),
                    Some(100),
                    5000,
                ),
                node(
                    "eee",
                    "pris",
                    "fpl",
                    Some(&"d".repeat(64)),
                    Some("active"),
                    Some(100),
                    5000,
                ),
            ],
            "bbb",
            &digest,
            5000,
        );
        assert!(matches!(gate, RolloutGate::Waiting { .. }), "{gate:?}");
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn local_wave_excludes_anchor_and_unknown_site_is_not_target() {
        let policy = example_policy();
        let digest = "e".repeat(64);
        let pris = node("a", "pris", "fpl", None, None, None, 1000);
        let gate = evaluate_rollout(&policy, &[pris], "a", &digest, 1000);
        assert!(matches!(gate, RolloutGate::NotTarget { .. }), "{gate:?}");
        let mystery = node("m", "mystery", "unknown-site", None, None, None, 1000);
        let gate = evaluate_rollout(&policy, &[mystery], "m", &digest, 1000);
        assert!(matches!(gate, RolloutGate::NotTarget { .. }), "{gate:?}");
    }

    #[test]
    fn mixed_target_peers_are_gated_without_digest_equality() {
        let policy = example_policy();
        let candidate = "a".repeat(64);
        let mut local = node(
            "000",
            "studio",
            "wagar-house",
            Some(&"b".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        local.release_target = Some("aarch64-apple-darwin".into());
        let mut batty = node(
            "111",
            "batty",
            "fpl",
            Some(&"c".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        batty.release_target = Some("x86_64-unknown-linux-gnu".into());
        let mut spark = node(
            "222",
            "spark",
            "fpl",
            Some(&"d".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        spark.release_target = Some("aarch64-unknown-linux-gnu".into());

        let nodes = vec![local.clone(), batty.clone(), spark.clone()];
        let gate = evaluate_rollout(&policy, &nodes, "000", &candidate, 1000);
        assert!(matches!(gate, RolloutGate::Waiting { .. }), "{gate:?}");
        let gate = evaluate_rollout(&policy, &nodes, "000", &candidate, 5000);
        assert!(matches!(gate, RolloutGate::Ready { .. }), "{gate:?}");

        let mut activating = spark.clone();
        activating.activation_state = Some("activating".into());
        let gate = evaluate_rollout(
            &policy,
            &[local.clone(), batty.clone(), activating],
            "000",
            &candidate,
            5000,
        );
        assert!(matches!(gate, RolloutGate::Waiting { .. }), "{gate:?}");

        let mut failed = spark.clone();
        failed.activation_state = Some("failed".into());
        let gate = evaluate_rollout(
            &policy,
            &[local.clone(), batty.clone(), failed],
            "000",
            &candidate,
            5000,
        );
        assert!(matches!(gate, RolloutGate::Halted { .. }), "{gate:?}");

        let mut stale = spark;
        stale.last_seen = 1;
        let gate = evaluate_rollout(&policy, &[local, batty, stale], "000", &candidate, 5000);
        assert!(matches!(gate, RolloutGate::Halted { .. }), "{gate:?}");
    }

    #[test]
    fn missing_target_evidence_fails_closed() {
        let policy = example_policy();
        let candidate = "a".repeat(64);
        let mut local = node(
            "000",
            "studio",
            "wagar-house",
            Some(&"b".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        local.release_target = Some("aarch64-apple-darwin".into());
        let batty = node(
            "111",
            "batty",
            "fpl",
            Some(&"c".repeat(64)),
            Some("active"),
            Some(100),
            5000,
        );
        let mut unknown = batty;
        unknown.release_target = None;
        let gate = evaluate_rollout(
            &policy,
            &[local.clone(), unknown.clone()],
            "000",
            &candidate,
            5000,
        );
        assert!(matches!(gate, RolloutGate::Halted { .. }), "{gate:?}");

        // Matching the candidate digest is enough to prove same-target when the
        // older peer has not gossiped a target label yet.
        let mut proven = unknown;
        proven.installed_digest = Some(candidate.clone());
        let gate = evaluate_rollout(&policy, &[local, proven], "000", &candidate, 5000);
        assert!(matches!(gate, RolloutGate::Ready { .. }), "{gate:?}");
    }

    #[test]
    fn config_image_installation_is_validated_and_atomic() {
        let root = std::env::temp_dir().join(format!(
            "mycelium-policy-image-{}-{}",
            std::process::id(),
            unix_nanos()
        ));
        let source_dir = root.join("source");
        let destination = root.join("installed");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(
            source_dir.join("policy.soil"),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/examples/update-policy.soil"
            )),
        )
        .unwrap();
        let policy = install_image(&source_dir, &destination).unwrap();
        assert!(policy.enabled);
        let loaded = load_image_dir(&destination).unwrap();
        assert_eq!(loaded, policy);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
