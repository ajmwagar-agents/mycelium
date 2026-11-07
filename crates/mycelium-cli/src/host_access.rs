//! Linux host enforcement. Gossip is an untrusted carrier: privileged decisions
//! are recomputed from signatures, root-owned trust configuration and local time.
//! No peer identity or daemon-provided `active` flag conveys grant authority.
use mycelium_peer_protocol::identity::fleet_from_scope;
use mycelium_peer_protocol::{AccessRecord, AccessStatement, AuthorityRecord, UnixId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    version: u32,
    pub(crate) authority_roots: BTreeSet<String>,
    #[serde(default)]
    legacy_access_keys: BTreeSet<String>,
    #[serde(default)]
    pub(crate) legacy_release_keys: BTreeSet<String>,
    accepted_roles: BTreeSet<String>,
    #[serde(default)]
    sudo_roles: BTreeSet<String>,
    ca_public: String,
    /// The host only accepts signed UID/GIDs inside this fleet-owned range.
    #[serde(default = "default_unix_id_min")]
    unix_id_min: u32,
    #[serde(default = "default_unix_id_max")]
    unix_id_max: u32,
    /// PAM account checks only; authentication stacks/passwords remain intact.
    #[serde(default)]
    pam_services: BTreeSet<String>,
    /// How the set of trusted SSH user CAs is derived. `legacy` (default) uses
    /// `ca_public` verbatim; `delegated` materializes the active root-authorized
    /// `ssh_user_ca` delegates into a derived file.
    #[serde(default)]
    ssh_ca: SshCaPolicy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SshCaPolicy {
    #[serde(default)]
    mode: SshCaMode,
    /// During migration keep the CA already installed at `ca_public` trusted
    /// alongside the delegates, so enabling delegated mode cannot lock out
    /// existing sessions. Turn off once the old CA is retired.
    #[serde(default = "default_true")]
    keep_installed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SshCaMode {
    #[default]
    Legacy,
    Delegated,
}

impl SshCaMode {
    fn as_str(self) -> &'static str {
        match self {
            SshCaMode::Legacy => "legacy",
            SshCaMode::Delegated => "delegated",
        }
    }
}

fn default_true() -> bool {
    true
}

impl Default for SshCaPolicy {
    fn default() -> Self {
        Self {
            mode: SshCaMode::Legacy,
            keep_installed: true,
        }
    }
}

fn default_unix_id_min() -> u32 {
    3000
}

fn default_unix_id_max() -> u32 {
    5999
}

#[derive(Debug, Serialize)]
struct Plan {
    accounts: BTreeMap<String, BTreeSet<String>>,
    ssh_principals: BTreeMap<String, BTreeSet<String>>,
    sudo_users: BTreeSet<String>,
    managed_users: BTreeSet<String>,
    /// Present only for accounts whose grant carries an authority-signed ID.
    unix_ids: BTreeMap<String, UnixId>,
    /// Fleet scopes seen on active grants. Empty means legacy single-fleet
    /// grants only; a mix of legacy and fleet-scoped grants is refused below.
    fleets: BTreeSet<String>,
    sudoers: String,
    pam_access: String,
    ssh_ca_mode: String,
    ssh_ca_source: String,
    ssh_user_cas: Vec<SshCaSummary>,
}

/// Read-only projection of an active `ssh_user_ca` delegation for `plan`.
#[derive(Debug, Serialize)]
struct SshCaSummary {
    subject: String,
    delegation_id: String,
    roles: BTreeSet<String>,
    unix_users: BTreeSet<String>,
    not_after: u64,
}

fn atom(s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || !s.as_bytes()[0].is_ascii_lowercase()
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
        || s == "root"
    {
        return Err(format!("unsafe managed account/role `{s}`"));
    }
    Ok(())
}

fn validate(policy: &Policy) -> Result<(), String> {
    if policy.version != 1
        || policy.accepted_roles.is_empty()
        || (policy.authority_roots.is_empty() && policy.legacy_access_keys.is_empty())
        || !policy.sudo_roles.is_subset(&policy.accepted_roles)
    {
        return Err("host policy requires version 1, trusted issuers, accepted roles and sudo roles contained in accepted roles".into());
    }
    for value in policy.accepted_roles.iter().chain(&policy.sudo_roles) {
        atom(value)?;
    }
    if !Path::new(&policy.ca_public).is_absolute() {
        return Err("SSH CA public path must be absolute".into());
    }
    if policy.unix_id_min < 1000
        || policy.unix_id_max < policy.unix_id_min
        || policy.unix_id_max == u32::MAX
    {
        return Err(
            "unix_id_min/unix_id_max must be a non-empty range starting at 1000 or above".into(),
        );
    }
    for key in policy
        .authority_roots
        .iter()
        .chain(&policy.legacy_access_keys)
        .chain(&policy.legacy_release_keys)
    {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid public authority key".into());
        }
    }
    for service in &policy.pam_services {
        if !matches!(service.as_str(), "sshd" | "sudo") {
            return Err("PAM account enforcement supports sshd and sudo only".into());
        }
    }
    Ok(())
}

fn derive(
    policy: &Policy,
    access: &Value,
    authority: &Value,
    previous: BTreeSet<String>,
    now: u64,
) -> Result<(Plan, Value), String> {
    validate(policy)?;
    let authority_records: Vec<AuthorityRecord> = authority
        .as_array()
        .ok_or("authority snapshot must be an array")?
        .iter()
        .map(|v| {
            serde_json::from_value(v.clone()).map_err(|e| format!("decode authority record: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let empty = BTreeSet::new();
    let resolver = myceliumd::authority::AuthorityResolver::new(
        &policy.authority_roots,
        &policy.legacy_access_keys,
        &empty,
        &authority_records,
        now,
    );
    // Delegated SSH CA trust is derived from the same verified authority graph.
    // An unconstrained or absent delegation fails closed rather than silently
    // trusting the legacy CA forever.
    let ssh_user_cas = if policy.ssh_ca.mode == SshCaMode::Delegated {
        resolver.ssh_user_cas()
    } else {
        Vec::new()
    };
    if policy.ssh_ca.mode == SshCaMode::Delegated
        && ssh_user_cas.is_empty()
        && !policy.ssh_ca.keep_installed
    {
        return Err(
            "delegated SSH CA mode has no active ssh_user_ca delegation and keep_installed is false; refusing to leave SSH with no trusted CA"
                .into(),
        );
    }
    let ssh_ca_source = match policy.ssh_ca.mode {
        SshCaMode::Legacy => policy.ca_public.clone(),
        SshCaMode::Delegated => "/var/lib/mycelium/access/ssh-user-ca.pub".to_string(),
    };
    let mut records = Vec::new();
    let mut retained_grants = Vec::new();
    let mut retained_revocations = Vec::new();
    for (field, wrapped) in [("grants", true), ("revocations", false)] {
        for value in access[field]
            .as_array()
            .ok_or("missing access snapshot records")?
        {
            let record: AccessRecord = serde_json::from_value(if wrapped {
                value["record"].clone()
            } else {
                value.clone()
            })
            .map_err(|e| format!("decode access record: {e}"))?;
            let authorized = resolver.access(&record.signer).authorized;
            if let Err(error) = record.verify() {
                if authorized {
                    return Err(format!("invalid trusted access signature: {error}"));
                }
                continue;
            }
            if wrapped {
                retained_grants.push(serde_json::json!({"record":record}));
            } else {
                retained_revocations.push(serde_json::json!(record));
            }
            if !authorized {
                continue;
            }
            records.push(record);
        }
    }
    if records.is_empty() && previous.is_empty() {
        return Err("no verified access evidence; refusing host changes".into());
    }
    let mut accounts = BTreeMap::<String, BTreeSet<String>>::new();
    let mut unix_ids_out = BTreeMap::<String, UnixId>::new();
    let mut active_fleets = BTreeSet::new();
    let mut legacy_active = false;
    let mut sudo_expiries = BTreeMap::<String, u64>::new();
    let mut ssh_principals = BTreeMap::<String, BTreeSet<String>>::new();
    let mut verified = Vec::new();
    let revocations: Vec<_> = records.iter().filter(|r| matches!(&r.statement, AccessStatement::Revoke {revoked_at, ..} if *revoked_at <= now)).collect();
    for record in &records {
        let AccessStatement::Grant {
            principal,
            roles,
            scopes,
            unix_users,
            unix_ids: grant_ids,
            not_before,
            not_after,
            ..
        } = &record.statement
        else {
            continue;
        };
        let active = *not_before <= now
            && now < *not_after
            && !revocations
                .iter()
                .any(|r| r.statement.revokes(&record.statement));
        let revoked_by: Vec<_> = revocations
            .iter()
            .filter(|r| r.statement.revokes(&record.statement))
            .collect();
        verified.push(
            serde_json::json!({"active": active, "record": record, "revoked_by": revoked_by}),
        );
        if !active {
            continue;
        }
        let mut grant_fleets = BTreeSet::new();
        for scope in scopes {
            match fleet_from_scope(scope) {
                Ok(Some(fleet)) => {
                    grant_fleets.insert(fleet.as_str().to_owned());
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(format!(
                        "grant `{principal}` has invalid fleet scope `{scope}`: {error}"
                    ))
                }
            }
        }
        if grant_fleets.len() > 1 {
            return Err(format!(
                "grant `{principal}` carries more than one fleet scope; refusing ambiguous host access"
            ));
        }
        if grant_fleets.is_empty() {
            legacy_active = true;
        } else {
            active_fleets.extend(grant_fleets);
        }
        let roles: BTreeSet<_> = roles
            .iter()
            .filter(|r| policy.accepted_roles.contains(*r))
            .cloned()
            .collect();
        if roles.is_empty() {
            continue;
        }
        for (user, id) in grant_ids {
            if !unix_users.iter().any(|candidate| candidate == user) {
                return Err(format!(
                    "grant `{principal}` carries unix_ids for `{user}`, which is not a unix_user"
                ));
            }
            if id.uid < policy.unix_id_min
                || id.uid > policy.unix_id_max
                || id.gid < policy.unix_id_min
                || id.gid > policy.unix_id_max
                || id.uid == u32::MAX
                || id.gid == u32::MAX
            {
                return Err(format!(
                    "grant `{principal}` gives `{user}` uid/gid {uid}:{gid}, outside the host's signed-ID range {min}..={max}",
                    uid = id.uid,
                    gid = id.gid,
                    min = policy.unix_id_min,
                    max = policy.unix_id_max
                ));
            }
            if let Some((other, _)) = unix_ids_out
                .iter()
                .find(|(candidate, existing)| *candidate != user && existing.uid == id.uid)
            {
                return Err(format!(
                    "signed uid {} is assigned to both `{other}` and `{user}`",
                    id.uid
                ));
            }
            if let Some((other, _)) = unix_ids_out
                .iter()
                .find(|(candidate, existing)| *candidate != user && existing.gid == id.gid)
            {
                return Err(format!(
                    "signed gid {} is assigned to both `{other}` and `{user}`",
                    id.gid
                ));
            }
            match unix_ids_out.get(user) {
                Some(existing) if existing != id => {
                    return Err(format!(
                        "conflicting signed uid/gid for `{user}`: {0}:{1} vs {2}:{3}",
                        existing.uid, existing.gid, id.uid, id.gid
                    ))
                }
                Some(_) => {}
                None => {
                    unix_ids_out.insert(user.clone(), *id);
                }
            }
        }
        for user in unix_users {
            atom(user)?;
            accounts
                .entry(user.clone())
                .or_default()
                .extend(roles.clone());
            ssh_principals.entry(user.clone()).or_default().extend(
                roles
                    .iter()
                    .map(|role| mycelium_peer_protocol::ssh_role_principal(principal, role)),
            );
            if !roles.is_disjoint(&policy.sudo_roles) {
                let expiry = (*not_after).min(now.saturating_add(300));
                sudo_expiries
                    .entry(user.clone())
                    .and_modify(|at| *at = (*at).max(expiry))
                    .or_insert(expiry);
            }
        }
    }
    if legacy_active && !active_fleets.is_empty() {
        return Err(
            "mixed legacy and fleet-scoped access grants; complete the fleet migration before applying host access"
                .into(),
        );
    }
    for user in &previous {
        atom(user)?;
    }
    let mut managed_users = previous;
    managed_users.extend(accounts.keys().cloned());
    let sudo_users: BTreeSet<_> = accounts
        .iter()
        .filter(|(_, roles)| !roles.is_disjoint(&policy.sudo_roles))
        .map(|(u, _)| u.clone())
        .collect();
    let mut sudoers =
        "# Managed by Mycelium from verified active grants; do not edit.\n".to_owned();
    for user in &sudo_users {
        let expiry = time::OffsetDateTime::from_unix_timestamp(
            i64::try_from(sudo_expiries[user]).map_err(|_| "sudo lease timestamp overflow")?,
        )
        .map_err(|e| e.to_string())?
        .format(time::macros::format_description!(
            "[year][month][day][hour][minute][second]Z"
        ))
        .map_err(|e| e.to_string())?;
        // Reuse the bounded-sudo lease design without a second policy loop.
        sudoers.push_str(&format!(
            "{user} ALL=(ALL:ALL) NOTAFTER={expiry} NOPASSWD: ALL\n"
        ));
    }
    let mut pam_access =
        "# Managed account authorization only; unmanaged accounts unchanged.\n".to_owned();
    for user in accounts.keys() {
        pam_access.push_str(&format!("+ : {user} : ALL\n"));
    }
    for user in &managed_users {
        pam_access.push_str(&format!("- : {user} : ALL\n"));
    }
    pam_access.push_str("+ : ALL : ALL\n");
    let sanitized = serde_json::json!({"grants": verified, "revocations": revocations,
        "_retained": {"grants": retained_grants, "revocations": retained_revocations}});
    Ok((
        Plan {
            accounts,
            ssh_principals,
            sudo_users,
            managed_users,
            unix_ids: unix_ids_out,
            fleets: active_fleets,
            sudoers,
            pam_access,
            ssh_ca_mode: policy.ssh_ca.mode.as_str().to_string(),
            ssh_ca_source,
            ssh_user_cas: ssh_user_cas
                .into_iter()
                .map(|ca| SshCaSummary {
                    subject: ca.subject,
                    delegation_id: ca.delegation_id,
                    roles: ca.roles,
                    unix_users: ca.unix_users,
                    not_after: ca.not_after,
                })
                .collect(),
        },
        sanitized,
    ))
}

/// Reject user-owned binaries, policies and writable/symlinked path ancestors.
#[cfg(unix)]
pub(crate) fn protected(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() {
        return Err("privileged paths must be absolute".into());
    }
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| format!("inspect {}: {e}", ancestor.display()))?;
        if meta.file_type().is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "privileged path must be root-owned, non-writable and not symlinked: {}",
                ancestor.display()
            ));
        }
    }
    Ok(())
}

fn command(program: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn install(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    protected(path.parent().ok_or("missing destination parent")?)?;
    if path.exists() {
        protected(path)?;
    }
    let staged = path.with_extension(format!("mycelium-staging-{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .map_err(|e| e.to_string())?;
    let result = (|| {
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        fs::rename(&staged, path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(staged);
    }
    result
}

pub fn run(args: &[String], access: &Value, authority: &Value) -> Result<Vec<String>, String> {
    let action = args.first().map(String::as_str).unwrap_or("");
    if !matches!(action, "plan" | "apply" | "install-timer") {
        return Err("access host needs plan or apply --policy ROOT-OWNED.json [--write]".into());
    }
    let path = args
        .windows(2)
        .find(|w| w[0] == "--policy")
        .map(|w| Path::new(&w[1]))
        .ok_or("missing --policy")?;
    protected(path)?;
    let policy: Policy = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    validate(&policy)?;
    if action == "install-timer" {
        return install_timer(args, path);
    }
    let _lock = if action == "apply" && !args.iter().any(|a| a == "--dry-run") {
        if !args.iter().any(|a| a == "--write") {
            return Err("host apply requires --write".into());
        }
        if !cfg!(target_os = "linux") {
            return Err("host apply currently supports Linux only".into());
        }
        crate::ssh_access::require_root("host grant enforcement")?;
        protected(&std::env::current_exe().map_err(|e| e.to_string())?)?;
        protected(Path::new("/var/lib"))?;
        let base = Path::new("/var/lib/mycelium/access");
        fs::create_dir_all(base).map_err(|e| e.to_string())?;
        protected(base)?;
        let lock_path = base.join("reconcile.lock");
        if lock_path.exists() {
            protected(&lock_path)?;
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| e.to_string())?;
        file.try_lock()
            .map_err(|e| format!("another host reconciliation holds the lock: {e}"))?;
        Some(file)
    } else {
        None
    };
    let state_path = Path::new("/var/lib/mycelium/access/managed-users.json");
    let previous = if state_path.exists() {
        protected(state_path)?;
        serde_json::from_slice(&fs::read(state_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        BTreeSet::new()
    };
    // Retain evidence outside the daemon's writable home. A carrier cannot
    // resurrect a grant by omitting an already-observed signed revocation.
    let evidence_path = Path::new("/var/lib/mycelium/access/evidence.json");
    let mut retained_access = if access.is_null() {
        serde_json::json!({"grants":[],"revocations":[]})
    } else {
        access.clone()
    };
    let mut retained_authority = if authority.is_null() {
        serde_json::json!([])
    } else {
        authority.clone()
    };
    if !retained_access["grants"].is_array()
        || !retained_access["revocations"].is_array()
        || !retained_authority.is_array()
    {
        eprintln!("mycelium: malformed carrier snapshot; enforcing retained signed evidence only");
        retained_access = serde_json::json!({"grants":[],"revocations":[]});
        retained_authority = serde_json::json!([]);
    }
    let mut cached_evidence = None;
    if evidence_path.exists() {
        protected(evidence_path)?;
        let retained: Value =
            serde_json::from_slice(&fs::read(evidence_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        cached_evidence = Some(retained.clone());
        for field in ["grants", "revocations"] {
            let entries = retained_access[field]
                .as_array_mut()
                .ok_or("invalid access snapshot")?;
            for item in retained["access"][field]
                .as_array()
                .ok_or("invalid retained access evidence")?
            {
                if !entries.contains(item) {
                    entries.push(item.clone());
                }
            }
        }
        let entries = retained_authority
            .as_array_mut()
            .ok_or("invalid authority snapshot")?;
        for item in retained["authority"]
            .as_array()
            .ok_or("invalid retained authority evidence")?
        {
            if !entries.contains(item) {
                entries.push(item.clone());
            }
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let result = derive(
        &policy,
        &retained_access,
        &retained_authority,
        previous.clone(),
        now,
    );
    let (plan, verified) = match result {
        Ok(result) => result,
        Err(error) => {
            let Some(cached) = cached_evidence else {
                return Err(error);
            };
            eprintln!("mycelium: invalid fresh access evidence ({error}); enforcing root-retained signed evidence only");
            retained_authority = cached["authority"].clone();
            derive(
                &policy,
                &cached["access"],
                &retained_authority,
                previous.clone(),
                now,
            )?
        }
    };
    let desired: BTreeMap<String, Option<crate::host_accounts::AccountId>> = plan
        .accounts
        .keys()
        .map(|user| {
            (
                user.clone(),
                plan.unix_ids
                    .get(user)
                    .map(|id| crate::host_accounts::AccountId {
                        uid: id.uid,
                        gid: id.gid,
                    }),
            )
        })
        .collect();
    if action == "plan" || args.iter().any(|a| a == "--dry-run") {
        let mut view = serde_json::to_value(&plan).map_err(|e| e.to_string())?;
        if cfg!(target_os = "linux") {
            view["account_actions"] =
                serde_json::to_value(crate::host_accounts::plan_for(&desired, &previous)?)
                    .map_err(|e| e.to_string())?;
        }
        return Ok(vec![
            serde_json::to_string_pretty(&view).map_err(|e| e.to_string())?
        ]);
    }
    if !args.iter().any(|a| a == "--write") {
        return Err("host apply requires --write".into());
    }
    if !cfg!(target_os = "linux") {
        return Err("host apply currently supports Linux only".into());
    }
    crate::ssh_access::require_root("host grant enforcement")?;
    protected(&std::env::current_exe().map_err(|e| e.to_string())?)?;
    protected(Path::new(&policy.ca_public))?;
    // Apply account creation/enablement before the SSH bundle, and defer
    // disablement until after principals, sudo and PAM have been replaced.
    let account_actions = crate::host_accounts::plan_for(&desired, &previous)?;
    let (enable_actions, disable_actions): (Vec<_>, Vec<_>) = account_actions
        .into_iter()
        .partition(|action| !matches!(action, crate::host_accounts::Action::Disable { .. }));
    let account_log = crate::host_accounts::apply(&enable_actions)?;
    let base = Path::new("/var/lib/mycelium/access");
    protected(Path::new("/var/lib"))?;
    fs::create_dir_all(base).map_err(|e| e.to_string())?;
    protected(base)?;
    let staged_sudo = base.join("sudoers-candidate");
    install(&staged_sudo, plan.sudoers.as_bytes(), 0o440)?;
    command(
        "visudo",
        &["-cf", staged_sudo.to_str().ok_or("non-UTF8 path")?],
    )?;
    for user in plan.accounts.keys() {
        let output = Command::new("id")
            .args(["-u", user])
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "0" {
            return Err(format!("refusing to manage UID 0 alias {user}"));
        }
    }
    // Preflight every PAM stack before changing accounts or SSH policy.
    let old_marker = "account required pam_access.so accessfile=/etc/security/mycelium-access.conf";
    let bootstrap = Path::new("/usr/local/libexec/mycelium-access/mycelium");
    if !policy.pam_services.is_empty() {
        protected(bootstrap)?;
    }
    if !path
        .to_string_lossy()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
    {
        return Err("PAM policy path must be a safe absolute path atom".into());
    }
    let marker = format!(
        "account required pam_exec.so quiet seteuid {} access host pam-check --policy {}",
        bootstrap.display(),
        path.display()
    );
    let mut pam = Vec::new();
    for service in &policy.pam_services {
        let module_present = [
            "/usr/lib/security/pam_exec.so",
            "/usr/lib/x86_64-linux-gnu/security/pam_exec.so",
            "/usr/lib/aarch64-linux-gnu/security/pam_exec.so",
            "/lib/security/pam_exec.so",
        ]
        .iter()
        .any(|p| Path::new(p).is_file());
        if !module_present {
            return Err("pam_exec.so unavailable; no host changes made".into());
        }
        let path = format!("/etc/pam.d/{service}");
        protected(Path::new(&path))?;
        let old = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let backup = format!("{path}.mycelium-pre");
        if !Path::new(&backup).exists() {
            install(Path::new(&backup), old.as_bytes(), 0o600)?;
        }
        let preserved=old.lines().filter(|l|*l != old_marker && !l.starts_with("account required pam_exec.so quiet seteuid /usr/local/libexec/mycelium-access/mycelium access host pam-check --policy ")).collect::<Vec<_>>().join("\n");
        let new = format!("{marker}\n{preserved}\n");
        pam.push((path, new));
    }
    install(
        evidence_path,
        &serde_json::to_vec(
            &serde_json::json!({"access": verified["_retained"], "authority": retained_authority}),
        )
        .map_err(|e| e.to_string())?,
        0o600,
    )?;
    // Record ownership before any created accounts, so subsequent expiry denies
    // them even when an interrupted apply left only a partial installation.
    install(
        state_path,
        &serde_json::to_vec(&plan.managed_users).map_err(|e| e.to_string())?,
        0o600,
    )?;
    install(
        Path::new("/etc/security/mycelium-access.conf"),
        plan.pam_access.as_bytes(),
        0o644,
    )?;
    install(
        Path::new("/etc/sudoers.d/mycelium-grants"),
        plan.sudoers.as_bytes(),
        0o440,
    )?;
    for (path, content) in pam {
        install(Path::new(&path), content.as_bytes(), 0o644)?;
    }
    // Materialize the delegated SSH CA trust set into a root-owned derived file.
    // The legacy CA stays trusted during migration via `keep_installed`.
    if plan.ssh_ca_mode == "delegated" {
        let mut lines = Vec::new();
        if policy.ssh_ca.keep_installed {
            lines.extend(read_public_key_lines(Path::new(&policy.ca_public))?);
        }
        for ca in &plan.ssh_user_cas {
            lines.push(ssh_ed25519_line(&ca.subject)?);
        }
        let mut seen = BTreeSet::new();
        lines.retain(|line| seen.insert(line.clone()));
        if lines.is_empty() {
            return Err(
                "delegated SSH CA mode produced no trusted keys; refusing to install an empty TrustedUserCAKeys"
                    .into(),
            );
        }
        install(
            Path::new(&plan.ssh_ca_source),
            (lines.join("\n") + "\n").as_bytes(),
            0o644,
        )?;
    }
    let bundle = base.join(format!("ssh-bundle-{}-{now}", std::process::id()));
    let krl = base.join("revoked.krl");
    if plan.ssh_ca_mode == "delegated" {
        // A single KRL can carry sections for several CAs. Build into a staging
        // file and add each trusted CA's section before atomically installing.
        let staging = base.join("revoked.krl.staging");
        let _ = fs::remove_file(&staging);
        let mut ca_files = Vec::new();
        if policy.ssh_ca.keep_installed {
            ca_files.push(Path::new(&policy.ca_public).to_path_buf());
        }
        for (index, ca) in plan.ssh_user_cas.iter().enumerate() {
            let file = base.join(format!("ssh-ca-{index}.pub"));
            install(
                &file,
                (ssh_ed25519_line(&ca.subject)? + "\n").as_bytes(),
                0o644,
            )?;
            ca_files.push(file);
        }
        for file in ca_files {
            let krl_args = vec![
                "krl".into(),
                "--ca-public".into(),
                file.to_string_lossy().into_owned(),
                "--path".into(),
                staging.display().to_string(),
                "--write".into(),
            ];
            crate::ssh_access::run(&krl_args, &verified)?;
        }
        if staging.exists() {
            fs::rename(&staging, &krl).map_err(|e| e.to_string())?;
        }
    } else {
        let krl_args = vec![
            "krl".into(),
            "--ca-public".into(),
            policy.ca_public.clone(),
            "--path".into(),
            krl.display().to_string(),
            "--write".into(),
        ];
        crate::ssh_access::run(&krl_args, &verified)?;
    }
    let mut bundle_args = vec![
        "host-bundle".into(),
        "--ca-public".into(),
        plan.ssh_ca_source.clone(),
        "--krl".into(),
        krl.display().to_string(),
        "--path".into(),
        bundle.display().to_string(),
        "--write".into(),
        "--allow-empty".into(),
        "--no-accounts".into(),
    ];
    for (user, roles) in &plan.accounts {
        for role in roles {
            bundle_args.extend(["--allow".into(), format!("{user}={role}")]);
        }
    }
    crate::ssh_access::run(&bundle_args, &verified)?;
    // The legacy --allow interface knows roles but not human identity. Replace
    // its generated principal text with the independently verified grant map.
    for (user, principals) in &plan.ssh_principals {
        let contents = principals
            .iter()
            .map(|p| format!("{p}\n"))
            .collect::<String>();
        install(
            &bundle.join("principals").join(user),
            contents.as_bytes(),
            0o644,
        )?;
    }
    if !crate::ssh_access::host_bundle_matches_installed(&bundle)? {
        crate::ssh_access::run(
            &[
                "host-apply".into(),
                "--bundle".into(),
                bundle.display().to_string(),
                "--write".into(),
            ],
            &verified,
        )?;
    }
    fs::remove_dir_all(&bundle).map_err(|e| format!("remove generated host bundle: {e}"))?;
    let disable_log = crate::host_accounts::apply(&disable_actions)?;
    command("visudo", &["-c"])?;
    let mut lines = vec![format!("verified grants applied: {} accounts, {} sudo users; PAM account policy updated (no passwords changed)", plan.accounts.len(), plan.sudo_users.len())];
    lines.extend(account_log);
    lines.extend(disable_log);
    Ok(lines)
}

/// PAM account evaluation is offline and rechecks expiry at login/sudo time.
/// It never contacts the user daemon and never consumes its `active` flags.
pub(crate) fn pam_check(args: &[String]) -> Result<Vec<String>, String> {
    crate::ssh_access::require_root("PAM grant evaluation")?;
    if std::env::var("PAM_TYPE").as_deref() != Ok("account") {
        return Err("PAM grant check requires account context".into());
    }
    let user = std::env::var("PAM_USER").map_err(|_| "missing PAM_USER")?;
    let service = std::env::var("PAM_SERVICE").map_err(|_| "missing PAM_SERVICE")?;
    let path = args
        .windows(2)
        .find(|w| w[0] == "--policy")
        .map(|w| Path::new(&w[1]))
        .ok_or("missing --policy")?;
    protected(path)?;
    let policy: Policy = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    validate(&policy)?;
    if !policy.pam_services.contains(&service) {
        return Err("PAM service is not admitted by root policy".into());
    }
    let managed = Path::new("/var/lib/mycelium/access/managed-users.json");
    protected(managed)?;
    let users: BTreeSet<String> =
        serde_json::from_slice(&fs::read(managed).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if !users.contains(&user) {
        return Ok(vec![]);
    } // unmanaged local-owner/recovery accounts unchanged
    let evidence = Path::new("/var/lib/mycelium/access/evidence.json");
    protected(evidence)?;
    let value: Value = serde_json::from_slice(&fs::read(evidence).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let (plan, _) = derive(&policy, &value["access"], &value["authority"], users, at)?;
    if !plan.accounts.contains_key(&user) {
        return Err("managed account has no active, non-revoked signed grant".into());
    }
    Ok(vec![])
}

fn install_timer(args: &[String], policy: &Path) -> Result<Vec<String>, String> {
    if !cfg!(target_os = "linux") {
        return Err("host access timer requires Linux".into());
    }
    crate::ssh_access::require_root("host access timer")?;
    if !args.iter().any(|a| a == "--write") {
        return Err("timer installation requires --write".into());
    }
    let binary = std::env::current_exe().map_err(|e| e.to_string())?;
    protected(&binary)?;
    let home = args
        .windows(2)
        .find(|w| w[0] == "--daemon-home")
        .map(|w| w[1].as_str())
        .ok_or("missing --daemon-home")?;
    for path in [
        binary.to_str().ok_or("invalid binary path")?,
        policy.to_str().ok_or("invalid policy path")?,
        home,
    ] {
        if !path.starts_with('/')
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        {
            return Err("systemd paths must be absolute safe path atoms".into());
        }
    }
    let update_path = args
        .windows(2)
        .find(|w| w[0] == "--updates")
        .map(|w| Path::new(&w[1]));
    let action = if let Some(updates) = update_path {
        protected(updates)?;
        let text = updates.to_str().ok_or("invalid update policy path")?;
        if !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        {
            return Err("unsafe systemd update path".into());
        }
        format!(
            "supervise --policy {} --updates {} --write",
            policy.display(),
            updates.display()
        )
    } else {
        format!("apply --policy {} --write", policy.display())
    };
    let service = format!("[Unit]\nDescription=Reconcile verified Mycelium host grants\n[Service]\nType=oneshot\nEnvironment=PATH=/usr/sbin:/usr/bin:/sbin:/bin\nEnvironment=MYCELIUM_HOME={home}\nEnvironment=MYCELIUM_NO_AUTOSTART=1\nExecStart={} access host {action}\n",binary.display());
    let timer = "[Unit]\nDescription=Refresh Mycelium account, sudo and PAM grants\n[Timer]\nOnActiveSec=30s\nOnUnitActiveSec=2m\nAccuracySec=5s\n[Install]\nWantedBy=timers.target\n";
    install(
        Path::new("/etc/systemd/system/mycelium-host-access.service"),
        service.as_bytes(),
        0o644,
    )?;
    install(
        Path::new("/etc/systemd/system/mycelium-host-access.timer"),
        timer.as_bytes(),
        0o644,
    )?;
    command("systemctl", &["daemon-reload"])?;
    command(
        "systemctl",
        &["enable", "--now", "mycelium-host-access.timer"],
    )?;
    Ok(vec!["installed root-owned two-minute host access reconciliation; cached signed grants expire even when gossip is unavailable".into()])
}

/// Non-empty, non-comment lines from a trusted-CA file. A missing legacy file is
/// not fatal: a fully delegated host may not have one.
fn read_public_key_lines(path: &Path) -> Result<Vec<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!("read {}: {error}", path.display())),
    }
}

/// Render a hex Ed25519 public key as an OpenSSH `ssh-ed25519` trust line.
fn ssh_ed25519_line(hex_key: &str) -> Result<String, String> {
    let key = mycelium_peer_protocol::decode_hex(hex_key)
        .map_err(|error| format!("invalid delegated SSH CA key: {error}"))?;
    if key.len() != 32 {
        return Err("delegated SSH CA key must be a 32-byte Ed25519 public key".into());
    }
    const ALGORITHM: &[u8] = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + ALGORITHM.len() + 4 + key.len());
    blob.extend_from_slice(&(ALGORITHM.len() as u32).to_be_bytes());
    blob.extend_from_slice(ALGORITHM);
    blob.extend_from_slice(&(key.len() as u32).to_be_bytes());
    blob.extend_from_slice(&key);
    use base64::Engine as _;
    Ok(format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            version: 1,
            authority_roots: BTreeSet::new(),
            legacy_access_keys: BTreeSet::from(["a".repeat(64)]),
            legacy_release_keys: BTreeSet::new(),
            accepted_roles: BTreeSet::from(["operator".into()]),
            sudo_roles: BTreeSet::new(),
            ca_public: "/etc/ssh/ca.pub".into(),
            unix_id_min: 3000,
            unix_id_max: 5999,
            pam_services: BTreeSet::new(),
            ssh_ca: SshCaPolicy::default(),
        }
    }
    #[test]
    fn unsafe_accounts_rejected() {
        for s in ["root", "-o", "james ALL=ALL", "a\nroot", ""] {
            assert!(atom(s).is_err());
        }
        assert!(atom("mames").is_ok());
    }
    #[test]
    fn privileged_paths_reject_writable_files() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "mycelium-host-access-writable-{}",
            std::process::id()
        ));
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o666))
            .unwrap();
        assert!(protected(&path).is_err());
        drop(file);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn sudo_requires_host_accepted_role() {
        let mut p = policy();
        p.sudo_roles.insert("admin".into());
        assert!(validate(&p).is_err());
    }
    #[test]
    fn peer_membership_cannot_grant_access() {
        let state = serde_json::json!({"grants":[], "revocations":[]});
        assert!(derive(
            &policy(),
            &state,
            &serde_json::json!([]),
            BTreeSet::new(),
            10
        )
        .is_err());
    }
    #[test]
    fn pam_does_not_replace_authentication() {
        let mut p = policy();
        p.pam_services.insert("common-auth".into());
        assert!(validate(&p).is_err());
    }
    fn signed_fixture() -> (Policy, AccessRecord) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let record = AccessRecord::sign(
            &key,
            AccessStatement::Grant {
                grant_id: "test".into(),
                principal: "james".into(),
                serial: 1,
                roles: vec!["operator".into()],
                scopes: vec![],
                unix_users: vec!["mames".into()],
                unix_ids: Default::default(),
                ssh_public_keys: vec![],
                oidc_audiences: vec![],
                oidc_ssh_key_exchange: false,
                resource_roles: Default::default(),
                not_before: 10,
                not_after: 20,
            },
        )
        .unwrap();
        let mut p = policy();
        p.legacy_access_keys = BTreeSet::from([record.signer.clone()]);
        p.sudo_roles.insert("operator".into());
        (p, record)
    }
    fn snapshot(record: &AccessRecord, active: bool, revocations: Vec<AccessRecord>) -> Value {
        serde_json::json!({"grants":[{"active":active,"record":record}],"revocations":revocations})
    }
    #[test]
    fn active_flags_are_not_authority() {
        let (p, r) = signed_fixture();
        let (plan, _) = derive(
            &p,
            &snapshot(&r, false, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap();
        assert!(plan.sudo_users.contains("mames"));
        let (expired, _) = derive(
            &p,
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            plan.managed_users,
            20,
        )
        .unwrap();
        assert!(expired.sudo_users.is_empty());
        assert!(expired.pam_access.contains("- : mames : ALL"));
        assert!(!expired.pam_access.contains("+ : mames : ALL"));
    }
    #[test]
    fn tampering_and_untrusted_signers_cannot_grant_sudo() {
        let (p, mut r) = signed_fixture();
        if let AccessStatement::Grant { unix_users, .. } = &mut r.statement {
            unix_users.push("ajmwagar".into());
        }
        assert!(derive(
            &p,
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15
        )
        .is_err());
        assert!(derive(
            &policy(),
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15
        )
        .is_err());
    }
    #[test]
    fn revocation_wins_and_future_revocation_waits() {
        let (p, r) = signed_fixture();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let revoke = AccessRecord::sign(
            &key,
            AccessStatement::Revoke {
                revocation_id: "rev".into(),
                grant_id: Some("test".into()),
                principal: None,
                serial: None,
                revoked_at: 16,
                reason: "test".into(),
            },
        )
        .unwrap();
        for (now, allowed) in [(15, true), (16, false)] {
            let (plan, _) = derive(
                &p,
                &snapshot(&r, true, vec![revoke.clone()]),
                &serde_json::json!([]),
                BTreeSet::new(),
                now,
            )
            .unwrap();
            assert_eq!(plan.sudo_users.contains("mames"), allowed);
        }
    }
    #[test]
    fn removing_issuer_revokes_previously_managed_users() {
        let (_, r) = signed_fixture();
        let (plan, _) = derive(
            &policy(),
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::from(["mames".into()]),
            15,
        )
        .unwrap();
        assert!(plan.sudo_users.is_empty());
        assert!(plan.pam_access.contains("- : mames : ALL"));
    }
    #[test]
    fn issuer_reauthorization_uses_retained_signed_evidence() {
        let (p, r) = signed_fixture();
        let (denied, retained) = derive(
            &policy(),
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::from(["mames".into()]),
            15,
        )
        .unwrap();
        assert!(denied.sudo_users.is_empty());
        let (restored, _) = derive(
            &p,
            &retained["_retained"],
            &serde_json::json!([]),
            denied.managed_users,
            16,
        )
        .unwrap();
        assert!(restored.sudo_users.contains("mames"));
    }
    #[test]
    fn retained_revocation_prevents_carrier_resurrection() {
        let (p, r) = signed_fixture();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let revoke = AccessRecord::sign(
            &key,
            AccessStatement::Revoke {
                revocation_id: "rev".into(),
                grant_id: Some("test".into()),
                principal: None,
                serial: None,
                revoked_at: 15,
                reason: "test".into(),
            },
        )
        .unwrap();
        let (plan, retained) = derive(
            &p,
            &snapshot(&r, true, vec![revoke]),
            &serde_json::json!([]),
            BTreeSet::from(["mames".into()]),
            16,
        )
        .unwrap();
        assert!(plan.accounts.is_empty());
        let (offline, _) = derive(
            &p,
            &retained,
            &serde_json::json!([]),
            plan.managed_users,
            17,
        )
        .unwrap();
        assert!(offline.sudo_users.is_empty());
        assert!(offline.pam_access.contains("- : mames : ALL"));
    }
    #[test]
    fn same_role_does_not_authorize_another_persons_account() {
        let (p, r) = signed_fixture();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut statement = r.statement.clone();
        if let AccessStatement::Grant {
            grant_id,
            principal,
            unix_users,
            ..
        } = &mut statement
        {
            *grant_id = "sam".into();
            *principal = "sam".into();
            *unix_users = vec!["sam".into()];
        }
        let sam = AccessRecord::sign(&key, statement).unwrap();
        let mut state = snapshot(&r, true, vec![]);
        state["grants"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"active":true,"record":sam}));
        let (plan, _) = derive(&p, &state, &serde_json::json!([]), BTreeSet::new(), 15).unwrap();
        let sam_certificate = BTreeSet::from([
            "mycelium-role-operator".to_owned(),
            mycelium_peer_protocol::ssh_role_principal("sam", "operator"),
        ]);
        assert!(plan.ssh_principals["mames"].is_disjoint(&sam_certificate));
        assert!(!plan.ssh_principals["sam"].is_disjoint(&sam_certificate));
    }
    #[test]
    fn signed_unix_ids_are_required_for_new_accounts_and_in_range() {
        let (p, mut r) = signed_fixture();
        if let AccessStatement::Grant { unix_ids, .. } = &mut r.statement {
            unix_ids.insert(
                "mames".into(),
                UnixId {
                    uid: 4001,
                    gid: 4001,
                },
            );
        }
        r = AccessRecord::sign(
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            r.statement,
        )
        .unwrap();
        let (plan, _) = derive(
            &p,
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap();
        assert_eq!(
            plan.unix_ids["mames"],
            UnixId {
                uid: 4001,
                gid: 4001
            }
        );

        if let AccessStatement::Grant { unix_ids, .. } = &mut r.statement {
            unix_ids.insert(
                "mames".into(),
                UnixId {
                    uid: 7000,
                    gid: 7000,
                },
            );
        }
        let r = AccessRecord::sign(
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            r.statement,
        )
        .unwrap();
        assert!(derive(
            &p,
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .is_err());
    }

    #[test]
    fn conflicting_signed_unix_ids_for_one_account_are_rejected() {
        let (p, mut r) = signed_fixture();
        if let AccessStatement::Grant { unix_ids, .. } = &mut r.statement {
            unix_ids.insert(
                "mames".into(),
                UnixId {
                    uid: 4001,
                    gid: 4001,
                },
            );
        }
        let mut other = r.statement.clone();
        if let AccessStatement::Grant {
            grant_id, unix_ids, ..
        } = &mut other
        {
            *grant_id = "second".into();
            unix_ids.insert(
                "mames".into(),
                UnixId {
                    uid: 4002,
                    gid: 4002,
                },
            );
        }
        let other =
            AccessRecord::sign(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]), other).unwrap();
        let mut state = snapshot(&r, true, vec![]);
        state["grants"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"active":true,"record":other}));
        assert!(derive(&p, &state, &serde_json::json!([]), BTreeSet::new(), 15).is_err());
    }

    #[test]
    fn sudo_lease_is_grant_clamped_and_bounded_when_timer_stops() {
        let (p, mut r) = signed_fixture();
        let (plan, _) = derive(
            &p,
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap();
        assert!(plan.sudoers.contains("NOTAFTER=19700101000020Z"));
        if let AccessStatement::Grant { not_after, .. } = &mut r.statement {
            *not_after = 86400;
        }
        r = AccessRecord::sign(
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            r.statement,
        )
        .unwrap();
        let (plan, _) = derive(
            &p,
            &snapshot(&r, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap();
        assert!(plan.sudoers.contains("NOTAFTER=19700101000515Z"));
    }

    fn signed_grant(scopes: Vec<&str>, grant_id: &str, user: &str) -> (Policy, AccessRecord) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let record = AccessRecord::sign(
            &key,
            AccessStatement::Grant {
                grant_id: grant_id.into(),
                principal: user.into(),
                serial: 1,
                roles: vec!["operator".into()],
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                unix_users: vec![user.into()],
                unix_ids: Default::default(),
                ssh_public_keys: vec![],
                oidc_audiences: vec![],
                oidc_ssh_key_exchange: false,
                resource_roles: Default::default(),
                not_before: 10,
                not_after: 20,
            },
        )
        .unwrap();
        let mut policy = policy();
        policy.legacy_access_keys = BTreeSet::from([record.signer.clone()]);
        (policy, record)
    }

    #[test]
    fn mixed_legacy_and_fleet_scoped_grants_fail_closed() {
        let (policy, legacy) = signed_grant(vec![], "legacy", "mames");
        let (_, fleet) = signed_grant(vec!["fleet:fpl"], "fleet", "james");
        let snapshot = serde_json::json!({
            "grants": [
                {"active": true, "record": legacy},
                {"active": true, "record": fleet}
            ],
            "revocations": []
        });
        let error = derive(
            &policy,
            &snapshot,
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap_err();
        assert!(error.contains("mixed legacy and fleet-scoped"), "{error}");
    }

    #[test]
    fn fleet_scoped_grant_is_visible_and_single_mode_is_required() {
        let (policy, record) = signed_grant(vec!["fleet:fpl"], "fleet", "mames");
        let (plan, _) = derive(
            &policy,
            &snapshot(&record, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap();
        assert_eq!(plan.fleets, BTreeSet::from(["fpl".into()]));

        let (policy, record) = signed_grant(vec!["fleet:fpl", "fleet:home"], "two", "mames");
        let error = derive(
            &policy,
            &snapshot(&record, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        )
        .unwrap_err();
        assert!(error.contains("more than one fleet scope"), "{error}");

    }


    fn ssh_ca_authority(
        root: &ed25519_dalek::SigningKey,
        subject: &ed25519_dalek::SigningKey,
        not_before: u64,
        not_after: u64,
    ) -> Value {
        use mycelium_peer_protocol::{AuthorityCapability, AuthorityStatement};
        let record = AuthorityRecord::sign(
            root,
            AuthorityStatement::Delegate {
                delegation_id: "ssh-ca-1".into(),
                subject: mycelium_peer_protocol::encode_hex(
                    subject.verifying_key().as_bytes(),
                ),
                capabilities: vec![AuthorityCapability::SshUserCa {
                    roles: BTreeSet::from(["operator".into()]),
                    unix_users: BTreeSet::new(),
                }],
                not_before,
                not_after,
            },
        )
        .unwrap();
        serde_json::json!([record])
    }

    #[test]
    fn delegated_ssh_ca_selects_active_delegation() {
        let root = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let delegate = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let (mut p, grant) = signed_fixture();
        p.authority_roots =
            BTreeSet::from([mycelium_peer_protocol::encode_hex(root.verifying_key().as_bytes())]);
        p.ssh_ca = SshCaPolicy {
            mode: SshCaMode::Delegated,
            keep_installed: false,
        };
        let authority = ssh_ca_authority(&root, &delegate, 10, 20);
        let (plan, _) = derive(
            &p,
            &snapshot(&grant, true, vec![]),
            &authority,
>>>>>>> 6e8cdc9 (host-access: materialize delegated SSH CA trust (phase 2))
            BTreeSet::new(),
            15,
        )
        .unwrap();
        assert_eq!(plan.ssh_ca_mode, "delegated");
        assert_eq!(plan.ssh_ca_source, "/var/lib/mycelium/access/ssh-user-ca.pub");
        assert_eq!(plan.ssh_user_cas.len(), 1);
        assert_eq!(
            plan.ssh_user_cas[0].subject,
            mycelium_peer_protocol::encode_hex(delegate.verifying_key().as_bytes())
        );
        let line = ssh_ed25519_line(&plan.ssh_user_cas[0].subject).unwrap();
        assert!(line.starts_with("ssh-ed25519 "));
        use base64::Engine as _;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(line.trim_start_matches("ssh-ed25519 "))
            .unwrap();
        assert_eq!(&blob[4..15], b"ssh-ed25519");
        assert_eq!(blob.len(), 4 + 11 + 4 + 32);
    }

    #[test]
    fn delegated_ssh_ca_refuses_to_lock_out_without_delegation() {
        let (mut p, grant) = signed_fixture();
        p.authority_roots = BTreeSet::from(["a".repeat(64)]);
        p.ssh_ca = SshCaPolicy {
            mode: SshCaMode::Delegated,
            keep_installed: false,
        };
        let result = derive(
            &p,
            &snapshot(&grant, true, vec![]),
            &serde_json::json!([]),
            BTreeSet::new(),
            15,
        );
        assert!(result.is_err());
>>>>>>> 6e8cdc9 (host-access: materialize delegated SSH CA trust (phase 2))

    }
}
