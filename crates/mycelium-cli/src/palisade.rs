//! Native Palisade ingress lifecycle.
//!
//! Palisade is the host-owned edge that replaces the loopback
//! `mycelium-frontdoor`: it terminates TLS, derives `.myc` routes from fresh
//! application service leases, and can gate/fail over upstreams. This module
//! installs it as a native systemd, OpenRC or launchd service using the same
//! local CA/certificate material as the frontdoor.

use crate::frontdoor::CertificateMaterial;
use std::io::Write;
use std::{
    fs,
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DEFAULT_LISTEN: &str = "127.0.0.1:8443";
const ADMIN_LISTEN: &str = "127.0.0.1:9443";
const SYSTEMD_UNIT: &str = "mycelium-palisade.service";
const OPENRC_SCRIPT: &str = "mycelium-palisade";
const LAUNCHD_LABEL: &str = "dev.fpl.mycelium-palisade";
const USAGE: &str = "mycelium palisade status [--json] [--path MYCELIUM-HOME]\n\
mycelium palisade install [--write|--dry-run] [--trust-cert] [--listen ADDR] [--force-config] [--palisade-bin PATH] [--ingress-bin PATH] [--path MYCELIUM-HOME]\n\
mycelium palisade uninstall [--write|--dry-run] [--path MYCELIUM-HOME]";

#[derive(Clone, Debug)]
pub struct Paths {
    pub home: PathBuf,
    pub dir: PathBuf,
    pub config: PathBuf,
    pub binary: PathBuf,
    pub listen: SocketAddr,
}

impl Paths {
    pub fn discover(home: &Path) -> Self {
        let dir = home.join("palisade");
        let config = dir.join("config.toml");
        // Preserve the loopback target the installed ingress already forwards
        // to. A host may have chosen a custom port (e.g. 10443) because another
        // service owns 8443; migrating must not silently move the ingress.
        let listen = crate::frontdoor::installed_listen()
            .or_else(|| configured_listen(&config))
            .unwrap_or_else(|| {
                DEFAULT_LISTEN
                    .parse()
                    .expect("default palisade listen is valid")
            });
        Self {
            home: home.to_path_buf(),
            config,
            binary: home.join("bin/palisade"),
            dir,
            listen,
        }
    }
}

fn configured_listen(path: &Path) -> Option<SocketAddr> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("listen_addr") else {
            continue;
        };
        let value = rest.trim_start().strip_prefix('=')?.trim();
        let value = value.strip_prefix('"')?.strip_suffix('"')?;
        return value.parse().ok();
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Platform {
    Systemd,
    OpenRc,
    Macos,
}

fn platform() -> Result<Platform, String> {
    if cfg!(target_os = "macos") {
        return Ok(Platform::Macos);
    }
    if !cfg!(target_os = "linux") {
        return Err("palisade install supports Linux systemd/OpenRC and macOS launchd".into());
    }
    if Path::new("/run/systemd/system").is_dir() {
        return Ok(Platform::Systemd);
    }
    if Path::new("/run/openrc").exists() || which("rc-service").is_some() {
        return Ok(Platform::OpenRc);
    }
    if which("systemctl").is_some() {
        return Ok(Platform::Systemd);
    }
    Err("cannot determine the native service manager (systemd or OpenRC)".into())
}

fn which(program: &str) -> Option<PathBuf> {
    let output = Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

pub async fn run(args: &[String]) -> Result<Vec<String>, String> {
    match args.first().map(String::as_str) {
        Some("install") => install(&args[1..]).await,
        Some("uninstall") => uninstall(&args[1..]),
        Some("status") => status(&args[1..]),
        Some("--help") | Some("-h") | None => Ok(USAGE.lines().map(str::to_owned).collect()),
        Some(other) => Err(format!("unknown palisade action `{other}`")),
    }
}

#[derive(Clone, Debug)]
struct InstallOptions {
    home: PathBuf,
    listen: Option<SocketAddr>,
    binary: Option<PathBuf>,
    ingress_binary: Option<PathBuf>,
    trust: bool,
    write: bool,
    dry_run: bool,
    force_config: bool,
}

fn parse_install(args: &[String]) -> Result<InstallOptions, String> {
    let mut options = InstallOptions {
        home: myceliumd::home_dir(),
        listen: None,
        binary: None,
        ingress_binary: None,
        trust: false,
        write: false,
        dry_run: false,
        force_config: false,
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--write" => options.write = true,
            "--dry-run" => options.dry_run = true,
            "--trust-cert" => options.trust = true,
            "--force-config" => options.force_config = true,
            "--listen" => {
                index += 1;
                let value = args.get(index).ok_or("--listen requires IP:PORT")?;
                let address: SocketAddr = value
                    .parse()
                    .map_err(|_| format!("listen address must be IP:PORT, got `{value}`"))?;
                if !address.ip().is_loopback() {
                    return Err(format!("palisade must listen on loopback, got {address}"));
                }
                if address.port() == 0 || address.port() == 443 || address.port() == 80 {
                    return Err(format!(
                        "palisade must not bind privileged ingress port {address}; bind loopback behind the host ingress"
                    ));
                }
                options.listen = Some(address);
            }
            "--palisade-bin" => {
                index += 1;
                let path = args.get(index).ok_or("--palisade-bin requires a path")?;
                options.binary = Some(expand_home(path));
            }
            "--ingress-bin" => {
                index += 1;
                let path = args.get(index).ok_or("--ingress-bin requires a path")?;
                options.ingress_binary = Some(expand_home(path));
            }
            "--path" => {
                index += 1;
                let path = args.get(index).ok_or("--path requires a directory")?;
                options.home = expand_home(path);
            }
            other => return Err(format!("unknown palisade install argument `{other}`")),
        }
        index += 1;
    }
    if options.write && options.dry_run {
        return Err("palisade install accepts only one of --write or --dry-run".into());
    }
    if !options.write && !options.dry_run {
        return Err("palisade install requires --write or --dry-run".into());
    }
    Ok(options)
}

fn expand_home(value: &str) -> PathBuf {
    if value == "~" {
        return std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
    }
    if let Some(suffix) = value.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(suffix);
        }
    }
    PathBuf::from(value)
}

fn find_binary(explicit: Option<&Path>, installed: &Path) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(format!(
            "palisade binary does not exist: {}",
            path.display()
        ));
    }
    if let Ok(current) = std::env::current_exe() {
        let sibling = current.with_file_name("palisade");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if installed.is_file() {
        return Ok(installed.to_path_buf());
    }
    Err(format!(
        "palisade binary not found beside `{}` or at {}; pass --palisade-bin PATH",
        std::env::current_exe()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "mycelium".into()),
        installed.display()
    ))
}

fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn render_config(
    listen: SocketAddr,
    material: &CertificateMaterial,
    mycelium_bin: &Path,
    service_proxy: Option<&str>,
    migrated_servers: &str,
) -> String {
    let ca = material
        .ca
        .as_deref()
        .unwrap_or(&material.cert)
        .display()
        .to_string();
    let proxy_line = service_proxy
        .map(|proxy| format!("mycelium_service_proxy = {}\n", toml_string(proxy)))
        .unwrap_or_default();
    format!(
        "# Generated by `mycelium palisade install`. Palisade reads this file and\n# reloads it on SIGHUP; feature flags keep new behavior explicit.\nlisten_addr = {listen}\n\n[admin]\nenabled = false\nlisten_addr = {admin}\nallow_mutation = false\nallow_raw_config = false\nallow_config_write = false\n\n[features]\nmcp_failover = true\nmycelium_service_discovery = true\nmycelium_bin = {mycelium_bin}\nmycelium_service_refresh_secs = 15\nmycelium_discovery_health_check = true\nmycelium_discovery_health_timeout_ms = 500\n{proxy_line}\n[[certs]]\ndomain = \"*.myc\"\nca_cert = {ca}\nserver_cert = {cert}\nserver_key = {key}\n{migrated_servers}",
        listen = toml_string(&listen.to_string()),
        admin = toml_string(ADMIN_LISTEN),
        mycelium_bin = toml_string(&mycelium_bin.display().to_string()),
        ca = toml_string(&ca),
        cert = toml_string(&material.cert.display().to_string()),
        key = toml_string(&material.key.display().to_string()),
    )
}

fn route_table_key(
    name: &str,
    index: usize,
    used: &mut std::collections::BTreeSet<String>,
) -> String {
    let mut safe = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            safe.push(ch.to_ascii_lowercase());
        } else {
            safe.push('_');
        }
    }
    if safe.is_empty() {
        safe.push_str("route");
    }
    safe = format!("r_{safe}_{index}");
    let mut candidate = safe.clone();
    let mut n = 1;
    while !used.insert(candidate.clone()) {
        candidate = format!("{safe}_{n}");
        n += 1;
    }
    candidate
}

fn static_upstreams(route: &serde_json::Value) -> Vec<(SocketAddr, bool)> {
    let urls: Vec<&str> = match route.get("upstream") {
        Some(serde_json::Value::String(url)) => vec![url.as_str()],
        Some(serde_json::Value::Array(items)) => {
            items.iter().filter_map(serde_json::Value::as_str).collect()
        }
        _ => Vec::new(),
    };
    urls.into_iter()
        .filter_map(|raw| {
            let url = reqwest::Url::parse(raw).ok()?;
            let use_tls = match url.scheme() {
                "http" => false,
                "https" => true,
                _ => return None,
            };
            if !url.username().is_empty() || url.password().is_some() {
                return None;
            }
            let host = url.host_str()?;
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            let port = url
                .port_or_known_default()
                .unwrap_or(if use_tls { 443 } else { 80 });
            let authority = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            Some((authority.parse().ok()?, use_tls))
        })
        .collect()
}

/// Convert the previous local frontdoor route table into Palisade server
/// blocks on first install. Socket upstreams, discovery kinds, and the
/// require-client-cert gate carry over; hostname-only public fallbacks are
/// left to lease discovery rather than embedding a stale resolved address.
fn render_migrated_servers(frontdoor_routes: &Path) -> String {
    let Ok(bytes) = fs::read(frontdoor_routes) else {
        return String::new();
    };
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return String::new();
    };
    let Some(routes) = document.get("routes").and_then(serde_json::Value::as_array) else {
        return String::new();
    };
    let mut out = String::new();
    let mut used = std::collections::BTreeSet::new();
    let mut table_index = 0usize;
    for route in routes {
        let name = route
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("route");
        let service_kind = route
            .get("service_kind")
            .and_then(serde_json::Value::as_str)
            .filter(|kind| !kind.trim().is_empty());
        let upstreams = static_upstreams(route);
        if service_kind.is_none() && upstreams.is_empty() {
            continue;
        }
        let require_cert = route
            .get("require_client_cert")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        let hosts = route
            .get("hosts")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .filter(|host| !host.contains('*') && !host.trim().is_empty());
        for host in hosts {
            let key = route_table_key(name, table_index, &mut used);
            table_index += 1;
            out.push_str(&format!(
                "\n[server.{key}]\ndomain = {domain}\n\n[[server.{key}.location]]\npath = \"/\"\n",
                domain = toml_string(host.trim())
            ));
            if let Some(kind) = service_kind {
                out.push_str(&format!("service_kind = {}\n", toml_string(kind)));
            }
            if require_cert {
                out.push_str(&format!(
                    "\n[server.{key}.location.auth]\ntype = \"mtls\"\n"
                ));
            }
            for (index, (addr, use_tls)) in upstreams.iter().enumerate() {
                out.push_str(&format!(
                    "\n[[server.{key}.location.upstream]]\nname = {}\naddr = {}\nuse_tls = {use_tls}\npriority = 0\nweight = 100\n",
                    toml_string(&format!("static-{index}")),
                    toml_string(&addr.to_string()),
                ));
            }
        }
    }
    out
}

/// A running `myceliumd` publishes its optional loopback service proxy in
/// `~/.mycelium/proxy.json`. Use it only when it is explicitly enabled, so a
/// default install keeps direct local/overlay dialing.
fn configured_service_proxy(home: &Path) -> Option<String> {
    let bytes = fs::read(home.join("proxy.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if value.get("enabled").and_then(serde_json::Value::as_bool) != Some(true) {
        return None;
    }
    let listen = value
        .get("listen")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("127.0.0.1:1080");
    let listen: SocketAddr = listen.parse().ok()?;
    if !listen.ip().is_loopback() {
        return None;
    }
    Some(format!("socks5h://{listen}"))
}

fn current_user() -> Result<String, String> {
    id_field("-un")
}

fn current_group() -> Result<String, String> {
    id_field("-gn")
}

fn current_uid() -> Result<String, String> {
    id_field("-u")
}

fn id_field(flag: &str) -> Result<String, String> {
    let output = Command::new("id")
        .arg(flag)
        .output()
        .map_err(|error| format!("run id {flag}: {error}"))?;
    if !output.status.success() {
        return Err(format!("id {flag} failed"));
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(format!("id {flag} returned an unusable value"));
    }
    Ok(value)
}

fn user_home() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".into())
}

fn systemd_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn render_systemd_unit(paths: &Paths) -> Result<String, String> {
    let user = current_user()?;
    let group = current_group()?;
    // systemd strips quoting from the whole Environment= assignment, but
    // WorkingDirectory= is a path setting and rejects a quoted path. Keep
    // the environment assignment quoted as one string and the paths raw.
    let home_env = systemd_quote(&format!("HOME={}", user_home()?.display()));
    let mycelium_env = systemd_quote(&format!("MYCELIUM_HOME={}", paths.home.display()));
    Ok(format!(
        "[Unit]\nDescription=Palisade native Mycelium .myc edge ingress\nAfter=network-online.target mycelium-iroh-tun.service\nWants=network-online.target\n\n[Service]\nType=simple\nUser={user}\nGroup={group}\nEnvironment={home_env}\nEnvironment={mycelium_env}\nWorkingDirectory={dir}\nExecStart={binary}\nExecReload=/bin/kill -HUP $MAINPID\nRestart=on-failure\nRestartSec=2\nNoNewPrivileges=true\nPrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n",
        dir = paths.dir.display(),
        binary = systemd_quote(&paths.binary.display().to_string()),
    ))
}

fn render_launchd_plist(paths: &Paths) -> Result<String, String> {
    let log = paths.dir.join("palisade.log");
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{label}</string>\n<key>ProgramArguments</key><array><string>{binary}</string></array>\n<key>WorkingDirectory</key><string>{dir}</string>\n<key>EnvironmentVariables</key><dict><key>HOME</key><string>{home}</string><key>MYCELIUM_HOME</key><string>{mycelium_home}</string></dict>\n<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>10</integer>\n<key>StandardOutPath</key><string>{log}</string>\n<key>StandardErrorPath</key><string>{log}</string>\n</dict></plist>\n",
        label = xml(LAUNCHD_LABEL),
        binary = xml(&paths.binary.display().to_string()),
        dir = xml(&paths.dir.display().to_string()),
        home = xml(&user_home()?.display().to_string()),
        mycelium_home = xml(&paths.home.display().to_string()),
        log = xml(&log.display().to_string()),
    ))
}

fn render_openrc_script(paths: &Paths) -> Result<String, String> {
    let user = current_user()?;
    let group = current_group()?;
    let log = paths.dir.join("palisade.log");
    Ok(format!(
        "#!/sbin/openrc-run\nname=\"palisade\"\ndescription=\"Palisade native Mycelium .myc edge ingress\"\nexport HOME=\"{home}\"\nexport MYCELIUM_HOME=\"{mycelium_home}\"\ncommand=\"{binary}\"\ncommand_user=\"{user}:{group}\"\ndirectory=\"{dir}\"\npidfile=\"/run/mycelium-palisade.pid\"\ncommand_background=\"yes\"\noutput_log=\"{log}\"\nerror_log=\"{log}\"\ndepend() {{\n    need net\n    after mycelium myceliumd iroh-tun mycelium-iroh-tun\n    use dns\n}}\n",
        home = user_home()?.display(),
        mycelium_home = paths.home.display(),
        binary = paths.binary.display(),
        dir = paths.dir.display(),
        log = log.display(),
    ))
}

fn is_root() -> bool {
    current_uid().is_ok_and(|uid| uid == "0")
}

fn run_privileged(program: &str, args: &[String]) -> Result<(), String> {
    let mut command = if is_root() {
        Command::new(program)
    } else {
        let mut command = Command::new("sudo");
        command.arg("-n").arg(program);
        command
    };
    let output = command
        .args(args)
        .output()
        .map_err(|error| format!("run {program}: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{program} failed: {} (system installation needs passwordless sudo; run `sudo -v` and retry)",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

/// Stop and disable the old `mycelium-frontdoor` lifecycle before Palisade
/// binds the same loopback port. The unit/plist/script is retained as the
/// rollback path, but it must not auto-start alongside Palisade.
fn retire_frontdoor(platform: &Platform, dry_run: bool) -> Result<Vec<String>, String> {
    let mut actions = Vec::new();
    match platform {
        Platform::Systemd => {
            for unit in ["mycelium-frontdoor.service", "mycelium-gateway.service"] {
                let path = Path::new("/etc/systemd/system").join(unit);
                if !path.is_file() {
                    continue;
                }
                if dry_run {
                    actions.push(format!("would stop and disable {}", path.display()));
                    continue;
                }
                // A unit that is already stopped/disabled is still retired
                // idempotently; only a real failure to change state is fatal.
                let _ = run_privileged(
                    "systemctl",
                    &["disable".into(), "--now".into(), unit.into()],
                );
                let active = Command::new("systemctl")
                    .args(["is-active", "--quiet", unit])
                    .status()
                    .map(|status| status.success())
                    .unwrap_or(false);
                if active {
                    return Err(format!("could not stop retired {unit}"));
                }
                actions.push(format!(
                    "retired {unit} (stopped and disabled; unit kept for rollback)"
                ));
            }
        }
        Platform::OpenRc => {
            for script in ["mycelium-frontdoor", "mycelium-gateway"] {
                let path = Path::new("/etc/init.d").join(script);
                if !path.is_file() {
                    continue;
                }
                if dry_run {
                    actions.push(format!(
                        "would remove {} from the boot runlevel and stop it",
                        path.display()
                    ));
                    continue;
                }
                let _ = run_privileged("rc-update", &["del".into(), script.into()]);
                let _ = run_privileged("rc-service", &[script.into(), "stop".into()]);
                actions.push(format!(
                    "retired {script} (removed from runlevel and stopped; script kept for rollback)"
                ));
            }
        }
        Platform::Macos => {
            let plist = user_home()?.join("Library/LaunchAgents/dev.fpl.mycelium-frontdoor.plist");
            if !plist.is_file() {
                return Ok(actions);
            }
            if dry_run {
                actions.push(format!("would unload and disable {}", plist.display()));
                return Ok(actions);
            }
            let domain = format!("gui/{}", current_uid()?);
            let _ = Command::new("launchctl")
                .args(["bootout", &format!("{domain}/dev.fpl.mycelium-frontdoor")])
                .output();
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let retired = plist.with_extension(format!("plist.retired-{stamp}"));
            fs::rename(&plist, &retired)
                .map_err(|error| format!("retire {}: {error}", plist.display()))?;
            actions.push(format!(
                "retired {} (unloaded and moved to {})",
                plist.display(),
                retired.display()
            ));
        }
    }
    Ok(actions)
}

fn install_system_file(path: &Path, bytes: &[u8], mode: &str) -> Result<(), String> {
    // `/etc` is not writable by the invoking user and `/tmp` may be a small
    // tmpfs; pipe the bytes directly into a privileged `tee` instead of
    // staging through either location.
    let mut command = if is_root() {
        Command::new("tee")
    } else {
        let mut command = Command::new("sudo");
        command.arg("-n").arg("tee");
        command
    };
    let mut child = command
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("run tee {}: {error}", path.display()))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("open stdin for tee {}", path.display()))?;
    stdin
        .write_all(bytes)
        .map_err(|error| format!("write {}: {error}", path.display()))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for tee {}: {error}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "tee {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    run_privileged("chmod", &[mode.to_owned(), path.display().to_string()])
}

fn install_direct(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create {}: {error}", parent.display()))?;
    }
    // Replace by rename: overwriting a running executable returns ETXTBSY,
    // while renaming a staged sibling is atomic and leaves an in-flight
    // process on its old inode.
    let staged = path.with_extension(format!("staged-{}", std::process::id()));
    fs::write(&staged, bytes).map_err(|error| format!("write {}: {error}", staged.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("chmod {}: {error}", staged.display()))?;
    }
    fs::rename(&staged, path).map_err(|error| {
        let _ = fs::remove_file(&staged);
        format!("install {}: {error}", path.display())
    })
}

fn backup_existing(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Ok(());
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let backup = path.with_extension(format!("bak-{stamp}"));
    fs::copy(path, &backup).map_err(|error| format!("backup {}: {error}", path.display()))?;
    Ok(())
}

fn service_state(platform: &Platform, _paths: &Paths) -> (bool, String) {
    match platform {
        Platform::Systemd => {
            let active = Command::new("systemctl")
                .args(["is-active", SYSTEMD_UNIT])
                .output()
                .ok()
                .is_some_and(|output| String::from_utf8_lossy(&output.stdout).trim() == "active");
            let installed = Path::new("/etc/systemd/system")
                .join(SYSTEMD_UNIT)
                .is_file();
            (
                installed,
                if active {
                    "active".into()
                } else {
                    "inactive".into()
                },
            )
        }
        Platform::OpenRc => {
            let active = Command::new("rc-service")
                .args(["mycelium-palisade", "status"])
                .output()
                .ok()
                .is_some_and(|output| output.status.success());
            let installed = Path::new("/etc/init.d/mycelium-palisade").is_file();
            (
                installed,
                if active {
                    "active".into()
                } else {
                    "inactive".into()
                },
            )
        }
        Platform::Macos => {
            let path = launchd_path();
            let active = path.is_file()
                && Command::new("launchctl")
                    .args([
                        "print",
                        &format!(
                            "gui/{}/{}",
                            current_uid().unwrap_or_default(),
                            LAUNCHD_LABEL
                        ),
                    ])
                    .output()
                    .ok()
                    .is_some_and(|output| output.status.success());
            let installed = path.is_file();
            (
                installed,
                if active {
                    "active".into()
                } else {
                    "inactive".into()
                },
            )
        }
    }
}

fn launchd_path() -> PathBuf {
    user_home()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

fn wait_for_listener(address: SocketAddr, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

async fn install(args: &[String]) -> Result<Vec<String>, String> {
    let options = parse_install(args)?;
    let platform = platform()?;
    let mut paths = Paths::discover(&options.home);
    if let Some(listen) = options.listen {
        paths.listen = listen;
    }
    let source = find_binary(options.binary.as_deref(), &paths.binary)?;
    let mut actions = Vec::new();
    let material = crate::frontdoor::prepare_palisade_certificate(
        &options.home,
        options.trust,
        options.write,
    )?;
    let mycelium_candidates = [
        options.home.join("bin/mycelium"),
        std::env::current_exe().unwrap_or_else(|_| options.home.join("bin/mycelium")),
    ];
    let mycelium_bin = mycelium_candidates
        .iter()
        .find(|path| path.is_file())
        .cloned()
        .unwrap_or_else(|| options.home.join("bin/mycelium"));
    let service_proxy = configured_service_proxy(&options.home);
    let migrated_servers = render_migrated_servers(&options.home.join("frontdoor/routes.json"));
    let config_text = render_config(
        paths.listen,
        &material,
        &mycelium_bin,
        service_proxy.as_deref(),
        &migrated_servers,
    );

    if options.dry_run {
        actions.push(format!(
            "would install {} from {}",
            paths.binary.display(),
            source.display()
        ));
        actions.extend(crate::frontdoor::install_palisade_ingress(
            &options.home,
            paths.listen,
            options.ingress_binary.as_deref(),
            false,
        )?);
        actions.extend(retire_frontdoor(&platform, true)?);
        actions.push(format!(
            "would {} {}",
            if paths.config.is_file() {
                "keep existing"
            } else {
                "write"
            },
            paths.config.display()
        ));
        match platform {
            Platform::Systemd => actions.push(format!(
                "would install /etc/systemd/system/{SYSTEMD_UNIT} and enable it"
            )),
            Platform::OpenRc => actions.push(
                "would install /etc/init.d/mycelium-palisade and add it to the default runlevel"
                    .into(),
            ),
            Platform::Macos => actions.push(format!(
                "would install {} and load it",
                launchd_path().display()
            )),
        }
        if options.trust {
            actions.push(format!("would trust {}", material.trust_anchor().display()));
        }
        return Ok(actions);
    }

    fs::create_dir_all(&paths.dir)
        .map_err(|error| format!("create {}: {error}", paths.dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.dir, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("chmod {}: {error}", paths.dir.display()))?;
    }
    install_direct(
        &paths.binary,
        &fs::read(&source).map_err(|e| e.to_string())?,
        0o755,
    )?;
    actions.push(format!(
        "installed {} from {}",
        paths.binary.display(),
        source.display()
    ));
    actions.extend(retire_frontdoor(&platform, false)?);
    actions.extend(crate::frontdoor::install_palisade_ingress(
        &options.home,
        paths.listen,
        options.ingress_binary.as_deref(),
        true,
    )?);

    if paths.config.is_file() && !options.force_config {
        actions.push(format!(
            "kept existing {}; pass --force-config to regenerate it",
            paths.config.display()
        ));
    } else {
        if paths.config.is_file() {
            backup_existing(&paths.config)?;
        }
        install_direct(&paths.config, config_text.as_bytes(), 0o600)?;
        actions.push(format!("wrote {}", paths.config.display()));
    }

    match platform {
        Platform::Systemd => {
            let unit = render_systemd_unit(&paths)?;
            install_system_file(
                &Path::new("/etc/systemd/system").join(SYSTEMD_UNIT),
                unit.as_bytes(),
                "0644",
            )?;
            run_privileged("systemctl", &["daemon-reload".to_owned()])?;
            run_privileged(
                "systemctl",
                &[
                    "enable".to_owned(),
                    "--now".to_owned(),
                    SYSTEMD_UNIT.to_owned(),
                ],
            )?;
            run_privileged(
                "systemctl",
                &["restart".to_owned(), SYSTEMD_UNIT.to_owned()],
            )?;
            actions.push(format!("enabled and restarted {SYSTEMD_UNIT}"));
        }
        Platform::OpenRc => {
            let script = render_openrc_script(&paths)?;
            install_system_file(
                &Path::new("/etc/init.d").join(OPENRC_SCRIPT),
                script.as_bytes(),
                "0755",
            )?;
            run_privileged(
                "rc-update",
                &[
                    "add".to_owned(),
                    OPENRC_SCRIPT.to_owned(),
                    "default".to_owned(),
                ],
            )?;
            run_privileged(
                "rc-service",
                &[OPENRC_SCRIPT.to_owned(), "restart".to_owned()],
            )?;
            actions.push(format!("enabled and restarted {OPENRC_SCRIPT}"));
        }
        Platform::Macos => {
            let plist = render_launchd_plist(&paths)?;
            let destination = launchd_path();
            install_direct(&destination, plist.as_bytes(), 0o644)?;
            let domain = format!("gui/{}", current_uid()?);
            let _ = Command::new("launchctl")
                .args(["bootout", &format!("{domain}/{LAUNCHD_LABEL}")])
                .output();
            let output = Command::new("launchctl")
                .args(["bootstrap", &domain])
                .arg(&destination)
                .output()
                .map_err(|error| format!("run launchctl: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "launchctl bootstrap {LAUNCHD_LABEL} failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            actions.push(format!("loaded {LAUNCHD_LABEL}"));
        }
    }

    if !wait_for_listener(paths.listen, Duration::from_secs(15)) {
        return Err(format!(
            "installed palisade, but {} did not become ready within 15 seconds; inspect the service log",
            paths.listen
        ));
    }
    actions.push(format!("listening on https://{}", paths.listen));
    actions.push(format!(
        "config: {} (derived routes refresh from `{} services --json`)",
        paths.config.display(),
        mycelium_bin.display()
    ));
    Ok(actions)
}

fn status(args: &[String]) -> Result<Vec<String>, String> {
    let mut home = myceliumd::home_dir();
    let mut json_output = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json_output = true,
            "--path" => {
                index += 1;
                home = expand_home(args.get(index).ok_or("--path requires a directory")?);
            }
            other => return Err(format!("unknown palisade status argument `{other}`")),
        }
        index += 1;
    }
    let platform = platform()?;
    let paths = Paths::discover(&home);
    let (installed, state) = service_state(&platform, &paths);
    let listening = TcpStream::connect_timeout(&paths.listen, Duration::from_millis(300)).is_ok();
    let value = serde_json::json!({
        "installed": installed,
        "state": state,
        "platform": match platform { Platform::Systemd => "systemd", Platform::OpenRc => "openrc", Platform::Macos => "launchd" },
        "listen": paths.listen.to_string(),
        "listening": listening,
        "config": paths.config.display().to_string(),
        "binary": paths.binary.display().to_string(),
    });
    if json_output {
        return Ok(vec![value.to_string()]);
    }
    let mut lines = vec![
        format!(
            "palisade: {}",
            if installed {
                state.as_str()
            } else {
                "not installed"
            }
        ),
        format!("  listen: {}", paths.listen),
        format!("  config: {}", paths.config.display()),
        format!("  binary: {}", paths.binary.display()),
    ];
    if installed && !listening {
        lines.push("  listener is not accepting connections".into());
    }
    Ok(lines)
}

fn parse_uninstall(args: &[String]) -> Result<(PathBuf, bool, bool), String> {
    let mut home = myceliumd::home_dir();
    let mut write = false;
    let mut dry_run = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--write" => write = true,
            "--dry-run" => dry_run = true,
            "--path" => {
                index += 1;
                home = expand_home(args.get(index).ok_or("--path requires a directory")?);
            }
            other => return Err(format!("unknown palisade uninstall argument `{other}`")),
        }
        index += 1;
    }
    if write && dry_run {
        return Err("palisade uninstall accepts only one of --write or --dry-run".into());
    }
    if !write && !dry_run {
        return Err("palisade uninstall requires --write or --dry-run".into());
    }
    Ok((home, write, dry_run))
}

fn uninstall(args: &[String]) -> Result<Vec<String>, String> {
    let (home, _write, dry_run) = parse_uninstall(args)?;
    let platform = platform()?;
    let paths = Paths::discover(&home);
    let mut actions = Vec::new();
    match platform {
        Platform::Systemd => {
            let unit = Path::new("/etc/systemd/system").join(SYSTEMD_UNIT);
            if dry_run {
                actions.push(format!("would disable and remove {}", unit.display()));
            } else {
                let _ = run_privileged(
                    "systemctl",
                    &[
                        "disable".to_owned(),
                        "--now".to_owned(),
                        SYSTEMD_UNIT.to_owned(),
                    ],
                );
                run_privileged("rm", &["-f".to_owned(), unit.display().to_string()])?;
                run_privileged("systemctl", &["daemon-reload".to_owned()])?;
                actions.push(format!("removed {SYSTEMD_UNIT}"));
            }
        }
        Platform::OpenRc => {
            let script = Path::new("/etc/init.d").join(OPENRC_SCRIPT);
            if dry_run {
                actions.push(format!("would stop and remove {}", script.display()));
            } else {
                let _ =
                    run_privileged("rc-service", &[OPENRC_SCRIPT.to_owned(), "stop".to_owned()]);
                let _ = run_privileged("rc-update", &["del".to_owned(), OPENRC_SCRIPT.to_owned()]);
                run_privileged("rm", &["-f".to_owned(), script.display().to_string()])?;
                actions.push(format!("removed {OPENRC_SCRIPT}"));
            }
        }
        Platform::Macos => {
            let destination = launchd_path();
            if dry_run {
                actions.push(format!("would unload and remove {}", destination.display()));
            } else {
                let domain = format!("gui/{}", current_uid()?);
                let _ = Command::new("launchctl")
                    .args(["bootout", &format!("{domain}/{LAUNCHD_LABEL}")])
                    .output();
                let _ = fs::remove_file(&destination);
                actions.push(format!("removed {LAUNCHD_LABEL}"));
            }
        }
    }
    actions.push(format!(
        "kept config and certificate material under {} and {}",
        paths.dir.display(),
        paths.home.join("frontdoor").display()
    ));
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn material() -> CertificateMaterial {
        CertificateMaterial {
            cert: PathBuf::from("/home/a/.mycelium/frontdoor/server.pem"),
            key: PathBuf::from("/home/a/.mycelium/frontdoor/server-key.pem"),
            ca: Some(PathBuf::from("/home/a/.mycelium/frontdoor/ca.pem")),
            generated: false,
        }
    }

    #[test]
    fn config_enables_shared_discovery_and_uses_frontdoor_ca() {
        let config = render_config(
            "127.0.0.1:8443".parse().unwrap(),
            &material(),
            Path::new("/home/a/.mycelium/bin/mycelium"),
            Some("socks5h://127.0.0.1:1080"),
            "",
        );
        assert!(config.contains("mycelium_service_discovery = true"));
        assert!(config.contains("mcp_failover = true"));
        assert!(config.contains("mycelium_discovery_health_check = true"));
        assert!(config.contains("domain = \"*.myc\""));
        assert!(config.contains("ca_cert = \"/home/a/.mycelium/frontdoor/ca.pem\""));
        assert!(config.contains("enabled = false"));
        assert!(config.contains("allow_mutation = false"));
        assert!(config.contains("mycelium_service_proxy = \"socks5h://127.0.0.1:1080\""));
    }

    #[test]
    fn migrates_frontdoor_static_routes_and_mtls_gate() {
        let dir = std::env::temp_dir().join(format!("palisade-routes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("routes.json");
        std::fs::write(
            &path,
            r#"{"routes":[
                {"name":"mcp","hosts":["mcp.myc"],"upstream":"http://127.0.0.1:18805","service_kind":"mcp","priority":10},
                {"name":"hysteresis","hosts":["hysteresis.myc"],"service_kind":"hysteresis","require_client_cert":true,"priority":10},
                {"name":"public","hosts":["public.myc"],"upstream":"https://public.example"}
            ]}"#,
        )
        .unwrap();
        let rendered = render_migrated_servers(&path);
        assert!(rendered.contains("domain = \"mcp.myc\""));
        assert!(rendered.contains("service_kind = \"mcp\""));
        assert!(rendered.contains("addr = \"127.0.0.1:18805\""));
        assert!(rendered.contains("domain = \"hysteresis.myc\""));
        assert!(rendered.contains("type = \"mtls\""));
        assert!(!rendered.contains("public.myc"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn systemd_unit_runs_as_user_from_palisade_directory() {
        let dir = std::env::temp_dir().join(format!("palisade-unit-{}", std::process::id()));
        let paths = Paths::discover(&dir);
        let unit = render_systemd_unit(&paths).unwrap();
        assert!(unit.contains(&format!("WorkingDirectory={}", paths.dir.display())));
        assert!(unit.contains("Environment=\"HOME="));
        assert!(unit.contains(&format!("ExecStart=\"{}\"", paths.binary.display())));
        assert!(unit.contains("ExecReload=/bin/kill -HUP $MAINPID"));
    }

    #[test]
    fn openrc_script_declares_native_service() {
        let paths = Paths::discover(Path::new("/home/a/.mycelium"));
        let script = render_openrc_script(&paths).unwrap();
        assert!(script.starts_with("#!/sbin/openrc-run"));
        assert!(script.contains(&format!("command=\"{}\"", paths.binary.display())));
        assert!(script.contains("command_background=\"yes\""));
    }

    #[test]
    fn install_requires_explicit_write_or_dry_run() {
        assert!(parse_install(&[]).is_err());
        assert!(parse_install(&["--dry-run".into()]).unwrap().dry_run);
        assert!(parse_install(&["--dry-run".into(), "--write".into()])
            .unwrap_err()
            .contains("only one"));
    }
}
