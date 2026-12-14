//! Bounded shell bridge to the canonical owner-scoped placement fence.
//!
//! This is a thin wrapper over `placement::Store`; it adds no registry,
//! scheduler, or second lock. It exists so a migration hook can claim, check,
//! revoke, or run the side-effect sink under the exact owner/epoch fence.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use mycelium_service_lease::placement::{Claim, Snapshot, Store};

const USAGE: &str = "usage:\n  \
  mycelium-placement --path FILE --node-id ID <command> ...\n\
commands:\n  \
  claim --resource R --owner O --epoch N --endpoint E [--ttl-secs S]\n  \
  check --resource R --owner O --epoch N\n  \
  renew --resource R --owner O --epoch N [--ttl-secs S]\n  \
  revoke --resource R --owner O --epoch N\n  \
  sink --resource R --owner O --epoch N --marker PATH\n";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mycelium-placement: {error}");
            ExitCode::FAILURE
        }
    }
}

struct Options {
    path: Option<PathBuf>,
    node_id: Option<String>,
    resource: Option<String>,
    owner: Option<String>,
    epoch: Option<u64>,
    endpoint: Option<String>,
    ttl_secs: u64,
    marker: Option<PathBuf>,
    rest: Vec<String>,
}

impl Options {
    fn parse(args: Vec<String>) -> Result<Self, String> {
        let mut options = Self {
            path: None,
            node_id: None,
            resource: None,
            owner: None,
            epoch: None,
            endpoint: None,
            ttl_secs: 300,
            marker: None,
            rest: Vec::new(),
        };
        let mut index = 0;
        while index < args.len() {
            let value = |index: usize| {
                args.get(index + 1)
                    .cloned()
                    .ok_or_else(|| format!("{} needs a value", args[index]))
            };
            match args[index].as_str() {
                "--path" => {
                    options.path = Some(PathBuf::from(value(index)?));
                    index += 2;
                }
                "--node-id" => {
                    options.node_id = Some(value(index)?);
                    index += 2;
                }
                "--resource" => {
                    options.resource = Some(value(index)?);
                    index += 2;
                }
                "--owner" => {
                    options.owner = Some(value(index)?);
                    index += 2;
                }
                "--epoch" => {
                    options.epoch = Some(
                        value(index)?
                            .parse()
                            .map_err(|_| "--epoch must be a number".to_string())?,
                    );
                    index += 2;
                }
                "--endpoint" => {
                    options.endpoint = Some(value(index)?);
                    index += 2;
                }
                "--ttl-secs" => {
                    options.ttl_secs = value(index)?
                        .parse()
                        .map_err(|_| "--ttl-secs must be a number".to_string())?;
                    index += 2;
                }
                "--marker" => {
                    options.marker = Some(PathBuf::from(value(index)?));
                    index += 2;
                }
                other if !other.starts_with('-') => {
                    options.rest.push(other.to_string());
                    index += 1;
                }
                other => return Err(format!("unknown option {other}\n{USAGE}")),
            }
        }
        Ok(options)
    }

    fn require(&self, value: &Option<String>, name: &str) -> Result<String, String> {
        value
            .clone()
            .ok_or_else(|| format!("{name} is required\n{USAGE}"))
    }
}

fn print_snapshot(snapshot: &Snapshot) {
    println!(
        "{}",
        serde_json::json!({
            "resource": snapshot.resource,
            "owner": snapshot.owner,
            "epoch": snapshot.epoch,
            "endpoint": snapshot.endpoint,
            "state": snapshot.state,
            "observed_at": snapshot.observed_at,
            "expires_at": snapshot.expires_at,
        })
    );
}

fn run(args: Vec<String>) -> Result<(), String> {
    let options = Options::parse(args)?;
    let path = options
        .path
        .clone()
        .ok_or_else(|| format!("--path is required\n{USAGE}"))?;
    let node_id = options
        .node_id
        .clone()
        .ok_or_else(|| format!("--node-id is required\n{USAGE}"))?;
    let command = options
        .rest
        .first()
        .map(String::as_str)
        .ok_or_else(|| USAGE.trim_end().to_owned())?;
    let resource = options.require(&options.resource, "--resource")?;
    let owner = options.require(&options.owner, "--owner")?;
    let epoch = options
        .epoch
        .ok_or_else(|| format!("--epoch is required\n{USAGE}"))?;
    let store = Store::at(path, node_id);
    let snapshot = match command {
        "claim" => {
            let endpoint = options.require(&options.endpoint, "--endpoint")?;
            store
                .claim(&Claim {
                    resource,
                    owner,
                    epoch,
                    endpoint,
                    ttl_secs: options.ttl_secs,
                })
                .map_err(|error| error.to_string())?
        }
        "check" => store
            .check(&resource, &owner, epoch)
            .map_err(|error| error.to_string())?,
        "renew" => store
            .renew(&resource, &owner, epoch)
            .map_err(|error| error.to_string())?,
        "revoke" => store
            .revoke(&resource, &owner, epoch)
            .map_err(|error| error.to_string())?,
        "sink" => {
            let marker = options
                .marker
                .clone()
                .ok_or_else(|| format!("--marker is required\n{USAGE}"))?;
            store
                .with_current_claim(&resource, &owner, epoch, || {
                    let mut file = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&marker)?;
                    writeln!(file, "{resource} owner={owner} epoch={epoch}")?;
                    Ok(())
                })
                .map_err(|error| error.to_string())?;
            store
                .check(&resource, &owner, epoch)
                .map_err(|error| error.to_string())?
        }
        other => return Err(format!("unknown command {other:?}\n{USAGE}")),
    };
    print_snapshot(&snapshot);
    Ok(())
}
