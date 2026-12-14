//! `mycelium reservation`: inspect or run the bounded Pulse reconciliation step.
//!
//! The daemon owns the state file and the clock. This client adds no scheduler
//! and no second ledger; it is the shell/Soil host bridge to the same function
//! the `system.reservation-reconcile` Pulse action calls.

use myceliumd::client::{Client, ClientError};
use myceliumd::protocol::Request;

pub async fn command(args: &[String]) -> Result<Vec<String>, ClientError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Ok(usage());
    };
    let json = args.iter().any(|arg| arg == "--json");
    let mut client = Client::connect().await?;
    match subcommand {
        "status" => {
            let value = client.call(&Request::ReservationStatus).await?;
            if json {
                return Ok(vec![pretty(&value)]);
            }
            Ok(format_status(&value))
        }
        "reconcile" => {
            if !args.iter().any(|arg| arg == "--write") {
                return Err(ClientError::Protocol(
                    "reservation reconcile requires --write".into(),
                ));
            }
            let value = client
                .call(&Request::ReservationReconcile { write: true })
                .await?;
            if json {
                return Ok(vec![pretty(&value)]);
            }
            let actions = value
                .get("actions")
                .and_then(|actions| actions.as_array())
                .map(Vec::len)
                .unwrap_or(0);
            Ok(vec![format!(
                "reconciled at {}: {actions} action(s), grants={}, node_reservations={} ({})",
                value.get("at_ms").and_then(|at| at.as_u64()).unwrap_or(0),
                value
                    .get("grants")
                    .and_then(|count| count.as_u64())
                    .unwrap_or(0),
                value
                    .get("node_reservations")
                    .and_then(|count| count.as_u64())
                    .unwrap_or(0),
                value
                    .get("path")
                    .and_then(|path| path.as_str())
                    .unwrap_or("-"),
            )])
        }
        other => Ok(vec![
            format!("reservation: unknown command {other:?}"),
            usage().join("\n"),
        ]),
    }
}

fn format_status(value: &serde_json::Value) -> Vec<String> {
    let mut lines = vec![format!(
        "reservation: schema={} updated_at_ms={} state={}",
        value.get("schema").and_then(|v| v.as_str()).unwrap_or("-"),
        value
            .get("updated_at_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        myceliumd::reservation::path().display()
    )];
    let grants = value
        .get("ledger")
        .and_then(|ledger| ledger.get("grants"))
        .and_then(|grants| grants.as_object());
    let nodes = value
        .get("ledger")
        .and_then(|ledger| ledger.get("nodes"))
        .and_then(|nodes| nodes.as_object());
    lines.push(format!(
        "grants: {}",
        grants.map(|grants| grants.len()).unwrap_or(0)
    ));
    for grant in grants
        .into_iter()
        .flatten()
        .flat_map(|(_, grant)| grant.as_object())
    {
        lines.push(format!(
            "  {} node={} owner={} epoch={} state={} provider={}",
            grant
                .get("workload")
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            grant.get("node").and_then(|v| v.as_str()).unwrap_or("?"),
            grant.get("owner").and_then(|v| v.as_str()).unwrap_or("?"),
            grant.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0),
            grant.get("state").and_then(|v| v.as_str()).unwrap_or("?"),
            grant
                .get("provider")
                .and_then(|v| v.as_str())
                .unwrap_or("-"),
        ));
    }
    lines.push(format!(
        "node reservations: {}",
        nodes.map(|nodes| nodes.len()).unwrap_or(0)
    ));
    for reservation in nodes
        .into_iter()
        .flatten()
        .flat_map(|(_, reservation)| reservation.as_object())
    {
        lines.push(format!(
            "  {} owner={} priority={} reason={} expires_at={}",
            reservation
                .get("node")
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            reservation
                .get("owner")
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            reservation
                .get("priority")
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            reservation
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            reservation
                .get("expires_at")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        ));
    }
    lines
}

fn pretty(value: &serde_json::Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

fn usage() -> Vec<String> {
    [
        "usage: mycelium reservation status [--json]",
        "       mycelium reservation reconcile --write [--json]",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
