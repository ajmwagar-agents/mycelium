use std::time::Duration;
use tracing::info;

pub struct AccessEvent {
    pub origin: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub duration: Duration,
    pub forwarded_for: String,
    pub peer_ip: String,
    pub message: String,
}

pub fn first_forwarded_ip(forwarded_for: &str) -> Option<&str> {
    forwarded_for
        .split(',')
        .map(|segment| segment.trim())
        .find(|segment| !segment.is_empty())
}

pub fn log_access(event: AccessEvent) {
    let AccessEvent {
        origin,
        method,
        host,
        path,
        status,
        duration,
        forwarded_for,
        peer_ip,
        message,
    } = event;

    let client_ip = first_forwarded_ip(&forwarded_for).map(|ip| ip.to_string());
    let duration_ms = duration.as_millis() as u64;

    match client_ip {
        Some(client_ip) => info!(
            target: "palisade::access",
            origin = origin.as_str(),
            method = method.as_str(),
            host = host.as_str(),
            path = path.as_str(),
            status,
            duration_ms,
            forwarded_for = forwarded_for.as_str(),
            client_ip = client_ip.as_str(),
            peer_ip = peer_ip.as_str(),
            "{}",
            message
        ),
        None => info!(
            target: "palisade::access",
            origin = origin.as_str(),
            method = method.as_str(),
            host = host.as_str(),
            path = path.as_str(),
            status,
            duration_ms,
            forwarded_for = forwarded_for.as_str(),
            peer_ip = peer_ip.as_str(),
            "{}",
            message
        ),
    }
}
