// src/metrics.rs
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use prometheus::{Encoder, HistogramVec, IntCounterVec, IntGauge, Registry, TextEncoder};
use std::time::Instant;

use lazy_static::lazy_static;

lazy_static! {
    pub static ref REGISTRY: Registry =
        Registry::new_custom(Some("palisade".into()), None).unwrap();
    pub static ref REQUEST_TOTAL: IntCounterVec = IntCounterVec::new(
        prometheus::Opts::new("requests_total", "Total number of requests handled"),
        &["method", "host", "status"]
    )
    .unwrap();
    pub static ref REQUEST_FAILURES: IntCounterVec = IntCounterVec::new(
        prometheus::Opts::new("request_failures_total", "Total number of failed requests"),
        &["method", "host", "status"]
    )
    .unwrap();
    pub static ref REQUEST_LATENCY: HistogramVec = HistogramVec::new(
        prometheus::HistogramOpts::new("request_latency_seconds", "Request latency in seconds"),
        &["method", "host"]
    )
    .unwrap();
    pub static ref ACTIVE_CONNS: IntGauge =
        IntGauge::new("active_connections", "Active TLS connections").unwrap();
    pub static ref BYTES_TRANSFERRED: IntCounterVec = IntCounterVec::new(
        prometheus::Opts::new("bytes_transferred_total", "Total bytes transferred"),
        &["direction", "host"]
    )
    .unwrap();
    pub static ref REQUEST_ORIGIN_TOTAL: IntCounterVec = IntCounterVec::new(
        prometheus::Opts::new(
            "request_origin_total",
            "Total number of requests grouped by authenticated origin"
        ),
        &["origin"]
    )
    .unwrap();
    pub static ref DIRECT_ACCESS_TOTAL: IntCounterVec = IntCounterVec::new(
        prometheus::Opts::new(
            "direct_access_total",
            "Requests missing X-Forwarded-For and likely bypassing expected proxies"
        ),
        &["entrypoint"]
    )
    .unwrap();
}

pub fn register_metrics() {
    REGISTRY.register(Box::new(REQUEST_TOTAL.clone())).unwrap();
    REGISTRY
        .register(Box::new(REQUEST_FAILURES.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(REQUEST_LATENCY.clone()))
        .unwrap();
    REGISTRY.register(Box::new(ACTIVE_CONNS.clone())).unwrap();
    REGISTRY
        .register(Box::new(BYTES_TRANSFERRED.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(REQUEST_ORIGIN_TOTAL.clone()))
        .unwrap();
    REGISTRY
        .register(Box::new(DIRECT_ACCESS_TOTAL.clone()))
        .unwrap();
}

/// `/metrics` endpoint
pub async fn metrics_endpoint() -> Result<Response<Full<Bytes>>, hyper::Error> {
    let encoder = TextEncoder::new();
    let metric_families = REGISTRY.gather();
    let mut buffer = vec![];
    encoder.encode(&metric_families, &mut buffer).unwrap();

    Ok(Response::builder()
        .header("Content-Type", encoder.format_type())
        .body(Full::new(Bytes::from(buffer)))
        .unwrap())
}

/// Helper timer to track latency + status success/failure
pub struct RequestTimer {
    start: Instant,
    method: String,
    host: String,
}

impl RequestTimer {
    pub fn start(method: &str, host: &str) -> Self {
        Self {
            start: Instant::now(),
            method: method.to_string(),
            host: host.to_string(),
        }
    }

    pub fn observe(self, success: bool, status: &str) {
        let elapsed = self.start.elapsed().as_secs_f64();
        REQUEST_LATENCY
            .with_label_values(&[&self.method, &self.host])
            .observe(elapsed);

        if !success {
            REQUEST_FAILURES
                .with_label_values(&[&self.method, &self.host, status])
                .inc();
        }
    }
}

pub fn record_request_origin(label: &str) {
    REQUEST_ORIGIN_TOTAL.with_label_values(&[label]).inc();
}

pub fn record_direct_access(entrypoint: &str) {
    DIRECT_ACCESS_TOTAL.with_label_values(&[entrypoint]).inc();
}
