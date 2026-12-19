use palisade::logging::{first_forwarded_ip, log_access, AccessEvent};
use palisade::metrics::{record_direct_access, DIRECT_ACCESS_TOTAL};
use serde_json::Value;
use std::io::{Result as IoResult, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter {
    inner: Arc<Mutex<Vec<u8>>>,
}

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter {
            inner: self.0.clone(),
        }
    }
}

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

#[test]
fn first_forwarded_ip_extracts_first_trimmed_value() {
    let header = " 198.51.100.42 , 203.0.113.5";
    assert_eq!(first_forwarded_ip(header), Some("198.51.100.42"));
    assert_eq!(first_forwarded_ip("   "), None);
    assert_eq!(first_forwarded_ip("10.0.0.1"), Some("10.0.0.1"));
}

fn capture_log<F: FnOnce()>(emit: F) -> Value {
    let buffer = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .json()
        .with_ansi(false)
        .with_current_span(false)
        .without_time()
        .with_target(true)
        .finish();

    tracing::subscriber::with_default(subscriber, emit);

    let output = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    serde_json::from_str(output.trim()).expect("valid json log")
}

#[test]
fn log_access_emits_json_with_client_ip() {
    let event = AccessEvent {
        origin: "thyra_mtls".into(),
        method: "GET".into(),
        host: "app.example.com".into(),
        path: "/status".into(),
        status: 200,
        duration: Duration::from_millis(12),
        forwarded_for: "198.51.100.42, 203.0.113.10".into(),
        peer_ip: "203.0.113.10".into(),
        message: "access".into(),
    };

    let log = capture_log(|| log_access(event));
    assert_eq!(log["target"], "palisade::access");
    let fields = &log["fields"];
    assert_eq!(fields["message"], "access");
    assert_eq!(fields["origin"], "thyra_mtls");
    assert_eq!(fields["method"], "GET");
    assert_eq!(fields["status"], 200);
    assert_eq!(fields["forwarded_for"], "198.51.100.42, 203.0.113.10");
    assert_eq!(fields["client_ip"], "198.51.100.42");
    assert_eq!(fields["peer_ip"], "203.0.113.10");
    assert_eq!(fields["path"], "/status");
}

#[test]
fn log_access_omits_client_ip_when_forwarded_missing() {
    let event = AccessEvent {
        origin: "direct_mtls".into(),
        method: "POST".into(),
        host: "secure.example.com".into(),
        path: "/token".into(),
        status: 401,
        duration: Duration::from_millis(34),
        forwarded_for: "".into(),
        peer_ip: "10.0.0.7".into(),
        message: "access (direct)".into(),
    };

    let log = capture_log(|| log_access(event));
    let fields = &log["fields"];
    assert_eq!(fields["message"], "access (direct)");
    assert_eq!(fields["origin"], "direct_mtls");
    assert!(fields.get("client_ip").is_none());
    assert_eq!(fields["peer_ip"], "10.0.0.7");
}

#[test]
fn record_direct_access_increments_metric() {
    let before = DIRECT_ACCESS_TOTAL.with_label_values(&["gateway"]).get();
    record_direct_access("gateway");
    let after = DIRECT_ACCESS_TOTAL.with_label_values(&["gateway"]).get();
    assert_eq!(after, before + 1);
}
