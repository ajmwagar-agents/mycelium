//! Track upstream socket lifetimes, including pending dials and upgraded streams.
//! A drain fence prevents stale routing snapshots from admitting new work.
use crate::config::ResolvedUpstream;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{lookup_host, TcpStream, ToSocketAddrs};

#[derive(Default)]
struct Activity {
    active: usize,
    fenced: bool,
}

fn registry() -> &'static Mutex<HashMap<SocketAddr, Activity>> {
    static REGISTRY: OnceLock<Mutex<HashMap<SocketAddr, Activity>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

struct Lease(SocketAddr);

impl Lease {
    fn acquire(addr: SocketAddr) -> io::Result<Self> {
        let mut entries = registry().lock().unwrap();
        let activity = entries.entry(addr).or_default();
        if activity.fenced {
            return Err(io::Error::other("upstream endpoint is draining"));
        }
        activity.active += 1;
        Ok(Self(addr))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut entries = registry().lock().unwrap();
        let activity = entries.get_mut(&self.0).expect("registered backend lease");
        activity.active -= 1;
        if activity.active == 0 && !activity.fenced {
            entries.remove(&self.0);
        }
    }
}

pub(crate) fn fence(addr: SocketAddr) {
    registry().lock().unwrap().entry(addr).or_default().fenced = true;
}

// Called only while the route-publication state lock is held. Re-publication
// explicitly authorizes reuse; unrelated publications never release a fence.
pub(crate) fn publish(addr: SocketAddr) {
    let mut entries = registry().lock().unwrap();
    if let Some(activity) = entries.get_mut(&addr) {
        activity.fenced = false;
        if activity.active == 0 {
            entries.remove(&addr);
        }
    }
}

pub(crate) fn is_drained(addr: SocketAddr) -> bool {
    registry()
        .lock()
        .unwrap()
        .get(&addr)
        .is_some_and(|a| a.fenced && a.active == 0)
}

pub(crate) struct TrackedStream {
    stream: TcpStream,
    _lease: Lease,
}

pub(crate) async fn connect(addr: impl ToSocketAddrs) -> io::Result<TrackedStream> {
    let mut last_error = io::Error::other("no upstream addresses resolved");
    for addr in lookup_host(addr).await? {
        // Reserve before awaiting connect: pending or cancelled dials count too.
        let lease = Lease::acquire(addr)?;
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                return Ok(TrackedStream {
                    stream,
                    _lease: lease,
                })
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Dial one resolved upstream. A discovered remote service with a configured
/// Mycelium SOCKS proxy is sent through `myceliumd`'s native
/// `mycelium/service/1` path; local and numeric-overlay candidates stay direct.
pub(crate) async fn connect_upstream(upstream: &ResolvedUpstream) -> io::Result<TrackedStream> {
    let Some(proxy) = &upstream.proxy else {
        return connect(upstream.addr).await;
    };
    let lease = Lease::acquire(upstream.addr)?;
    let stream = socks5_connect(&proxy.proxy, &proxy.host, proxy.port).await?;
    Ok(TrackedStream {
        stream,
        _lease: lease,
    })
}

async fn socks5_connect(proxy: &str, target_host: &str, target_port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [0x05, 0x00] {
        return Err(io::Error::other("service proxy refused no-auth SOCKS5"));
    }
    let host_bytes = target_host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(io::Error::other(
            "service proxy target hostname length is invalid",
        ));
    }
    let mut request = Vec::with_capacity(7 + host_bytes.len());
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            request.push(0x03);
            request.push(host_bytes.len() as u8);
            request.extend_from_slice(host_bytes);
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(io::Error::other(format!(
            "service proxy connect failed with status {}",
            reply[1]
        )));
    }
    let address_len = match reply[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        other => {
            return Err(io::Error::other(format!(
                "service proxy returned invalid address type {other}"
            )))
        }
    };
    let mut discard = vec![0u8; address_len + 2];
    stream.read_exact(&mut discard).await?;
    Ok(stream)
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn drain_is_endpoint_scoped_and_fences_late_admission() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = first.local_addr().unwrap();
        let stream = connect(addr).await.unwrap();
        let unrelated = connect(other.local_addr().unwrap()).await.unwrap();
        fence(addr);
        assert!(!is_drained(addr));
        assert!(connect(addr).await.is_err());
        drop(stream);
        assert!(is_drained(addr));
        // An unrelated stream remains alive and does not impede this drain.
        drop(unrelated);
        publish(addr);
        assert!(connect(addr).await.is_ok());
    }

    #[tokio::test]
    async fn failed_connect_releases_its_reservation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(connect(addr).await.is_err());
        fence(addr);
        assert!(is_drained(addr));
        publish(addr);
    }

    #[tokio::test]
    async fn socks_proxy_connect_uses_target_hostname_and_tracks_endpoint() {
        use crate::config::SocksTarget;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 5];
            stream.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut host = vec![0u8; head[4] as usize];
            stream.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"batty.myc");
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 4040);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            stream.write_all(b"ok").await.unwrap();
        });
        let upstream = ResolvedUpstream {
            name: Some("batty".into()),
            addr: "127.0.0.1:4040".parse().unwrap(),
            use_tls: false,
            tls_domain_override: None,
            priority: 0,
            weight: 100,
            index: 0,
            proxy: Some(SocksTarget {
                proxy: proxy.to_string(),
                host: "batty.myc".into(),
                port: 4040,
            }),
        };
        let mut track = connect_upstream(&upstream).await.unwrap();
        let mut greeting = [0u8; 2];
        track.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cancellation_releases_a_pending_dial_reservation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (ready, acquired) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _lease = Lease::acquire(addr).unwrap();
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        acquired.await.unwrap();
        fence(addr);
        assert!(!is_drained(addr));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(is_drained(addr));
        publish(addr);
    }
}
