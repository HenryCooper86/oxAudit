//! TCP (`tcp` / `network`) sessions.
//!
//! The destination is the scope-checked host's pinned addresses (or the
//! typed IP); the template's host string is only an input to that check.
//! Every session is bounded by one overall deadline (the run timeout) and by
//! the response cap across everything it reads, so a slow or endless peer
//! cannot hold it open.
//!
//! Outcome honesty: a read that ends on a clean close or on the deadline is
//! the response (empty when nothing arrived, which templates rely on); a
//! read that fails is an error, never an empty answer, because a connection
//! the peer reset may have had more to send.

use std::net::{IpAddr, SocketAddr};

use oxaudit_nuclei::{TcpResponseData, TcpSessionSpec, TcpStep};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

use super::scope::HostId;
use super::{tls, Net, NetFailure};

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Connects to the first address that answers before `deadline`.
pub(crate) async fn connect(
    addrs: &[IpAddr],
    port: u16,
    deadline: Instant,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut last = "no addresses".to_string();
    for ip in addrs {
        let addr = SocketAddr::new(*ip, port);
        match timeout_at(deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr)),
            Ok(Err(e)) => last = format!("{addr}: {e}"),
            Err(_) => return Err(format!("{addr}: connection timed out")),
        }
    }
    Err(last)
}

/// Opens a scope-checked, admitted connection to `host_text:port`, wrapped
/// in TLS when asked. Returns the stream, the checked host and the peer.
pub(crate) async fn open(
    net: &Net,
    host_text: &str,
    port: u16,
    tls_wrap: bool,
    tls_versions: &[&'static rustls::SupportedProtocolVersion],
    deadline: Instant,
) -> Result<(Box<dyn Io>, HostId, SocketAddr, Option<TlsFacts>), (NetFailure, Option<HostId>)> {
    let host = net
        .scope
        .check_connect(host_text, port)
        .map_err(|r| (NetFailure::Refused(r), None))?;
    let addrs = net
        .pinned
        .addresses_for(&host)
        .map_err(|m| (NetFailure::Unresolved(m), Some(host.clone())))?;
    let (stream, peer) = connect(&addrs, port, deadline)
        .await
        .map_err(|m| (NetFailure::Connect(m), Some(host.clone())))?;
    if !tls_wrap {
        return Ok((Box::new(stream), host, peer, None));
    }
    let config = tls::client_config(tls_versions)
        .map_err(|m| (NetFailure::Unsupported(m), Some(host.clone())))?;
    let name =
        tls::server_name(&host).map_err(|m| (NetFailure::Protocol(m), Some(host.clone())))?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let stream = match timeout_at(deadline, connector.connect(name, stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err((
                NetFailure::Protocol(format!("TLS handshake failed: {e}")),
                Some(host),
            ))
        }
        Err(_) => {
            return Err((
                NetFailure::Connect("TLS handshake timed out".into()),
                Some(host),
            ))
        }
    };
    let facts = TlsFacts::from_connection(stream.get_ref().1);
    Ok((Box::new(stream), host, peer, Some(facts)))
}

/// What a finished handshake revealed.
#[derive(Debug, Clone, Default)]
pub(crate) struct TlsFacts {
    pub version: String,
    pub cipher: String,
    pub key_exchange: String,
    pub leaf_der: Option<Vec<u8>>,
}

impl TlsFacts {
    fn from_connection(conn: &rustls::ClientConnection) -> Self {
        TlsFacts {
            version: conn
                .protocol_version()
                .map(tls::version_name)
                .unwrap_or_default(),
            cipher: conn
                .negotiated_cipher_suite()
                .map(|s| {
                    let id = s.suite();
                    id.as_str()
                        .map(|n| n.replacen("TLS13_", "TLS_", 1))
                        .unwrap_or_else(|| format!("{id:?}"))
                })
                .unwrap_or_default(),
            key_exchange: conn
                .negotiated_key_exchange_group()
                .map(|g| {
                    let n = g.name();
                    n.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("{n:?}"))
                })
                .unwrap_or_default(),
            leaf_der: conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec()),
        }
    }
}

/// Reads one logical banner/response (up to `max` bytes, before `deadline`),
/// draining any immediately trailing packets arriving within a short 50 ms
/// coalescing window so multi-packet banners are not truncated on the first
/// syscall. A timeout with no bytes is an empty read, not an error; an I/O
/// error is one, in the first read and in the drain alike.
async fn read_once(io: &mut Box<dyn Io>, max: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    if max == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; max.min(64 * 1024)];
    match timeout_at(deadline, io.read(&mut buf)).await {
        Ok(Ok(0)) | Err(_) => return Ok(Vec::new()),
        Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        Ok(Err(e)) => return Err(e.to_string()),
    }
    // Drain any immediately-queued continuation packets without blocking past
    // 50 ms idle or the overall deadline. The window closing, or a clean
    // close, ends the response with what arrived; a failed read does not let
    // what arrived pass for the whole answer.
    while out.len() < max {
        let want = (max - out.len()).min(buf.len());
        let drain_until = (Instant::now() + std::time::Duration::from_millis(50)).min(deadline);
        match timeout_at(drain_until, io.read(&mut buf[..want])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

/// Reads until the peer closes, `max` bytes, or `deadline`. A clean close and
/// the deadline end the read with the bytes that arrived; only an I/O error
/// (a reset connection, for example) fails it.
async fn read_all(io: &mut Box<dyn Io>, max: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    while out.len() < max {
        let want = (max - out.len()).min(buf.len());
        match timeout_at(deadline, io.read(&mut buf[..want])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

/// The peer failed a read after the connection was made. What arrived before
/// cannot be told from a complete answer, so the session is not evaluated.
fn read_failed(error: String) -> NetFailure {
    NetFailure::Protocol(format!("read failed: {error}"))
}

/// Runs one TCP session. The result is everything sent and received.
pub(crate) async fn execute_tcp(
    net: &Net,
    spec: &TcpSessionSpec,
) -> Result<TcpResponseData, NetFailure> {
    // Scope first, so a refused host never takes a token.
    let host = net
        .scope
        .check_connect(&spec.host, spec.port)
        .map_err(NetFailure::Refused)?;
    let _admission = net.admit(&host.key()).await.map_err(NetFailure::Halted)?;
    let deadline = Instant::now() + net.limits.timeout;
    let versions = [&rustls::version::TLS12, &rustls::version::TLS13];
    let (mut io, _, _, _) = open(net, &host.key(), spec.port, spec.tls, &versions, deadline)
        .await
        .map_err(|(f, _)| f)?;

    let cap = net.limits.max_response_bytes;
    let mut resp = TcpResponseData::default();
    for step in &spec.steps {
        match step {
            TcpStep::Send(bytes) => {
                match timeout_at(deadline, io.write_all(bytes)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(NetFailure::Protocol(format!("write failed: {e}"))),
                    Err(_) => return Err(NetFailure::Protocol("write timed out".into())),
                }
                let _ = timeout_at(deadline, io.flush()).await;
                resp.request.extend_from_slice(bytes);
            }
            TcpStep::Read { size, name } => {
                let room = cap.saturating_sub(resp.raw.len());
                resp.truncated |= *size > room;
                let data = read_once(&mut io, (*size).min(room), deadline)
                    .await
                    .map_err(read_failed)?;
                resp.raw.extend_from_slice(&data);
                if let Some(n) = name {
                    resp.named.push((n.clone(), data.clone()));
                }
                resp.data = data;
            }
        }
    }
    let room = cap.saturating_sub(resp.raw.len());
    let last = if spec.read_all {
        let data = read_all(&mut io, room, deadline)
            .await
            .map_err(read_failed)?;
        // A read that stopped at the cap may have left bytes unread.
        resp.truncated |= data.len() >= room;
        data
    } else {
        resp.truncated |= spec.read_size > room;
        read_once(&mut io, spec.read_size.min(room), deadline)
            .await
            .map_err(read_failed)?
    };
    if !last.is_empty() || spec.steps.iter().all(|s| matches!(s, TcpStep::Send(_))) {
        resp.raw.extend_from_slice(&last);
        resp.data = last;
    }
    let _ = timeout_at(deadline, io.shutdown()).await;
    Ok(resp)
}
