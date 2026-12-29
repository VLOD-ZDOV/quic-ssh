//! Native HTTPS tunnel transport: `stream-one` (single full-duplex `POST`) or
//! `packet-up` (XHTTP-style split `GET` download + sequential `POST` uploads).
//!
//! # Architecture
//!
//! ```text
//! qsh client ── HTTPS (HTTP/3 or HTTP/2, TLS 1.3) ──► reverse proxy ── h2c (loopback) ──► qshd
//!            └────────────── end-to-end qsh TLS + host key + yamux ──────────────────────┘
//! ```
//!
//! - The reverse proxy terminates only the outer HTTPS layer and forwards
//!   requests over cleartext HTTP/2 (`h2c`) to `qshd` listening on a loopback
//!   address (`127.0.0.1` or `[::1]`).
//! - Inside the HTTP stream(s), `qsh` and `qshd` still run the normal inner
//!   TLS 1.3 handshake, verify the `qshd` host key, derive the TLS exporter,
//!   and multiplex sessions over `yamux`. The proxy sees HTTP metadata (host,
//!   path, timing, byte volume) but cannot read or tamper with session data.
//! - Two wire modes are supported on the same `http_path`:
//!   - `stream-one` (default): one bidirectional `POST <path>` with
//!     `Content-Type: application/qsh`. Fastest, works with Caddy (`h2c://`)
//!     and Nginx 1.29.4+ (`proxy_http_version 2`).
//!   - `packet-up` (XHTTP-style): one streaming `GET <path>/<32-hex-id>` for
//!     server->client bytes and finite `POST <path>/<32-hex-id>/<seq>` chunks
//!     (`Content-Type: application/octet-stream`, `X-Padding`) for
//!     client->server bytes. Works through Cloudflare and proxies that buffer
//!     `POST` request bodies.
//! - Because every stream travels over one ordered byte stream, QUIC unreliable
//!   datagrams (UDP forwarding over datagrams) are unavailable in this mode.
//!
//! # Security invariants
//!
//! - `qshd` refuses non-loopback listen addresses or `tcp = false` when
//!   `http_path` is set ([`check_backend`]).
//! - `qshd` never trusts `X-Forwarded-For` or `Forwarded` headers; all peers
//!   report the proxy's loopback address.
//! - Only exact `stream-one` (`POST <path>`) or valid `packet-up`
//!   (`GET <path>/<id>`, `POST <path>/<id>/<seq>`) requests are accepted;
//!   everything else receives `404`.
//! - Both outer HTTP/3 and HTTP/2 require TLS 1.3 and verify the server
//!   certificate against bundled WebPKI roots or a trusted `HTTPSCAFile`.
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use http::header::HeaderValue;
use http::{header, Method, Request, Response, StatusCode};
use rand::Rng;
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use super::{Bind, Family, Incoming, Mode, HANDSHAKE_TIMEOUT};

/// `stream-one` `Content-Type` (backward-compatible with v2.3.0).
const MIME: &str = "application/qsh";
/// Neutral binary `Content-Type` used by `packet-up` (also accepted on `stream-one`).
const OCTET_MIME: &str = "application/octet-stream";
/// Internal duplex pipe buffer between the HTTP stream and the inner TLS layer.
const BUFFER: usize = 64 * 1024;
/// Maximum payload chunk read per write into HTTP/2 or HTTP/3 DATA frames.
const FRAME: usize = 16 * 1024;
/// Maximum concurrent in-flight `packet-up` POST uploads over HTTP/2.
const PACKET_UP_WINDOW: usize = 6;
/// Client upload chunk size for `packet-up` POST requests.
const PACKET_UP_CHUNK: usize = 32 * 1024;
/// Maximum `packet-up` POST body accepted by `qshd` (larger returns `413`).
const MAX_PACKET_UP_CHUNK: usize = 64 * 1024;
/// Maximum concurrent `packet-up` sessions tracked by one `Backend`.
const MAX_PACKET_SESSIONS: usize = 128;
/// Maximum concurrent `packet-up` POST chunk readers across all proxy connections.
const MAX_PACKET_CHUNKS: usize = 128;
/// Maximum concurrent `packet-up` POST chunk readers for a single session,
/// preventing one unauthenticated session from starving all others.
const MAX_SESSION_PACKET_CHUNKS: usize = PACKET_UP_WINDOW * 2;
/// Maximum time a `packet-up` POST waits to enqueue a chunk into a full session channel.
const PACKET_UP_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time to wait for HTTP/2 or HTTP/3 send flow-control capacity before
/// tearing down a stalled tunnel stream.
const FLOW_TIMEOUT: Duration = Duration::from_secs(30);
/// Brief grace period for the opposite direction to flush final bytes on clean EOF.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum out-of-order `packet-up` chunks buffered per session.
const MAX_REORDER_CHUNKS: usize = 32;
/// Maximum out-of-order `packet-up` bytes buffered per session.
const MAX_REORDER_BYTES: usize = 512 * 1024;
/// Maximum length of a custom `HTTPSUserAgent` header value.
const MAX_USER_AGENT: usize = 512;

/// Wire mode for the HTTPS tunnel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TunnelMode {
    /// Try `stream-one` first and fall back to `packet-up` if the proxy rejects it.
    #[default]
    Auto,
    /// Single bidirectional `POST <path>` (fastest; requires full-duplex proxy).
    StreamOne,
    /// XHTTP-style split `GET <path>/<id>` + pipelined `POST <path>/<id>/<seq>`
    /// (works through Cloudflare and proxies that buffer POST bodies).
    PacketUp,
}

impl TunnelMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "stream-one" | "stream" => Ok(Self::StreamOne),
            "packet-up" | "xhttp" => Ok(Self::PacketUp),
            other => bail!("HTTPSMode must be auto, stream-one, or packet-up, got {other:?}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::StreamOne => "stream-one",
            Self::PacketUp => "packet-up",
        }
    }
}

/// Client-side HTTPS tunnel options.
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub mode: TunnelMode,
    pub user_agent: Option<String>,
}

/// Validates a custom `HTTPSUserAgent` value (non-empty, bounded, valid HTTP header).
pub(crate) fn check_user_agent(ua: &str) -> Result<()> {
    ensure!(
        !ua.is_empty() && ua.len() <= MAX_USER_AGENT && HeaderValue::from_str(ua).is_ok(),
        "HTTPSUserAgent must be a valid single-line HTTP header value (at most {MAX_USER_AGENT} bytes)"
    );
    Ok(())
}

/// Validates an HTTPS tunnel path (`http_path` / `HTTPSPath`).
///
/// Requires a leading `/`, at most 2048 bytes, non-empty segments (no `//`,
/// trailing `/`, `.`, or `..`), and only unreserved ASCII path characters
/// (`A-Z`, `a-z`, `0-9`, `/`, `.`, `_`, `~`, `-`) — no query string, fragment,
/// or percent-encoding.
pub(crate) fn check_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path.len() <= 2048
            && path
                .split('/')
                .skip(1)
                .all(|p| !matches!(p, "" | "." | ".."))
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b)),
        "expected a literal HTTP path such as /qshdpath, without query or fragment"
    );
    Ok(())
}

/// Validates server-side backend settings before binding the `h2c` listener.
///
/// The backend carries cleartext HTTP/2 between the local reverse proxy and
/// `qshd`, so it is restricted to loopback addresses with `tcp = true`.
pub(crate) fn check_backend(addr: SocketAddr, tcp: bool, path: &str) -> Result<()> {
    ensure!(
        tcp && addr.ip().is_loopback(),
        "http_path requires tcp = true and a loopback listen address"
    );
    check_path(path)
}

/// Aborts a background HTTP connection driver task when dropped, preventing
/// detached tasks on cancellation or handshake timeout.
struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Server-side admission callback checked before replying `200 OK` on h2c.
/// Receives `(proxy_ip, in_flight_handoff_count)` and returns whether the server
/// has room under `max_connections` and `max_startups`.
pub(crate) type AdmitFn = Arc<dyn Fn(std::net::IpAddr, usize) -> bool + Send + Sync>;

/// Duplex stream wrapper that notifies its backing HTTP/2 pipe immediately when
/// `qshd` drops the connection, so stalled flow-control sends do not linger.
pub struct HttpStream {
    inner: DuplexStream,
    _closed: Option<tokio::sync::oneshot::Sender<()>>,
}

impl tokio::io::AsyncRead for HttpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for HttpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Per-session state for `packet-up`: upload channel + per-session chunk semaphore.
#[derive(Clone)]
struct PacketSession {
    tx: mpsc::Sender<(u64, Bytes)>,
    chunk_slots: Arc<tokio::sync::Semaphore>,
}

/// Server-side table of active `packet-up` sessions keyed by 32-hex session ID.
type PacketSessions = Arc<StdMutex<HashMap<String, PacketSession>>>;

/// Removes a `packet-up` session from [`PacketSessions`] when its `GET` stream ends.
struct SessionGuard {
    sessions: PacketSessions,
    id: String,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sessions.lock() {
            map.remove(&self.id);
        }
    }
}

/// Loopback cleartext HTTP/2 (`h2c`) listener that accepts tunneled `qsh`
/// connections from a local reverse proxy (Caddy, Nginx, Cloudflare Tunnel, etc.).
pub(super) struct Backend {
    pub addr: SocketAddr,
    incoming: Mutex<mpsc::Receiver<Incoming>>,
    admit: Arc<std::sync::RwLock<Option<AdmitFn>>>,
    _listener: Driver,
}

impl Backend {
    /// Binds a loopback TCP listener and spawns the `h2c` accept loop.
    ///
    /// Concurrency is bounded at two layers before handing off to `qshd`'s
    /// normal connection admission limits: at most 64 concurrent proxy TCP
    /// connections (`slots`), up to 64 concurrent HTTP/2 streams per proxy
    /// connection, a 32-slot handoff queue (overflow returns HTTP `503`), and
    /// at most 128 concurrent `packet-up` sessions.
    pub async fn bind(
        addr: SocketAddr,
        path: String,
        tls: Arc<rustls::ServerConfig>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(32);
        let sessions: PacketSessions = Arc::new(StdMutex::new(HashMap::new()));
        let admit: Arc<std::sync::RwLock<Option<AdmitFn>>> = Arc::new(std::sync::RwLock::new(None));
        // One proxy connection can carry many independent logins. Bound the
        // HTTP work before handing each stream to qshd's normal admission limits.
        let slots = Arc::new(tokio::sync::Semaphore::new(64));
        let chunk_slots = Arc::new(tokio::sync::Semaphore::new(MAX_PACKET_CHUNKS));
        let admit_loop = admit.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    break;
                };
                let (socket, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        super::accept_failed(&e).await;
                        continue;
                    }
                };
                let (path, tx, tls, sessions, chunk_slots, admit) = (
                    path.clone(),
                    tx.clone(),
                    tls.clone(),
                    sessions.clone(),
                    chunk_slots.clone(),
                    admit_loop.clone(),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = serve(socket, peer, &path, tls, tx, sessions, chunk_slots, admit).await {
                        tracing::debug!("h2c proxy connection ended: {e:#}");
                    }
                });
            }
        });
        Ok(Self {
            addr,
            incoming: Mutex::new(rx),
            admit,
            _listener: Driver(task),
        })
    }

    pub fn set_admit(&self, f: AdmitFn) {
        *self.admit.write().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    pub async fn accept(&self) -> Result<Incoming> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .context("HTTP listener closed")
    }
}

/// Checks whether `id` is a valid 128-bit lowercase hex `packet-up` session ID.
fn is_session_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

enum Route<'a> {
    /// `POST <path>` (`stream-one`).
    StreamOne(&'static str),
    /// `GET <path>/<id>` (`packet-up` download stream).
    PacketDown(&'a str),
    /// `POST <path>/<id>/<seq>` (`packet-up` upload chunk).
    PacketUp(&'a str, u64),
}

fn route<'a>(req: &'a Request<h2::RecvStream>, base: &str) -> Option<Route<'a>> {
    // Reject query strings or non-matching prefixes.
    let pq = req.uri().path_and_query()?.as_str();
    let rest = pq.strip_prefix(base)?;
    let ct = req.headers().get(header::CONTENT_TYPE);
    if rest.is_empty() {
        if req.method() != Method::POST {
            return None;
        }
        let mime = match ct.and_then(|v| v.to_str().ok()) {
            Some(MIME) => MIME,
            Some(OCTET_MIME) => OCTET_MIME,
            _ => return None,
        };
        return Some(Route::StreamOne(mime));
    }
    let tail = rest.strip_prefix('/')?;
    match *req.method() {
        Method::GET if is_session_id(tail) => Some(Route::PacketDown(tail)),
        Method::POST => {
            let (id, seq_str) = tail.split_once('/')?;
            if !is_session_id(id) || seq_str.is_empty() || seq_str.len() > 20 {
                return None;
            }
            if ct.and_then(|v| v.to_str().ok()) != Some(OCTET_MIME) {
                return None;
            }
            let seq: u64 = seq_str.parse().ok()?;
            Some(Route::PacketUp(id, seq))
        }
        _ => None,
    }
}

/// Serves one `h2c` TCP connection from the local reverse proxy.
///
/// Closes idle proxy connections that have no active streams for 30 s.
/// Supports both `stream-one` (`POST <path>`) and `packet-up`
/// (`GET <path>/<id>` + `POST <path>/<id>/<seq>`). Unknown routes return `404`,
/// oversized chunks return `413`, and saturated queues return `503`.
#[allow(clippy::too_many_arguments)]
async fn serve(
    socket: TcpStream,
    peer: SocketAddr,
    path: &str,
    tls: Arc<rustls::ServerConfig>,
    tx: mpsc::Sender<Incoming>,
    sessions: PacketSessions,
    chunk_slots: Arc<tokio::sync::Semaphore>,
    admit: Arc<std::sync::RwLock<Option<AdmitFn>>>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let local = socket.local_addr()?.ip();
    let mut conn = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(64)
            .max_header_list_size(16_384)
            .handshake::<_, Bytes>(socket),
    )
    .await??;
    loop {
        let next = tokio::select! {
            biased;
            _ = tx.closed() => break,
            result = conn.accept() => result,
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if !conn.has_streams() { break; }
                continue;
            }
        };
        let Some(next) = next else { break };
        let (req, mut response) = next?;
        match route(&req, path) {
            None => {
                let _ = response.send_response(Response::builder().status(404).body(())?, true);
            }
            Some(Route::StreamOne(mime)) => {
                let in_flight = tx.max_capacity() - tx.capacity();
                let admitted = admit
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_none_or(|f| f(peer.ip(), in_flight));
                if !admitted {
                    let _ = response.send_response(Response::builder().status(503).body(())?, true);
                    continue;
                }
                let Ok(slot) = tx.try_reserve() else {
                    let _ = response.send_response(Response::builder().status(503).body(())?, true);
                    continue;
                };
                let ok = Response::builder()
                    .header(header::CONTENT_TYPE, mime)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("x-accel-buffering", "no")
                    .body(())?;
                let Ok(send) = response.send_response(ok, false) else {
                    continue;
                };
                let stream = h2_server_pipe(send, req.into_body());
                // Do not accept a claimed source address from HTTP headers.
                slot.send(Incoming::Http(stream, peer, tls.clone(), local));
            }
            Some(Route::PacketDown(id)) => {
                let id = id.to_string();
                let in_flight = tx.max_capacity() - tx.capacity();
                let admitted = admit
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_none_or(|f| f(peer.ip(), in_flight));
                if !admitted {
                    let _ = response.send_response(Response::builder().status(503).body(())?, true);
                    continue;
                }
                let Ok(slot) = tx.try_reserve() else {
                    let _ = response.send_response(Response::builder().status(503).body(())?, true);
                    continue;
                };
                let (up_tx, up_rx) = mpsc::channel::<(u64, Bytes)>(MAX_REORDER_CHUNKS);
                let session = PacketSession {
                    tx: up_tx,
                    chunk_slots: Arc::new(tokio::sync::Semaphore::new(MAX_SESSION_PACKET_CHUNKS)),
                };
                let inserted = {
                    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if map.contains_key(&id) {
                        Err(StatusCode::CONFLICT)
                    } else if map.len() >= MAX_PACKET_SESSIONS {
                        Err(StatusCode::SERVICE_UNAVAILABLE)
                    } else {
                        map.insert(id.clone(), session);
                        Ok(())
                    }
                };
                if let Err(code) = inserted {
                    let _ = response.send_response(Response::builder().status(code).body(())?, true);
                    continue;
                }
                let ok = Response::builder()
                    .header(header::CONTENT_TYPE, OCTET_MIME)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("x-accel-buffering", "no")
                    .body(())?;
                let Ok(send) = response.send_response(ok, false) else {
                    sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                    continue;
                };
                let guard = SessionGuard { sessions: sessions.clone(), id };
                let stream = packet_up_server_pipe(send, up_rx, guard, FLOW_TIMEOUT);
                slot.send(Incoming::Http(stream, peer, tls.clone(), local));
            }
            Some(Route::PacketUp(id, seq)) => {
                let session = sessions.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned();
                let Some(session) = session else {
                    let _ = response.send_response(Response::builder().status(404).body(())?, true);
                    continue;
                };
                let Ok(session_permit) = session.chunk_slots.try_acquire_owned() else {
                    let _ = response.send_response(Response::builder().status(503).body(())?, true);
                    continue;
                };
                let Ok(chunk_permit) = chunk_slots.clone().try_acquire_owned() else {
                    let _ = response.send_response(Response::builder().status(503).body(())?, true);
                    continue;
                };
                let body = req.into_body();
                tokio::spawn(async move {
                    let _permits = (session_permit, chunk_permit);
                    serve_packet_up_chunk(body, response, session.tx, seq, HANDSHAKE_TIMEOUT).await;
                });
            }
        }
    }
    Ok(())
}

/// Sends `data` on an HTTP/2 `SendStream` respecting flow control, bounded by a
/// single total deadline `limit` so a peer dripping 1-byte `WINDOW_UPDATE`s
/// cannot stall the task indefinitely.
async fn send_h2_bytes(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    eof: bool,
    limit: Duration,
) -> Result<()> {
    if data.is_empty() {
        if eof {
            send.send_data(Bytes::new(), true)?;
        }
        return Ok(());
    }
    tokio::time::timeout(limit, async {
        while !data.is_empty() {
            send.reserve_capacity(data.len());
            let cap = futures::future::poll_fn(|cx| send.poll_capacity(cx))
                .await
                .context("HTTP/2 closed")??;
            if cap > 0 {
                let piece = data.split_to(cap.min(data.len()));
                let last = eof && data.is_empty();
                send.send_data(piece, last)?;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("HTTP/2 flow control stalled")?
}

/// Runs both directions of a bidirectional pipe; on clean EOF of one side,
/// gives the opposite side up to [`DRAIN_TIMEOUT`] to flush final bytes before
/// stopping, while an error ends both immediately.
async fn run_duplex_pipe(
    a: impl std::future::Future<Output = Result<()>>,
    b: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    tokio::pin!(a, b);
    tokio::select! {
        r = &mut a => {
            r?;
            let _ = tokio::time::timeout(DRAIN_TIMEOUT, b).await;
            Ok(())
        }
        r = &mut b => {
            r?;
            let _ = tokio::time::timeout(DRAIN_TIMEOUT, a).await;
            Ok(())
        }
    }
}

/// Reads one `packet-up` `POST` body (up to [`MAX_PACKET_UP_CHUNK`]) within
/// `read_timeout` and feeds it to the session's ordered reassembler, replying
/// `200`, `408`, `413`, `404`, or `503`.
async fn serve_packet_up_chunk(
    mut recv: h2::RecvStream,
    mut response: h2::server::SendResponse<Bytes>,
    sender: mpsc::Sender<(u64, Bytes)>,
    seq: u64,
    read_timeout: Duration,
) {
    let mut buf = BytesMut::new();
    let read_body = async {
        while let Some(chunk) = recv.data().await {
            let Ok(data) = chunk else {
                return Err(None);
            };
            if buf.len() + data.len() > MAX_PACKET_UP_CHUNK {
                return Err(Some(StatusCode::PAYLOAD_TOO_LARGE));
            }
            buf.extend_from_slice(&data);
            let _ = recv.flow_control().release_capacity(data.len());
        }
        Ok(())
    };
    let enqueue_timeout = read_timeout.min(PACKET_UP_ENQUEUE_TIMEOUT);
    let status = match tokio::time::timeout(read_timeout, read_body).await {
        Ok(Ok(())) => match tokio::time::timeout(enqueue_timeout, sender.send((seq, buf.freeze()))).await {
            Ok(Ok(())) => StatusCode::OK,
            Ok(Err(_)) => StatusCode::NOT_FOUND,
            Err(_) => StatusCode::SERVICE_UNAVAILABLE,
        },
        Ok(Err(Some(code))) => code,
        Ok(Err(None)) => return,
        Err(_) => StatusCode::REQUEST_TIMEOUT,
    };
    if let Ok(resp) = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .body(())
    {
        let _ = response.send_response(resp, true);
    }
}

/// Bridges a `packet-up` session's `GET` download stream and ordered `POST`
/// upload channel to an [`HttpStream`] for the inner TLS + yamux layer.
fn packet_up_server_pipe(
    mut send: h2::SendStream<Bytes>,
    mut up_rx: mpsc::Receiver<(u64, Bytes)>,
    guard: SessionGuard,
    flow_timeout: Duration,
) -> HttpStream {
    let (io, pipe) = tokio::io::duplex(BUFFER);
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _guard = guard;
        let (mut reader, mut writer) = tokio::io::split(pipe);
        let download = async {
            let mut buf = [0; FRAME];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    send_h2_bytes(&mut send, Bytes::new(), true, flow_timeout).await?;
                    return Ok::<_, anyhow::Error>(());
                }
                send_h2_bytes(&mut send, Bytes::copy_from_slice(&buf[..n]), false, flow_timeout).await?;
            }
        };
        let upload = async {
            let mut next_seq: u64 = 0;
            let mut reorder: BTreeMap<u64, Bytes> = BTreeMap::new();
            let mut reorder_bytes: usize = 0;
            while let Some((seq, data)) = up_rx.recv().await {
                if seq < next_seq {
                    continue;
                }
                if seq == next_seq {
                    if data.is_empty() {
                        let _ = writer.shutdown().await;
                        return Ok::<_, anyhow::Error>(());
                    }
                    writer.write_all(&data).await?;
                    next_seq = next_seq.saturating_add(1);
                    while let Some(queued) = reorder.remove(&next_seq) {
                        reorder_bytes = reorder_bytes.saturating_sub(queued.len());
                        if queued.is_empty() {
                            let _ = writer.shutdown().await;
                            return Ok::<_, anyhow::Error>(());
                        }
                        writer.write_all(&queued).await?;
                        next_seq = next_seq.saturating_add(1);
                    }
                } else {
                    if reorder.contains_key(&seq) {
                        continue;
                    }
                    if reorder.len() >= MAX_REORDER_CHUNKS
                        || reorder_bytes.saturating_add(data.len()) > MAX_REORDER_BYTES
                    {
                        bail!("packet-up reorder buffer exceeded");
                    }
                    reorder_bytes += data.len();
                    reorder.insert(seq, data);
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let pipe_fut = run_duplex_pipe(download, upload);
        tokio::pin!(pipe_fut);
        let res = tokio::select! {
            r = &mut pipe_fut => r,
            _ = closed_rx => tokio::time::timeout(DRAIN_TIMEOUT, &mut pipe_fut)
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("packet-up peer closed while flow-blocked"))),
        };
        if let Err(e) = res {
            tracing::debug!("packet-up session ended: {e:#}");
        }
    });
    HttpStream { inner: io, _closed: Some(closed_tx) }
}

/// Generates a random 128-bit lowercase hex session ID for `packet-up`.
fn random_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Generates a random ASCII alphanumeric padding string (16..=64 bytes) for `X-Padding`.
fn random_padding() -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(16..=64);
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn attach_common_headers(
    mut builder: http::request::Builder,
    opts: &Options,
    padding: bool,
) -> http::request::Builder {
    builder = builder.header(header::CACHE_CONTROL, "no-store");
    if let Some(ua) = &opts.user_agent {
        builder = builder.header(header::USER_AGENT, ua.as_str());
    }
    if padding {
        builder = builder.header("x-padding", random_padding());
    }
    builder
}

/// Builds the streaming `POST` request sent over HTTP/2 or HTTP/3 (`stream-one`).
fn request(uri: &http::Uri, opts: &Options) -> Result<Request<()>> {
    Ok(attach_common_headers(Request::post(uri).header(header::CONTENT_TYPE, MIME), opts, false)
        .body(())?)
}

/// Builds a `packet-up` `GET <path>/<id>` download request.
fn packet_get_request(uri: &http::Uri, opts: &Options) -> Result<Request<()>> {
    Ok(attach_common_headers(Request::get(uri), opts, true).body(())?)
}

/// Builds a `packet-up` `POST <path>/<id>/<seq>` upload request.
fn packet_post_request(uri: &http::Uri, opts: &Options) -> Result<Request<()>> {
    Ok(attach_common_headers(
        Request::post(uri).header(header::CONTENT_TYPE, OCTET_MIME),
        opts,
        true,
    )
    .body(())?)
}

fn uri_with_suffix(base: &http::Uri, suffix: &str) -> Result<http::Uri> {
    let authority = base.authority().context("missing URI authority")?.as_str();
    let path = format!("{}{suffix}", base.path());
    Ok(http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()?)
}

/// Verifies the proxy/backend returned `200 OK` with an expected qsh `Content-Type`.
fn check_response<T>(resp: &Response<T>) -> Result<()> {
    ensure!(
        resp.status() == StatusCode::OK,
        "HTTPS proxy returned HTTP {}",
        resp.status()
    );
    ensure!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == MIME || v == OCTET_MIME),
        "HTTPS endpoint did not return a qsh stream"
    );
    Ok(())
}

/// Server-side `stream-one` HTTP/2 pipe returning an [`HttpStream`] that
/// cancels flow-blocked sends promptly when `qshd` drops the connection.
fn h2_server_pipe(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> HttpStream {
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    let io = h2_pipe_inner(send, recv, None, Some(closed_rx));
    HttpStream { inner: io, _closed: Some(closed_tx) }
}

/// Bridges an HTTP/2 bidirectional stream (`SendStream` + `RecvStream`) to a
/// `tokio::io::DuplexStream` suitable for the inner TLS + yamux transport.
///
/// Respects HTTP/2 flow control in both directions (`reserve_capacity` on
/// upload, `release_capacity` after writing downloaded bytes) and keeps
/// `driver` alive until the pipe ends.
fn h2_pipe(
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    driver: Option<Driver>,
) -> DuplexStream {
    h2_pipe_inner(send, recv, driver, None)
}

fn h2_pipe_inner(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    driver: Option<Driver>,
    closed_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> DuplexStream {
    let (io, pipe) = tokio::io::duplex(BUFFER);
    tokio::spawn(async move {
        let _driver = driver;
        let (mut reader, mut writer) = tokio::io::split(pipe);
        let upload = async {
            let mut buf = [0; FRAME];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    send_h2_bytes(&mut send, Bytes::new(), true, FLOW_TIMEOUT).await?;
                    return Ok::<_, anyhow::Error>(());
                }
                send_h2_bytes(&mut send, Bytes::copy_from_slice(&buf[..n]), false, FLOW_TIMEOUT).await?;
            }
        };
        let download = async {
            while let Some(data) = recv.data().await {
                let data = data?;
                writer.write_all(&data).await?;
                recv.flow_control().release_capacity(data.len())?;
            }
            let _ = writer.shutdown().await;
            Ok::<_, anyhow::Error>(())
        };
        let res = if let Some(closed_rx) = closed_rx {
            let pipe_fut = run_duplex_pipe(upload, download);
            tokio::pin!(pipe_fut);
            tokio::select! {
                r = &mut pipe_fut => r,
                _ = closed_rx => tokio::time::timeout(DRAIN_TIMEOUT, &mut pipe_fut)
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("HTTP/2 peer closed while flow-blocked"))),
            }
        } else {
            run_duplex_pipe(upload, download).await
        };
        if let Err(e) = res {
            tracing::debug!("HTTP/2 stream ended: {e:#}");
        }
    });
    io
}

/// Sends one finite `POST` body over HTTP/2 and checks for `200 OK`, with the
/// entire send + response bounded by `HANDSHAKE_TIMEOUT`.
async fn h2_post_chunk(
    client: &h2::client::SendRequest<Bytes>,
    uri: &http::Uri,
    opts: &Options,
    data: Bytes,
) -> Result<()> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let req = packet_post_request(uri, opts)?;
        let empty = data.is_empty();
        let (resp_fut, mut send) = client.clone().ready().await?.send_request(req, empty)?;
        if !empty {
            send_h2_bytes(&mut send, data, true, HANDSHAKE_TIMEOUT).await?;
        }
        let resp = resp_fut.await?;
        ensure!(
            resp.status() == StatusCode::OK,
            "HTTPS packet-up POST returned HTTP {}",
            resp.status()
        );
        Ok(())
    })
    .await
    .context("HTTP/2 packet-up POST timed out")?
}

/// Opens an outer TLS 1.3 + HTTP/2 (`h2` ALPN) tunnel to `addr` using `opts.mode`.
async fn http2(
    addr: SocketAddr,
    local: Option<SocketAddr>,
    tls: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
    uri: &http::Uri,
    opts: &Options,
) -> Result<DuplexStream> {
    let socket = match local {
        Some(local) => {
            let s = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            s.bind(local)?;
            s.connect(addr).await?
        }
        None => TcpStream::connect(addr).await?,
    };
    socket.set_nodelay(true)?;
    super::tcp::keep_alive(&socket, None);
    let outer = tokio_rustls::TlsConnector::from(tls)
        .connect(name, socket)
        .await?;
    ensure!(
        outer.get_ref().1.alpn_protocol() == Some(b"h2"),
        "proxy did not negotiate HTTP/2"
    );
    let (client, conn) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(16_384)
        .handshake(outer)
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = conn.await;
    }));
    match opts.mode {
        TunnelMode::Auto | TunnelMode::StreamOne => {
            let (response, send) = client.ready().await?.send_request(request(uri, opts)?, false)?;
            let response = response.await?;
            check_response(&response)?;
            Ok(h2_pipe(send, response.into_body(), Some(driver)))
        }
        TunnelMode::PacketUp => {
            let id = random_session_id();
            let get_uri = uri_with_suffix(uri, &format!("/{id}"))?;
            let (response, _) = client
                .clone()
                .ready()
                .await?
                .send_request(packet_get_request(&get_uri, opts)?, true)?;
            let response = response.await?;
            check_response(&response)?;
            let mut recv = response.into_body();
            let (io, pipe) = tokio::io::duplex(BUFFER);
            let base_uri = uri.clone();
            let opts = opts.clone();
            tokio::spawn(async move {
                let _driver = driver;
                let (mut reader, mut writer) = tokio::io::split(pipe);
                let upload = async {
                    let mut buf = vec![0u8; PACKET_UP_CHUNK];
                    let mut seq: u64 = 0;
                    struct InflightUploads(std::collections::VecDeque<JoinHandle<Result<()>>>);
                    impl Drop for InflightUploads {
                        fn drop(&mut self) {
                            for h in &self.0 {
                                h.abort();
                            }
                        }
                    }
                    let mut inflight = InflightUploads(std::collections::VecDeque::with_capacity(PACKET_UP_WINDOW));
                    loop {
                        while inflight.0.len() >= PACKET_UP_WINDOW {
                            let h = inflight.0.pop_front().expect("non-empty");
                            h.await.context("packet-up task panicked")??;
                        }
                        let n = reader.read(&mut buf).await?;
                        if n == 0 {
                            while let Some(h) = inflight.0.pop_front() {
                                h.await.context("packet-up task panicked")??;
                            }
                            let post_uri = uri_with_suffix(&base_uri, &format!("/{id}/{seq}"))?;
                            h2_post_chunk(&client, &post_uri, &opts, Bytes::new()).await?;
                            return Ok::<_, anyhow::Error>(());
                        }
                        let post_uri = uri_with_suffix(&base_uri, &format!("/{id}/{seq}"))?;
                        let chunk = Bytes::copy_from_slice(&buf[..n]);
                        let (c, o) = (client.clone(), opts.clone());
                        inflight.0.push_back(tokio::spawn(async move {
                            h2_post_chunk(&c, &post_uri, &o, chunk).await
                        }));
                        seq = seq.saturating_add(1);
                    }
                };
                let download = async {
                    while let Some(data) = recv.data().await {
                        let data = data?;
                        writer.write_all(&data).await?;
                        recv.flow_control().release_capacity(data.len())?;
                    }
                    let _ = writer.shutdown().await;
                    Ok::<_, anyhow::Error>(())
                };
                if let Err(e) = run_duplex_pipe(upload, download).await {
                    tracing::debug!("HTTP/2 packet-up ended: {e:#}");
                }
            });
            Ok(io)
        }
    }
}

/// Opens an outer QUIC + HTTP/3 (`h3` ALPN) tunnel to `addr` using `opts.mode`.
async fn http3(
    addr: SocketAddr,
    local: Option<SocketAddr>,
    tls: Arc<rustls::ClientConfig>,
    host: &str,
    uri: &http::Uri,
    opts: &Options,
) -> Result<DuplexStream> {
    let any = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint = quinn::Endpoint::client(local.unwrap_or(any.parse()?))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    cfg.transport_config(Arc::new(transport));
    let conn = endpoint.connect_with(cfg, addr, host)?.await?;
    let (mut conn, mut client) = h3::client::builder()
        .max_field_section_size(16_384)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = conn.wait_idle().await;
    }));
    match opts.mode {
        TunnelMode::Auto | TunnelMode::StreamOne => {
            let mut stream = client.send_request(request(uri, opts)?).await?;
            let response = stream.recv_response().await?;
            check_response(&response)?;
            let (mut send, mut recv) = stream.split();
            let (io, pipe) = tokio::io::duplex(BUFFER);
            tokio::spawn(async move {
                let _keep = (driver, client, endpoint);
                let (mut reader, mut writer) = tokio::io::split(pipe);
                let upload = async {
                    let mut buf = [0; FRAME];
                    loop {
                        let n = reader.read(&mut buf).await?;
                        if n == 0 {
                            tokio::time::timeout(FLOW_TIMEOUT, send.finish())
                                .await
                                .context("HTTP/3 finish timed out")??;
                            return Ok::<_, anyhow::Error>(());
                        }
                        tokio::time::timeout(
                            FLOW_TIMEOUT,
                            send.send_data(Bytes::copy_from_slice(&buf[..n])),
                        )
                        .await
                        .context("HTTP/3 send stalled")??;
                    }
                };
                let download = async {
                    while let Some(mut data) = recv.recv_data().await? {
                        writer.write_all_buf(&mut data).await?;
                    }
                    let _ = writer.shutdown().await;
                    Ok::<_, anyhow::Error>(())
                };
                if let Err(e) = run_duplex_pipe(upload, download).await {
                    tracing::debug!("HTTP/3 stream ended: {e:#}");
                }
            });
            Ok(io)
        }
        TunnelMode::PacketUp => {
            let id = random_session_id();
            let get_uri = uri_with_suffix(uri, &format!("/{id}"))?;
            let mut get_stream = client.send_request(packet_get_request(&get_uri, opts)?).await?;
            get_stream.finish().await?;
            let response = get_stream.recv_response().await?;
            check_response(&response)?;
            let (_get_send, mut recv) = get_stream.split();
            let (io, pipe) = tokio::io::duplex(BUFFER);
            let base_uri = uri.clone();
            let opts = opts.clone();
            tokio::spawn(async move {
                let _keep = (driver, endpoint);
                let (mut reader, mut writer) = tokio::io::split(pipe);
                let upload = async {
                    let mut buf = vec![0u8; PACKET_UP_CHUNK];
                    let mut seq: u64 = 0;
                    loop {
                        let n = reader.read(&mut buf).await?;
                        let post_uri = uri_with_suffix(&base_uri, &format!("/{id}/{seq}"))?;
                        let chunk = (n > 0).then(|| Bytes::copy_from_slice(&buf[..n]));
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                            let mut post = client
                                .send_request(packet_post_request(&post_uri, &opts)?)
                                .await?;
                            if let Some(data) = chunk {
                                post.send_data(data).await?;
                            }
                            post.finish().await?;
                            let resp = post.recv_response().await?;
                            ensure!(
                                resp.status() == StatusCode::OK,
                                "HTTPS packet-up POST returned HTTP {}",
                                resp.status()
                            );
                            Ok::<_, anyhow::Error>(())
                        })
                        .await
                        .context("HTTP/3 packet-up POST timed out")??;
                        if n == 0 {
                            return Ok::<_, anyhow::Error>(());
                        }
                        seq = seq.saturating_add(1);
                    }
                };
                let download = async {
                    while let Some(mut data) = recv.recv_data().await? {
                        writer.write_all_buf(&mut data).await?;
                    }
                    let _ = writer.shutdown().await;
                    Ok::<_, anyhow::Error>(())
                };
                if let Err(e) = run_duplex_pipe(upload, download).await {
                    tracing::debug!("HTTP/3 packet-up ended: {e:#}");
                }
            });
            Ok(io)
        }
    }
}

/// Connects to a `qshd` HTTPS tunnel endpoint at `https://<host>:<port><path>`.
///
/// - In [`Mode::Auto`], tries HTTP/3 over UDP first (splitting `QUIC_TIMEOUT`
///   across resolved DNS addresses so HTTP/2 still gets a turn), then falls
///   back to HTTP/2 over TCP.
/// - In [`Mode::Quic`] or [`Mode::Tcp`], tries only HTTP/3 or HTTP/2, each
///   attempt bounded by [`HANDSHAKE_TIMEOUT`].
/// - Outer TLS is pinned to TLS 1.3 using WebPKI roots, or `ca` (`HTTPSCAFile`)
///   when provided (validated via [`crate::platform::trusted_file`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect(
    host: &str,
    port: u16,
    path: &str,
    ca: Option<&Path>,
    opts: &Options,
    mode: Mode,
    family: Family,
    bind: &Bind,
) -> Result<(DuplexStream, SocketAddr, &'static str)> {
    check_path(path)?;
    if let Some(ua) = &opts.user_agent {
        check_user_agent(ua)?;
    }
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()?;
    let name = ServerName::try_from(host.to_owned())?;
    let mut roots = rustls::RootCertStore::empty();
    if let Some(file) = ca {
        let trusted = crate::platform::trusted_file(file)
            .with_context(|| format!("HTTPSCAFile {}", file.display()))?;
        for cert in CertificateDer::pem_reader_iter(std::io::BufReader::new(trusted)) {
            roots.add(cert?)?;
        }
        ensure!(!roots.is_empty(), "HTTPSCAFile contains no certificates");
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let addrs: Vec<_> = super::resolve(host, port, family)
        .await?
        .into_iter()
        .filter(|a| bind.allows(a))
        .collect();
    ensure!(!addrs.is_empty(), "no suitable addresses for {host}");
    let wire_modes: &[TunnelMode] = match opts.mode {
        TunnelMode::Auto => &[TunnelMode::StreamOne, TunnelMode::PacketUp],
        TunnelMode::StreamOne => &[TunnelMode::StreamOne],
        TunnelMode::PacketUp => &[TunnelMode::PacketUp],
    };
    let mut errors = Vec::new();
    for &wire in wire_modes {
        let attempt_opts = Options { mode: wire, user_agent: opts.user_agent.clone() };
        // Reserve time for HTTP/2 even when a DNS answer has many addresses.
        let udp_deadline = tokio::time::Instant::now() + super::QUIC_TIMEOUT;
        for (proto, alpn) in [(Mode::Quic, b"h3"), (Mode::Tcp, b"h2")] {
            if mode != Mode::Auto && mode != proto {
                continue;
            }
            tls.alpn_protocols = vec![alpn.to_vec()];
            let config = Arc::new(tls.clone());
            let tcp_deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
            for (index, &addr) in addrs.iter().enumerate() {
                let local = bind.local_for(&addr)?;
                let (version, result) = if proto == Mode::Quic {
                    let attempt = http3(addr, local, config.clone(), host, &uri, &attempt_opts);
                    let result = if mode == Mode::Auto {
                        let remaining =
                            udp_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let slice = remaining / (addrs.len() - index) as u32;
                        tokio::time::timeout(
                            slice.max(Duration::from_millis(500)).min(remaining),
                            attempt,
                        )
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("UDP timed out")))
                    } else {
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt)
                            .await
                            .unwrap_or_else(|_| Err(anyhow::anyhow!("UDP timed out")))
                    };
                    (if wire == TunnelMode::PacketUp { "HTTP/3 packet-up" } else { "HTTP/3" }, result)
                } else {
                    let remaining =
                        tcp_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let slice = remaining / (addrs.len() - index) as u32;
                    let budget = slice.max(Duration::from_secs(2)).min(remaining);
                    (
                        if wire == TunnelMode::PacketUp { "HTTP/2 packet-up" } else { "HTTP/2" },
                        tokio::time::timeout(
                            budget,
                            http2(addr, local, config.clone(), name.clone(), &uri, &attempt_opts),
                        )
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("HTTP/2 timed out"))),
                    )
                };
                match result {
                    Ok(stream) => return Ok((stream, addr, version)),
                    Err(e) => errors.push(format!("{version} {addr}: {e:#}")),
                }
            }
        }
        // In `auto` mode, do not waste another full timeout on `packet-up` if
        // every `stream-one` attempt failed at the TCP/TLS layer (never reached HTTP).
        if wire == TunnelMode::StreamOne
            && !errors.is_empty()
            && errors.iter().all(|e| e.contains("Connection refused") || e.contains("certificate"))
        {
            break;
        }
    }
    bail!("HTTPS tunnel to {host} failed: {}", errors.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_backends() {
        for addr in ["127.0.0.1:4422", "[::1]:4422"] {
            assert!(check_backend(addr.parse().unwrap(), true, "/qshdpath").is_ok());
            assert!(check_backend(addr.parse().unwrap(), false, "/qshdpath").is_err());
        }
        for addr in ["0.0.0.0:4422", "[::]:4422", "192.0.2.1:4422"] {
            assert!(check_backend(addr.parse().unwrap(), true, "/qshdpath").is_err());
        }
    }

    #[test]
    fn mode_and_user_agent_validation() {
        assert_eq!(TunnelMode::parse("auto").unwrap(), TunnelMode::Auto);
        assert_eq!(TunnelMode::parse("stream-one").unwrap(), TunnelMode::StreamOne);
        assert_eq!(TunnelMode::parse("packet-up").unwrap(), TunnelMode::PacketUp);
        assert_eq!(TunnelMode::parse("xhttp").unwrap(), TunnelMode::PacketUp);
        assert!(TunnelMode::parse("invalid").is_err());
        assert!(check_user_agent("Mozilla/5.0").is_ok());
        assert!(check_user_agent("").is_err());
        assert!(check_user_agent("bad\r\nheader").is_err());
    }

    #[tokio::test]
    async fn backend_routes_only_exact_post_and_forwards_streams() {
        let tls =
            crate::tls::server_config(&crate::keys::Identity::generate(), None, false).unwrap();
        let backend = Backend::bind("127.0.0.1:0".parse().unwrap(), "/qsh".into(), Arc::new(tls))
            .await
            .unwrap();
        let socket = TcpStream::connect(backend.addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(socket).await.unwrap();
        let _driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        for (method, path, content_type) in [
            ("GET", "/qsh", MIME),
            ("POST", "/qsh/more", MIME),
            ("POST", "/qsh?key=value", MIME),
            ("POST", "/qsh", "text/plain"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(format!("http://localhost{path}"))
                .header(header::CONTENT_TYPE, content_type)
                .body(())
                .unwrap();
            let (resp, _) = client.send_request(req, true).unwrap();
            assert_eq!(resp.await.unwrap().status(), 404);
        }
        let req = request(&"https://localhost/qsh".parse().unwrap(), &Options::default()).unwrap();
        let (resp, mut send) = client.send_request(req, false).unwrap();
        let resp = resp.await.unwrap();
        check_response(&resp).unwrap();
        let Incoming::Http(mut socket, addr, ..) = backend.accept().await.unwrap() else {
            panic!()
        };
        assert!(addr.ip().is_loopback());
        send.send_data(Bytes::from_static(b"request"), false)
            .unwrap();
        let mut buf = [0; 7];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"request");
        socket.write_all(b"response").await.unwrap();
        assert_eq!(
            resp.into_body().data().await.unwrap().unwrap(),
            &b"response"[..]
        );
    }

    #[tokio::test]
    async fn packet_up_orders_chunks_and_rejects_oversize() {
        let tls =
            crate::tls::server_config(&crate::keys::Identity::generate(), None, false).unwrap();
        let backend = Backend::bind("127.0.0.1:0".parse().unwrap(), "/qsh".into(), Arc::new(tls))
            .await
            .unwrap();
        let socket = TcpStream::connect(backend.addr).await.unwrap();
        let (client, conn) = h2::client::handshake(socket).await.unwrap();
        let _driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let opts = Options {
            mode: TunnelMode::PacketUp,
            user_agent: Some("Mozilla/5.0".into()),
        };
        let id = random_session_id();
        let base: http::Uri = "https://localhost/qsh".parse().unwrap();

        // Unknown session returns 404.
        let bad_post = uri_with_suffix(&base, &format!("/{id}/0")).unwrap();
        let (resp, _) = client
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(packet_post_request(&bad_post, &opts).unwrap(), true)
            .unwrap();
        assert_eq!(resp.await.unwrap().status(), StatusCode::NOT_FOUND);

        // Open GET download stream.
        let get_uri = uri_with_suffix(&base, &format!("/{id}")).unwrap();
        let (get_resp, _) = client
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(packet_get_request(&get_uri, &opts).unwrap(), true)
            .unwrap();
        let get_resp = get_resp.await.unwrap();
        check_response(&get_resp).unwrap();
        let Incoming::Http(mut srv, ..) = backend.accept().await.unwrap() else {
            panic!()
        };

        // Send seq=1 before seq=0: server must reassemble in order.
        let post1 = uri_with_suffix(&base, &format!("/{id}/1")).unwrap();
        let post0 = uri_with_suffix(&base, &format!("/{id}/0")).unwrap();
        h2_post_chunk(&client, &post1, &opts, Bytes::from_static(b"world"))
            .await
            .unwrap();
        h2_post_chunk(&client, &post0, &opts, Bytes::from_static(b"hello "))
            .await
            .unwrap();

        let mut got = [0u8; 11];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello world");

        // Oversized POST body is rejected with 413.
        let post_big = uri_with_suffix(&base, &format!("/{id}/2")).unwrap();
        let err = h2_post_chunk(
            &client,
            &post_big,
            &opts,
            Bytes::from(vec![b'x'; MAX_PACKET_UP_CHUNK + 1]),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("413"), "{err:#}");

        // Server->client bytes stream over the GET response.
        srv.write_all(b"from-server").await.unwrap();
        assert_eq!(
            get_resp.into_body().data().await.unwrap().unwrap(),
            &b"from-server"[..]
        );
    }

    #[tokio::test]
    async fn packet_up_slowloris_post_times_out_with_408() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (up_tx, _up_rx) = mpsc::channel::<(u64, Bytes)>(4);
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut h2 = h2::server::handshake(sock).await.unwrap();
            if let Some(Ok((req, resp))) = h2.accept().await {
                serve_packet_up_chunk(req.into_body(), resp, up_tx, 0, Duration::from_millis(80)).await;
            }
            while h2.accept().await.is_some() {}
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let (client, conn) = h2::client::handshake(sock).await.unwrap();
        let _driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let req = packet_post_request(&"https://localhost/qsh/id/0".parse().unwrap(), &Options::default()).unwrap();
        // Send headers with end_of_stream=false and never finish the body.
        let (resp, _send) = client.ready().await.unwrap().send_request(req, false).unwrap();
        let status = tokio::time::timeout(Duration::from_secs(2), resp).await.unwrap().unwrap().status();
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        server.abort();
    }

    #[tokio::test]
    async fn packet_up_zero_window_releases_session_guard_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sessions: PacketSessions = Arc::new(StdMutex::new(HashMap::new()));
        let id = random_session_id();
        let sessions_srv = sessions.clone();
        let id_srv = id.clone();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut h2 = h2::server::handshake(sock).await.unwrap();
            if let Some(Ok((_req, mut resp))) = h2.accept().await {
                let (up_tx, up_rx) = mpsc::channel::<(u64, Bytes)>(4);
                let session = PacketSession {
                    tx: up_tx,
                    chunk_slots: Arc::new(tokio::sync::Semaphore::new(MAX_SESSION_PACKET_CHUNKS)),
                };
                sessions_srv.lock().unwrap().insert(id_srv.clone(), session);
                let ok = Response::builder().header(header::CONTENT_TYPE, OCTET_MIME).body(()).unwrap();
                let send = resp.send_response(ok, false).unwrap();
                let guard = SessionGuard { sessions: sessions_srv, id: id_srv };
                let mut io = packet_up_server_pipe(send, up_rx, guard, Duration::from_millis(80));
                tokio::spawn(async move {
                    let _ = io.write_all(b"server-hello").await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                });
            }
            while h2.accept().await.is_some() {}
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let (client, conn) = h2::client::Builder::new()
            .initial_window_size(0)
            .handshake::<_, Bytes>(sock)
            .await
            .unwrap();
        let _driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let req = packet_get_request(&format!("https://localhost/qsh/{id}").parse().unwrap(), &Options::default()).unwrap();
        let (resp, _) = client.ready().await.unwrap().send_request(req, true).unwrap();
        let _resp = resp.await.unwrap();
        // Wait past the 80ms flow-control timeout: SessionGuard must have removed the session.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(sessions.lock().unwrap().is_empty(), "session leaked on zero-window stall");
        server.abort();
    }

    #[tokio::test]
    async fn duplex_pipe_drains_other_side_on_clean_eof() {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done2 = done.clone();
        run_duplex_pipe(
            async { Ok(()) },
            async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                done2.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert!(done.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn packet_up_pipelined_chunks_preserve_order_across_window() {
        let tls =
            crate::tls::server_config(&crate::keys::Identity::generate(), None, false).unwrap();
        let backend = Backend::bind("127.0.0.1:0".parse().unwrap(), "/qsh".into(), Arc::new(tls))
            .await
            .unwrap();
        let socket = TcpStream::connect(backend.addr).await.unwrap();
        let (client, conn) = h2::client::handshake(socket).await.unwrap();
        let _driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let id = random_session_id();
        let base_uri: http::Uri = "https://example.test/qsh".parse().unwrap();
        let opts = Options { mode: TunnelMode::PacketUp, user_agent: None };
        let get_uri = uri_with_suffix(&base_uri, &format!("/{id}")).unwrap();
        let (get_resp, _) = client
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(packet_get_request(&get_uri, &opts).unwrap(), true)
            .unwrap();
        let get_resp = get_resp.await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);

        let Incoming::Http(mut srv_io, ..) = backend.incoming.lock().await.recv().await.unwrap() else {
            panic!("expected Incoming::Http");
        };
        let total_chunks = PACKET_UP_WINDOW + 3;
        let payload: Vec<u8> = (0..(total_chunks * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let reader_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(expected.len());
            srv_io.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected);
        });

        let mut handles = Vec::new();
        for (seq, part) in payload.chunks(1024).enumerate() {
            let post_uri = uri_with_suffix(&base_uri, &format!("/{id}/{seq}")).unwrap();
            let (c, o, b) = (client.clone(), opts.clone(), Bytes::copy_from_slice(part));
            handles.push(tokio::spawn(async move { h2_post_chunk(&c, &post_uri, &o, b).await }));
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }
        let eof_uri = uri_with_suffix(&base_uri, &format!("/{id}/{total_chunks}")).unwrap();
        h2_post_chunk(&client, &eof_uri, &opts, Bytes::new()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), reader_task).await.unwrap().unwrap();
    }
}
