//! Transport abstraction: QUIC (preferred) or TLS-over-TCP with yamux multiplexing.

pub(crate) mod https;
pub use https::TunnelMode as HttpsMode;
mod quic;
#[cfg(unix)]
pub mod shared;
mod tcp;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::debug;

use crate::keys::PublicKey;

pub type SendHalf = Box<dyn AsyncWrite + Send + Unpin>;
pub type RecvHalf = Box<dyn AsyncRead + Send + Unpin>;

/// Destination for incoming unreliable QUIC datagrams belonging to one UDP flow.
#[derive(Clone)]
pub enum UdpSink {
    Connected(Arc<tokio::net::UdpSocket>),
    ToPeer { sock: Arc<tokio::net::UdpSocket>, peer: SocketAddr },
}

impl UdpSink {
    pub fn try_send(&self, payload: &[u8]) {
        match self {
            UdpSink::Connected(s) => {
                let _ = s.try_send(payload);
            }
            UdpSink::ToPeer { sock, peer } => {
                let _ = sock.try_send_to(payload, *peer);
            }
        }
    }
}

pub type UdpFlows = Arc<std::sync::Mutex<std::collections::HashMap<u32, UdpSink>>>;

/// Spawns a task that reads QUIC datagrams from `conn` and routes each
/// `[flow_id: 4B BE][payload]` to its registered UDP socket without blocking.
pub fn spawn_udp_demux(conn: &Arc<Conn>, flows: &UdpFlows) -> Option<tokio::task::AbortHandle> {
    conn.max_datagram_size()?;
    let (conn, flows) = (conn.clone(), flows.clone());
    Some(
        tokio::spawn(async move {
            while let Some(pkt) = conn.recv_datagram().await {
                if let Some((flow_id, payload)) = crate::proto::unpack_udp_datagram(&pkt) {
                    let sink = flows.lock().unwrap().get(&flow_id).cloned();
                    if let Some(sink) = sink {
                        sink.try_send(payload);
                    }
                }
            }
        })
        .abort_handle(),
    )
}

/// Sends one UDP payload as an unreliable QUIC datagram for `flow_id`.
/// Packets larger than the connection's datagram MTU are dropped.
pub fn send_udp_datagram(conn: &Conn, flow_id: u32, payload: &[u8]) {
    let Some(max) = conn.max_datagram_size() else { return };
    if 4usize.saturating_add(payload.len()) > max {
        tracing::debug!("dropping oversized UDP datagram ({} > {} bytes)", 4usize.saturating_add(payload.len()), max);
        return;
    }
    let _ = conn.send_datagram(crate::proto::pack_udp_datagram(flow_id, payload));
}

/// TLS exporter label used to bind pairing to this exact connection.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-qsh-pair-v1";

/// How long the client waits for QUIC on one address.
const QUIC_TIMEOUT: Duration = Duration::from_millis(2500);
/// QUIC still connecting after this: TCP starts too, and the first one
/// connected is used (UDP blocked costs this, not every QUIC timeout).
/// A QUIC handshake takes one round trip, so it wins unless the path is
/// very slow, where TCP would be no faster.
const TCP_AFTER: Duration = Duration::from_millis(700);
/// How long `--full` waits for qshd before handing over to ssh.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Server-side limit for completing the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent streams (sessions, forwards, copies) each side opens
/// per connection; more wait. A browser behind `-D` keeps many open.
const MAX_STREAMS: u32 = 512;
/// What the server buffers per logged-in connection (`connection_buffer_mb`).
static SERVER_BUFFER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(32 << 20);

/// Sets what the server buffers per connection, for connections from now on.
pub fn set_server_buffer(mb: u32) {
    SERVER_BUFFER.store(mb.saturating_mul(1 << 20), std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn server_buffer() -> u32 {
    SERVER_BUFFER.load(std::sync::atomic::Ordering::Relaxed)
}

/// Before the client has logged in, the server only reads the login stream:
/// it accepts few streams and buffers little, so that connections that
/// never log in cannot take much memory.
const PREAUTH_STREAMS: u32 = 4;
const PREAUTH_WINDOW: u32 = 1 << 20;
const KEEPALIVE: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

enum Inner {
    Quic(quic::QuicConn),
    Tcp(tcp::TcpConn),
    /// Streams through another qsh's connection (see [`shared`]).
    #[cfg(unix)]
    Shared(shared::SharedConn),
}

/// An authenticated, encrypted, multiplexed connection.
pub struct Conn {
    inner: Inner,
    peer_key: PublicKey,
    exporter: [u8; 32],
    remote: SocketAddr,
    /// The address the peer reached us at (server side), if known.
    local_ip: Option<std::net::IpAddr>,
    /// False for connections arriving through a reverse proxy (`http_path`),
    /// where `remote` is the proxy's loopback address rather than the client's.
    trusted_ip: bool,
    /// Jump-host connections this one is tunnelled through (kept alive with it).
    hops: Vec<Arc<Conn>>,
    /// The peer's protocol version once logged in (3 for servers that do not say).
    server_version: u32,
    /// The server's OpenSSH host certificate (client side), if it sent one.
    host_cert: Option<Vec<u8>>,
    /// Whether the TLS handshake negotiated the hybrid post-quantum group.
    post_quantum: bool,
}

impl Conn {
    pub async fn open_bi(&self) -> Result<(SendHalf, RecvHalf)> {
        match &self.inner {
            Inner::Quic(c) => c.open_bi().await,
            Inner::Tcp(c) => c.open_bi().await,
            #[cfg(unix)]
            Inner::Shared(c) => c.open_bi().await,
        }
    }

    /// Next stream opened by the peer; `None` once the connection is closed.
    pub async fn accept_bi(&self) -> Option<(SendHalf, RecvHalf)> {
        match &self.inner {
            Inner::Quic(c) => c.accept_bi().await,
            Inner::Tcp(c) => c.accept_bi().await,
            // The server's streams go to the master.
            #[cfg(unix)]
            Inner::Shared(_) => None,
        }
    }

    /// Maximum payload size for a single unreliable QUIC datagram, or `None`
    /// if this transport does not support datagrams (TCP fallback or shared).
    pub fn max_datagram_size(&self) -> Option<usize> {
        match &self.inner {
            Inner::Quic(c) => c.max_datagram_size(),
            _ => None,
        }
    }

    /// Sends one unreliable datagram (no delivery guarantee, no retransmission).
    pub fn send_datagram(&self, data: bytes::Bytes) -> Result<()> {
        match &self.inner {
            Inner::Quic(c) => c.send_datagram(data),
            _ => bail!("unreliable UDP forwarding requires a QUIC connection"),
        }
    }

    /// Receives the next unreliable datagram, or `None` when the connection
    /// closes (or on transports without datagrams).
    pub async fn recv_datagram(&self) -> Option<bytes::Bytes> {
        match &self.inner {
            Inner::Quic(c) => c.recv_datagram().await,
            _ => None,
        }
    }

    /// Key from the peer's TLS certificate (signature already verified).
    pub fn peer_key(&self) -> PublicKey {
        self.peer_key
    }

    /// Connection-unique secret derived from the TLS session.
    pub fn exporter(&self) -> [u8; 32] {
        self.exporter
    }

    pub fn remote_addr(&self) -> SocketAddr {
        match &self.inner {
            Inner::Quic(c) => c.remote_address(),
            _ => self.remote,
        }
    }

    /// The client's verified source IP, or `None` when behind an HTTP reverse
    /// proxy (`http_path`) where `remote_addr()` is only the loopback proxy.
    pub fn client_ip(&self) -> Option<std::net::IpAddr> {
        self.trusted_ip.then(|| self.remote_addr().ip().to_canonical())
    }

    /// Our address that the peer connected to (server side), if known.
    pub fn local_ip(&self) -> Option<std::net::IpAddr> {
        self.local_ip
    }

    /// The server's host certificate in SSH wire format, unverified.
    pub fn host_cert(&self) -> Option<&[u8]> {
        self.host_cert.as_deref()
    }

    pub fn set_server_version(&mut self, version: u32) {
        self.server_version = version;
        self.peer_version(version);
    }

    /// Lets the transport use what a peer of this protocol version allows.
    fn peer_version(&self, version: u32) {
        if let Inner::Tcp(c) = &self.inner {
            c.peer_version(version);
        }
    }

    /// The server's protocol version (client side, after login).
    pub fn server_version(&self) -> u32 {
        self.server_version
    }

    /// Whether the session keys came from the post-quantum key exchange.
    pub fn post_quantum(&self) -> bool {
        self.post_quantum
    }

    /// Keeps the jump-host connections alive as long as this one.
    pub fn set_hops(&mut self, hops: Vec<Arc<Conn>>) {
        self.hops = hops;
    }

    /// Attempts QUIC connection migration (rebinding to a fresh UDP socket)
    /// to recover from a local IP / network change without reconnecting.
    pub fn migrate(&self) -> bool {
        match &self.inner {
            Inner::Quic(c) => c.migrate(),
            _ => false,
        }
    }

    /// True for a connection through another qsh's master (see [`shared`]).
    pub fn is_shared(&self) -> bool {
        #[cfg(unix)]
        return matches!(self.inner, Inner::Shared(_));
        #[cfg(not(unix))]
        false
    }

    pub(crate) fn set_http_transport(&mut self, version: &'static str) {
        self.trusted_ip = false;
        if let Inner::Tcp(conn) = &mut self.inner {
            conn.transport = version;
        }
    }

    pub fn transport_name(&self) -> &'static str {
        if !self.hops.is_empty() {
            return "tcp via jump host";
        }
        match &self.inner {
            Inner::Quic(_) => "quic",
            Inner::Tcp(c) => c.transport,
            #[cfg(unix)]
            Inner::Shared(c) => c.transport(),
        }
    }

    /// Server side: the client (speaking protocol `version`) has logged in,
    /// lift the limits for clients that have not (see [`PREAUTH_STREAMS`]).
    pub fn logged_in(&self, version: u32) {
        self.peer_version(version);
        match &self.inner {
            Inner::Quic(c) => c.logged_in(),
            Inner::Tcp(c) => c.logged_in(),
            #[cfg(unix)]
            Inner::Shared(_) => {}
        }
    }

    /// Resolves when the connection is gone.
    pub async fn closed(&self) {
        match &self.inner {
            Inner::Quic(c) => c.closed().await,
            Inner::Tcp(c) => c.closed().await,
            #[cfg(unix)]
            Inner::Shared(c) => c.closed().await,
        }
    }

    /// Gracefully closes the connection, flushing pending data.
    pub async fn close(&self) {
        match &self.inner {
            Inner::Quic(c) => c.close().await,
            Inner::Tcp(c) => c.close().await,
            // The master keeps the connection.
            #[cfg(unix)]
            Inner::Shared(_) => {}
        }
    }
}

/// The peer's key, and the server's SSH host certificate if it sent one
/// (see [`crate::proto::ALPN_HOST_CERT`]).
fn peer_identity(certs: Option<&[rustls::pki_types::CertificateDer<'_>]>) -> Result<(PublicKey, Option<Vec<u8>>)> {
    match certs {
        Some([cert]) => Ok((crate::tls::cert_key(cert)?, None)),
        Some([cert, host_cert]) => Ok((crate::tls::cert_key(cert)?, Some(host_cert.to_vec()))),
        _ => bail!("peer did not present exactly one certificate"),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    /// QUIC first, TCP if UDP does not get through.
    #[default]
    Auto,
    Quic,
    Tcp,
}

/// Connects to `host:port` using the given transport mode.
/// Where the client's end of a connection is (`-b`/`BindAddress`,
/// `-B`/`BindInterface`), so that it leaves through the interface the user
/// chose (a VPN, say).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Bind {
    #[default]
    Any,
    Address(std::net::IpAddr),
    Interface(String),
}

impl Bind {
    /// Whether `remote` can be reached from this local address at all.
    fn allows(&self, remote: &SocketAddr) -> bool {
        match self {
            Bind::Address(ip) => ip.is_ipv4() == remote.is_ipv4(),
            // An interface with IPv4 only cannot reach the host's IPv6 addresses.
            Bind::Interface(name) => interface_address(name, remote.is_ipv4()).is_ok(),
            Bind::Any => true,
        }
    }

    /// The local address for a connection to `remote` (`None`: any).
    fn local_for(&self, remote: &SocketAddr) -> Result<Option<SocketAddr>> {
        Ok(match self {
            Bind::Any => None,
            Bind::Address(ip) => Some(SocketAddr::new(*ip, 0)),
            Bind::Interface(name) => Some(SocketAddr::new(interface_address(name, remote.is_ipv4())?, 0)),
        })
    }
}

/// An address of the network interface `name` of the IP version wanted.
#[cfg(unix)]
fn interface_address(name: &str, v4: bool) -> Result<std::net::IpAddr> {
    let found = nix::ifaddrs::getifaddrs()?.filter(|i| i.interface_name == name).find_map(|i| {
        let a = i.address?;
        match (v4, a.as_sockaddr_in(), a.as_sockaddr_in6()) {
            (true, Some(s), _) => Some(std::net::IpAddr::V4(s.ip())),
            // Not link-local: those need a scope to be usable.
            (false, _, Some(s)) if (s.ip().segments()[0] & 0xffc0) != 0xfe80 => Some(std::net::IpAddr::V6(s.ip())),
            _ => None,
        }
    });
    found.with_context(|| format!("interface {name} has no IPv{} address", if v4 { 4 } else { 6 }))
}

#[cfg(not(unix))]
fn interface_address(name: &str, _v4: bool) -> Result<std::net::IpAddr> {
    bail!("binding to an interface ({name}) is not supported on this system; use BindAddress")
}

/// Which IP versions to use (`-4`, `-6`, `AddressFamily`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Family {
    #[default]
    Any,
    V4,
    V6,
}

impl Family {
    fn allows(self, addr: &SocketAddr) -> bool {
        match self {
            Family::Any => true,
            Family::V4 => addr.is_ipv4(),
            Family::V6 => addr.is_ipv6(),
        }
    }
}

async fn resolve(host: &str, port: u16, family: Family) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("cannot resolve {host}"))?
        .filter(|a| family.allows(a))
        .collect();
    let list: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
    debug!("{host} is {}", if list.is_empty() { "no address of the allowed family".to_string() } else { list.join(", ") });
    Ok(addrs)
}

/// TLS + yamux over an already open stream (see [`tcp::connect_stream`]).
pub async fn connect_stream<S>(stream: S, tls: rustls::ClientConfig, remote: SocketAddr) -> Result<Conn>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tcp::connect_stream(Arc::new(tls), stream, remote).await
}

pub async fn connect(host: &str, port: u16, mode: Mode, family: Family, bind: &Bind, tls: rustls::ClientConfig) -> Result<Conn> {
    let resolved = resolve(host, port, family).await?;
    let addrs: Vec<SocketAddr> = resolved.iter().copied().filter(|a| bind.allows(a)).collect();
    if addrs.is_empty() {
        // Why the bind address does not fit, if that is it.
        if let Some(a) = resolved.first() {
            bind.local_for(a)?;
        }
        bail!("{host} has no addresses");
    }
    let tls = Arc::new(tls);
    let quic = quic_all(&tls, &addrs, bind, if mode == Mode::Quic { TCP_TIMEOUT } else { QUIC_TIMEOUT });
    let tcp = tcp_all(&tls, &addrs, bind);
    let result = match mode {
        Mode::Quic => quic.await,
        Mode::Tcp => tcp.await,
        Mode::Auto => {
            tokio::pin!(quic, tcp);
            let first = tokio::select! {
                r = &mut quic => Some(r),
                () = tokio::time::sleep(TCP_AFTER) => None,
            };
            match first {
                // QUIC failed: TCP now.
                Some(Err(q)) => tcp.await.map_err(|t| [q, t].concat()),
                Some(ok) => ok,
                // QUIC is slow: TCP joins in, and the first to connect is used.
                None => {
                    debug!("no QUIC answer yet: trying TCP too");
                    tokio::select! {
                        r = &mut quic => match r {
                            Err(q) => tcp.await.map_err(|t| [q, t].concat()),
                            ok => ok,
                        },
                        r = &mut tcp => match r {
                            Err(t) => quic.await.map_err(|q| [q, t].concat()),
                            ok => ok,
                        },
                    }
                }
            }
        }
    };
    let errors = match result {
        Ok(conn) => return Ok(conn),
        Err(e) => e,
    };
    Err(Unreachable(format!("cannot connect to {host}:{port}\n  {}", errors.join("\n  "))).into())
}

/// QUIC to each address in turn; the reasons if none answered.
async fn quic_all(tls: &Arc<rustls::ClientConfig>, addrs: &[SocketAddr], bind: &Bind, timeout: Duration) -> std::result::Result<Conn, Vec<String>> {
    let mut errors = Vec::new();
    for &addr in addrs {
        let local = bind.local_for(&addr).map_err(|e| vec![format!("quic {addr}: {e:#}")])?;
        debug!("QUIC (UDP): connecting to {addr}");
        match tokio::time::timeout(timeout, quic::connect(tls.clone(), addr, local)).await {
            Ok(Ok(conn)) => {
                debug!("QUIC: {addr} answered, TLS 1.3 handshake done");
                return Ok(conn);
            }
            Ok(Err(e)) => errors.push(format!("quic {addr}: {e:#}")),
            Err(_) => errors.push(format!("quic {addr}: timed out")),
        }
        debug!("{}", errors.last().unwrap());
    }
    Err(errors)
}

/// TCP to each address in turn; the reasons if none answered.
async fn tcp_all(tls: &Arc<rustls::ClientConfig>, addrs: &[SocketAddr], bind: &Bind) -> std::result::Result<Conn, Vec<String>> {
    let mut errors = Vec::new();
    for &addr in addrs {
        let local = bind.local_for(&addr).map_err(|e| vec![format!("tcp {addr}: {e:#}")])?;
        debug!("TLS over TCP: connecting to {addr}");
        match tokio::time::timeout(TCP_TIMEOUT, tcp::connect(tls.clone(), addr, local)).await {
            Ok(Ok(conn)) => {
                debug!("TCP: connected to {addr}, TLS 1.3 handshake done");
                return Ok(conn);
            }
            Ok(Err(e)) => errors.push(format!("tcp {addr}: {e:#}")),
            Err(_) => errors.push(format!("tcp {addr}: timed out")),
        }
        debug!("{}", errors.last().unwrap());
    }
    Err(errors)
}

/// No qshd answered (as opposed to an authentication or host key failure).
#[derive(Debug)]
pub struct Unreachable(pub String);

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreachable {}

/// QUIC-only connect for `qsh --full`, where the TCP port belongs to sshd.
/// Tries every address and port in parallel and takes the first qshd that
/// answers; gives up after [`PROBE_TIMEOUT`], or as soon as every UDP port
/// turned out to be closed. `tls` gives the config for each port.
pub async fn connect_probe(host: &str, ports: &[u16], family: Family, bind: &Bind, tls: impl Fn(u16) -> rustls::ClientConfig) -> Result<Conn> {
    use futures::stream::{FuturesUnordered, StreamExt};
    let mut candidates = Vec::new();
    for &port in ports {
        // Not resolvable here does not mean ssh cannot reach it (its config may know better).
        match resolve(host, port, family).await {
            Ok(addrs) => candidates.extend(addrs.into_iter().filter(|a| bind.allows(a))),
            Err(e) => return Err(Unreachable(format!("{e:#}")).into()),
        }
    }
    let configs: std::collections::HashMap<u16, Arc<rustls::ClientConfig>> = ports.iter().map(|&p| (p, Arc::new(tls(p)))).collect();
    let candidates: Vec<(SocketAddr, Option<SocketAddr>)> = candidates.into_iter().map(|a| Ok((a, bind.local_for(&a)?))).collect::<Result<_>>()?;
    let mut attempts: FuturesUnordered<_> = candidates
        .into_iter()
        .map(|(addr, local)| {
            let tls = configs[&addr.port()].clone();
            async move {
                tokio::select! {
                    r = tokio::time::timeout(PROBE_TIMEOUT, quic::connect(tls, addr, local)) => match r {
                        Ok(Ok(conn)) => Ok(conn),
                        Ok(Err(e)) => Err(format!("quic {addr}: {e:#}")),
                        Err(_) => Err(format!("quic {addr}: no answer")),
                    },
                    () = udp_port_closed(addr, local) => Err(format!("quic {addr}: udp port closed")),
                }
            }
        })
        .collect();
    debug!("looking for qshd over QUIC (UDP) on port {} at once", ports.iter().map(u16::to_string).collect::<Vec<_>>().join(" and "));
    let mut errors = Vec::new();
    while let Some(result) = attempts.next().await {
        match result {
            Ok(conn) => {
                debug!("QUIC: {} answered", conn.remote_addr());
                return Ok(conn);
            }
            Err(e) => {
                debug!("{e}");
                errors.push(e);
            }
        }
    }
    let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
    Err(Unreachable(format!("no qshd at {host} (udp {})\n  {}", ports.join(", "), errors.join("\n  "))).into())
}

/// Resolves only if the host answers a datagram with ICMP port unreachable.
async fn udp_port_closed(addr: SocketAddr, local: Option<SocketAddr>) {
    let any: SocketAddr = if addr.is_ipv4() { ([0u8; 4], 0).into() } else { ([0u16; 8], 0).into() };
    let bind = local.unwrap_or(any);
    let probe = async {
        let sock = tokio::net::UdpSocket::bind(bind).await?;
        sock.connect(addr).await?;
        // A single byte is ignored by a QUIC server (too short to be a packet).
        sock.send(&[0]).await?;
        let mut buf = [0u8; 1];
        loop {
            if let Err(e) = sock.recv(&mut buf).await {
                // Windows reports the ICMP error as a reset (WSAECONNRESET).
                if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) {
                    return std::io::Result::Ok(());
                }
                return Err(e);
            }
        }
    };
    if probe.await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// A `ProxyCommand`: the program's stdin and stdout as one byte stream.
/// The program is killed when the stream is dropped.
pub struct ProxyCommand {
    _child: tokio::process::Child,
    stdout: tokio::process::ChildStdout,
    stdin: tokio::process::ChildStdin,
}

impl ProxyCommand {
    /// Starts `line` through the shell, as ssh does (`exec` saves a process).
    pub fn spawn(line: &str) -> Result<ProxyCommand> {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = tokio::process::Command::new(std::env::var_os("SHELL").filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/sh".into()));
            c.arg("-c").arg(format!("exec {line}"));
            c
        };
        #[cfg(not(unix))]
        let mut cmd = {
            let mut c = tokio::process::Command::new("cmd");
            c.arg("/C").arg(line);
            c
        };
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("cannot run ProxyCommand {line:?}"))?;
        let stdout = child.stdout.take().context("ProxyCommand stdout")?;
        let stdin = child.stdin.take().context("ProxyCommand stdin")?;
        Ok(ProxyCommand { _child: child, stdout, stdin })
    }
}

impl AsyncRead for ProxyCommand {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommand {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stdin).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// How the server notices clients that went away (client_alive_interval):
/// a probe every `interval`, given up after `count` unanswered ones.
#[derive(Clone, Copy, Debug)]
pub struct Alive {
    pub interval: Duration,
    pub count: u32,
}

/// Server listener bound to the same port on UDP (QUIC) and, optionally, TCP.
pub struct Listener {
    http: Option<https::Backend>,
    /// `None` where the system cannot do QUIC's UDP (see [`Listener::bind`]).
    quic: Option<quinn::Endpoint>,
    tcp: Option<tokio::net::TcpListener>,
    tls: Arc<rustls::ServerConfig>,
    alive: Option<Alive>,
}

/// A connection attempt whose handshake has not completed yet.
pub enum Incoming {
    Http(https::HttpStream, SocketAddr, Arc<rustls::ServerConfig>, std::net::IpAddr),
    Quic(Box<quinn::Incoming>),
    Tcp(tokio::net::TcpStream, SocketAddr, Arc<rustls::ServerConfig>, Option<Alive>),
}

impl Listener {
    pub(crate) async fn bind_http(addr: SocketAddr, tls: rustls::ServerConfig, path: String) -> Result<Listener> {
        let tls = Arc::new(tls);
        let http = Some(https::Backend::bind(addr, path, tls.clone()).await?);
        Ok(Listener { http, quic: None, tcp: None, tls, alive: None })
    }

    pub(crate) fn set_http_admit(&self, admit: https::AdmitFn) {
        if let Some(http) = &self.http {
            http.set_admit(admit);
        }
    }

    pub async fn bind(addr: SocketAddr, tls: rustls::ServerConfig, tcp: bool, alive: Option<Alive>, allow_migration: bool) -> Result<Listener> {
        let tls = Arc::new(tls);
        // Port 0: TCP goes on whatever port UDP got so both share one number;
        // if that TCP port is taken, try another pair.
        let attempts = if addr.port() == 0 && tcp { 20 } else { 1 };
        for attempt in 1..=attempts {
            let quic = match quic::server_endpoint(tls.clone(), addr, alive, allow_migration) {
                Ok(q) => Some(q),
                // A system without the UDP socket options QUIC needs (Wine,
                // say): TLS over TCP still serves. A taken port is an error.
                Err(e) if tcp && udp_unsupported(&e) => {
                    tracing::warn!("QUIC is not available on this system ({e:#}); serving TLS over TCP only");
                    None
                }
                Err(e) => return Err(e).with_context(|| format!("cannot listen on udp {addr}")),
            };
            let Some(udp) = &quic else {
                let l = crate::platform::listen_tcp_dual(addr).with_context(|| format!("cannot listen on tcp {addr}"))?;
                return Ok(Listener { http: None, quic, tcp: Some(l), tls, alive });
            };
            if !tcp {
                return Ok(Listener { http: None, quic, tcp: None, tls, alive });
            }
            let tcp_addr = SocketAddr::new(addr.ip(), udp.local_addr()?.port());
            match crate::platform::listen_tcp_dual(tcp_addr) {
                Ok(l) => return Ok(Listener { http: None, quic, tcp: Some(l), tls, alive }),
                Err(e) if attempt == attempts => return Err(e).with_context(|| format!("cannot listen on tcp {tcp_addr}")),
                Err(_) => {}
            }
        }
        unreachable!("the last attempt returns")
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        if let Some(http) = &self.http { return Ok(http.addr); }
        match (&self.quic, &self.tcp) {
            (Some(q), _) => Ok(q.local_addr()?),
            (None, Some(t)) => Ok(t.local_addr()?),
            (None, None) => unreachable!("bind gives one or the other"),
        }
    }

    /// Human-readable list of the active transports.
    pub fn transports(&self) -> &'static str {
        if self.http.is_some() { return "h2c backend"; }
        match (&self.quic, &self.tcp) {
            (Some(_), Some(_)) => "quic + tcp",
            (Some(_), None) => "quic only",
            (None, _) => "tcp only",
        }
    }

    pub async fn accept(&self) -> Result<Incoming> {
        if let Some(http) = &self.http { return http.accept().await; }
        let tcp_accept = async {
            match &self.tcp {
                Some(l) => l.accept().await,
                None => std::future::pending().await,
            }
        };
        let quic_accept = async {
            match &self.quic {
                Some(q) => q.accept().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            inc = quic_accept => inc.map(|i| Incoming::Quic(Box::new(i))).context("quic endpoint closed"),
            res = tcp_accept => {
                // A plain io::Error: the caller tells it from a closed endpoint.
                let (sock, addr) = res.map_err(anyhow::Error::new)?;
                Ok(Incoming::Tcp(sock, addr, self.tls.clone(), self.alive))
            }
        }
    }
}

/// Whether creating the UDP socket failed because the system lacks an
/// option (not because the port is taken).
fn udp_unsupported(e: &anyhow::Error) -> bool {
    e.chain().filter_map(|c| c.downcast_ref::<std::io::Error>()).any(|io| {
        io.kind() == std::io::ErrorKind::Unsupported
            // WSAEOPNOTSUPP, WSAENOPROTOOPT; EOPNOTSUPP, ENOPROTOOPT on Linux.
            || matches!(io.raw_os_error(), Some(10045 | 10042) if cfg!(windows))
            || matches!(io.raw_os_error(), Some(95 | 92) if cfg!(target_os = "linux"))
    })
}

impl Incoming {
    /// Drops the attempt without doing any handshake work.
    pub fn reject(self) {
        match self {
            Incoming::Quic(i) => i.ignore(),
            Incoming::Tcp(..) | Incoming::Http(..) => {}
        }
    }

    /// Whether the peer showed that it receives packets at its address (TCP
    /// did; QUIC only after a Retry).
    pub fn validated(&self) -> bool {
        match self {
            Incoming::Quic(i) => i.remote_address_validated(),
            Incoming::Tcp(..) | Incoming::Http(..) => true,
        }
    }

    /// Answers with a QUIC Retry, which keeps no state; the client comes
    /// back with a token that validates its address.
    pub fn retry(self) {
        if let Incoming::Quic(i) = self {
            if let Err(e) = i.retry() {
                e.into_incoming().ignore();
            }
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        match self {
            Incoming::Quic(i) => i.remote_address(),
            Incoming::Tcp(_, addr, ..) | Incoming::Http(_, addr, ..) => *addr,
        }
    }

    /// Completes the TLS handshake (bounded by [`HANDSHAKE_TIMEOUT`]).
    pub async fn handshake(self) -> Result<Conn> {
        let fut = async move {
            match self {
                Incoming::Quic(i) => quic::accept(*i).await,
                Incoming::Http(stream, addr, tls, local) => {
                    let mut conn = tcp::accept_stream(tls, stream, addr, Some(local)).await?;
                    conn.set_http_transport("h2c");
                    Ok(conn)
                }
                Incoming::Tcp(sock, addr, tls, alive) => tcp::accept(tls, sock, addr, alive).await,
            }
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, fut).await.context("handshake timed out")?
    }
}

/// Largest zstd window accepted from the peer (8 MiB): bounds the memory a
/// compressed transfer can make the receiver use.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// Compresses everything written with zstd; shutting down ends the
/// compressed data and then the stream (see `Request::Compressed`).
pub fn compress(send: SendHalf) -> SendHalf {
    Box::new(async_compression::tokio::write::ZstdEncoder::new(send))
}

/// Reads what [`compress`] wrote on the other side.
pub fn decompress(recv: RecvHalf) -> RecvHalf {
    let params = [async_compression::zstd::DParameter::window_log_max(ZSTD_WINDOW_LOG_MAX)];
    Box::new(async_compression::tokio::bufread::ZstdDecoder::with_params(tokio::io::BufReader::new(recv), &params))
}

/// Copies bytes both ways between a TCP socket and a stream, propagating half-closes.
pub async fn splice(tcp: tokio::net::TcpStream, send: SendHalf, recv: RecvHalf) -> Result<()> {
    let (tr, tw) = tcp.into_split();
    bridge(tr, tw, send, recv).await
}

/// Streams in use that keep a shared connection's master (ControlPersist)
/// from ending: those of its own forwards.
#[derive(Default)]
pub struct Activity {
    count: std::sync::atomic::AtomicUsize,
    changed: tokio::sync::Notify,
}

impl Activity {
    pub fn hold(self: &Arc<Self>) -> Busy {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Busy(self.clone())
    }

    pub fn count(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Signalled whenever a stream ends.
    pub fn changed(&self) -> &tokio::sync::Notify {
        &self.changed
    }
}

/// A stream counted in an [`Activity`] while this lives.
pub struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.0.changed.notify_waiters();
    }
}

/// After a failed `accept`: out of descriptors (EMFILE) and the like pass,
/// so a listener waits a little and goes on instead of closing for good.
pub async fn accept_failed(e: &std::io::Error) {
    // Once a minute: it may go on for a while, and qsh shows it in the terminal.
    static SHOWN: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let show = {
        let mut shown = SHOWN.lock().unwrap();
        let now = std::time::Instant::now();
        let show = shown.is_none_or(|at| now.duration_since(at) >= Duration::from_secs(60));
        if show {
            *shown = Some(now);
        }
        show
    };
    if show {
        tracing::warn!("cannot accept a connection: {e}");
    } else {
        tracing::debug!("cannot accept a connection: {e}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// Copies `r` → `send` and `recv` → `w` concurrently, shutting each writer down at EOF.
pub async fn bridge<R, W>(mut r: R, mut w: W, mut send: SendHalf, mut recv: RecvHalf) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    // Each direction owns its writer, so it is closed as soon as that
    // direction ends: shutdown() does not close a pipe (a helper's stdin in
    // system mode), only dropping it does.
    let up = async move {
        tokio::io::copy(&mut r, &mut send).await?;
        send.shutdown().await
    };
    let down = async move {
        tokio::io::copy(&mut recv, &mut w).await?;
        w.shutdown().await
    };
    tokio::try_join!(up, down)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn compression_roundtrip() {
        let text: Vec<u8> = (0..20_000).flat_map(|i| format!("row {i} of a log file\n").into_bytes()).collect();
        let (a, mut wire) = tokio::io::duplex(1 << 20);
        let mut w = compress(Box::new(a));
        w.write_all(&text).await.unwrap();
        w.shutdown().await.unwrap();
        let mut packed = Vec::new();
        wire.read_to_end(&mut packed).await.unwrap();
        assert!(packed.len() * 10 < text.len(), "{} -> {} bytes", text.len(), packed.len());
        let mut r = decompress(Box::new(std::io::Cursor::new(packed)));
        let mut back = Vec::new();
        r.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, text);
    }
}
