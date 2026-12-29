//! Forwarding: local (`-L`), remote (`-R`), dynamic SOCKS (`-D`, and `-R`
//! with only a port), and stdio (`-W`). Either end of `-L`/`-R` may be a TCP
//! port or a Unix socket path. A [`Forwarder`] keeps the active forwards of
//! a connection, so they can be added and cancelled while it runs (`~C`,
//! `-O forward`, `-O cancel`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tracing::{debug, warn};

use crate::proto::{expect_ok, read_msg, write_msg, Opened, Reply, Request};
use crate::transport::{Conn, RecvHalf, SendHalf};

/// Where a forward listens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Listen {
    /// `bind`: `None` means the default (loopback, or all with `-g`).
    Tcp { bind: Option<String>, port: u16 },
    Unix(String),
}

/// Where its connections go.
#[derive(Debug, Clone, PartialEq)]
pub enum Dest {
    Tcp { host: String, port: u16 },
    Unix(String),
    /// A SOCKS proxy decides per connection (`-D`, `-R port`).
    Socks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Forward {
    pub proto: Proto,
    pub listen: Listen,
    pub dest: Dest,
}

/// Splits on ':' while keeping `[v6:addr]` together and unbracketed.
fn split_spec(s: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('[') {
            let (inner, after) = r.split_once(']').context("unclosed '['")?;
            parts.push(inner.to_string());
            rest = after.strip_prefix(':').unwrap_or(after);
        } else {
            let (p, after) = rest.split_once(':').unwrap_or((rest, ""));
            parts.push(p.to_string());
            rest = after;
        }
    }
    Ok(parts)
}

fn parse_port(p: &str, spec: &str) -> Result<u16> {
    p.parse::<u16>().with_context(|| format!("invalid port {p:?} in {spec:?}"))
}

/// A Unix socket path, as ssh tells them from host names: it has a `/`.
fn is_path(p: &str) -> bool {
    p.contains('/')
}

fn parse_listen(parts: &[String], spec: &str) -> Result<Listen> {
    match parts {
        [p] if is_path(p) => Ok(Listen::Unix(p.clone())),
        [p] => Ok(Listen::Tcp { bind: None, port: parse_port(p, spec)? }),
        [b, p] if !is_path(b) => Ok(Listen::Tcp { bind: Some(b.clone()), port: parse_port(p, spec)? }),
        _ => bail!("bad listen address in {spec:?}"),
    }
}

impl Forward {
    /// `-L`/`-R`: `[udp://][bind:]port:host:hostport`, `[bind:]port:/socket`,
    /// `/socket:host:hostport` or `/socket:/socket`.
    pub fn parse(s: &str) -> Result<Forward> {
        let (proto, rest) = match s.strip_prefix("udp://") {
            Some(r) => (Proto::Udp, r),
            None => (Proto::Tcp, s),
        };
        let parts = split_spec(rest)?;
        let n = parts.len();
        let (dest, listen) = match parts.last() {
            Some(last) if n >= 2 && is_path(last) => (Dest::Unix(last.clone()), &parts[..n - 1]),
            Some(last) if n >= 3 => (Dest::Tcp { host: parts[n - 2].clone(), port: parse_port(last, s)? }, &parts[..n - 2]),
            _ => bail!("expected [bind_address:]port:host:hostport (or a socket path on either side), got {s:?}"),
        };
        let listen = parse_listen(listen, s)?;
        if proto == Proto::Udp && (!matches!(listen, Listen::Tcp { .. }) || !matches!(dest, Dest::Tcp { .. })) {
            bail!("UDP forwarding only supports [udp://][bind_address:]port:host:hostport, got {s:?}");
        }
        Ok(Forward { proto, listen, dest })
    }

    /// `-R`: as [`Forward::parse`], or `[bind:]port` alone for a SOCKS
    /// proxy on the server whose connections go out from here.
    pub fn parse_remote(s: &str) -> Result<Forward> {
        if s.starts_with("udp://") {
            return Forward::parse(s);
        }
        let parts = split_spec(s)?;
        match parts.as_slice() {
            [p] | [_, p] if !is_path(p) && p.parse::<u16>().is_ok() && !parts.iter().any(|x| is_path(x)) => {
                Ok(Forward { proto: Proto::Tcp, listen: parse_listen(&parts, s)?, dest: Dest::Socks })
            }
            _ => Forward::parse(s),
        }
    }

    /// `-D`: `[bind:]port`.
    pub fn parse_dynamic(s: &str) -> Result<Forward> {
        let parts = split_spec(s)?;
        match parts.as_slice() {
            [p] | [_, p] if !is_path(p) => Ok(Forward { proto: Proto::Tcp, listen: parse_listen(&parts, s)?, dest: Dest::Socks }),
            _ => bail!("expected [bind_address:]port, got {s:?}"),
        }
    }

    pub fn describe(&self) -> String {
        match self.config_args() {
            (listen, Some(dest)) => format!("{listen}:{dest}"),
            (listen, None) => listen,
        }
    }

    /// Where it listens and where it goes, as `LocalForward`/`RemoteForward`
    /// take them (no destination for SOCKS).
    pub fn config_args(&self) -> (String, Option<String>) {
        let listen = match &self.listen {
            Listen::Tcp { bind: Some(b), port } if b.contains(':') => format!("[{b}]:{port}"),
            Listen::Tcp { bind: Some(b), port } => format!("{b}:{port}"),
            Listen::Tcp { bind: None, port } => port.to_string(),
            Listen::Unix(p) => p.clone(),
        };
        let listen = if self.proto == Proto::Udp { format!("udp://{listen}") } else { listen };
        let dest = match &self.dest {
            Dest::Tcp { host, port } if host.contains(':') => Some(format!("[{host}]:{port}")),
            Dest::Tcp { host, port } => Some(format!("{host}:{port}")),
            Dest::Unix(p) => Some(p.clone()),
            Dest::Socks => None,
        };
        (listen, dest)
    }
}

/// Resolves local listen addresses. The default (and `localhost`) means loopback,
/// both IPv4 and IPv6; `-g`, `*` or an empty address mean every interface.
async fn local_listen_addrs(bind: Option<&str>, port: u16, gateway: bool) -> Result<Vec<SocketAddr>> {
    let any = || vec![SocketAddr::from(([0u8; 4], port)), SocketAddr::from(([0u16; 8], port))];
    Ok(match bind {
        None if gateway => any(),
        None => vec![SocketAddr::from(([127, 0, 0, 1], port)), SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 1], port))],
        Some("" | "*") => any(),
        Some(b) => tokio::net::lookup_host((b, port)).await.with_context(|| format!("cannot resolve {b}"))?.collect(),
    })
}

async fn bind_local(bind: Option<&str>, port: u16, gateway: bool) -> Result<Vec<TcpListener>> {
    let addrs = local_listen_addrs(bind, port, gateway).await?;
    let mut listeners = Vec::new();
    let mut last_err = None;
    for addr in addrs {
        match crate::platform::listen_tcp(addr) {
            Ok(l) => listeners.push(l),
            Err(e) => last_err = Some(e),
        }
    }
    match (listeners.is_empty(), last_err) {
        (true, Some(e)) => Err(e).with_context(|| format!("cannot listen on port {port}")),
        (true, None) => bail!("no address to listen on for port {port}"),
        _ => Ok(listeners),
    }
}

async fn bind_local_udp(bind: Option<&str>, port: u16, gateway: bool) -> Result<Vec<Arc<tokio::net::UdpSocket>>> {
    let addrs = local_listen_addrs(bind, port, gateway).await?;
    let mut listeners = Vec::new();
    let mut last_err = None;
    for addr in addrs {
        match tokio::net::UdpSocket::bind(addr).await {
            Ok(s) => listeners.push(Arc::new(s)),
            Err(e) => last_err = Some(e),
        }
    }
    match (listeners.is_empty(), last_err) {
        (true, Some(e)) => Err(e).with_context(|| format!("cannot listen on udp port {port}")),
        (true, None) => bail!("no address to listen on for udp port {port}"),
        _ => Ok(listeners),
    }
}

/// How long a SOCKS client may take to say where it wants to go.
const SOCKS_HANDSHAKE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long repeated failures to reach the same target stay hidden.
const QUIET_REPEATS: std::time::Duration = std::time::Duration::from_secs(60);

/// Writes to stderr, which may be gone: a background forwarder (`-f`)
/// outlives the terminal it started on, and `eprint!` would panic then.
fn say(text: &str) {
    use std::io::Write;
    let clean: String = text
        .chars()
        .filter(|&c| matches!(c, '\r' | '\n' | '\t') || !crate::proto::hidden(c))
        .collect();
    let _ = std::io::stderr().write_all(clean.as_bytes());
}

/// Reports that a forwarded connection could not be opened: once per target
/// and minute, so that a browser trying dozens of connections to a port that
/// does not answer does not flood the terminal. The line ends with `\r\n`,
/// as the terminal may be in raw mode for a session.
fn report_failure(target: &str, e: &anyhow::Error) {
    use std::time::Instant;
    static SHOWN: std::sync::OnceLock<Mutex<HashMap<String, Instant>>> = std::sync::OnceLock::new();
    let now = Instant::now();
    let show = {
        let mut shown = SHOWN.get_or_init(Default::default).lock().unwrap();
        shown.retain(|_, at| now.duration_since(*at) < QUIET_REPEATS);
        if shown.len() >= 1024 {
            shown.clear();
        }
        // The time it was shown, not of the last repeat: shown again after a minute.
        !shown.contains_key(target) && shown.insert(target.to_string(), now).is_none()
    };
    // Not with -q (LogLevel quiet/error).
    if show && tracing::enabled!(tracing::Level::WARN) {
        // The target (a SOCKS request) and the server's reason are not ours:
        // no control characters reach the terminal.
        let text: String = format!("{target}: {e:#}").chars().flat_map(|c| if crate::proto::hidden(c) { c.escape_default().collect::<Vec<_>>() } else { vec![c] }).collect();
        say(&format!("qsh: cannot forward to {text} (repeats are not shown for a minute)\r\n"));
    } else {
        debug!("forward to {target}: {e:#}");
    }
}

/// Opens a `DirectTcp` stream through the server.
pub async fn open_direct(conn: &Conn, host: &str, port: u16) -> Result<(SendHalf, RecvHalf)> {
    let (mut send, mut recv) = conn.open_bi().await?;
    write_msg(&mut send, &Request::DirectTcp { host: host.to_string(), port }).await?;
    expect_ok(&mut recv).await?;
    Ok((send, recv))
}

/// Opens a stream to a Unix socket on the server.
async fn open_direct_local(conn: &Conn, path: &str) -> Result<(SendHalf, RecvHalf)> {
    if conn.server_version() < 6 {
        bail!("the server's qshd is too old for Unix socket forwarding");
    }
    let (mut send, mut recv) = conn.open_bi().await?;
    write_msg(&mut send, &Request::DirectStreamLocal { path: path.to_string() }).await?;
    expect_ok(&mut recv).await?;
    Ok((send, recv))
}

/// Leave a few QUIC/yamux stream slots free for keepalive pings and control
/// requests so a burst of 512+ forwards never starves liveness checks.
const MAX_FORWARD_STREAMS: usize = 504;
/// Maximum concurrent local UDP forwarding flows per `-L udp://...` listener.
const MAX_LOCAL_UDP_FLOWS: usize = 256;

/// Serves one local connection of a `-L`/`-D` forward through the server.
async fn serve_local<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    conn: Arc<Conn>,
    dest: Dest,
    mut sock: S,
    peer: String,
    _busy: crate::transport::Busy,
    slots: Arc<tokio::sync::Semaphore>,
) {
    debug!("forward from {peer} opened");
    let Ok(_slot) = slots.acquire_owned().await else { return };
    let result = match &dest {
        Dest::Tcp { host, port } => match open_direct(&conn, host, *port).await {
            Ok((send, recv)) => bridge_stream(sock, send, recv).await,
            Err(e) => return report_failure(&format!("{host}:{port}"), &e),
        },
        Dest::Unix(path) => match open_direct_local(&conn, path).await {
            Ok((send, recv)) => bridge_stream(sock, send, recv).await,
            Err(e) => return report_failure(path, &e),
        },
        Dest::Socks => {
            async {
                // A program that connects and never finishes the handshake
                // must not hold the connection forever.
                let req = tokio::time::timeout(SOCKS_HANDSHAKE, super::socks::accept(&mut sock))
                    .await
                    .map_err(|_| anyhow::anyhow!("no SOCKS request in time"))??;
                match open_direct(&conn, &req.host, req.port).await {
                    Ok((send, recv)) => {
                        req.reply(&mut sock, true).await?;
                        bridge_stream(sock, send, recv).await
                    }
                    Err(e) => {
                        let _ = req.reply(&mut sock, false).await;
                        report_failure(&format!("{}:{}", req.host, req.port), &e);
                        Ok(())
                    }
                }
            }
            .await
        }
    };
    // Ends of open connections (resets included) are normal traffic.
    match result {
        Ok(()) => debug!("forward from {peer} closed"),
        Err(e) => debug!("forward from {peer}: {e:#}"),
    }
}

async fn bridge_stream<S: AsyncRead + AsyncWrite + Unpin>(sock: S, send: SendHalf, recv: RecvHalf) -> Result<()> {
    let (r, w) = tokio::io::split(sock);
    crate::transport::bridge(r, w, send, recv).await
}

/// How long connecting to a `-R` destination may take.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Connects to `host:port` here, giving up after [`CONNECT_TIMEOUT`];
/// `fallback` is `LoopbackFallback`.
async fn connect_tcp(host: &str, port: u16, fallback: bool) -> std::io::Result<TcpStream> {
    let other = fallback.then(|| crate::platform::other_loopback(host)).flatten();
    crate::platform::connect_tcp(host, port, CONNECT_TIMEOUT, other).await
}

/// Connects to a `-R` forward's destination here and relays the stream.
async fn serve_remote(dest: Dest, send: SendHalf, recv: RecvHalf, origin: String, fallback: bool) {
    let result = match &dest {
        Dest::Tcp { host, port } => match connect_tcp(host, *port, fallback).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                crate::transport::splice(tcp, send, recv).await
            }
            Err(e) => return report_failure(&format!("{host}:{port}"), &e.into()),
        },
        #[cfg(unix)]
        Dest::Unix(path) => match tokio::net::UnixStream::connect(path).await {
            Ok(sock) => bridge_stream(sock, send, recv).await,
            Err(e) => return report_failure(path, &e.into()),
        },
        #[cfg(not(unix))]
        Dest::Unix(path) => return report_failure(path, &anyhow::anyhow!("Unix sockets are not supported here")),
        // `-R port`: the connection speaks SOCKS; its target is reached from here.
        Dest::Socks => {
            async {
                let mut stream = tokio::io::join(recv, send);
                let req = tokio::time::timeout(SOCKS_HANDSHAKE, super::socks::accept(&mut stream))
                    .await
                    .map_err(|_| anyhow::anyhow!("no SOCKS request in time"))??;
                match connect_tcp(&req.host, req.port, fallback).await {
                    Ok(tcp) => {
                        req.reply(&mut stream, true).await?;
                        let _ = tcp.set_nodelay(true);
                        let (recv, send) = stream.into_inner();
                        crate::transport::splice(tcp, send, recv).await
                    }
                    Err(e) => {
                        let _ = req.reply(&mut stream, false).await;
                        Err(anyhow::Error::from(e).context(format!("{}:{}", req.host, req.port)))
                    }
                }
            }
            .await
        }
    };
    if let Err(e) = result {
        debug!("remote forward from {origin}: {e:#}");
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_remote_udp(
    conn: Arc<Conn>,
    udp_flows: crate::transport::UdpFlows,
    flow_id: u32,
    dest: Dest,
    mut send: SendHalf,
    mut recv: RecvHalf,
    origin: String,
    fallback: bool,
) {
    use tokio::io::AsyncReadExt;
    let Dest::Tcp { host, port } = dest else {
        let _ = write_msg(&mut send, &Reply::Err("UDP remote forward requires host:port".into())).await;
        return;
    };
    let reject = {
        let flows = udp_flows.lock().unwrap();
        if flows.len() >= MAX_LOCAL_UDP_FLOWS {
            Some("too many active UDP flows")
        } else if flows.contains_key(&flow_id) {
            Some("duplicate UDP flow id")
        } else {
            None
        }
    };
    if let Some(msg) = reject {
        let _ = write_msg(&mut send, &Reply::Err(msg.into())).await;
        return;
    }
    let mut addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(a) => a.collect(),
        Err(e) => {
            let _ = write_msg(&mut send, &Reply::Err(format!("resolve {host}:{port}: {e}"))).await;
            return;
        }
    };
    if fallback {
        if let Some(other) = crate::platform::other_loopback(&host) {
            if let Ok(more) = tokio::net::lookup_host((other, port)).await {
                addrs.extend(more);
            }
        }
    }
    let Some(addr) = addrs.into_iter().next() else {
        let _ = write_msg(&mut send, &Reply::Err(format!("no address for {host}:{port}"))).await;
        return;
    };
    let bind: SocketAddr = if addr.is_ipv4() { ([0u8; 4], 0).into() } else { ([0u16; 8], 0).into() };
    let sock = match tokio::net::UdpSocket::bind(bind).await {
        Ok(s) => match s.connect(addr).await {
            Ok(()) => Arc::new(s),
            Err(e) => {
                let _ = write_msg(&mut send, &Reply::Err(format!("udp connect {host}:{port}: {e}"))).await;
                return;
            }
        },
        Err(e) => {
            let _ = write_msg(&mut send, &Reply::Err(format!("udp bind: {e}"))).await;
            return;
        }
    };
    let insert_err = {
        let mut flows = udp_flows.lock().unwrap();
        if flows.len() >= MAX_LOCAL_UDP_FLOWS {
            Some("too many active UDP flows")
        } else if let std::collections::hash_map::Entry::Vacant(e) = flows.entry(flow_id) {
            e.insert(crate::transport::UdpSink::Connected(sock.clone()));
            None
        } else {
            Some("duplicate UDP flow id")
        }
    };
    if let Some(msg) = insert_err {
        let _ = write_msg(&mut send, &Reply::Err(msg.into())).await;
        return;
    }
    struct RemoteUdpCleanup {
        flows: crate::transport::UdpFlows,
        flow_id: u32,
        reader: Option<tokio::task::JoinHandle<()>>,
    }
    impl Drop for RemoteUdpCleanup {
        fn drop(&mut self) {
            if let Some(r) = self.reader.take() {
                r.abort();
            }
            self.flows.lock().unwrap().remove(&self.flow_id);
        }
    }
    let mut cleanup = RemoteUdpCleanup { flows: udp_flows.clone(), flow_id, reader: None };
    if write_msg(&mut send, &Reply::Ok).await.is_err() {
        return;
    }
    cleanup.reader = Some(tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = sock.recv(&mut buf).await {
            crate::transport::send_udp_datagram(&conn, flow_id, &buf[..n]);
        }
    }));
    let mut probe = [0u8; 1];
    let _ = recv.read(&mut probe).await;
    drop(cleanup);
    debug!("remote udp forward from {origin} closed");
}

/// How long a `-R` is tried again after a reconnect: longer than a server
/// takes to give up on a connection that went silent.
const RESTORE_TIME: std::time::Duration = std::time::Duration::from_secs(90);
const RESTORE_RETRY: std::time::Duration = std::time::Duration::from_secs(2);

/// Where connections the server opens go.
#[derive(Default)]
struct Routes {
    ports: HashMap<u16, Dest>,
    udp_ports: HashMap<u16, Dest>,
    paths: HashMap<String, Dest>,
    agent: Option<Arc<PathBuf>>,
    x11: Option<Arc<super::x11::X11Auth>>,
}

/// One active forward.
struct Active {
    kind: char,
    fwd: Forward,
    /// Local listeners (`-L`, `-D`): their accept loops.
    tasks: Vec<AbortHandle>,
    /// `-R`: the request streams; closing them cancels the forward.
    _request: Option<(SendHalf, RecvHalf)>,
    /// `-R`: the port the server bound.
    bound: Option<u16>,
    /// `-L` from a Unix socket: its file, removed with the forward.
    _socket: Option<SocketFile>,
}

impl Drop for Active {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// A socket file this process made: removed on drop, if it is still the
/// one (by inode).
#[cfg_attr(not(unix), allow(dead_code))]
struct SocketFile {
    path: PathBuf,
    ino: u64,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.ino) {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// The forwards of one connection.
pub struct Forwarder {
    /// The connection; a persistent session replaces it when it reconnects.
    conn: tokio::sync::watch::Sender<Arc<Conn>>,
    /// `-g`: local forwards listen on all addresses by default.
    gateway: bool,
    /// `PermitRemoteOpen` is set: qsh cannot check a SOCKS target against it.
    no_dynamic_remote: bool,
    /// `LoopbackFallback`, for `-R` targets.
    loopback_fallback: bool,
    active: Mutex<Vec<Active>>,
    held: Mutex<Vec<Forward>>,
    routes: Arc<Mutex<Routes>>,
    dispatcher: Mutex<Option<AbortHandle>>,
    udp_flows: crate::transport::UdpFlows,
    udp_demux: Mutex<Option<AbortHandle>>,
    next_udp_flow: Arc<std::sync::atomic::AtomicU32>,
    /// Agent and X11 forwarding requested (their streams are kept here).
    agent_request: Mutex<Option<(SendHalf, RecvHalf)>>,
    x11_request: Mutex<Option<(SendHalf, RecvHalf)>>,
    /// Forwarded connections open now.
    activity: Arc<crate::transport::Activity>,
    /// Bounds concurrent local forwarded streams so keepalive pings always have a slot.
    forward_slots: Arc<tokio::sync::Semaphore>,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        if let Some(d) = self.dispatcher.lock().unwrap().take() {
            d.abort();
        }
        if let Some(d) = self.udp_demux.lock().unwrap().take() {
            d.abort();
        }
    }
}

impl Forwarder {
    pub fn new(conn: Arc<Conn>, gateway: bool, no_dynamic_remote: bool, loopback_fallback: bool) -> Arc<Forwarder> {
        Arc::new(Forwarder {
            conn: tokio::sync::watch::Sender::new(conn),
            gateway,
            no_dynamic_remote,
            loopback_fallback,
            active: Mutex::default(),
            held: Mutex::default(),
            routes: Arc::default(),
            dispatcher: Mutex::default(),
            udp_flows: Arc::default(),
            udp_demux: Mutex::default(),
            next_udp_flow: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            agent_request: Mutex::default(),
            x11_request: Mutex::default(),
            activity: Arc::default(),
            forward_slots: Arc::new(tokio::sync::Semaphore::new(MAX_FORWARD_STREAMS)),
        })
    }

    fn ensure_udp_demux(&self) {
        let mut slot = self.udp_demux.lock().unwrap();
        if slot.is_none() {
            *slot = crate::transport::spawn_udp_demux(&self.conn(), &self.udp_flows);
        }
    }

    /// The connection now (a persistent session may have replaced it).
    pub fn conn(&self) -> Arc<Conn> {
        self.conn.borrow().clone()
    }

    /// The connection now and after each reconnect.
    pub fn connections(&self) -> tokio::sync::watch::Receiver<Arc<Conn>> {
        self.conn.subscribe()
    }

    /// Forwarded connections open now, which keep a master from ending.
    pub fn activity(&self) -> Arc<crate::transport::Activity> {
        self.activity.clone()
    }

    /// A persistent session got a new connection. Local listeners go on
    /// with it; `-R` forwards and the agent are asked for again, in the
    /// background. Connections forwarded on the old one are gone. An older
    /// server allows no forwards on such a connection: then all of them
    /// end, and they are returned, as `~#` shows them, to tell the user.
    pub fn reconnected(self: &Arc<Self>, conn: Arc<Conn>) -> Vec<String> {
        let keeps = conn.server_version() >= crate::proto::FORWARDS_ON_RESUME;
        let mut gone = if keeps { Vec::new() } else { self.list() };
        self.conn.send_replace(conn.clone());
        if let Some(d) = self.dispatcher.lock().unwrap().take() {
            d.abort();
        }
        if let Some(d) = self.udp_demux.lock().unwrap().take() {
            d.abort();
        }
        self.udp_flows.lock().unwrap().clear();
        let mut remotes = std::mem::take(&mut *self.held.lock().unwrap());
        {
            let mut active = self.active.lock().unwrap();
            active.retain_mut(|a| {
                if a.kind != 'R' {
                    return keeps;
                }
                let mut fwd = a.fwd.clone();
                // Where the server listened (`-R 0:...` gets the port it had).
                if let (Listen::Tcp { port, .. }, Some(bound)) = (&mut fwd.listen, a.bound) {
                    *port = bound;
                }
                remotes.push(fwd);
                false
            });
        }
        let (agent, x11) = {
            let mut routes = self.routes.lock().unwrap();
            routes.ports.clear();
            routes.udp_ports.clear();
            routes.paths.clear();
            (routes.agent.clone(), routes.x11.take())
        };
        // The session's DISPLAY was the old connection's, and qshd allows
        // no new X11 forward on a resumed one: it ends, and the user is told.
        if x11.is_some() {
            gone.push("-X (X11)".into());
        }
        *self.agent_request.lock().unwrap() = None;
        *self.x11_request.lock().unwrap() = None;
        if keeps {
            tokio::spawn(self.clone().restore(conn, remotes, agent));
        }
        gone
    }

    /// Asks the new connection for what the old one had. The server may
    /// still hold a `-R` port until it sees that the old connection is gone,
    /// so those are tried for a while.
    async fn restore(self: Arc<Self>, conn: Arc<Conn>, mut remotes: Vec<Forward>, agent: Option<Arc<PathBuf>>) {
        if let Some(path) = agent {
            self.agent((*path).clone(), false).await;
        }
        let deadline = tokio::time::Instant::now() + RESTORE_TIME;
        while !remotes.is_empty() {
            let mut failed = Vec::new();
            for fwd in remotes {
                // Yet another reconnect: that one takes over.
                if !Arc::ptr_eq(&self.conn(), &conn) {
                    return;
                }
                if let Err(e) = self.remote(fwd.clone()).await {
                    failed.push((fwd, e));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                for (fwd, e) in &failed {
                    say(&format!("[qsh: -R {} did not come back: {e:#}]\r\n", fwd.describe()));
                }
                return;
            }
            remotes = failed.into_iter().map(|(fwd, _)| fwd).collect();
            if !remotes.is_empty() {
                tokio::time::sleep(RESTORE_RETRY).await;
            }
        }
    }

    /// A `-R` the master holds for this run: if the session outlives the
    /// master, it is asked for again on the session's own connection.
    pub fn held_by_master(&self, fwd: Forward) {
        self.held.lock().unwrap().push(fwd);
    }

    /// `-L` (`kind` 'L') or `-D` ('D'): listens here.
    pub async fn local(&self, kind: char, fwd: Forward) -> Result<()> {
        let mut tasks = Vec::new();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut socket = None;
        match (&fwd.proto, &fwd.listen) {
            (Proto::Udp, Listen::Tcp { bind, port }) => {
                let c = self.conn();
                if c.max_datagram_size().is_none() {
                    bail!("unreliable UDP forwarding requires a QUIC connection");
                }
                if c.server_version() < crate::proto::UDP_FORWARD {
                    bail!("the server's qshd is too old for UDP forwarding");
                }
                let Dest::Tcp { host, port: dest_port } = &fwd.dest else {
                    bail!("UDP forwarding requires a host:port destination");
                };
                self.ensure_udp_demux();
                for sock in bind_local_udp(bind.as_deref(), *port, self.gateway).await? {
                    let (conns, udp_flows, next_flow, host, dest_port, activity) = (
                        self.connections(),
                        self.udp_flows.clone(),
                        self.next_udp_flow.clone(),
                        host.clone(),
                        *dest_port,
                        self.activity.clone(),
                    );
                    tasks.push(
                        tokio::spawn(async move {
                            use std::sync::atomic::{AtomicU64, Ordering};
                            type Peers = Arc<Mutex<HashMap<SocketAddr, (u32, Arc<AtomicU64>)>>>;
                            let peers: Peers = Arc::default();
                            let epoch = tokio::time::Instant::now();
                            let mut buf = vec![0u8; 65536];
                            loop {
                                match sock.recv_from(&mut buf).await {
                                    Ok((n, peer)) => {
                                        let conn = conns.borrow().clone();
                                        let now = epoch.elapsed().as_secs();
                                        let existing = peers.lock().unwrap().get(&peer).cloned();
                                        if let Some((flow_id, last)) = existing {
                                            last.store(now, Ordering::Relaxed);
                                            crate::transport::send_udp_datagram(&conn, flow_id, &buf[..n]);
                                            continue;
                                        }
                                        if peers.lock().unwrap().len() >= MAX_LOCAL_UDP_FLOWS {
                                            continue;
                                        }
                                        let flow_id = loop {
                                            let id = next_flow.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff;
                                            if id != 0 {
                                                break id;
                                            }
                                        };
                                        let last = Arc::new(AtomicU64::new(now));
                                        udp_flows.lock().unwrap().insert(flow_id, crate::transport::UdpSink::ToPeer { sock: sock.clone(), peer });
                                        peers.lock().unwrap().insert(peer, (flow_id, last.clone()));
                                        let first = buf[..n].to_vec();
                                        let (udp_flows, peers, host, busy) = (udp_flows.clone(), peers.clone(), host.clone(), activity.hold());
                                        tokio::spawn(async move {
                                            use tokio::io::AsyncReadExt;
                                            let _busy = busy;
                                            let opened = async {
                                                let (mut s, mut r) = conn.open_bi().await?;
                                                write_msg(&mut s, &Request::DirectUdp { flow_id, host: host.clone(), port: dest_port }).await?;
                                                expect_ok(&mut r).await?;
                                                Ok::<_, anyhow::Error>((s, r))
                                            }
                                            .await;
                                            match opened {
                                                Ok((_s, mut r)) => {
                                                    crate::transport::send_udp_datagram(&conn, flow_id, &first);
                                                    let mut probe = [0u8; 1];
                                                    let idle = async {
                                                        loop {
                                                            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                                                            if epoch.elapsed().as_secs().saturating_sub(last.load(Ordering::Relaxed)) >= 120 {
                                                                break;
                                                            }
                                                        }
                                                    };
                                                    tokio::select! {
                                                        _ = r.read(&mut probe) => {}
                                                        _ = idle => {}
                                                    }
                                                }
                                                Err(e) => report_failure(&format!("udp://{host}:{dest_port}"), &e),
                                            }
                                            udp_flows.lock().unwrap().remove(&flow_id);
                                            peers.lock().unwrap().remove(&peer);
                                        });
                                    }
                                    Err(e) => {
                                        debug!("udp local recv error: {e}");
                                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                    }
                                }
                            }
                        })
                        .abort_handle(),
                    );
                }
            }
            (Proto::Tcp, Listen::Tcp { bind, port }) => {
                for listener in bind_local(bind.as_deref(), *port, self.gateway).await? {
                    let (conns, dest, activity, slots) = (self.connections(), fwd.dest.clone(), self.activity.clone(), self.forward_slots.clone());
                    tasks.push(
                        tokio::spawn(async move {
                            loop {
                                match listener.accept().await {
                                    Ok((tcp, peer)) => {
                                        let _ = tcp.set_nodelay(true);
                                        let busy = activity.hold();
                                        let conn = conns.borrow().clone();
                                        tokio::spawn(serve_local(conn, dest.clone(), tcp, peer.to_string(), busy, slots.clone()));
                                    }
                                    Err(e) => crate::transport::accept_failed(&e).await,
                                }
                            }
                        })
                        .abort_handle(),
                    );
                }
            }
            #[cfg(unix)]
            (Proto::Tcp, Listen::Unix(path)) => {
                let (listener, file) = bind_local_unix(path)?;
                socket = Some(file);
                let (conns, dest, path, activity, slots) = (self.connections(), fwd.dest.clone(), path.clone(), self.activity.clone(), self.forward_slots.clone());
                tasks.push(
                    tokio::spawn(async move {
                        loop {
                            match listener.accept().await {
                                Ok((sock, _)) => {
                                    let conn = conns.borrow().clone();
                                    drop(tokio::spawn(serve_local(conn, dest.clone(), sock, path.clone(), activity.hold(), slots.clone())));
                                }
                                Err(e) => crate::transport::accept_failed(&e).await,
                            }
                        }
                    })
                    .abort_handle(),
                );
            }
            #[cfg(not(unix))]
            (Proto::Tcp, Listen::Unix(_)) => bail!("Unix sockets are not supported here"),
            (Proto::Udp, Listen::Unix(_)) => bail!("UDP forwarding does not support Unix sockets"),
        }
        self.active.lock().unwrap().push(Active { kind, fwd, tasks, _request: None, bound: None, _socket: socket });
        Ok(())
    }

    /// `-R`: asks the server to listen. Returns the port it bound (TCP).
    pub async fn remote(&self, fwd: Forward) -> Result<Option<u16>> {
        if self.conn().is_shared() {
            bail!("remote forwards need a connection of their own (this one is shared)");
        }
        if self.no_dynamic_remote && matches!(fwd.dest, Dest::Socks) {
            bail!("PermitRemoteOpen in the config is not supported by qsh, so dynamic remote forwards are refused (use ssh for this)");
        }
        if fwd.proto == Proto::Udp {
            if self.conn().max_datagram_size().is_none() {
                bail!("unreliable UDP forwarding requires a QUIC connection");
            }
            if self.conn().server_version() < crate::proto::UDP_FORWARD {
                bail!("the server's qshd is too old for UDP forwarding");
            }
            self.ensure_udp_demux();
        }
        // The server tells connections apart by port only. Checked and taken
        // at once: two requests for one port at a time must not both pass,
        // and the one that fails must not remove the other's route.
        // Routes first: a connection may arrive right after the server listens.
        match &fwd.listen {
            Listen::Tcp { port, .. } if *port != 0 => {
                let mut routes = self.routes.lock().unwrap();
                let map = if fwd.proto == Proto::Udp { &mut routes.udp_ports } else { &mut routes.ports };
                if map.contains_key(port) {
                    bail!("there is a remote forward on port {port} already");
                }
                map.insert(*port, fwd.dest.clone());
            }
            Listen::Unix(path) => {
                let mut routes = self.routes.lock().unwrap();
                if routes.paths.contains_key(path) {
                    bail!("there is a remote forward on {path} already");
                }
                routes.paths.insert(path.clone(), fwd.dest.clone());
            }
            _ => {}
        }
        self.dispatch();
        let release = |listen: &Listen| match listen {
            Listen::Tcp { port, .. } if *port != 0 => {
                let mut routes = self.routes.lock().unwrap();
                if fwd.proto == Proto::Udp {
                    routes.udp_ports.remove(port);
                } else {
                    routes.ports.remove(port);
                }
            }
            Listen::Unix(path) => {
                self.routes.lock().unwrap().paths.remove(path);
            }
            _ => {}
        };
        let (mut send, mut recv) = match self.conn().open_bi().await {
            Ok(x) => x,
            Err(e) => {
                release(&fwd.listen);
                return Err(e);
            }
        };
        let bound = match &fwd.listen {
            Listen::Tcp { bind, port } => {
                // Like ssh: without an address, ask for loopback.
                let bind = bind.clone().unwrap_or_else(|| "localhost".into());
                let reply = async {
                    let req = if fwd.proto == Proto::Udp {
                        Request::RemoteUdpForward { bind, port: *port }
                    } else {
                        Request::RemoteForward { bind, port: *port }
                    };
                    write_msg(&mut send, &req).await?;
                    expect_ok(&mut recv).await
                };
                match reply.await {
                    Ok(Reply::Bound { port }) => {
                        let mut routes = self.routes.lock().unwrap();
                        if fwd.proto == Proto::Udp {
                            routes.udp_ports.insert(port, fwd.dest.clone());
                        } else {
                            routes.ports.insert(port, fwd.dest.clone());
                        }
                        Some(port)
                    }
                    result => {
                        release(&fwd.listen);
                        match result {
                            Err(e) => return Err(e),
                            Ok(other) => bail!("unexpected reply {other:?}"),
                        }
                    }
                }
            }
            Listen::Unix(path) => {
                let reply = async {
                    if self.conn().server_version() < 6 {
                        bail!("the server's qshd is too old for Unix socket forwarding");
                    }
                    write_msg(&mut send, &Request::RemoteForwardStreamLocal { path: path.clone() }).await?;
                    expect_ok(&mut recv).await
                };
                if let Err(e) = reply.await {
                    release(&fwd.listen);
                    return Err(e);
                }
                None
            }
        };
        self.active.lock().unwrap().push(Active { kind: 'R', fwd, tasks: Vec::new(), _request: Some((send, recv)), bound, _socket: None });
        Ok(bound)
    }

    /// `-A`: asks the server to offer the local agent at `path` to its
    /// sessions. Problems are warnings, as in ssh: the session works without.
    pub async fn agent(&self, path: PathBuf, quiet: bool) {
        if self.conn().server_version() < 4 {
            if !quiet {
                say("qsh: warning: the server's qshd is too old for agent forwarding (-A)\n");
            }
            return;
        }
        self.routes.lock().unwrap().agent = Some(Arc::new(path));
        self.dispatch();
        let attempt = async {
            let (mut send, mut recv) = self.conn().open_bi().await?;
            write_msg(&mut send, &Request::AgentForward).await?;
            expect_ok(&mut recv).await?;
            anyhow::Ok((send, recv))
        };
        match attempt.await {
            Ok(streams) => *self.agent_request.lock().unwrap() = Some(streams),
            Err(e) => {
                self.routes.lock().unwrap().agent = None;
                if !quiet {
                    say(&format!("qsh: warning: agent forwarding refused: {e:#}\n"));
                }
            }
        }
    }

    /// `-X`/`-Y`: asks the server for a display whose connections come to
    /// the local one. Problems are warnings, as for the agent.
    pub async fn x11(&self, auth: super::x11::X11Auth, quiet: bool) {
        if self.conn().server_version() < 6 {
            if !quiet {
                say("qsh: warning: the server's qshd is too old for X11 forwarding\n");
            }
            return;
        }
        let request = Request::X11Forward { proto: auth.proto.clone(), cookie: auth.fake_hex(), screen: auth.screen };
        self.routes.lock().unwrap().x11 = Some(Arc::new(auth));
        self.dispatch();
        let attempt = async {
            let (mut send, mut recv) = self.conn().open_bi().await?;
            write_msg(&mut send, &request).await?;
            expect_ok(&mut recv).await?;
            anyhow::Ok((send, recv))
        };
        match attempt.await {
            Ok(streams) => *self.x11_request.lock().unwrap() = Some(streams),
            Err(e) => {
                self.routes.lock().unwrap().x11 = None;
                if !quiet {
                    say(&format!("qsh: warning: X11 forwarding refused: {e:#}\n"));
                }
            }
        }
    }

    /// `-w`: a tunnel device here and one on the server (`units`: local,
    /// remote), with the packets between them.
    pub async fn tunnel(&self, ethernet: bool, units: (Option<u32>, Option<u32>)) -> Result<String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if self.conn().server_version() < 6 {
                bail!("the server's qshd is too old for tunnels (-w)");
            }
            let (dev, name) = crate::tunnel::open(ethernet, units.0)?;
            let (mut send, mut recv) = self.conn().open_bi().await?;
            write_msg(&mut send, &Request::Tunnel { ethernet, unit: units.1 }).await?;
            expect_ok(&mut recv).await?;
            let task = tokio::spawn(async move {
                if let Err(e) = crate::tunnel::relay(crate::tunnel::Device::Own(dev), send, recv).await {
                    debug!("tunnel: {e:#}");
                }
            });
            let fwd = Forward { proto: Proto::Tcp, listen: Listen::Unix(name.clone()), dest: Dest::Socks };
            self.active.lock().unwrap().push(Active { kind: 'w', fwd, tasks: vec![task.abort_handle()], _request: None, bound: None, _socket: None });
            Ok(name)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (ethernet, units);
            bail!("tunnel devices (-w) are not supported on this system")
        }
    }

    /// Cancels the `kind` forward listening at `listen` (`[bind:]port` or a
    /// path, as given when it was added), and going to `dest` if it is given
    /// (as ssh's `-O cancel` compares the whole spec: `-R 0:a:80` is not
    /// `-R 0:b:80`). Returns whether there was one.
    pub fn cancel(&self, kind: char, listen: &str, dest: Option<&Dest>) -> Result<bool> {
        let (wanted_proto, rest) = match listen.strip_prefix("udp://") {
            Some(r) => (Some(Proto::Udp), r),
            None => (None, listen),
        };
        let parts = split_spec(rest)?;
        let wanted = parse_listen(&parts, listen)?;
        let mut active = self.active.lock().unwrap();
        let before = active.len();
        let mut routes = self.routes.lock().unwrap();
        active.retain(|a| {
            let same = a.kind == kind
                && wanted_proto.is_none_or(|p| p == a.fwd.proto)
                && dest.is_none_or(|d| *d == a.fwd.dest)
                && match (&a.fwd.listen, &wanted) {
                    // `-KL 8080` also cancels `localhost:8080`, as in ssh.
                    (Listen::Tcp { bind, port }, Listen::Tcp { bind: b2, port: p2 }) => {
                        (port == p2 || a.bound == Some(*p2)) && (b2.is_none() || bind == b2)
                    }
                    (Listen::Unix(p), Listen::Unix(p2)) => p == p2,
                    _ => false,
                };
            // Routes are the server's (-R): a local forward on the same port
            // or path has none to remove.
            if same && a.kind == 'R' {
                match &a.fwd.listen {
                    Listen::Tcp { .. } => {
                        if let Some(p) = a.bound {
                            if a.fwd.proto == Proto::Udp {
                                routes.udp_ports.remove(&p);
                            } else {
                                routes.ports.remove(&p);
                            }
                        }
                    }
                    Listen::Unix(p) => {
                        routes.paths.remove(p);
                    }
                }
            }
            !same
        });
        Ok(active.len() != before)
    }

    /// Adds or cancels a forward given as on the command line (`-O forward`,
    /// `-O cancel`); a cancel may give the whole spec or just where it listens.
    pub async fn request(&self, kind: char, spec: &str, cancel: bool) -> Result<String> {
        let parsed = match kind {
            'L' => Forward::parse(spec),
            'R' => Forward::parse_remote(spec),
            'D' => Forward::parse_dynamic(spec),
            _ => bail!("unknown forward kind {kind}"),
        };
        if cancel {
            let listen = match &parsed {
                Ok(f) => {
                    let l = match &f.listen {
                        Listen::Tcp { bind: Some(b), port } if b.contains(':') => format!("[{b}]:{port}"),
                        Listen::Tcp { bind: Some(b), port } => format!("{b}:{port}"),
                        Listen::Tcp { bind: None, port } => port.to_string(),
                        Listen::Unix(p) => p.clone(),
                    };
                    if f.proto == Proto::Udp { format!("udp://{l}") } else { l }
                }
                Err(_) => spec.to_string(),
            };
            // `-KR 8080` parses as a SOCKS forward: no destination was given.
            let dest = parsed.as_ref().ok().map(|f| &f.dest).filter(|d| **d != Dest::Socks);
            return match self.cancel(kind, &listen, dest)? {
                true => Ok(String::new()),
                false => bail!("no such forward: -{kind} {spec}"),
            };
        }
        let fwd = parsed?;
        match kind {
            'R' => Ok(self.remote(fwd).await?.filter(|_| spec.split(':').any(|p| p == "0")).map(|p| p.to_string()).unwrap_or_default()),
            _ => self.local(kind, fwd).await.map(|()| String::new()),
        }
    }

    /// The active forwards, as `-L spec` lines (`~#`).
    pub fn list(&self) -> Vec<String> {
        self.active
            .lock()
            .unwrap()
            .iter()
            .map(|a| match (a.kind, a.bound) {
                ('R', Some(p)) if matches!(a.fwd.listen, Listen::Tcp { port: 0, .. }) => format!("-R {} (port {p})", a.fwd.describe()),
                (k, _) => format!("-{k} {}", a.fwd.describe()),
            })
            .collect()
    }

    /// Starts serving the streams the server opens (`-R` connections, the
    /// agent), once.
    fn dispatch(&self) {
        let mut slot = self.dispatcher.lock().unwrap();
        if slot.is_some() {
            return;
        }
        let (conn, routes, activity, fallback, udp_flows) = (
            self.conn(),
            self.routes.clone(),
            self.activity.clone(),
            self.loopback_fallback,
            self.udp_flows.clone(),
        );
        let task = tokio::spawn(async move {
            while let Some((send, mut recv)) = conn.accept_bi().await {
                let (routes, busy, conn, udp_flows) = (routes.clone(), activity.hold(), conn.clone(), udp_flows.clone());
                tokio::spawn(async move {
                    let _busy = busy;
                    let opened = match read_msg(&mut recv).await {
                        Ok(o) => o,
                        Err(_) => return,
                    };
                    // Looked up first: the lock must not be held across an await.
                    enum Next {
                        Remote(Dest, String),
                        RemoteUdp(u32, Dest, String),
                        Agent(Arc<PathBuf>),
                        X11(Arc<super::x11::X11Auth>, String),
                    }
                    let next = {
                        let r = routes.lock().unwrap();
                        match opened {
                            Opened::Forwarded { port, origin } => r.ports.get(&port).cloned().map(|d| Next::Remote(d, origin)),
                            Opened::ForwardedUdp { flow_id, port, origin } => r.udp_ports.get(&port).cloned().map(|d| Next::RemoteUdp(flow_id, d, origin)),
                            Opened::ForwardedStreamLocal { path } => r.paths.get(&path).cloned().map(|d| Next::Remote(d, path)),
                            // Only if we asked for it: a server cannot reach our agent or display on its own.
                            Opened::Agent => r.agent.clone().map(Next::Agent),
                            Opened::X11 { origin } => r.x11.clone().map(|a| Next::X11(a, origin)),
                        }
                    };
                    match next {
                        Some(Next::Remote(dest, origin)) => serve_remote(dest, send, recv, origin, fallback).await,
                        Some(Next::RemoteUdp(flow_id, dest, origin)) => {
                            serve_remote_udp(conn, udp_flows, flow_id, dest, send, recv, origin, fallback).await;
                        }
                        Some(Next::Agent(path)) => match crate::agent::connect_raw(path.as_path()).await {
                            Ok(sock) => {
                                let (ar, aw) = tokio::io::split(sock);
                                let _ = crate::transport::bridge(ar, aw, send, recv).await;
                            }
                            Err(e) => warn!("forwarded agent: {e}"),
                        },
                        Some(Next::X11(auth, origin)) => {
                            if let Err(e) = super::x11::serve(&auth, send, recv).await {
                                debug!("X11 connection from {origin}: {e:#}");
                            }
                        }
                        None => {}
                    }
                });
            }
        });
        *slot = Some(task.abort_handle());
    }
}

/// A local Unix socket listener (`-L /path:...`), private to this user,
/// and its file (removed when the forward ends).
#[cfg(unix)]
fn bind_local_unix(path: &str) -> Result<(tokio::net::UnixListener, SocketFile)> {
    use nix::sys::stat::{umask, Mode};
    use std::os::unix::fs::MetadataExt;
    // Like ssh's default StreamLocalBindMask 0177: private from the start, so
    // no one else connects before a chmod. The umask is the process's, but
    // other threads at worst create a file more private than they meant.
    let old = umask(Mode::from_bits_truncate(0o177));
    let bound = tokio::net::UnixListener::bind(path);
    umask(old);
    let l = bound.with_context(|| format!("cannot listen on {path}"))?;
    let file = SocketFile { path: PathBuf::from(path), ino: std::fs::symlink_metadata(path)?.ino() };
    Ok((l, file))
}

/// `-W host:port`: connects stdin/stdout to `host:port` through the server.
pub fn stdio_dest(spec: &str) -> Result<Dest> {
    match split_spec(spec)?.as_slice() {
        [path] if is_path(path) => Ok(Dest::Unix(path.clone())),
        [host, port] if !host.is_empty() => Ok(Dest::Tcp { host: host.clone(), port: parse_port(port, spec)? }),
        _ => bail!("-W expects host:port or a socket path, got {spec:?}"),
    }
}

pub async fn stdio(conn: &Conn, dest: Dest) -> Result<()> {
    let (send, recv) = match dest {
        Dest::Unix(path) => open_direct_local(conn, &path).await?,
        Dest::Tcp { host, port } => open_direct(conn, &host, port).await?,
        Dest::Socks => bail!("-W requires a fixed destination"),
    };
    crate::transport::bridge(tokio::io::stdin(), tokio::io::stdout(), send, recv).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(host: &str, port: u16) -> Dest {
        Dest::Tcp { host: host.into(), port }
    }

    #[test]
    fn parse_specs() {
        let f = Forward::parse("8080:localhost:80").unwrap();
        assert_eq!(f, Forward { proto: Proto::Tcp, listen: Listen::Tcp { bind: None, port: 8080 }, dest: tcp("localhost", 80) });
        let f = Forward::parse("0.0.0.0:8080:db.internal:5432").unwrap();
        assert_eq!(f.listen, Listen::Tcp { bind: Some("0.0.0.0".into()), port: 8080 });
        assert_eq!(f.dest, tcp("db.internal", 5432));
        let f = Forward::parse("[::1]:8080:[fe80::1]:22").unwrap();
        assert_eq!((f.listen, f.dest), (Listen::Tcp { bind: Some("::1".into()), port: 8080 }, tcp("fe80::1", 22)));
        assert!(Forward::parse("8080:host").is_err());
        assert!(Forward::parse("x:host:80").is_err());
        assert_eq!(Forward::parse_dynamic("1080").unwrap().listen, Listen::Tcp { bind: None, port: 1080 });
        assert_eq!(Forward::parse_dynamic("*:1080").unwrap().listen, Listen::Tcp { bind: Some("*".into()), port: 1080 });
        assert!(Forward::parse_dynamic("a:b:c").is_err());
    }

    #[test]
    fn socket_and_socks_specs() {
        let f = Forward::parse("8080:/run/app.sock").unwrap();
        assert_eq!((f.listen, f.dest), (Listen::Tcp { bind: None, port: 8080 }, Dest::Unix("/run/app.sock".into())));
        let f = Forward::parse("/tmp/l.sock:db:5432").unwrap();
        assert_eq!((f.listen, f.dest), (Listen::Unix("/tmp/l.sock".into()), tcp("db", 5432)));
        let f = Forward::parse("/tmp/a.sock:/run/b.sock").unwrap();
        assert_eq!((f.listen, f.dest), (Listen::Unix("/tmp/a.sock".into()), Dest::Unix("/run/b.sock".into())));
        let f = Forward::parse("localhost:8080:/run/app.sock").unwrap();
        assert_eq!(f.listen, Listen::Tcp { bind: Some("localhost".into()), port: 8080 });
        assert_eq!(Forward::parse_remote("8080").unwrap().dest, Dest::Socks);
        assert_eq!(Forward::parse_remote("0.0.0.0:8080").unwrap().dest, Dest::Socks);
        assert_eq!(Forward::parse_remote("8080:localhost:80").unwrap().dest, tcp("localhost", 80));
        assert!(Forward::parse("8080").is_err(), "-L needs a destination");
        assert_eq!(Forward::parse("/a:/b").unwrap().describe(), "/a:/b");
        assert_eq!(Forward::parse_remote("[::1]:9").unwrap().describe(), "[::1]:9");
        let u = Forward::parse("udp://5353:1.1.1.1:53").unwrap();
        assert_eq!(u, Forward { proto: Proto::Udp, listen: Listen::Tcp { bind: None, port: 5353 }, dest: tcp("1.1.1.1", 53) });
        assert_eq!(u.describe(), "udp://5353:1.1.1.1:53");
        let ru = Forward::parse_remote("udp://127.0.0.1:5353:[::1]:53").unwrap();
        assert_eq!(ru.proto, Proto::Udp);
        assert_eq!(ru.describe(), "udp://127.0.0.1:5353:[::1]:53");
        assert!(Forward::parse("udp://5353:/tmp/a.sock").is_err());
    }

    #[tokio::test]
    async fn default_bind_is_loopback_only() {
        let ls = bind_local(None, 0, false).await.unwrap();
        assert!(ls.iter().all(|l| l.local_addr().unwrap().ip().is_loopback()));
        let ls = bind_local(None, 0, true).await.unwrap();
        assert!(ls.iter().all(|l| l.local_addr().unwrap().ip().is_unspecified()));
    }
}
