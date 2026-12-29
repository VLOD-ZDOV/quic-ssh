//! Connection sharing (like ssh's `ControlMaster`): the qsh that holds a
//! connection listens on a Unix socket, and later qsh runs for the same
//! `user@host:port` open their streams through it. They skip the handshake
//! and the login, and each stream behaves exactly like one of its own.
//!
//! On the socket, every connection starts with a [`MuxRequest`]. `Open` is
//! answered with `MuxReply::Opened`, after which the socket carries the raw
//! bytes of a new stream on the shared connection, with half-closes passed on.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Notify};
use tracing::debug;

use super::{Conn, Inner, RecvHalf, SendHalf};
use crate::keys::PublicKey;
use crate::proto::{read_msg, write_msg};

/// Changes whenever the messages below change; a master and a client of
/// different versions do not share (the client connects on its own).
const MUX_VERSION: u32 = 2;
/// How long a client waits for a master's answer before connecting on its own.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);
/// How long opening a stream through a master may take.
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// How long `-O forward` waits for the master and the server.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize, Debug)]
pub enum MuxRequest {
    /// Describe the connection; the socket then stays open until the
    /// connection ends (that is how clients notice the master is gone).
    Info { version: u32 },
    /// Open a stream on the shared connection.
    Open,
    /// End the master now (`-O exit`).
    Exit,
    /// Stop accepting new clients (`-O stop`).
    Stop,
    /// Like `Info`, but answered once and not counted as a client (`-O check`).
    Check { version: u32 },
    /// Add (`-O forward`) or cancel (`-O cancel`) a forward of the master's
    /// connection: `kind` is 'L', 'R' or 'D', `spec` as on the command line.
    Forward { kind: char, spec: String, cancel: bool },
    /// Add a forward for as long as this socket stays open: a client's own
    /// `-R`, taken back when the client ends, however it ends.
    HoldForward { kind: char, spec: String },
}

#[derive(Serialize, Deserialize, Debug)]
pub enum MuxReply {
    Info { version: u32, server_version: u32, remote: SocketAddr, transport: String, peer_key: [u8; 32], pid: u32, post_quantum: bool },
    Opened,
    Ok,
    Err(String),
    /// Done, with a message for the user (`-O forward`).
    Done(String),
}

/// Client side: a connection whose streams go through a master.
pub struct SharedConn {
    path: PathBuf,
    /// Where this master is after `-O stop`.
    stopped: PathBuf,
    alive: watch::Receiver<bool>,
    transport: &'static str,
}

/// Where a master's socket goes on `-O stop`: a new master can take the
/// name, while the clients attached to this one, which open every stream
/// through the socket, still reach it. As short as the name [`bind`] starts with.
fn stopped_path(path: &Path, pid: u32) -> PathBuf {
    path.with_extension(format!("{pid:08x}"))
}

/// Connects to a master's socket, and makes sure it belongs to this user:
/// with a ControlPath in a shared directory, another user could otherwise
/// put a listener there and see everything typed.
async fn connect(path: &Path) -> Result<UnixStream> {
    let sock = UnixStream::connect(path).await?;
    let owner = sock.peer_cred()?.uid();
    if owner != nix::unistd::geteuid().as_raw() {
        bail!("the socket {} belongs to another user (uid {owner})", path.display());
    }
    Ok(sock)
}

impl SharedConn {
    pub async fn open_bi(&self) -> Result<(SendHalf, RecvHalf)> {
        // Not the name first: it may be another master's by now.
        let mut sock = match connect(&self.stopped).await {
            Ok(sock) => sock,
            Err(_) => connect(&self.path).await.context("connection master is gone")?,
        };
        write_msg(&mut sock, &MuxRequest::Open).await?;
        // The master may wait for a free stream, as a connection of our own
        // would; only a master that is stuck (stopped with ^Z) takes this long.
        match tokio::time::timeout(OPEN_TIMEOUT, read_msg(&mut sock)).await.context("connection master does not answer")?? {
            MuxReply::Opened => {}
            MuxReply::Err(e) => bail!("{e}"),
            other => bail!("unexpected answer from the connection master: {other:?}"),
        }
        let (r, w) = sock.into_split();
        Ok((Box::new(w), Box::new(r)))
    }

    pub fn transport(&self) -> &'static str {
        self.transport
    }

    pub async fn closed(&self) {
        let mut alive = self.alive.clone();
        let _ = alive.wait_for(|a| !*a).await;
    }
}

/// Uses the master listening on `path`, if there is one that works.
pub async fn attach(path: &Path) -> Option<Conn> {
    match tokio::time::timeout(ANSWER_TIMEOUT, try_attach(path)).await {
        Ok(Ok(conn)) => Some(conn),
        Ok(Err(e)) => {
            debug!("not sharing a connection through {}: {e:#}", path.display());
            None
        }
        Err(_) => {
            debug!("connection master at {} does not answer", path.display());
            None
        }
    }
}

async fn try_attach(path: &Path) -> Result<Conn> {
    let mut control = connect(path).await?;
    write_msg(&mut control, &MuxRequest::Info { version: MUX_VERSION }).await?;
    let MuxReply::Info { version, server_version, remote, transport, peer_key, pid, post_quantum } = read_msg(&mut control).await? else {
        bail!("unexpected answer");
    };
    if version != MUX_VERSION {
        bail!("the master uses sharing version {version}, this qsh {MUX_VERSION}");
    }
    let (alive_tx, alive) = watch::channel(true);
    // The master closes this socket when its connection ends.
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 64];
        while matches!(control.read(&mut buf).await, Ok(n) if n > 0) {}
        let _ = alive_tx.send(false);
    });
    let transport = match transport.as_str() {
        "quic" => "quic, shared",
        "tcp" => "tcp, shared",
        "HTTP/2" => "HTTP/2, shared",
        "HTTP/3" => "HTTP/3, shared",
        _ => "shared",
    };
    debug!("sharing the connection of qsh process {pid} to {remote} ({transport})");
    Ok(Conn {
        inner: Inner::Shared(SharedConn { path: path.to_path_buf(), stopped: stopped_path(path, pid), alive, transport }),
        peer_key: PublicKey(peer_key),
        exporter: [0; 32],
        remote,
        local_ip: None,
        trusted_ip: true,
        hops: Vec::new(),
        server_version,
        host_cert: None,
        post_quantum,
    })
}

/// `-O` commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Check,
    Exit,
    Stop,
    Forward { kind: char, spec: String, cancel: bool },
}

/// How a master adds or cancels forwards (`-O forward`/`-O cancel`): gets
/// the kind ('L', 'R', 'D'), the spec and whether to cancel; answers with a
/// message for the user.
pub type ForwardHook = Arc<dyn Fn(char, String, bool) -> futures::future::BoxFuture<'static, Result<String>> + Send + Sync>;

/// Sends a control command to the master at `path`; returns its process id
/// and, for forwards, the master's message.
pub async fn control(path: &Path, command: Command) -> Result<(u32, String)> {
    // A forward waits for the server too (a -R listener), not just the master.
    let limit = if matches!(command, Command::Forward { .. }) { FORWARD_TIMEOUT } else { ANSWER_TIMEOUT };
    let connect = async {
        let mut sock = connect(path).await?;
        write_msg(&mut sock, &MuxRequest::Check { version: MUX_VERSION }).await?;
        let MuxReply::Info { pid, .. } = read_msg(&mut sock).await? else { bail!("unexpected answer") };
        let request = match command {
            Command::Check => return Ok((pid, String::new())),
            Command::Exit => MuxRequest::Exit,
            Command::Stop => MuxRequest::Stop,
            Command::Forward { kind, spec, cancel } => MuxRequest::Forward { kind, spec, cancel },
        };
        let mut sock = connect(path).await?;
        write_msg(&mut sock, &request).await?;
        match read_msg(&mut sock).await {
            Ok(MuxReply::Ok) => Ok((pid, String::new())),
            Ok(MuxReply::Done(msg)) => Ok((pid, msg)),
            Ok(MuxReply::Err(e)) => bail!("{e}"),
            Ok(other) => bail!("unexpected answer {other:?}"),
            // A master from before -O forward drops the request.
            Err(_) => bail!("the master does not understand this request (update qsh and start a new master)"),
        }
    };
    tokio::time::timeout(limit, connect)
        .await
        .context("the master does not answer")?
        .with_context(|| format!("control socket {}", path.display()))
}

/// A forward the master holds for this client (see
/// [`MuxRequest::HoldForward`]); dropping it takes the forward back.
pub struct HeldForward(#[allow(dead_code)] UnixStream);

/// Asks the master at `path` to add a forward while the returned handle
/// lives. Returns the master's message (an allocated port).
pub async fn hold_forward(path: &Path, kind: char, spec: &str) -> Result<(HeldForward, String)> {
    let hold = async {
        let mut sock = connect(path).await?;
        write_msg(&mut sock, &MuxRequest::HoldForward { kind, spec: spec.to_string() }).await?;
        match read_msg(&mut sock).await {
            Ok(MuxReply::Done(msg)) => Ok((HeldForward(sock), msg)),
            Ok(MuxReply::Err(e)) => bail!("{e}"),
            Ok(other) => bail!("unexpected answer {other:?}"),
            Err(_) => bail!("the connection master is older than this qsh (`qsh -O exit` it, then run again)"),
        }
    };
    tokio::time::timeout(FORWARD_TIMEOUT, hold).await.context("the connection master does not answer")?
}

/// The master's socket file; removed only while it is still ours (after
/// `-O stop` another master may have taken the name).
struct SocketFile {
    path: PathBuf,
    ino: u64,
    /// Removed once only: later, a new master's socket may have our inode number.
    removed: std::sync::atomic::AtomicBool,
}

impl SocketFile {
    fn ours(&self, path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).is_ok_and(|m| m.ino() == self.ino)
    }

    fn stopped_path(&self) -> PathBuf {
        stopped_path(&self.path, std::process::id())
    }

    /// Frees the name, and goes on listening under [`stopped_path`].
    fn step_aside(&self) {
        if !self.removed.load(Ordering::SeqCst) && self.ours(&self.path) {
            let _ = std::fs::rename(&self.path, self.stopped_path());
        }
    }

    fn remove(&self) {
        if self.removed.swap(true, Ordering::SeqCst) {
            return;
        }
        for path in [self.path.clone(), self.stopped_path()] {
            if self.ours(&path) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Master side: serves the connection to other qsh runs.
pub struct Master {
    file: Arc<SocketFile>,
    /// Clients attached plus streams open for them.
    active: Arc<AtomicUsize>,
    /// Signalled whenever a stream ends, and on `-O exit`.
    changed: Arc<Notify>,
    exit: Arc<watch::Sender<bool>>,
    /// `-O stop`: no new clients; end once the current ones are done.
    stopped: Arc<std::sync::atomic::AtomicBool>,
    accepting: tokio::task::JoinHandle<()>,
    /// The master's own forwarded connections, which count as activity too.
    forwards: Arc<super::Activity>,
}

/// Another master already listens at the path.
#[derive(Debug)]
pub struct InUse;

impl std::fmt::Display for InUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another qsh already shares a connection there")
    }
}

impl std::error::Error for InUse {}

/// Binds `path` the way ssh does: on a temporary name first, then a hard
/// link to the real name, so two qsh starting at once cannot both win. A
/// leftover socket whose master died is replaced.
fn bind(path: &Path) -> Result<(UnixListener, SocketFile)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    // Short: socket paths are limited to about 100 bytes.
    let tmp = path.with_extension(format!("{:08x}", rand::random::<u32>()));
    // Two qsh replacing the same stale socket at once must take turns.
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    // Not through a symlink, a FIFO or someone else's file put there (in a
    // shared ControlPath directory), which would leave us waiting.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&lock_path)
        .with_context(|| format!("cannot open {}", lock_path.display()))?;
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.uid() != nix::unistd::geteuid().as_raw() {
        bail!("{} is not a file of ours", lock_path.display());
    }
    lock.lock()?;
    let listener = UnixListener::bind(&tmp).with_context(|| format!("cannot listen on {}", tmp.display()))?;
    let ino = std::fs::symlink_metadata(&tmp).map(|m| m.ino());
    let result = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(anyhow::Error::from).and_then(|()| publish(&tmp, path, |a, b| std::fs::hard_link(a, b)));
    let _ = std::fs::remove_file(&tmp);
    result?;
    Ok((listener, SocketFile { path: path.to_path_buf(), ino: ino?, removed: Default::default() }))
}

/// Whether a socket can be made next to `path`: a socket path that is too
/// long, a directory that cannot be written.
pub fn can_listen(path: &Path) -> Result<()> {
    let tmp = path.with_extension(format!("{:08x}", rand::random::<u32>()));
    let listener = std::os::unix::net::UnixListener::bind(&tmp).with_context(|| format!("cannot listen on {}", tmp.display()))?;
    drop(listener);
    let _ = std::fs::remove_file(&tmp);
    Ok(())
}

/// Gives the socket at `tmp` its real name. To be called with the lock held.
fn publish(tmp: &Path, path: &Path, link: impl Fn(&Path, &Path) -> std::io::Result<()>) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let in_use = || std::os::unix::net::UnixStream::connect(path).is_ok();
    let ensure_socket = || -> Result<()> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                bail!("refusing to overwrite non-socket file {}", path.display());
            }
            _ => Ok(()),
        }
    };
    for attempt in 0..2 {
        match link(tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt == 0 => {
                ensure_socket()?;
                if in_use() {
                    return Err(InUse.into());
                }
                debug!("removing stale control socket {}", path.display());
                let _ = std::fs::remove_file(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(InUse.into()),
            // No hard links here: Android refuses them to apps (EACCES), some
            // filesystems have none (EPERM). The lock keeps this from racing.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => {
                ensure_socket()?;
                if in_use() {
                    return Err(InUse.into());
                }
                return std::fs::rename(tmp, path).with_context(|| format!("cannot create {}", path.display()));
            }
            Err(e) => return Err(anyhow::Error::from(e).context(format!("cannot create {}", path.display()))),
        }
    }
    Err(InUse.into())
}

impl Master {
    /// Starts sharing `conn` at `path`. Fails with [`InUse`] if another
    /// master is there.
    /// `hook` serves `-O forward` and `-O cancel`.
    /// `conns` gives the connection, and a new one when a persistent session
    /// reconnects: sharing goes on with that.
    pub fn start(mut conns: watch::Receiver<Arc<Conn>>, path: &Path, hook: Option<ForwardHook>, forwards: Arc<super::Activity>) -> Result<Master> {
        let (listener, file) = bind(path)?;
        // Every client and stream it serves holds a descriptor.
        crate::platform::raise_fd_limit();
        let file = Arc::new(file);
        let active = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(Notify::new());
        let (exit, exit_rx) = watch::channel(false);
        let exit = Arc::new(exit);
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepting = {
            let (active, changed, exit, file, stopped) = (active.clone(), changed.clone(), exit.clone(), file.clone(), stopped.clone());
            tokio::spawn(async move {
                let me = nix::unistd::geteuid().as_raw();
                loop {
                    let conn = conns.borrow_and_update().clone();
                    let sock = tokio::select! {
                        s = listener.accept() => match s {
                            Ok((s, _)) => s,
                            Err(e) => {
                                super::accept_failed(&e).await;
                                continue;
                            }
                        },
                        () = conn.closed() => {
                            // Wake whoever waits for the end; a reconnect brings a new connection.
                            changed.notify_waiters();
                            match conns.changed().await {
                                Ok(()) => continue,
                                Err(_) => break,
                            }
                        }
                    };
                    // The socket's directory is private; this is a second check.
                    match sock.peer_cred() {
                        Ok(c) if c.uid() == me => {}
                        _ => continue,
                    }
                    let (conn, active, changed, exit, exit_rx) = (conn.clone(), active.clone(), changed.clone(), exit.clone(), exit_rx.clone());
                    let (file, stopped, hook) = (file.clone(), stopped.clone(), hook.clone());
                    tokio::spawn(async move {
                        let shared = Shared { hook: hook.as_ref(), active: &active, changed: &changed, exit: &exit, stopped: &stopped, file: &file };
                        if let Err(e) = serve_client(sock, &conn, shared, exit_rx).await {
                            debug!("shared connection client: {e:#}");
                        }
                    });
                }
                // The connection is gone: wake whoever waits for the end.
                changed.notify_waiters();
            })
        };
        Ok(Master { file, active, changed, exit, stopped, accepting, forwards })
    }

    /// Stops accepting new clients (streams already open keep working).
    pub fn stop_accepting(&self) {
        self.accepting.abort();
        self.file.remove();
    }

    /// Waits until no client has a stream open any more, the connection is
    /// gone, or `-O exit` was sent. With `linger`, the master stays this long
    /// after the last stream ended (`None` = until `-O exit` or the connection ends).
    pub async fn wait_idle(&self, conn: &Conn, linger: Option<Option<Duration>>) {
        let exit = self.exit.subscribe();
        loop {
            if *exit.borrow() {
                break;
            }
            // After `-O stop` nobody new can come: end as soon as idle.
            let linger = if self.stopped.load(Ordering::SeqCst) { None } else { linger };
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let forward_ended = self.forwards.changed().notified();
            tokio::pin!(forward_ended);
            forward_ended.as_mut().enable();
            let idle = self.active() == 0;
            let wait_for_quiet = async {
                match (idle, linger) {
                    (true, None) => {}
                    (true, Some(Some(d))) => tokio::time::sleep(d).await,
                    _ => std::future::pending().await,
                }
            };
            let mut exit = exit.clone();
            tokio::select! {
                () = wait_for_quiet => {
                    if self.active() == 0 {
                        break;
                    }
                }
                () = notified => {}
                () = forward_ended => {}
                () = conn.closed() => break,
                _ = exit.wait_for(|e| *e) => break,
            }
        }
    }

    /// Resolves once `-O exit` was sent.
    pub async fn exit_requested(&self) {
        let mut exit = self.exit.subscribe();
        let _ = exit.wait_for(|e| *e).await;
    }

    /// Clients attached, streams open for them, and the master's own
    /// forwarded connections, right now.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst) + self.forwards.count()
    }
}

impl Drop for Master {
    fn drop(&mut self) {
        self.stop_accepting();
    }
}

/// Copies a client's stream both ways. Unlike [`super::bridge`], a failed
/// write towards the server does not cut the other direction short: the
/// server may stop reading when its command is done, and the client must
/// still get everything the server sent (the exit status above all).
/// A client that is gone (its socket fails) ends both directions, though:
/// the server must see the end of the input, and the stream must not wait
/// for output nobody reads.
async fn relay(sock: UnixStream, mut send: SendHalf, mut recv: RecvHalf) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut r, mut w) = sock.into_split();
    let up = async {
        let mut buf = vec![0u8; 64 << 10];
        let client_gone = loop {
            match r.read(&mut buf).await {
                Ok(0) => break false,
                Ok(n) => {
                    // The server takes no more input (the command ended):
                    // its output and exit status are still to come.
                    if send.write_all(&buf[..n]).await.is_err() {
                        break false;
                    }
                }
                Err(_) => break true,
            }
        };
        let _ = send.shutdown().await;
        !client_gone
    };
    let down = async {
        tokio::io::copy(&mut recv, &mut w).await?;
        w.shutdown().await
    };
    tokio::pin!(up, down);
    let (mut up_done, mut result) = (false, None);
    while !up_done || result.is_none() {
        tokio::select! {
            ok = &mut up, if !up_done => {
                if !ok {
                    return Ok(());
                }
                up_done = true;
            }
            r = &mut down, if result.is_none() => result = Some(r),
        }
    }
    Ok(result.expect("set above")?)
}

/// What every client connection of a master shares.
struct Shared<'a> {
    hook: Option<&'a ForwardHook>,
    active: &'a AtomicUsize,
    changed: &'a Notify,
    exit: &'a watch::Sender<bool>,
    stopped: &'a std::sync::atomic::AtomicBool,
    file: &'a SocketFile,
}

async fn serve_client(mut sock: UnixStream, conn: &Arc<Conn>, shared: Shared<'_>, mut exit_rx: watch::Receiver<bool>) -> Result<()> {
    let request: MuxRequest = tokio::time::timeout(ANSWER_TIMEOUT, read_msg(&mut sock)).await.context("no request")??;
    match request {
        MuxRequest::Info { .. } | MuxRequest::Check { .. } => {
            let transport = match conn.transport_name() {
                "quic" => "quic",
                "tcp" => "tcp",
                "HTTP/2" => "HTTP/2",
                "HTTP/3" => "HTTP/3",
                _ => "other",
            };
            let info = MuxReply::Info {
                version: MUX_VERSION,
                server_version: conn.server_version(),
                remote: conn.remote_addr(),
                transport: transport.into(),
                peer_key: conn.peer_key().0,
                pid: std::process::id(),
                post_quantum: conn.post_quantum(),
            };
            write_msg(&mut sock, &info).await?;
            if matches!(request, MuxRequest::Check { .. }) {
                return Ok(());
            }
            // Held open until the connection (or the master) ends. An
            // attached client keeps the master, even with no stream open
            // (a `-N -D` client waiting for connections).
            use tokio::io::AsyncReadExt;
            shared.active.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1];
            tokio::select! {
                () = conn.closed() => {}
                _ = sock.read(&mut buf) => {}
                _ = exit_rx.wait_for(|e| *e) => {}
            }
            shared.active.fetch_sub(1, Ordering::SeqCst);
            shared.changed.notify_waiters();
        }
        MuxRequest::Open => {
            let (send, recv) = match conn.open_bi().await {
                Ok(s) => s,
                Err(e) => return write_msg(&mut sock, &MuxReply::Err(format!("{e:#}"))).await,
            };
            write_msg(&mut sock, &MuxReply::Opened).await?;
            shared.active.fetch_add(1, Ordering::SeqCst);
            let result = relay(sock, send, recv).await;
            shared.active.fetch_sub(1, Ordering::SeqCst);
            shared.changed.notify_waiters();
            result?;
        }
        MuxRequest::Exit => {
            write_msg(&mut sock, &MuxReply::Ok).await?;
            shared.file.remove();
            let _ = shared.exit.send(true);
            shared.changed.notify_waiters();
        }
        MuxRequest::Stop => {
            write_msg(&mut sock, &MuxReply::Ok).await?;
            shared.file.step_aside();
            shared.stopped.store(true, Ordering::SeqCst);
            shared.changed.notify_waiters();
        }
        MuxRequest::Forward { kind, spec, cancel } => {
            let reply = match shared.hook {
                Some(hook) => match hook(kind, spec, cancel).await {
                    Ok(msg) => MuxReply::Done(msg),
                    Err(e) => MuxReply::Err(format!("{e:#}")),
                },
                None => MuxReply::Err("this master cannot change forwards".into()),
            };
            write_msg(&mut sock, &reply).await?;
        }
        MuxRequest::HoldForward { kind, spec } => {
            let Some(hook) = shared.hook else {
                return write_msg(&mut sock, &MuxReply::Err("this master cannot change forwards".into())).await;
            };
            match hook(kind, spec.clone(), false).await {
                // A client gone meanwhile: the read below ends at once, and
                // the forward is taken back.
                Ok(msg) => {
                    let _ = write_msg(&mut sock, &MuxReply::Done(msg)).await;
                }
                Err(e) => return write_msg(&mut sock, &MuxReply::Err(format!("{e:#}"))).await,
            }
            // The client's end (an exit, a crash, `kill -9`) closes the socket.
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 1];
            tokio::select! {
                () = conn.closed() => {}
                _ = sock.read(&mut buf) => {}
                _ = exit_rx.wait_for(|e| *e) => {}
            }
            if let Err(e) = hook(kind, spec.clone(), true).await {
                debug!("taking back -{kind} {spec}: {e:#}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn no_hard_links(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(libc::EACCES))
    }

    #[test]
    fn publishes_without_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let (tmp, path) = (dir.path().join("s.tmp"), dir.path().join("s"));
        let _listener = UnixListener::bind(&tmp).unwrap();
        publish(&tmp, &path, no_hard_links).unwrap();
        assert!(UnixStream::connect(&path).is_ok());
        assert!(!tmp.exists());

        // A live master keeps its name.
        let other = dir.path().join("s.other");
        let _second = UnixListener::bind(&other).unwrap();
        assert!(publish(&other, &path, no_hard_links).unwrap_err().is::<InUse>());
        assert!(other.exists());
    }

    #[test]
    fn replaces_a_stale_socket_without_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let (tmp, path) = (dir.path().join("s.tmp"), dir.path().join("s"));
        drop(UnixListener::bind(&path).unwrap());
        let _listener = UnixListener::bind(&tmp).unwrap();
        publish(&tmp, &path, no_hard_links).unwrap();
        assert!(UnixStream::connect(&path).is_ok());
    }
}
