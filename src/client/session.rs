//! Interactive shells and remote commands.

use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::client::keystroke::Obfuscator;
use crate::client::predict::{Mode, Predictor};
use crate::proto::{expect_ok, read_msg_opt, write_msg, ClientMsg, PtySpec, Reader, Reply, Request, ServerMsg};
use crate::transport::{Conn, RecvHalf, SendHalf};

/// Puts the local terminal into raw mode and restores it on drop: turns off
/// the modes the remote program left on (so the terminal does not keep
/// reporting focus or the mouse to whatever runs next), and on Unix takes in
/// what the terminal still sends for the session before the next program
/// can read it (see [`tty::settle`]).
struct RawMode {
    modes: Arc<std::sync::Mutex<super::keys_vt::Modes>>,
    #[cfg(unix)]
    reader: Option<tty::Reader>,
}

impl RawMode {
    fn enable(modes: Arc<std::sync::Mutex<super::keys_vt::Modes>>) -> Result<RawMode> {
        crossterm::terminal::enable_raw_mode()?;
        // Windows consoles: interpret the remote side's VT output (colors,
        // cursor movement). Keys are encoded by `keys_vt`.
        #[cfg(windows)]
        crossterm::ansi_support::supports_ansi();
        Ok(RawMode {
            modes,
            #[cfg(unix)]
            reader: None,
        })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        use std::io::Write;
        let reset = self.modes.lock().map(|m| m.restore()).unwrap_or_default();
        // Only once nothing else reads the terminal, and only where the
        // question reaches it.
        #[cfg(unix)]
        let settle = self.reader.take().map(tty::Reader::stop).is_some() && std::io::stdout().is_terminal();
        #[cfg(unix)]
        let reset = if settle { [reset.as_slice(), tty::MARKER].concat() } else { reset };
        let mut out = std::io::stdout();
        if !reset.is_empty() {
            let _ = out.write_all(&reset).and_then(|()| out.flush());
        }
        #[cfg(unix)]
        if settle {
            tty::settle(Duration::from_millis(500));
        }
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// The terminal as the input of a session, on Unix.
#[cfg(unix)]
mod tty {
    use std::os::fd::{AsFd, OwnedFd};
    use std::time::{Duration, Instant};

    use nix::errno::Errno;
    use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
    use tokio::sync::mpsc;

    /// Device status report: every VT100-like terminal (and tmux, screen)
    /// answers `ESC [ 0 n`, after what it answered or reported before, and
    /// remote programs hardly ask it (unlike DA1 or the cursor position).
    pub const MARKER: &[u8] = b"\x1b[5n";

    /// Reads the terminal in a thread that can be stopped. A read left
    /// pending in tokio's blocking pool cannot be, and would take what the
    /// terminal sends after the session, maybe the next command line.
    pub struct Reader {
        wake: OwnedFd,
        thread: std::thread::JoinHandle<()>,
    }

    impl Reader {
        pub fn spawn() -> std::io::Result<(Reader, mpsc::UnboundedReceiver<Vec<u8>>)> {
            let (stop, wake) = nix::unistd::pipe()?;
            // Unbounded: the thread must never wait on anything but `poll`, or
            // `stop` could wait for it.
            let (tx, rx) = mpsc::unbounded_channel();
            let thread = std::thread::spawn(move || {
                let stdin = std::io::stdin();
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN), PollFd::new(stop.as_fd(), PollFlags::POLLIN)];
                    match poll(&mut fds, PollTimeout::NONE) {
                        Ok(_) => {}
                        Err(Errno::EINTR) => continue,
                        Err(_) => break,
                    }
                    if fds[1].any() != Some(false) || fds[0].any() != Some(true) {
                        break;
                    }
                    match nix::unistd::read(&stdin, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(Errno::EINTR | Errno::EAGAIN) => {}
                        Err(_) => break,
                    }
                }
            });
            Ok((Reader { wake, thread }, rx))
        }

        /// Stops the thread; it reads nothing more.
        pub fn stop(self) {
            let _ = nix::unistd::write(&self.wake, &[0]);
            let _ = self.thread.join();
        }
    }

    /// After [`MARKER`] was written: reads until the terminal's answer to it,
    /// so the answers to what the remote side asked last (fish asks for the
    /// cursor position, the background color, DA1) and mouse reports still
    /// on their way do not show up in the local shell as `<35;176;2M` or
    /// `[?61;4;6c`. What is typed after the answer stays for the next
    /// program. Gives up after `wait` on a terminal that does not answer.
    pub fn settle(wait: Duration) {
        let stdin = std::io::stdin();
        let deadline = Instant::now() + wait;
        let mut seen = Vec::new();
        // A byte at a time: what follows the answer is not taken with it.
        let mut buf = [0u8; 1];
        while !seen.windows(4).any(|w| w == b"\x1b[0n" || w == b"\x1b[3n") {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, PollTimeout::try_from(left).unwrap_or(PollTimeout::MAX)) {
                Ok(0) => return,
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(_) => return,
            }
            match nix::unistd::read(&stdin, &mut buf) {
                Ok(0) => return,
                Ok(_) => seen.push(buf[0]),
                Err(Errno::EINTR | Errno::EAGAIN) => {}
                Err(_) => return,
            }
        }
    }
}

/// Resolves with `128 + signal` when the local process is asked to stop, so the
/// caller can close the connection cleanly (over QUIC the server would otherwise
/// only notice after the idle timeout). In raw mode ^C is sent as a byte, so
/// SIGINT is only watched in line mode.
pub fn termination_signal(watch_sigint: bool) -> impl std::future::Future<Output = i32> {
    // Registered right away, so a signal that arrives before the first poll
    // is not handled by the default action (which would skip the clean close).
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("signal handler");
        let mut hup = signal(SignalKind::hangup()).expect("signal handler");
        let mut int = signal(SignalKind::interrupt()).expect("signal handler");
        async move {
            tokio::select! {
                _ = term.recv() => 128 + libc::SIGTERM,
                _ = hup.recv() => 128 + libc::SIGHUP,
                _ = int.recv(), if watch_sigint => 128 + libc::SIGINT,
            }
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
        let mut close = ctrl_close().expect("console handler");
        let mut brk = ctrl_break().expect("console handler");
        let mut int = ctrl_c().expect("console handler");
        async move {
            tokio::select! {
                _ = close.recv() => 128 + 1,
                _ = brk.recv() => 128 + 3,
                _ = int.recv(), if watch_sigint => 128 + 2,
            }
        }
    }
}

/// What the user types: stdin, or on a Windows console the key presses,
/// encoded as a terminal would send them.
enum Input {
    Stdin(tokio::io::Stdin, Vec<u8>),
    #[cfg(unix)]
    Tty(mpsc::UnboundedReceiver<Vec<u8>>),
    #[cfg(windows)]
    Keys(mpsc::Receiver<Vec<u8>>),
}

impl Input {
    #[cfg_attr(not(windows), allow(unused_variables))]
    fn new(raw: Option<&mut RawMode>, modes: Arc<std::sync::Mutex<super::keys_vt::Modes>>) -> Input {
        #[cfg(unix)]
        if let Some(raw) = raw {
            if let Ok((reader, rx)) = tty::Reader::spawn() {
                raw.reader = Some(reader);
                return Input::Tty(rx);
            }
        }
        #[cfg(windows)]
        if raw.is_some() {
            let (tx, rx) = mpsc::channel(64);
            std::thread::spawn(move || loop {
                use crossterm::event::Event;
                let bytes = match crossterm::event::read() {
                    Ok(Event::Key(k)) => super::keys_vt::encode(k, modes.lock().unwrap().app),
                    Ok(Event::Paste(text)) => text.into_bytes(),
                    // As a terminal reports them, to a program that asked.
                    Ok(Event::FocusGained) if modes.lock().unwrap().focus() => b"\x1b[I".to_vec(),
                    Ok(Event::FocusLost) if modes.lock().unwrap().focus() => b"\x1b[O".to_vec(),
                    Ok(_) => continue,
                    Err(_) => break,
                };
                if !bytes.is_empty() && tx.blocking_send(bytes).is_err() {
                    break;
                }
            });
            return Input::Keys(rx);
        }
        Input::Stdin(tokio::io::stdin(), vec![0u8; 16 * 1024])
    }

    /// The next chunk; `None` at the end.
    async fn next(&mut self) -> Option<Vec<u8>> {
        match self {
            Input::Stdin(stdin, buf) => match stdin.read(buf).await {
                Ok(0) | Err(_) => None,
                Ok(n) => Some(buf[..n].to_vec()),
            },
            #[cfg(unix)]
            Input::Tty(rx) => rx.recv().await,
            #[cfg(windows)]
            Input::Keys(rx) => rx.recv().await,
        }
    }
}

/// Resolves on every change of the local terminal size.
async fn window_changes(tx: mpsc::Sender<ClientMsg>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let Ok(mut winch) = signal(SignalKind::window_change()) else { return };
        while winch.recv().await.is_some() {
            if let Ok((cols, rows)) = crossterm::terminal::size() {
                if tx.send(ClientMsg::Resize { cols, rows }).await.is_err() {
                    break;
                }
            }
        }
    }
    // Windows has no resize signal for console programs: poll.
    #[cfg(windows)]
    {
        let mut last = crossterm::terminal::size().ok();
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let now = crossterm::terminal::size().ok();
            if now != last {
                last = now;
                if let Some((cols, rows)) = now {
                    if tx.send(ClientMsg::Resize { cols, rows }).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}

/// What to run and how.
#[derive(Default, Clone)]
pub struct SessionOptions {
    /// Command line; `None` = login shell.
    pub command: Option<String>,
    /// Run this subsystem (`-s`) instead of a command.
    pub subsystem: Option<String>,
    /// Variables sent to the server (`Target::session_env`; it filters them again).
    pub env: Vec<(String, String)>,
    pub pty: bool,
    /// Keystroke timing obfuscation interval for interactive sessions (`None` = off).
    pub keystroke_interval: Option<std::time::Duration>,
    /// Escape character for `~.` and friends (`None` = off).
    pub escape_char: Option<u8>,
    /// `~C` allowed.
    pub escape_commandline: bool,
    /// `-n`: do not read stdin.
    pub stdin_null: bool,
    /// Keep a terminal session across lost connections, reconnecting with this.
    pub reconnect: Option<Reconnect>,
    /// `-C`: the server packs output.
    pub compress: bool,
    /// The token of a session to go back to instead of starting one.
    pub left_behind: Option<Vec<u8>>,
    /// Where this session's token is kept (`RestoreSession`).
    pub claim: Option<Arc<crate::client::restore::Claim>>,
    /// `ServerAliveInterval`/`ServerAliveCountMax` (persistent sessions default to 5 s × 3).
    pub server_alive: Option<(Duration, u32)>,
    /// Local echo prediction for a person typing into a terminal.
    pub predict: super::predict::Mode,
    /// Ends the session (a persistent one for good) when notified, as `~.`
    /// does: `-O exit` to a master that runs this session.
    pub quit: Arc<tokio::sync::Notify>,
    /// The connection's forwards, for `~C` and `~#`.
    pub forwarder: Option<Arc<super::forward::Forwarder>>,
    /// `--record FILE`: record session output in asciinema v2 `.cast` format.
    pub record: Option<std::path::PathBuf>,
}

/// Records terminal output in asciinema v2 `.cast` format (newline-delimited JSON).
struct CastRecorder {
    file: std::io::BufWriter<std::fs::File>,
    started: std::time::Instant,
}

impl CastRecorder {
    fn create(path: &std::path::Path, cols: u16, rows: u16) -> Result<Self> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let mut file = std::io::BufWriter::new(file);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        writeln!(file, r#"{{"version":2,"width":{cols},"height":{rows},"timestamp":{ts}}}"#)?;
        file.flush()?;
        Ok(Self { file, started: std::time::Instant::now() })
    }

    fn output(&mut self, data: &[u8]) {
        use std::io::Write;
        let elapsed = self.started.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(data);
        if let Ok(encoded) = serde_json::to_string(text.as_ref()) {
            let _ = writeln!(self.file, "[{elapsed:.6}, \"o\", {encoded}]");
        }
    }

    fn flush(&mut self) {
        use std::io::Write;
        let _ = self.file.flush();
    }
}

/// Local handling of escape sequences (`~.`, `~?`, `~~`) typed at the start of a line.
struct Escapes {
    ch: u8,
    at_line_start: bool,
    pending: bool,
    /// `~C`: the command line being typed.
    command: Option<String>,
    /// Inside an escape sequence (an arrow key...) typed on the `~C` line:
    /// 1 after ESC, 2 inside `ESC [`/`ESC O`.
    in_seq: u8,
    /// `~C` is allowed (EnableEscapeCommandline).
    commandline: bool,
}

#[derive(Debug, PartialEq)]
enum EscapeAction {
    Disconnect,
    Help,
    /// Text for the terminal (the echo of the `~C` line).
    Echo(String),
    /// A finished `~C` line.
    Command(String),
    /// `~#`: list the forwards.
    ListForwards,
    /// `~i`: show live connection info (transport, post-quantum, traffic, uptime).
    Info,
    /// `~^Z`: suspend qsh.
    Suspend,
    /// An escape qsh knows but cannot do (`~B`, `~R`...): why.
    Note(&'static str),
}

impl Escapes {
    fn new(ch: u8) -> Escapes {
        Escapes { ch, at_line_start: true, pending: false, command: None, commandline: true, in_seq: 0 }
    }

    /// Returns the bytes to send and the escapes completed in `input`.
    /// Input after `~.` is dropped; input after the others is still sent.
    fn process(&mut self, input: &[u8]) -> (Vec<u8>, Vec<EscapeAction>) {
        let mut out = Vec::with_capacity(input.len());
        let mut actions = Vec::new();
        for (i, b) in input.iter().copied().enumerate() {
            if let Some(line) = self.command.as_mut() {
                // Keys that send sequences are not part of the line.
                match (self.in_seq, b) {
                    (1, b'[' | b'O') => {
                        self.in_seq = 2;
                        continue;
                    }
                    (1, _) => {
                        self.in_seq = 0;
                        continue;
                    }
                    (2, 0x40..=0x7e) => {
                        self.in_seq = 0;
                        continue;
                    }
                    (2, _) => continue,
                    _ => {}
                }
                match b {
                    b'\r' | b'\n' => {
                        let line = self.command.take().unwrap_or_default();
                        actions.push(EscapeAction::Echo("\r\n".into()));
                        actions.push(EscapeAction::Command(line));
                        self.at_line_start = true;
                    }
                    // A sequence (more follows in the same read: a key, not Esc).
                    0x1b if i + 1 < input.len() => self.in_seq = 1,
                    // ^C, ^U or Esc: forget the line.
                    0x03 | 0x15 | 0x1b => {
                        self.command = None;
                        actions.push(EscapeAction::Echo("\r\n".into()));
                        self.at_line_start = true;
                    }
                    0x7f | 0x08 => {
                        if line.pop().is_some() {
                            actions.push(EscapeAction::Echo("\x08 \x08".into()));
                        }
                    }
                    b if (0x20..0x7f).contains(&b) && line.len() < 512 => {
                        line.push(b as char);
                        actions.push(EscapeAction::Echo((b as char).to_string()));
                    }
                    _ => {}
                }
                continue;
            }
            if self.pending {
                self.pending = false;
                let action = match b {
                    b'.' => {
                        actions.push(EscapeAction::Disconnect);
                        return (out, actions);
                    }
                    b'?' => EscapeAction::Help,
                    b'C' if !self.commandline => EscapeAction::Note("the command line is disabled (EnableEscapeCommandline)"),
                    b'C' => {
                        self.command = Some(String::new());
                        EscapeAction::Echo("\r\nqsh> ".into())
                    }
                    b'#' => EscapeAction::ListForwards,
                    b'i' => EscapeAction::Info,
                    0x1a => EscapeAction::Suspend,
                    b'B' => EscapeAction::Note("qsh cannot send a BREAK"),
                    b'R' => EscapeAction::Note("keys are renewed automatically (TLS 1.3 key updates)"),
                    b'V' | b'v' => EscapeAction::Note("the log level is set when qsh starts (-v, LogLevel)"),
                    b'&' => EscapeAction::Note("qsh does not wait for forwarded connections at logout"),
                    b if b == self.ch => {
                        out.push(b);
                        self.at_line_start = false;
                        continue;
                    }
                    b => {
                        out.push(self.ch);
                        out.push(b);
                        self.at_line_start = b == b'\r' || b == b'\n';
                        continue;
                    }
                };
                // Still at the start of a line (as in ssh): `~.` works right after `~?`.
                self.at_line_start = !matches!(action, EscapeAction::Echo(_));
                actions.push(action);
                continue;
            }
            if self.at_line_start && b == self.ch {
                self.pending = true;
                continue;
            }
            out.push(b);
            self.at_line_start = b == b'\r' || b == b'\n';
        }
        (out, actions)
    }

    fn help(&self) -> String {
        let c = self.ch as char;
        format!(
            "\r\nSupported escape sequences:\r\n\
             \x20{c}.   - terminate connection\r\n\
             \x20{c}C   - open a command line (-L, -R, -D to add forwards; -KL, -KR, -KD to cancel)\r\n\
             \x20{c}#   - list forwarded connections\r\n\
             \x20{c}i   - show connection info (transport, PQ, traffic, uptime)\r\n\
             \x20{c}^Z  - suspend qsh\r\n\
             \x20{c}?   - this message\r\n\
             \x20{c}{c}   - send the escape character by typing it twice\r\n\
             (Note that escapes are only recognized immediately after newline.)\r\n"
        )
    }
}

/// Runs a `~C` line (`-L spec`, `-R spec`, `-D spec`, `-KL listen`,
/// `-KR listen`, `-KD listen`) and returns what to tell the user.
async fn escape_command(line: &str, forwarder: Option<&super::forward::Forwarder>) -> String {
    let line = line.trim();
    if line.is_empty() {
        return String::new();
    }
    let help = "Commands:\r\n      -L[bind_address:]port:host:hostport    Request local forward\r\n      \
                -R[bind_address:]port:host:hostport    Request remote forward\r\n      \
                -D[bind_address:]port                  Request dynamic forward\r\n      \
                -KL[bind_address:]port                 Cancel local forward\r\n      \
                -KR[bind_address:]port                 Cancel remote forward\r\n      \
                -KD[bind_address:]port                 Cancel dynamic forward\r\n";
    if matches!(line, "?" | "-h" | "help") {
        return help.into();
    }
    let Some(f) = forwarder else { return "forwarding cannot be changed in this session\r\n".into() };
    // As ssh reads it: an optional '-', an optional 'K' (cancel), the kind,
    // then the spec (spaces before it optional).
    let rest = line.strip_prefix('-').unwrap_or(line);
    let (cancel, rest) = match rest.strip_prefix('K') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let mut chars = rest.chars();
    let kind = match chars.next() {
        Some(k @ ('L' | 'R' | 'D')) => k,
        _ => return format!("Invalid command.\r\n{help}"),
    };
    let spec = chars.as_str().trim();
    // A cancel may name the whole forward or only where it listens.
    let result = f.request(kind, spec, cancel).await.map(|reply| match (cancel, kind, reply.is_empty()) {
        (true, ..) => format!("Canceled forwarding {spec}."),
        (false, 'R', false) => format!("Allocated port {reply} for remote forward."),
        _ => "Forwarding port.".to_string(),
    });
    match result {
        Ok(msg) => format!("{msg}\r\n"),
        Err(e) => format!("{e:#}\r\n"),
    }
}

/// `~^Z`: gives the terminal back and stops qsh until the shell resumes it.
#[cfg(unix)]
fn suspend() {
    let _ = crossterm::terminal::disable_raw_mode();
    let _ = nix::sys::signal::raise(nix::sys::signal::Signal::SIGTSTP);
    // Running again (fg).
    let _ = crossterm::terminal::enable_raw_mode();
}

/// Logs in again after a lost connection, to resume the session with this
/// token (without prompting: the terminal is in use by the session).
pub type Reconnect = Arc<dyn Fn(Vec<u8>) -> futures::future::BoxFuture<'static, Result<Arc<Conn>>> + Send + Sync>;

/// Default liveness check of persistent sessions: ping after 5 s of silence,
/// count the connection as lost after 3 unanswered pings.
const DEFAULT_ALIVE: (Duration, u32) = (Duration::from_secs(5), 3);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);
/// A `-N` hold stops reconnecting after this long (qshd's default `session_timeout`).
const HOLD_GIVE_UP: Duration = Duration::from_secs(3600);
/// An interactive session stops reconnecting after this long if the server never comes back.
const SESSION_GIVE_UP: Duration = Duration::from_secs(600);

fn is_reconnect_cancel(chunk: &[u8]) -> bool {
    chunk.iter().any(|&b| b == 0x03 || b == 0x04)
}
/// Every reconnect starts compression afresh, and a clean start is what
/// someone reading a secret off message sizes needs, which a person on the
/// network can force by dropping packets: so many in this time end it.
const MOST_RESTARTS: usize = 5;
const RESTART_SPAN: Duration = Duration::from_secs(600);
/// And so many over a session's life, however slowly.
const MOST_RESTARTS_EVER: usize = 32;
/// How long quitting waits for the server to confirm the hangup.
const HANGUP_WAIT: Duration = Duration::from_secs(3);

/// Why a resume attempt failed.
enum ResumeError {
    /// The server no longer has the session.
    Gone(String),
    Retry(anyhow::Error),
}

/// One reconnect attempt at most this long: a handshake into a path that
/// went dead would otherwise wait for the idle timeout.
const RESUME_WAIT: Duration = Duration::from_secs(15);

async fn resume(reconnect: &Reconnect, token: &[u8], received: u64) -> Result<(Arc<Conn>, SendHalf, RecvHalf), ResumeError> {
    match tokio::time::timeout(RESUME_WAIT, try_resume(reconnect, token, received)).await {
        Ok(res) => res,
        Err(_) => Err(ResumeError::Retry(anyhow::anyhow!("timed out"))),
    }
}

async fn try_resume(reconnect: &Reconnect, token: &[u8], received: u64) -> Result<(Arc<Conn>, SendHalf, RecvHalf), ResumeError> {
    // A refused login (the session expired, or a question that cannot be
    // asked now) will not get better by retrying.
    let conn = reconnect(token.to_vec()).await.map_err(|e| match e.downcast_ref::<super::LoginRefused>() {
        Some(refused) => ResumeError::Gone(refused.0.clone()),
        None => ResumeError::Retry(e),
    })?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(ResumeError::Retry)?;
    write_msg(&mut send, &Request::Resume { token: token.to_vec(), received }).await.map_err(ResumeError::Retry)?;
    match read_msg_opt::<_, Reply>(&mut recv).await {
        Ok(Some(Reply::Session { .. })) => Ok((conn, send, recv)),
        Ok(Some(Reply::Err(e))) => Err(ResumeError::Gone(e.chars().filter(|&c| !crate::proto::hidden(c)).take(500).collect())),
        Ok(other) => Err(ResumeError::Retry(anyhow::anyhow!("unexpected answer {other:?}"))),
        Err(e) => Err(ResumeError::Retry(e)),
    }
}

/// Reports a reconnect that takes long: without this it looks like a hang.
struct Waiting {
    since: std::time::Instant,
    told: Option<(String, std::time::Instant)>,
}

impl Waiting {
    /// How long a reconnect may take before qsh says why it does.
    const SAY_AFTER: Duration = Duration::from_secs(10);
    const SAY_AGAIN: Duration = Duration::from_secs(60);

    fn new() -> Waiting {
        Waiting { since: std::time::Instant::now(), told: None }
    }

    /// What to show now that a try failed with `e`, if anything.
    fn note(&mut self, e: &anyhow::Error, next: Duration) -> Option<String> {
        let now = std::time::Instant::now();
        // The reason may hold what a server or a network said.
        let reason: String = format!("{e:#}").lines().next().unwrap_or_default().chars().filter(|&c| !crate::proto::hidden(c)).collect();
        let due = match &self.told {
            None => now.duration_since(self.since) >= Self::SAY_AFTER,
            Some((said, at)) => *said != reason || now.duration_since(*at) >= Self::SAY_AGAIN,
        };
        if !due {
            return None;
        }
        let text = format!("[qsh: still reconnecting after {} s: {reason}; next try in {} s]", now.duration_since(self.since).as_secs(), next.as_secs());
        self.told = Some((reason, now));
        Some(text)
    }
}

/// `-N`: nothing runs, but the forwards stay, across lost connections too if
/// `reconnect` is given and the server keeps a token for that. Ends with
/// `end`, or when the connection is lost for good.
pub async fn hold(mut conn: Arc<Conn>, reconnect: Option<Reconnect>, forwarder: Arc<crate::client::forward::Forwarder>, alive: Option<(Duration, u32)>, end: impl std::future::Future<Output = ()>) -> Result<i32> {
    tokio::pin!(end);
    let mut started = None;
    if let Some(reconnect) = reconnect {
        match start_hold(&conn).await {
            Ok((token, send, recv)) => started = Some((reconnect, token, send, recv)),
            Err(e) => tracing::debug!("this -N will not survive a lost connection: {e:#}"),
        }
    }
    let Some((reconnect, token, mut send, recv)) = started else {
        tokio::select! {
            () = conn.closed() => bail!("connection closed"),
            () = &mut end => return Ok(0),
        }
    };
    tracing::debug!("this -N survives a lost connection");
    let mut incoming = Reader::<ServerMsg>::spawn(recv);
    let (every, max) = alive.unwrap_or(DEFAULT_ALIVE);
    loop {
        let mut beat = tokio::time::interval(every);
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut missed = 0;
        loop {
            tokio::select! {
                () = conn.closed() => break,
                msg = incoming.next() => if !matches!(&msg, Err(e) if e.is::<crate::proto::Malformed>()) && !matches!(msg, Ok(Some(_))) {
                    break;
                },
                _ = beat.tick() => {
                    let asked = async {
                        let (mut s, mut r) = conn.open_bi().await?;
                        write_msg(&mut s, &Request::Ping).await?;
                        expect_ok(&mut r).await?;
                        anyhow::Ok(())
                    };
                    missed = if matches!(tokio::time::timeout(every, asked).await, Ok(Ok(()))) { 0 } else { missed + 1 };
                    if missed == 1 && conn.migrate() {
                        tracing::debug!("ping timed out; rebound QUIC socket for connection migration");
                    }
                    if max != 0 && missed >= max {
                        break;
                    }
                }
                () = &mut end => {
                    let _ = write_msg(&mut send, &ClientMsg::Hangup).await;
                    let _ = tokio::time::timeout(HANGUP_WAIT, incoming.next()).await;
                    return Ok(0);
                }
            }
        }
        eprintln!("qsh: connection lost, reconnecting...");
        let old = conn.clone();
        tokio::spawn(async move { old.close().await });
        let mut delay = Duration::from_secs(1);
        let mut waiting = Waiting::new();
        let (new_conn, new_send, new_recv) = loop {
            tokio::select! {
                () = &mut end => return Ok(0),
                res = resume(&reconnect, &token, 0) => match res {
                    Ok(x) => break x,
                    Err(ResumeError::Gone(e)) => {
                        eprintln!("qsh: {}", crate::proto::sanitize(&e.to_string(), 256));
                        return Ok(255);
                    }
                    Err(ResumeError::Retry(e)) => {
                        tracing::debug!("reconnect: {e:#}");
                        // No terminal to give up from (`~.`): past the time a
                        // server keeps a session by default, it is gone.
                        if waiting.since.elapsed() >= HOLD_GIVE_UP {
                            eprintln!(
                                "qsh: giving up: no connection for {} s ({})",
                                HOLD_GIVE_UP.as_secs(),
                                crate::proto::sanitize(&format!("{e:#}"), 256)
                            );
                            return Ok(255);
                        }
                        if let Some(text) = waiting.note(&e, delay) {
                            eprintln!("{}", crate::proto::sanitize(&text, 256));
                        }
                        tokio::select! {
                            () = tokio::time::sleep(delay) => {}
                            () = &mut end => return Ok(0),
                        }
                        delay = (delay * 2).min(MAX_RETRY_DELAY);
                    }
                }
            }
        };
        conn = new_conn;
        send = new_send;
        incoming = Reader::spawn(new_recv);
        eprintln!("qsh: reconnected");
        let gone = forwarder.reconnected(conn.clone());
        if !gone.is_empty() {
            eprintln!("qsh: these forwards ended with the old connection: {}", gone.join(", "));
        }
    }
}

async fn start_hold(conn: &Conn) -> Result<(Vec<u8>, SendHalf, RecvHalf)> {
    if conn.server_version() < crate::proto::HOLD_AND_PACK {
        bail!("the server's qshd is too old");
    }
    let (mut send, mut recv) = conn.open_bi().await?;
    write_msg(&mut send, &Request::Hold).await?;
    match expect_ok(&mut recv).await? {
        Reply::Session { token } => Ok((token, send, recv)),
        other => bail!("unexpected answer {other:?}"),
    }
}

/// Runs a command, subsystem or login shell and returns the remote exit code.
/// With `reconnect`, an interactive session survives lost connections.
pub async fn run(mut conn: Arc<Conn>, opts: SessionOptions) -> Result<i32> {
    let pty = if opts.pty && opts.subsystem.is_none() {
        let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        // As in ssh, SetEnv TERM sets the PTY type unless its value is empty.
        let term = opts
            .env
            .iter()
            .find(|(k, _)| k == "TERM")
            .filter(|(_, v)| !v.is_empty())
            .map(|(_, v)| v.clone())
            .or_else(|| std::env::var("TERM").ok())
            .unwrap_or_else(|| "xterm-256color".into());
        Some(PtySpec { term, cols, rows })
    } else {
        None
    };
    let persistent = opts.reconnect.is_some() && conn.server_version() >= 4;
    let raw_wanted = pty.is_some() && std::io::stdin().is_terminal();
    // Before the session exists, so a quitting user always ends it properly.
    let stop = termination_signal(!raw_wanted);
    tokio::pin!(stop);
    let (send, mut recv) = conn.open_bi().await?;
    let mut send = send;
    let request = match (opts.subsystem.clone(), &pty) {
        // `qsh` itself ended while the session went on (RestoreSession).
        _ if opts.left_behind.is_some() => Request::Resume { token: opts.left_behind.clone().unwrap_or_default(), received: 0 },
        (Some(name), _) => Request::Subsystem { name, env: opts.env.clone() },
        (None, Some(spec)) if persistent => Request::Persistent { command: opts.command.clone(), env: opts.env.clone(), pty: spec.clone() },
        (None, _) => Request::Exec { command: opts.command.clone(), env: opts.env.clone(), pty: pty.clone() },
    };
    tracing::debug!(
        "starting {}{}",
        match (&opts.subsystem, &opts.command) {
            (Some(name), _) => format!("subsystem {name}"),
            (None, Some(c)) => format!("command {c:?}"),
            (None, None) => "a login shell".into(),
        },
        match (&pty, persistent) {
            (Some(_), true) => " in a terminal that survives a lost connection",
            (Some(_), false) => " in a terminal",
            (None, _) => " without a terminal",
        }
    );
    write_msg(&mut send, &request).await?;
    let token = match expect_ok(&mut recv).await? {
        Reply::Session { token } => Some(token),
        _ => None,
    };
    let mut claim = opts.claim;
    if let (Some(claim), Some(token)) = (&claim, &token) {
        if let Err(e) = claim.save(token) {
            tracing::warn!("cannot keep this session for later: {e:#}");
        }
    }
    let mut compress = opts.compress && conn.server_version() >= crate::proto::HOLD_AND_PACK;
    match (opts.compress, compress) {
        (true, true) => tracing::debug!("output is compressed"),
        (true, false) => tracing::debug!("the server's qshd is too old for compressed output"),
        (false, _) => tracing::debug!("output is not compressed (Compression no)"),
    }
    // The loop below waits for keys and timers too: read the server's messages
    // in a task, so a frame is never cut short by another event.
    let mut incoming = Reader::<ServerMsg>::spawn(recv);
    let keystroke_interval = opts.keystroke_interval;

    // The terminal modes the remote program set: application cursor keys
    // (for Windows, where qsh encodes the keys itself), and what to turn
    // off at the end (see `RawMode`).
    let cursor_keys = std::sync::Arc::new(std::sync::Mutex::new(super::keys_vt::Modes::default()));
    let mut raw = match raw_wanted {
        true => Some(RawMode::enable(cursor_keys.clone())?),
        false => None,
    };

    let (tx, mut rx) = mpsc::channel::<ClientMsg>(32);
    // A terminal's output is reported as shown (see `ClientMsg::Shown`).
    let report_shown = pty.is_some();
    if report_shown {
        let _ = tx.send(ClientMsg::Shown(0)).await;
    }
    if compress {
        let _ = tx.send(ClientMsg::Compress).await;
    }
    // Where messages go; replaced after a reconnect. Messages sent while there
    // is no working stream are dropped (typing during an outage is lost).
    let (sink_tx, mut sink_rx) = mpsc::channel::<SendHalf>(1);
    sink_tx.send(send).await.ok();
    // Only a person typing into a terminal needs timing protection.
    let mut obfuscator = keystroke_interval.filter(|_| raw.is_some()).map(Obfuscator::new);
    let writer = {
        tokio::spawn(async move {
            let mut sink: Option<SendHalf> = None;
            loop {
                let deadline = obfuscator.as_ref().and_then(Obfuscator::deadline);
                let tick = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d.into()).await,
                        None => std::future::pending().await,
                    }
                };
                let out: Vec<ClientMsg> = tokio::select! {
                    // A new stream first, so messages queued after a reconnect go to it.
                    biased;
                    new = sink_rx.recv() => match new {
                        Some(s) => {
                            sink = Some(s);
                            continue;
                        }
                        None => break,
                    },
                    msg = rx.recv() => match (msg, obfuscator.as_mut()) {
                        (None, _) => break,
                        (Some(ClientMsg::Stdin(data)), Some(o)) => o.input(std::time::Instant::now(), &data),
                        (Some(msg), _) => vec![msg],
                    },
                    () = tick => obfuscator.as_mut().and_then(|o| o.tick(std::time::Instant::now())).into_iter().collect(),
                };
                for msg in out {
                    if let Some(s) = sink.as_mut() {
                        if write_msg(s, &msg).await.is_err() {
                            sink = None;
                        }
                    }
                }
            }
        })
    };

    // Escapes only apply when a person types into a terminal (as in ssh).
    let mut escapes = opts.escape_char.filter(|_| raw.is_some()).map(|c| Escapes { commandline: opts.escape_commandline, ..Escapes::new(c) });
    // Echo prediction, likewise; it sees what is typed and what comes back.
    // Only when the output goes to the terminal too (not `| tee log`).
    let mut predictor = (cfg!(feature = "predict") && raw.is_some() && std::io::stdout().is_terminal() && opts.predict != Mode::Never).then(|| {
        let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        Predictor::new(opts.predict, rows, cols)
    });
    // Not bounded: a keystroke dropped here (the main loop stuck on a slow
    // terminal) could be the Enter before a password prompt, and the
    // predictor would then draw the password. Only typed input goes here.
    let (typed_tx, mut typed_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let typed_tx = predictor.is_some().then_some(typed_tx);
    let disconnect = std::sync::Arc::new(tokio::sync::Notify::new());
    let info_req = std::sync::Arc::new(tokio::sync::Notify::new());
    // qsh's own messages (the `~?` help) are written by the main loop, after
    // predictions are taken off the screen.
    let (notice_tx, mut notice_rx) = mpsc::unbounded_channel::<String>();
    let stdin_tx = tx.clone();
    // When the server was last heard from by a ping; and whether qsh is
    // stopped (`~^Z`), which is no silence of the server's.
    let answered: Heard = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
    let suspended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reconnecting = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if opts.stdin_null {
        let _ = stdin_tx.send(ClientMsg::StdinEof).await;
    } else {
        let disconnect = disconnect.clone();
        let info_req = info_req.clone();
        let reconnecting = reconnecting.clone();
        let forwarder = opts.forwarder.clone();
        #[cfg(unix)]
        let (answered, suspended) = (answered.clone(), suspended.clone());
        let mut input = Input::new(raw.as_mut(), cursor_keys.clone());
        tokio::spawn(async move {
            loop {
                match input.next().await {
                    None => {
                        if reconnecting.load(std::sync::atomic::Ordering::SeqCst) {
                            disconnect.notify_one();
                        } else {
                            let _ = stdin_tx.send(ClientMsg::StdinEof).await;
                        }
                        break;
                    }
                    Some(chunk) => {
                        // While reconnecting in raw mode, Ctrl+C (0x03) and Ctrl+D (0x04)
                        // arrive as bytes instead of signals: let them cancel immediately
                        // without blocking on `stdin_tx`.
                        if reconnecting.load(std::sync::atomic::Ordering::SeqCst) {
                            if is_reconnect_cancel(&chunk) {
                                disconnect.notify_one();
                                break;
                            }
                            if let Some(e) = escapes.as_mut() {
                                let (_, actions) = e.process(&chunk);
                                if actions.iter().any(|a| matches!(a, EscapeAction::Disconnect)) {
                                    disconnect.notify_one();
                                    break;
                                }
                            }
                            continue;
                        }
                        let (data, actions) = match escapes.as_mut() {
                            Some(e) => e.process(&chunk),
                            None => (chunk, Vec::new()),
                        };
                        if !data.is_empty() {
                            if let Some(t) = &typed_tx {
                                let _ = t.send(data.clone());
                            }
                            if stdin_tx.send(ClientMsg::Stdin(data)).await.is_err() {
                                break;
                            }
                        }
                        let mut quit = false;
                        for action in actions {
                            match action {
                                EscapeAction::Disconnect => {
                                    disconnect.notify_one();
                                    quit = true;
                                }
                                EscapeAction::Help => {
                                    let _ = notice_tx.send(escapes.as_ref().map(Escapes::help).unwrap_or_default());
                                }
                                EscapeAction::Echo(text) => {
                                    let _ = notice_tx.send(text);
                                }
                                EscapeAction::Command(line) => {
                                    let (forwarder, notice_tx) = (forwarder.clone(), notice_tx.clone());
                                    tokio::spawn(async move {
                                        let reply = escape_command(&line, forwarder.as_deref()).await;
                                        let _ = notice_tx.send(reply);
                                    });
                                }
                                EscapeAction::ListForwards => {
                                    let list = forwarder.as_ref().map(|f| f.list()).unwrap_or_default();
                                    let text = if list.is_empty() { "No forwarded connections.".to_string() } else { list.join("\r\n") };
                                    let _ = notice_tx.send(format!("\r\n{text}\r\n"));
                                }
                                EscapeAction::Info => {
                                    info_req.notify_one();
                                }
                                EscapeAction::Suspend => {
                                    #[cfg(unix)]
                                    {
                                        use std::sync::atomic::Ordering;
                                        suspended.store(true, Ordering::SeqCst);
                                        suspend();
                                        *answered.lock().unwrap() = std::time::Instant::now();
                                        suspended.store(false, Ordering::SeqCst);
                                        // The window may have changed meanwhile (no SIGWINCH reached us).
                                        if let Ok((cols, rows)) = crossterm::terminal::size() {
                                            let _ = stdin_tx.send(ClientMsg::Resize { cols, rows }).await;
                                        }
                                    }
                                    #[cfg(not(unix))]
                                    let _ = notice_tx.send("\r\nqsh cannot be suspended here\r\n".into());
                                }
                                EscapeAction::Note(why) => {
                                    let _ = notice_tx.send(format!("\r\nqsh: {why}\r\n"));
                                }
                            }
                        }
                        if quit {
                            break;
                        }
                    }
                }
            }
        });
    }

    if pty.is_some() {
        tokio::spawn(window_changes(tx.clone()));
    }

    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    // Two size changes make full-screen programs redraw what was lost.
    async fn redraw(tx: &mpsc::Sender<ClientMsg>) {
        if let Ok((cols, rows)) = crossterm::terminal::size() {
            if rows > 1 {
                let _ = tx.send(ClientMsg::Resize { cols, rows: rows - 1 }).await;
            }
            let _ = tx.send(ClientMsg::Resize { cols, rows }).await;
        }
    }
    // Ends a persistent session for good (not kept for a reconnect), and
    // waits for the server's exit report so the hangup is not lost when the
    // connection closes right after it.
    async fn hang_up(tx: &mpsc::Sender<ClientMsg>, incoming: &mut Reader<ServerMsg>) {
        // The queue may be full behind input the server does not take.
        if !matches!(tokio::time::timeout(HANGUP_WAIT, tx.send(ClientMsg::Hangup)).await, Ok(Ok(()))) {
            return;
        }
        let _ = tokio::time::timeout(HANGUP_WAIT, async {
            loop {
                match incoming.next().await {
                    Ok(Some(ServerMsg::Exit { .. })) | Ok(None) => break,
                    Err(e) if !e.is::<crate::proto::Malformed>() => break,
                    _ => {}
                }
            }
        })
        .await;
    }
    type Heard = Arc<std::sync::Mutex<std::time::Instant>>;
    // Asks whether the server is there when the session has been quiet:
    // with a ping on a stream of its own, since the session's stream can be
    // held up by flow control (a slow terminal, a command that does not read
    // its input) while the connection is fine. In a task of its own, as the
    // main loop may be stuck writing to a slow terminal meanwhile.
    struct Pinger(tokio::task::JoinHandle<()>);
    impl Drop for Pinger {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    fn pinger(conn: Arc<Conn>, heard: Heard, answered: Heard, every: Duration) -> Pinger {
        Pinger(tokio::spawn(async move {
            let mut migrated = false;
            loop {
                tokio::time::sleep(every).await;
                let last = (*heard.lock().unwrap()).max(*answered.lock().unwrap());
                if last.elapsed() < every {
                    migrated = false;
                    continue;
                }
                let asked = async {
                    let (mut s, mut r) = conn.open_bi().await?;
                    write_msg(&mut s, &Request::Ping).await?;
                    expect_ok(&mut r).await?;
                    anyhow::Ok(())
                };
                if let Ok(Ok(())) = tokio::time::timeout(every, asked).await {
                    *answered.lock().unwrap() = std::time::Instant::now();
                    migrated = false;
                } else if !migrated && conn.migrate() {
                    migrated = true;
                    tracing::debug!("ping timed out; rebound QUIC socket for connection migration");
                }
            }
        }))
    }
    let session_started = std::time::Instant::now();
    let mut recorder = match &opts.record {
        Some(path) => {
            let (cols, rows) = pty.as_ref().map(|p| (p.cols, p.rows)).unwrap_or((80, 24));
            Some(CastRecorder::create(path, cols, rows)?)
        }
        None => None,
    };
    let mut unpacker = None;
    // When the connection was lost lately (see `MOST_RESTARTS`).
    let mut restarts = std::collections::VecDeque::new();
    let mut all_restarts = 0;
    let mut received: u64 = 0;
    // What that output took on the way, packed or not.
    let mut on_the_wire: u64 = 0;
    // Output shown on the current stream, and how much of it was reported.
    let (mut shown, mut reported) = (0u64, 0u64);
    let alive = opts.server_alive.or(token.is_some().then_some(DEFAULT_ALIVE));
    let (alive_interval, alive_max) = alive.unwrap_or(DEFAULT_ALIVE);
    let mut heartbeat = tokio::time::interval(alive_interval);
    let mut pings = alive.map(|_| pinger(conn.clone(), incoming.heard(), answered.clone(), alive_interval));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Writes to the terminal, with predictions erased first and redrawn after.
    async fn show<W: AsyncWriteExt + Unpin>(w: &mut W, predictor: &mut Option<Predictor>, data: &[u8]) -> std::io::Result<()> {
        match predictor {
            Some(p) => {
                let mut out = match crossterm::terminal::size() {
                    Ok((cols, rows)) => p.resize(rows, cols),
                    Err(_) => Vec::new(),
                };
                out.extend(p.output(data, std::time::Instant::now()));
                w.write_all(&out).await?;
            }
            None => w.write_all(data).await?,
        }
        w.flush().await
    }
    // qsh's own messages: predictions must not be in the way.
    async fn clear(predictor: &mut Option<Predictor>) {
        if let Some(p) = predictor {
            let mut out = tokio::io::stdout();
            let _ = out.write_all(&p.clear()).await;
            let _ = out.flush().await;
        }
    }
    if opts.left_behind.is_some() {
        let _ = stderr.write_all(b"[qsh: back in the session left running]\r\n").await;
        redraw(&tx).await;
    }
    // A session left on purpose stays on the server, and stays claimed.
    let mut left = false;
    let code = loop {
        let deadline = predictor.as_ref().and_then(Predictor::deadline);
        let lost = tokio::select! {
            Some(data) = typed_rx.recv() => {
                if let Some(p) = predictor.as_mut() {
                    let mut out = match crossterm::terminal::size() {
                        Ok((cols, rows)) => p.resize(rows, cols),
                        Err(_) => Vec::new(),
                    };
                    out.extend(p.typed(&data, std::time::Instant::now()));
                    if !out.is_empty() {
                        stdout.write_all(&out).await?;
                        stdout.flush().await?;
                    }
                }
                false
            }
            Some(text) = notice_rx.recv() => {
                clear(&mut predictor).await;
                stderr.write_all(text.as_bytes()).await?;
                stderr.flush().await?;
                false
            }
            () = async { tokio::time::sleep_until(deadline.expect("checked").into()).await }, if deadline.is_some() => {
                if let Some(p) = predictor.as_mut() {
                    stdout.write_all(&p.expire(std::time::Instant::now())).await?;
                    stdout.flush().await?;
                }
                false
            }
            msg = incoming.next() => match msg {
                // Unknown message type from a newer server: skip it.
                Err(e) if e.is::<crate::proto::Malformed>() => continue,
                Ok(Some(msg)) => {
                    let msg = match msg {
                        ServerMsg::StdoutPacked(d) => {
                            let data = unpacker.get_or_insert(crate::proto::Unpacker::new()?).unpack(&d)?;
                            tracing::trace!("output: {} bytes, packed to {}", data.len(), d.len());
                            on_the_wire += d.len() as u64;
                            ServerMsg::Stdout(data)
                        }
                        ServerMsg::Stdout(d) => {
                            tracing::trace!("output: {} bytes", d.len());
                            on_the_wire += d.len() as u64;
                            ServerMsg::Stdout(d)
                        }
                        other => other,
                    };
                    match msg {
                        ServerMsg::StdoutPacked(_) => unreachable!("unpacked above"),
                        ServerMsg::Stdout(d) => {
                            received += d.len() as u64;
                            if let Some(rec) = recorder.as_mut() {
                                rec.output(&d);
                            }
                            cursor_keys.lock().unwrap().feed(&d);
                            show(&mut stdout, &mut predictor, &d).await?;
                            shown += d.len() as u64;
                            // Not waiting: a later report covers this one.
                            if report_shown && shown - reported >= crate::proto::SHOWN_EVERY && tx.try_send(ClientMsg::Shown(shown)).is_ok() {
                                reported = shown;
                            }
                        }
                        ServerMsg::Stderr(d) => show(&mut stderr, &mut predictor, &d).await?,
                        ServerMsg::Exit { code, signal } => {
                            match (code, signal) {
                                (Some(c), _) => tracing::debug!("the remote command ended with exit code {c}"),
                                (None, Some(s)) => tracing::debug!("the remote command was killed by signal {s}"),
                                (None, None) => tracing::debug!("the remote command ended without an exit code"),
                            }
                            // Tells the server we have the end; until then it keeps the
                            // session for a resume, in case the exit got lost on the way.
                            if token.is_some() {
                                hang_up(&tx, &mut incoming).await;
                            }
                            break code.or(signal.map(|s| s.saturating_add(128))).unwrap_or(255);
                        }
                        ServerMsg::Pong(_) => {}
                    }
                    false
                }
                Ok(None) if token.is_some() => {
                    tracing::debug!("the session's stream ended");
                    true
                }
                Err(e) if token.is_some() => {
                    tracing::debug!("the session's stream failed: {e:#}");
                    true
                }
                Ok(None) => bail!("connection closed without exit status"),
                Err(e) => return Err(e),
            },
            code = &mut stop => {
                // A closed terminal is not a closed session if it can come back.
                if claim.is_some() && token.is_some() {
                    left = true;
                } else if token.is_some() {
                    hang_up(&tx, &mut incoming).await;
                }
                break code;
            }
            () = info_req.notified() => {
                clear(&mut predictor).await;
                let kx = if conn.post_quantum() { "X25519MLKEM768 (PQ)" } else { "X25519" };
                let fwds = opts.forwarder.as_ref().map(|f| f.list().len()).unwrap_or(0);
                let up = session_started.elapsed().as_secs();
                let ratio = if received > 0 && on_the_wire < received {
                    format!(" ({:.0}% of raw)", on_the_wire as f64 * 100.0 / received as f64)
                } else {
                    String::new()
                };
                let rec = opts.record.as_ref().map(|p| format!("\r\n  recording: {}", p.display())).unwrap_or_default();
                let info = format!(
                    "\r\n[qsh connection info]\r\n  remote:    {} ({})\r\n  key exch:  {}\r\n  uptime:    {}s · forwards: {}\r\n  traffic:   {} B received, {} B wire{}\
                     {}\r\n",
                    conn.remote_addr(),
                    conn.transport_name(),
                    kx,
                    up,
                    fwds,
                    received,
                    on_the_wire,
                    ratio,
                    rec
                );
                stderr.write_all(info.as_bytes()).await?;
                stderr.flush().await?;
                false
            }
            () = disconnect.notified() => {
                if token.is_some() {
                    hang_up(&tx, &mut incoming).await;
                }
                clear(&mut predictor).await;
                let _ = stderr.write_all(b"\r\nConnection closed.\r\n").await;
                break 255;
            }
            () = opts.quit.notified() => {
                if token.is_some() {
                    hang_up(&tx, &mut incoming).await;
                }
                clear(&mut predictor).await;
                break 255;
            }
            _ = heartbeat.tick(), if alive.is_some() => {
                // When a message last arrived (not when the loop got to it), or
                // a ping was answered.
                let heard = incoming.last_received().max(*answered.lock().unwrap());
                let silent = alive_max != 0 && !suspended.load(std::sync::atomic::Ordering::SeqCst) && heard.elapsed() >= alive_interval * alive_max;
                if silent {
                    tracing::debug!("nothing heard from the server for {} s", heard.elapsed().as_secs());
                }
                silent
            }
        };
        if !lost {
            continue;
        }
        clear(&mut predictor).await;
        // Without a way back (a session picked up without a terminal has a
        // token, but no reconnect): as ssh.
        let (Some(token), Some(reconnect)) = (token.as_ref(), opts.reconnect.as_ref()) else {
            let _ = stderr.write_all(b"\r\nTimeout, server not responding.\r\n").await;
            break 255;
        };
        // The connection is gone: reconnect and pick the session up where we were.
        if raw.is_some() {
            let _ = stderr.write_all(b"\r\x1b[2K[qsh: connection lost, reconnecting... Ctrl+C / Ctrl+D / ~. to cancel]").await;
        } else {
            let _ = stderr.write_all(b"\r\n[qsh: connection lost, reconnecting... press Ctrl+C, Ctrl+D or ~. to cancel]\r\n").await;
        }
        let _ = stderr.flush().await;
        reconnecting.store(true, std::sync::atomic::Ordering::SeqCst);
        let old = conn.clone();
        tokio::spawn(async move { old.close().await });
        let mut delay = Duration::from_secs(1);
        let mut waiting = Waiting::new();
        tracing::debug!("reconnecting, at {received} bytes of output");
        let resumed = loop {
            tokio::select! {
                () = disconnect.notified() => break None,
                () = opts.quit.notified() => break None,
                code = &mut stop => {
                    reconnecting.store(false, std::sync::atomic::Ordering::SeqCst);
                    return Ok(code);
                }
                res = resume(reconnect, token, received) => match res {
                    Ok(x) => break Some(x),
                    Err(ResumeError::Gone(e)) => {
                        reconnecting.store(false, std::sync::atomic::Ordering::SeqCst);
                        let _ = stderr.write_all(format!("[qsh: {e}]\r\n").as_bytes()).await;
                        drop(raw);
                        if let Some(claim) = claim.take() {
                            claim.forget();
                        }
                        return Ok(255);
                    }
                    Err(ResumeError::Retry(e)) => {
                        tracing::debug!("reconnect: {e:#}");
                        if waiting.since.elapsed() >= SESSION_GIVE_UP {
                            let reason: String = format!("{e:#}").lines().next().unwrap_or_default().chars().filter(|&c| !crate::proto::hidden(c)).collect();
                            let _ = stderr.write_all(format!("[qsh: giving up after {} s: {reason}]\r\n", SESSION_GIVE_UP.as_secs()).as_bytes()).await;
                            break None;
                        }
                        if let Some(text) = waiting.note(&e, delay) {
                            let line = if raw.is_some() { format!("\r\x1b[2K{text}") } else { format!("{text}\r\n") };
                            let _ = stderr.write_all(line.as_bytes()).await;
                            let _ = stderr.flush().await;
                        }
                        tokio::select! {
                            () = tokio::time::sleep(delay) => {}
                            () = disconnect.notified() => break None,
                            () = opts.quit.notified() => break None,
                            code = &mut stop => {
                                reconnecting.store(false, std::sync::atomic::Ordering::SeqCst);
                                return Ok(code);
                            }
                        }
                        delay = (delay * 2).min(MAX_RETRY_DELAY);
                    }
                }
            }
        };
        reconnecting.store(false, std::sync::atomic::Ordering::SeqCst);
        let Some((new_conn, new_send, new_recv)) = resumed else {
            let _ = stderr.write_all(b"\r\nConnection closed (the session is kept on the server for a while).\r\n").await;
            left = true;
            break 255;
        };
        tracing::debug!("back after {} ms over {}", waiting.since.elapsed().as_millis(), new_conn.transport_name());
        conn = new_conn;
        incoming = Reader::spawn(new_recv);
        if pings.take().is_some() {
            *answered.lock().unwrap() = std::time::Instant::now();
            pings = Some(pinger(conn.clone(), incoming.heard(), answered.clone(), alive_interval));
        }
        let _ = sink_tx.send(new_send).await;
        (shown, reported) = (0, 0);
        if report_shown {
            let _ = tx.send(ClientMsg::Shown(0)).await;
        }
        unpacker = None;
        restarts.push_back(std::time::Instant::now());
        restarts.retain(|at: &std::time::Instant| at.elapsed() < RESTART_SPAN);
        all_restarts += 1;
        if compress && (restarts.len() >= MOST_RESTARTS || all_restarts >= MOST_RESTARTS_EVER) {
            compress = false;
            let _ = stderr.write_all(b"[qsh: the connection keeps dropping: no more compression in this session]\r\n").await;
        }
        if compress {
            let _ = tx.send(ClientMsg::Compress).await;
        }
        if raw.is_some() {
            let _ = stderr.write_all(b"\r\x1b[2K").await;
            let _ = stderr.flush().await;
        } else {
            let _ = stderr.write_all(b"[qsh: reconnected]\r\n").await;
        }
        // Forwards added on the way were the old connection's.
        if let Some(f) = &opts.forwarder {
            let gone = f.reconnected(conn.clone());
            if !gone.is_empty() {
                let text = format!("[qsh: these forwards ended with the old connection (~C adds them again): {}]\r\n", gone.join(", "));
                let _ = stderr.write_all(text.as_bytes()).await;
            }
        }
        redraw(&tx).await;
    };
    if let Some(rec) = recorder.as_mut() {
        rec.flush();
    }
    tracing::debug!("session over: {received} bytes of terminal output or stdout, {on_the_wire} on the wire");
    if let (Some(claim), false) = (claim.take(), left) {
        claim.forget();
    }
    clear(&mut predictor).await;
    drop(pings);
    drop(tx);
    writer.abort();
    drop(raw);
    // The caller closes the connection: a master may still share it.
    drop(conn);
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_escape_and_cast_recorder() {
        let mut e = Escapes::new(b'~');
        let (out, actions) = e.process(b"~i");
        assert!(out.is_empty());
        assert_eq!(actions, vec![EscapeAction::Info]);

        let dir = tempfile::tempdir().unwrap();
        let cast = dir.path().join("demo.cast");
        let mut rec = CastRecorder::create(&cast, 100, 30).unwrap();
        rec.output(b"hello\r\n");
        rec.flush();
        let text = std::fs::read_to_string(&cast).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let head: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(head["version"], 2);
        assert_eq!(head["width"], 100);
        assert_eq!(head["height"], 30);
        let ev: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(ev[1], "o");
        assert_eq!(ev[2], "hello\r\n");
    }

    #[test]
    fn ctrl_c_and_ctrl_d_cancel_reconnect() {
        assert!(is_reconnect_cancel(b"\x03"));
        assert!(is_reconnect_cancel(b"\x04"));
        assert!(is_reconnect_cancel(b"abc\x03"));
        assert!(!is_reconnect_cancel(b"hello\r\n"));
    }

    #[test]
    fn a_slow_reconnect_is_told_about_once_per_reason() {
        let mut waiting = Waiting::new();
        let next = Duration::from_secs(4);
        assert_eq!(waiting.note(&anyhow::anyhow!("no answer"), next), None);
        waiting.since -= Waiting::SAY_AFTER;
        let told = waiting.note(&anyhow::anyhow!("no\x1b[2Jr answer\nand more"), next).unwrap();
        assert!(told.contains("no[2Jr answer; next try in 4 s"), "{told}");
        assert_eq!(waiting.note(&anyhow::anyhow!("no\x1b[2Jr answer"), next), None);
        assert!(waiting.note(&anyhow::anyhow!("refused"), next).is_some());
    }

    #[test]
    fn escapes_only_at_line_start() {
        let mut e = Escapes::new(b'~');
        let (out, a) = e.process(b"a~.b");
        assert_eq!(out, b"a~.b");
        assert!(a.is_empty());
        let (out, a) = e.process(b"\r~~x");
        assert_eq!(out, b"\r~x");
        assert!(a.is_empty());
        let (out, a) = e.process(b"\r~");
        assert_eq!(out, b"\r");
        assert!(a.is_empty(), "waits for the next byte");
        let (out, a) = e.process(b".");
        assert!(out.is_empty());
        assert_eq!(a, vec![EscapeAction::Disconnect]);
    }

    #[test]
    fn escape_at_session_start_and_unknown_sequences() {
        let mut e = Escapes::new(b'~');
        assert_eq!(e.process(b"~?").1, vec![EscapeAction::Help]);
        let mut e = Escapes::new(b'~');
        assert_eq!(e.process(b"~z").0, b"~z");
        let mut e = Escapes::new(b'%');
        assert_eq!(e.process(b"%.").1, vec![EscapeAction::Disconnect]);
        // Input after ~? in the same read is kept.
        let mut e = Escapes::new(b'~');
        let (out, a) = e.process(b"\r~?ls\r");
        assert_eq!(out, b"\rls\r");
        assert_eq!(a, vec![EscapeAction::Help]);
    }

    #[test]
    fn command_line_escape() {
        let mut e = Escapes::new(b'~');
        let (out, a) = e.process(b"~C-L 80x\x7f80:h:80\rls\r");
        assert_eq!(out, b"ls\r", "typing goes to the line, then to the session again");
        let commands: Vec<_> = a.iter().filter_map(|x| if let EscapeAction::Command(c) = x { Some(c.as_str()) } else { None }).collect();
        assert_eq!(commands, vec!["-L 8080:h:80"]);
        let (out, a) = e.process(b"~Cxyz\x03echo\r");
        assert_eq!(out, b"echo\r", "^C drops the line");
        assert!(!a.iter().any(|x| matches!(x, EscapeAction::Command(_))));
        assert_eq!(e.process(b"~#").1, vec![EscapeAction::ListForwards]);
        assert_eq!(e.process(b"\r~\x1a").1, vec![EscapeAction::Suspend]);
        // Still at a line start after a local escape, as in ssh.
        assert_eq!(e.process(b"~.").1, vec![EscapeAction::Disconnect]);
        // Arrow keys on the ~C line neither end it nor leak into the session.
        let mut e = Escapes::new(b'~');
        let (out, a) = e.process(b"~C-D 10\x1b[D80\r");
        assert!(out.is_empty(), "{out:?}");
        let commands: Vec<_> = a.iter().filter_map(|x| if let EscapeAction::Command(c) = x { Some(c.as_str()) } else { None }).collect();
        assert_eq!(commands, vec!["-D 1080"]);
        assert_eq!(e.process(b"\r~i").1, vec![EscapeAction::Info]);
    }

    #[test]
    fn cast_recorder_creates_private_valid_v2_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.cast");
        let mut rec = CastRecorder::create(&path, 120, 40).unwrap();
        rec.output(b"hello \"world\"\r\n");
        rec.flush();
        drop(rec);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "recordings must not be world-readable");
            // Existing permissive file is tightened to 0600, and symlinks are refused.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let _ = CastRecorder::create(&path, 80, 24).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            let link = dir.path().join("link.cast");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(CastRecorder::create(&link, 80, 24).is_err());
        }
        // Re-create clean recording for JSON assertions below.
        let mut rec = CastRecorder::create(&path, 120, 40).unwrap();
        rec.output(b"hello \"world\"\r\n");
        rec.flush();
        drop(rec);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        let header: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 120);
        assert_eq!(header["height"], 40);
        let frame: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(frame[1], "o");
        assert_eq!(frame[2], "hello \"world\"\r\n");
    }
}
