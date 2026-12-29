//! `qsh ui`: an interactive connection menu with live qshd status, saved
//! connections, a history and a speed test.
//!
//! Hosts come from the connections saved here (`~/.config/qsh/ui-hosts`),
//! `~/.config/qsh/config`, `~/.ssh/config` and known_hosts. Each is checked in
//! the background with a throwaway key (TLS handshake only, no login); results
//! are cached in `~/.config/qsh/ui-state.toml` for a few minutes, so opening the
//! menu again does not contact every server. Sessions run as a child `qsh`
//! (with `--full` by default, so hosts without qshd open with plain ssh).
//! Hosts can be put into groups (`~/.config/qsh/groups`), and a command can
//! run on every host shown (`qsh multi`).
//! Works with the keyboard and with a mouse or touch screen (e.g. Termux).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Circle, Line as CanvasLine, Points};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Sparkline, Wrap};
use ratatui::{DefaultTerminal, Frame};
use tokio::sync::mpsc;

mod copy;
mod forwards;
mod snippets;
mod text;

use super::groups::{self, Groups};
use super::saved::{self, Saved};
use super::ui_state::{ago, now, CachedProbe, Prefs, UiState};
use super::{speed, ConnectOptions, Target};
use crate::keys::{home_dir, Identity};
use crate::transport::{self, Conn, Mode as Transport};

const PROBE_TCP_TIMEOUT: Duration = Duration::from_secs(3);
const SPEED_SECONDS: Duration = Duration::from_secs(5);
/// Top of the speedometer scale (log scale from 0).
const GAUGE_MAX_MBPS: f64 = 1000.0;
const TRANSPORTS: [&str; 3] = ["auto", "quic", "tcp"];
const HTTPS_MODES: [&str; 3] = ["auto", "stream-one", "packet-up"];

#[derive(Clone, Debug, PartialEq)]
enum Probe {
    Pending,
    Quic { handshake: Duration, port: u16 },
    Tcp { handshake: Duration, port: u16 },
    /// No qshd: sessions go through ssh.
    NoQshd,
    Invalid(String),
    /// Not checked, and why (a direct check could reveal this machine's address).
    Unchecked(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum KeyState {
    Known,
    Unknown,
    Changed,
}

/// Where a host comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Source {
    /// Saved in this menu (`ui-hosts`): can be edited and deleted here.
    Saved,
    /// `~/.config/qsh/config` or `~/.ssh/config`.
    Config,
    /// Only in known_hosts (connected to before).
    KnownHost,
}

struct Host {
    alias: String,
    target: Option<Target>,
    probe: Probe,
    key: Option<KeyState>,
    source: Source,
    /// When `probe` was measured (Unix time), if it was.
    checked_at: Option<u64>,
}

impl Host {
    /// What a probe of this host contacts; a cached result for another endpoint is stale.
    fn endpoint(&self) -> Option<String> {
        let t = self.target.as_ref()?;
        let ports: Vec<String> = std::iter::once(t.port).chain(t.alt_ports.iter().copied()).map(|p| p.to_string()).collect();
        Some(format!("{}:{}", t.host, ports.join(",")))
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Phase {
    Connecting,
    Ping,
    Download,
    Upload,
    Done,
    Failed(String),
}

struct SpeedTest {
    alias: String,
    transport: &'static str,
    phase: Phase,
    ping: Option<Duration>,
    down: Option<f64>,
    up: Option<f64>,
    /// Current reading in Mbit/s (drives the needle).
    current: f64,
    /// Readings for the sparkline, in kbit/s.
    history: Vec<u64>,
    /// The test's task: stopped with it, so a closed test's readings do not
    /// end up in the next one.
    task: Option<tokio::task::AbortHandle>,
}

impl Drop for SpeedTest {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

enum Msg {
    Probed { alias: String, endpoint: String, probe: Probe, key: Option<KeyState> },
    Speed(SpeedEvent),
}

enum SpeedEvent {
    Phase(Phase),
    Ping(Duration),
    Reading(f64),
    Down(f64),
    Up(f64),
}

/// The new/edit connection form.
#[derive(Clone, Debug, PartialEq)]
struct Form {
    /// The saved name being edited (`None` for a new connection).
    original: Option<String>,
    name: String,
    host: String,
    user: String,
    port: String,
    key: String,
    /// More of ssh's options, as its flags (`-L 8080:localhost:80 -A`).
    options: String,
    /// Space-separated group names (a menu setting, kept in `groups`).
    groups: String,
    transport: usize,
    fallback: bool,
    record: bool,
    https_path: String,
    https_mode: usize,
    focus: usize,
    error: Option<String>,
    /// A host from the user's own config files: only the menu's settings
    /// (groups, transport, ssh fallback, record) can change here, never the config itself.
    locked: bool,
}

const FORM_FIELDS: [&str; 12] = [
    "name",
    "host",
    "user",
    "port",
    "key file",
    "ssh opts",
    "groups",
    "transport",
    "fallback",
    "record",
    "https",
    "h-mode",
];
/// Form fields that are text.
const TEXT_FIELDS: usize = 7;
const PORT_FIELD: usize = 3;
const OPTIONS_FIELD: usize = 5;
/// The first field of a locked form (the menu's own settings).
const FIRST_MENU_FIELD: usize = 6;
const TRANSPORT_FIELD: usize = 7;
const FALLBACK_FIELD: usize = 8;
const RECORD_FIELD: usize = 9;
const HTTPS_PATH_FIELD: usize = 10;
const HTTPS_MODE_FIELD: usize = 11;

impl Form {
    fn new() -> Form {
        Form {
            original: None,
            name: String::new(),
            host: String::new(),
            user: String::new(),
            port: String::new(),
            key: String::new(),
            options: String::new(),
            groups: String::new(),
            transport: 0,
            fallback: true,
            record: false,
            https_path: String::new(),
            https_mode: 0,
            focus: 0,
            error: None,
            locked: false,
        }
    }

    fn with_prefs(mut self, p: &Prefs) -> Form {
        self.transport = TRANSPORTS.iter().position(|t| *t == p.transport).unwrap_or(0);
        self.fallback = p.ssh_fallback;
        self.record = p.record;
        self
    }

    /// A form for `user@host[:port]` or `https://[user@]host[:port]/path`
    /// (from the history or quick connect).
    fn from_dest(dest: &str) -> Form {
        let (rest, https_path) = match dest.get(..8).filter(|p| p.eq_ignore_ascii_case("https://")) {
            Some(_) => {
                let after = &dest[8..];
                match after.find('/') {
                    Some(i) => (&after[..i], after[i..].to_string()),
                    None => (after, String::new()),
                }
            }
            None => (dest, String::new()),
        };
        let (user, rest) = match rest.rsplit_once('@') {
            Some((u, r)) => (u.to_string(), r),
            None => (String::new(), rest),
        };
        let (host, port) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((h, p)) => (h.to_string(), p.trim_start_matches(':').to_string()),
            None => match rest.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h.to_string(), p.to_string()),
                _ => (rest.to_string(), String::new()),
            },
        };
        let name = host.split('.').next().unwrap_or_default().replace(':', "-");
        Form { name, host, user, port, https_path, ..Form::new() }
    }

    /// A form for editing a host from any source.
    fn from_host(h: &Host, prefs: &Prefs, groups: &Groups) -> Form {
        let mut f = Form::new().with_prefs(prefs);
        f.original = (h.source != Source::KnownHost).then(|| h.alias.clone());
        f.locked = h.source == Source::Config;
        if f.locked {
            f.focus = FIRST_MENU_FIELD;
        }
        f.groups = groups::of(groups, &h.alias).join(" ");
        f.name = h.alias.clone();
        // A saved connection: exactly what was saved, not what the configs
        // make of it (a resolved port, user or `Host *` key would otherwise
        // be written back into it).
        let saved = (h.source == Source::Saved)
            .then(|| home_dir().ok().and_then(|home| saved::load(&home).ok()))
            .flatten()
            .and_then(|all| all.into_iter().find(|s| s.name == h.alias));
        if let Some(s) = saved {
            f.host = s.host;
            f.user = s.user.unwrap_or_default();
            f.port = s.port.map(|p| p.to_string()).unwrap_or_default();
            f.key = s.identity.unwrap_or_default();
            let mut rest = Vec::new();
            for opt in &s.options {
                let (k, v) = opt.split_once(char::is_whitespace).unwrap_or((opt, ""));
                let v = v.trim();
                if k.eq_ignore_ascii_case("httpspath") {
                    f.https_path = v.to_string();
                } else if k.eq_ignore_ascii_case("httpsmode") {
                    f.https_mode = HTTPS_MODES.iter().position(|m| m.eq_ignore_ascii_case(v)).unwrap_or(0);
                } else {
                    rest.push(opt.clone());
                }
            }
            f.options = saved::flags_from_options(&rest);
        } else if let Some(t) = &h.target {
            f.host = t.host.clone();
            f.user = t.user.clone();
            if t.cli_port.is_some() || t.port != crate::DEFAULT_PORT {
                f.port = t.port.to_string();
            }
            f.key = t.identity_files.first().map(|p| p.display().to_string()).unwrap_or_default();
            if let Some(p) = &t.https_path {
                f.https_path = p.clone();
            }
            // Shown only: they come from the config file (maybe from `Host *`).
            if f.locked {
                f.options = forward_flags(t);
            }
        }
        f
    }

    fn text_mut(&mut self) -> Option<&mut String> {
        if self.locked && !(FIRST_MENU_FIELD..HTTPS_PATH_FIELD).contains(&self.focus) {
            return None;
        }
        match self.focus {
            6 => Some(&mut self.groups),
            5 => Some(&mut self.options),
            0 => Some(&mut self.name),
            1 => Some(&mut self.host),
            2 => Some(&mut self.user),
            3 => Some(&mut self.port),
            4 => Some(&mut self.key),
            HTTPS_PATH_FIELD => Some(&mut self.https_path),
            _ => None,
        }
    }

    /// The group names, or what is wrong with them.
    fn group_list(&self) -> Result<Vec<String>, String> {
        let list: Vec<String> = self.groups.split([' ', ',']).filter(|g| !g.is_empty()).map(str::to_string).collect();
        match list.iter().find(|g| !groups::valid_name(g)) {
            Some(bad) => Err(format!("groups: {bad:?} is not a name (letters, digits, - _ .)")),
            None => Ok(list),
        }
    }

    /// The saved connection and preferences, or what is wrong with the input.
    fn result(&self) -> Result<(Saved, Prefs), String> {
        self.group_list()?;
        let opt = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_string());
        let port = match opt(&self.port) {
            None => None,
            Some(p) => Some(p.parse::<u16>().ok().filter(|&p| p > 0).ok_or("port: a number from 1 to 65535")?),
        };
        let mut options = saved::options_from_flags(&self.options).map_err(|e| format!("ssh opts: {e:#}"))?;
        if let Some(hp) = opt(&self.https_path) {
            crate::transport::https::check_path(&hp).map_err(|e| format!("https: {e}"))?;
            options.push(format!("HTTPSPath {hp}"));
            if self.https_mode != 0 {
                options.push(format!("HTTPSMode {}", HTTPS_MODES[self.https_mode]));
            }
        } else if self.https_mode != 0 {
            options.push(format!("HTTPSMode {}", HTTPS_MODES[self.https_mode]));
        }
        let saved = Saved { name: self.name.trim().to_string(), host: self.host.trim().to_string(), user: opt(&self.user), port, identity: opt(&self.key), options };
        saved.validate().map_err(|e| e.to_string())?;
        Ok((saved, Prefs { transport: TRANSPORTS[self.transport].to_string(), ssh_fallback: self.fallback, record: self.record }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum View {
    Hosts,
    History,
}

enum InputMode {
    Normal,
    Filter,
    PairCode(String),
    /// One-off connection: `user@host[:port]`.
    Quick(String),
    Form(Box<Form>),
    ConfirmDelete(String),
    ConfirmInstall(String),
    ConfirmForget(String),
    /// A command for every host shown.
    RunAll(String),
    /// Visual local file picker for `u` (switches to `Copy` on `:` or `m`).
    CopyPicker(Box<copy::Picker>),
    /// Quick `qsh cp` for the selected host: `local [remote]` or `:remote local`.
    Copy(String),
    Forwards(Box<forwards::Panel>),
    Snippets(Box<snippets::Panel>),
    /// The list of keys (`?`).
    Help,
}

/// What the event loop must do after an input event.
#[derive(Debug, PartialEq)]
enum Action {
    None,
    Quit,
    /// Connect to an alias or `user@host[:port]`.
    Connect(String),
    /// The same with more flags (forwards from the panel).
    ConnectWith(String, Vec<String>),
    /// Store a saved connection's forwards, then maybe connect with these flags.
    SaveForwards { alias: String, lines: Vec<String>, then: Option<Vec<String>> },
    Speed(usize),
    Pair(usize, String),
    Refresh,
    Save(Box<Form>),
    Delete(String),
    /// Install qshd on a host via plain SSH.
    InstallQshd(String),
    /// Forget a host's saved key from known_hosts.
    ForgetKey(String),
    /// Run a command on these hosts (`qsh multi`).
    RunAll(String, Vec<String>),
    /// Copy a file to or from a host (`qsh cp <src> <dst>`).
    Copy(String, String),
    /// Save updated snippets list to disk.
    SaveSnippets(Vec<super::snippets::Snippet>, Option<(String, Vec<String>)>),
}

struct App {
    hosts: Vec<Host>,
    state: UiState,
    groups: Groups,
    view: View,
    /// Position in the visible list.
    selected: usize,
    filter: String,
    mode: InputMode,
    /// The cursor in the line being edited (see [`text`]).
    back: usize,
    speed: Option<SpeedTest>,
    status: String,
    list_state: ListState,
    /// Where the list was drawn, for mouse clicks.
    list_area: Rect,
    /// Current time for "5 min ago" labels.
    now: u64,
}

impl App {
    fn new(hosts: Vec<Host>, state: UiState, groups: Groups) -> App {
        let status = if hosts.is_empty() {
            "No hosts yet: press n to add one, or c to connect once".to_string()
        } else {
            String::new()
        };
        App {
            hosts,
            state,
            groups,
            view: View::Hosts,
            selected: 0,
            filter: String::new(),
            back: 0,
            mode: InputMode::Normal,
            speed: None,
            status,
            list_state: ListState::default(),
            list_area: Rect::default(),
            now: now(),
        }
    }

    fn matches(&self, text: &str) -> bool {
        self.filter.is_empty() || text.to_lowercase().contains(&self.filter.to_lowercase())
    }

    /// Visible rows: indices into `hosts` (recently used first) or into the history.
    fn visible(&self) -> Vec<usize> {
        match self.view {
            View::Hosts => {
                let mut rows: Vec<usize> = (0..self.hosts.len())
                    .filter(|&i| {
                        let h = &self.hosts[i];
                        // `#web`: exactly the hosts of group web, as the tags show.
                        if let Some(group) = self.filter.strip_prefix('#') {
                            return groups::of(&self.groups, &h.alias).iter().any(|g| g.eq_ignore_ascii_case(group));
                        }
                        self.matches(&h.alias)
                            || h.target.as_ref().is_some_and(|t| self.matches(&t.host))
                            || groups::of(&self.groups, &h.alias).iter().any(|g| self.matches(g))
                    })
                    .collect();
                // Stable: hosts never used keep their config order.
                rows.sort_by_key(|&i| std::cmp::Reverse(self.state.last_used(&self.hosts[i].alias).unwrap_or(0)));
                rows
            }
            View::History => (0..self.state.history.len()).filter(|&i| self.matches(&self.state.history[i].dest)).collect(),
        }
    }

    fn current(&self) -> Option<usize> {
        self.visible().get(self.selected).copied()
    }

    /// The host under the cursor (hosts view only).
    fn current_host(&self) -> Option<usize> {
        if self.view == View::Hosts { self.current() } else { None }
    }

    /// What Enter connects to.
    fn current_dest(&self) -> Option<String> {
        let i = self.current()?;
        Some(match self.view {
            View::Hosts => self.hosts[i].alias.clone(),
            View::History => self.state.history[i].dest.clone(),
        })
    }

    fn move_selection(&mut self, delta: isize) {
        let n = self.visible().len();
        if n > 0 {
            self.selected = (self.selected as isize + delta).clamp(0, n as isize - 1) as usize;
        }
    }

    /// Applies a message; returns true if the persistent state changed.
    fn apply(&mut self, msg: Msg) -> bool {
        match msg {
            Msg::Probed { alias, endpoint, probe, key } => {
                let Some(h) = self.hosts.iter_mut().find(|h| h.alias == alias && h.endpoint().as_deref() == Some(&endpoint)) else {
                    return false;
                };
                h.probe = probe;
                h.key = key;
                h.checked_at = Some(now());
                match to_cache(&h.probe, h.key, endpoint) {
                    Some(c) => {
                        self.state.probes.insert(alias, c);
                        true
                    }
                    None => false,
                }
            }
            Msg::Speed(ev) => {
                let Some(s) = self.speed.as_mut() else { return false };
                match ev {
                    SpeedEvent::Phase(p) => {
                        if matches!(p, Phase::Download | Phase::Upload) {
                            s.history.clear();
                        }
                        if p == Phase::Done {
                            s.current = s.down.unwrap_or(0.0);
                        }
                        s.phase = p;
                    }
                    SpeedEvent::Ping(d) => s.ping = Some(d),
                    SpeedEvent::Reading(v) => {
                        s.current = v;
                        s.history.push((v * 1000.0) as u64);
                        if s.history.len() > 200 {
                            s.history.remove(0);
                        }
                    }
                    SpeedEvent::Down(v) => s.down = Some(v),
                    SpeedEvent::Up(v) => s.up = Some(v),
                }
                false
            }
        }
    }

    fn on_event(&mut self, ev: Event) -> Action {
        match ev {
            Event::Key(k) if k.kind != KeyEventKind::Release => self.on_key(k),
            Event::Mouse(m) if matches!(self.mode, InputMode::Normal) => {
                let area = self.list_area;
                let inside = m.column >= area.x
                    && m.column < area.x + area.width
                    && m.row > area.y
                    && m.row < area.y + area.height.saturating_sub(1);
                match m.kind {
                    MouseEventKind::ScrollDown => self.move_selection(1),
                    MouseEventKind::ScrollUp => self.move_selection(-1),
                    MouseEventKind::Down(MouseButton::Left) if inside => {
                        let row = self.list_state.offset() + (m.row - area.y - 1) as usize;
                        if row < self.visible().len() {
                            // Tap to select, tap the selected row again to connect.
                            if row == self.selected {
                                return self.current_dest().map_or(Action::None, Action::Connect);
                            }
                            self.selected = row;
                        }
                    }
                    _ => {}
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    fn on_key(&mut self, k: KeyEvent) -> Action {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        match &mut self.mode {
            InputMode::Filter => {
                match k.code {
                    KeyCode::Esc => {
                        self.filter.clear();
                        self.mode = InputMode::Normal;
                    }
                    KeyCode::Enter => self.mode = InputMode::Normal,
                    key => {
                        text::edit(&mut self.filter, &mut self.back, key);
                    }
                }
                self.selected = 0;
                Action::None
            }
            InputMode::RunAll(cmd) => match k.code {
                KeyCode::Esc => {
                    self.mode = InputMode::Normal;
                    Action::None
                }
                KeyCode::Enter => {
                    let cmd = std::mem::take(cmd).trim().to_string();
                    self.mode = InputMode::Normal;
                    // Names that look like options cannot be passed on safely.
                    let dests: Vec<String> =
                        self.visible().iter().map(|&i| self.hosts[i].alias.clone()).filter(|a| !a.starts_with('-')).collect();
                    if cmd.is_empty() || dests.is_empty() { Action::None } else { Action::RunAll(cmd, dests) }
                }
                key => {
                    text::edit(cmd, &mut self.back, key);
                    Action::None
                }
            },
            InputMode::CopyPicker(picker) => match picker.on_key(k) {
                copy::Outcome::Stay => Action::None,
                copy::Outcome::Close => {
                    self.mode = InputMode::Normal;
                    Action::None
                }
                copy::Outcome::Upload(src, dst) => {
                    self.mode = InputMode::Normal;
                    Action::Copy(src, dst)
                }
                copy::Outcome::Manual(prefill) => {
                    self.mode = InputMode::Copy(prefill);
                    self.back = 0;
                    Action::None
                }
            },
            InputMode::Snippets(panel) => {
                let outcome = panel.on_key(k);
                if outcome == snippets::Outcome::Stay {
                    return Action::None;
                }
                let InputMode::Snippets(panel) = std::mem::replace(&mut self.mode, InputMode::Normal) else { unreachable!() };
                let run = match outcome {
                    snippets::Outcome::RunOne(cmd) => Some((cmd, vec![panel.alias.clone()])),
                    snippets::Outcome::RunAll(cmd) => {
                        let dests: Vec<String> = self.visible().iter().map(|&i| self.hosts[i].alias.clone()).filter(|a| !a.starts_with('-')).collect();
                        (!dests.is_empty()).then_some((cmd, dests))
                    }
                    _ => None,
                };
                if panel.changed {
                    return Action::SaveSnippets(panel.list, run);
                }
                match run {
                    Some((cmd, dests)) => Action::RunAll(cmd, dests),
                    None => Action::None,
                }
            }
            InputMode::Copy(line) => match k.code {
                KeyCode::Esc => {
                    self.mode = InputMode::Normal;
                    Action::None
                }
                KeyCode::Enter => {
                    let line = std::mem::take(line);
                    self.mode = InputMode::Normal;
                    let Some(i) = self.current_host() else { return Action::None };
                    let alias = self.hosts[i].alias.clone();
                    match parse_copy_input(&alias, &line) {
                        Some((src, dst)) => Action::Copy(src, dst),
                        None => {
                            self.status = "copy: enter `local [remote]` or `:remote local`".into();
                            Action::None
                        }
                    }
                }
                key => {
                    text::edit(line, &mut self.back, key);
                    Action::None
                }
            },
            InputMode::PairCode(code) | InputMode::Quick(code) => match k.code {
                KeyCode::Esc => {
                    self.mode = InputMode::Normal;
                    Action::None
                }
                KeyCode::Enter => {
                    let text = std::mem::take(code).trim().to_string();
                    let quick = matches!(self.mode, InputMode::Quick(_));
                    self.mode = InputMode::Normal;
                    match (quick, text.is_empty()) {
                        (_, true) => Action::None,
                        (true, false) => Action::Connect(text),
                        (false, false) => self.current_host().map_or(Action::None, |i| Action::Pair(i, text)),
                    }
                }
                key => {
                    text::edit(code, &mut self.back, key);
                    Action::None
                }
            },
            InputMode::Form(form) => {
                let last = if form.locked { RECORD_FIELD } else { FORM_FIELDS.len() - 1 };
                match k.code {
                    KeyCode::Esc => self.mode = InputMode::Normal,
                    KeyCode::Tab | KeyCode::Down => {
                        form.focus = (form.focus + 1).min(last);
                        self.back = 0;
                    }
                    // Locked forms only have the menu's own fields.
                    KeyCode::BackTab | KeyCode::Up => {
                        form.focus = form.focus.saturating_sub(1).max(if form.locked { FIRST_MENU_FIELD } else { 0 });
                        self.back = 0;
                    }
                    // A locked form saves only the menu fields; the rest comes from a config file.
                    KeyCode::Enter => match if form.locked { form.group_list().map(drop) } else { form.result().map(drop) } {
                        Ok(_) => {
                            let InputMode::Form(form) = std::mem::replace(&mut self.mode, InputMode::Normal) else { unreachable!() };
                            return Action::Save(form);
                        }
                        Err(e) => form.error = Some(e),
                    },
                    KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.focus == TRANSPORT_FIELD => {
                        let step = if k.code == KeyCode::Left { TRANSPORTS.len() - 1 } else { 1 };
                        form.transport = (form.transport + step) % TRANSPORTS.len();
                    }
                    KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.focus == FALLBACK_FIELD => form.fallback = !form.fallback,
                    KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.focus == RECORD_FIELD => form.record = !form.record,
                    KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if form.focus == HTTPS_MODE_FIELD && !form.locked => {
                        let step = if k.code == KeyCode::Left { HTTPS_MODES.len() - 1 } else { 1 };
                        form.https_mode = (form.https_mode + step) % HTTPS_MODES.len();
                    }
                    key => {
                        if let Some(t) = form.text_mut() {
                            let typed = matches!(key, KeyCode::Char(_));
                            if text::edit(t, &mut self.back, key) && typed {
                                form.error = None;
                            }
                        }
                    }
                }
                Action::None
            }
            InputMode::Forwards(panel) => {
                let outcome = panel.on_key(k);
                if outcome == forwards::Outcome::Stay {
                    return Action::None;
                }
                let InputMode::Forwards(panel) = std::mem::replace(&mut self.mode, InputMode::Normal) else { unreachable!() };
                let then = match outcome {
                    forwards::Outcome::Connect { tunnel } => {
                        let mut flags = panel.extra_flags();
                        if tunnel {
                            flags.push("-N".into());
                        }
                        Some(flags)
                    }
                    _ => None,
                };
                if panel.saved && panel.changed {
                    return match panel.config_lines() {
                        Ok(lines) => Action::SaveForwards { alias: panel.alias, lines, then },
                        Err(e) => {
                            self.status = format!("cannot save the forwards: {e:#}");
                            Action::None
                        }
                    };
                }
                then.map_or(Action::None, |flags| Action::ConnectWith(panel.alias, flags))
            }
            InputMode::Help => {
                self.mode = InputMode::Normal;
                Action::None
            }
            InputMode::ConfirmDelete(name) => {
                let name = name.clone();
                self.mode = InputMode::Normal;
                if matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y')) { Action::Delete(name) } else { Action::None }
            }
            InputMode::ConfirmInstall(name) => {
                let name = name.clone();
                self.mode = InputMode::Normal;
                if matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y')) { Action::InstallQshd(name) } else { Action::None }
            }
            InputMode::ConfirmForget(name) => {
                let name = name.clone();
                self.mode = InputMode::Normal;
                if matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y')) { Action::ForgetKey(name) } else { Action::None }
            }
            InputMode::Normal => self.on_normal_key(k),
        }
    }

    fn on_normal_key(&mut self, k: KeyEvent) -> Action {
        self.back = 0;
        match k.code {
            KeyCode::Char('q') => Action::Quit,
            KeyCode::Esc if self.speed.is_some() => {
                self.speed = None;
                Action::None
            }
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                Action::None
            }
            KeyCode::Esc => Action::Quit,
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                Action::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                Action::None
            }
            KeyCode::Home => {
                self.selected = 0;
                Action::None
            }
            KeyCode::End => {
                self.selected = self.visible().len().saturating_sub(1);
                Action::None
            }
            KeyCode::Tab | KeyCode::Char('h') => {
                self.view = if self.view == View::Hosts { View::History } else { View::Hosts };
                self.selected = 0;
                Action::None
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => self.current_dest().map_or(Action::None, Action::Connect),
            KeyCode::Char('c') => {
                self.mode = InputMode::Quick(String::new());
                Action::None
            }
            KeyCode::Char('n') => {
                self.mode = InputMode::Form(Box::new(Form::new()));
                Action::None
            }
            // Edit a host, or save a history entry as a connection.
            KeyCode::Char('e') | KeyCode::Char('a') => {
                let form = match (self.view, self.current()) {
                    (View::Hosts, Some(i)) => Form::from_host(&self.hosts[i], &self.state.prefs(&self.hosts[i].alias), &self.groups),
                    (View::History, Some(i)) => {
                        let dest = &self.state.history[i].dest;
                        match self.hosts.iter().find(|h| &h.alias == dest) {
                            Some(h) => Form::from_host(h, &self.state.prefs(dest), &self.groups),
                            None => {
                                let mut f = Form::from_dest(dest);
                                f.groups = groups::of(&self.groups, dest).join(" ");
                                f
                            }
                        }
                    }
                    (_, None) => return Action::None,
                };
                self.mode = InputMode::Form(Box::new(form));
                Action::None
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                match (self.view, self.current()) {
                    (View::Hosts, Some(i)) if self.hosts[i].source == Source::Saved => {
                        self.mode = InputMode::ConfirmDelete(self.hosts[i].alias.clone());
                    }
                    (View::Hosts, Some(i)) => {
                        self.status = format!("{} is not saved here (it comes from a config file or known_hosts)", self.hosts[i].alias);
                    }
                    (View::History, Some(i)) => {
                        self.state.history.remove(i);
                        self.selected = self.selected.min(self.visible().len().saturating_sub(1));
                    }
                    (_, None) => {}
                }
                Action::None
            }
            KeyCode::Char('s') => self.current_host().map_or(Action::None, Action::Speed),
            KeyCode::Char('f') => {
                if let Some(i) = self.current_host() {
                    let h = &self.hosts[i];
                    self.mode = InputMode::Forwards(Box::new(forwards::Panel::new(&h.alias, h.source == Source::Saved, h.target.as_ref())));
                }
                Action::None
            }
            KeyCode::Char('p') => {
                if self.current_host().is_some() {
                    self.mode = InputMode::PairCode(String::new());
                }
                Action::None
            }
            KeyCode::Char('/') => {
                self.mode = InputMode::Filter;
                Action::None
            }
            KeyCode::Char('r') => Action::Refresh,
            KeyCode::Char('?') => {
                self.mode = InputMode::Help;
                Action::None
            }
            KeyCode::Char('u') if self.view == View::Hosts && self.current_host().is_some() => {
                if let Some(i) = self.current_host() {
                    let alias = self.hosts[i].alias.clone();
                    let dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
                    self.mode = InputMode::CopyPicker(Box::new(copy::Picker::new(&alias, dir)));
                    self.back = 0;
                    self.status.clear();
                }
                Action::None
            }
            KeyCode::Char('S') if self.view == View::Hosts => {
                if let Some(i) = self.current_host() {
                    let alias = self.hosts[i].alias.clone();
                    let list = home_dir().map(|h| super::snippets::load(&h)).unwrap_or_else(|_| super::snippets::defaults());
                    let shown = self.visible().len();
                    self.mode = InputMode::Snippets(Box::new(snippets::Panel::new(&alias, shown, list)));
                }
                Action::None
            }
            KeyCode::Char('i') if self.view == View::Hosts => {
                if let Some(i) = self.current_host() {
                    self.mode = InputMode::ConfirmInstall(self.hosts[i].alias.clone());
                }
                Action::None
            }
            KeyCode::Char('F') if self.view == View::Hosts => {
                if let Some(i) = self.current_host() {
                    self.mode = InputMode::ConfirmForget(self.hosts[i].alias.clone());
                }
                Action::None
            }
            KeyCode::Char('x') if self.view == View::Hosts && !self.visible().is_empty() => {
                self.mode = InputMode::RunAll(String::new());
                Action::None
            }
            _ => Action::None,
        }
    }

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let [title, main, footer] = Layout::vertical([Constraint::Length(1), Constraint::Min(5), Constraint::Length(2)]).areas(area);
        let wide = area.width >= 90;
        let [list_area, detail_area] = Layout::default()
            .direction(if wide { Direction::Horizontal } else { Direction::Vertical })
            .constraints(if wide {
                [Constraint::Percentage(42), Constraint::Percentage(58)]
            } else {
                [Constraint::Percentage(40), Constraint::Percentage(60)]
            })
            .areas(main);

        self.draw_title(f, title);
        self.draw_list(f, list_area);
        match self.view {
            View::Hosts => self.draw_details(f, detail_area),
            View::History => self.draw_history_details(f, detail_area),
        }
        self.draw_footer(f, footer, wide);
        match &mut self.mode {
            InputMode::Form(form) => draw_form(f, area, form, self.back),
            InputMode::Forwards(panel) => panel.draw(f, area),
            InputMode::Snippets(panel) => panel.draw(f, area),
            InputMode::CopyPicker(picker) => picker.draw(f, area),
            InputMode::Help => draw_help(f, area),
            _ => {}
        }
    }

    fn draw_title(&self, f: &mut Frame, area: Rect) {
        let with_qshd = self.hosts.iter().filter(|h| matches!(h.probe, Probe::Quic { .. } | Probe::Tcp { .. })).count();
        let probing = self.hosts.iter().filter(|h| h.probe == Probe::Pending).count();
        let tab = |name: &str, on: bool| {
            if on { Span::styled(format!(" {name} "), Style::new().bold().black().on_white()) } else { Span::styled(format!(" {name} "), Style::new().fg(Color::Gray)) }
        };
        let mut spans = vec![
            " qsh ".bold().black().on_cyan(),
            Span::raw(" "),
            tab(&format!("hosts {}", self.hosts.len()), self.view == View::Hosts),
            Span::raw(" "),
            tab(&format!("history {}", self.state.history.len()), self.view == View::History),
            Span::styled(" (Tab)", Style::new().fg(Color::DarkGray)),
            Span::raw("  "),
            Span::styled(format!("{with_qshd} with qshd"), Style::new().fg(Color::Green)),
        ];
        if probing > 0 {
            spans.push(Span::styled(format!("  ·  checking {probing}…"), Style::new().fg(Color::Blue)));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn host_item(&self, h: &Host) -> ListItem<'static> {
        let (dot, color, label) = probe_badge(&h.probe);
        let mut spans = vec![Span::styled(format!("{dot} "), Style::new().fg(color)), Span::styled(h.alias.clone(), Style::new().bold())];
        if h.source == Source::Saved {
            spans.push(Span::styled(" ★", Style::new().fg(Color::Yellow)));
        }
        for g in groups::of(&self.groups, &h.alias) {
            spans.push(Span::styled(format!(" #{g}"), Style::new().fg(Color::Magenta)));
        }
        if let Some(t) = &h.target {
            if t.host != h.alias {
                spans.push(Span::styled(format!("  {}", t.host), Style::new().fg(Color::DarkGray)));
            }
        }
        spans.push(Span::styled(format!("  {label}"), Style::new().fg(color)));
        if let Some(tag) = active_session_tag(h) {
            spans.push(Span::styled(format!("  {tag}"), Style::new().fg(Color::Cyan).bold()));
        }
        if h.key == Some(KeyState::Changed) {
            spans.push(Span::styled("  KEY CHANGED", Style::new().fg(Color::Red).bold()));
        }
        ListItem::new(Line::from(spans))
    }

    fn draw_list(&mut self, f: &mut Frame, area: Rect) {
        let visible = self.visible();
        self.selected = self.selected.min(visible.len().saturating_sub(1));
        let items: Vec<ListItem> = match self.view {
            View::Hosts => visible.iter().map(|&i| self.host_item(&self.hosts[i])).collect(),
            View::History => visible
                .iter()
                .map(|&i| {
                    let e = &self.state.history[i];
                    let (mark, color) = if e.ok { ("✓", Color::Green) } else { ("✗", Color::Red) };
                    ListItem::new(Line::from(vec![
                        Span::styled(format!("{mark} "), Style::new().fg(color)),
                        Span::styled(e.dest.clone(), Style::new().bold()),
                        Span::styled(format!("  {}", ago(e.at, self.now)), Style::new().fg(Color::DarkGray)),
                    ]))
                })
                .collect(),
        };
        let name = if self.view == View::Hosts { "hosts" } else { "history" };
        let total = if self.view == View::Hosts { self.hosts.len() } else { self.state.history.len() };
        let title = match &self.mode {
            InputMode::Filter => format!(" {name} ({}/{total})  /{}", visible.len(), text::with_cursor(&self.filter, self.back)),
            _ if !self.filter.is_empty() => format!(" {name} ({}/{total})  /{} ", visible.len(), self.filter),
            _ => format!(" {name} "),
        };
        let list = List::new(items)
            .block(Block::bordered().border_type(BorderType::Rounded).title(title))
            .highlight_style(Style::new().bg(Color::Rgb(40, 60, 90)).add_modifier(Modifier::BOLD))
            .highlight_symbol("▶ ");
        self.list_state.select((!visible.is_empty()).then_some(self.selected));
        self.list_area = area;
        f.render_stateful_widget(list, area, &mut self.list_state);
    }

    fn draw_details(&self, f: &mut Frame, area: Rect) {
        let Some(i) = self.current() else {
            let lines = if !self.filter.is_empty() {
                vec![
                    Line::raw(""),
                    Line::styled(format!("  No hosts match \"{}\"", self.filter), Style::new().fg(Color::Yellow)),
                    Line::raw(""),
                    Line::from(vec![Span::raw("  "), keycap("Esc"), Span::styled(" clear filter", Style::new().fg(Color::Gray))]),
                ]
            } else {
                vec![
                    Line::raw(""),
                    Line::styled("  Get started:", Style::new().bold()),
                    Line::raw(""),
                    Line::from(vec![Span::raw("  "), keycap("n"), Span::styled(" add a saved connection", Style::new().fg(Color::Gray))]),
                    Line::from(vec![Span::raw("  "), keycap("c"), Span::styled(" quick connect to user@host[:port]", Style::new().fg(Color::Gray))]),
                    Line::from(vec![Span::raw("  "), keycap("?"), Span::styled(" show all shortcuts", Style::new().fg(Color::Gray))]),
                ]
            };
            f.render_widget(Paragraph::new(lines).block(Block::bordered().border_type(BorderType::Rounded).title(" details ")), area);
            return;
        };
        let h = &self.hosts[i];
        let block = Block::bordered().border_type(BorderType::Rounded).title(format!(" {} ", h.alias).bold());
        let inner = block.inner(area);
        f.render_widget(block, area);

        let mut lines = Vec::new();
        let field = |name: &str, value: Span<'static>| Line::from(vec![Span::styled(format!("{name:<10}"), Style::new().fg(Color::DarkGray)), value]);
        if let Some(t) = &h.target {
            lines.push(field("address", Span::styled(format!("{}@{}", t.user, t.host), Style::new().bold())));
        }
        let prefs = self.state.prefs(&h.alias);
        let (_, color, label) = probe_badge(&h.probe);
        let status = match &h.probe {
            Probe::Quic { port, .. } => format!("{label}  (UDP {port})"),
            Probe::Tcp { port, .. } => format!("{label}  (TCP {port}, UDP blocked?)"),
            Probe::NoQshd if prefs.ssh_fallback => "no qshd (will use plain ssh)".to_string(),
            Probe::NoQshd => "no qshd (ssh fallback off)".to_string(),
            Probe::Invalid(e) => e.clone(),
            Probe::Unchecked(why) => format!("not checked: {why}"),
            Probe::Pending => "checking…".to_string(),
        };
        let checked = h.checked_at.map(|t| format!("  · {}", ago(t, self.now))).unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled(format!("{:<10}", "status"), Style::new().fg(Color::DarkGray)),
            Span::styled(status, Style::new().fg(color)),
            Span::styled(checked, Style::new().fg(Color::DarkGray)),
        ]));
        if let Some(k) = h.key {
            let (text, color) = match k {
                KeyState::Known => ("✓ known, matches", Color::Green),
                KeyState::Unknown => ("? not seen yet (asked on connect)", Color::Yellow),
                KeyState::Changed => ("⚠ CHANGED — possible MitM, refusing", Color::Red),
            };
            lines.push(field("host key", Span::styled(text, Style::new().fg(color))));
            if k == KeyState::Changed {
                lines.push(field(
                    "hint",
                    Span::styled("server reinstalled? press F to reset saved key", Style::new().fg(Color::Yellow)),
                ));
            }
        }
        if let Some(t) = h.target.as_ref().filter(|t| t.https_path.is_some()) {
            let hp = t.https_path.as_deref().unwrap_or_default();
            lines.push(field("https", Span::styled(format!("{hp} ({})", t.https_mode.as_str()), Style::new().fg(Color::Cyan))));
        }
        if let Some(flags) = h.target.as_ref().map(forward_flags).filter(|f| !f.is_empty()) {
            lines.push(field("forwards", Span::styled(flags, Style::new().fg(Color::Cyan))));
        }
        let via = match (prefs.transport.as_str(), prefs.ssh_fallback, prefs.record) {
            (t, true, true) => format!("{t} · ssh if no qshd · recording on"),
            (t, false, true) => format!("{t} · qsh only · recording on"),
            (t, true, false) => format!("{t} · ssh if no qshd"),
            (t, false, false) => format!("{t} · qsh only"),
        };
        lines.push(field("connect", Span::raw(via)));
        let member = groups::of(&self.groups, &h.alias);
        if !member.is_empty() {
            lines.push(field("groups", Span::styled(member.join(", "), Style::new().fg(Color::Magenta))));
        }
        if let Some(t) = self.state.last_used(&h.alias) {
            lines.push(field("last used", Span::raw(ago(t, self.now))));
        }
        let source = match h.source {
            Source::Saved => "saved here (editable)",
            Source::Config => "config file (e edits menu settings)",
            Source::KnownHost => "known_hosts (e saves it here)",
        };
        lines.push(field("source", Span::styled(source, Style::new().fg(Color::DarkGray))));

        match self.speed.as_ref().filter(|s| s.alias == h.alias) {
            Some(s) => {
                let [info, gauge, stats, spark] = Layout::vertical([
                    Constraint::Length(lines.len() as u16),
                    Constraint::Min(6),
                    Constraint::Length(2),
                    Constraint::Length(3),
                ])
                .areas(inner);
                f.render_widget(Paragraph::new(lines), info);
                draw_speedometer(f, gauge, s);
                f.render_widget(Paragraph::new(speed_lines(s)), stats);
                let spark_widget = Sparkline::default().data(s.history.iter().copied()).style(Style::new().fg(Color::Cyan));
                f.render_widget(spark_widget, spark);
            }
            None => {
                lines.push(Line::raw(""));
                let mut actions = vec![
                    keycap("⏎"), Span::raw(" connect  "),
                    keycap("u"), Span::raw(" copy  "),
                    keycap("f"), Span::raw(" forwards  "),
                    keycap("s"), Span::raw(" speed  "),
                    keycap("p"), Span::raw(" pair  "),
                    keycap("e"), Span::raw(" edit"),
                ];
                if h.probe == Probe::NoQshd {
                    actions.push(Span::raw("  "));
                    actions.push(keycap("i"));
                    actions.push(Span::raw(" install qshd"));
                }
                if h.key == Some(KeyState::Changed) {
                    actions.push(Span::raw("  "));
                    actions.push(keycap("F"));
                    actions.push(Span::raw(" reset key"));
                }
                if h.source == Source::Saved {
                    actions.push(Span::raw("  "));
                    actions.push(keycap("d"));
                    actions.push(Span::raw(" delete"));
                }
                lines.push(Line::from(actions));
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
            }
        }
    }

    fn draw_history_details(&self, f: &mut Frame, area: Rect) {
        let block = Block::bordered().border_type(BorderType::Rounded);
        let Some(i) = self.current() else {
            f.render_widget(Paragraph::new("  no connections yet").block(block.title(" history ")), area);
            return;
        };
        let e = &self.state.history[i];
        let saved = self.hosts.iter().any(|h| h.alias == e.dest && h.source != Source::KnownHost);
        let mut actions = vec![keycap("⏎"), Span::raw(" connect again  ")];
        if !saved {
            actions.push(keycap("a"));
            actions.push(Span::raw(" save as host  "));
        }
        actions.push(keycap("d"));
        actions.push(Span::raw(" remove"));
        let lines = vec![
            Line::from(vec![Span::styled("result    ", Style::new().fg(Color::DarkGray)), if e.ok { "✓ connected".green() } else { "✗ failed".red() }]),
            Line::from(vec![Span::styled("when      ", Style::new().fg(Color::DarkGray)), Span::raw(ago(e.at, self.now))]),
            Line::raw(""),
            Line::from(actions),
        ];
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block.title(format!(" {} ", e.dest).bold())), area);
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect, wide: bool) {
        let hint: Line<'static> = match &self.mode {
            InputMode::Filter => Line::from(vec![
                mode_badge("FILTER", Color::Cyan),
                Span::raw(" type to filter (#group for a group)  "),
                keycap("⏎"), Span::styled(" apply  ", Style::new().fg(Color::DarkGray)),
                keycap("Esc"), Span::styled(" clear", Style::new().fg(Color::DarkGray)),
            ]),
            InputMode::PairCode(code) => Line::from(vec![
                mode_badge("PAIR", Color::Magenta),
                Span::raw(format!(" code from `qshd pair`: {}  ", text::with_cursor(code, self.back))),
                keycap("⏎"), Span::styled(" pair  ", Style::new().fg(Color::DarkGray)),
                keycap("Esc"), Span::styled(" cancel", Style::new().fg(Color::DarkGray)),
            ]),
            InputMode::Quick(dest) => Line::from(vec![
                mode_badge("QUICK", Color::Cyan),
                Span::raw(format!(" user@host[:port]: {}  ", text::with_cursor(dest, self.back))),
                keycap("⏎"), Span::styled(" connect  ", Style::new().fg(Color::DarkGray)),
                keycap("Esc"), Span::styled(" cancel", Style::new().fg(Color::DarkGray)),
            ]),
            InputMode::Form(_) => Line::from(vec![
                keycap("Tab"), Span::styled(" next  ", Style::new().fg(Color::DarkGray)),
                keycap("←→"), Span::styled(" move/change  ", Style::new().fg(Color::DarkGray)),
                keycap("⏎"), Span::styled(" save  ", Style::new().fg(Color::DarkGray)),
                keycap("Esc"), Span::styled(" cancel", Style::new().fg(Color::DarkGray)),
            ]),
            InputMode::Forwards(_) => Line::from(vec![
                mode_badge("FORWARDS", Color::Cyan),
                Span::styled(" configure port forwards for this host", Style::new().fg(Color::Gray)),
            ]),
            InputMode::Help => Line::styled("Press any key to close help", Style::new().fg(Color::Gray)),
            InputMode::ConfirmDelete(name) => Line::from(vec![
                mode_badge("DELETE", Color::Red),
                Span::raw(format!(" remove saved host \"{name}\"?  ")),
                keycap("y"), Span::styled(" yes  ", Style::new().fg(Color::Gray)),
                keycap("n"), Span::styled(" cancel", Style::new().fg(Color::Gray)),
            ]),
            InputMode::ConfirmInstall(name) => Line::from(vec![
                mode_badge("INSTALL", Color::Green),
                Span::raw(format!(" install qshd on \"{name}\" via SSH?  ")),
                keycap("y"), Span::styled(" yes  ", Style::new().fg(Color::Gray)),
                keycap("n"), Span::styled(" cancel", Style::new().fg(Color::Gray)),
            ]),
            InputMode::ConfirmForget(name) => Line::from(vec![
                mode_badge("FORGET KEY", Color::Yellow),
                Span::raw(format!(" remove saved host key for \"{name}\"?  ")),
                keycap("y"), Span::styled(" yes  ", Style::new().fg(Color::Gray)),
                keycap("n"), Span::styled(" cancel", Style::new().fg(Color::Gray)),
            ]),
            InputMode::CopyPicker(_) => Line::from(vec![
                mode_badge("UPLOAD", Color::Green),
                Span::styled(" pick a local file to upload, or press : to download / m for manual", Style::new().fg(Color::Gray)),
            ]),
            InputMode::Snippets(_) => Line::from(vec![
                mode_badge("SNIPPETS", Color::Yellow),
                Span::styled(" run saved commands on one host or all shown hosts", Style::new().fg(Color::Gray)),
            ]),
            InputMode::Copy(line) => Line::from(vec![
                mode_badge("COPY", Color::Green),
                Span::raw(format!(" local [remote] or :remote local: {}  ", text::with_cursor(line, self.back))),
                keycap("⏎"), Span::styled(" copy  ", Style::new().fg(Color::DarkGray)),
                keycap("Esc"), Span::styled(" cancel", Style::new().fg(Color::DarkGray)),
            ]),
            InputMode::RunAll(cmd) => {
                let n = self.visible().len();
                let which = if self.filter.is_empty() { format!("ALL {n} hosts") } else { format!("the {n} hosts shown") };
                Line::from(vec![
                    mode_badge("RUN ALL", Color::Yellow),
                    Span::raw(format!(" run on {which}: {}  ", text::with_cursor(cmd, self.back))),
                    keycap("⏎"), Span::styled(" run  ", Style::new().fg(Color::DarkGray)),
                    keycap("Esc"), Span::styled(" cancel", Style::new().fg(Color::DarkGray)),
                ])
            }
            InputMode::Normal if self.view == View::History => hint_line(&[
                ("⏎", "connect"),
                ("a", "save"),
                ("d", "remove"),
                ("/", "find"),
                ("Tab", "hosts"),
                ("?", "more keys"),
                ("q", "quit"),
            ]),
            InputMode::Normal if wide => hint_line(&[
                ("⏎", "connect"),
                ("n", "new"),
                ("c", "quick"),
                ("e", "edit"),
                ("f", "forwards"),
                ("/", "find"),
                ("x", "run all"),
                ("r", "refresh"),
                ("Tab", "history"),
                ("?", "more keys"),
                ("q", "quit"),
            ]),
            InputMode::Normal => hint_line(&[
                ("⏎", "connect"),
                ("n", "new"),
                ("c", "quick"),
                ("?", "more keys"),
                ("q", "quit"),
            ]),
        };
        let lines = vec![Line::styled(self.status.clone(), Style::new().fg(Color::Yellow)), hint];
        f.render_widget(Paragraph::new(lines), area);
    }
}

fn keycap(k: &'static str) -> Span<'static> {
    Span::styled(k, Style::new().fg(Color::Cyan).bold())
}

fn mode_badge(label: &'static str, bg: Color) -> Span<'static> {
    Span::styled(format!(" {label} "), Style::new().black().bg(bg).bold())
}

fn hint_line(items: &[(&'static str, &'static str)]) -> Line<'static> {
    let mut spans = Vec::with_capacity(items.len() * 3);
    for (i, (k, desc)) in items.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" · ", Style::new().fg(Color::DarkGray)));
        }
        spans.push(keycap(k));
        spans.push(Span::styled(format!(" {desc}"), Style::new().fg(Color::Gray)));
    }
    Line::from(spans)
}

/// Every key of the menu, grouped for quick scanning (`?`).
const HELP_SECTIONS: [(&str, &[(&str, &str)]); 3] = [
    (
        "Navigation",
        &[
            ("⏎ → l", "connect (or click selected row)"),
            ("↑↓ j k", "move selection"),
            ("Home End", "first / last item"),
            ("Tab h", "switch Hosts / History"),
            ("/", "filter hosts (#group for a group)"),
            ("Esc", "clear filter / close / quit"),
            ("q Ctrl-C", "quit"),
        ],
    ),
    (
        "Connections",
        &[
            ("n", "new saved connection"),
            ("c", "quick connect to user@host[:port]"),
            ("e", "edit host (History: a saves it)"),
            ("d", "delete saved host / history entry"),
            ("f", "port forwards"),
        ],
    ),
    (
        "Tools",
        &[
            ("s", "speed test"),
            ("u", "upload/download files (picker or qsh cp)"),
            ("S", "saved command snippets"),
            ("i", "install qshd on host via SSH"),
            ("F", "forget / reset host key"),
            ("p", "pair with a code from `qshd pair`"),
            ("x", "run a command on the hosts shown"),
            ("r", "check all hosts again"),
            ("?", "this help"),
        ],
    ),
];

/// The list of keys as a centered popup.
fn draw_help(f: &mut Frame, area: Rect) {
    let mut lines = Vec::new();
    for (idx, (section, entries)) in HELP_SECTIONS.iter().enumerate() {
        if idx > 0 {
            lines.push(Line::raw(""));
        }
        lines.push(Line::styled(format!(" {section}"), Style::new().fg(Color::Yellow).bold()));
        for (keys, what) in *entries {
            lines.push(Line::from(vec![Span::styled(format!(" {keys:>9}  "), Style::new().fg(Color::Cyan).bold()), Span::raw(*what)]));
        }
    }
    let width = area.width.min(58);
    let height = (lines.len() as u16 + 2).min(area.height);
    let popup = Rect { x: area.x + (area.width - width) / 2, y: area.y + (area.height - height) / 2, width, height };
    let block = Block::bordered().border_type(BorderType::Rounded).title(" keyboard shortcuts ".bold()).border_style(Style::new().fg(Color::Cyan));
    f.render_widget(Clear, popup);
    f.render_widget(Paragraph::new(lines).block(block), popup);
}

/// A host's forwards from the configs, as ssh's flags.
fn forward_flags(t: &Target) -> String {
    let specs = [('L', &t.local_forwards), ('R', &t.remote_forwards), ('D', &t.dynamic_forwards)];
    specs.iter().flat_map(|(c, list)| list.iter().map(move |s| format!("-{c} {s}"))).collect::<Vec<_>>().join(" ")
}

/// The new/edit form as a centered popup.
fn draw_form(f: &mut Frame, area: Rect, form: &Form, back: usize) {
    let width = area.width.min(64);
    let height = (FORM_FIELDS.len() as u16 + 5).min(area.height);
    let popup = Rect { x: area.x + (area.width - width) / 2, y: area.y + (area.height - height) / 2, width, height };
    let title = match (&form.original, form.locked) {
        (Some(name), true) => format!(" {name}: menu settings "),
        (Some(name), false) => format!(" edit {name} "),
        (None, _) => " new connection ".to_string(),
    };
    let block = Block::bordered().border_type(BorderType::Rounded).title(title.bold()).border_style(Style::new().fg(Color::Cyan));
    let values = [
        form.name.clone(),
        form.host.clone(),
        form.user.clone(),
        form.port.clone(),
        form.key.clone(),
        form.options.clone(),
        form.groups.clone(),
        format!("‹ {} ›", TRANSPORTS[form.transport]),
        if form.fallback { "[x] use plain ssh".into() } else { "[ ] fail".into() },
        if form.record { "[x] save .cast".into() } else { "[ ] off".into() },
        form.https_path.clone(),
        format!("‹ {} ›", HTTPS_MODES[form.https_mode]),
    ];
    let mut lines: Vec<Line> = FORM_FIELDS
        .iter()
        .zip(values)
        .enumerate()
        .map(|(i, (name, value))| {
            let focused = i == form.focus;
            let locked_field = form.locked && !(FIRST_MENU_FIELD..HTTPS_PATH_FIELD).contains(&i);
            let marker = if focused { "▸ " } else { "  " };
            let label = Span::styled(format!("{marker}{name:>8}  "), Style::new().fg(if focused { Color::Cyan } else { Color::DarkGray }));
            let style = match (focused, locked_field) {
                (_, true) => Style::new().fg(Color::DarkGray),
                (true, false) => Style::new().bold().bg(Color::Rgb(40, 60, 90)),
                (false, false) => Style::new(),
            };
            let placeholder = match i {
                0 => "e.g. prod",
                1 => "hostname or IP",
                2 => "default user",
                PORT_FIELD => if form.https_path.is_empty() { "4422 (default)" } else { "443 (HTTPS default)" },
                4 => "auto (~/.ssh/id_*)",
                OPTIONS_FIELD => "-L 8080:localhost:80 -D 1080 -A …",
                6 => "e.g. web prod",
                HTTPS_PATH_FIELD => "/qshdpath (optional, Cloudflare/Caddy)",
                _ => "",
            };
            if value.is_empty() && !focused && !placeholder.is_empty() {
                return Line::from(vec![label, Span::styled(placeholder, Style::new().fg(Color::DarkGray))]);
            }
            // Room inside the borders after the label and the cursor.
            let room = (width as usize).saturating_sub(2 + 12 + 1).max(2);
            let chars: Vec<char> = value.chars().collect();
            let is_text = i < TEXT_FIELDS || i == HTTPS_PATH_FIELD;
            let shown: String = match (chars.len() > room, focused) {
                // Typing: around the cursor.
                (_, true) if is_text => text::window(&value, back, room),
                (false, _) => value,
                (true, _) => chars[..room - 1].iter().copied().chain(std::iter::once('…')).collect(),
            };
            Line::from(vec![label, Span::styled(shown, style)])
        })
        .collect();
    lines.push(if form.locked {
        Line::styled("address, ssh opts, https: edit in your config file", Style::new().fg(Color::DarkGray))
    } else {
        Line::raw("")
    });
    lines.push(match &form.error {
        Some(e) => Line::styled(e.clone(), Style::new().fg(Color::Red)),
        None => hint_line(&[("Tab", "next"), ("←→", "move/change"), ("⏎", "save"), ("Esc", "cancel")]),
    });
    f.render_widget(Clear, popup);
    f.render_widget(Paragraph::new(lines).block(block), popup);
}

fn probe_badge(p: &Probe) -> (&'static str, Color, String) {
    match p {
        Probe::Pending => ("◌", Color::Blue, "checking…".to_string()),
        Probe::Quic { handshake, .. } => ("●", Color::Green, format!("quic {}", fmt_ms(*handshake))),
        Probe::Tcp { handshake, .. } => ("●", Color::Yellow, format!("tcp {}", fmt_ms(*handshake))),
        Probe::NoQshd => ("○", Color::DarkGray, "ssh".to_string()),
        Probe::Invalid(_) => ("✗", Color::Red, "invalid".to_string()),
        Probe::Unchecked(_) => ("·", Color::DarkGray, "not checked".to_string()),
    }
}

/// Parses `local [remote]` (upload) or `:remote [local]` (download) for `alias`.
fn parse_copy_input(alias: &str, input: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = input.split_whitespace().collect();
    match parts.as_slice() {
        [only] if only.starts_with(':') => {
            let remote = only.trim_start_matches(':');
            (!remote.is_empty()).then(|| (format!("{alias}:{remote}"), ".".to_string()))
        }
        [local] => Some(((*local).to_string(), format!("{alias}:"))),
        [src, dst] if src.starts_with(':') => {
            let remote = src.trim_start_matches(':');
            (!remote.is_empty()).then(|| (format!("{alias}:{remote}"), (*dst).to_string()))
        }
        [local, remote] => Some(((*local).to_string(), format!("{alias}:{remote}"))),
        _ => None,
    }
}

/// Live indicator when a host has an active ControlMaster socket or a detached
/// RestoreSession claim on disk.
fn active_session_tag(h: &Host) -> Option<&'static str> {
    let t = h.target.as_ref()?;
    #[cfg(unix)]
    if t.sharing.path.as_ref().is_some_and(|p| p.exists()) {
        return Some("⚡live");
    }
    if let Ok(home) = home_dir() {
        let key = t.connection_hash();
        let dir = crate::keys::qsh_dir(&home).join("sessions");
        if std::fs::read_dir(dir).ok().is_some_and(|entries| {
            entries.flatten().any(|e| {
                e.file_name().to_str().is_some_and(|n| n.strip_prefix(&key).is_some_and(|r| r.starts_with('.')))
            })
        }) {
            return Some("↻resume");
        }
    }
    None
}

fn fmt_ms(d: Duration) -> String {
    format!("{:.0} ms", d.as_secs_f64() * 1000.0)
}

fn fmt_mbps(v: f64) -> String {
    if v >= 1000.0 { format!("{:.2} Gbit/s", v / 1000.0) } else { format!("{v:.1} Mbit/s") }
}

fn speed_lines(s: &SpeedTest) -> Vec<Line<'static>> {
    let phase = match &s.phase {
        Phase::Connecting => "connecting…".to_string(),
        Phase::Ping => "measuring latency…".to_string(),
        Phase::Download => "download…".to_string(),
        Phase::Upload => "upload…".to_string(),
        Phase::Done => format!("done over {} · Esc to close · s to repeat", s.transport),
        Phase::Failed(e) => format!("failed: {e}"),
    };
    let opt = |v: Option<f64>| v.map(fmt_mbps).unwrap_or_else(|| "—".into());
    vec![
        Line::from(vec![
            Span::styled("ping ", Style::new().fg(Color::DarkGray)),
            Span::raw(s.ping.map(fmt_ms).unwrap_or_else(|| "—".into())).bold(),
            Span::styled("   ↓ ", Style::new().fg(Color::DarkGray)),
            Span::raw(opt(s.down)).bold().green(),
            Span::styled("   ↑ ", Style::new().fg(Color::DarkGray)),
            Span::raw(opt(s.up)).bold().magenta(),
        ]),
        Line::styled(phase, Style::new().fg(if matches!(s.phase, Phase::Failed(_)) { Color::Red } else { Color::DarkGray })),
    ]
}

/// Position on the log-scale dial, 0..=1.
fn dial_fraction(mbps: f64) -> f64 {
    ((1.0 + mbps.max(0.0)).ln() / (1.0 + GAUGE_MAX_MBPS).ln()).clamp(0.0, 1.0)
}

/// A half-circle speedometer with a needle on a log scale.
fn draw_speedometer(f: &mut Frame, area: Rect, s: &SpeedTest) {
    let angle = |frac: f64| std::f64::consts::PI * (1.0 - frac);
    let arc = |from: f64, to: f64| -> Vec<(f64, f64)> {
        (0..=120)
            .map(|i| from + (to - from) * i as f64 / 120.0)
            .flat_map(|frac| {
                let a = angle(frac);
                [(a.cos(), a.sin()), (0.95 * a.cos(), 0.95 * a.sin())]
            })
            .collect()
    };
    let (green, yellow, red) = (arc(0.0, 0.5), arc(0.5, 0.8), arc(0.8, 1.0));
    let value = s.current;
    let needle = angle(dial_fraction(value));
    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds([-1.35, 1.35])
        .y_bounds([-0.45, 1.2])
        .paint(move |ctx| {
            ctx.draw(&Points { coords: &green, color: Color::Green });
            ctx.draw(&Points { coords: &yellow, color: Color::Yellow });
            ctx.draw(&Points { coords: &red, color: Color::Red });
            for (v, label) in [(0.0, "0"), (1.0, "1"), (10.0, "10"), (100.0, "100"), (1000.0, "1G")] {
                let a = angle(dial_fraction(v));
                ctx.draw(&CanvasLine { x1: 0.85 * a.cos(), y1: 0.85 * a.sin(), x2: 0.95 * a.cos(), y2: 0.95 * a.sin(), color: Color::Gray });
                ctx.print(1.1 * a.cos() - 0.05, 1.08 * a.sin(), Span::styled(label, Style::new().fg(Color::DarkGray)));
            }
            ctx.layer();
            ctx.draw(&CanvasLine { x1: 0.0, y1: 0.0, x2: 0.8 * needle.cos(), y2: 0.8 * needle.sin(), color: Color::White });
            ctx.draw(&Circle { x: 0.0, y: 0.0, radius: 0.06, color: Color::White });
            let text = fmt_mbps(value);
            ctx.print(-(text.len() as f64) * 0.025, -0.3, Span::styled(text, Style::new().bold().fg(Color::Cyan)));
        });
    f.render_widget(canvas, area);
}

/// Hosts saved here, from the configs, then known_hosts entries not covered by them.
fn load_hosts() -> Vec<Host> {
    let home = home_dir().ok();
    let saved: Vec<String> = home.as_deref().and_then(|h| saved::load(h).ok()).unwrap_or_default().into_iter().map(|s| s.name).collect();
    let mut aliases: Vec<(String, Source)> = home
        .as_deref()
        .map(super::config::host_aliases)
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            let source = if saved.contains(&a) { Source::Saved } else { Source::Config };
            (a, source)
        })
        .collect();
    for id in super::known_host_ids() {
        // `[host]:port` → `host:port`, which the parser accepts as a destination.
        let dest = match id.strip_prefix('[').and_then(|r| r.split_once("]:")) {
            Some((h, p)) if !h.contains(':') => format!("{h}:{p}"),
            Some((h, p)) => format!("[{h}]:{p}"),
            None => id.clone(),
        };
        if !aliases.iter().any(|(a, _)| a == &dest) {
            aliases.push((dest, Source::KnownHost));
        }
    }
    aliases
        .into_iter()
        .map(|(alias, source)| {
            let (target, probe) = match Target::parse(&alias, None, true) {
                Ok(t) => (Some(t), Probe::Pending),
                Err(e) => (None, Probe::Invalid(format!("{e:#}"))),
            };
            Host { alias, target, probe, key: None, source, checked_at: None }
        })
        .collect()
}

fn to_cache(probe: &Probe, key: Option<KeyState>, endpoint: String) -> Option<CachedProbe> {
    let (kind, port, handshake) = match probe {
        Probe::Quic { handshake, port } => ("quic", *port, *handshake),
        Probe::Tcp { handshake, port } => ("tcp", *port, *handshake),
        Probe::NoQshd => ("ssh", 0, Duration::ZERO),
        Probe::Pending | Probe::Invalid(_) | Probe::Unchecked(_) => return None,
    };
    let key = key.map(|k| match k {
        KeyState::Known => "known",
        KeyState::Unknown => "unknown",
        KeyState::Changed => "changed",
    });
    Some(CachedProbe { endpoint, kind: kind.into(), port, handshake_ms: handshake.as_millis() as u64, key: key.map(String::from), at: now() })
}

fn from_cache(c: &CachedProbe) -> (Probe, Option<KeyState>) {
    let handshake = Duration::from_millis(c.handshake_ms);
    let probe = match c.kind.as_str() {
        "quic" => Probe::Quic { handshake, port: c.port },
        "tcp" => Probe::Tcp { handshake, port: c.port },
        _ => Probe::NoQshd,
    };
    let key = match c.key.as_deref() {
        Some("known") => Some(KeyState::Known),
        Some("unknown") => Some(KeyState::Unknown),
        Some("changed") => Some(KeyState::Changed),
        _ => None,
    };
    (probe, key)
}

fn key_state(host: &str, port: u16, key: crate::keys::PublicKey) -> KeyState {
    match super::known_host_key(host, port) {
        Ok(Some(k)) if k == key => KeyState::Known,
        Ok(Some(_)) => KeyState::Changed,
        _ => KeyState::Unknown,
    }
}

/// TLS handshake only (no login) with a throwaway key: is qshd there, how fast?
async fn probe(target: Target, id: Arc<Identity>) -> (Probe, Option<KeyState>) {
    if target.needs_proxy {
        // Reached through a proxy: connecting directly could reveal this machine's address.
        return (Probe::NoQshd, None);
    }
    if target.https_path.is_some() {
        return (Probe::Unchecked("reached through HTTPS"), None);
    }
    if target.proxy_command.is_some() {
        return (Probe::Unchecked("reached through ProxyCommand"), None);
    }
    if target.proxy_jump.is_some() {
        return (Probe::Unchecked("reached through a jump host"), None);
    }
    let Ok(tls) = crate::tls::client_config(&id) else { return (Probe::NoQshd, None) };
    let ports: Vec<u16> = std::iter::once(target.port).chain(target.alt_ports.iter().copied()).collect();
    let start = Instant::now();
    if let Ok(conn) = transport::connect_probe(&target.host, &ports, target.family, &target.bind, |_| tls.clone()).await {
        // What the menu shows is what connecting does.
        super::qshd_answered(&target);
        let handshake = start.elapsed();
        let port = conn.remote_addr().port();
        let key = key_state(&target.host, port, conn.peer_key());
        conn.close().await;
        return (Probe::Quic { handshake, port }, Some(key));
    }
    // UDP may be blocked: try the TLS-over-TCP fallback on the qsh port.
    let port = target.alt_ports.first().copied().unwrap_or(target.port);
    let start = Instant::now();
    match tokio::time::timeout(PROBE_TCP_TIMEOUT, transport::connect(&target.host, port, Transport::Tcp, target.family, &target.bind, tls)).await {
        Ok(Ok(conn)) => {
            super::qshd_answered(&target);
            let handshake = start.elapsed();
            let key = key_state(&target.host, port, conn.peer_key());
            conn.close().await;
            (Probe::Tcp { handshake, port }, Some(key))
        }
        _ => (Probe::NoQshd, None),
    }
}

/// Checks hosts in the background. A recent cached result is used instead,
/// unless `force` (refresh); `only` limits it to one host.
fn start_probes(app: &mut App, only: Option<&str>, force: bool, tx: &mpsc::UnboundedSender<Msg>, id: &Arc<Identity>) {
    let t = now();
    for h in app.hosts.iter_mut() {
        if only.is_some_and(|o| o != h.alias) {
            continue;
        }
        let (Some(target), Some(endpoint)) = (h.target.clone(), h.endpoint()) else { continue };
        // Hosts only known from known_hosts may have been reached through a
        // jump host or proxy that nothing here tells about: only on request.
        if h.source == Source::KnownHost && !force {
            if h.probe == Probe::Pending {
                h.probe = Probe::Unchecked("from known_hosts only; r checks it directly");
            }
            continue;
        }
        if !force {
            if let Some(c) = app.state.fresh_probe(&h.alias, &endpoint, t) {
                (h.probe, h.key) = from_cache(c);
                h.checked_at = Some(c.at);
                continue;
            }
        }
        h.probe = Probe::Pending;
        let (tx, id, alias) = (tx.clone(), id.clone(), h.alias.clone());
        tokio::spawn(async move {
            let (probe, key) = probe(target, id).await;
            let _ = tx.send(Msg::Probed { alias, endpoint, probe, key });
        });
    }
}

fn run_speed_test(conn: Arc<Conn>, tx: mpsc::UnboundedSender<Msg>) -> tokio::task::AbortHandle {
    let send = move |ev| {
        let _ = tx.send(Msg::Speed(ev));
    };
    tokio::spawn(async move {
        let result: Result<()> = async {
            send(SpeedEvent::Phase(Phase::Ping));
            let mut pings = Vec::new();
            for _ in 0..5 {
                pings.push(speed::ping(&conn).await?);
            }
            pings.sort();
            send(SpeedEvent::Ping(pings[2]));
            send(SpeedEvent::Phase(Phase::Download));
            let (b, t) = speed::download(&conn, SPEED_SECONDS, |b, t| send(SpeedEvent::Reading(speed::mbps(b, t)))).await?;
            send(SpeedEvent::Down(speed::mbps(b, t)));
            send(SpeedEvent::Phase(Phase::Upload));
            let (b, t) = speed::upload(&conn, SPEED_SECONDS, |b, t| send(SpeedEvent::Reading(speed::mbps(b, t)))).await?;
            send(SpeedEvent::Up(speed::mbps(b, t)));
            Ok(())
        }
        .await;
        conn.close().await;
        send(SpeedEvent::Phase(match result {
            Ok(()) => Phase::Done,
            Err(e) => Phase::Failed(format!("{e:#}")),
        }));
    })
    .abort_handle()
}

fn enter() -> std::io::Result<DefaultTerminal> {
    let terminal = ratatui::init();
    crossterm::execute!(std::io::stdout(), crossterm::event::EnableMouseCapture)?;
    Ok(terminal)
}

fn leave() {
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
    ratatui::restore();
    // ratatui hides the cursor while drawing; a session started from the menu needs it back.
    let _ = crossterm::execute!(std::io::stdout(), crossterm::cursor::Show);
}

fn wait_for_enter() {
    use std::io::BufRead;
    eprint!("\n[press Enter to return to the menu]");
    let _ = std::io::stdin().lock().read_line(&mut String::new());
}

/// Runs this binary with `args` in the plain terminal and waits for it.
async fn run_child(args: &[String]) -> std::io::Result<std::process::ExitStatus> {
    let exe = std::env::current_exe()?;
    tokio::process::Command::new(exe).args(args).status().await
}

async fn run_child_env(args: &[String], (key, value): (&str, &str)) -> std::io::Result<std::process::ExitStatus> {
    let exe = std::env::current_exe()?;
    tokio::process::Command::new(exe).args(args).env(key, value).status().await
}

/// Common flags passed on to sessions started from the menu.
fn child_flags(opts: &ConnectOptions) -> Vec<String> {
    let mut args = Vec::new();
    for i in &opts.identities {
        args.push("-i".into());
        args.push(i.display().to_string());
    }
    if opts.accept_new_host {
        args.push("--accept-new-host".into());
    }
    args
}

/// Arguments for a session to `dest` with its connection preferences.
fn session_args(opts: &ConnectOptions, prefs: &Prefs, dest: &str) -> Vec<String> {
    let mut args = child_flags(opts);
    if prefs.ssh_fallback {
        args.push("--full".into());
    }
    if prefs.transport != "auto" {
        args.push("--transport".into());
        args.push(prefs.transport.clone());
    }
    if prefs.record {
        if let Some(path) = recording_path(dest) {
            args.push("--record".into());
            args.push(path);
        }
    }
    // A host named `keygen`, `cp` or `-x` is a host, not a tool or an option.
    args.push("--".into());
    args.push(dest.to_string());
    args
}

/// Destination `.cast` path for recorded TUI sessions (`~/.config/qsh/recordings/`).
fn recording_path(dest: &str) -> Option<String> {
    let home = home_dir().ok()?;
    let dir = crate::keys::qsh_dir(&home).join("recordings");
    let _ = crate::keys::create_private_dir(&dir);
    let safe: String = dest.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect();
    Some(dir.join(format!("{safe}-{}.cast", now())).display().to_string())
}

/// Splits an alias like `192.0.2.1:2222` or `[2001:db8::1]:2222` (from
/// `known_hosts`) into `(host, Some(port))`. Plain aliases return `(alias, None)`.
fn split_host_port(alias: &str) -> (&str, Option<u16>) {
    if let Some((h, p)) = alias.strip_prefix('[').and_then(|r| r.split_once("]:")) {
        if let Ok(port) = p.parse::<u16>() {
            return (h, Some(port));
        }
    } else if let Some((h, p)) = alias.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (alias, None)
}

/// Shell-agnostic `ssh` arguments to install `qshd` using an Ed25519-verified
/// release manifest: writes the verified `SHA256SUMS`, downloads `install.sh`
/// for that signed release tag, checks its SHA-256 against the signed manifest
/// before executing it, and passes `QSH_SUMS` + `QSH_VERSION` to `install.sh`.
/// Uses `sh -c '...'` with no backslashes or nested single quotes so it works
/// whether the remote user's login shell is bash, zsh, fish, dash, or csh.
fn ssh_install_args(alias: &str, target: Option<&Target>, manifest: &crate::release::VerifiedManifest) -> Vec<String> {
    let url = format!("{}/download/{}/install.sh", crate::release::RELEASES_BASE, manifest.tag);
    let sums_echo = manifest
        .lines
        .iter()
        .map(|line| format!("echo \"{line}\""))
        .collect::<Vec<_>>()
        .join("; ");
    let cmd = format!(
        "sh -c 'set -e; d=$(mktemp -d); trap \"rm -rf $d\" EXIT; {{ {sums_echo}; }} > \"$d/SHA256SUMS\"; \
         if command -v curl >/dev/null 2>&1; then curl -fsSL -o \"$d/install.sh\" {url}; \
         elif command -v wget >/dev/null 2>&1; then wget -qO \"$d/install.sh\" {url}; \
         else echo qsh install needs curl or wget >&2; exit 1; fi; \
         if command -v sha256sum >/dev/null 2>&1; then set -- $(sha256sum \"$d/install.sh\"); \
         else set -- $(shasum -a 256 \"$d/install.sh\"); fi; \
         if [ \"$1\" != \"{sha}\" ]; then echo checksum mismatch for install.sh >&2; exit 1; fi; \
         QSH_VERSION={tag} QSH_SUMS=\"$d/SHA256SUMS\" sh \"$d/install.sh\" --server --service --defaults'",
        sha = manifest.install_sha256,
        tag = manifest.tag,
    );
    let mut args = vec!["-t".into()];
    if let Some(t) = target {
        for opt in &t.ssh_options {
            args.push("-o".into());
            args.push(opt.clone());
        }
        if let Some(p) = t.cli_port {
            args.push("-p".into());
            args.push(p.to_string());
        }
        args.extend(["--".into(), t.ssh_dest.clone(), cmd]);
    } else {
        let (host, port) = split_host_port(alias);
        if let Some(p) = port {
            args.push("-p".into());
            args.push(p.to_string());
        }
        args.extend(["--".into(), host.to_string(), cmd]);
    }
    args
}

/// Builds `qsh cp` arguments preserving menu connection preferences (`-i`,
/// `--full`, `--transport`, and `-p` when a `known_hosts` alias carries `:port`).
fn copy_args(opts: &ConnectOptions, prefs: &Prefs, alias: &str, src: &str, dst: &str) -> Vec<String> {
    let (host, port) = split_host_port(alias);
    let rewrite = |s: &str| {
        if port.is_some() {
            if let Some(rest) = s.strip_prefix(alias).and_then(|r| r.strip_prefix(':')) {
                return format!("{host}:{rest}");
            }
        }
        s.to_string()
    };
    let mut args = vec!["cp".to_string()];
    args.extend(child_flags(opts));
    if prefs.ssh_fallback {
        args.push("--full".into());
    }
    if prefs.transport != "auto" {
        args.push("--transport".into());
        args.push(prefs.transport.clone());
    }
    if let Some(p) = port {
        args.push("-p".into());
        args.push(p.to_string());
    }
    args.extend(["--".into(), rewrite(src), rewrite(dst)]);
    args
}

/// Stores a form: the connection in `ui-hosts`, its preferences in the state.
/// Hosts from the user's own config files only get their menu settings
/// stored (groups and preferences); their files are never written.
fn save_form(app: &mut App, form: &Form) -> Result<String> {
    let home = home_dir()?;
    let member = form.group_list().map_err(anyhow::Error::msg)?;
    if form.locked {
        let name = form.original.clone().unwrap_or_else(|| form.name.clone());
        let prefs = Prefs { transport: TRANSPORTS[form.transport].to_string(), ssh_fallback: form.fallback, record: form.record };
        if member != groups::of(&app.groups, &name) {
            app.groups = groups::update(&home, &name, None, &member)?.0;
        }
        app.state.prefs.insert(name.clone(), prefs);
        return Ok(name);
    }
    let (entry, prefs) = form.result().map_err(anyhow::Error::msg)?;
    let mut all = saved::load(&home)?;
    // A name from the user's config would be shadowed by theirs anyway: refuse it.
    let own: Vec<String> = all.iter().map(|s| s.name.clone()).collect();
    if super::config::host_aliases(&home).iter().any(|a| a == &entry.name && !own.contains(a)) {
        anyhow::bail!("{} is already a host in your config file; pick another name", entry.name);
    }
    if let Some(old) = &form.original {
        all.retain(|s| &s.name != old);
    }
    all.retain(|s| s.name != entry.name);
    let name = entry.name.clone();
    // Groups first: if their file cannot be changed, nothing is saved; if
    // the connection cannot be, they are put back.
    let old = form.original.as_deref().unwrap_or(&name);
    let mut undo = None;
    if member != groups::of(&app.groups, old) || old != name {
        let (now, was) = groups::update(&home, &name, Some(old), &member)?;
        undo = (now != was).then_some(was);
        app.groups = now;
    }
    all.push(entry);
    if let Err(e) = saved::save(&home, &all) {
        if let Some(was) = undo {
            let _ = groups::save(&home, &was);
            app.groups = was;
        }
        return Err(e);
    }
    if old != name {
        app.state.prefs.remove(old);
        app.state.probes.remove(old);
    }
    app.state.prefs.insert(name.clone(), prefs);
    // The address may have changed: check it again.
    app.state.probes.remove(&name);
    Ok(name)
}

/// Replaces the forwards of a saved connection, keeping its other options.
fn save_forwards(name: &str, lines: &[String]) -> Result<()> {
    let home = home_dir()?;
    let mut all = saved::load(&home)?;
    let entry = all.iter_mut().find(|s| s.name == name).ok_or_else(|| anyhow::anyhow!("{name} is not saved here"))?;
    let forward = |o: &String| {
        let key = o.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        matches!(key.as_str(), "localforward" | "remoteforward" | "dynamicforward")
    };
    entry.options.retain(|o| !forward(o));
    entry.options.extend(lines.iter().cloned());
    saved::save(&home, &all)
}

fn delete_saved(app: &mut App, name: &str) -> Result<()> {
    let home = home_dir()?;
    let mut all = saved::load(&home)?;
    all.retain(|s| s.name != name);
    // Groups first, as in `save_form`, put back if the host stays.
    let mut undo = None;
    if !groups::of(&app.groups, name).is_empty() {
        let (now, was) = groups::update(&home, name, None, &[])?;
        undo = (now != was).then_some(was);
        app.groups = now;
    }
    if let Err(e) = saved::save(&home, &all) {
        if let Some(was) = undo {
            let _ = groups::save(&home, &was);
            app.groups = was;
        }
        return Err(e);
    }
    app.state.prefs.remove(name);
    app.state.probes.remove(name);
    Ok(())
}

/// Reloads the host list (after a change), keeping the cursor on `select`.
fn reload(app: &mut App, select: Option<&str>, tx: &mpsc::UnboundedSender<Msg>, id: &Arc<Identity>) {
    app.hosts = load_hosts();
    start_probes(app, None, false, tx, id);
    app.view = View::Hosts;
    if let Some(name) = select {
        app.selected = app.visible().iter().position(|&i| app.hosts[i].alias == name).unwrap_or(0);
    }
}

pub async fn run(opts: ConnectOptions) -> Result<i32> {
    // ^C reaches us too while a session runs in the foreground; never die from it.
    #[cfg(unix)]
    let _sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(windows)]
    let _sigint = tokio::signal::windows::ctrl_c()?;
    let home = home_dir()?;
    let (host_groups, groups_error) = match groups::load(&home) {
        Ok(g) => (g, None),
        Err(e) => (Groups::new(), Some(format!("{e:#}"))),
    };
    let mut app = App::new(load_hosts(), UiState::load(&home), host_groups);
    if let Some(e) = groups_error {
        app.status = e;
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let probe_key = Arc::new(Identity::generate());
    start_probes(&mut app, None, false, &tx, &probe_key);
    let mut dirty = false;
    let mut last_save = Instant::now();

    let mut terminal = enter()?;
    let result = loop {
        while let Ok(msg) = rx.try_recv() {
            dirty |= app.apply(msg);
        }
        if dirty && last_save.elapsed() > Duration::from_secs(2) {
            let _ = app.state.save(&home);
            (dirty, last_save) = (false, Instant::now());
        }
        app.now = now();
        if let Err(e) = terminal.draw(|f| app.draw(f)) {
            break Err(e.into());
        }
        // Poll synchronously so nothing reads the terminal while a session owns it.
        let ev = tokio::task::block_in_place(|| -> std::io::Result<Option<Event>> {
            if event::poll(Duration::from_millis(50))? { Ok(Some(event::read()?)) } else { Ok(None) }
        });
        let history_len = app.state.history.len();
        let action = match ev {
            Ok(Some(ev)) => app.on_event(ev),
            Ok(None) => Action::None,
            Err(e) => break Err(e.into()),
        };
        dirty |= app.state.history.len() != history_len;
        let action = match action {
            Action::Connect(dest) => Action::ConnectWith(dest, Vec::new()),
            Action::SaveForwards { alias, lines, then } => match save_forwards(&alias, &lines) {
                Ok(()) => {
                    app.status = format!("saved the forwards of {alias}");
                    reload(&mut app, Some(&alias), &tx, &probe_key);
                    then.map_or(Action::None, |flags| Action::ConnectWith(alias, flags))
                }
                Err(e) => {
                    app.status = format!("cannot save the forwards: {e:#}");
                    Action::None
                }
            },
            Action::SaveSnippets(list, then) => {
                if let Err(e) = super::snippets::save(&home, &list) {
                    app.status = format!("cannot save snippets: {e:#}");
                }
                if let Some((cmd, dests)) = then {
                    Action::RunAll(cmd, dests)
                } else {
                    Action::None
                }
            }
            a => a,
        };
        match action {
            // Turned into the others above.
            Action::None | Action::Connect(_) | Action::SaveForwards { .. } | Action::SaveSnippets(_, _) => {}
            Action::Quit => break Ok(0),
            Action::Refresh => {
                app.hosts = load_hosts();
                start_probes(&mut app, None, true, &tx, &probe_key);
                app.status = "checking all hosts again…".into();
            }
            Action::Save(form) => match save_form(&mut app, &form) {
                Ok(name) => {
                    app.status = format!("saved {name}: also usable as `qsh {name}`");
                    dirty = true;
                    reload(&mut app, Some(&name), &tx, &probe_key);
                }
                Err(e) => app.status = format!("cannot save: {e:#}"),
            },
            Action::Delete(name) => match delete_saved(&mut app, &name) {
                Ok(()) => {
                    app.status = format!("deleted {name}");
                    dirty = true;
                    reload(&mut app, None, &tx, &probe_key);
                }
                Err(e) => app.status = format!("cannot delete: {e:#}"),
            },
            Action::InstallQshd(alias) => {
                leave();
                eprintln!("Verifying latest signed qsh release…");
                let verified = tokio::task::spawn_blocking(crate::release::fetch_verified_manifest).await;
                let target = app.hosts.iter().find(|h| h.alias == alias).and_then(|h| h.target.clone())
                    .or_else(|| Target::parse(&alias, None, true).ok());
                let status_msg = match verified {
                    Ok(Ok(manifest)) => match super::find_openssh("ssh") {
                        Ok(ssh) => {
                            eprintln!("Installing verified qshd {} on {alias} via SSH…", manifest.tag);
                            let args = ssh_install_args(&alias, target.as_ref(), &manifest);
                            match tokio::process::Command::new(ssh).args(&args).status().await {
                                Ok(s) if s.success() => format!("qshd {} installed on {alias} — re-checking…", manifest.tag),
                                Ok(s) => format!("install on {alias} failed ({s})"),
                                Err(e) => format!("cannot run ssh: {e}"),
                            }
                        }
                        Err(e) => format!("cannot find ssh: {e:#}"),
                    },
                    Ok(Err(e)) => {
                        eprintln!("qsh: release verification failed: {e:#}");
                        format!("install aborted: {e:#}")
                    }
                    Err(e) => format!("install aborted: {e}"),
                };
                wait_for_enter();
                terminal = enter()?;
                app.status = status_msg;
                start_probes(&mut app, Some(&alias), true, &tx, &probe_key);
            }
            Action::ForgetKey(alias) => {
                let res = Target::parse(&alias, None, true).and_then(|t| super::forget(&t));
                match res {
                    Ok((0, _)) => app.status = format!("{alias} had no saved host key"),
                    Ok((n, _)) => {
                        app.status = format!("removed {n} saved host key(s) for {alias} — re-checking…");
                        app.state.probes.remove(&alias);
                        dirty = true;
                        start_probes(&mut app, Some(&alias), true, &tx, &probe_key);
                    }
                    Err(e) => app.status = format!("cannot forget key for {alias}: {e:#}"),
                }
            }
            Action::ConnectWith(dest, extra) => {
                leave();
                let prefs = app.state.prefs(&dest);
                let mut args = session_args(&opts, &prefs, &dest);
                // Before `-- dest`.
                let at = args.len() - 2;
                args.splice(at..at, extra);
                let status = run_child(&args).await;
                // 255 is how ssh and qsh report a connection that failed.
                let ok = matches!(&status, Ok(s) if s.code() != Some(255));
                if !ok {
                    wait_for_enter();
                }
                terminal = enter()?;
                app.state.record(&dest, ok, now());
                dirty = true;
                app.status = match status {
                    Ok(s) if s.success() => format!("session to {dest} ended"),
                    Ok(s) if s.code() == Some(255) => {
                        format!("connection to {dest} failed — if access denied, run `qshd pair` on server and press p")
                    }
                    Ok(s) => format!("session to {dest} ended ({s})"),
                    Err(e) => format!("cannot start session: {e}"),
                };
                start_probes(&mut app, Some(&dest), true, &tx, &probe_key);
            }
            Action::Copy(src, dst) => {
                leave();
                let alias = app.current_host().map(|i| app.hosts[i].alias.clone()).unwrap_or_default();
                let prefs = app.state.prefs(&alias);
                let args = copy_args(&opts, &prefs, &alias, &src, &dst);
                let status = run_child(&args).await;
                let ok = status.as_ref().is_ok_and(|s| s.success());
                if !ok {
                    wait_for_enter();
                }
                terminal = enter()?;
                app.status = match status {
                    Ok(s) if s.success() => format!("copied {src} -> {dst}"),
                    Ok(s) => format!("copy failed ({s})"),
                    Err(e) => format!("cannot run qsh cp: {e}"),
                };
            }
            Action::RunAll(cmd, dests) => {
                leave();
                // Each host as a session from the menu would be: its own
                // ssh fallback and transport preferences.
                let jobs: Vec<(String, Vec<String>)> = dests
                    .iter()
                    .map(|d| {
                        let mut flags = session_args(&opts, &app.state.prefs(d), d);
                        flags.truncate(flags.len() - 2); // without `-- dest`
                        (d.clone(), flags)
                    })
                    .collect();
                let status = super::multi::run_each(&jobs, std::slice::from_ref(&cmd), 16, false).await;
                wait_for_enter();
                terminal = enter()?;
                app.status = match status {
                    Ok(0) => format!("`{cmd}` ran on {} hosts", dests.len()),
                    Ok(_) => format!("`{cmd}` failed on some hosts"),
                    Err(e) => format!("cannot run: {e:#}"),
                };
            }
            Action::Pair(i, code) => {
                leave();
                let alias = app.hosts[i].alias.clone();
                let mut args = vec!["pair".to_string(), "--full".into()];
                args.extend(child_flags(&opts));
                args.push("--".into());
                args.push(alias.clone());
                // Not on the command line, where other local users could read it.
                let status = run_child_env(&args, ("QSH_PAIR_CODE", &code)).await;
                wait_for_enter();
                terminal = enter()?;
                app.status = match status {
                    Ok(s) if s.success() => format!("paired with {alias}"),
                    _ => "pairing failed".to_string(),
                };
                start_probes(&mut app, Some(&alias), true, &tx, &probe_key);
            }
            Action::Speed(i) => {
                let host = &app.hosts[i];
                let (port, mode) = match host.probe {
                    Probe::Quic { port, .. } => (port, Transport::Quic),
                    Probe::Tcp { port, .. } => (port, Transport::Tcp),
                    _ => {
                        app.status = format!("{}: the speed test needs qshd on the host", host.alias);
                        continue;
                    }
                };
                let Some(mut target) = host.target.clone() else { continue };
                target.port = port;
                target.alt_ports.clear();
                let alias = host.alias.clone();
                // Stops a test still running; its queued results are dropped below.
                app.speed = None;
                // Log in outside the TUI: it may ask about the host key or a passphrase.
                leave();
                eprintln!("Connecting to {alias} for a speed test…");
                let conn_opts = ConnectOptions { transport: mode, full: false, ..opts.clone() };
                let conn = super::connect(&target, &conn_opts).await;
                if conn.is_err() {
                    if let Err(e) = &conn {
                        eprintln!("qsh: {}", crate::proto::sanitize(&format!("{e:#}"), 256));
                    }
                    wait_for_enter();
                }
                terminal = enter()?;
                while let Ok(msg) = rx.try_recv() {
                    app.apply(msg);
                }
                match conn {
                    Ok(conn) => {
                        let transport = conn.transport_name();
                        app.speed = Some(SpeedTest {
                            alias,
                            transport,
                            phase: Phase::Connecting,
                            ping: None,
                            down: None,
                            up: None,
                            current: 0.0,
                            history: Vec::new(),
                            task: None,
                        });
                        app.status.clear();
                        let task = run_speed_test(Arc::new(conn), tx.clone());
                        if let Some(s) = app.speed.as_mut() {
                            s.task = Some(task);
                        }
                    }
                    Err(e) => app.status = format!("{alias}: {e:#}"),
                }
            }
        }
    };
    leave();
    let _ = app.state.save(&home);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn host(alias: &str, probe: Probe, source: Source) -> Host {
        let target = Target::parse_with(&format!("root@{alias}"), None, None, true).ok();
        Host { alias: alias.into(), target, probe, key: Some(KeyState::Known), source, checked_at: None }
    }

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn sample() -> App {
        App::new(
            vec![
                host("alpha", Probe::Quic { handshake: Duration::from_millis(42), port: 4422 }, Source::Config),
                host("beta", Probe::NoQshd, Source::Saved),
                host("gamma", Probe::Pending, Source::KnownHost),
            ],
            UiState::default(),
            Groups::new(),
        )
    }

    fn key(c: KeyCode) -> Event {
        Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
    }

    fn typing(app: &mut App, text: &str) {
        for c in text.chars() {
            app.on_event(key(KeyCode::Char(c)));
        }
    }

    #[test]
    fn renders_host_list_and_details() {
        let mut app = sample();
        let screen = render(&mut app, 110, 24);
        assert!(screen.contains("alpha") && screen.contains("quic 42 ms"), "{screen}");
        assert!(screen.contains("beta ★") && screen.contains("ssh"));
        assert!(screen.contains("known, matches"));
        assert!(screen.contains("1 with qshd"));
        assert!(screen.contains("history 0"));
    }

    #[test]
    fn renders_speedometer_on_a_phone_sized_screen() {
        let mut app = sample();
        app.speed = Some(SpeedTest {
            alias: "alpha".into(),
            transport: "quic",
            phase: Phase::Done,
            ping: Some(Duration::from_millis(41)),
            down: Some(85.2),
            up: Some(70.1),
            current: 85.2,
            history: vec![10, 50, 80],
            task: None,
        });
        let screen = render(&mut app, 46, 34);
        assert!(screen.contains("85.2 Mbit/s"), "{screen}");
        assert!(screen.contains("70.1 Mbit/s"));
        assert!(screen.contains("41 ms"));
        assert!(screen.contains("100") && screen.contains("1G"), "dial labels");
    }

    #[test]
    fn keys_filter_select_and_quick_connect() {
        let mut app = sample();
        assert_eq!(app.on_event(key(KeyCode::Down)), Action::None);
        assert_eq!(app.current(), Some(1));
        app.on_event(key(KeyCode::Char('/')));
        typing(&mut app, "gam");
        app.on_event(key(KeyCode::Enter));
        assert_eq!(app.visible(), vec![2]);
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::Connect("gamma".into()));
        assert_eq!(app.on_event(key(KeyCode::Char('s'))), Action::Speed(2));
        app.on_event(key(KeyCode::Char('p')));
        typing(&mut app, "ab12");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::Pair(2, "ab12".into()));
        app.on_event(key(KeyCode::Char('c')));
        typing(&mut app, "bob@192.0.2.7:2222");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::Connect("bob@192.0.2.7:2222".into()));
        assert_eq!(app.on_event(key(KeyCode::Char('q'))), Action::Quit);
    }

    #[test]
    fn new_connection_form() {
        let mut app = sample();
        app.on_event(key(KeyCode::Char('n')));
        typing(&mut app, "box");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "192.0.2.5");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "admin");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "70000");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::None, "bad port");
        assert!(render(&mut app, 100, 30).contains("port: a number"));
        for _ in 0..5 {
            app.on_event(key(KeyCode::Backspace));
        }
        typing(&mut app, "2222");
        app.on_event(key(KeyCode::Tab));
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "-L 8080:localhost:80 -p 1");
        app.on_event(key(KeyCode::Enter));
        assert!(render(&mut app, 100, 30).contains("use the port"), "a port in the options");
        for _ in 0..5 {
            app.on_event(key(KeyCode::Backspace));
        }
        typing(&mut app, " -A");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "web prod!");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::None, "bad group name");
        app.on_event(key(KeyCode::Backspace));
        app.on_event(key(KeyCode::Tab));
        app.on_event(key(KeyCode::Right)); // transport: quic
        app.on_event(key(KeyCode::Tab));
        app.on_event(key(KeyCode::Char(' '))); // no ssh fallback
        // Back to a text field: the arrows move inside it, from its end.
        for _ in 0..3 {
            app.on_event(key(KeyCode::Up));
        }
        app.on_event(key(KeyCode::Left));
        app.on_event(key(KeyCode::Left));
        app.on_event(key(KeyCode::Char('X')));
        assert!(render(&mut app, 100, 30).contains("-L 8080:localhost:80 X▏-A"), "the cursor is where the arrows put it");
        app.on_event(key(KeyCode::Backspace));
        for _ in 0..3 {
            app.on_event(key(KeyCode::Down));
        }
        let Action::Save(form) = app.on_event(key(KeyCode::Enter)) else { panic!("not saved") };
        assert_eq!(form.group_list().unwrap(), ["web", "prod"]);
        let (saved, prefs) = form.result().unwrap();
        assert_eq!(saved, Saved { name: "box".into(), host: "192.0.2.5".into(), user: Some("admin".into()), port: Some(2222), identity: None, options: vec!["LocalForward 8080 localhost:80".into(), "ForwardAgent yes".into()] });
        assert_eq!(prefs, Prefs { transport: "quic".into(), ssh_fallback: false, record: false });
    }

    #[test]
    fn help_lists_every_key() {
        let mut app = sample();
        assert!(render(&mut app, 60, 30).contains("? more keys"));
        app.on_event(key(KeyCode::Char('?')));
        let screen = render(&mut app, 60, 30);
        assert!(screen.contains("port forwards") && screen.contains("speed test"), "{screen}");
        app.on_event(key(KeyCode::Char('z')));
        assert!(matches!(app.mode, InputMode::Normal));
    }

    #[test]
    fn forwards_panel() {
        let mut app = sample();
        app.on_event(key(KeyCode::Char('f')));
        assert!(render(&mut app, 100, 30).contains("no forwards yet"));
        app.on_event(key(KeyCode::Char('a')));
        typing(&mut app, "8080");
        app.on_event(key(KeyCode::Enter));
        // No destination: the same port on the server.
        app.on_event(key(KeyCode::Enter));
        let screen = render(&mut app, 100, 30);
        assert!(screen.contains("here 8080  →  localhost:8080"), "{screen}");
        // A SOCKS proxy: the kind is picked, not typed.
        app.on_event(key(KeyCode::Char('a')));
        app.on_event(key(KeyCode::BackTab));
        app.on_event(key(KeyCode::Left));
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "1080");
        app.on_event(key(KeyCode::Enter));
        let flags = ["-L", "8080:localhost:8080", "-D", "1080", "-N"].map(String::from).to_vec();
        assert_eq!(app.on_event(key(KeyCode::Char('t'))), Action::ConnectWith("alpha".into(), flags));
        // A saved connection keeps its forwards.
        app.selected = 1;
        app.on_event(key(KeyCode::Char('f')));
        app.on_event(key(KeyCode::Char('a')));
        typing(&mut app, "5432");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "db:5432");
        app.on_event(key(KeyCode::Enter));
        let lines = vec!["LocalForward 5432 db:5432".to_string()];
        assert_eq!(app.on_event(key(KeyCode::Esc)), Action::SaveForwards { alias: "beta".into(), lines, then: None });
    }

    #[test]
    fn history_view_and_saving_an_entry() {
        let mut app = sample();
        app.state.record("bob@192.0.2.7:2222", false, 100);
        app.state.record("alpha", true, 200);
        app.on_event(key(KeyCode::Tab));
        assert_eq!(app.view, View::History);
        let screen = render(&mut app, 110, 24);
        assert!(screen.contains("✓ alpha") && screen.contains("✗ bob@192.0.2.7:2222"), "{screen}");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::Connect("alpha".into()));
        app.on_event(key(KeyCode::Down));
        app.on_event(key(KeyCode::Char('a')));
        let InputMode::Form(form) = &app.mode else { panic!("no form") };
        assert_eq!((form.name.as_str(), form.host.as_str(), form.user.as_str(), form.port.as_str()), ("192", "192.0.2.7", "bob", "2222"));
        // Recently used hosts come first.
        app.mode = InputMode::Normal;
        app.on_event(key(KeyCode::Tab));
        assert_eq!(app.visible()[0], 0);
        app.state.record("gamma", true, 300);
        assert_eq!(app.visible(), vec![2, 0, 1]);
    }

    #[test]
    fn hosts_from_config_files_only_get_menu_settings() {
        let mut app = sample();
        // alpha comes from a config file: its address cannot be changed here.
        app.on_event(key(KeyCode::Char('e')));
        let InputMode::Form(form) = &app.mode else { panic!("no form") };
        assert!(form.locked && form.focus == FIRST_MENU_FIELD);
        typing(&mut app, "x");
        app.on_event(key(KeyCode::BackTab));
        app.on_event(key(KeyCode::BackTab));
        typing(&mut app, "evil");
        let InputMode::Form(form) = &app.mode else { panic!("no form") };
        assert_eq!((form.name.as_str(), form.host.as_str(), form.focus), ("alpha", "alpha", FIRST_MENU_FIELD));
        // Groups are a menu setting: they can be typed in.
        assert_eq!(form.groups, "xevil");
        app.on_event(key(KeyCode::Tab));
        app.on_event(key(KeyCode::Right));
        let Action::Save(form) = app.on_event(key(KeyCode::Enter)) else { panic!("not saved") };
        assert!(form.locked && form.transport == 1);
        assert!(render(&mut app, 100, 30).contains("alpha"));
    }

    #[test]
    fn groups_filter_and_run_on_all() {
        let mut app = sample();
        groups::set(&mut app.groups, "alpha", &["web".into()]);
        groups::set(&mut app.groups, "gamma", &["web".into(), "db".into()]);
        let screen = render(&mut app, 110, 24);
        assert!(screen.contains("alpha #web") && screen.contains("gamma #db #web"), "{screen}");
        app.on_event(key(KeyCode::Char('/')));
        typing(&mut app, "web");
        app.on_event(key(KeyCode::Enter));
        assert_eq!(app.visible(), vec![0, 2]);
        app.on_event(key(KeyCode::Char('x')));
        typing(&mut app, "uptime");
        assert!(render(&mut app, 110, 24).contains("run on the 2 hosts shown: uptime"));
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::RunAll("uptime".into(), vec!["alpha".into(), "gamma".into()]));
        app.filter = "#db".into();
        assert_eq!(app.visible(), vec![2], "#name: exactly that group");
    }

    #[test]
    fn only_saved_connections_can_be_deleted() {
        let mut app = sample();
        app.on_event(key(KeyCode::Char('d')));
        assert!(matches!(app.mode, InputMode::Normal) && app.status.contains("not saved here"));
        app.on_event(key(KeyCode::Down));
        app.on_event(key(KeyCode::Char('d')));
        assert!(matches!(app.mode, InputMode::ConfirmDelete(ref n) if n == "beta"));
        assert_eq!(app.on_event(key(KeyCode::Char('y'))), Action::Delete("beta".into()));
    }

    #[tokio::test]
    async fn cached_checks_are_reused() {
        let mut app = sample();
        let endpoint = app.hosts[0].endpoint().unwrap();
        app.state.probes.insert(
            "alpha".into(),
            CachedProbe { endpoint, kind: "tcp".into(), port: 4422, handshake_ms: 7, key: Some("known".into()), at: now() },
        );
        app.hosts[0].probe = Probe::Pending;
        let (tx, _rx) = mpsc::unbounded_channel();
        start_probes(&mut app, Some("alpha"), false, &tx, &Arc::new(Identity::generate()));
        assert_eq!(app.hosts[0].probe, Probe::Tcp { handshake: Duration::from_millis(7), port: 4422 });
        assert_eq!(app.hosts[0].key, Some(KeyState::Known));
    }

    #[test]
    fn session_arguments_follow_preferences() {
        let opts = ConnectOptions::default();
        assert_eq!(session_args(&opts, &Prefs::default(), "box"), ["--full", "--", "box"]);
        let p = Prefs { transport: "tcp".into(), ssh_fallback: false, record: false };
        assert_eq!(session_args(&opts, &p, "box"), ["--transport", "tcp", "--", "box"]);
        // A host named like a tool stays a host.
        assert_eq!(session_args(&opts, &p, "keygen").last().map(String::as_str), Some("keygen"));
    }

    #[test]
    fn quick_copy_input_parsing() {
        assert_eq!(parse_copy_input("box", "a.txt"), Some(("a.txt".into(), "box:".into())));
        assert_eq!(parse_copy_input("box", "a.txt /tmp/b.txt"), Some(("a.txt".into(), "box:/tmp/b.txt".into())));
        assert_eq!(parse_copy_input("box", ":remote.log ./"), Some(("box:remote.log".into(), "./".into())));
        assert_eq!(parse_copy_input("box", ":remote.log"), Some(("box:remote.log".into(), ".".into())));
        assert_eq!(parse_copy_input("box", ""), None);
        assert_eq!(parse_copy_input("box", ":"), None);
    }

    #[test]
    fn dial_is_logarithmic() {
        assert_eq!(dial_fraction(0.0), 0.0);
        assert!((dial_fraction(GAUGE_MAX_MBPS) - 1.0).abs() < 1e-9);
        assert!(dial_fraction(10.0) > 0.3 && dial_fraction(10.0) < 0.4);
        assert_eq!(dial_fraction(1e9), 1.0);
    }

    #[test]
    fn ssh_install_args_is_shell_agnostic() {
        let sha = "a".repeat(64);
        let manifest = crate::release::VerifiedManifest {
            tag: "v2.5.0".into(),
            install_sha256: sha.clone(),
            lines: vec![format!("{sha}  install.sh"), format!("{}  qsh-x86_64-linux.tar.gz", "b".repeat(64))],
        };
        let args = ssh_install_args("prod", None, &manifest);
        assert_eq!(&args[..3], ["-t", "--", "prod"]);
        let cmd = &args[3];
        assert!(cmd.starts_with("sh -c '") && cmd.ends_with('\''), "{cmd}");
        let inner = &cmd["sh -c '".len()..cmd.len() - 1];
        // Fish treats backslash as an escape inside single quotes, and nested
        // single quotes break every shell: neither may appear inside the script.
        assert!(!inner.contains('\\') && !inner.contains('\''), "{inner}");
        assert!(inner.contains("--server --service --defaults"));
        assert!(inner.contains(&sha));
        assert!(inner.contains("QSH_SUMS="));
        assert!(inner.contains("QSH_VERSION=v2.5.0"));

        // known_hosts alias with :port passes `-p` to ssh instead of host:port.
        let with_port = ssh_install_args("192.0.2.5:2222", None, &manifest);
        assert_eq!(&with_port[..5], ["-t", "-p", "2222", "--", "192.0.2.5"]);
        let v6_port = ssh_install_args("[2001:db8::1]:2222", None, &manifest);
        assert_eq!(&v6_port[..5], ["-t", "-p", "2222", "--", "2001:db8::1"]);
    }

    #[test]
    fn copy_args_preserves_prefs_and_known_host_port() {
        let opts = ConnectOptions::default();
        let prefs = Prefs { transport: "tcp".into(), ssh_fallback: true, record: false };
        let args = copy_args(&opts, &prefs, "192.0.2.5:2222", "a.txt", "192.0.2.5:2222:");
        assert_eq!(args, ["cp", "--full", "--transport", "tcp", "-p", "2222", "--", "a.txt", "192.0.2.5:"]);
    }

    #[test]
    fn history_https_url_saves_into_form_cleanly() {
        let f = Form::from_dest("https://alice@site.example:8443/qshdpath");
        assert_eq!((f.name.as_str(), f.host.as_str(), f.user.as_str(), f.port.as_str(), f.https_path.as_str()), ("site", "site.example", "alice", "8443", "/qshdpath"));
        let (saved, _) = f.result().unwrap();
        assert!(saved.options.contains(&"HTTPSPath /qshdpath".to_string()));
    }

    #[test]
    fn install_and_forget_key_confirmations() {
        let mut app = sample();
        app.hosts[0].key = Some(KeyState::Changed);
        let screen = render(&mut app, 110, 26);
        assert!(screen.contains("press F to reset saved key"), "{screen}");
        assert!(screen.contains("reset key"), "{screen}");
        app.on_event(key(KeyCode::Char('F')));
        assert_eq!(app.on_event(key(KeyCode::Char('y'))), Action::ForgetKey("alpha".into()));

        // Select beta (Probe::NoQshd).
        app.on_event(key(KeyCode::Down));
        let screen = render(&mut app, 110, 26);
        assert!(screen.contains("install qshd"), "{screen}");
        app.on_event(key(KeyCode::Char('i')));
        assert_eq!(app.on_event(key(KeyCode::Char('y'))), Action::InstallQshd("beta".into()));
    }

    #[test]
    fn forwards_panel_presets() {
        let mut app = sample();
        app.on_event(key(KeyCode::Char('f')));
        // Preset 2: one-key SOCKS5 proxy on 1080.
        app.on_event(key(KeyCode::Char('2')));
        let screen = render(&mut app, 100, 30);
        assert!(screen.contains("SOCKS proxy here on 1080"), "{screen}");
        // Preset 1: opens pre-filled local 8080 draft; Enter twice adds it.
        app.on_event(key(KeyCode::Char('1')));
        app.on_event(key(KeyCode::Enter));
        app.on_event(key(KeyCode::Enter));
        let screen = render(&mut app, 100, 30);
        assert!(screen.contains("here 8080  →  localhost:8080"), "{screen}");
        // Preset 3: opens pre-filled remote 8080 draft; Enter twice adds it.
        app.on_event(key(KeyCode::Char('3')));
        app.on_event(key(KeyCode::Enter));
        app.on_event(key(KeyCode::Enter));
        let screen = render(&mut app, 100, 30);
        assert!(screen.contains("server 8080  →  localhost:8080"), "{screen}");
    }

    #[test]
    fn form_https_and_record_fields() {
        let mut app = sample();
        app.on_event(key(KeyCode::Char('n')));
        typing(&mut app, "cf");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "ssh.example.com");
        // Advance to record (field 9).
        for _ in 0..8 {
            app.on_event(key(KeyCode::Tab));
        }
        app.on_event(key(KeyCode::Char(' '))); // record = true
        // Advance to https path (field 10).
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "badpath");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::None, "must start with /");
        for _ in 0..7 {
            app.on_event(key(KeyCode::Backspace));
        }
        typing(&mut app, "/secret");
        // Advance to https mode (field 11).
        app.on_event(key(KeyCode::Tab));
        app.on_event(key(KeyCode::Right)); // stream-one
        app.on_event(key(KeyCode::Right)); // packet-up
        let Action::Save(form) = app.on_event(key(KeyCode::Enter)) else { panic!("not saved") };
        let (saved, prefs) = form.result().unwrap();
        assert!(prefs.record);
        assert!(saved.options.contains(&"HTTPSPath /secret".to_string()));
        assert!(saved.options.contains(&"HTTPSMode packet-up".to_string()));
    }

    #[test]
    fn copy_picker_uploads_and_falls_back_to_manual() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), b"hi").unwrap();
        let mut app = sample();
        app.mode = InputMode::CopyPicker(Box::new(copy::Picker::new("alpha", dir.path().to_path_buf())));
        let screen = render(&mut app, 100, 24);
        assert!(screen.contains("hello.txt"), "{screen}");
        // Entry 0 is "..", entry 1 is "hello.txt".
        app.on_event(key(KeyCode::Down));
        let expected_src = dir.path().join("hello.txt").display().to_string();
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::Copy(expected_src, "alpha:".into()));

        // `:` switches directly into manual download prompt.
        app.mode = InputMode::CopyPicker(Box::new(copy::Picker::new("alpha", dir.path().to_path_buf())));
        app.on_event(key(KeyCode::Char(':')));
        typing(&mut app, "remote.log");
        assert_eq!(app.on_event(key(KeyCode::Enter)), Action::Copy("alpha:remote.log".into(), ".".into()));
    }

    #[test]
    fn snippets_panel_adds_and_runs_on_all() {
        let mut app = sample();
        // Snippets panel: add one and run on all shown hosts.
        app.mode = InputMode::Snippets(Box::new(snippets::Panel::new("alpha", 3, vec![])));
        app.on_event(key(KeyCode::Char('a')));
        typing(&mut app, "Check disk");
        app.on_event(key(KeyCode::Tab));
        typing(&mut app, "df -h");
        app.on_event(key(KeyCode::Enter));
        let Action::SaveSnippets(list, Some((cmd, dests))) = app.on_event(key(KeyCode::Char('x'))) else {
            panic!("expected SaveSnippets + RunAll");
        };
        assert_eq!(list.len(), 1);
        assert_eq!(cmd, "df -h");
        assert_eq!(dests, vec!["alpha", "beta", "gamma"]);
    }
}
