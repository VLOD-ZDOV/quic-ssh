//! `qshd ui`: interactive configuration editor for `qshd` (`config.toml`)
//! with per-user `[[match]]` rules and live security warnings for unsafe values.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};

use crate::config::{Forwarding, GatewayPorts, MatchBlock, PermitRootLogin, PermitTunnel, ServerConfig, Totp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Danger,
    Warn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    /// Config field key (or `match` for `[[match]]` rules).
    pub field: &'static str,
    pub message: String,
}

/// Audits `cfg` for unsafe, risky, or inconsistent settings.
pub fn security_audit(cfg: &ServerConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |severity: Severity, field: &'static str, msg: &str| {
        out.push(Finding { severity, field, message: msg.to_string() });
    };

    if cfg.listen.port() == 0 {
        add(Severity::Warn, "listen", "listen port 0 picks a random port on every start; use a fixed port like 4422");
    }
    if cfg.permit_empty_passwords {
        add(Severity::Danger, "permit_empty_passwords", "empty passwords allow login without any password");
    }
    if cfg.permit_root_login == PermitRootLogin::Yes && cfg.password_authentication {
        add(Severity::Danger, "permit_root_login", "root login with passwords enabled — high brute-force risk");
    } else if cfg.permit_root_login == PermitRootLogin::Yes {
        add(Severity::Warn, "permit_root_login", "permit_root_login = yes allows root passwords if password_authentication is turned on; prefer prohibit-password or no");
    }
    if cfg.password_authentication && cfg.totp == Totp::Off {
        add(Severity::Warn, "password_authentication", "password authentication is enabled with TOTP off; prefer keys or TOTP 2FA");
    }
    if !cfg.per_source_penalties.enabled {
        add(Severity::Warn, "per_source_penalties", "per_source_penalties is disabled (no brute-force rate limiting)");
    }
    if cfg.per_source_penalty_exempt_list.iter().any(|e| matches!(e.trim(), "*" | "0.0.0.0/0" | "::/0")) {
        add(Severity::Danger, "per_source_penalty_exempt_list", "wildcard in exempt list disables brute-force penalties for everyone");
    }
    if cfg.login_grace_time == 0 {
        add(Severity::Warn, "login_grace_time", "login_grace_time = 0 lets unauthenticated clients hold slots forever");
    }
    if cfg.max_auth_tries == 0 || cfg.max_auth_tries > 10 {
        add(Severity::Warn, "max_auth_tries", "high max_auth_tries allows many guesses per connection (recommended: 3..6)");
    }
    if cfg.gateway_ports != GatewayPorts::No {
        add(Severity::Warn, "gateway_ports", "gateway_ports exposes -R forwarded ports beyond loopback");
    }
    if cfg.x11_forwarding && !cfg.x11_use_localhost {
        add(Severity::Danger, "x11_use_localhost", "x11_use_localhost = false exposes X11 display sockets to the network");
    }
    if let Some(hp) = &cfg.http_path {
        if !cfg.listen.ip().is_loopback() {
            add(Severity::Danger, "http_path", &format!("http_path ({hp}) must listen on loopback (127.0.0.1 or ::1) behind a reverse proxy"));
        }
        if !cfg.tcp {
            add(Severity::Danger, "tcp", "http_path requires tcp = true");
        }
    }
    if cfg.permit_tunnel != PermitTunnel::No {
        add(Severity::Warn, "permit_tunnel", "TUN/TAP tunnel devices are enabled globally; prefer enabling only in a [[match]] rule");
    }
    if cfg.loopback_fallback {
        add(Severity::Warn, "loopback_fallback", "loopback_fallback lets a downed 127.0.0.1 service fall back to ::1 (another local user could bind it)");
    }
    if cfg.chroot_directory.is_some()
        && !cfg.force_command.as_deref().is_some_and(|c| c.contains("internal-sftp"))
    {
        add(Severity::Warn, "chroot_directory", "chroot_directory without force_command = \"internal-sftp\" requires a full shell/libs inside the chroot");
    }
    for (i, m) in cfg.matches.iter().enumerate() {
        let n = i + 1;
        if m.permit_empty_passwords == Some(true) {
            add(Severity::Danger, "match", &format!("[[match]] #{n}: permit_empty_passwords = true"));
        }
        if m.permit_root_login == Some(PermitRootLogin::Yes) {
            if m.password_authentication.unwrap_or(cfg.password_authentication) {
                add(Severity::Danger, "match", &format!("[[match]] #{n}: root login with passwords enabled"));
            } else {
                add(Severity::Warn, "match", &format!("[[match]] #{n}: permit_root_login = yes"));
            }
        }
        if m.password_authentication == Some(true) && m.totp.unwrap_or(cfg.totp) == Totp::Off {
            add(Severity::Warn, "match", &format!("[[match]] #{n}: password_authentication enabled without TOTP"));
        }
        if matches!(m.gateway_ports, Some(GatewayPorts::Yes | GatewayPorts::ClientSpecified)) {
            add(Severity::Warn, "match", &format!("[[match]] #{n}: gateway_ports exposes -R ports to the network"));
        }
        if m.chroot_directory.as_deref().is_some_and(|c| c != "none")
            && !m.force_command.as_deref().is_some_and(|c| c.contains("internal-sftp"))
        {
            add(Severity::Warn, "match", &format!("[[match]] #{n}: chroot_directory without internal-sftp needs a shell inside the chroot"));
        }
    }
    for w in super::config_problems(cfg, None) {
        add(Severity::Warn, "config", &w);
    }
    out
}

/// Serializes only settings that differ from `ServerConfig::default()` plus all
/// `[[match]]` blocks, keeping `config.toml` clean and readable.
pub fn serialize_minimal(cfg: &ServerConfig) -> Result<String> {
    let cur = toml::Table::try_from(cfg).context("cannot serialize config")?;
    let def = toml::Table::try_from(ServerConfig::default()).context("cannot serialize defaults")?;
    let mut diff = toml::Table::new();
    for (k, v) in cur {
        if k == "match" || def.get(&k) != Some(&v) {
            diff.insert(k, v);
        }
    }
    let body = toml::to_string_pretty(&diff).context("cannot format TOML")?;
    let header = "# qshd configuration (saved by `qshd ui`).\n# Only settings that differ from defaults are listed.\n\n";
    Ok(format!("{header}{body}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Network,
    Auth,
    Sessions,
    Matches,
    Audit,
}

const TABS: [(Tab, &str); 5] = [
    (Tab::Network, "1 Network"),
    (Tab::Auth, "2 Auth"),
    (Tab::Sessions, "3 Sessions"),
    (Tab::Matches, "4 Per-User"),
    (Tab::Audit, "5 Audit"),
];

#[derive(Clone, Copy)]
struct FieldSpec {
    key: &'static str,
    label: &'static str,
    help: &'static str,
    kind: FieldKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Bool,
    Cycle,
    Text,
}

const NETWORK_FIELDS: &[FieldSpec] = &[
    FieldSpec { key: "listen", label: "listen address", help: "UDP (QUIC) and TCP listen address, e.g. [::]:4422 or 127.0.0.1:4422", kind: FieldKind::Text },
    FieldSpec { key: "tcp", label: "TCP fallback", help: "Also accept TLS-over-TCP on the same port (false = UDP-only next to sshd)", kind: FieldKind::Bool },
    FieldSpec { key: "http_path", label: "HTTPS proxy path", help: "Optional HTTP/2 backend path for Caddy/Nginx/Cloudflare, e.g. /qshdpath", kind: FieldKind::Text },
    FieldSpec { key: "require_post_quantum", label: "require post-quantum", help: "Require X25519MLKEM768 key exchange (blocks pre-2.0 clients)", kind: FieldKind::Bool },
    FieldSpec { key: "per_source_penalties", label: "brute-force penalties", help: "Temporarily ban IPs that repeatedly fail authentication", kind: FieldKind::Bool },
    FieldSpec { key: "per_source_penalty_exempt_list", label: "penalty exempt IPs", help: "Space/comma-separated IPs or CIDRs never penalized", kind: FieldKind::Text },
    FieldSpec { key: "max_connections", label: "max connections", help: "Maximum simultaneous connections", kind: FieldKind::Text },
    FieldSpec { key: "max_startups", label: "max startups", help: "Maximum unauthenticated connections at once", kind: FieldKind::Text },
    FieldSpec { key: "max_startups_per_ip", label: "max startups / IP", help: "Maximum unauthenticated connections per IP (/64 for IPv6)", kind: FieldKind::Text },
    FieldSpec { key: "max_sessions", label: "max sessions / conn", help: "Concurrent shells/commands/subsystems per connection", kind: FieldKind::Text },
    FieldSpec { key: "login_grace_time", label: "login grace (s)", help: "Seconds allowed to complete login (0 = unlimited, risky)", kind: FieldKind::Text },
    FieldSpec { key: "session_timeout", label: "persist timeout (s)", help: "Seconds a detached session survives for reconnect (0 = off)", kind: FieldKind::Text },
    FieldSpec { key: "client_alive_interval", label: "alive interval (s)", help: "Seconds between keepalive probes (0 = transport default)", kind: FieldKind::Text },
    FieldSpec { key: "client_alive_count_max", label: "alive count max", help: "Missed keepalive probes before dropping a silent client", kind: FieldKind::Text },
    FieldSpec { key: "connection_buffer_mb", label: "conn buffer (MiB)", help: "Per-connection receive buffer cap in MiB", kind: FieldKind::Text },
    FieldSpec { key: "session_scope", label: "systemd user scope", help: "Place each session in its own systemd scope (keeps tmux on restart)", kind: FieldKind::Bool },
];

const AUTH_FIELDS: &[FieldSpec] = &[
    FieldSpec { key: "permit_root_login", label: "permit root login", help: "prohibit-password (keys only), no, forced-commands-only, or yes", kind: FieldKind::Cycle },
    FieldSpec { key: "totp", label: "TOTP 2FA", help: "optional (users who ran qshd totp), required (everyone), or off", kind: FieldKind::Cycle },
    FieldSpec { key: "totp_valid_for", label: "TOTP cache (s)", help: "Seconds a TOTP login stays valid on a shared connection (0 = forever)", kind: FieldKind::Text },
    FieldSpec { key: "password_authentication", label: "password auth", help: "Allow /etc/shadow or PAM passwords when no key works (off recommended)", kind: FieldKind::Bool },
    FieldSpec { key: "permit_empty_passwords", label: "empty passwords", help: "Allow login to accounts with empty passwords (DANGEROUS)", kind: FieldKind::Bool },
    FieldSpec { key: "use_pam", label: "use PAM", help: "Linux PAM account/auth/session checks (requires pam build)", kind: FieldKind::Bool },
    FieldSpec { key: "pam_service", label: "PAM service", help: "Service name in /etc/pam.d/", kind: FieldKind::Text },
    FieldSpec { key: "use_ssh_authorized_keys", label: "read ~/.ssh keys", help: "Accept keys from ~/.ssh/authorized_keys", kind: FieldKind::Bool },
    FieldSpec { key: "use_qsh_authorized_keys", label: "read qsh pair keys", help: "Accept keys from ~/.config/qsh/authorized_keys", kind: FieldKind::Bool },
    FieldSpec { key: "allow_users", label: "allow users", help: "Whitelist: space/comma-separated users or user@cidr (empty = all)", kind: FieldKind::Text },
    FieldSpec { key: "deny_users", label: "deny users", help: "Blacklist: users or user@cidr refused login", kind: FieldKind::Text },
    FieldSpec { key: "allow_groups", label: "allow groups", help: "Whitelist: Unix groups allowed to log in", kind: FieldKind::Text },
    FieldSpec { key: "deny_groups", label: "deny groups", help: "Blacklist: Unix groups refused login", kind: FieldKind::Text },
    FieldSpec { key: "max_auth_tries", label: "max auth tries", help: "Failed key/password attempts allowed per connection", kind: FieldKind::Text },
    FieldSpec { key: "trusted_user_ca_keys", label: "user CA keys file", help: "Optional path to OpenSSH CA public keys for user certificates", kind: FieldKind::Text },
    FieldSpec { key: "revoked_keys", label: "revoked keys / KRL", help: "Optional path to revoked keys list or KRL", kind: FieldKind::Text },
    FieldSpec { key: "authorized_principals_file", label: "principals file", help: "Optional AuthorizedPrincipalsFile path (%h, %u)", kind: FieldKind::Text },
    FieldSpec { key: "authorized_keys_command", label: "keys command", help: "Optional AuthorizedKeysCommand program", kind: FieldKind::Text },
    FieldSpec { key: "authorized_keys_command_user", label: "keys command user", help: "Non-root user that runs authorized_keys_command", kind: FieldKind::Text },
];

const SESSION_FIELDS: &[FieldSpec] = &[
    FieldSpec { key: "disable_forwarding", label: "disable all forwards", help: "Master switch: disables TCP, Unix socket, and agent forwarding", kind: FieldKind::Bool },
    FieldSpec { key: "allow_tcp_forwarding", label: "TCP forwarding", help: "yes, local (-L/-D), remote (-R), or no", kind: FieldKind::Cycle },
    FieldSpec { key: "allow_stream_local_forwarding", label: "Unix socket fwd", help: "yes, local, remote, or no", kind: FieldKind::Cycle },
    FieldSpec { key: "allow_agent_forwarding", label: "agent forwarding", help: "Allow ssh-agent forwarding (-A)", kind: FieldKind::Bool },
    FieldSpec { key: "gateway_ports", label: "gateway ports (-R)", help: "no (loopback only), yes (public), or clientspecified", kind: FieldKind::Cycle },
    FieldSpec { key: "permit_open", label: "permit_open (-L/-D)", help: "Allowed host:port destinations (empty = any, none = block all)", kind: FieldKind::Text },
    FieldSpec { key: "permit_listen", label: "permit_listen (-R)", help: "Allowed bind addresses/ports for -R", kind: FieldKind::Text },
    FieldSpec { key: "x11_forwarding", label: "X11 forwarding", help: "Allow GUI X11 forwarding (-X/-Y)", kind: FieldKind::Bool },
    FieldSpec { key: "x11_use_localhost", label: "X11 loopback only", help: "Bind X11 display sockets on loopback only (true strongly recommended)", kind: FieldKind::Bool },
    FieldSpec { key: "permit_tunnel", label: "TUN/TAP devices", help: "no, yes, point-to-point, or ethernet", kind: FieldKind::Cycle },
    FieldSpec { key: "permit_tty", label: "permit TTY", help: "Allow interactive terminal allocation", kind: FieldKind::Bool },
    FieldSpec { key: "permit_user_rc", label: "permit ~/.ssh/rc", help: "Run user rc script on login", kind: FieldKind::Bool },
    FieldSpec { key: "loopback_fallback", label: "loopback fallback", help: "Retry ::1 when 127.0.0.1 refuses (off recommended)", kind: FieldKind::Bool },
    FieldSpec { key: "force_command", label: "force command", help: "Optional command forced for every session (e.g. internal-sftp)", kind: FieldKind::Text },
    FieldSpec { key: "chroot_directory", label: "chroot directory", help: "Optional root-owned chroot dir (%h, %u; usually with internal-sftp)", kind: FieldKind::Text },
    FieldSpec { key: "banner", label: "pre-login banner", help: "Optional path to text file shown before login", kind: FieldKind::Text },
    FieldSpec { key: "print_motd", label: "print /etc/motd", help: "Show message of the day on login shells", kind: FieldKind::Bool },
    FieldSpec { key: "print_last_log", label: "print last login", help: "Show last login time and address", kind: FieldKind::Bool },
    FieldSpec { key: "accept_env", label: "accept_env", help: "Client env var patterns accepted (e.g. LANG LC_*)", kind: FieldKind::Text },
    FieldSpec { key: "host_key", label: "host key path", help: "Optional custom path to host_ed25519 private key", kind: FieldKind::Text },
    FieldSpec { key: "host_certificate", label: "host cert path", help: "Optional OpenSSH host certificate (-cert.pub)", kind: FieldKind::Text },
];

const MATCH_FIELDS: &[(&str, &str, FieldKind)] = &[
    ("user", "match users (e.g. bob, !root)", FieldKind::Text),
    ("group", "match groups (e.g. sftpusers)", FieldKind::Text),
    ("address", "match client IPs/CIDRs (e.g. 10.0.0.0/8)", FieldKind::Text),
    ("refuse_connection", "block login completely", FieldKind::Cycle),
    ("totp", "TOTP 2FA override", FieldKind::Cycle),
    ("password_authentication", "password auth override", FieldKind::Cycle),
    ("permit_empty_passwords", "empty passwords override", FieldKind::Cycle),
    ("permit_root_login", "permit root login override", FieldKind::Cycle),
    ("disable_forwarding", "disable all forwarding", FieldKind::Cycle),
    ("allow_tcp_forwarding", "TCP forwarding override", FieldKind::Cycle),
    ("allow_agent_forwarding", "agent forwarding override", FieldKind::Cycle),
    ("gateway_ports", "gateway ports override", FieldKind::Cycle),
    ("permit_tty", "permit TTY override", FieldKind::Cycle),
    ("x11_forwarding", "X11 forwarding override", FieldKind::Cycle),
    ("permit_tunnel", "TUN/TAP override", FieldKind::Cycle),
    ("force_command", "force command (e.g. internal-sftp)", FieldKind::Text),
    ("chroot_directory", "chroot dir (e.g. %h or /srv/sftp)", FieldKind::Text),
    ("permit_open", "permit_open patterns", FieldKind::Text),
    ("permit_listen", "permit_listen patterns", FieldKind::Text),
    ("max_sessions", "max sessions override (number)", FieldKind::Text),
];

enum Mode {
    Normal,
    EditText { key: &'static str, buf: String },
    EditMatch { index: Option<usize>, block: Box<MatchBlock>, focus: usize, editing_text: Option<String> },
    ConfirmQuit,
}

struct App {
    cfg: ServerConfig,
    path: PathBuf,
    tab: Tab,
    selected: usize,
    list_state: ListState,
    mode: Mode,
    dirty: bool,
    status: String,
    error: Option<String>,
}

impl App {
    fn new(cfg: ServerConfig, path: PathBuf) -> Self {
        Self {
            cfg,
            path,
            tab: Tab::Network,
            selected: 0,
            list_state: ListState::default(),
            mode: Mode::Normal,
            dirty: false,
            status: "Tab switch sections · Space/⏎ edit · s save · q quit".into(),
            error: None,
        }
    }

    fn fields(&self) -> Option<&'static [FieldSpec]> {
        match self.tab {
            Tab::Network => Some(NETWORK_FIELDS),
            Tab::Auth => Some(AUTH_FIELDS),
            Tab::Sessions => Some(SESSION_FIELDS),
            Tab::Matches | Tab::Audit => None,
        }
    }

    fn row_count(&self, findings: &[Finding]) -> usize {
        match self.tab {
            Tab::Network => NETWORK_FIELDS.len(),
            Tab::Auth => AUTH_FIELDS.len(),
            Tab::Sessions => SESSION_FIELDS.len(),
            Tab::Matches => self.cfg.matches.len(),
            Tab::Audit => findings.len(),
        }
    }

    fn get_value(&self, key: &str) -> String {
        let c = &self.cfg;
        let yn = |b: bool| if b { "[x] yes".into() } else { "[ ] no".into() };
        let opt = |o: &Option<String>| o.clone().unwrap_or_default();
        let opt_p = |o: &Option<PathBuf>| o.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        let list = |v: &[String]| v.join(" ");
        match key {
            "listen" => c.listen.to_string(),
            "tcp" => yn(c.tcp),
            "http_path" => opt(&c.http_path),
            "require_post_quantum" => yn(c.require_post_quantum),
            "per_source_penalties" => yn(c.per_source_penalties.enabled),
            "per_source_penalty_exempt_list" => list(&c.per_source_penalty_exempt_list),
            "max_connections" => c.max_connections.to_string(),
            "max_startups" => c.max_startups.to_string(),
            "max_startups_per_ip" => c.max_startups_per_ip.to_string(),
            "max_sessions" => c.max_sessions.to_string(),
            "login_grace_time" => c.login_grace_time.to_string(),
            "session_timeout" => c.session_timeout.to_string(),
            "client_alive_interval" => c.client_alive_interval.to_string(),
            "client_alive_count_max" => c.client_alive_count_max.to_string(),
            "connection_buffer_mb" => c.connection_buffer_mb.to_string(),
            "session_scope" => yn(c.session_scope),
            "permit_root_login" => fmt_root(c.permit_root_login).into(),
            "totp" => fmt_totp(c.totp).into(),
            "totp_valid_for" => c.totp_valid_for.to_string(),
            "password_authentication" => yn(c.password_authentication),
            "permit_empty_passwords" => yn(c.permit_empty_passwords),
            "use_pam" => yn(c.use_pam),
            "pam_service" => c.pam_service.clone(),
            "use_ssh_authorized_keys" => yn(c.use_ssh_authorized_keys),
            "use_qsh_authorized_keys" => yn(c.use_qsh_authorized_keys),
            "allow_users" => list(&c.allow_users),
            "deny_users" => list(&c.deny_users),
            "allow_groups" => list(&c.allow_groups),
            "deny_groups" => list(&c.deny_groups),
            "max_auth_tries" => c.max_auth_tries.to_string(),
            "trusted_user_ca_keys" => opt_p(&c.trusted_user_ca_keys),
            "revoked_keys" => opt_p(&c.revoked_keys),
            "authorized_principals_file" => opt(&c.authorized_principals_file),
            "authorized_keys_command" => opt(&c.authorized_keys_command),
            "authorized_keys_command_user" => opt(&c.authorized_keys_command_user),
            "disable_forwarding" => yn(c.disable_forwarding),
            "allow_tcp_forwarding" => fmt_fwd(c.allow_tcp_forwarding).into(),
            "allow_stream_local_forwarding" => fmt_fwd(c.allow_stream_local_forwarding).into(),
            "allow_agent_forwarding" => yn(c.allow_agent_forwarding),
            "gateway_ports" => fmt_gw(c.gateway_ports).into(),
            "permit_open" => list(&c.permit_open),
            "permit_listen" => list(&c.permit_listen),
            "x11_forwarding" => yn(c.x11_forwarding),
            "x11_use_localhost" => yn(c.x11_use_localhost),
            "permit_tunnel" => fmt_tun(c.permit_tunnel).into(),
            "permit_tty" => yn(c.permit_tty),
            "permit_user_rc" => yn(c.permit_user_rc),
            "loopback_fallback" => yn(c.loopback_fallback),
            "force_command" => opt(&c.force_command),
            "chroot_directory" => opt(&c.chroot_directory),
            "banner" => opt_p(&c.banner),
            "print_motd" => yn(c.print_motd),
            "print_last_log" => yn(c.print_last_log),
            "accept_env" => list(&c.accept_env),
            "host_key" => opt_p(&c.host_key),
            "host_certificate" => opt_p(&c.host_certificate),
            _ => String::new(),
        }
    }

    fn toggle_or_cycle(&mut self, key: &str, forward: bool) {
        let c = &mut self.cfg;
        match key {
            "tcp" => c.tcp = !c.tcp,
            "require_post_quantum" => c.require_post_quantum = !c.require_post_quantum,
            "per_source_penalties" => c.per_source_penalties.enabled = !c.per_source_penalties.enabled,
            "session_scope" => c.session_scope = !c.session_scope,
            "password_authentication" => c.password_authentication = !c.password_authentication,
            "permit_empty_passwords" => c.permit_empty_passwords = !c.permit_empty_passwords,
            "use_pam" => c.use_pam = !c.use_pam,
            "use_ssh_authorized_keys" => c.use_ssh_authorized_keys = !c.use_ssh_authorized_keys,
            "use_qsh_authorized_keys" => c.use_qsh_authorized_keys = !c.use_qsh_authorized_keys,
            "disable_forwarding" => c.disable_forwarding = !c.disable_forwarding,
            "allow_agent_forwarding" => c.allow_agent_forwarding = !c.allow_agent_forwarding,
            "x11_forwarding" => c.x11_forwarding = !c.x11_forwarding,
            "x11_use_localhost" => c.x11_use_localhost = !c.x11_use_localhost,
            "permit_tty" => c.permit_tty = !c.permit_tty,
            "permit_user_rc" => c.permit_user_rc = !c.permit_user_rc,
            "loopback_fallback" => c.loopback_fallback = !c.loopback_fallback,
            "print_motd" => c.print_motd = !c.print_motd,
            "print_last_log" => c.print_last_log = !c.print_last_log,
            "permit_root_login" => c.permit_root_login = cycle_root(c.permit_root_login, forward),
            "totp" => c.totp = cycle_totp(c.totp, forward),
            "allow_tcp_forwarding" => c.allow_tcp_forwarding = cycle_fwd(c.allow_tcp_forwarding, forward),
            "allow_stream_local_forwarding" => c.allow_stream_local_forwarding = cycle_fwd(c.allow_stream_local_forwarding, forward),
            "gateway_ports" => c.gateway_ports = cycle_gw(c.gateway_ports, forward),
            "permit_tunnel" => c.permit_tunnel = cycle_tun(c.permit_tunnel, forward),
            _ => return,
        }
        self.dirty = true;
    }

    fn set_text(&mut self, key: &str, raw: &str) -> Result<(), String> {
        let val = raw.trim();
        let opt = (!val.is_empty()).then(|| val.to_string());
        let opt_p = opt.as_ref().map(PathBuf::from);
        let list = || split_list(val);
        let num_usize = || val.parse::<usize>().map_err(|_| format!("{key}: expected a positive integer"));
        let num_u64 = || val.parse::<u64>().map_err(|_| format!("{key}: expected a number (seconds)"));
        let num_u32 = || val.parse::<u32>().map_err(|_| format!("{key}: expected a non-negative integer"));
        let c = &mut self.cfg;
        match key {
            "listen" => {
                let addr = val.parse::<SocketAddr>().map_err(|_| "listen: expected IP:PORT, e.g. [::]:4422 or 127.0.0.1:4422".to_string())?;
                if addr.port() == 0 {
                    return Err("listen: port must be 1..65535".into());
                }
                c.listen = addr;
            }
            "http_path" => {
                if let Some(p) = &opt {
                    crate::transport::https::check_path(p).map_err(|e| format!("http_path: {e}"))?;
                }
                c.http_path = opt;
            }
            "per_source_penalty_exempt_list" => c.per_source_penalty_exempt_list = list(),
            "max_connections" => c.max_connections = num_usize()?,
            "max_startups" => c.max_startups = num_usize()?,
            "max_startups_per_ip" => c.max_startups_per_ip = num_usize()?,
            "max_sessions" => c.max_sessions = num_usize()?,
            "login_grace_time" => c.login_grace_time = num_u64()?,
            "session_timeout" => c.session_timeout = num_u64()?,
            "client_alive_interval" => c.client_alive_interval = num_u64()?,
            "client_alive_count_max" => c.client_alive_count_max = num_u32()?,
            "connection_buffer_mb" => c.connection_buffer_mb = num_u32()?,
            "totp_valid_for" => c.totp_valid_for = num_u64()?,
            "pam_service" => {
                if val.is_empty() {
                    return Err("pam_service cannot be empty".into());
                }
                c.pam_service = val.to_string();
            }
            "allow_users" => c.allow_users = split_ws(val),
            "deny_users" => c.deny_users = split_ws(val),
            "allow_groups" => c.allow_groups = list(),
            "deny_groups" => c.deny_groups = list(),
            "max_auth_tries" => c.max_auth_tries = num_u32()?,
            "trusted_user_ca_keys" => c.trusted_user_ca_keys = opt_p,
            "revoked_keys" => c.revoked_keys = opt_p,
            "authorized_principals_file" => c.authorized_principals_file = opt,
            "authorized_keys_command" => c.authorized_keys_command = opt,
            "authorized_keys_command_user" => c.authorized_keys_command_user = opt,
            "permit_open" => c.permit_open = list(),
            "permit_listen" => c.permit_listen = list(),
            "force_command" => c.force_command = opt,
            "chroot_directory" => c.chroot_directory = opt,
            "banner" => c.banner = opt_p,
            "accept_env" => c.accept_env = list(),
            "host_key" => c.host_key = opt_p,
            "host_certificate" => c.host_certificate = opt_p,
            _ => {}
        }
        self.dirty = true;
        Ok(())
    }

    fn save(&mut self) -> Result<()> {
        self.cfg.validate().context("config validation failed")?;
        super::validate_trust_files(&self.cfg)?;
        let text = serialize_minimal(&self.cfg)?;
        // Verify the serialized TOML parses back cleanly before touching disk.
        let _: ServerConfig = toml::from_str(&text).context("round-trip TOML check failed")?;
        if let Some(dir) = self.path.parent() {
            if dir == Path::new("/etc/qsh") {
                std::fs::create_dir_all(dir)?;
            } else {
                crate::keys::create_private_dir(dir)?;
            }
        }
        let existed = self.path.exists();
        if existed {
            let bak = PathBuf::from(format!("{}.bak", self.path.display()));
            let _ = std::fs::copy(&self.path, &bak);
        }
        crate::platform::replace_file(&self.path, text.as_bytes())?;
        #[cfg(unix)]
        if !existed && self.path.parent() != Some(Path::new("/etc/qsh")) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
        }
        self.dirty = false;
        self.error = None;
        self.status = format!("Saved {} (backup: {}.bak) — reload/restart qshd to apply", self.path.display(), self.path.display());
        Ok(())
    }

    fn on_key(&mut self, k: KeyEvent) -> bool {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            return true;
        }
        match &mut self.mode {
            Mode::ConfirmQuit => {
                self.mode = Mode::Normal;
                return matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y'));
            }
            Mode::EditText { key, buf } => {
                match k.code {
                    KeyCode::Esc => {
                        self.mode = Mode::Normal;
                        self.error = None;
                    }
                    KeyCode::Enter => {
                        let (k_name, val) = (*key, buf.clone());
                        match self.set_text(k_name, &val) {
                            Ok(()) => {
                                self.mode = Mode::Normal;
                                self.error = None;
                            }
                            Err(e) => self.error = Some(e),
                        }
                    }
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char(c) => {
                        buf.push(c);
                    }
                    _ => {}
                }
                return false;
            }
            Mode::EditMatch { index, block, focus, editing_text } => {
                if let Some(buf) = editing_text {
                    match k.code {
                        KeyCode::Esc => {
                            *editing_text = None;
                            self.error = None;
                        }
                        KeyCode::Enter => {
                            let val = buf.clone();
                            let field = MATCH_FIELDS[*focus].0;
                            match set_match_text(block, field, &val) {
                                Ok(()) => {
                                    *editing_text = None;
                                    self.error = None;
                                }
                                Err(e) => self.error = Some(e),
                            }
                        }
                        KeyCode::Backspace => {
                            buf.pop();
                        }
                        KeyCode::Char(c) => buf.push(c),
                        _ => {}
                    }
                    return false;
                }
                match k.code {
                    KeyCode::Esc => {
                        self.mode = Mode::Normal;
                        self.error = None;
                    }
                    KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                        *focus = (*focus + 1).min(MATCH_FIELDS.len() - 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
                        *focus = focus.saturating_sub(1);
                    }
                    KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') => {
                        let (field, _, kind) = MATCH_FIELDS[*focus];
                        if kind == FieldKind::Cycle {
                            cycle_match_field(block, field, k.code != KeyCode::Left);
                        } else if k.code == KeyCode::Char(' ') {
                            *editing_text = Some(get_match_value(block, field));
                        }
                    }
                    KeyCode::Enter => {
                        let (field, _, kind) = MATCH_FIELDS[*focus];
                        if kind == FieldKind::Text {
                            *editing_text = Some(get_match_value(block, field));
                        } else {
                            cycle_match_field(block, field, true);
                        }
                    }
                    KeyCode::Char('s') => {
                        if block.user.is_none() && block.group.is_none() && block.address.is_none() {
                            self.error = Some("set at least one condition: user, group, or address".into());
                            return false;
                        }
                        let idx = *index;
                        let saved_block = (**block).clone();
                        self.mode = Mode::Normal;
                        match idx {
                            Some(i) => self.cfg.matches[i] = saved_block,
                            None => {
                                self.cfg.matches.push(saved_block);
                                self.selected = self.cfg.matches.len() - 1;
                            }
                        }
                        self.dirty = true;
                        self.error = None;
                    }
                    _ => {}
                }
                return false;
            }
            Mode::Normal => {}
        }

        let findings = security_audit(&self.cfg);
        let count = self.row_count(&findings);
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                if self.dirty {
                    self.mode = Mode::ConfirmQuit;
                    return false;
                }
                return true;
            }
            KeyCode::Tab => {
                let i = TABS.iter().position(|(t, _)| *t == self.tab).unwrap_or(0);
                self.tab = TABS[(i + 1) % TABS.len()].0;
                self.selected = 0;
            }
            KeyCode::BackTab => {
                let i = TABS.iter().position(|(t, _)| *t == self.tab).unwrap_or(0);
                self.tab = TABS[(i + TABS.len() - 1) % TABS.len()].0;
                self.selected = 0;
            }
            KeyCode::Char('1') => {
                self.tab = Tab::Network;
                self.selected = 0;
            }
            KeyCode::Char('2') => {
                self.tab = Tab::Auth;
                self.selected = 0;
            }
            KeyCode::Char('3') => {
                self.tab = Tab::Sessions;
                self.selected = 0;
            }
            KeyCode::Char('4') => {
                self.tab = Tab::Matches;
                self.selected = 0;
            }
            KeyCode::Char('5') => {
                self.tab = Tab::Audit;
                self.selected = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if count > 0 {
                    self.selected = (self.selected + 1).min(count - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
            }
            KeyCode::Char('s') => {
                if let Err(e) = self.save() {
                    self.error = Some(format!("{e:#}"));
                }
            }
            // One-key HTTPS / Cloudflare backend toggle on Network tab.
            KeyCode::Char('H') if self.tab == Tab::Network => {
                if self.cfg.http_path.is_some() {
                    self.cfg.http_path = None;
                    if self.cfg.listen == "127.0.0.1:4422".parse::<SocketAddr>().unwrap() {
                        self.cfg.listen = ServerConfig::default().listen;
                    }
                    self.status = "Switched back to direct QUIC+TCP listener (press s to save)".into();
                } else {
                    if !self.cfg.listen.ip().is_loopback() {
                        self.cfg.listen = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), self.cfg.listen.port());
                    }
                    self.cfg.tcp = true;
                    self.cfg.http_path = Some("/qshdpath".into());
                    self.status = "Enabled HTTPS proxy backend on loopback (press s to save)".into();
                }
                self.dirty = true;
                self.error = None;
            }
            KeyCode::Char(' ') | KeyCode::Enter | KeyCode::Left | KeyCode::Right => {
                if let Some(fields) = self.fields() {
                    if let Some(f) = fields.get(self.selected) {
                        match f.kind {
                            FieldKind::Bool | FieldKind::Cycle => {
                                self.toggle_or_cycle(f.key, k.code != KeyCode::Left);
                            }
                            FieldKind::Text if matches!(k.code, KeyCode::Enter | KeyCode::Char(' ')) => {
                                self.mode = Mode::EditText { key: f.key, buf: self.get_value(f.key) };
                                self.error = None;
                            }
                            FieldKind::Text if matches!(k.code, KeyCode::Left | KeyCode::Right) => {
                                let i = TABS.iter().position(|(t, _)| *t == self.tab).unwrap_or(0);
                                let next = if k.code == KeyCode::Right { (i + 1) % TABS.len() } else { (i + TABS.len() - 1) % TABS.len() };
                                self.tab = TABS[next].0;
                                self.selected = 0;
                            }
                            _ => {}
                        }
                    }
                } else if matches!(k.code, KeyCode::Left | KeyCode::Right) {
                    let i = TABS.iter().position(|(t, _)| *t == self.tab).unwrap_or(0);
                    let next = if k.code == KeyCode::Right { (i + 1) % TABS.len() } else { (i + TABS.len() - 1) % TABS.len() };
                    self.tab = TABS[next].0;
                    self.selected = 0;
                } else if self.tab == Tab::Matches && k.code == KeyCode::Enter {
                    if let Some(m) = self.cfg.matches.get(self.selected).cloned() {
                        self.mode = Mode::EditMatch { index: Some(self.selected), block: Box::new(m), focus: 0, editing_text: None };
                    }
                }
            }
            KeyCode::Char('a') if self.tab == Tab::Matches => {
                self.mode = Mode::EditMatch { index: None, block: Box::new(MatchBlock::default()), focus: 0, editing_text: None };
            }
            KeyCode::Char('e') if self.tab == Tab::Matches => {
                if let Some(m) = self.cfg.matches.get(self.selected).cloned() {
                    self.mode = Mode::EditMatch { index: Some(self.selected), block: Box::new(m), focus: 0, editing_text: None };
                }
            }
            KeyCode::Char('d') | KeyCode::Delete if self.tab == Tab::Matches => {
                if self.selected < self.cfg.matches.len() {
                    self.cfg.matches.remove(self.selected);
                    self.selected = self.selected.min(self.cfg.matches.len().saturating_sub(1));
                    self.dirty = true;
                }
            }
            // Quick per-user presets on the Per-User tab (letters so 1-5 always switch tabs).
            KeyCode::Char('f') if self.tab == Tab::Matches => {
                self.mode = Mode::EditMatch { index: None, block: Box::new(preset_sftp_jail()), focus: 0, editing_text: None };
            }
            KeyCode::Char('t') if self.tab == Tab::Matches => {
                self.mode = Mode::EditMatch { index: None, block: Box::new(preset_totp_admin()), focus: 0, editing_text: None };
            }
            KeyCode::Char('n') if self.tab == Tab::Matches => {
                self.mode = Mode::EditMatch { index: None, block: Box::new(preset_tunnel_only()), focus: 0, editing_text: None };
            }
            KeyCode::Char('b') if self.tab == Tab::Matches => {
                self.mode = Mode::EditMatch { index: None, block: Box::new(preset_block()), focus: 0, editing_text: None };
            }
            _ => {}
        }
        false
    }

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let findings = security_audit(&self.cfg);
        let dangers = findings.iter().filter(|x| x.severity == Severity::Danger).count();
        let warns = findings.iter().filter(|x| x.severity == Severity::Warn).count();

        let [header, main, footer] = Layout::vertical([Constraint::Length(1), Constraint::Min(6), Constraint::Length(2)]).areas(area);

        // Header bar with tabs + live security badge.
        let mut h_spans = vec![" qshd ui ".bold().black().on_cyan(), Span::raw(" ")];
        for (t, label) in TABS {
            let on = t == self.tab;
            h_spans.push(if on {
                Span::styled(format!(" {label} "), Style::new().bold().black().on_white())
            } else {
                Span::styled(format!(" {label} "), Style::new().fg(Color::Gray))
            });
            h_spans.push(Span::raw(" "));
        }
        if dangers > 0 {
            h_spans.push(Span::styled(format!(" ✗ {dangers} danger "), Style::new().bold().white().on_red()));
        } else if warns > 0 {
            h_spans.push(Span::styled(format!(" ⚠ {warns} warn "), Style::new().bold().black().on_yellow()));
        } else {
            h_spans.push(Span::styled(" ✓ secure ", Style::new().bold().black().on_green()));
        }
        if self.dirty {
            h_spans.push(Span::styled("  ● unsaved", Style::new().fg(Color::Yellow).bold()));
        }
        f.render_widget(Paragraph::new(Line::from(h_spans)), header);

        // Main content: left list + right help/warnings pane.
        let wide = area.width >= 90;
        let [left, right] = Layout::default()
            .direction(if wide { Direction::Horizontal } else { Direction::Vertical })
            .constraints(if wide { [Constraint::Percentage(58), Constraint::Percentage(42)] } else { [Constraint::Percentage(62), Constraint::Percentage(38)] })
            .areas(main);

        self.draw_left(f, left, &findings);
        self.draw_right(f, right, &findings);
        self.draw_footer(f, footer);

        if let Mode::EditText { key, buf } = &self.mode {
            draw_text_popup(f, area, key, buf, self.error.as_deref());
        } else if let Mode::EditMatch { index, block, focus, editing_text } = &self.mode {
            draw_match_popup(f, area, *index, block, *focus, editing_text.as_deref(), self.error.as_deref());
        }
    }

    fn draw_left(&mut self, f: &mut Frame, area: Rect, findings: &[Finding]) {
        let count = self.row_count(findings);
        self.selected = self.selected.min(count.saturating_sub(1));
        let items: Vec<ListItem> = match self.tab {
            Tab::Network | Tab::Auth | Tab::Sessions => {
                let fields = self.fields().unwrap();
                fields
                    .iter()
                    .map(|spec| {
                        let val = self.get_value(spec.key);
                        let sev = findings.iter().filter(|x| x.field == spec.key).map(|x| x.severity).min_by_key(|s| match s {
                            Severity::Danger => 0,
                            Severity::Warn => 1,
                        });
                        let badge = match sev {
                            Some(Severity::Danger) => Span::styled(" ✗", Style::new().fg(Color::Red).bold()),
                            Some(Severity::Warn) => Span::styled(" ⚠", Style::new().fg(Color::Yellow).bold()),
                            None => Span::raw("  "),
                        };
                        let shown = if val.is_empty() { "(unset)".to_string() } else { val };
                        let val_style = match sev {
                            Some(Severity::Danger) => Style::new().fg(Color::Red).bold(),
                            Some(Severity::Warn) => Style::new().fg(Color::Yellow),
                            None if shown == "(unset)" => Style::new().fg(Color::DarkGray),
                            None => Style::new().fg(Color::Cyan),
                        };
                        ListItem::new(Line::from(vec![
                            badge,
                            Span::raw(" "),
                            Span::styled(format!("{:<22} ", spec.label), Style::new().bold()),
                            Span::styled(shown, val_style),
                        ]))
                    })
                    .collect()
            }
            Tab::Matches => {
                if self.cfg.matches.is_empty() {
                    vec![ListItem::new(Line::styled(
                        "  no per-user rules yet — press a (custom) or 1..4 (presets)",
                        Style::new().fg(Color::DarkGray),
                    ))]
                } else {
                    self.cfg
                        .matches
                        .iter()
                        .enumerate()
                        .map(|(i, m)| {
                            ListItem::new(Line::from(vec![
                                Span::styled(format!(" #{} ", i + 1), Style::new().fg(Color::Yellow).bold()),
                                Span::styled(describe_match(m), Style::new().bold()),
                            ]))
                        })
                        .collect()
                }
            }
            Tab::Audit => {
                if findings.is_empty() {
                    vec![ListItem::new(Line::styled("  ✓ No unsafe settings detected!", Style::new().fg(Color::Green).bold()))]
                } else {
                    findings
                        .iter()
                        .map(|x| {
                            let (mark, color) = match x.severity {
                                Severity::Danger => ("✗ DANGER ", Color::Red),
                                Severity::Warn => ("⚠ WARN   ", Color::Yellow),
                            };
                            ListItem::new(Line::from(vec![
                                Span::styled(mark, Style::new().fg(color).bold()),
                                Span::raw(x.message.clone()),
                            ]))
                        })
                        .collect()
                }
            }
        };
        let title = match self.tab {
            Tab::Network => " Network & Limits ",
            Tab::Auth => " Auth & Access ",
            Tab::Sessions => " Forwarding & Sessions ",
            Tab::Matches => " Per-User Rules ([[match]]) ",
            Tab::Audit => " Live Security Audit ",
        };
        let list = List::new(items)
            .block(Block::bordered().border_type(BorderType::Rounded).title(title.bold()))
            .highlight_style(Style::new().bg(Color::Rgb(40, 60, 90)).add_modifier(Modifier::BOLD))
            .highlight_symbol("▶ ");
        self.list_state.select((count > 0).then_some(self.selected));
        f.render_stateful_widget(list, area, &mut self.list_state);
    }

    fn draw_right(&self, f: &mut Frame, area: Rect, findings: &[Finding]) {
        let mut lines = Vec::new();
        lines.push(Line::from(vec![
            Span::styled("file: ", Style::new().fg(Color::DarkGray)),
            Span::styled(self.path.display().to_string(), Style::new().fg(Color::Cyan)),
        ]));
        lines.push(Line::raw(""));

        if let Some(fields) = self.fields() {
            if let Some(spec) = fields.get(self.selected) {
                lines.push(Line::styled(spec.key, Style::new().fg(Color::Yellow).bold()));
                lines.push(Line::raw(spec.help));
                lines.push(Line::raw(""));
                for x in findings.iter().filter(|x| x.field == spec.key) {
                    let color = if x.severity == Severity::Danger { Color::Red } else { Color::Yellow };
                    lines.push(Line::styled(format!("⚠ {}", x.message), Style::new().fg(color).bold()));
                }
                if self.tab == Tab::Network && (spec.key == "http_path" || self.cfg.http_path.is_some()) {
                    let path = self.cfg.http_path.as_deref().unwrap_or("/qshdpath");
                    let addr = if self.cfg.listen.ip().is_loopback() {
                        self.cfg.listen.to_string()
                    } else {
                        format!("127.0.0.1:{}", self.cfg.listen.port())
                    };
                    lines.push(Line::raw(""));
                    lines.push(Line::styled("HTTPS / Cloudflare (press H to toggle):", Style::new().fg(Color::Cyan).bold()));
                    lines.push(Line::raw(format!("  handle {path}* {{")));
                    lines.push(Line::raw(format!("    reverse_proxy h2c://{addr}")));
                    lines.push(Line::raw("  }"));
                    lines.push(Line::styled(format!("  client: qsh https://your.site{path}"), Style::new().fg(Color::Gray)));
                }
            }
        } else if self.tab == Tab::Matches {
            lines.push(Line::styled("Quick presets (press key):", Style::new().fg(Color::Yellow).bold()));
            lines.push(Line::raw("  f  SFTP-only jailed user (chroot + internal-sftp, no shell)"));
            lines.push(Line::raw("  t  Admin with TOTP 2FA required"));
            lines.push(Line::raw("  n  Tunnel-only user (no shell/files, TCP forwarding only)"));
            lines.push(Line::raw("  b  Block user or IP (refuse_connection)"));
            lines.push(Line::raw(""));
            lines.push(Line::styled("a custom rule · ⏎/e edit · d delete · 1-5/←→ tabs", Style::new().fg(Color::Gray)));
        } else if self.tab == Tab::Audit {
            lines.push(Line::styled("Security overview:", Style::new().fg(Color::Yellow).bold()));
            lines.push(Line::raw("Every warning updates live as you change settings. Fix red ✗ DANGER items before saving."));
        }

        if let Some(e) = &self.error {
            lines.push(Line::raw(""));
            lines.push(Line::styled(format!("Error: {e}"), Style::new().fg(Color::Red).bold()));
        }

        let block = Block::bordered().border_type(BorderType::Rounded).title(" details & safety ".bold());
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), area);
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let hint = match &self.mode {
            Mode::ConfirmQuit => Line::from(vec![
                Span::styled(" UNSAVED ", Style::new().black().bg(Color::Yellow).bold()),
                Span::raw(" discard unsaved changes and quit?  y yes  n cancel"),
            ]),
            Mode::EditText { .. } => Line::styled("⏎ apply · Esc cancel", Style::new().fg(Color::Gray)),
            Mode::EditMatch { .. } => Line::styled("↑↓ move · Space/⏎ edit · s save rule · Esc cancel", Style::new().fg(Color::Gray)),
            Mode::Normal if self.tab == Tab::Network => Line::styled(
                "Tab/1-5 section · ↑↓ move · Space/⏎ edit · H HTTPS preset · s save · q quit",
                Style::new().fg(Color::Gray),
            ),
            Mode::Normal => Line::styled(
                "Tab/1-5 section · ↑↓ move · Space/⏎ edit · s save config · q quit",
                Style::new().fg(Color::Gray),
            ),
        };
        let status = self.error.as_deref().unwrap_or(&self.status);
        let status_color = if self.error.is_some() { Color::Red } else { Color::Yellow };
        f.render_widget(Paragraph::new(vec![Line::styled(status.to_string(), Style::new().fg(status_color)), hint]), area);
    }
}

fn draw_text_popup(f: &mut Frame, area: Rect, key: &str, buf: &str, err: Option<&str>) {
    let width = area.width.min(68);
    let height = (if err.is_some() { 7 } else { 5 }).min(area.height);
    let popup = Rect { x: area.x + (area.width.saturating_sub(width)) / 2, y: area.y + (area.height.saturating_sub(height)) / 2, width, height };
    let room = (width as usize).saturating_sub(5).max(4);
    let chars: Vec<char> = buf.chars().collect();
    let shown: String = if chars.len() > room {
        let tail: String = chars[chars.len() - (room - 1)..].iter().collect();
        format!("…{tail}▏")
    } else {
        format!("{buf}▏")
    };
    let mut lines = vec![
        Line::from(vec![Span::styled(format!(" {shown}"), Style::new().bold().bg(Color::Rgb(40, 60, 90)))]),
        Line::styled(" ⏎ apply · Esc cancel (empty clears optional field)", Style::new().fg(Color::DarkGray)),
    ];
    if let Some(e) = err {
        lines.push(Line::styled(format!(" {e}"), Style::new().fg(Color::Red)));
    }
    let block = Block::bordered().border_type(BorderType::Rounded).title(format!(" edit {key} ").bold()).border_style(Style::new().fg(Color::Cyan));
    f.render_widget(Clear, popup);
    f.render_widget(Paragraph::new(lines).block(block), popup);
}

fn draw_match_popup(f: &mut Frame, area: Rect, index: Option<usize>, block: &MatchBlock, focus: usize, editing_text: Option<&str>, err: Option<&str>) {
    let width = area.width.min(76);
    let height = (MATCH_FIELDS.len() as u16 + 5).min(area.height);
    let popup = Rect { x: area.x + (area.width.saturating_sub(width)) / 2, y: area.y + (area.height.saturating_sub(height)) / 2, width, height };
    let title = match index {
        Some(i) => format!(" edit [[match]] #{} ", i + 1),
        None => " new [[match]] rule ".into(),
    };
    let footer_rows = if err.is_some() { 2 } else { 1 };
    let visible_rows = (height.saturating_sub(2 + footer_rows) as usize).max(1);
    let scroll = focus.saturating_sub(visible_rows.saturating_sub(1));
    let mut lines = Vec::new();
    for (i, (field, _desc, _kind)) in MATCH_FIELDS.iter().enumerate().skip(scroll).take(visible_rows) {
        let on = i == focus;
        let val = if on {
            editing_text.map(|t| format!("{t}▏")).unwrap_or_else(|| get_match_value(block, field))
        } else {
            get_match_value(block, field)
        };
        let shown = if val.is_empty() { "(inherit)".into() } else { val };
        let style = if on { Style::new().bold().bg(Color::Rgb(40, 60, 90)) } else { Style::new() };
        lines.push(Line::from(vec![
            Span::styled(if on { "▸ " } else { "  " }, Style::new().fg(Color::Cyan)),
            Span::styled(format!("{field:<24} "), Style::new().fg(if on { Color::Cyan } else { Color::DarkGray })),
            Span::styled(shown, style),
        ]));
    }
    if let Some(e) = err {
        lines.push(Line::styled(format!(" {e}"), Style::new().fg(Color::Red).bold()));
    }
    lines.push(Line::styled(" ↑↓ move · ⏎/Space change · s save rule · Esc cancel", Style::new().fg(Color::DarkGray)));
    let widget = Block::bordered().border_type(BorderType::Rounded).title(title.bold()).border_style(Style::new().fg(Color::Yellow));
    f.render_widget(Clear, popup);
    f.render_widget(Paragraph::new(lines).block(widget), popup);
}

fn preset_sftp_jail() -> MatchBlock {
    MatchBlock {
        user: Some(vec!["sftpuser".into()]),
        chroot_directory: Some("%h".into()),
        force_command: Some("internal-sftp".into()),
        disable_forwarding: Some(true),
        permit_tty: Some(false),
        ..MatchBlock::default()
    }
}

fn preset_totp_admin() -> MatchBlock {
    MatchBlock {
        group: Some(vec!["wheel".into()]),
        totp: Some(Totp::Required),
        ..MatchBlock::default()
    }
}

fn preset_tunnel_only() -> MatchBlock {
    MatchBlock {
        user: Some(vec!["tunnel".into()]),
        force_command: Some("/usr/sbin/nologin".into()),
        permit_tty: Some(false),
        allow_tcp_forwarding: Some(Forwarding::All),
        allow_stream_local_forwarding: Some(Forwarding::No),
        allow_agent_forwarding: Some(false),
        x11_forwarding: Some(false),
        ..MatchBlock::default()
    }
}

fn preset_block() -> MatchBlock {
    MatchBlock {
        user: Some(vec!["blocked".into()]),
        refuse_connection: Some(true),
        ..MatchBlock::default()
    }
}

fn describe_match(m: &MatchBlock) -> String {
    let mut cond = Vec::new();
    if let Some(u) = &m.user {
        cond.push(format!("user={}", u.join(",")));
    }
    if let Some(g) = &m.group {
        cond.push(format!("group={}", g.join(",")));
    }
    if let Some(a) = &m.address {
        cond.push(format!("addr={}", a.join(",")));
    }
    let mut eff = Vec::new();
    if m.refuse_connection == Some(true) {
        eff.push("BLOCK".into());
    }
    if let Some(t) = m.totp {
        eff.push(format!("totp={}", fmt_totp(t)));
    }
    if let Some(c) = &m.chroot_directory {
        eff.push(format!("chroot={c}"));
    }
    if let Some(f) = &m.force_command {
        eff.push(format!("force={f}"));
    }
    if m.disable_forwarding == Some(true) {
        eff.push("no-fwd".into());
    }
    if m.permit_tty == Some(false) {
        eff.push("no-tty".into());
    }
    format!("{}  [{}]", cond.join(" "), if eff.is_empty() { "custom".into() } else { eff.join(", ") })
}

fn get_match_value(m: &MatchBlock, field: &str) -> String {
    let list = |o: &Option<Vec<String>>| o.as_ref().map(|v| v.join(" ")).unwrap_or_default();
    let opt_b = |o: Option<bool>| match o {
        None => "(inherit)".into(),
        Some(true) => "yes".into(),
        Some(false) => "no".into(),
    };
    match field {
        "user" => list(&m.user),
        "group" => list(&m.group),
        "address" => list(&m.address),
        "refuse_connection" => opt_b(m.refuse_connection),
        "totp" => m.totp.map_or("(inherit)".into(), |v| fmt_totp(v).into()),
        "password_authentication" => opt_b(m.password_authentication),
        "permit_empty_passwords" => opt_b(m.permit_empty_passwords),
        "permit_root_login" => m.permit_root_login.map_or("(inherit)".into(), |v| fmt_root(v).into()),
        "disable_forwarding" => opt_b(m.disable_forwarding),
        "allow_tcp_forwarding" => m.allow_tcp_forwarding.map_or("(inherit)".into(), |v| fmt_fwd(v).into()),
        "allow_agent_forwarding" => opt_b(m.allow_agent_forwarding),
        "gateway_ports" => m.gateway_ports.map_or("(inherit)".into(), |v| fmt_gw(v).into()),
        "permit_tty" => opt_b(m.permit_tty),
        "x11_forwarding" => opt_b(m.x11_forwarding),
        "permit_tunnel" => m.permit_tunnel.map_or("(inherit)".into(), |v| fmt_tun(v).into()),
        "force_command" => m.force_command.clone().unwrap_or_default(),
        "chroot_directory" => m.chroot_directory.clone().unwrap_or_default(),
        "permit_open" => list(&m.permit_open),
        "permit_listen" => list(&m.permit_listen),
        "max_sessions" => m.max_sessions.map(|n| n.to_string()).unwrap_or_default(),
        _ => String::new(),
    }
}

fn set_match_text(m: &mut MatchBlock, field: &str, raw: &str) -> Result<(), String> {
    let val = raw.trim();
    let opt = (!val.is_empty()).then(|| val.to_string());
    let opt_list = || {
        let v = split_list(val);
        (!v.is_empty()).then_some(v)
    };
    match field {
        "user" => m.user = opt_list(),
        "group" => m.group = opt_list(),
        "address" => m.address = opt_list(),
        "force_command" => m.force_command = opt,
        "chroot_directory" => m.chroot_directory = opt,
        "permit_open" => m.permit_open = opt_list(),
        "permit_listen" => m.permit_listen = opt_list(),
        "max_sessions" => {
            m.max_sessions = match opt {
                None => None,
                Some(s) => Some(s.parse::<usize>().map_err(|_| "max_sessions: expected a positive integer".to_string())?),
            };
        }
        _ => {}
    }
    Ok(())
}

fn cycle_opt_bool(v: &mut Option<bool>, fwd: bool) {
    *v = match (*v, fwd) {
        (None, true) => Some(true),
        (Some(true), true) => Some(false),
        (Some(false), true) => None,
        (None, false) => Some(false),
        (Some(false), false) => Some(true),
        (Some(true), false) => None,
    };
}

fn cycle_match_field(m: &mut MatchBlock, field: &str, fwd: bool) {
    match field {
        "refuse_connection" => cycle_opt_bool(&mut m.refuse_connection, fwd),
        "password_authentication" => cycle_opt_bool(&mut m.password_authentication, fwd),
        "permit_empty_passwords" => cycle_opt_bool(&mut m.permit_empty_passwords, fwd),
        "disable_forwarding" => cycle_opt_bool(&mut m.disable_forwarding, fwd),
        "allow_agent_forwarding" => cycle_opt_bool(&mut m.allow_agent_forwarding, fwd),
        "permit_tty" => cycle_opt_bool(&mut m.permit_tty, fwd),
        "x11_forwarding" => cycle_opt_bool(&mut m.x11_forwarding, fwd),
        "totp" => {
            m.totp = match m.totp {
                None => Some(Totp::Required),
                Some(Totp::Required) => Some(Totp::Optional),
                Some(Totp::Optional) => Some(Totp::Off),
                Some(Totp::Off) => None,
            };
        }
        "permit_root_login" => {
            m.permit_root_login = match m.permit_root_login {
                None => Some(PermitRootLogin::No),
                Some(PermitRootLogin::No) => Some(PermitRootLogin::ProhibitPassword),
                Some(PermitRootLogin::ProhibitPassword) => Some(PermitRootLogin::ForcedCommandsOnly),
                Some(PermitRootLogin::ForcedCommandsOnly) => Some(PermitRootLogin::Yes),
                Some(PermitRootLogin::Yes) => None,
            };
        }
        "allow_tcp_forwarding" => {
            m.allow_tcp_forwarding = match m.allow_tcp_forwarding {
                None => Some(Forwarding::No),
                Some(Forwarding::No) => Some(Forwarding::Local),
                Some(Forwarding::Local) => Some(Forwarding::Remote),
                Some(Forwarding::Remote) => Some(Forwarding::All),
                Some(Forwarding::All) => None,
            };
        }
        "gateway_ports" => {
            m.gateway_ports = match m.gateway_ports {
                None => Some(GatewayPorts::No),
                Some(GatewayPorts::No) => Some(GatewayPorts::ClientSpecified),
                Some(GatewayPorts::ClientSpecified) => Some(GatewayPorts::Yes),
                Some(GatewayPorts::Yes) => None,
            };
        }
        "permit_tunnel" => {
            m.permit_tunnel = match m.permit_tunnel {
                None => Some(PermitTunnel::No),
                Some(PermitTunnel::No) => Some(PermitTunnel::PointToPoint),
                Some(PermitTunnel::PointToPoint) => Some(PermitTunnel::Ethernet),
                Some(PermitTunnel::Ethernet) => Some(PermitTunnel::Yes),
                Some(PermitTunnel::Yes) => None,
            };
        }
        _ => {}
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split([' ', ',']).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

/// Splits on whitespace only, preserving commas inside `user@cidr1,cidr2` entries.
fn split_ws(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

fn fmt_totp(v: Totp) -> &'static str {
    match v {
        Totp::Off => "off",
        Totp::Optional => "optional",
        Totp::Required => "required",
    }
}
fn cycle_totp(v: Totp, fwd: bool) -> Totp {
    let all = [Totp::Optional, Totp::Required, Totp::Off];
    let i = all.iter().position(|x| *x == v).unwrap_or(0);
    all[(i + if fwd { 1 } else { all.len() - 1 }) % all.len()]
}

fn fmt_root(v: PermitRootLogin) -> &'static str {
    match v {
        PermitRootLogin::ProhibitPassword => "prohibit-password",
        PermitRootLogin::No => "no",
        PermitRootLogin::ForcedCommandsOnly => "forced-commands-only",
        PermitRootLogin::Yes => "yes",
    }
}
fn cycle_root(v: PermitRootLogin, fwd: bool) -> PermitRootLogin {
    let all = [PermitRootLogin::ProhibitPassword, PermitRootLogin::No, PermitRootLogin::ForcedCommandsOnly, PermitRootLogin::Yes];
    let i = all.iter().position(|x| *x == v).unwrap_or(0);
    all[(i + if fwd { 1 } else { all.len() - 1 }) % all.len()]
}

fn fmt_fwd(v: Forwarding) -> &'static str {
    match v {
        Forwarding::All => "yes",
        Forwarding::Local => "local",
        Forwarding::Remote => "remote",
        Forwarding::No => "no",
    }
}
fn cycle_fwd(v: Forwarding, fwd: bool) -> Forwarding {
    let all = [Forwarding::All, Forwarding::Local, Forwarding::Remote, Forwarding::No];
    let i = all.iter().position(|x| *x == v).unwrap_or(0);
    all[(i + if fwd { 1 } else { all.len() - 1 }) % all.len()]
}

fn fmt_gw(v: GatewayPorts) -> &'static str {
    match v {
        GatewayPorts::No => "no",
        GatewayPorts::ClientSpecified => "clientspecified",
        GatewayPorts::Yes => "yes",
    }
}
fn cycle_gw(v: GatewayPorts, fwd: bool) -> GatewayPorts {
    let all = [GatewayPorts::No, GatewayPorts::ClientSpecified, GatewayPorts::Yes];
    let i = all.iter().position(|x| *x == v).unwrap_or(0);
    all[(i + if fwd { 1 } else { all.len() - 1 }) % all.len()]
}

fn fmt_tun(v: PermitTunnel) -> &'static str {
    match v {
        PermitTunnel::No => "no",
        PermitTunnel::PointToPoint => "point-to-point",
        PermitTunnel::Ethernet => "ethernet",
        PermitTunnel::Yes => "yes",
    }
}
fn cycle_tun(v: PermitTunnel, fwd: bool) -> PermitTunnel {
    let all = [PermitTunnel::No, PermitTunnel::PointToPoint, PermitTunnel::Ethernet, PermitTunnel::Yes];
    let i = all.iter().position(|x| *x == v).unwrap_or(0);
    all[(i + if fwd { 1 } else { all.len() - 1 }) % all.len()]
}

/// Runs the interactive `qshd ui` editor for `path`.
pub fn run(cfg: ServerConfig, path: &Path) -> Result<()> {
    let mut app = App::new(cfg, path.to_path_buf());
    let mut terminal: DefaultTerminal = ratatui::init();
    let res = loop {
        if let Err(e) = terminal.draw(|f| app.draw(f)) {
            break Err(e.into());
        }
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(k) = event::read()? {
                if k.kind != KeyEventKind::Release && app.on_key(k) {
                    break Ok(());
                }
            }
        }
    };
    ratatui::restore();
    let _ = crossterm::execute!(std::io::stdout(), crossterm::cursor::Show);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn security_audit_catches_unsafe_settings() {
        let mut cfg = ServerConfig::default();
        assert!(security_audit(&cfg).is_empty(), "defaults must be secure");

        cfg.permit_empty_passwords = true;
        cfg.permit_root_login = PermitRootLogin::Yes;
        cfg.password_authentication = true;
        cfg.totp = Totp::Off;
        cfg.per_source_penalties.enabled = false;
        cfg.login_grace_time = 0;
        cfg.gateway_ports = GatewayPorts::Yes;
        cfg.x11_forwarding = true;
        cfg.x11_use_localhost = false;
        cfg.per_source_penalty_exempt_list = vec!["0.0.0.0/0".into()];

        let findings = security_audit(&cfg);
        assert!(findings.iter().any(|f| f.severity == Severity::Danger && f.field == "permit_empty_passwords"));
        assert!(findings.iter().any(|f| f.severity == Severity::Danger && f.field == "permit_root_login"));
        assert!(findings.iter().any(|f| f.severity == Severity::Danger && f.field == "x11_use_localhost"));
        assert!(findings.iter().any(|f| f.severity == Severity::Danger && f.field == "per_source_penalty_exempt_list"));
        assert!(findings.iter().any(|f| f.severity == Severity::Warn && f.field == "per_source_penalties"));
        assert!(findings.iter().any(|f| f.severity == Severity::Warn && f.field == "gateway_ports"));
    }

    #[test]
    fn minimal_serialization_roundtrips_with_match_blocks() {
        let cfg = ServerConfig {
            totp: Totp::Required,
            permit_root_login: PermitRootLogin::No,
            matches: vec![preset_sftp_jail()],
            ..Default::default()
        };

        let text = serialize_minimal(&cfg).unwrap();
        assert!(text.contains("totp = \"required\""), "{text}");
        assert!(text.contains("permit_root_login = \"no\""), "{text}");
        assert!(text.contains("[[match]]"), "{text}");
        assert!(!text.contains("max_connections"), "defaults should stay omitted");

        let parsed: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.totp, Totp::Required);
        assert_eq!(parsed.permit_root_login, PermitRootLogin::No);
        assert_eq!(parsed.matches.len(), 1);
        assert_eq!(parsed.matches[0].force_command.as_deref(), Some("internal-sftp"));
    }

    #[test]
    fn renders_tabs_and_live_danger_badge() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServerConfig { permit_empty_passwords: true, ..Default::default() };
        let mut app = App::new(cfg, dir.path().join("config.toml"));
        let screen = render(&mut app, 110, 26);
        assert!(screen.contains("qshd ui"), "{screen}");
        assert!(screen.contains("danger"), "{screen}");
        app.on_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        let screen = render(&mut app, 110, 26);
        assert!(screen.contains("SFTP-only jailed user"), "{screen}");
        // Digit 1 on Per-User tab must still switch back to Network, and Left/Right navigate tabs.
        app.on_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Network);
        app.on_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Matches);
        app.on_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Sessions);
        app.on_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        // Tiny terminal with popup open must not panic and must scroll to focused match field.
        app.on_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
        for _ in 0..19 {
            app.on_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        }
        let tiny = render(&mut app, 60, 10);
        assert!(tiny.contains("max_sessions"), "{tiny}");
    }

    #[test]
    fn save_creates_private_user_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qsh").join("qshd.toml");
        let cfg = ServerConfig { totp: Totp::Required, ..Default::default() };
        let mut app = App::new(cfg, path.clone());
        app.save().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn allow_users_preserves_comma_separated_cidrs() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(ServerConfig::default(), dir.path().join("qshd.toml"));
        app.set_text("allow_users", "alice@10.0.0.0/8,192.168.0.0/16 bob").unwrap();
        assert_eq!(app.cfg.allow_users, vec!["alice@10.0.0.0/8,192.168.0.0/16", "bob"]);
        assert!(app.set_text("listen", "[::]:0").is_err(), "port 0 rejected");
        assert!(app.set_text("http_path", "/bad?query").is_err(), "query in http_path rejected");
        assert!(app.set_text("http_path", "/").is_err(), "bare slash rejected");
        assert!(app.set_text("http_path", "/qshdpath").is_ok());
    }

    #[test]
    fn https_preset_toggles_clean_loopback_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(ServerConfig::default(), dir.path().join("qshd.toml"));
        app.on_key(KeyEvent::new(KeyCode::Char('H'), KeyModifiers::NONE));
        assert_eq!(app.cfg.http_path.as_deref(), Some("/qshdpath"));
        assert!(app.cfg.listen.ip().is_loopback());
        assert!(app.cfg.tcp);
        assert!(app.cfg.validate().is_ok());
        assert!(security_audit(&app.cfg).is_empty(), "preset must have zero warnings");
        let screen = render(&mut app, 110, 26);
        assert!(screen.contains("reverse_proxy h2c://127.0.0.1:4422"), "{screen}");
        // Toggle back off restores default listener.
        app.on_key(KeyEvent::new(KeyCode::Char('H'), KeyModifiers::NONE));
        assert!(app.cfg.http_path.is_none());
        assert_eq!(app.cfg.listen, ServerConfig::default().listen);
    }

    #[test]
    fn tunnel_only_preset_blocks_exec_files_agent_x11_and_streamlocal() {
        let p = preset_tunnel_only();
        assert!(p.force_command.is_some());
        assert_eq!(p.permit_tty, Some(false));
        assert_eq!(p.allow_tcp_forwarding, Some(Forwarding::All));
        assert_eq!(p.allow_stream_local_forwarding, Some(Forwarding::No));
        assert_eq!(p.allow_agent_forwarding, Some(false));
        assert_eq!(p.x11_forwarding, Some(false));
    }
}
