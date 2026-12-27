use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use qsh::config::ServerConfig;
use qsh::keys::{home_dir, qsh_dir, Identity};
#[cfg(unix)]
use qsh::server::helpers;
use qsh::server::{self, transfer};

/// qsh server: secure shell over QUIC (UDP) and TCP on the same port.
#[derive(Parser)]
#[command(name = "qshd", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// Config file (default /etc/qsh/config.toml as root, ~/.config/qsh/qshd.toml otherwise)
    #[arg(short = 'c', long, global = true)]
    config: Option<PathBuf>,

    /// Check the config file and the host key, then exit (like sshd -t)
    #[arg(short = 't', long = "test")]
    test: bool,

    /// Print the settings in effect and exit (like sshd -T); with -C, for one login
    #[arg(short = 'T', long = "print-config")]
    print_config: bool,

    /// The login -T shows settings for: user=NAME,addr=ADDRESS
    #[arg(short = 'C', value_name = "SPEC", requires = "print_config")]
    connection: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (default)
    Serve {
        /// Override the listen address, e.g. 0.0.0.0:4422
        #[arg(short, long)]
        listen: Option<std::net::SocketAddr>,
    },
    /// Create the host key if needed and print its fingerprint
    Init,
    /// Create a one-time pairing code for the current user
    Pair {
        /// Also show the client's command as a QR code (to scan with a phone)
        #[arg(long)]
        qr: bool,
        /// Address clients should use (default: this machine's host name)
        #[arg(long, value_name = "HOST")]
        host: Option<String>,
    },
    /// List the keys that may log in as the current user through qsh
    /// (~/.config/qsh/authorized_keys, where `qsh pair` adds them), or remove one
    Keys {
        /// Remove this key: its number in the list or its fingerprint
        #[arg(long, value_name = "N|SHA256:...")]
        remove: Option<String>,
    },
    /// Set up one-time codes (TOTP) as a second factor for the current user
    Totp {
        /// Replace an existing secret
        #[arg(long)]
        force: bool,
        /// Turn one-time codes off again
        #[arg(long, conflicts_with = "force")]
        disable: bool,
    },
    /// Interactive config editor for qshd (including per-user [[match]] rules and live security warnings)
    #[cfg(feature = "ui")]
    Ui,
    #[command(hide = true)]
    InternalRecv { path: String, name: String, size: u64, mode: String },
    #[command(hide = true)]
    InternalSend { path: String },
    #[command(hide = true)]
    InternalRecvResume { path: String, name: String, size: u64, mode: String },
    #[command(hide = true)]
    InternalSendFrom { path: String, offset: String, prefix: String },
    #[command(hide = true)]
    InternalPairTake,
    #[command(hide = true)]
    InternalAddKey { line: String },
    #[command(hide = true)]
    InternalConnect { host: String, port: u16 },
    #[command(hide = true)]
    InternalConnectUnix { path: String },
    #[command(hide = true)]
    InternalConnectFd { host: String, port: u16 },
    #[command(hide = true)]
    InternalConnectUdpFd { host: String, port: u16 },
    #[command(hide = true)]
    InternalConnectUnixFd { path: String },
    #[command(hide = true)]
    InternalTunFd { kind: String, unit: String },
    #[command(hide = true)]
    InternalListenUnix { path: String, mask: String, unlink: String },
    #[command(hide = true)]
    InternalListenTcpFd { addr: String },
    #[command(hide = true)]
    InternalListenUdpFd { addr: String },
    #[command(hide = true)]
    InternalUntar { path: String, name: String },
    #[command(hide = true)]
    InternalTar { path: String },
    #[command(hide = true)]
    InternalGlob { pattern: String },
}

#[cfg(unix)]
fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

/// qshd on Windows serves only its own user: like a non-root qshd.
#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

/// The name of the user qshd runs as.
fn user_name() -> Result<String> {
    #[cfg(unix)]
    return Ok(nix::unistd::User::from_uid(nix::unistd::getuid())?.context("unknown user")?.name);
    #[cfg(not(unix))]
    return std::env::var("USERNAME").context("unknown user (USERNAME)");
}

fn host_name() -> Result<String> {
    #[cfg(unix)]
    return Ok(nix::unistd::gethostname()?.to_string_lossy().into_owned());
    #[cfg(not(unix))]
    return std::env::var("COMPUTERNAME").context("unknown host name (COMPUTERNAME)");
}

fn config_dir() -> Result<PathBuf> {
    Ok(if is_root() { PathBuf::from("/etc/qsh") } else { qsh_dir(&home_dir()?) })
}

/// The commented template a missing default config is created from.
const CONFIG_TEMPLATE: &str = include_str!("../../../contrib/qshd.toml");

/// Creates the default config from [`CONFIG_TEMPLATE`] if there is none, so
/// there is a file to look at and change (it changes nothing: everything in
/// it is commented out). Readable by all in /etc/qsh, like sshd_config.
fn create_default_config(path: Option<&PathBuf>) -> Result<()> {
    use std::io::Write;
    if path.is_some() {
        return Ok(());
    }
    let dir = config_dir()?;
    let file = dir.join(if is_root() { "config.toml" } else { "qshd.toml" });
    if file.exists() {
        return Ok(());
    }
    if is_root() {
        open_system_dir(&dir)?;
    } else {
        qsh::keys::create_private_dir(&dir)?;
    }
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, if is_root() { 0o644 } else { 0o600 });
    match open.open(&file) {
        Ok(mut f) => {
            f.write_all(CONFIG_TEMPLATE.as_bytes())?;
            eprintln!("Created {} (all settings commented out at their defaults)", file.display());
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(anyhow::Error::from(e).context(format!("cannot create {}", file.display()))),
    }
}

/// The system service's config.
const SYSTEM_CONFIG: &str = "/etc/qsh/config.toml";

/// The config file: `-c`, or the default for root or this user.
fn config_path(path: Option<PathBuf>) -> Result<PathBuf> {
    match path {
        Some(p) => Ok(p),
        None => Ok(config_dir()?.join(if is_root() { "config.toml" } else { "qshd.toml" })),
    }
}

/// Loads the config: it, the host key path, the config path and whether it
/// was found. A missing file is an error when `required` (given with `-c`,
/// or a reload); otherwise the defaults.
fn load_config(path: Option<PathBuf>, required: bool) -> Result<(ServerConfig, PathBuf, PathBuf, bool)> {
    let dir = config_dir()?;
    let required = required || path.is_some();
    let path = config_path(path)?;
    let (cfg, found) = match required {
        true => (ServerConfig::load(&path)?, true),
        false => ServerConfig::load_optional(&path)?.map_or((ServerConfig::default(), false), |c| (c, true)),
    };
    // The same validation runs on startup, -t/-T and before a reload
    // replaces the active configuration.
    server::validate_trust_files(&cfg)?;
    let key = cfg.host_key.clone().unwrap_or_else(|| dir.join("host_ed25519"));
    let mut cfg = cfg;
    if cfg.host_certificate.is_none() {
        // OpenSSH's naming: the certificate for `key` is `key-cert.pub`.
        let default = PathBuf::from(format!("{}-cert.pub", key.display()));
        cfg.host_certificate = default.exists().then_some(default);
    }
    Ok((cfg, key, path, found))
}

/// `/etc/qsh` is readable by all, like `/etc/ssh`: the config and the
/// public host key are no secrets, and the private key file is private
/// itself. (Older qshd made it private as a whole, so that nothing but
/// root could read the config, nor `qsh copy-id` the public key.)
#[cfg(not(unix))]
fn open_system_dir(_dir: &std::path::Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn open_system_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !is_root() || dir != std::path::Path::new("/etc/qsh") {
        return Ok(());
    }
    match std::fs::metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(m) if m.permissions().mode() & 0o777 == 0o700 => {
            // Only what is meant to be read: files (and directories) that
            // only the private directory kept from others stay out of reach.
            let exposed = std::fs::read_dir(dir)?.filter_map(Result::ok).find(|e| {
                let public = e.file_name().to_str().is_some_and(|n| n.ends_with(".pub") || n == "config.toml");
                let open = e.path().symlink_metadata().map_or(true, |m| m.file_type().is_symlink() || m.permissions().mode() & 0o077 != 0);
                open && !public
            });
            if let Some(e) = exposed {
                eprintln!("{} stays private: {} is not private itself (chmod 600 it to let the config be read)", dir.display(), e.path().display());
                return Ok(());
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
            eprintln!("{} is readable by all now, like /etc/ssh (the private host key stays private)", dir.display());
        }
        _ => {}
    }
    Ok(())
}

fn host_key(path: &std::path::Path) -> Result<Identity> {
    if let Some(dir) = path.parent() {
        open_system_dir(dir)?;
    }
    let (id, created) = Identity::load_or_generate(path, "qshd host key")?;
    if created {
        eprintln!("Generated host key {}", path.display());
    }
    Ok(id)
}

pub fn main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if qsh::platform::is_broken_pipe_print(info) {
            std::process::exit(141);
        }
        default_hook(info);
    }));
    // Switching to a user before running their program (see `User::launch`).
    let argv = qsh::platform::args_or_exit("qshd");
    #[cfg(unix)]
    if argv.get(1).map(String::as_str) == Some(helpers::BECOME) {
        let Err(e) = helpers::become_user(&argv[2..]);
        eprintln!("qshd: {e:#}");
        std::process::exit(126);
    }
    // The built-in SFTP server, started like a program (macOS runs it this way).
    #[cfg(unix)]
    if argv.get(1).map(String::as_str) == Some(server::INTERNAL_SFTP) {
        if let Err(e) = helpers::run_internal(server::INTERNAL_SFTP, &argv[2..]) {
            eprintln!("qshd: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if argv.get(1).map(String::as_str) == Some(server::INTERNAL_SFTP) {
        if let Err(e) = server::run_sftp(&argv[2..]) {
            eprintln!("qshd: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    let cli = match argv.get(1).map(String::as_str) {
        // A helper started through the user's shell: the real arguments are in the environment.
        #[cfg(unix)]
        Some(helpers::HELPER_FROM_ENV) => {
            let args = std::env::var(helpers::HELPER_ARGS).ok().and_then(|a| helpers::decode_args(&a));
            let Some(args) = args.filter(|a| a.first().is_some_and(|c| c.starts_with("internal-"))) else {
                eprintln!("qshd: bad helper arguments");
                std::process::exit(2);
            };
            Cli::parse_from(std::iter::once("qshd".to_string()).chain(args))
        }
        _ => Cli::parse(),
    };
    if cli.test || cli.print_config {
        let result = check_config(cli.config, cli.print_config, cli.connection.as_deref());
        if let Err(e) = result {
            eprintln!("qshd: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    let result = match cli.cmd {
        Some(Cmd::InternalRecv { path, name, size, mode }) => transfer::recv(&path, &name, size, &mode),
        Some(Cmd::InternalSend { path }) => transfer::send(&path),
        Some(Cmd::InternalRecvResume { path, name, size, mode }) => transfer::recv_resume(&path, &name, size, &mode),
        Some(Cmd::InternalSendFrom { path, offset, prefix }) => transfer::send_from(&path, &offset, &prefix),
        Some(Cmd::InternalPairTake) => transfer::pair_take(),
        Some(Cmd::InternalAddKey { line }) => transfer::add_key(&line),
        Some(Cmd::InternalUntar { path, name }) => transfer::untar(&path, &name),
        Some(Cmd::InternalTar { path }) => transfer::tar(&path),
        Some(Cmd::InternalGlob { pattern }) => transfer::glob(&pattern),
        #[cfg(not(unix))]
        Some(
            Cmd::InternalConnect { .. }
            | Cmd::InternalConnectUnix { .. }
            | Cmd::InternalConnectFd { .. }
            | Cmd::InternalConnectUdpFd { .. }
            | Cmd::InternalConnectUnixFd { .. }
            | Cmd::InternalTunFd { .. }
            | Cmd::InternalListenUnix { .. }
            | Cmd::InternalListenTcpFd { .. }
            | Cmd::InternalListenUdpFd { .. },
        ) => Err(anyhow::anyhow!("not available on Windows")),
        #[cfg(unix)]
        Some(Cmd::InternalConnect { host, port }) => helpers::connect(&host, port),
        #[cfg(unix)]
        Some(Cmd::InternalConnectUnix { path }) => helpers::connect_unix(&path),
        #[cfg(unix)]
        Some(Cmd::InternalConnectFd { host, port }) => helpers::connect_fd(&host, port),
        #[cfg(unix)]
        Some(Cmd::InternalConnectUdpFd { host, port }) => helpers::connect_udp_fd(&host, port),
        #[cfg(unix)]
        Some(Cmd::InternalConnectUnixFd { path }) => helpers::connect_unix_fd(&path),
        #[cfg(unix)]
        Some(Cmd::InternalTunFd { kind, unit }) => helpers::tun_fd(&kind, &unit),
        #[cfg(unix)]
        Some(Cmd::InternalListenUnix { path, mask, unlink }) => helpers::listen_unix(&path, &mask, &unlink),
        #[cfg(unix)]
        Some(Cmd::InternalListenTcpFd { addr }) => helpers::listen_tcp_fd(&addr),
        #[cfg(unix)]
        Some(Cmd::InternalListenUdpFd { addr }) => helpers::listen_udp_fd(&addr),
        Some(Cmd::Init) => init(cli.config),
        Some(Cmd::Pair { qr, host }) => pair(cli.config, qr, host),
        Some(Cmd::Totp { force, disable }) => totp(force, disable),
        Some(Cmd::Keys { remove }) => keys(remove),
        #[cfg(feature = "ui")]
        Some(Cmd::Ui) => ui(cli.config),
        Some(Cmd::Serve { listen }) => serve(cli.config, listen),
        None => serve(cli.config, None),
    };
    if let Err(e) = result {
        eprintln!("qshd: {e:#}");
        std::process::exit(1);
    }
}

/// `qshd -t` / `-T`: loads the config (and host key) like the server would.
fn check_config(config: Option<PathBuf>, print: bool, connection: Option<&str>) -> Result<()> {
    let given = config.is_some();
    let (cfg, key_path, path, found) = load_config(config, false)?;
    if found {
        eprintln!("qshd: read {}", path.display());
    } else {
        eprintln!("qshd: {} not found, using the defaults", path.display());
    }
    if !is_root() && !given && std::path::Path::new(SYSTEM_CONFIG).exists() {
        // Not -c: the checks would be for this user, not for root (passwords, chroot, the host key).
        eprintln!("qshd: note: the system service reads {SYSTEM_CONFIG}; check it with sudo qshd -t");
    }
    let host = key_path.exists().then(|| Identity::load(&key_path).with_context(|| format!("host key {}", key_path.display()))).transpose()?;
    for problem in server::config_problems(&cfg, host.as_ref()) {
        eprintln!("qshd: warning: {problem}");
    }
    for line in cfg.match_overrides() {
        eprintln!("qshd: {line}");
    }
    let without = qsh::config::ServerConfig::built_without();
    if !without.is_empty() {
        eprintln!("qshd: built without {} (forced off, whatever the config says)", without.join(", "));
    }
    if cfg!(feature = "hardened") {
        eprintln!("qshd: hardened build: stricter defaults for what the config does not set (`qshd -T` shows them)");
    }
    if !print {
        return Ok(());
    }
    let cfg = match connection {
        None => cfg,
        Some(spec) => {
            let (mut user, mut addr) = (None, None);
            for part in spec.split(',') {
                match part.split_once('=') {
                    Some(("user", v)) => user = Some(v.to_string()),
                    Some(("addr", v)) => addr = Some(v.parse::<std::net::IpAddr>().with_context(|| format!("bad address {v:?}"))?),
                    Some(("host" | "laddr" | "lport" | "rdomain", _)) => {}
                    _ => anyhow::bail!("bad -C {part:?} (user=NAME,addr=ADDRESS)"),
                }
            }
            let user = user.context("-C needs user=NAME")?;
            // Like sshd: guessing an address would show the wrong blocks.
            if let (None, Some(what)) = (addr, cfg.needs_address()) {
                anyhow::bail!("give addr= in -C: {what} tests the address");
            }
            let addr = addr.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into());
            let (login, verdict) = server::check_login(&cfg, &user, addr);
            if let Some(reason) = verdict {
                println!("# {user} may not log in: {reason}");
            }
            login
        }
    };
    print!("{}", cfg.dump()?);
    Ok(())
}

fn init(config: Option<PathBuf>) -> Result<()> {
    create_default_config(config.as_ref())?;
    let (cfg, key_path, _, _) = load_config(config, false)?;
    let id = host_key(&key_path)?;
    println!("Host key:    {}", key_path.display());
    println!("Fingerprint: {}", id.public().fingerprint());
    println!("Listening:   {} ({})", cfg.listen, if cfg.http_path.is_some() { "HTTP/2 backend" } else if cfg.tcp { "UDP + TCP" } else { "UDP only" });
    Ok(())
}

fn pair(config: Option<PathBuf>, qr: bool, host: Option<String>) -> Result<()> {
    if !cfg!(feature = "pair") {
        bail!("this qshd was built without pairing (the `pair` feature); add keys to authorized_keys instead");
    }
    let (cfg, ..) = load_config(config, false)?;
    let given = host.is_some();
    let host = match host {
        // Only what a host name or address can contain: the command below is
        // meant to be pasted into a shell.
        Some(h) if h.is_empty() || h.starts_with('-') || !h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]%".contains(c)) => {
            anyhow::bail!("invalid host {h:?} (a host name or IP address)")
        }
        Some(h) => h,
        None => host_name()?,
    };
    // An IPv6 address needs brackets, or its colons would read as a port.
    let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
    let code = qsh::pair::create_pending(&home_dir()?)?;
    let user = user_name()?;
    let port = match cfg.listen.port() {
        qsh::DEFAULT_PORT => String::new(),
        p => format!(" -p {p}"),
    };
    // The code is typed when asked: on the command line other local users
    // of the client could read it. The QR code is for a phone, so it has it.
    let command = format!("qsh pair{port} {user}@{host} {code}");
    println!("Pairing code: {code}  (single use, valid {} minutes)", qsh::pair::CODE_TTL.as_secs() / 60);
    println!("On the client run this and type the code when asked:");
    println!("  qsh pair{port} {user}@{host}");
    if !given && (!host.contains('.') || host == "localhost") {
        println!("(If the client cannot find {host:?} by that name, use --host with this machine's address.)");
    }
    if qr {
        // The QR code holds just the command: a phone's camera shows it as
        // text to copy into a terminal (e.g. Termux).
        println!("\nOr scan this and paste the text into a terminal:\n");
        print!("{}", qsh::totp::qr_text(&command)?);
    }
    Ok(())
}

/// `qshd keys`: the keys in qsh's own authorized_keys, read as logins read
/// them (options, any key type, `cert-authority`), so every key that can
/// log in is listed and can be removed.
fn keys(remove: Option<String>) -> Result<()> {
    use ssh_key::HashAlg;
    let path = qsh_dir(&home_dir()?).join("authorized_keys");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(anyhow::Error::from(e).context(format!("cannot read {}", path.display()))),
    };
    let fingerprint = |k: &ssh_key::public::KeyData| ssh_key::PublicKey::from(k.clone()).fingerprint(HashAlg::Sha256).to_string();
    let lines: Vec<(usize, qsh::authkeys::AuthorizedKey)> =
        text.lines().enumerate().filter_map(|(i, l)| qsh::authkeys::parse_line(l).ok().flatten().map(|e| (i, e))).collect();
    // One entry per key: a key on several lines is one key to remove.
    let mut keys: Vec<&ssh_key::public::KeyData> = Vec::new();
    for (_, e) in &lines {
        if !keys.contains(&&e.key) {
            keys.push(&e.key);
        }
    }
    let Some(which) = remove else {
        if keys.is_empty() {
            println!("No keys in {} yet (`qshd pair` adds one).", path.display());
            return Ok(());
        }
        for (n, key) in keys.iter().enumerate() {
            let mine: Vec<&(usize, qsh::authkeys::AuthorizedKey)> = lines.iter().filter(|(_, e)| &e.key == *key).collect();
            let mut notes = Vec::new();
            if mine.iter().any(|(_, e)| e.cert_authority) {
                notes.push("cert-authority");
            }
            if mine.len() > 1 {
                notes.push("on several lines");
            }
            // The words after the key's type and data (shown only).
            let words: Vec<&str> = text.lines().nth(mine[0].0).unwrap_or("").split_whitespace().collect();
            let comment = words.iter().position(|w| *w == key.algorithm().as_str()).and_then(|i| words.get(i + 2..)).map(|r| r.join(" ")).unwrap_or_default();
            let notes = if notes.is_empty() { String::new() } else { format!("  [{}]", notes.join(", ")) };
            println!("{:>3}  {}  {}  {comment}{notes}", n + 1, fingerprint(key), key.algorithm());
        }
        println!("Remove one with: qshd keys --remove N");
        println!("(Keys in ~/.ssh/authorized_keys are not listed: qshd reads that file only with use_ssh_authorized_keys.)");
        return Ok(());
    };
    let by_number = which.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).and_then(|n| keys.get(n));
    let pick = by_number.or_else(|| keys.iter().find(|k| { let f = fingerprint(k); f == which || f.strip_prefix("SHA256:") == Some(which.as_str()) }));
    let Some(&key) = pick else { anyhow::bail!("no key {which:?} in {} (see `qshd keys`)", path.display()) };
    let gone: Vec<usize> = lines.iter().filter(|(_, e)| &e.key == key).map(|(i, _)| *i).collect();
    let kept: String = text.lines().enumerate().filter(|(i, _)| !gone.contains(i)).map(|(_, l)| format!("{l}\n")).collect();
    qsh::platform::replace_file(&path, kept.as_bytes()).with_context(|| format!("cannot write {}", path.display()))?;
    let lines_note = if gone.len() > 1 { format!(" ({} lines)", gone.len()) } else { String::new() };
    println!("Removed {}{lines_note}. Sessions already open with it go on until they end.", fingerprint(key));
    Ok(())
}

/// `qshd totp`: creates a secret, shows it as a QR code for an authenticator
/// app, and stores it once a code from the app has been typed back.
fn totp(force: bool, disable: bool) -> Result<()> {
    use std::io::{BufRead, Write};
    use qsh::totp;
    let home = home_dir()?;
    let path = totp::secret_path(&home);
    if disable {
        match std::fs::remove_file(&path) {
            Ok(()) => println!("One-time codes are turned off for this account."),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("One-time codes were not set up."),
            Err(e) => return Err(e).with_context(|| format!("cannot remove {}", path.display())),
        }
        return Ok(());
    }
    if path.exists() && !force {
        anyhow::bail!("one-time codes are already set up ({}); use --force to replace the secret or --disable to turn them off", path.display());
    }
    let mut secret = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
    let user = user_name()?;
    let host = host_name()?;
    let uri = totp::uri(&secret, &format!("{user}@{host}"));
    println!("Scan this with an authenticator app (or enter the key by hand):\n");
    print!("{}", totp::qr_text(&uri)?);
    let key = totp::base32_encode(&secret);
    let grouped: Vec<String> = key.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    println!("\nKey: {}\n{uri}\n", grouped.join(" "));
    let stdin = std::io::stdin();
    for _ in 0..3 {
        print!("Code from the app (to confirm): ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        if stdin.lock().read_line(&mut answer)? == 0 {
            anyhow::bail!("not confirmed; nothing was changed");
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        if totp::verify(&secret, &answer, now, None).is_some() {
            qsh::keys::create_private_dir(path.parent().context("bad path")?)?;
            let tmp = path.with_extension("new");
            let _ = std::fs::remove_file(&tmp);
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&tmp)?;
            writeln!(f, "{key}")?;
            drop(f);
            std::fs::rename(&tmp, &path)?;
            println!("Done: logins to this account now ask for a one-time code after the key.");
            return Ok(());
        }
        println!("That code does not match; check the clock on both devices and try again.");
    }
    anyhow::bail!("not confirmed; nothing was changed")
}

fn serve(config: Option<PathBuf>, listen: Option<std::net::SocketAddr>) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("QSHD_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("qsh=info")),
        )
        .with_writer(std::io::stderr)
        .init();
    qsh::platform::raise_fd_limit();
    create_default_config(config.as_ref())?;
    let (mut cfg, key_path, path, found) = load_config(config.clone(), false)?;
    if !found {
        tracing::info!("no config at {}, using the defaults", path.display());
    }
    if let Some(l) = listen {
        cfg.listen = l;
    }
    // On a reload a missing file is an error: the old config stays.
    let reload: server::Reload = Box::new(move || {
        let (mut cfg, ..) = load_config(config.clone(), true)?;
        if let Some(l) = listen {
            cfg.listen = l;
        }
        Ok(cfg)
    });
    let host = host_key(&key_path)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        for problem in server::config_problems(&cfg, Some(&host)) {
            tracing::warn!("{problem}");
        }
        for line in cfg.match_overrides() {
            tracing::info!("{line}");
        }
        let listener = server::bind(&cfg, &host).await?;
        let who = match (is_root(), user_name()) {
            (true, _) => "any user can log in".to_string(),
            (false, Ok(name)) => format!("only {name} can log in (qshd is not root)"),
            (false, Err(_)) => "only this user can log in (qshd is not root)".to_string(),
        };
        let access = if cfg.http_path.is_some() { "local reverse proxy only" } else { "the firewall must let it in" };
        tracing::info!(
            "listening on {} ({}; {access}), host key {}; {who}",
            listener.local_addr()?,
            listener.transports(),
            host.public().fingerprint()
        );
        server::serve(listener, cfg, &host, Some(reload)).await
    })
}

#[cfg(feature = "ui")]
fn ui(config: Option<PathBuf>) -> Result<()> {
    let path = config_path(config)?;
    let cfg = ServerConfig::load_optional(&path)?.unwrap_or_default();
    server::tui::run(cfg, &path)
}
