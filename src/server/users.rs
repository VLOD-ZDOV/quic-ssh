//! Target-user lookup and privilege dropping for spawned processes.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use nix::unistd::{geteuid, Gid, User as PwUser};

/// Only Linux has the shadow database (Android has no other accounts to expire;
/// macOS keeps account policy in Directory Services, which PAM would consult).
#[cfg(not(target_os = "linux"))]
fn account_expired(_name: &str) -> bool {
    false
}

/// Whether the account's expiry date (`chage -E`, `usermod -e`) has passed,
/// checked the way pam_unix does: the shadow entry's expiry day is set and
/// today is on or after it. Without a readable entry the account counts as
/// not expired. (Read from /etc/shadow, as static builds' libc does too.)
#[cfg(target_os = "linux")]
fn account_expired(name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string("/etc/shadow") else { return false };
    shadow_expired(&text, name, today())
}

/// Field `i` of `name`'s shadow entry as a number (unset: `None`).
#[cfg(target_os = "linux")]
fn shadow_field(shadow: &str, name: &str, i: usize) -> Option<i64> {
    shadow
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.first() == Some(&name))
        .and_then(|f| f.get(i).and_then(|e| e.parse::<i64>().ok()))
        .filter(|v| *v >= 0)
}

/// The account has expired (`chage -E`), or its password expired longer
/// than the inactivity period (`chage -I`) ago, which locks it like pam_unix.
#[cfg(target_os = "linux")]
fn shadow_expired(shadow: &str, name: &str, today: i64) -> bool {
    let field = |i| shadow_field(shadow, name, i);
    let expired = field(7).is_some_and(|expire| today >= expire);
    let inactive = match (field(2).filter(|c| *c > 0), field(4), field(6)) {
        (Some(changed), Some(max), Some(inact)) => today - changed > max.saturating_add(inact),
        _ => false,
    };
    expired || inactive
}

/// The password has expired (`chage -M`) or must be changed (`chage -d 0`).
#[cfg(target_os = "linux")]
fn shadow_password_expired(shadow: &str, name: &str, today: i64) -> bool {
    match (shadow_field(shadow, name, 2), shadow_field(shadow, name, 4)) {
        (Some(0), _) => true,
        (Some(changed), Some(max)) => today - changed > max,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| (d.as_secs() / 86400) as i64).unwrap_or(0)
}

/// Whether `name`'s password may no longer be used to log in (see
/// `shadow_password_expired`).
#[cfg(target_os = "linux")]
pub fn password_expired(name: &str) -> bool {
    std::fs::read_to_string("/etc/shadow").is_ok_and(|text| shadow_password_expired(&text, name, today()))
}

#[cfg(not(target_os = "linux"))]
pub fn password_expired(_name: &str) -> bool {
    false
}

/// The password hash of `name` in /etc/shadow (readable by root only).
#[cfg(target_os = "linux")]
pub fn shadow_hash(name: &str) -> Option<String> {
    let text = std::fs::read_to_string("/etc/shadow").ok()?;
    text.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.first() == Some(&name)).and_then(|f| f.get(1).map(|h| h.to_string()))
}

#[cfg(target_os = "linux")]
fn shadow_locked(shadow: &str, name: &str) -> bool {
    shadow
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.first() == Some(&name))
        .and_then(|f| f.get(1).copied())
        // Bare `!`/`!!` (fresh `useradd`) and `*` (key-only accounts) mean no
        // password is set; `!` followed by a hash/marker (`passwd -l`,
        // `usermod -L`) or `*LK*` means the account was explicitly locked.
        .is_some_and(|h| (h.starts_with('!') && !h.trim_start_matches('!').is_empty()) || h.starts_with("*LK*"))
}

/// Whether `name` was explicitly locked in `/etc/shadow` (`!<hash>`, `!*`,
/// `*LK*`), checked when `use_pam = false` so locked accounts cannot still log
/// in with SSH keys while passwordless key-only accounts (`!`, `!!`, `*`) work.
#[cfg(target_os = "linux")]
pub fn account_locked(name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string("/etc/shadow") else { return false };
    shadow_locked(&text, name)
}

#[cfg(not(target_os = "linux"))]
pub fn account_locked(_name: &str) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn shadow_hash(_name: &str) -> Option<String> {
    None
}

/// The user's groups, including `gid` (resolved before starting processes).
#[cfg(not(target_vendor = "apple"))]
fn group_list(name: &str, gid: Gid) -> Result<Vec<libc::gid_t>> {
    let cname = std::ffi::CString::new(name)?;
    Ok(nix::unistd::getgrouplist(&cname, gid)?.into_iter().map(Gid::as_raw).collect())
}

/// macOS resolves group membership dynamically (Directory Services): a
/// process does not need its supplementary groups for access checks.
#[cfg(target_vendor = "apple")]
fn group_list(_name: &str, _gid: Gid) -> Result<Vec<libc::gid_t>> {
    Ok(Vec::new())
}

/// What `internal-become` does before it runs a session's program, as the
/// user: show the last login and /etc/motd (unless `~/.hushlogin` exists),
/// then run `~/.ssh/rc` or `/etc/ssh/sshrc`, like sshd.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Prelude {
    /// Run an rc file: `~/.ssh/rc` (if `user_rc`) or `/etc/ssh/sshrc`.
    pub rc: bool,
    /// `~/.ssh/rc` may run, through this shell (the user's, like sshd's
    /// `$SHELL -c '/bin/sh .ssh/rc'`, so restricted shells refuse it).
    pub user_rc: Option<String>,
    /// X11 forwarding: the xauth display name, protocol and fake cookie,
    /// given to the rc file on stdin or added with xauth.
    pub x11: Option<(String, String, String)>,
    pub xauth: Option<String>,
    pub motd: bool,
    /// "Last login: ..." line.
    pub last_login: Option<String>,
    /// `chroot_directory`, with its tokens replaced.
    pub chroot: Option<PathBuf>,
    /// `use_pam`: the PAM service, the client's address and the account
    /// that logged in, for a PAM session around the program (see
    /// `pam::run_session`).
    pub pam: Option<(String, String, String)>,
}

impl Prelude {
    pub fn is_empty(&self) -> bool {
        *self == Prelude::default()
    }

    /// The value of [`PRELUDE_ENV`] (`-` for nothing).
    fn encode(&self) -> String {
        if self.is_empty() {
            return "-".into();
        }
        let mut items = Vec::new();
        if self.rc {
            items.push("rc".to_string());
        }
        if let Some(shell) = &self.user_rc {
            items.push(format!("user_rc={shell}"));
        }
        if let Some((display, proto, cookie)) = &self.x11 {
            items.push(format!("x11={display} {proto} {cookie}"));
        }
        if let Some(x) = &self.xauth {
            items.push(format!("xauth={x}"));
        }
        if self.motd {
            items.push("motd".to_string());
        }
        if let Some(l) = &self.last_login {
            items.push(format!("last={l}"));
        }
        if let Some(c) = &self.chroot {
            items.push(format!("chroot={}", c.display()));
        }
        if let Some((service, rhost, user)) = &self.pam {
            items.push(format!("pam={service} {rhost} {user}"));
        }
        encode_args(&items)
    }

    pub fn decode(arg: &str) -> Option<Prelude> {
        let mut p = Prelude::default();
        if arg == "-" {
            return Some(p);
        }
        for item in decode_args(arg)? {
            match item.as_str() {
                "rc" => p.rc = true,
                _ if item.starts_with("user_rc=") => p.user_rc = Some(item["user_rc=".len()..].to_string()),
                _ if item.starts_with("x11=") => {
                    let mut f = item["x11=".len()..].split(' ').map(str::to_string);
                    p.x11 = Some((f.next()?, f.next()?, f.next()?));
                }
                _ if item.starts_with("xauth=") => p.xauth = Some(item["xauth=".len()..].to_string()),
                "motd" => p.motd = true,
                _ if item.starts_with("chroot=") => p.chroot = Some(PathBuf::from(&item["chroot=".len()..])),
                _ if item.starts_with("pam=") => {
                    let mut f = item["pam=".len()..].splitn(3, ' ').map(str::to_string);
                    p.pam = Some((f.next()?, f.next()?, f.next()?));
                }
                _ => p.last_login = Some(item.strip_prefix("last=")?.to_string()),
            }
        }
        Some(p)
    }
}

/// A user sessions run as.
#[derive(Clone, Debug)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
    groups: Vec<libc::gid_t>,
    /// True when the server runs as root and must switch to this user.
    switch: bool,
    /// Where this login's programs and file transfers are confined
    /// (`chroot_directory`), set once the login is accepted.
    pub chroot: Option<PathBuf>,
}

impl User {
    /// Resolves `name`. A non-root server can only serve its own user.
    pub fn lookup(name: &str) -> Result<User> {
        let pw = PwUser::from_name(name)?.with_context(|| format!("no such user {name:?}"))?;
        let switch = geteuid().is_root();
        let home = if switch {
            pw.dir.clone()
        } else {
            if pw.uid != geteuid() {
                bail!("server runs unprivileged and cannot log in other users ({name:?})");
            }
            // Same home the rest of this process (and `qshd pair`) uses.
            crate::keys::home_dir()?
        };
        if switch && account_expired(name) {
            bail!("account {name:?} has expired");
        }
        let groups = if switch { group_list(name, pw.gid)? } else { Vec::new() };
        let shell = if pw.shell.as_os_str().is_empty() { PathBuf::from("/bin/sh") } else { pw.shell };
        Ok(User {
            name: pw.name,
            uid: pw.uid.as_raw(),
            gid: pw.gid.as_raw(),
            home,
            shell,
            groups,
            switch,
            chroot: None,
        })
    }

    /// Names of the user's groups (for allow_groups and `[[match]]`).
    /// Blocks on NSS lookups.
    pub fn group_names(&self) -> Vec<String> {
        let gid = Gid::from_raw(self.gid);
        let mut gids = if self.groups.is_empty() { group_list(&self.name, gid).unwrap_or_default() } else { self.groups.clone() };
        if !gids.contains(&self.gid) {
            gids.insert(0, self.gid);
        }
        gids.into_iter().filter_map(|g| nix::unistd::Group::from_gid(Gid::from_raw(g)).ok().flatten()).map(|g| g.name).collect()
    }

    /// True when the server runs as root and switches to this user.
    pub fn switches(&self) -> bool {
        self.switch
    }

    /// Base environment for the user's processes.
    pub fn env(&self) -> Vec<(String, String)> {
        let path = if self.uid == 0 {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        } else {
            "/usr/local/bin:/usr/bin:/bin"
        };
        let mut env = vec![
            ("HOME".into(), self.home.to_string_lossy().into_owned()),
            ("USER".into(), self.name.clone()),
            ("LOGNAME".into(), self.name.clone()),
            ("SHELL".into(), self.shell.to_string_lossy().into_owned()),
            ("PATH".into(), path.into()),
        ];
        env.extend(self.runtime_env());
        env
    }

    /// What pam_systemd gives an sshd session: the user's runtime directory
    /// and session bus, so `systemctl --user` and the like work. Only if
    /// systemd made the directory for this user (a login or linger).
    fn runtime_env(&self) -> Vec<(String, String)> {
        use std::os::unix::fs::MetadataExt;
        let dir = PathBuf::from(format!("/run/user/{}", self.uid));
        if self.chroot.is_some() || !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && m.uid() == self.uid) {
            return Vec::new();
        }
        let mut env = vec![("XDG_RUNTIME_DIR".to_string(), dir.to_string_lossy().into_owned())];
        let bus = dir.join("bus");
        if std::fs::symlink_metadata(&bus).is_ok_and(|m| m.uid() == self.uid) {
            env.push(("DBUS_SESSION_BUS_ADDRESS".into(), format!("unix:path={}", bus.display())));
        }
        env
    }

    /// `-bash`-style argv[0] that makes the shell a login shell.
    pub fn login_arg0(&self) -> String {
        let base = self.shell.file_name().map(|s| s.to_string_lossy()).unwrap_or_default();
        format!("-{base}")
    }

    /// How to start `program` as this user: itself, or, when the server
    /// runs as root, through `qshd internal-become` (see
    /// [`super::helpers::become_user`]), which switches to the user in a
    /// process of its own and then runs it. `arg0` replaces the program's
    /// argv[0] (a login shell's `-bash`); `tty` hands the terminal on stdin
    /// to the user.
    /// `prelude`: for sessions; it needs `internal-become` even when the
    /// server does not switch users.
    /// `scope`: a session, which goes into a systemd scope of its own when
    /// [`set_session_scope`] turned that on; the third value says it did.
    fn launch(&self, program: &std::ffi::OsStr, arg0: Option<&str>, tty: bool, prelude: &Prelude, scope: bool) -> (std::ffi::OsString, Vec<std::ffi::OsString>, bool) {
        if !self.wraps(program, prelude) {
            return (program.to_owned(), Vec::new(), false);
        }
        let exe = self_program();
        let groups: Vec<String> = self.groups.iter().map(|g| g.to_string()).collect();
        let mut args: Vec<std::ffi::OsString> = vec![
            BECOME.into(),
            self.uid.to_string().into(),
            self.gid.to_string().into(),
            if groups.is_empty() { "-".into() } else { groups.join(",").into() },
            self.home.clone().into_os_string(),
            if tty { "tty" } else { "-" }.into(),
            arg0.unwrap_or("").into(),
            "--".into(),
        ];
        args.push(program.to_owned());
        // With a PAM session, pam_systemd gives it a logind session of its own.
        match SCOPE.get().and_then(Option::as_ref).filter(|_| scope && self.switch && prelude.pam.is_none()) {
            // `systemd-run --scope` waits until it is in the scope, then
            // becomes `internal-become` in the same process: nothing the
            // session starts is ever outside it.
            Some(run) => {
                let mut wrapped: Vec<std::ffi::OsString> = vec![
                    "--scope".into(),
                    "--quiet".into(),
                    "--no-ask-password".into(),
                    "--collect".into(),
                    format!("--slice=user-{}.slice", self.uid).into(),
                    format!("--unit=qsh-{}-{:016x}", self.uid, rand::random::<u64>()).into(),
                    format!("--description=qsh session of {}", self.name).into(),
                    "--".into(),
                    // /proc/self/exe would be systemd-run itself there.
                    format!("/proc/{}/exe", std::process::id()).into(),
                ];
                wrapped.extend(args);
                (run.clone().into_os_string(), wrapped, true)
            }
            None => (exe.into_os_string(), args, false),
        }
    }

    /// Whether programs start through `internal-become`: always as root,
    /// and for a prelude or qshd's own `internal-sftp`.
    fn wraps(&self, program: &std::ffi::OsStr, prelude: &Prelude) -> bool {
        self.switch || !prelude.is_empty() || program == INTERNAL_SFTP
    }

    /// A command that runs as this user with a clean environment in their home.
    pub fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> tokio::process::Command {
        self.command_as(program, None, &Prelude::default(), self.env(), false)
    }

    /// The environment of a launch: `env` itself, or, through
    /// `internal-become`, only the base variables, with `env` handed over
    /// in [`SESSION_ENV`] and set after the switch to the user. As root,
    /// variables from the client (`accept_env`) must not reach the root
    /// process: `LD_PRELOAD` and its like act at its exec. The prelude goes
    /// in [`PRELUDE_ENV`], not on the command line, which every local user
    /// can read (`/proc/PID/cmdline`): it holds the X11 cookie.
    fn launch_env(&self, wraps: bool, env: Vec<(String, String)>, prelude: &Prelude) -> Vec<(String, String)> {
        if !wraps {
            return env;
        }
        let pairs: Vec<String> = env.into_iter().filter(|(k, v)| !k.contains(['=', '\0']) && !v.contains('\0')).map(|(k, v)| format!("{k}={v}")).collect();
        let mut base = self.env();
        base.push((SESSION_ENV.into(), encode_args(&pairs)));
        base.push((PRELUDE_ENV.into(), prelude.encode()));
        base
    }

    /// Like [`User::command`], with `arg0` as the program's argv[0], for a
    /// session with `prelude` and the environment `env`.
    pub fn command_as(&self, program: impl AsRef<std::ffi::OsStr>, arg0: Option<&str>, prelude: &Prelude, env: Vec<(String, String)>, scope: bool) -> tokio::process::Command {
        let (exe, args, scoped) = self.launch(program.as_ref(), arg0, false, prelude, scope);
        let wraps = self.wraps(program.as_ref(), prelude);
        let mut cmd = tokio::process::Command::new(exe);
        cmd.args(args).env_clear().envs(self.launch_env(wraps, env, prelude)).kill_on_drop(true);
        match (scoped, wraps) {
            // systemd-run keeps its own name; it gives qshd's to `internal-become`.
            (true, _) => {}
            (false, true) => name_self(&mut cmd),
            (false, false) => {
                cmd.current_dir(&self.home);
                if let Some(a) = arg0 {
                    cmd.arg0(a);
                }
            }
        }
        cmd
    }

    /// A command on a terminal, as this user (the terminal is handed to them).
    pub fn pty_command(&self, program: impl AsRef<std::ffi::OsStr>, arg0: Option<&str>, env: Vec<(String, String)>, prelude: &Prelude) -> pty_process::Command {
        let (exe, args, scoped) = self.launch(program.as_ref(), arg0, true, prelude, true);
        let wraps = self.wraps(program.as_ref(), prelude);
        let mut cmd = pty_process::Command::new(exe).args(args).env_clear().envs(self.launch_env(wraps, env, prelude)).kill_on_drop(true);
        match (scoped, wraps) {
            (true, _) => {}
            (false, true) => {
                if let Ok(p) = exe_path() {
                    cmd = cmd.arg0(p);
                }
            }
            (false, false) => {
                cmd = cmd.current_dir(&self.home);
                if let Some(a) = arg0 {
                    cmd = cmd.arg0(a);
                }
            }
        }
        cmd
    }

    /// Runs one of `qshd`'s internal helper subcommands as this user, so all
    /// file access in the user's home happens with the user's own permissions.
    /// `args` is the subcommand followed by its positional arguments.
    pub fn helper(&self, args: &[&str]) -> Result<tokio::process::Command> {
        let mut cmd = self.command(self_program());
        if !self.switch {
            name_self(&mut cmd);
        }
        cmd.args(helper_argv(args));
        Ok(cmd)
    }

    /// Like [`User::helper`], inside the user's chroot if there is one (for
    /// helpers that work with files: Unix sockets). See `helpers::run_internal`.
    pub fn confined_helper(&self, args: &[&str]) -> Result<tokio::process::Command> {
        let Some(root) = &self.chroot else { return self.helper(args) };
        let prelude = Prelude { chroot: Some(root.clone()), ..Default::default() };
        let argv = helper_argv(args);
        let mut cmd = self.command_as(&argv[0], None, &prelude, self.env(), false);
        cmd.args(&argv[1..]);
        Ok(cmd)
    }

    /// Like [`User::helper`], but started through the user's shell
    /// (`$SHELL -c`), as sshd does for scp and sftp: a restricted shell
    /// (nologin, git-shell) then also restricts file transfers. The arguments
    /// travel in the environment, so the shell never parses client input.
    pub fn shell_helper(&self, args: &[&str]) -> Result<tokio::process::Command> {
        // Confined: `internal-become` runs the helper itself inside the
        // chroot (where neither the shell nor qshd's binary may exist), so
        // enforce the login-shell restriction explicitly here.
        if self.chroot.is_some() {
            if !self.has_login_shell() {
                bail!("file transfers are not allowed for this account (its shell is not a login shell)");
            }
            return self.confined_helper(args);
        }
        if NO_PROGRAMS {
            if !self.has_login_shell() {
                bail!("file transfers are not allowed for this account (its shell is not a login shell)");
            }
            return self.helper(args);
        }
        // Through a shell `/proc/self/exe` would be the shell: the path it is.
        let exe = exe_path()?;
        let exe = exe.to_str().context("qshd path is not UTF-8")?;
        let mut cmd = self.command(&self.shell);
        cmd.arg("-c").arg(format!("{} {HELPER_FROM_ENV}", shell_quote(exe)?));
        cmd.env(HELPER_ARGS, encode_args(&helper_argv(args)));
        Ok(cmd)
    }
}

/// A qshd built without `shell` and `exec` runs no program of the user's,
/// so not their shell either: its startup files (`~/.zshenv`, fish's
/// `config.fish`) are the user's to write, and a copy could put code there.
pub const NO_PROGRAMS: bool = !cfg!(any(feature = "shell", feature = "exec"));

impl User {
    /// Whether the account's shell is one for logging in: listed in
    /// /etc/shells, or without that file anything but nologin and false.
    /// Where the shell is not asked (see [`NO_PROGRAMS`]), this keeps such
    /// accounts out of file transfers, as the shell would have.
    pub fn has_login_shell(&self) -> bool {
        login_shell(std::fs::read_to_string("/etc/shells").ok().as_deref(), &self.shell)
    }
}

fn login_shell(shells: Option<&str>, shell: &Path) -> bool {
    match shells {
        Some(list) => list.lines().map(str::trim).any(|l| !l.starts_with('#') && Path::new(l) == shell),
        None => !shell.file_name().is_some_and(|n| n == "nologin" || n == "false"),
    }
}

/// qshd's own path, as found when first asked (call early: after an
/// upgrade replaced the file, the running binary's path reads
/// "... (deleted)").
pub fn exe_path() -> Result<PathBuf> {
    static PATH: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let p = std::env::current_exe().ok()?;
        let text = p.to_str()?.strip_suffix(" (deleted)").map(PathBuf::from);
        Some(text.unwrap_or(p))
    })
    .clone()
    .context("cannot locate the qshd binary")
}

/// `systemd-run`, when sessions get scopes of their own.
static SCOPE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();

/// Turns session scopes on (`session_scope`) if qshd runs as root under
/// systemd and `systemd-run --scope` works here (it does not as root of a
/// user namespace, say): tried once with an empty scope. Call once at start.
pub fn set_session_scope(on: bool) {
    let run = on && geteuid().is_root() && std::path::Path::new("/run/systemd/system").is_dir();
    let found = run.then(|| ["/usr/bin/systemd-run", "/bin/systemd-run"].into_iter().map(PathBuf::from).find(|p| p.exists())).flatten();
    let works = found.filter(|run| {
        let probe = std::process::Command::new(run)
            .args(["--scope", "--quiet", "--no-ask-password", "--collect", "--unit", &format!("qsh-probe-{:016x}", rand::random::<u64>()), "--", "/bin/true"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let ok = probe.is_ok_and(|s| s.success());
        if !ok {
            tracing::warn!("session_scope: systemd-run --scope does not work here; sessions stay in qshd's own cgroup");
        }
        ok
    });
    let _ = SCOPE.set(works);
}

/// What to run to start qshd itself (helpers, `internal-become`): on Linux
/// the running binary through `/proc/self/exe`, which works even after an
/// upgrade replaced the file (and keeps helpers at the server's version);
/// elsewhere (or without /proc) its path.
fn self_program() -> PathBuf {
    if cfg!(target_os = "linux") && std::path::Path::new("/proc/self/exe").exists() {
        PathBuf::from("/proc/self/exe")
    } else {
        exe_path().unwrap_or_else(|_| PathBuf::from("qshd"))
    }
}

/// Shows qshd's real path as argv[0] of a helper started as `/proc/self/exe`.
fn name_self(cmd: &mut tokio::process::Command) {
    if let Ok(p) = exe_path() {
        cmd.arg0(p);
    }
}

/// The command name that runs qshd's built-in SFTP server (as in sshd).
pub const INTERNAL_SFTP: &str = "internal-sftp";

/// Subcommand that switches to a user and runs a program (see `User::launch`).
pub const BECOME: &str = "internal-become";
/// Environment variable with the variables `internal-become` sets once it
/// switched to the user (`NAME=value` items, encoded like [`HELPER_ARGS`]).
pub const SESSION_ENV: &str = "QSHD_SESSION_ENV";
/// Environment variable with what `internal-become` does before the
/// program (see [`Prelude`]).
pub const PRELUDE_ENV: &str = "QSHD_PRELUDE";
/// Subcommand that takes its arguments from [`HELPER_ARGS`].
pub const HELPER_FROM_ENV: &str = "internal-env";
/// Environment variable with a helper's arguments, hex-encoded and NUL-separated.
pub const HELPER_ARGS: &str = "QSHD_HELPER_ARGS";

/// `[subcommand, "--", args...]`, so arguments starting with `-` stay arguments.
fn helper_argv(args: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = args.iter().take(1).map(|s| s.to_string()).collect();
    argv.push("--".into());
    argv.extend(args.iter().skip(1).map(|s| s.to_string()));
    argv
}

fn encode_args(args: &[String]) -> String {
    args.join("\0").bytes().map(|b| format!("{b:02x}")).collect()
}

/// Decodes [`HELPER_ARGS`]; `None` if it is malformed.
pub fn decode_args(hex: &str) -> Option<Vec<String>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()).collect();
    let text = String::from_utf8(bytes?).ok()?;
    Some(text.split('\0').map(String::from).collect())
}

/// The command line that runs qshd's built-in SFTP server through the
/// user's shell (`qshd internal-sftp`), so restricted shells refuse it.
pub fn shell_sftp_command() -> Result<String> {
    let exe = exe_path()?;
    Ok(format!("{} {INTERNAL_SFTP}", shell_quote(exe.to_str().context("qshd path is not UTF-8")?)?))
}

/// Quotes a word for `sh -c` (and for fish and zsh, which read single quotes the
/// same way as long as there is no backslash).
fn shell_quote(word: &str) -> Result<String> {
    if word.contains(['\\', '\n', '\0']) {
        bail!("cannot quote {word:?} for the shell");
    }
    if word.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b)) {
        return Ok(word.to_string());
    }
    Ok(format!("'{}'", word.replace('\'', "'\\''")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_shells() {
        let list = Some("# shells\n/bin/sh\n/usr/bin/fish\n");
        assert!(login_shell(list, Path::new("/usr/bin/fish")));
        assert!(!login_shell(list, Path::new("/usr/bin/nologin")));
        assert!(!login_shell(list, Path::new("/usr/bin/git-shell")));
        assert!(login_shell(None, Path::new("/bin/zsh")));
        assert!(!login_shell(None, Path::new("/sbin/nologin")));
        assert!(!login_shell(None, Path::new("/bin/false")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shadow_expiry() {
        let shadow = "root:*:19000:0:99999:7:::\nold:$6$x:19000:0:99999:7::19500:\nzero:x:1:::::0:\n";
        assert!(!shadow_expired(shadow, "root", 20000), "no expiry set");
        assert!(shadow_expired(shadow, "old", 19500));
        assert!(!shadow_expired(shadow, "old", 19499));
        assert!(shadow_expired(shadow, "zero", 1), "0 is a date too (1970-01-01)");
        assert!(!shadow_expired(shadow, "missing", 1));
        // Password aging: max 30 days, then 7 days of inactivity lock the account.
        let shadow = "aged:$6$x:20000:0:30:7:7::\nnow:$6$x:0:0:99999:7:::\nfree:$6$x:20000::::::\n";
        assert!(!shadow_password_expired(shadow, "aged", 20030) && shadow_password_expired(shadow, "aged", 20031));
        assert!(!shadow_expired(shadow, "aged", 20037) && shadow_expired(shadow, "aged", 20038));
        assert!(shadow_password_expired(shadow, "now", 1), "must be changed first");
        assert!(!shadow_password_expired(shadow, "free", 90000) && !shadow_expired(shadow, "free", 90000));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shadow_lock_detection() {
        let shadow = concat!(
            "nopw:!:20000:0:99999:7:::\n",
            "nopw2:!!:20000:0:99999:7:::\n",
            "keyonly:*:20000:0:99999:7:::\n",
            "normal:$6$salt$hash:20000:0:99999:7:::\n",
            "locked:!$6$salt$hash:20000:0:99999:7:::\n",
            "locked2:!!$6$salt$hash:20000:0:99999:7:::\n",
            "locked_star:!*:20000:0:99999:7:::\n",
            "locked_lk:*LK*:20000:0:99999:7:::\n",
        );
        assert!(!shadow_locked(shadow, "nopw"));
        assert!(!shadow_locked(shadow, "nopw2"));
        assert!(!shadow_locked(shadow, "keyonly"));
        assert!(!shadow_locked(shadow, "normal"));
        assert!(!shadow_locked(shadow, "missing"));
        assert!(shadow_locked(shadow, "locked"));
        assert!(shadow_locked(shadow, "locked2"));
        assert!(shadow_locked(shadow, "locked_star"));
        assert!(shadow_locked(shadow, "locked_lk"));
    }

    #[test]
    fn helper_args_roundtrip() {
        let argv = helper_argv(&["internal-recv", "-dir/a b", "$(x)", ""]);
        assert_eq!(argv, ["internal-recv", "--", "-dir/a b", "$(x)", ""]);
        assert_eq!(decode_args(&encode_args(&argv)).unwrap(), argv);
        assert!(decode_args("zz").is_none() && decode_args("abc").is_none());
    }

    /// The prelude holds the X11 cookie: never on the command line, which
    /// every local user can read.
    #[test]
    fn prelude_stays_off_the_command_line() {
        let name = nix::unistd::User::from_uid(nix::unistd::getuid()).unwrap().unwrap().name;
        let Ok(user) = User::lookup(&name) else { return };
        let prelude = Prelude {
            x11: Some(("unix:10.0".into(), "MIT-MAGIC-COOKIE-1".into(), "0f".repeat(16))),
            pam: Some(("qshd".into(), "2001:db8::1".into(), "alice".into())),
            ..Default::default()
        };
        let (_, args, _) = user.launch(std::ffi::OsStr::new("/bin/sh"), None, false, &prelude, false);
        assert!(!args.is_empty() && !args.iter().any(|a| a.to_string_lossy().contains(&prelude.encode())), "{args:?}");
        let env = user.launch_env(true, Vec::new(), &prelude);
        let passed = env.iter().find(|(k, _)| k == PRELUDE_ENV).and_then(|(_, v)| Prelude::decode(v));
        assert_eq!(passed, Some(prelude));
    }

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("/usr/bin/qshd").unwrap(), "/usr/bin/qshd");
        assert_eq!(shell_quote("/opt/my qsh/it's").unwrap(), "'/opt/my qsh/it'\\''s'");
        assert!(shell_quote("a\\b").is_err());
    }
}
