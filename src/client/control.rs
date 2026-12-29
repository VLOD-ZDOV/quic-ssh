//! Settings for connection sharing (`ControlMaster`, `ControlPath`,
//! `ControlPersist`, `-M`, `-S`, `-O`); the sharing itself is in
//! [`crate::transport::shared`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use sha2::{Digest, Sha256};

/// `ControlMaster`: whether this qsh offers its connection to later runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlMaster {
    /// Use a master if there is one, never become one (the default).
    #[default]
    No,
    /// Become the master (`-M`, `yes`).
    Yes,
    /// Use a master if there is one, otherwise become it (`auto`).
    Auto,
}

/// `ControlPersist`: how long a master stays after its last session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Persist {
    /// The master is the qsh the user started, and ends with it.
    #[default]
    No,
    /// A master in the background, until `-O exit` or the connection ends.
    Forever,
    /// A master in the background, ending this long after its last session.
    For(Duration),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sharing {
    pub master: ControlMaster,
    /// The master's socket; `None` when sharing is off.
    pub path: Option<PathBuf>,
    pub persist: Persist,
}

impl Sharing {
    /// Whether this run should become a master in the background first.
    pub fn background_master(&self) -> bool {
        cfg!(unix) && self.master != ControlMaster::No && self.persist != Persist::No && self.path.is_some()
    }
}

pub fn parse_master(v: &str) -> Option<ControlMaster> {
    match v.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(ControlMaster::Yes),
        "auto" => Some(ControlMaster::Auto),
        "no" | "false" => Some(ControlMaster::No),
        _ => None,
    }
}

/// `yes`/`0` (forever), `no`, or a time: `600`, `10m`, `1h30m` (ssh's units s m h d w).
pub fn parse_persist(v: &str) -> Option<Persist> {
    match v.to_ascii_lowercase().as_str() {
        "yes" | "true" | "0" => Some(Persist::Forever),
        "no" | "false" => Some(Persist::No),
        t => parse_time(t).map(Persist::For),
    }
}

/// A time in sshd_config(5)'s format, in whole seconds.
pub fn parse_time_secs(t: &str) -> Option<u32> {
    parse_time(t).and_then(|d| u32::try_from(d.as_secs()).ok())
}

fn parse_time(t: &str) -> Option<Duration> {
    let mut total = 0u64;
    let mut num = String::new();
    for c in t.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let unit = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 7 * 86400,
            _ => return None,
        };
        total = total.checked_add(num.parse::<u64>().ok()?.checked_mul(unit)?)?;
        num.clear();
    }
    if !num.is_empty() {
        total = total.checked_add(num.parse().ok()?)?;
    }
    (total > 0).then(|| Duration::from_secs(total))
}

/// Distinguishing endpoint parameters for `%C` (`ControlPath`) and
/// `RestoreSession` claim files, so distinct targets sharing `(host, port, user)`
/// never collide on a master socket or leak a resume token.
#[derive(Clone, Copy, Debug, Default)]
pub struct Endpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub user: &'a str,
    pub key_alias: Option<&'a str>,
    pub proxy_jump: Option<&'a str>,
    pub proxy_command: Option<&'a str>,
    pub https_path: Option<&'a str>,
}

/// `%C`: a 128-bit hash of the connection endpoint, including local hostname,
/// `HostKeyAlias`, `ProxyJump`, `ProxyCommand`, and `HTTPSPath`.
pub fn connection_hash_for(ep: Endpoint<'_>) -> String {
    let mut h = Sha256::new();
    let local_host = crate::platform::hostname();
    let port_str = ep.port.to_string();
    for part in [
        local_host.as_str(),
        ep.host,
        port_str.as_str(),
        ep.user,
        ep.key_alias.unwrap_or(""),
        ep.proxy_jump.unwrap_or(""),
        ep.proxy_command.unwrap_or(""),
        ep.https_path.unwrap_or(""),
    ] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part.as_bytes());
    }
    let digest = h.finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// `%C` shorthand when no proxy/alias/HTTPS path applies.
pub fn connection_hash(host: &str, port: u16, user: &str) -> String {
    connection_hash_for(Endpoint { host, port, user, ..Default::default() })
}

/// The default socket directory, `~/.config/qsh/ctl`.
pub fn default_dir(home: &Path) -> PathBuf {
    crate::keys::qsh_dir(home).join("ctl")
}

/// Works out the sharing settings for one destination from `ControlMaster`,
/// `ControlPath` and `ControlPersist`. `ControlPath` is only read from qsh's
/// own config and `-o`/`-S`: one from ssh's config names ssh's sockets,
/// which speak another protocol.
pub fn sharing([master, path, persist]: [Option<&str>; 3], home: &Path, host: &str, port: u16, user: &str, local_user: &str) -> anyhow::Result<Sharing> {
    sharing_with([master, path, persist], &super::config::PathTokens {
        home, host, alias: host, port, user, local: local_user, key_alias: None, jump: None, proxy_command: None, https_path: None,
    })
}

pub(super) fn sharing_with([master, path, persist]: [Option<&str>; 3], tokens: &super::config::PathTokens<'_>) -> anyhow::Result<Sharing> {
    // As ssh: a bad value is an error, not sharing quietly off.
    if master.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "ask" | "autoask")) {
        anyhow::bail!("ControlMaster ask/autoask requires confirmation which qsh cannot provide; use OpenSSH");
    }
    let master = match master {
        Some(v) => parse_master(v).with_context(|| format!("bad ControlMaster {v:?} (yes, no, auto)"))?,
        None => ControlMaster::default(),
    };
    let persist = match persist {
        Some(v) => parse_persist(v).with_context(|| format!("bad ControlPersist {v:?} (yes, no or a time)"))?,
        None => Persist::default(),
    };
    let pattern = match path {
        Some(p) if p.eq_ignore_ascii_case("none") => None,
        Some(p) => Some(p.to_string()),
        // Like ssh, sharing needs a ControlPath; qsh has a default for masters.
        None if master != ControlMaster::No => Some("~/.config/qsh/ctl/%C".into()),
        None => None,
    };
    let path = pattern.map(|p| tokens.expand(&p)).transpose()?;
    Ok(Sharing { master, path, persist })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings() {
        assert_eq!(parse_persist("10m"), Some(Persist::For(Duration::from_secs(600))));
        assert_eq!(parse_persist("1h30m"), Some(Persist::For(Duration::from_secs(5400))));
        assert_eq!(parse_persist("90"), Some(Persist::For(Duration::from_secs(90))));
        assert_eq!(parse_persist("yes"), Some(Persist::Forever));
        assert_eq!(parse_persist("0"), Some(Persist::Forever));
        assert_eq!(parse_persist("no"), Some(Persist::No));
        assert_eq!(parse_persist("5x"), None);
        assert_eq!(parse_persist(""), None);
        assert_eq!(parse_master("autoask"), None);
        assert_eq!(parse_master("ASK"), None);
        assert_eq!(parse_master("false"), Some(ControlMaster::No));
        assert_eq!(parse_master("sometimes"), None);

        let home = Path::new("/h");
        let off = sharing([None, None, None], home, "example.com", 4422, "bob", "me").unwrap();
        assert_eq!(off.path, None, "off by default");
        let auto = sharing([Some("auto"), None, None], home, "example.com", 4422, "bob", "me").unwrap();
        let p = auto.path.unwrap();
        assert!(p.starts_with("/h/.config/qsh/ctl"));
        assert_eq!(p.file_name().unwrap().len(), 32);
        let other = sharing([Some("auto"), None, None], home, "example.com", 4422, "alice", "me").unwrap();
        assert_ne!(other.path.unwrap(), p, "one master per user@host:port");
        let custom = sharing([None, Some("~/s/%r@%h:%p%%p"), None], home, "example.com", 22, "bob", "me").unwrap();
        assert_eq!(custom.path.unwrap(), Path::new("/h/s/bob@example.com:22%p"));
        assert_eq!(sharing([Some("yes"), Some("none"), None], home, "h", 1, "u", "me").unwrap().path, None);

        // Distinct HTTPSPath / ProxyJump / ProxyCommand / HostKeyAlias must never share %C.
        let base = Endpoint { host: "proxy.example", port: 443, user: "alice", ..Default::default() };
        let h_dev = connection_hash_for(Endpoint { https_path: Some("/dev"), ..base });
        let h_prod = connection_hash_for(Endpoint { https_path: Some("/prod"), ..base });
        let h_jump = connection_hash_for(Endpoint { proxy_jump: Some("bastion1"), ..base });
        let h_cmd = connection_hash_for(Endpoint { proxy_command: Some("nc %h %p"), ..base });
        let h_alias = connection_hash_for(Endpoint { key_alias: Some("prod-alias"), ..base });
        assert_eq!(h_dev.len(), 32);
        for pair in [(&h_dev, &h_prod), (&h_dev, &h_jump), (&h_dev, &h_cmd), (&h_dev, &h_alias), (&h_jump, &h_cmd)] {
            assert_ne!(pair.0, pair.1);
        }
    }
}
