//! Saved command snippets for `qsh ui` (`~/.config/qsh/snippets.toml`).

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Snippet {
    pub name: String,
    pub cmd: String,
}

#[derive(Default, Serialize, Deserialize)]
struct FileFormat {
    #[serde(default)]
    snippet: Vec<Snippet>,
}

pub fn path(home: &Path) -> PathBuf {
    crate::keys::qsh_dir(home).join("snippets.toml")
}

/// Starter snippets shown until the user saves their own list.
pub fn defaults() -> Vec<Snippet> {
    vec![
        Snippet { name: "Disk usage".into(), cmd: "df -h".into() },
        Snippet { name: "Memory & uptime".into(), cmd: "uptime && free -h".into() },
        Snippet { name: "Docker containers".into(), cmd: "docker ps".into() },
        Snippet { name: "System update (apt)".into(), cmd: "sudo apt update && sudo apt upgrade -y".into() },
    ]
}

pub fn load(home: &Path) -> Vec<Snippet> {
    match std::fs::read_to_string(path(home)) {
        Ok(text) => toml::from_str::<FileFormat>(&text).map(|f| f.snippet).unwrap_or_else(|_| defaults()),
        Err(_) => defaults(),
    }
}

pub fn save(home: &Path, list: &[Snippet]) -> Result<()> {
    let file = path(home);
    crate::keys::create_private_dir(file.parent().expect("has a parent"))?;
    let data = FileFormat { snippet: list.to_vec() };
    crate::platform::replace_file(&file, toml::to_string(&data)?.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(dir.path()), defaults());
        let custom = vec![Snippet { name: "Logs".into(), cmd: "journalctl -u qshd -n 50".into() }];
        save(dir.path(), &custom).unwrap();
        assert_eq!(load(dir.path()), custom);
    }
}
