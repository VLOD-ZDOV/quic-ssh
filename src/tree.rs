//! Directory trees as tar streams for `qsh cp -r`, with defensive extraction.
//!
//! Extraction is where scp had its worst bugs (a malicious peer choosing
//! paths, CVE-2019-6111 and relatives), so the receiver accepts only regular
//! files and directories, only relative paths without `..`, never writes
//! through an existing symlink, and drops setuid/setgid/sticky bits.

use std::fs;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

/// What a transfer moved and what it left out.
#[derive(Debug, Default, PartialEq)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Symlinks, devices, sockets and the like (not transferred).
    pub skipped: u64,
    /// Files that shrank while being read: sent padded with zeros, to keep
    /// the stream in step, so their copies are wrong.
    pub shrunk: u64,
}

impl Stats {
    /// An error if a file shrank while being sent.
    pub fn check(&self) -> Result<()> {
        if self.shrunk > 0 {
            bail!("{} files shrank while being copied; their copies are incomplete", self.shrunk);
        }
        Ok(())
    }
}

/// Counts what a reader gave.
struct Counted<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n += n as u64;
        Ok(n)
    }
}

/// Writes the contents of `root` (not `root` itself) as a tar stream.
/// Symlinks and special files are skipped and counted.
pub fn write_tree(root: &Path, out: impl Write) -> Result<Stats> {
    let mut stats = Stats::default();
    let mut tar = tar::Builder::new(out);
    tar.mode(tar::HeaderMode::Deterministic);
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = root.join(&rel);
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .with_context(|| format!("{}", dir.display()))?
            .collect::<io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = rel.join(entry.file_name());
            let meta = entry.path().symlink_metadata()?;
            let mut header = tar::Header::new_gnu();
            header.set_mode(crate::platform::mode(&meta) & 0o777);
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
            header.set_mtime(mtime.map(|d| d.as_secs()).unwrap_or(0));
            if meta.is_dir() {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                tar.append_data(&mut header, &path, io::empty())?;
                stats.dirs += 1;
                stack.push(path);
            } else if meta.is_file() {
                let file = fs::File::open(entry.path()).with_context(|| format!("{}", entry.path().display()))?;
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(meta.len());
                // A file that shrinks while being read must not desync the stream.
                let mut read = Counted { inner: file.take(meta.len()), n: 0 };
                let mut data = (&mut read).chain(io::repeat(0).take(meta.len()));
                tar.append_data(&mut header, &path, (&mut data).take(meta.len()))?;
                if read.n < meta.len() {
                    stats.shrunk += 1;
                }
                stats.files += 1;
                stats.bytes += meta.len();
            } else {
                stats.skipped += 1;
            }
        }
    }
    tar.into_inner()?.flush()?;
    Ok(stats)
}

/// Returns `true` if `name` is a single safe file/directory name component
/// (not empty, `.`, `..`, no path separators or NUL, and on Windows no `:`
/// drive/ADS prefix or reserved device name / trailing dot or space).
pub fn safe_component(name: &str) -> bool {
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\\', '\0']) {
        return false;
    }
    if cfg!(windows) && (name.contains(':') || windows_device(name)) {
        return false;
    }
    true
}

/// Joins a tar entry path to `dest`, refusing anything but plain relative names.
fn safe_join(dest: &Path, entry: &Path) -> Result<PathBuf> {
    let mut out = dest.to_path_buf();
    let mut depth = 0;
    for c in entry.components() {
        match c {
            // On Windows a later `C:x` would replace the whole path, and
            // `name:stream` writes to an alternate data stream.
            Component::Normal(name) if !safe_component(&name.to_string_lossy()) => {
                bail!("refusing unsafe path {:?} in the archive", entry)
            }
            Component::Normal(name) => {
                out.push(name);
                depth += 1;
            }
            Component::CurDir => {}
            _ => bail!("refusing unsafe path {:?} in the archive", entry),
        }
    }
    if depth == 0 {
        bail!("refusing empty path in the archive");
    }
    Ok(out)
}

/// A name Windows takes for a device in any directory (`CON`, `nul.txt`,
/// `COM1 `), or that it would change (a trailing dot or space).
fn windows_device(name: &str) -> bool {
    if name.ends_with(['.', ' ']) {
        return true;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit() && stem.as_bytes()[3] != b'0')
}

/// Fails if any existing component of `path` below `dest` is a symlink.
#[cfg(not(unix))]
fn no_symlinks_below(dest: &Path, path: &Path) -> Result<()> {
    let rel = path.strip_prefix(dest).expect("path is inside dest");
    let mut cur = dest.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        match cur.symlink_metadata() {
            Ok(m) if m.file_type().is_symlink() => bail!("refusing to write through symlink {}", cur.display()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Largest long name (GNU `L`/`K`) or PAX header accepted. The tar crate
/// reads these whole into memory, at whatever size the sender declares.
const MAX_META: u64 = 64 * 1024;

/// Watches the tar stream on its way to the tar crate and refuses oversized
/// metadata entries before they are read. It follows the archive layout
/// itself: 512-byte headers, then data padded to 512 bytes, its size from
/// the header, read exactly as the tar crate reads it: any difference would
/// let a header hide in what one of them takes for data. Sparse and
/// multi-volume entries, whose extra blocks it does not follow, and PAX
/// `size=` records, which the tar crate applies by rules of its own, are
/// refused (qsh never sends them).
struct MetaLimit<R> {
    inner: R,
    header: Vec<u8>,
    /// Data bytes still to pass before the padding.
    data: u64,
    /// Padding bytes after the data.
    pad: u64,
    /// The data of a PAX header being passed, kept to find `size=`.
    pax: Option<Vec<u8>>,
}

impl<R> MetaLimit<R> {
    fn new(inner: R) -> MetaLimit<R> {
        MetaLimit { inner, header: Vec::with_capacity(512), data: 0, pad: 0, pax: None }
    }

    fn header_done(&mut self) -> io::Result<()> {
        let h = std::mem::take(&mut self.header);
        let kind = h[156];
        let refuse = |what: String| Err(io::Error::new(io::ErrorKind::InvalidData, what));
        // The zero blocks at the end, which the tar crate skips.
        let size = if h.iter().all(|&b| b == 0) { Some(0) } else { header_size(&h[124..136]) };
        let Some(size) = size else {
            return refuse("refusing an archive header with a bad size".into());
        };
        match kind {
            b'S' | b'M' => return refuse("refusing a sparse or multi-volume entry in the archive".into()),
            b'L' | b'K' | b'x' | b'g' if size > MAX_META => return refuse(format!("refusing an archive header entry of {size} bytes")),
            _ => {}
        }
        self.pax = matches!(kind, b'x' | b'g').then(Vec::new);
        self.data = size;
        // Padding up to the next 512 bytes (no overflow for absurd sizes).
        self.pad = (512 - size % 512) % 512;
        if size == 0 {
            self.data_done()?;
        }
        Ok(())
    }

    fn data_done(&mut self) -> io::Result<()> {
        // Records are `LEN key=value\n`: a size key always follows a space.
        if self.pax.take().is_some_and(|pax| pax.windows(6).any(|w| w == b" size=")) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "refusing a PAX size in the archive"));
        }
        Ok(())
    }
}

impl<R: Read> Read for MetaLimit<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let take = |want: u64, rest: &mut &[u8]| {
                let (now, later) = rest.split_at(want.min(rest.len() as u64) as usize);
                *rest = later;
                now.len()
            };
            if self.data > 0 {
                let before = rest;
                let k = take(self.data, &mut rest);
                if let Some(pax) = &mut self.pax {
                    pax.extend_from_slice(&before[..k]);
                }
                self.data -= k as u64;
                if self.data == 0 {
                    self.data_done()?;
                }
            } else if self.pad > 0 {
                self.pad -= take(self.pad, &mut rest) as u64;
            } else {
                let before = rest;
                let k = take(512 - self.header.len() as u64, &mut rest);
                self.header.extend_from_slice(&before[..k]);
                if self.header.len() == 512 {
                    self.header_done()?;
                }
            }
        }
        Ok(n)
    }
}

/// A header's size field as the tar crate reads it: octal text up to the
/// first NUL, or base-256 in the last 8 bytes when the top bit is set.
fn header_size(field: &[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        return Some(field[field.len() - 8..].iter().fold(0, |n, &b| n << 8 | b as u64));
    }
    let text = field.split(|&b| b == 0).next()?;
    u64::from_str_radix(std::str::from_utf8(text).ok()?.trim(), 8).ok()
}

/// Extracts a tar stream into the existing directory `dest`.
pub fn extract_tree(input: impl Read, dest: &Path) -> Result<Stats> {
    let mut stats = Stats::default();
    let mut archive = tar::Archive::new(MetaLimit::new(input));
    #[cfg(unix)]
    let root = at::open_dir(dest).with_context(|| format!("{}", dest.display()))?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        let target = safe_join(dest, &rel)?;
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
        let kind = entry.header().entry_type();
        if !matches!(kind, tar::EntryType::Directory | tar::EntryType::Regular | tar::EntryType::Continuous) {
            stats.skipped += 1;
            continue;
        }
        // Unix: one directory at a time from `dest`, never through a symlink,
        // so nothing swapped in meanwhile can lead out of it.
        #[cfg(unix)]
        let (parent, name) = {
            let names: Vec<&std::ffi::OsStr> = target.strip_prefix(dest).expect("inside dest").iter().collect();
            let (name, dirs) = names.split_last().expect("not empty");
            (at::walk(&root, dirs).with_context(|| format!("{}", target.display()))?, *name)
        };
        #[cfg(not(unix))]
        {
            no_symlinks_below(dest, &target)?;
            let _ = mode;
        }
        if kind == tar::EntryType::Directory {
            // The mode goes through the umask, as with files and `cp -r`.
            #[cfg(unix)]
            at::mkdir(&parent, name, mode | 0o700).with_context(|| format!("{}", target.display()))?;
            #[cfg(not(unix))]
            match fs::create_dir(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && target.is_dir() => {}
                Err(e) => return Err(e).with_context(|| format!("{}", target.display())),
            }
            stats.dirs += 1;
        } else {
            #[cfg(unix)]
            let mut f = at::create(&parent, name, mode).with_context(|| format!("{}", target.display()))?;
            #[cfg(not(unix))]
            let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(&target).with_context(|| format!("{}", target.display()))?;
            stats.bytes += io::copy(&mut entry, &mut f)?;
            stats.files += 1;
        }
    }
    Ok(stats)
}

/// Directory-relative steps for [`extract_tree`].
#[cfg(unix)]
mod at {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::{fstatat, mkdirat, Mode, SFlag};

    fn symlink(e: Errno) -> io::Error {
        match e {
            // O_NOFOLLOW on a symlink; O_DIRECTORY on one gives ENOTDIR.
            Errno::ELOOP | Errno::ENOTDIR => io::Error::other("refusing to write through a symlink (or a file where a directory belongs)"),
            e => e.into(),
        }
    }

    pub fn open_dir(dir: &Path) -> io::Result<OwnedFd> {
        Ok(File::open(dir)?.into())
    }

    /// Opens each of `dirs` below `root` in turn, none of them a symlink.
    pub fn walk(root: &OwnedFd, dirs: &[&OsStr]) -> io::Result<OwnedFd> {
        let mut cur = root.try_clone()?;
        for d in dirs {
            cur = openat(&cur, *d, OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty()).map_err(symlink)?;
        }
        Ok(cur)
    }

    /// A directory `name` in `parent`; one already there must be a real one.
    pub fn mkdir(parent: &OwnedFd, name: &OsStr, mode: u32) -> io::Result<()> {
        match mkdirat(parent, name, Mode::from_bits_truncate(mode as _)) {
            Ok(()) => Ok(()),
            Err(Errno::EEXIST) => {
                let st = fstatat(parent, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)?;
                if SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT == SFlag::S_IFDIR {
                    Ok(())
                } else {
                    Err(symlink(Errno::ENOTDIR))
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Creates (or truncates) the file `name` in `parent`, never through a symlink.
    pub fn create(parent: &OwnedFd, name: &OsStr, mode: u32) -> io::Result<File> {
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        Ok(openat(parent, name, flags, Mode::from_bits_truncate(mode as _)).map_err(symlink)?.into())
    }
}

/// Where a file or tree named `name` lands: inside `dest` if that is an
/// existing directory, otherwise at `dest` itself (like `cp -r` and `scp -r`).
/// Only the last component of `name` counts, and `.`/`..` are refused.
pub fn tree_target(dest: &Path, name: &str) -> Result<PathBuf> {
    if cfg!(windows) && name.contains(':') {
        bail!("invalid name");
    }
    let name = Path::new(name).file_name().context("invalid name")?;
    if !safe_component(&name.to_string_lossy()) {
        bail!("invalid name");
    }
    Ok(if dest.is_dir() { dest.join(name) } else { dest.to_path_buf() })
}

/// Reads the chunked framing of a tree download: chunks of a big-endian u32
/// length and that many bytes, ended by a zero length. A final status follows
/// it on the stream, after [`Unchunk::finish`].
pub struct Unchunk<R> {
    inner: R,
    left: usize,
    done: bool,
}

impl<R: Read> Unchunk<R> {
    pub fn new(inner: R) -> Unchunk<R> {
        Unchunk { inner, left: 0, done: false }
    }

    /// Skips whatever the reader did not consume (e.g. tar padding) up to the
    /// end marker and returns the underlying stream.
    pub fn finish(mut self) -> io::Result<R> {
        io::copy(&mut self, &mut io::sink())?;
        Ok(self.inner)
    }
}

impl<R: Read> Read for Unchunk<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut len = [0u8; 4];
            self.inner.read_exact(&mut len)?;
            self.left = u32::from_be_bytes(len) as usize;
            if self.left == 0 {
                self.done = true;
                return Ok(0);
            }
        }
        let want = buf.len().min(self.left);
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n;
        Ok(n)
    }
}

/// Creates the target directory of a tree transfer (it may already exist).
pub fn create_target(target: &Path) -> Result<()> {
    match fs::create_dir(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && target.symlink_metadata()?.is_dir() => Ok(()),
        Err(e) => Err(e).with_context(|| format!("{}", target.display())),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn sample(root: &Path) {
        fs::create_dir_all(root.join("sub/deeper")).unwrap();
        fs::write(root.join("a.txt"), "alpha").unwrap();
        fs::write(root.join("sub/b.bin"), vec![7u8; 100_000]).unwrap();
        fs::write(root.join("sub/deeper/c"), "").unwrap();
        fs::set_permissions(root.join("a.txt"), fs::Permissions::from_mode(0o4755)).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("link")).unwrap();
    }

    #[test]
    fn roundtrip_skips_symlinks_and_setuid() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        sample(src.path());
        let mut buf = Vec::new();
        let sent = write_tree(src.path(), &mut buf).unwrap();
        assert_eq!(sent, Stats { files: 3, dirs: 2, bytes: 100_005, skipped: 1, shrunk: 0 });
        let got = extract_tree(&buf[..], dst.path()).unwrap();
        assert_eq!((got.files, got.dirs, got.bytes), (3, 2, 100_005));
        assert_eq!(fs::read(dst.path().join("sub/b.bin")).unwrap().len(), 100_000);
        assert!(!dst.path().join("link").exists());
        let mode = fs::metadata(dst.path().join("a.txt")).unwrap().mode();
        assert_eq!(mode & 0o7000, 0, "setuid bit survived");
    }

    /// Builds a tar with one raw entry, bypassing the builder's own path checks.
    fn evil_tar(path: &str, kind: tar::EntryType, link: Option<&str>) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(if kind == tar::EntryType::Regular { 5 } else { 0 });
        header.set_mode(0o644);
        {
            let gnu = header.as_gnu_mut().unwrap();
            gnu.name[..path.len()].copy_from_slice(path.as_bytes());
        }
        if let Some(l) = link {
            header.set_link_name(l).unwrap();
        }
        header.set_cksum();
        let mut out = header.as_bytes().to_vec();
        if kind == tar::EntryType::Regular {
            let mut block = b"pwned".to_vec();
            block.resize(512, 0);
            out.extend(block);
        }
        out.extend([0u8; 1024]);
        out
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let dst = tempfile::tempdir().unwrap();
        for p in ["../escape", "a/../../escape", "/tmp/qsh-abs-test"] {
            let r = extract_tree(&evil_tar(p, tar::EntryType::Regular, None)[..], dst.path());
            assert!(r.is_err(), "{p} was accepted");
        }
        assert!(!dst.path().parent().unwrap().join("escape").exists());
    }

    #[test]
    fn never_writes_through_symlinks() {
        let dst = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        // A symlink entry is skipped, not created.
        let s = extract_tree(&evil_tar("ln", tar::EntryType::Symlink, Some(outside.path().to_str().unwrap()))[..], dst.path()).unwrap();
        assert_eq!(s.skipped, 1);
        assert!(!dst.path().join("ln").exists());
        // A pre-existing symlink in the destination is not followed.
        std::os::unix::fs::symlink(outside.path(), dst.path().join("ln")).unwrap();
        assert!(extract_tree(&evil_tar("ln/x", tar::EntryType::Regular, None)[..], dst.path()).is_err());
        assert!(extract_tree(&evil_tar("ln", tar::EntryType::Regular, None)[..], dst.path()).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn windows_device_names() {
        for bad in ["CON", "con.txt", "Nul", "COM1", "lpt9.log", "AUX ", "name.", "conin$"] {
            assert!(windows_device(bad), "{bad}");
        }
        for ok in ["CONSOLE", "COM0", "COM10", "auxiliary.txt", "a.b"] {
            assert!(!windows_device(ok), "{ok}");
        }
    }

    /// A directory entry over a symlink is refused too, and a nested file
    /// goes where it belongs.
    #[test]
    fn directories_step_by_step() {
        let dst = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dst.path().join("ln")).unwrap();
        assert!(extract_tree(&evil_tar("ln", tar::EntryType::Directory, None)[..], dst.path()).is_err());
        fs::create_dir_all(dst.path().join("a/b")).unwrap();
        extract_tree(&evil_tar("a/b/c", tar::EntryType::Regular, None)[..], dst.path()).unwrap();
        assert!(fs::read(dst.path().join("a/b/c")).unwrap().starts_with(b"pwned"));
    }

    #[test]
    fn target_naming() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(tree_target(d.path(), "proj").unwrap(), d.path().join("proj"));
        assert_eq!(tree_target(&d.path().join("new"), "proj").unwrap(), d.path().join("new"));
        assert!(tree_target(d.path(), "..").is_err());
    }
}

#[cfg(test)]
mod meta_tests {
    use super::*;

    fn header(kind: u8, name: &str, size: u64) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(size);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::new(kind));
        h.set_cksum();
        h
    }

    #[test]
    fn long_names_still_work() {
        let dir = tempfile::tempdir().unwrap();
        let long = format!("{}/{}", "d".repeat(80), "f".repeat(90));
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        b.append_data(&mut h, &long, &b"abc"[..]).unwrap();
        let data = b.into_inner().unwrap();
        fs::create_dir(dir.path().join("d".repeat(80))).unwrap();
        let stats = extract_tree(data.as_slice(), dir.path()).unwrap();
        assert_eq!(stats.files, 1);
        assert_eq!(fs::read(dir.path().join(&long)).unwrap(), b"abc");
    }

    /// A long-name entry declaring gigabytes is refused at its header,
    /// before the tar crate would read it into memory.
    #[test]
    fn huge_metadata_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = header(b'L', "././@LongLink", 8 << 30).as_bytes().to_vec();
        data.extend(std::iter::repeat_n(b'a', 4096));
        let err = extract_tree(data.as_slice(), dir.path()).unwrap_err();
        assert!(format!("{err:#}").contains("refusing an archive header entry"), "{err:#}");
    }

    /// Any size the tar crate would see differently is refused: a PAX size,
    /// base-256 bytes it ignores, octal digits after a NUL.
    #[test]
    fn sizes_read_otherwise_by_tar_are_refused() {
        let record = |k: &str, v: &str| {
            let body = format!(" {k}={v}\n");
            let mut len = body.len() + 1;
            while len.to_string().len() + body.len() != len {
                len += 1;
            }
            format!("{len}{body}")
        };
        let pax = record("size", "1024");
        for kind in *b"xg" {
            let mut data = header(kind, "pax", pax.len() as u64).as_bytes().to_vec();
            data.extend_from_slice(pax.as_bytes());
            data.resize(data.len().div_ceil(512) * 512, 0);
            data.extend_from_slice(header(b'0', "file", 0).as_bytes());
            assert!(io::copy(&mut MetaLimit::new(data.as_slice()), &mut io::sink()).is_err());
        }

        // tar reads 0 for each of these, then a header where we would see data.
        for field in [[0x80, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], *b"0\x0077777777\0\0"] {
            let mut h = header(b'0', "file", 0);
            h.as_mut_bytes()[124..136].copy_from_slice(&field);
            h.set_cksum();
            assert_eq!(h.entry_size().unwrap(), 0);
            let mut data = h.as_bytes().to_vec();
            data.extend_from_slice(header(b'L', "hidden", 8 << 30).as_bytes());
            assert!(io::copy(&mut MetaLimit::new(data.as_slice()), &mut io::sink()).is_err());
        }
        let mut data = header(b'0', "file", 0).as_bytes().to_vec();
        data.extend_from_slice(header(b'L', "real", 8 << 30).as_bytes());
        assert!(io::copy(&mut MetaLimit::new(data.as_slice()), &mut io::sink()).is_err());
    }

    /// A size near u64::MAX (base-256) is not a reason to panic.
    #[test]
    fn absurd_sizes() {
        let mut h = header(b'0', "file", 0);
        h.as_mut_bytes()[124..136].copy_from_slice(&[0xff; 12]);
        let mut guard = MetaLimit::new(&h.as_bytes()[..]);
        let _ = io::copy(&mut guard, &mut io::sink());
    }
}
