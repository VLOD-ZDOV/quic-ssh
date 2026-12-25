//! File transfer. The actual file access happens in a helper process running
//! as the user (`qshd internal-recv` / `internal-send`, see `helpers`),
//! started through the user's shell like sshd starts scp and sftp-server.

use std::process::Stdio;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdout};

use super::users::User;
use crate::proto::{read_msg, write_msg, Reply, ResumeFrom};
use crate::transport::{compress, decompress, RecvHalf, SendHalf};

/// Size of the chunks a tree download is framed in (see [`crate::tree::Unchunk`]).
const CHUNK: usize = 64 * 1024;

fn spawn(user: &User, args: &[&str], stdin: bool) -> Result<Child> {
    Ok(user
        .shell_helper(args)?
        .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // A helper can wait forever (a FIFO nobody writes): it goes with the transfer.
        .kill_on_drop(true)
        .spawn()?)
}

async fn stderr_text(child: &mut Child) -> String {
    let mut bytes = Vec::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = (&mut e).take(4096).read_to_end(&mut bytes).await;
    }
    // Lossy: the cut (or a file name) may not be UTF-8, which would lose it all.
    let text = String::from_utf8_lossy(&bytes).trim().to_string();
    if text.is_empty() { "helper failed".into() } else { text }
}

/// Why a helper that exited with `status` failed: its stderr, or the status
/// (a signal says nothing on stderr, e.g. SIGXFSZ for a file size limit).
async fn failure(child: &mut Child, status: std::process::ExitStatus) -> String {
    match stderr_text(child).await {
        text if text != "helper failed" => text,
        // Through the user's shell, a signal shows as 128 + its number.
        #[cfg(not(unix))]
        _ => format!("helper failed ({status})"),
        #[cfg(unix)]
        _ => {
            use std::os::unix::process::ExitStatusExt;
            let signal = status.signal().or(status.code().filter(|c| *c > 128).map(|c| c - 128));
            match signal.map(nix::sys::signal::Signal::try_from) {
                Some(Ok(nix::sys::signal::Signal::SIGXFSZ)) => "file too large (the server's file size limit)".into(),
                Some(Ok(sig)) => format!("helper killed by {sig}"),
                _ => format!("helper failed ({status})"),
            }
        }
    }
}

/// Waits for the helper's "ok" line. Otherwise returns what went wrong: its
/// stderr, or what it printed instead (e.g. nologin's "account not available").
async fn ready(child: &mut Child) -> Result<BufReader<ChildStdout>, String> {
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    let mut line = String::new();
    let _ = (&mut out).take(4096).read_line(&mut line).await;
    if line.trim() == "ok" {
        return Ok(out);
    }
    let err = stderr_text(child).await;
    let _ = child.wait().await;
    Err(match line.trim() {
        "" => err,
        printed if err == "helper failed" => printed.to_string(),
        printed => format!("{printed}: {err}"),
    })
}

/// Starts a helper and answers the request: `Reply::Ok` once it is ready, or its error.
async fn start(send: &mut SendHalf, user: &User, args: &[&str], stdin: bool) -> Result<Option<(Child, BufReader<ChildStdout>)>> {
    let mut child = match spawn(user, args, stdin) {
        Ok(c) => c,
        Err(e) => {
            write_msg(send, &Reply::Err(format!("cannot start helper: {e:#}"))).await?;
            return Ok(None);
        }
    };
    match ready(&mut child).await {
        Ok(out) => Ok(Some((child, out))),
        Err(e) => {
            write_msg(send, &Reply::Err(e)).await?;
            Ok(None)
        }
    }
}

pub async fn upload(
    mut send: SendHalf,
    recv: RecvHalf,
    user: &User,
    path: &str,
    name: &str,
    (size, mode): (u64, u32),
    compressed: bool,
) -> Result<()> {
    let args = ["internal-recv", path, name, &size.to_string(), &format!("{:o}", mode & 0o777)];
    let Some((mut child, _)) = start(&mut send, user, &args, true).await? else { return Ok(()) };
    write_msg(&mut send, &Reply::Ok).await?;
    let mut recv = if compressed { decompress(recv) } else { recv };

    let mut stdin = child.stdin.take().expect("piped");
    let copied = tokio::io::copy(&mut (&mut recv).take(size), &mut stdin).await;
    drop(stdin);
    let status = child.wait().await?;
    let reply = match copied {
        Ok(n) if n == size && status.success() => Reply::Ok,
        Ok(n) if n != size => Reply::Err(format!("transfer interrupted after {n} of {size} bytes")),
        _ => Reply::Err(failure(&mut child, status).await),
    };
    write_msg(&mut send, &reply).await?;
    send.shutdown().await?;
    Ok(())
}

/// An upload that may continue a partial target (`Request::UploadResume`).
pub async fn upload_resume(
    mut send: SendHalf,
    mut recv: RecvHalf,
    user: &User,
    path: &str,
    name: &str,
    (size, mode): (u64, u32),
    compressed: bool,
) -> Result<()> {
    let args = ["internal-recv-resume", path, name, &size.to_string(), &format!("{:o}", mode & 0o777)];
    let Some((mut child, mut out)) = start(&mut send, user, &args, true).await? else { return Ok(()) };
    // What the target holds: its size (u64 BE) and SHA-256.
    let mut header = [0u8; 40];
    if out.read_exact(&mut header).await.is_err() {
        let err = stderr_text(&mut child).await;
        return write_msg(&mut send, &Reply::Err(err)).await;
    }
    let have = u64::from_be_bytes(header[..8].try_into().unwrap());
    // The helper runs under the user's shell, so its reported size is not
    // trusted: a value past the announced total would underflow `size - offset`.
    if have > size {
        return write_msg(&mut send, &Reply::Err(format!("target already holds {have} bytes, more than the {size} announced"))).await;
    }
    let prefix = if have > 0 { header[8..].to_vec() } else { Vec::new() };
    write_msg(&mut send, &Reply::Partial { have, prefix }).await?;
    let ResumeFrom { offset } = read_msg(&mut recv).await?;
    if offset != 0 && offset != have {
        return write_msg(&mut send, &Reply::Err(format!("cannot go on at byte {offset}"))).await;
    }
    let mut stdin = child.stdin.take().expect("piped");
    stdin.write_all(&offset.to_be_bytes()).await?;
    write_msg(&mut send, &Reply::Ok).await?;
    let mut recv = if compressed { decompress(recv) } else { recv };
    let left = size.saturating_sub(offset);
    let copied = tokio::io::copy(&mut (&mut recv).take(left), &mut stdin).await;
    drop(stdin);
    let status = child.wait().await?;
    let reply = match copied {
        Ok(n) if n == left && status.success() => Reply::Ok,
        Ok(n) if n != left => Reply::Err(format!("transfer interrupted after {} of {size} bytes", offset + n)),
        _ => Reply::Err(failure(&mut child, status).await),
    };
    write_msg(&mut send, &reply).await?;
    send.shutdown().await?;
    Ok(())
}

/// A download that continues the client's partial file (`Request::DownloadFrom`).
pub async fn download_from(mut send: SendHalf, user: &User, path: &str, (offset, prefix): (u64, &[u8]), compressed: bool) -> Result<()> {
    let args = ["internal-send-from", path, &offset.to_string(), &crate::proto::hex(prefix)];
    let Some((mut child, mut out)) = start(&mut send, user, &args, false).await? else {
        return Ok(());
    };
    // Header from the helper: size (u64 BE), mode (u32 BE), start (u64 BE).
    let mut header = [0u8; 20];
    if out.read_exact(&mut header).await.is_err() {
        let err = stderr_text(&mut child).await;
        return write_msg(&mut send, &Reply::Err(err)).await;
    }
    let size = u64::from_be_bytes(header[..8].try_into().unwrap());
    let mode = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let start = u64::from_be_bytes(header[12..].try_into().unwrap());
    write_msg(&mut send, &Reply::FileFrom { size, mode, start }).await?;
    let mut send = if compressed { compress(send) } else { send };
    tokio::io::copy(&mut out.take(size.saturating_sub(start)), &mut send).await?;
    send.shutdown().await?;
    let _ = child.wait().await;
    Ok(())
}

pub async fn download(mut send: SendHalf, user: &User, path: &str, compressed: bool) -> Result<()> {
    let Some((mut child, mut out)) = start(&mut send, user, &["internal-send", path], false).await? else {
        return Ok(());
    };
    // Header from the helper: size (u64 BE) + mode (u32 BE).
    let mut header = [0u8; 12];
    if out.read_exact(&mut header).await.is_err() {
        let err = stderr_text(&mut child).await;
        write_msg(&mut send, &Reply::Err(err)).await?;
        return Ok(());
    }
    let size = u64::from_be_bytes(header[..8].try_into().unwrap());
    let mode = u32::from_be_bytes(header[8..].try_into().unwrap());
    write_msg(&mut send, &Reply::File { size, mode }).await?;
    let mut send = if compressed { compress(send) } else { send };
    tokio::io::copy(&mut out.take(size), &mut send).await?;
    send.shutdown().await?;
    let _ = child.wait().await;
    Ok(())
}

/// What `pattern` names (`Request::Glob`), found by a helper as the user.
pub async fn glob(mut send: SendHalf, user: &User, pattern: &str) -> Result<()> {
    let Some((mut child, out)) = start(&mut send, user, &["internal-glob", pattern], false).await? else {
        return Ok(());
    };
    // Kept well under a message's size limit.
    const MAX: u64 = 512 * 1024;
    let mut list = Vec::new();
    out.take(MAX + 1).read_to_end(&mut list).await?;
    if list.len() as u64 > MAX {
        return write_msg(&mut send, &Reply::Err(format!("{pattern}: too many matches"))).await;
    }
    let status = child.wait().await?;
    if !status.success() {
        return write_msg(&mut send, &Reply::Err(failure(&mut child, status).await)).await;
    }
    let mut found = Vec::new();
    let mut rest = list.as_slice();
    while let [kind, a, b, c, d, tail @ ..] = rest {
        let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let Some((path, tail)) = tail.split_at_checked(len) else { break };
        found.push((String::from_utf8_lossy(path).into_owned(), *kind == b'd'));
        rest = tail;
    }
    // Tests play a server that names a file nobody asked for (debug builds only).
    if cfg!(debug_assertions) {
        found.extend(std::env::var("QSHD_TEST_GLOB_EXTRA").ok().map(|path| (path, false)));
    }
    write_msg(&mut send, &Reply::Matches(found)).await?;
    send.shutdown().await?;
    Ok(())
}

pub async fn upload_tree(mut send: SendHalf, recv: RecvHalf, user: &User, path: &str, name: &str, compressed: bool) -> Result<()> {
    let Some((mut child, _)) = start(&mut send, user, &["internal-untar", path, name], true).await? else {
        return Ok(());
    };
    write_msg(&mut send, &Reply::Ok).await?;
    let mut recv = if compressed { decompress(recv) } else { recv };
    let mut stdin = child.stdin.take().expect("piped");
    // The helper may exit right after the end-of-archive marker, before the
    // rest of the trailer arrives, so a failed write alone is not an error:
    // its exit status decides.
    let _ = tokio::io::copy(&mut recv, &mut stdin).await;
    drop(stdin);
    let status = child.wait().await?;
    let reply = if status.success() {
        // Only the rest of the tar trailer can be left; cap the drain so a peer cannot stall a slot.
        let _ = tokio::io::copy(&mut (&mut recv).take(64 * 1024), &mut tokio::io::sink()).await;
        Reply::Ok
    } else {
        Reply::Err(failure(&mut child, status).await)
    };
    write_msg(&mut send, &reply).await?;
    send.shutdown().await?;
    Ok(())
}

/// Sends the helper's tar stream in chunks, then a final status: a tar stream
/// alone ends cleanly even if the helper failed half-way (unreadable files).
pub async fn download_tree(mut send: SendHalf, user: &User, path: &str, compressed: bool) -> Result<()> {
    let Some((mut child, mut out)) = start(&mut send, user, &["internal-tar", path], false).await? else {
        return Ok(());
    };
    write_msg(&mut send, &Reply::Ok).await?;
    let mut send = if compressed { compress(send) } else { send };
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = out.read(&mut buf).await?;
        send.write_all(&(n as u32).to_be_bytes()).await?;
        if n == 0 {
            break;
        }
        send.write_all(&buf[..n]).await?;
    }
    let status = child.wait().await?;
    let reply = if status.success() { Reply::Ok } else { Reply::Err(failure(&mut child, status).await) };
    write_msg(&mut send, &reply).await?;
    send.shutdown().await?;
    Ok(())
}
