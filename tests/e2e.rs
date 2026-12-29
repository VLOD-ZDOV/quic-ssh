//! End-to-end tests: a real `qshd` (unprivileged mode) and `qsh` processes,
//! each with its own temporary HOME, talking over loopback.
#![cfg(unix)]

use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use tempfile::TempDir;

const QSH: &str = env!("CARGO_BIN_EXE_qsh");
const QSHD: &str = env!("CARGO_BIN_EXE_qshd");

fn user() -> String {
    nix::unistd::User::from_uid(nix::unistd::getuid()).unwrap().unwrap().name
}

/// A port free on both UDP and TCP.
fn free_port() -> u16 {
    loop {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

struct Server {
    child: Child,
    home: TempDir,
    port: u16,
    /// The last lines qshd logged, for failure messages.
    log: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<String>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start() -> Server {
        Self::start_with("127.0.0.1", "")
    }

    /// `config` is written to qshd.toml; `listen_ip` lets a test leave UDP unanswered.
    fn start_with(listen_ip: &str, config: &str) -> Server {
        Self::start_listen(&format!("{listen_ip}:0"), config)
    }

    fn start_listen(listen: &str, config: &str) -> Server {
        Self::start_in(tempfile::tempdir().unwrap(), listen, config)
    }

    /// Starts in a prepared HOME (e.g. with a host key and certificate).
    fn start_in(home: TempDir, listen: &str, config: &str) -> Server {
        Self::start_env(home, listen, config, &[])
    }

    fn start_env(home: TempDir, listen: &str, config: &str, env: &[(&str, &str)]) -> Server {
        let dir = home.path().join(".config/qsh");
        std::fs::create_dir_all(&dir).unwrap();
        // Tests fail logins on purpose; penalties are tested on their own.
        let config = if config.contains("per_source_penalties") { config.to_string() } else { format!("per_source_penalties = false\n{config}") };
        std::fs::write(dir.join("qshd.toml"), config).unwrap();
        let mut child = Command::new(QSHD)
            .args(["serve", "--listen", listen])
            .env("HOME", home.path())
            // One-time codes work right after the start (debug builds only).
            .env("QSHD_TEST_NO_TOTP_FLOOR", "1")
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The server logs "listening on IP:PORT"; keep draining its log afterwards.
        let mut lines = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        let port = loop {
            let line = lines.next().expect("server exited before listening").unwrap();
            if let Some(rest) = line.split("listening on ").nth(1) {
                let addr = rest.split_whitespace().next().unwrap();
                break addr.rsplit(':').next().unwrap().parse().unwrap();
            }
        };
        let log = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let keep = log.clone();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                let mut log = keep.lock().unwrap();
                if log.len() == 200 {
                    log.pop_front();
                }
                log.push_back(line);
            }
        });
        Server { child, home, port, log }
    }

    /// The same server, with every connection to it gone.
    fn restarted(mut self) -> Server {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let home = std::mem::replace(&mut self.home, tempfile::tempdir().unwrap());
        Self::start_in(home, &format!("127.0.0.1:{}", self.port), "")
    }

    /// What qshd logged lately.
    fn log(&self) -> String {
        self.log.lock().unwrap().iter().cloned().collect::<Vec<_>>().join("\n")
    }

    fn pair_code(&self) -> String {
        let out = Command::new(QSHD).arg("pair").env("HOME", self.home.path()).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        text.split_whitespace().nth(2).unwrap().to_string()
    }

    fn authorized_keys(&self) -> PathBuf {
        self.home.path().join(".config/qsh/authorized_keys")
    }
}

struct Client {
    home: TempDir,
}

impl Client {
    fn new() -> Client {
        Client { home: tempfile::tempdir().unwrap() }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(QSH);
        // No agent from the environment running the tests; tests that need one set it.
        c.args(args).env("HOME", self.home.path()).env_remove("SSH_AUTH_SOCK").stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    /// Pairs with the server, which adds our key and pins its host key.
    fn paired(server: &Server) -> Client {
        let c = Client::new();
        let code = server.pair_code();
        // As `qsh ui` hands the code over: not on the command line.
        let out = c.cmd(&["pair", "-p", &server.port.to_string(), &dest()]).env("QSH_PAIR_CODE", &code).output().unwrap();
        assert!(out.status.success(), "pair failed: {}", String::from_utf8_lossy(&out.stderr));
        c
    }
}

fn dest() -> String {
    format!("{}@127.0.0.1", user())
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn exec(c: &Client, s: &Server, transport: &str, command: &str) -> Output {
    c.run(&["--transport", transport, "-p", &s.port.to_string(), &dest(), "/bin/sh", "-c", &format!("'{command}'")])
}

/// ServerAlive* must not call a working connection dead when the session's
/// own stream is held up: output nobody reads for a while, or input the
/// remote command does not read yet.
#[test]
fn server_alive_with_stalled_streams() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    for t in ["quic", "tcp"] {
        let qsh = format!(
            "HOME='{}' '{QSH}' --transport {t} -o ServerAliveInterval=1 -o ServerAliveCountMax=2 -p {port} {}",
            c.home.path().display(),
            dest()
        );
        let slow_reader = format!("{qsh} 'head -c 5000000 /dev/zero' | (sleep 4; wc -c)");
        let out = Command::new("sh").args(["-c", &slow_reader]).output().unwrap();
        assert_eq!(stdout(&out).trim(), "5000000", "{t}: {}", stderr(&out));
        let not_reading = format!("head -c 1000000 /dev/zero | {qsh} 'sleep 4; wc -c'");
        let out = Command::new("sh").args(["-c", &not_reading]).output().unwrap();
        assert!(out.status.success(), "{t}: {}", stderr(&out));
        assert_eq!(stdout(&out).trim(), "1000000", "{t}");
    }
}

/// `-b` / `-B`: connections leave from the address or interface asked for,
/// or not at all (never around it).
#[test]
fn bind_address_and_interface() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    for t in ["quic", "tcp"] {
        let out = c.run(&["--transport", t, "-b", "127.0.0.1", "-p", &port, &dest(), "echo", "bound"]);
        assert_eq!(stdout(&out), "bound\n", "{t}: {}", stderr(&out));
        let out = c.run(&["--transport", t, "-b", "192.0.2.1", "-p", &port, &dest(), "true"]);
        assert!(!out.status.success(), "{t}: connected from an address this machine does not have");
    }
    if cfg!(target_os = "linux") {
        let out = c.run(&["-B", "lo", "-p", &port, &dest(), "echo", "lo"]);
        assert_eq!(stdout(&out), "lo\n", "{}", stderr(&out));
        let out = c.run(&["-B", "no-such-if0", "-p", &port, &dest(), "true"]);
        assert!(stderr(&out).contains("no-such-if0"), "{}", stderr(&out));
    }
}

#[test]
fn exec_over_both_transports() {
    let s = Server::start();
    let c = Client::paired(&s);
    for t in ["quic", "tcp"] {
        let out = exec(&c, &s, t, "echo hi; echo oops >&2");
        assert!(out.status.success(), "{t}: {}", stderr(&out));
        assert_eq!(stdout(&out), "hi\n", "{t}");
        assert!(stderr(&out).contains("oops"), "{t}");
        let out = exec(&c, &s, t, "exit 42");
        assert_eq!(out.status.code(), Some(42), "{t}");
    }
}

/// SSH_CLIENT, SSH_CONNECTION and, with a terminal, SSH_TTY, as sshd sets them
/// (shell prompts use them to show a remote login).
#[test]
fn ssh_connection_variables() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    for t in ["quic", "tcp"] {
        let out = exec(&c, &s, t, "echo \"$SSH_CLIENT|$SSH_CONNECTION|${SSH_TTY-unset}\"");
        let line = stdout(&out);
        let parts: Vec<&str> = line.trim().split('|').collect();
        assert_eq!(parts.len(), 3, "{t}: {line} {}", stderr(&out));
        let client: Vec<&str> = parts[0].split(' ').collect();
        assert!(client.len() == 3 && client[0] == "127.0.0.1" && client[2] == port, "{t}: {line}");
        assert_eq!(parts[1], format!("127.0.0.1 {} 127.0.0.1 {port}", client[1]), "{t}");
        assert_eq!(parts[2], "unset", "{t}: SSH_TTY without a terminal");
        let out = c.run(&["-tt", "--transport", t, "-p", &port, &dest(), "sh", "-c", "'echo \"$SSH_TTY\"; tty'"]);
        let text = stdout(&out);
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(lines.len() == 2 && lines[0].starts_with("/dev/") && lines[0] == lines[1], "{t}: {lines:?}");
    }
}

#[test]
fn stdin_is_forwarded() {
    let s = Server::start();
    let c = Client::paired(&s);
    for t in ["quic", "tcp"] {
        let mut child = c
            .cmd(&["--transport", t, "-p", &s.port.to_string(), &dest(), "wc", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let data = vec![b'x'; 300_000];
        child.stdin.take().unwrap().write_all(&data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{t}");
        assert_eq!(stdout(&out).trim(), "300000", "{t}");
    }
}

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e3779b97f4a7c15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn copy_roundtrip() {
    let s = Server::start();
    let c = Client::paired(&s);
    let data = pseudo_random(10 * 1024 * 1024 + 123);
    let local = c.home.path().join("big.bin");
    std::fs::write(&local, &data).unwrap();
    let port = s.port.to_string();
    for t in ["quic", "tcp"] {
        let remote = format!("{}:copy-{t}.bin", dest());
        let out = c.run(&["cp", "--transport", t, "-p", &port, local.to_str().unwrap(), &remote]);
        assert!(out.status.success(), "upload {t}: {}", stderr(&out));
        assert_eq!(std::fs::read(s.home.path().join(format!("copy-{t}.bin"))).unwrap(), data);

        let back = c.home.path().join(format!("back-{t}.bin"));
        let out = c.run(&["cp", "--transport", t, "-p", &port, &remote, back.to_str().unwrap()]);
        assert!(out.status.success(), "download {t}: {}", stderr(&out));
        assert_eq!(std::fs::read(&back).unwrap(), data);
    }
    let file = c.home.path().join("recursive-file");
    let out = c.run(&["cp", "-r", "-p", &port, &format!("{}:copy-quic.bin", dest()), file.to_str().unwrap()]);
    assert!(out.status.success(), "recursive download of a file: {}", stderr(&out));
    assert_eq!(std::fs::read(file).unwrap(), data);
    // Upload into a directory keeps the file name; missing remote files are reported.
    std::fs::create_dir(s.home.path().join("inbox")).unwrap();
    let remote_dir = format!("{}:inbox/", dest());
    let out = c.run(&["cp", "-p", &port, local.to_str().unwrap(), &remote_dir]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(s.home.path().join("inbox/big.bin").exists());
    let missing = format!("{}:does-not-exist", dest());
    let out = c.run(&["cp", "-p", &port, &missing, c.home.path().to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("does-not-exist"), "{}", stderr(&out));
}

/// A copy cut short goes on where it stopped when run again, both ways; a
/// partial file with another beginning is copied whole.
#[test]
fn copy_goes_on_after_an_interruption() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let data = pseudo_random(3 * 1024 * 1024 + 7);
    let local = c.home.path().join("data.bin");
    std::fs::write(&local, &data).unwrap();
    let remote_file = s.home.path().join("data.bin");
    let remote = format!("{}:data.bin", dest());
    let cp = |from: &str, to: &str| c.run(&["cp", "-v", "-p", &port, from, to]);

    // Upload: a third is there already.
    std::fs::write(&remote_file, &data[..1024 * 1024]).unwrap();
    let out = cp(local.to_str().unwrap(), &remote);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("going on from byte 1048576"), "{}", stderr(&out));
    assert_eq!(std::fs::read(&remote_file).unwrap(), data);
    // Nothing left to send.
    let out = cp(local.to_str().unwrap(), &remote);
    assert!(stderr(&out).contains("already complete"), "{}", stderr(&out));
    // Another beginning: copied whole.
    std::fs::write(&remote_file, b"something else").unwrap();
    let out = cp(local.to_str().unwrap(), &remote);
    assert!(out.status.success() && !stderr(&out).contains("going on"), "{}", stderr(&out));
    assert_eq!(std::fs::read(&remote_file).unwrap(), data);

    // Download, the same three cases.
    let back = c.home.path().join("back.bin");
    std::fs::write(&back, &data[..2 * 1024 * 1024]).unwrap();
    let out = cp(&remote, back.to_str().unwrap());
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("going on from byte 2097152"), "{}", stderr(&out));
    assert_eq!(std::fs::read(&back).unwrap(), data);
    assert!(stderr(&cp(&remote, back.to_str().unwrap())).contains("already complete"));
    let mut other = data.clone();
    other[10] ^= 1;
    std::fs::write(&back, &other[..1000]).unwrap();
    let out = cp(&remote, back.to_str().unwrap());
    assert!(out.status.success() && !stderr(&out).contains("going on"), "{}", stderr(&out));
    assert_eq!(std::fs::read(&back).unwrap(), data);
    // A larger file here is replaced, not appended to.
    std::fs::write(&back, [&data[..], b"tail"].concat()).unwrap();
    assert!(cp(&remote, back.to_str().unwrap()).status.success());
    assert_eq!(std::fs::read(&back).unwrap(), data);
}

/// Like scp: several sources into a directory (one that fails does not stop
/// the others), and `~` on the remote side is the home directory.
#[test]
fn copy_several_sources_and_home() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let (a, b) = (c.home.path().join("a.txt"), c.home.path().join("b.txt"));
    std::fs::write(&a, "a").unwrap();
    std::fs::write(&b, "b").unwrap();
    std::fs::create_dir(s.home.path().join("box")).unwrap();
    let missing = c.home.path().join("missing.txt");
    let out = c.run(&["cp", "-p", &port, a.to_str().unwrap(), missing.to_str().unwrap(), b.to_str().unwrap(), &format!("{}:~/box", dest())]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("missing.txt"), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(s.home.path().join("box/a.txt")).unwrap(), "a");
    assert_eq!(std::fs::read_to_string(s.home.path().join("box/b.txt")).unwrap(), "b");
    let back = c.home.path().join("back");
    std::fs::create_dir(&back).unwrap();
    let out = c.run(&["cp", "-p", &port, &format!("{}:~/box/a.txt", dest()), &format!("{}:box/b.txt", dest()), back.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(back.join("b.txt")).unwrap(), "b");
    // Several sources onto a file: refused.
    let out = c.run(&["cp", "-p", &port, &format!("{}:box/a.txt", dest()), &format!("{}:box/b.txt", dest()), a.to_str().unwrap()]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "a");
}

/// `*` and `?` in a remote path are expanded by the server, as scp's are
/// by the remote shell.
#[test]
fn copy_remote_wildcards() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let home = s.home.path();
    std::fs::create_dir_all(home.join("box/sub")).unwrap();
    for f in ["box/a.log", "box/b.log", "box/c.txt", "box/sub/d.log"] {
        std::fs::write(home.join(f), f).unwrap();
    }
    let back = c.home.path().join("back");
    std::fs::create_dir(&back).unwrap();
    let out = c.run(&["cp", "-p", &port, &format!("{}:box/*.log", dest()), back.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(back.join("a.log")).unwrap(), "box/a.log");
    assert_eq!(std::fs::read_to_string(back.join("b.log")).unwrap(), "box/b.log");
    assert!(!back.join("c.txt").exists());
    // Several matches onto a file: refused.
    let file = c.home.path().join("one.txt");
    std::fs::write(&file, "mine").unwrap();
    let out = c.run(&["cp", "-p", &port, &format!("{}:box/*.log", dest()), file.to_str().unwrap()]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
    // One match may get a new name.
    let renamed = c.home.path().join("renamed.txt");
    let out = c.run(&["cp", "-p", &port, &format!("{}:~/box/?.txt", dest()), renamed.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&renamed).unwrap(), "box/c.txt");
    let out = c.run(&["cp", "-p", &port, &format!("{}:box/*.none", dest()), back.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no match"), "{}", stderr(&out));
    // With -r, files and directories alike; without it, a directory fails
    // and the files are still copied.
    let all = c.home.path().join("all");
    std::fs::create_dir(&all).unwrap();
    let out = c.run(&["cp", "-r", "-p", &port, &format!("{}:box/*", dest()), all.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(all.join("sub/d.log")).unwrap(), "box/sub/d.log");
    assert_eq!(std::fs::read_to_string(all.join("c.txt")).unwrap(), "box/c.txt");
    let flat = c.home.path().join("flat");
    std::fs::create_dir(&flat).unwrap();
    let out = c.run(&["cp", "-p", &port, &format!("{}:box/*", dest()), flat.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(flat.join("a.log").exists() && !flat.join("sub").exists());
}

/// CVE-2019-6111: a server that answers a wildcard with a name the pattern
/// does not cover gets nothing written.
#[test]
fn cve_wildcard_names_are_the_clients() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join("box")).unwrap();
    for f in ["box/a.log", "box/.bashrc"] {
        std::fs::write(home.path().join(f), "from the server").unwrap();
    }
    let s = Server::start_env(home, "127.0.0.1:0", "", &[("QSHD_TEST_GLOB_EXTRA", "box/.bashrc")]);
    let c = Client::paired(&s);
    let back = c.home.path().join("back");
    std::fs::create_dir(&back).unwrap();
    let out = c.run(&["cp", "-p", &s.port.to_string(), &format!("{}:box/*.log", dest()), back.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("does not name"), "{}", stderr(&out));
    assert_eq!(std::fs::read_dir(&back).unwrap().count(), 0);
}

/// Echo server that answers each connection with "echo:" + what it received.
fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                let _ = s.write_all(b"echo:");
                let _ = s.write_all(&buf);
            });
        }
    });
    port
}

#[test]
fn local_port_forwarding() {
    local_port_forwarding_with(Server::start());
}

/// As in system mode, where a helper running as the user connects: the end
/// of the client's data must reach the target through the helper's stdin.
#[test]
fn local_port_forwarding_through_the_helper() {
    let env = [("QSHD_TEST_FORWARD_HELPER", "1"), ("QSHD_LOG", "qsh=debug")];
    local_port_forwarding_with(Server::start_env(tempfile::tempdir().unwrap(), "127.0.0.1:0", "", &env));
}

/// A small `connection_buffer_mb` slows bulk data down but loses none.
#[test]
fn local_port_forwarding_with_a_small_buffer() {
    local_port_forwarding_with(Server::start_with("127.0.0.1", "connection_buffer_mb = 1\n"));
}

fn local_port_forwarding_with(s: Server) {
    let c = Client::paired(&s);
    let target = echo_server();
    for t in ["quic", "tcp"] {
        let local = free_port();
        let spec = format!("{local}:127.0.0.1:{target}");
        let mut child = c
            .cmd(&["--transport", t, "-p", &s.port.to_string(), "-N", "-L", &spec, &dest()])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Generous: under a parallel test run qsh may take long to start.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut sock = loop {
            if let Ok(sock) = std::net::TcpStream::connect(("127.0.0.1", local)) {
                break sock;
            }
            assert!(Instant::now() < deadline, "forward did not come up");
            sleep(Duration::from_millis(50));
        };
        sock.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        // Write a lot without reading, half-close, then read a lot back: the
        // stream must keep flowing in both phases.
        let payload = pseudo_random(32 * 1024 * 1024);
        sock.write_all(&payload).unwrap();
        sock.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        sock.read_to_end(&mut reply).unwrap();
        if !reply.starts_with(b"echo:") {
            let _ = child.kill();
            let mut err = String::new();
            let _ = child.stderr.take().unwrap().read_to_string(&mut err);
            panic!("{t}: {} bytes back; qsh said: {err}\nqshd said:\n{}", reply.len(), s.log());
        }
        assert!(reply[5..] == payload[..], "{t}: payload mismatch ({} bytes)", reply.len());
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

fn udp_echo_server() -> u16 {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let mut reply = b"udp:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&reply, peer);
        }
    });
    port
}

#[test]
fn local_udp_forwarding_over_quic() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = udp_echo_server();
    let local = free_port();
    let spec = format!("udp://127.0.0.1:{local}:127.0.0.1:{target}");
    let mut child = c
        .cmd(&["--transport", "quic", "-p", &s.port.to_string(), "-N", "-L", &spec, &dest()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut buf = [0u8; 256];
    let n = loop {
        let _ = sock.send_to(b"ping-local-udp", ("127.0.0.1", local));
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            break n;
        }
        assert!(Instant::now() < deadline, "UDP local forward did not answer\nqshd:\n{}", s.log());
    };
    assert_eq!(&buf[..n], b"udp:ping-local-udp");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn remote_udp_forwarding_over_quic() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = udp_echo_server();
    let remote = free_port();
    let spec = format!("udp://127.0.0.1:{remote}:127.0.0.1:{target}");
    let mut child = c
        .cmd(&["--transport", "quic", "-p", &s.port.to_string(), "-N", "-R", &spec, &dest()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut buf = [0u8; 256];
    let n = loop {
        let _ = sock.send_to(b"ping-remote-udp", ("127.0.0.1", remote));
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            break n;
        }
        assert!(Instant::now() < deadline, "UDP remote forward did not answer\nqshd:\n{}", s.log());
    };
    assert_eq!(&buf[..n], b"udp:ping-remote-udp");
    child.kill().unwrap();
    child.wait().unwrap();
}

/// `--save NAME` at the end of a long command keeps it for `qsh NAME` and
/// `qsh ui`, and still connects.
#[test]
fn config_dump_is_validated_without_connecting_or_forking() {
    let c = Client::new();
    let home = c.home.path();
    let conf = home.join("client.conf");
    std::fs::write(&conf, "Match exec \"printf x >>count && printf NOISE\"\n Port 2222\n").unwrap();
    qsh::platform::set_mode(&conf, 0o600).unwrap();
    let run = |args: &[&str]| c.cmd(&["--full", "-G", "-F", "client.conf"])
        .current_dir(home).args(args).output().unwrap();
    let out = run(&["-fN", "-L", "1234:host:80", "box"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(home.join("count")).unwrap(), b"x");
    let text = stdout(&out);
    assert!(!text.contains("NOISE"));
    assert!(text.contains("localforward 1234 [host]:80\n"));
    assert!(text.contains("requesttty no\n"));
    let out = run(&["-oClearAllForwardings=yes", "-L", "1234:host:80", "box"]);
    assert!(!stdout(&out).contains("localforward"));
    assert!(!run(&["-L", "bad", "box"]).status.success());
    assert!(!run(&["-s", "box"]).status.success());
    assert!(!run(&["-oRemoteCommand=id", "box", "id"]).status.success());
    std::fs::write(home.join("none"), "Port 4567\n").unwrap();
    let out = c.cmd(&["--full", "-G", "-F", "none", "box"]).current_dir(home).output().unwrap();
    assert!(stdout(&out).contains("port 22\n"));
    assert!(!c.run(&["-G", "-F", home.join("missing").to_str().unwrap(), "box"]).status.success());
}

#[test]
fn save_keeps_resolved_target_and_failed_replacement_leaves_profile_intact() {
    let c = Client::new();
    let args = ["-G", "-F", "none"];
    let run = |opts: &[&str]| c.cmd(&args).args(opts).output().unwrap();
    let before = run(&["--save", "demo", "-tt", "-l", "alice", "-p", "2222", "bob@box:3333"]);
    assert!(before.status.success(), "{}", stderr(&before));
    let saved = c.home.path().join(".config/qsh/ui-hosts");
    let original = std::fs::read(&saved).unwrap();
    let after = run(&["demo"]);
    for expected in ["user alice", "hostname box", "port 2222", "requesttty force"] {
        assert!(stdout(&before).lines().any(|l| l == expected));
        assert!(stdout(&after).lines().any(|l| l == expected));
    }
    for invalid in ["-oBatchMode=maybe", "-oSessionType=invalid", "-oPort=0", "-oControlMaster=ask"] {
        assert!(!run(&["--save", "demo", "--force", invalid, "bad"]).status.success());
        assert_eq!(std::fs::read(&saved).unwrap(), original);
    }
}

#[test]
fn save_keeps_a_command_line_for_later() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = echo_server();
    let up = |child: &mut Child, port: u16| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(child.try_wait().unwrap().is_none(), "qsh exited");
            assert!(Instant::now() < deadline, "port {port} did not come up");
            sleep(Duration::from_millis(50));
        }
    };
    let remote = free_port();
    let (port, spec) = (s.port.to_string(), format!("{remote}:127.0.0.1:{target}"));
    let mut child = c.cmd(&["-N", "-R", &spec, "-p", &port, &dest(), "--save", "tun"]).stderr(Stdio::null()).spawn().unwrap();
    up(&mut child, remote);
    child.kill().unwrap();
    child.wait().unwrap();
    let saved = std::fs::read_to_string(c.home.path().join(".config/qsh/ui-hosts")).unwrap();
    assert!(saved.contains("Host tun\n") && saved.contains(&format!("RemoteForward {remote} 127.0.0.1:{target}")), "{saved}");
    // The name alone brings the same forward back.
    let g = stdout(&c.run(&["-G", "tun"]));
    assert!(g.contains(&format!("remoteforward {remote}:127.0.0.1:{target}")) && g.contains(&format!("port {port}")), "{g}");
    let mut child = c.cmd(&["tun"]).stderr(Stdio::null()).spawn().unwrap();
    up(&mut child, remote);
    // SessionType none: no shell that would end at once without input.
    sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "qsh tun did not keep running");
    child.kill().unwrap();
    child.wait().unwrap();
    let again = c.run(&["-N", "-p", &port, &dest(), "--save", "tun"]);
    assert!(!again.status.success() && String::from_utf8_lossy(&again.stderr).contains("--force"));
    assert!(!c.run(&["-p", &port, &dest(), "--force", "true"]).status.success());
}

/// `-R` in system mode listens through a helper running as the user; a
/// host name to listen on is refused (qshd does no DNS lookups).
#[test]
fn remote_forward_through_the_helper() {
    let env = [("QSHD_TEST_FORWARD_HELPER", "1")];
    let s = Server::start_env(tempfile::tempdir().unwrap(), "127.0.0.1:0", "gateway_ports = \"clientspecified\"\n", &env);
    let c = Client::paired(&s);
    let target = echo_server();
    let remote = free_port();
    let mut child = forwarding(&c, &s, "quic", &["-R".into(), format!("127.0.0.1:{remote}:127.0.0.1:{target}")], remote);
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", remote)).unwrap();
    sock.write_all(b"ping").unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    sock.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"echo:ping");
    child.kill().unwrap();
    child.wait().unwrap();
    let spec = format!("db.example:{}:127.0.0.1:{target}", free_port());
    let out = c.run(&["-p", &s.port.to_string(), "-o", "ExitOnForwardFailure=yes", "-N", "-R", &spec, &dest()]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not a host name"), "{err}");
}

/// A target on ::1 only, asked for as 127.0.0.1: reached only with
/// `loopback_fallback` (qshd, `-L`) or `LoopbackFallback` (qsh, `-R`).
#[test]
fn loopback_fallback_is_opt_in() {
    let Ok(l) = TcpListener::bind("[::1]:0") else { return }; // no IPv6
    let target = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(b"hi");
        }
    });
    let reply = |port: u16| {
        let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut got = Vec::new();
        let _ = sock.read_to_end(&mut got);
        got
    };
    let helper = [("QSHD_TEST_FORWARD_HELPER", "1")];
    let on = "loopback_fallback = true\n";
    for (config, env, works) in [("", &[][..], false), ("", &helper[..], false), (on, &[][..], true), (on, &helper[..], true)] {
        let s = Server::start_env(tempfile::tempdir().unwrap(), "127.0.0.1:0", config, env);
        let c = Client::paired(&s);
        let local = free_port();
        let mut child = forwarding(&c, &s, "quic", &["-L".into(), format!("{local}:127.0.0.1:{target}")], local);
        assert_eq!(reply(local) == b"hi", works, "-L with {config:?} {env:?}");
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let s = Server::start();
    let c = Client::paired(&s);
    for (option, works) in [("LoopbackFallback=no", false), ("LoopbackFallback=yes", true)] {
        let remote = free_port();
        let forwards = ["-o".into(), option.into(), "-R".into(), format!("{remote}:127.0.0.1:{target}")];
        let mut child = forwarding(&c, &s, "quic", &forwards, remote);
        assert_eq!(reply(remote) == b"hi", works, "-R with {option}");
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// A forward on every address (`-L *:...`, and `-R` with `gateway_ports`)
/// takes IPv6 connections too: `[::]` must not lose to `0.0.0.0`.
#[test]
fn forwards_on_every_address_take_ipv6_too() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        return eprintln!("skipped: no IPv6 loopback");
    }
    let s = Server::start_with("127.0.0.1", "gateway_ports = \"yes\"\n");
    let c = Client::paired(&s);
    let target = echo_server();
    let (local, remote) = (free_port(), free_port());
    let mut child = c
        .cmd(&["-p", &s.port.to_string(), "-N", "-L", &format!("*:{local}:127.0.0.1:{target}"), "-R", &format!("{remote}:127.0.0.1:{target}"), &dest()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let echo = |addr: &str, port: u16| -> Option<Vec<u8>> {
        let mut sock = std::net::TcpStream::connect((addr, port)).ok()?;
        sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        sock.write_all(b"hi").ok()?;
        sock.shutdown(std::net::Shutdown::Write).ok()?;
        let mut reply = Vec::new();
        sock.read_to_end(&mut reply).ok()?;
        Some(reply)
    };
    for port in [local, remote] {
        let deadline = Instant::now() + Duration::from_secs(10);
        while echo("127.0.0.1", port).is_none() {
            assert!(Instant::now() < deadline, "forward on port {port} did not come up");
            sleep(Duration::from_millis(50));
        }
        for addr in ["127.0.0.1", "::1"] {
            assert_eq!(echo(addr, port).as_deref(), Some(&b"echo:hi"[..]), "{addr} port {port}");
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn unknown_key_is_denied() {
    let s = Server::start();
    let c = Client::new();
    let out = c.run(&["keygen"]);
    assert!(out.status.success());
    let out = c.run(&["--accept-new-host", "-p", &s.port.to_string(), &dest(), "true"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("access denied"), "{}", stderr(&out));
}

#[test]
fn wrong_pair_code_is_rejected_and_burned() {
    let s = Server::start();
    let c = Client::new();
    let port = s.port.to_string();
    let wrong = |c: &Client| {
        let out = c.run(&["pair", "-p", &port, &dest(), "zzzz-zzzz"]);
        assert!(!out.status.success());
        assert!(stderr(&out).contains("wrong pairing code"), "{}", stderr(&out));
    };
    let pending = s.home.path().join(".config/qsh/pending_pair");
    // A typo does not waste the code, and a pairing uses it up.
    let code = s.pair_code();
    wrong(&c);
    let out = c.run(&["pair", "-p", &port, &dest(), &code]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!pending.exists(), "a code that paired is gone");
    // After pairing::TRIES wrong guesses, the real code no longer works either.
    let other = Client::new();
    let code = s.pair_code();
    for _ in 0..3 {
        wrong(&other);
    }
    let out = other.run(&["pair", "-p", &port, &dest(), &code]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no active pairing code"), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(s.authorized_keys()).unwrap().lines().count(), 1);
}

#[test]
fn removed_key_cannot_log_in() {
    let s = Server::start();
    let c = Client::paired(&s);
    let qshd = |args: &[&str]| Command::new(QSHD).args(args).env("HOME", s.home.path()).output().unwrap();
    let list = stdout(&qshd(&["keys"]));
    assert!(list.contains("  1  SHA256:") && list.contains("qsh-paired"), "{list}");
    assert!(!qshd(&["keys", "--remove", "2"]).status.success());
    let out = qshd(&["keys", "--remove", "1"]);
    assert!(stdout(&out).contains("Removed SHA256:"), "{}", stderr(&out));
    assert!(stdout(&qshd(&["keys"])).contains("No keys"));
    let out = exec(&c, &s, "quic", "echo should-not-run");
    assert!(!out.status.success() && !stdout(&out).contains("should-not-run"));
    // Keys with options, or on several lines, are listed and removed as logins read them.
    let line = std::fs::read_to_string(c.home.path().join(".config/qsh/id_ed25519.pub")).unwrap();
    std::fs::write(s.authorized_keys(), format!("restrict {line}\nfrom=\"127.0.0.1\" {line}")).unwrap();
    let list = stdout(&qshd(&["keys"]));
    assert!(list.contains("  1  SHA256:") && list.contains("on several lines") && !list.contains("  2  "), "{list}");
    assert!(exec(&c, &s, "quic", "echo in").status.success());
    assert!(stdout(&qshd(&["keys", "--remove", "1"])).contains("(2 lines)"));
    assert!(!exec(&c, &s, "quic", "echo in").status.success());
}

/// `qsh copy-id`: through ssh, the key goes there and qshd's host key is
/// pinned here; a qshd whose key ssh did not show is not trusted.
#[cfg(unix)]
#[test]
fn copy_id_sets_a_host_up_over_ssh() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    let other = Server::start();
    let host = format!("{}:{}", dest(), s.port);
    // An `ssh` that runs what it is given as if on the server: in its HOME.
    let fake_ssh = |c: &Client, server: &Server| {
        let bin = c.home.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("ssh"), format!("#!/bin/sh\nHOME='{}' exec sh -s\n", server.home.path().display())).unwrap();
        std::fs::set_permissions(bin.join("ssh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())
    };
    let c = Client::new();
    let path = fake_ssh(&c, &s);
    let out = c.cmd(&["copy-id", &host]).env("PATH", &path).output().unwrap();
    assert!(out.status.success() && stderr(&out).contains("added your key"), "{}", stderr(&out));
    let out = c.run(&["-p", &s.port.to_string(), &dest(), "echo", "in"]);
    assert_eq!(stdout(&out).trim(), "in", "{}", stderr(&out));
    let out = c.cmd(&["copy-id", &host]).env("PATH", &path).output().unwrap();
    assert!(out.status.success() && stderr(&out).contains("already there"), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(s.authorized_keys()).unwrap().lines().count(), 1);
    // ssh shows another server's host key than the qshd that answers.
    let c2 = Client::new();
    let out = c2.cmd(&["copy-id", &host]).env("PATH", fake_ssh(&c2, &other)).output().unwrap();
    assert!(!out.status.success() && stderr(&out).contains("not one of qshd's host keys"), "{}", stderr(&out));
    assert!(!c2.home.path().join(".config/qsh/known_hosts").exists());
}

#[test]
fn changed_host_key_is_refused() {
    let s = Server::start();
    let c = Client::paired(&s);
    // Point the client's known_hosts entry at a different key.
    let kh = c.home.path().join(".config/qsh/known_hosts");
    let other = qsh::keys::Identity::generate().public().to_openssh("");
    let line = std::fs::read_to_string(&kh).unwrap();
    let host = line.split_whitespace().next().unwrap();
    std::fs::write(&kh, format!("{host} {other}\n")).unwrap();
    let out = exec(&c, &s, "quic", "echo should-not-run");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("REMOTE HOST IDENTIFICATION HAS CHANGED"), "{}", stderr(&out));
    assert!(!stdout(&out).contains("should-not-run"));
    // The way out the message names: forget the key, then accept the new one.
    assert!(stderr(&out).contains("qsh forget"), "{}", stderr(&out));
    let out = c.run(&["forget", "-p", &s.port.to_string(), &dest()]);
    assert!(stdout(&out).contains("removed 1 key"), "{}{}", stdout(&out), stderr(&out));
    let out = c.run(&["--accept-new-host", "-p", &s.port.to_string(), &dest(), "echo", "again"]);
    assert_eq!(stdout(&out).trim(), "again", "{}", stderr(&out));
}

#[test]
fn ssh_authorized_keys_are_honored() {
    let s = Server::start_with("127.0.0.1", "use_ssh_authorized_keys = true\n");
    let c = Client::new();
    assert!(c.run(&["keygen"]).status.success());
    let pubkey = std::fs::read_to_string(c.home.path().join(".config/qsh/id_ed25519.pub")).unwrap();
    let ssh_dir = s.home.path().join(".ssh");
    std::fs::create_dir(&ssh_dir).unwrap();
    // Lines with options cannot be enforced and must not grant access.
    std::fs::write(ssh_dir.join("authorized_keys"), format!("from=\"10.9.9.9\" {pubkey}")).unwrap();
    let port = s.port.to_string();
    let out = c.run(&["--accept-new-host", "-p", &port, &dest(), "true"]);
    assert!(!out.status.success());
    std::fs::write(ssh_dir.join("authorized_keys"), &pubkey).unwrap();
    let out = c.run(&["--accept-new-host", "-p", &port, &dest(), "echo", "ok"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "ok\n");
}

#[test]
fn qsh_authorized_keys_can_be_turned_off() {
    let s = Server::start_with("127.0.0.1", "use_qsh_authorized_keys = false\n");
    let c = Client::new();
    assert!(c.run(&["keygen"]).status.success());
    let pubkey = std::fs::read_to_string(c.home.path().join(".config/qsh/id_ed25519.pub")).unwrap();
    let qsh_dir = s.home.path().join(".config/qsh");
    std::fs::create_dir_all(&qsh_dir).unwrap();
    std::fs::write(qsh_dir.join("authorized_keys"), &pubkey).unwrap();
    let port = s.port.to_string();
    let out = c.run(&["--accept-new-host", "-p", &port, &dest(), "true"]);
    assert!(!out.status.success(), "the qsh key file was read");
}

#[test]
fn auto_falls_back_to_tcp() {
    let s = Server::start();
    let c = Client::paired(&s);
    // Swallow UDP: a proxy that accepts TCP connections on a fresh port and
    // relays them to the server, while nothing answers UDP on that port.
    let (udp_blackhole, relay) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        if let Ok(tcp) = TcpListener::bind(("127.0.0.1", udp.local_addr().unwrap().port())) {
            break (udp, tcp);
        }
    };
    let port = relay.local_addr().unwrap().port();
    let server_port = s.port;
    std::thread::spawn(move || {
        for client in relay.incoming().flatten() {
            let upstream = std::net::TcpStream::connect(("127.0.0.1", server_port)).unwrap();
            let (mut c_read, mut u_write) = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut c_read, &mut u_write));
            let (mut c_write, mut u_read) = (client, upstream);
            std::thread::spawn(move || std::io::copy(&mut u_read, &mut c_write));
        }
    });
    // The relay uses another port, so the pinned host entry does not apply.
    let start = Instant::now();
    let out = c.run(&["-v", "--accept-new-host", "-p", &port.to_string(), &dest(), "echo", "via-fallback"]);
    drop(udp_blackhole);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "via-fallback\n");
    assert!(stderr(&out).contains("over tcp"), "{}", stderr(&out));
    assert!(start.elapsed() < Duration::from_secs(8));
}


#[test]
fn killed_client_stops_remote_command() {
    let s = Server::start();
    let c = Client::paired(&s);
    for t in ["quic", "tcp"] {
        let pidfile = s.home.path().join(format!("pid-{t}"));
        let script = format!("echo $$ > {}; exec sleep 30", pidfile.display());
        let mut child = c
            .cmd(&["--transport", t, "-p", &s.port.to_string(), &dest(), "/bin/sh", "-c", &format!("'{script}'")])
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let pid = loop {
            if let Ok(p) = std::fs::read_to_string(&pidfile) {
                if let Ok(p) = p.trim().parse::<i32>() {
                    break p;
                }
            }
            assert!(Instant::now() < deadline, "remote command did not start");
            sleep(Duration::from_millis(50));
        };
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(child.id() as i32), nix::sys::signal::Signal::SIGTERM).unwrap();
        child.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            // A zombie briefly remains until the server reaps it.
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if stat.contains(") Z ") {
                break;
            }
            assert!(Instant::now() < deadline, "{t}: remote process survived the client");
            sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn host_alias_from_config_files() {
    let s = Server::start();
    let c = Client::new();
    // A custom-named key, as referenced by IdentityFile, authorized through the
    // server's ~/.ssh/authorized_keys.
    let key = c.home.path().join(".ssh/work_key");
    assert!(c.run(&["keygen", key.to_str().unwrap()]).status.success());
    let ssh_dir = s.home.path().join(".ssh");
    std::fs::create_dir(&ssh_dir).unwrap();
    std::fs::copy(key.with_extension("pub"), ssh_dir.join("authorized_keys")).unwrap();
    // ~/.ssh/config supplies HostName/User/IdentityFile (its Port is the SSH
    // port and must be ignored); ~/.config/qsh/config supplies the qsh port.
    std::fs::write(
        c.home.path().join(".ssh/config"),
        format!("Host box\n  HostName 127.0.0.1\n  User {}\n  Port 22\n  IdentityFile ~/.ssh/work_key\n", user()),
    )
    .unwrap();
    std::fs::create_dir_all(c.home.path().join(".config/qsh")).unwrap();
    std::fs::write(c.home.path().join(".config/qsh/config"), format!("Host box\n  Port {}\n", s.port)).unwrap();

    let out = c.run(&["--accept-new-host", "box", "echo", "alias-ok"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "alias-ok\n");

    let local = c.home.path().join("note.txt");
    std::fs::write(&local, "via alias").unwrap();
    let out = c.run(&["cp", local.to_str().unwrap(), "box:note.txt"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(s.home.path().join("note.txt")).unwrap(), "via alias");
}

// ---------------------------------------------------------------------------
// `--full`: OpenSSH config compatibility and handover to ssh/scp.

/// A fake `ssh`/`scp` that records its arguments, put first in PATH.
fn fake_openssh(dir: &std::path::Path) -> (String, PathBuf) {
    let log = dir.join("openssh-args");
    for tool in ["ssh", "scp"] {
        let script = dir.join(tool);
        std::fs::write(&script, format!("#!/bin/sh\necho \"{tool} $*\" >> '{}'\nexit 7\n", log.display())).unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
    (path, log)
}

/// A UDP port with nothing listening (the kernel answers with ICMP unreachable).
fn closed_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Tests that probe or occupy qshd's standard port 4422 must not overlap.
static STANDARD_PORT: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn full_mode_uses_qshd_on_ssh_port_and_config() {
    let _port = STANDARD_PORT.lock().unwrap_or_else(|e| e.into_inner());
    // --full also looks on 4422; a qshd running there (e.g. this machine's own) would answer first.
    if UdpSocket::bind(("127.0.0.1", qsh::DEFAULT_PORT)).is_err() || TcpListener::bind(("127.0.0.1", qsh::DEFAULT_PORT)).is_err() {
        eprintln!("skipped: port {} is in use on this machine", qsh::DEFAULT_PORT);
        return;
    }
    // qshd on UDP only, as it would run on port 22 next to sshd.
    let s = Server::start_with("127.0.0.1", "tcp = false\n");
    let c = Client::paired(&s);
    let fwd_target = echo_server();
    let fwd_local = free_port();
    std::fs::create_dir_all(c.home.path().join(".ssh")).unwrap();
    std::fs::write(
        c.home.path().join(".ssh/config"),
        format!(
            "Host box\n  HostName 127.0.0.1\n  Port {}\n  User {}\n  LocalForward {fwd_local} 127.0.0.1:{fwd_target}\n",
            s.port,
            user()
        ),
    )
    .unwrap();
    // Without --full the ssh Port is ignored and nothing listens on 4422.
    let out = c.run(&["--accept-new-host", "--transport", "quic", "box", "true"]);
    assert!(!out.status.success());
    // With --full: Port and LocalForward come from ~/.ssh/config.
    let mut child = c
        .cmd(&["--full", "--accept-new-host", "box", "sleep", "5"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        if let Ok(sock) = std::net::TcpStream::connect(("127.0.0.1", fwd_local)) {
            break sock;
        }
        assert!(Instant::now() < deadline, "LocalForward from ~/.ssh/config did not come up");
        sleep(Duration::from_millis(50));
    };
    sock.write_all(b"cfg").unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    sock.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "echo:cfg");
    child.kill().unwrap();
    child.wait().unwrap();
    let out = c.run(&["--full", "box", "echo", "via-qsh"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "via-qsh\n");
}

/// Like an sshd session through pam_systemd: the user's runtime directory
/// and session bus are set, so `systemctl --user` finds the user's systemd.
#[test]
fn session_has_the_runtime_dir() {
    let uid = nix::unistd::getuid().as_raw();
    let dir = format!("/run/user/{uid}");
    if !std::path::Path::new(&dir).is_dir() {
        eprintln!("skipped: no {dir} here");
        return;
    }
    let s = Server::start();
    let c = Client::paired(&s);
    let out = c.run(&["-p", &s.port.to_string(), &dest(), "echo $XDG_RUNTIME_DIR"]);
    assert_eq!(stdout(&out), format!("{dir}\n"), "{}", stderr(&out));
}

/// `-v` tells each step, as `ssh -v` does, so a failed login shows where.
#[test]
fn verbose_tells_each_step() {
    let s = Server::start();
    let c = Client::paired(&s);
    let out = c.run(&["-v", "--accept-new-host", "-p", &s.port.to_string(), &format!("{}@127.0.0.1", user()), "true"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    for step in ["127.0.0.1 is 127.0.0.1", "connecting to 127.0.0.1:", "TLS 1.3 handshake done", "server host key: ED25519", "qsh's own key", "starting command \"true\"", "exit code 0"] {
        assert!(err.contains(step), "no {step:?} in:\n{err}");
    }
}

/// A forward in both ~/.ssh/config and qsh's config (which `qsh ui` writes)
/// is set up once, not twice (the second failing on the port in use).
#[test]
fn forward_in_both_configs_is_set_up_once() {
    let s = Server::start();
    let c = Client::paired(&s);
    let (local, remote, target) = (free_port(), free_port(), echo_server());
    let block = format!("Host box\n  HostName 127.0.0.1\n  User {}\n  LocalForward {local} 127.0.0.1:{target}\n  RemoteForward {remote} 127.0.0.1:{target}\n", user());
    std::fs::create_dir_all(c.home.path().join(".ssh")).unwrap();
    std::fs::write(c.home.path().join(".ssh/config"), &block).unwrap();
    let ours = c.home.path().join(".config/qsh/config");
    let had = std::fs::read_to_string(&ours).unwrap_or_default();
    std::fs::write(&ours, format!("Host box\n  Port {}\n{block}{had}", s.port)).unwrap();
    let out = c.run(&["--accept-new-host", "box", "echo", "ok"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "ok\n");
    assert!(!stderr(&out).contains("warning"), "{}", stderr(&out));
}

/// The common setup: qshd on its standard port 4422, sshd's port (22) in
/// ~/.ssh/config. `--full` must find qshd on 4422 instead of falling back to ssh.
#[test]
fn full_mode_finds_qshd_on_standard_port() {
    let _port = STANDARD_PORT.lock().unwrap_or_else(|e| e.into_inner());
    if UdpSocket::bind(("127.0.0.1", qsh::DEFAULT_PORT)).is_err() || TcpListener::bind(("127.0.0.1", qsh::DEFAULT_PORT)).is_err() {
        eprintln!("skipped: port {} is in use on this machine", qsh::DEFAULT_PORT);
        return;
    }
    let s = Server::start_listen(&format!("127.0.0.1:{}", qsh::DEFAULT_PORT), "");
    let c = Client::paired(&s);
    let bin = tempfile::tempdir().unwrap();
    let (path, log) = fake_openssh(bin.path());
    std::fs::create_dir_all(c.home.path().join(".ssh")).unwrap();
    // Port 22 here is sshd's; nothing qsh-related listens on UDP 22.
    std::fs::write(c.home.path().join(".ssh/config"), format!("Host std\n  HostName 127.0.0.1\n  Port 22\n  User {}\n", user())).unwrap();
    let out = c.cmd(&["--full", "-v", "std", "echo", "quic-on-4422"]).env("PATH", &path).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "quic-on-4422\n");
    assert!(stderr(&out).contains("over quic"), "{}", stderr(&out));
    assert!(!log.exists(), "ssh was used instead of qshd");
}

/// With --full, what qsh cannot parse is ssh's: queries, AD-style users,
/// options qsh does not have; qsh's own -o keywords are not passed on.
#[test]
fn full_mode_hands_unparsable_input_to_ssh() {
    let c = Client::new();
    let bin = tempfile::tempdir().unwrap();
    let (path, log) = fake_openssh(bin.path());
    let run = |args: &[&str]| c.cmd(args).env("PATH", &path).output().unwrap();
    for (args, expect) in [
        (&["--full", "-Q", "kex"][..], "ssh -Q kex"),
        (&["--full", "-O", "forward", "-L", "1:h:2", "box"][..], "ssh -O forward -L 1:h:2 box"),
        (&["--full", "--transport", "tcp", "user@corp.example@192.0.2.9", "true"][..], "ssh user@corp.example@192.0.2.9 true"),
    ] {
        let _ = std::fs::remove_file(&log);
        let out = run(args);
        assert_eq!(out.status.code(), Some(7), "{args:?}: {}", stderr(&out));
        assert_eq!(std::fs::read_to_string(&log).unwrap().trim(), expect, "{args:?}");
    }
    // qsh-only -o keywords never reach ssh.
    let cli = qsh::client::cli::SshArgs::parse(["-o", "PredictiveEcho=yes", "-o", "Compression=yes", "h"].map(String::from)).unwrap();
    assert_eq!(cli.passthrough, ["-o", "Compression=yes"]);
}

#[test]
fn full_mode_hands_over_to_ssh_and_scp() {
    let c = Client::new();
    assert!(c.run(&["keygen"]).status.success());
    let bin = tempfile::tempdir().unwrap();
    let (path, log) = fake_openssh(bin.path());
    let port = closed_udp_port();
    std::fs::create_dir_all(c.home.path().join(".ssh")).unwrap();
    std::fs::write(
        c.home.path().join(".ssh/config"),
        format!("Host plain\n  HostName 127.0.0.1\n  Port {port}\nHost jumped\n  HostName 127.0.0.1\n  ProxyJump bastion\n"),
    )
    .unwrap();
    // Pin the qsh port too, so a qshd on 4422 from a parallel test is not found.
    std::fs::create_dir_all(c.home.path().join(".config/qsh")).unwrap();
    std::fs::write(c.home.path().join(".config/qsh/config"), format!("Host plain\n  Port {port}\n")).unwrap();
    let run = |args: &[&str]| c.cmd(args).env("PATH", &path).output().unwrap();

    // No qshd on the UDP port: closed ports are detected at once, not after a timeout.
    let start = Instant::now();
    let out = run(&["--full", "-t", "-L", "9000:db:5432", "plain", "uname", "-a"]);
    assert_eq!(out.status.code(), Some(7), "exit code of ssh is passed through");
    assert!(start.elapsed() < Duration::from_millis(900), "took {:?}", start.elapsed());
    // Hosts behind ProxyJump go straight to ssh.
    run(&["--full", "jumped", "id"]);
    // `cp` hands over to scp.
    run(&["--full", "-p", "2200", "cp", "local.txt", "plain:remote.txt"]);
    // The second attempt uses the "no qshd here" cache.
    run(&["--full", "plain", "true"]);
    let calls = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = calls.lines().collect();
    assert_eq!(lines[0], "ssh -t -L 9000:db:5432 -- plain uname -a");
    assert_eq!(lines[1], "ssh -- jumped id");
    assert_eq!(lines[2], "scp -P 2200 -- local.txt plain:remote.txt");
    assert_eq!(lines[3], "ssh -- plain true");
    assert!(c.home.path().join(".config/qsh/no-qshd").exists());

    // RefuseConnection in qsh's config: ssh does not read that file, so it does not get the host.
    let qsh_config = |text: &str| {
        let f = c.home.path().join(".config/qsh/config");
        std::fs::write(&f, text).unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    };
    qsh_config("Host refused\n  RefuseConnection moved\n");
    let out = run(&["--full", "refused", "id"]);
    assert_eq!(out.status.code(), Some(255), "{}", stderr(&out));
    assert!(stderr(&out).contains("RefuseConnection: moved"), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 4, "ssh ran");
    // Nor a refusal that only may apply there, or RevokedHostKeys.
    for text in ["Match host refused version OpenSSH_9*\n  RefuseConnection moved\n", "Host refused\n  RevokedHostKeys /x\n"] {
        qsh_config(text);
        let out = run(&["--full", "refused", "id"]);
        assert_eq!(out.status.code(), Some(255), "{}", stderr(&out));
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 4, "ssh ran");
    }
    // An ssh config command is not appended again to the remote argv.
    qsh_config("Host remote\n IdentityFile \"a key\"\n");
    std::fs::write(c.home.path().join(".ssh/config"), "Host remote\n ProxyJump gate\n RemoteCommand echo test\n").unwrap();
    let out = run(&["--full", "remote"]);
    assert_eq!(out.status.code(), Some(7), "{}", stderr(&out));
    let calls = std::fs::read_to_string(&log).unwrap();
    assert_eq!(calls.lines().last(), Some("ssh -o IdentityFile=\"a key\" -- remote"));
    // In ssh's own file such a block may not apply: ssh decides.
    qsh_config("");
    let f = c.home.path().join(".ssh/config");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, "Match host maybe version OpenSSH_9*\n  RefuseConnection moved\n").unwrap();
    std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let out = run(&["--full", "maybe", "id"]);
    assert_eq!(out.status.code(), Some(7), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().last(), Some("ssh maybe id"));
}

/// A keyword in qsh's config that qsh does not carry out is warned about,
/// with its file and line; `-q` silences it.
#[test]
fn unapplied_config_keyword_warns() {
    use std::io::Write;
    let s = Server::start();
    let c = Client::paired(&s);
    let file = c.home.path().join(".config/qsh/config");
    let before = std::fs::read_to_string(&file).unwrap_or_default();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&file).unwrap();
    write!(f, "\nHost *\n  PubkeyAuthentication no\n").unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let line = before.lines().count() + 3;
    let port = s.port.to_string();
    let out = c.run(&["-p", &port, &dest(), "true"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains(&format!("line {line}: PubkeyAuthentication is not supported")), "{}", stderr(&out));
    let out = c.run(&["-q", "-p", &port, &dest(), "true"]);
    assert!(out.status.success() && !stderr(&out).contains("PubkeyAuthentication"), "{}", stderr(&out));
}

// ---------------------------------------------------------------------------
// Regression tests derived from OpenSSH vulnerabilities (see docs/openssh-cve-review.md).

/// CVE-2006-0225, CVE-2020-15778: scp passed paths through a shell.
#[test]
fn cve_cp_paths_are_not_shell_evaluated() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let local = c.home.path().join("f.txt");
    std::fs::write(&local, "x").unwrap();
    let evil = "a$(touch PWNED1)`touch PWNED2`;touch PWNED3";
    let out = c.run(&["cp", "-p", &port, local.to_str().unwrap(), &format!("{}:{evil}", dest())]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(s.home.path().join(evil).exists(), "file is stored under the literal name");
    let out = c.run(&["cp", "-p", &port, &format!("{}:$(touch PWNED4)", dest()), c.home.path().to_str().unwrap()]);
    assert!(!out.status.success());
    for n in 1..=4 {
        let name = format!("PWNED{n}");
        assert!(!s.home.path().join(&name).exists() && !c.home.path().join(&name).exists(), "{name} was created");
    }
}

/// OpenSSH 10.3: scp kept setuid/setgid bits on downloaded files.
#[test]
fn cve_download_strips_setuid_bits() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    let c = Client::paired(&s);
    let remote = s.home.path().join("suid");
    std::fs::write(&remote, "x").unwrap();
    std::fs::set_permissions(&remote, std::fs::Permissions::from_mode(0o6755)).unwrap();
    let local = c.home.path().join("suid");
    let out = c.run(&["cp", "-p", &s.port.to_string(), &format!("{}:suid", dest()), local.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::metadata(&local).unwrap().permissions().mode() & 0o7000, 0);
}

/// The same for uploads: the helper that writes the file takes no setuid,
/// setgid or sticky bit, whatever mode it is handed.
#[test]
fn cve_upload_drops_setuid_bits() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut helper = Command::new(QSHD)
        .args(["internal-recv", "--", dir.path().to_str().unwrap(), "suid", "1", "7755"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    helper.stdin.take().unwrap().write_all(b"x").unwrap();
    assert!(helper.wait().unwrap().success());
    let mode = std::fs::metadata(dir.path().join("suid")).unwrap().permissions().mode();
    assert_eq!(mode & 0o7000, 0, "{mode:o}");
    assert_ne!(mode & 0o100, 0, "{mode:o}");
}

/// An argument that is not UTF-8 is refused with a message, by qsh and by
/// qshd: no panic, and no lossy conversion that could name another file.
#[test]
fn arguments_that_are_not_utf8_are_refused() {
    use std::os::unix::ffi::OsStrExt;
    let bad = std::ffi::OsStr::from_bytes(b"ho\xffst");
    for program in [QSH, QSHD] {
        let out = Command::new(program).arg(bad).stdin(Stdio::null()).output().unwrap();
        assert_eq!(out.status.code(), Some(255), "{program}: {}", stderr(&out));
        assert!(stderr(&out).contains("is not valid UTF-8") && !stderr(&out).contains("panicked"), "{program}: {}", stderr(&out));
    }
}

/// OpenSSH 10.4/10.6: a download could land outside the intended directory.
#[test]
fn cve_download_target_stays_in_destination() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::create_dir(s.home.path().join("dir")).unwrap();
    let into = c.home.path().join("into");
    std::fs::create_dir(&into).unwrap();
    for remote in ["dir/..", ".", "dir/."] {
        let out = c.run(&["cp", "-p", &s.port.to_string(), &format!("{}:{remote}", dest()), into.to_str().unwrap()]);
        assert!(!out.status.success(), "{remote} was accepted");
    }
    assert_eq!(std::fs::read_dir(&into).unwrap().count(), 0);
}

/// OpenSSH 10.0: DisableForwarding did not disable everything it should.
#[test]
fn cve_forwarding_can_be_disabled() {
    let s = Server::start_with("127.0.0.1", "allow_tcp_forwarding = false\n");
    let c = Client::paired(&s);
    let target = echo_server();
    let local = free_port();
    let spec = format!("{local}:127.0.0.1:{target}");
    let mut child = c.cmd(&["-p", &s.port.to_string(), "-N", "-L", &spec, &dest()]).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        if let Ok(sock) = std::net::TcpStream::connect(("127.0.0.1", local)) {
            break sock;
        }
        assert!(Instant::now() < deadline, "listener did not come up");
        sleep(Duration::from_millis(50));
    };
    let _ = sock.write_all(b"ping");
    let _ = sock.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    let _ = sock.read_to_end(&mut reply);
    assert!(reply.is_empty(), "data was forwarded although forwarding is disabled");
    child.kill().unwrap();
    child.wait().unwrap();
}

/// CVE-2025-26465 class: an error while checking the host key must not skip the check.
#[test]
fn cve_host_key_errors_fail_closed() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    let c = Client::paired(&s);
    let kh = c.home.path().join(".config/qsh/known_hosts");
    std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o000)).unwrap();
    let out = c.run(&["--accept-new-host", "-p", &s.port.to_string(), &dest(), "echo", "ran"]);
    std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!out.status.success());
    assert!(!stdout(&out).contains("ran"));
}

/// CVE-2018-15473, CVE-2016-6210: user enumeration through different answers or timing.
#[test]
fn cve_no_user_enumeration() {
    let s = Server::start();
    let c = Client::new();
    assert!(c.run(&["keygen"]).status.success());
    let port = s.port.to_string();
    let attempt = |who: &str| {
        let start = Instant::now();
        let out = c.run(&["--accept-new-host", "--transport", "tcp", "-p", &port, &format!("{who}@127.0.0.1"), "true"]);
        (start.elapsed(), stderr(&out))
    };
    let msg = |e: &str| {
        let line = e.lines().find(|l| l.starts_with("qsh:")).unwrap_or("").to_string();
        line.split(" for ").next().unwrap_or("").to_string()
    };
    let median = |v: &mut Vec<(Duration, String)>| {
        v.sort_by_key(|x| x.0);
        v[v.len() / 2].0
    };
    // Other tests running at the same time add noise: a real difference
    // shows in every round, noise rarely in three.
    let mut diffs = Vec::new();
    for _ in 0..3 {
        let (mut known, mut unknown) = (Vec::new(), Vec::new());
        for _ in 0..15 {
            let (t, e) = attempt(&user());
            known.push((t, e));
            let (t, e) = attempt("qsh-no-such-user");
            unknown.push((t, e));
        }
        // The server's answer is the same; only the echoed user name in the local hint differs.
        assert!(msg(&known[0].1).contains("access denied"), "{}", known[0].1);
        assert_eq!(msg(&known[0].1), msg(&unknown[0].1));
        let (k, u) = (median(&mut known), median(&mut unknown));
        eprintln!("median time: existing user {k:?}, unknown user {u:?}");
        let diff = k.abs_diff(u);
        if diff < Duration::from_millis(15) {
            return;
        }
        diffs.push(diff);
    }
    panic!("timing differs by {diffs:?}");
}

/// CVE-2025-26466 class: unauthenticated connections from one address must not lock out others.
#[test]
fn cve_preauth_flood_is_contained() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port;
    let rt = tokio::runtime::Runtime::new().unwrap();
    // 60 TCP connections from 127.0.0.2 that never start TLS. (macOS only
    // has 127.0.0.1 on loopback unless an alias is added.)
    if std::net::TcpListener::bind("127.0.0.2:0").is_err() {
        return eprintln!("skipped: 127.0.0.2 is not available");
    }
    let flood: Vec<tokio::net::TcpStream> = rt.block_on(async {
        let mut v = Vec::new();
        for _ in 0..60 {
            let sock = tokio::net::TcpSocket::new_v4().unwrap();
            sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            if let Ok(conn) = sock.connect(([127, 0, 0, 1], port).into()).await {
                v.push(conn);
            }
        }
        v
    });
    assert!(flood.len() >= 50, "flood connections were not established");
    sleep(Duration::from_millis(300));
    // A real user from another address still gets in, over both transports.
    for t in ["quic", "tcp"] {
        let out = exec(&c, &s, t, "echo still-ok");
        assert!(out.status.success(), "{t}: {}", stderr(&out));
        assert_eq!(stdout(&out), "still-ok\n");
    }
    drop(flood);
}

/// A program that turns on focus and mouse reports and ends without
/// turning them off: qsh turns them off, or the local terminal would type
/// such reports into the next program (`[I` on switching tabs).
#[test]
fn terminal_modes_left_on_are_turned_off() {
    let s = Server::start();
    let c = Client::paired(&s);
    let pty = nix::pty::openpty(None, None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let mut child = Command::new(QSH)
        .args(["-t", "-p", &s.port.to_string(), &dest(), "printf", "'\\033[?1004h\\033[?1000h\\033[?1006h'"])
        .env("HOME", c.home.path())
        .env("TERM", "xterm")
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    let mut master = std::fs::File::from(pty.master);
    nix::fcntl::fcntl(&master, nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        let mut buf = [0u8; 4096];
        match master.read(&mut buf) {
            Ok(n) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => sleep(Duration::from_millis(20)),
        }
    }
    sleep(Duration::from_millis(100));
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = master.read(&mut buf) {
        out.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&out);
    let set = text.find("\x1b[?1004h").expect("the program's output");
    let reset = text.rfind("\x1b[?1000l\x1b[?1006l\x1b[?1004l").unwrap_or_else(|| panic!("no reset in {text:?}"));
    assert!(reset > set, "{text:?}");
    let _ = child.wait();
}

/// What the terminal still sends for a session that ends (mouse reports
/// on their way, answers to the remote side's last questions) is taken in
/// by qsh, not left for the local shell to print as `<35;176;2M`; what is
/// typed after it stays for the shell.
#[test]
fn terminal_answers_after_a_session_do_not_reach_the_shell() {
    let s = Server::start();
    let c = Client::paired(&s);
    let pty = nix::pty::openpty(None, None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let mut child = Command::new(QSH)
        .args(["-t", "-p", &s.port.to_string(), &dest(), "printf", "'\\033[?1000h\\033[?1006h'"])
        .env("HOME", c.home.path())
        .env("TERM", "xterm")
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    let mut master = std::fs::File::from(pty.master);
    nix::fcntl::fcntl(&master, nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    let mut out = Vec::new();
    let mut answered = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        let mut buf = [0u8; 4096];
        match master.read(&mut buf) {
            Ok(n) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => sleep(Duration::from_millis(20)),
        }
        // As a terminal would: what was on its way, the answer, then a key.
        if !answered && out.windows(4).any(|w| w == b"\x1b[5n") {
            master.write_all(b"\x1b[<35;176;2M\x1b]11;rgb:0000/0000/0000\x1b\\\x1b[?61;4;6c\x1b[30;1R\x1b[0nnext\n").unwrap();
            answered = true;
        }
    }
    assert!(answered, "no question at the end: {:?}", String::from_utf8_lossy(&out));
    assert!(child.wait().unwrap().success());
    // Back in line mode, the shell would read this.
    let mut left = std::fs::File::from(pty.slave);
    nix::fcntl::fcntl(&left, nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    let mut rest = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = left.read(&mut buf) {
        rest.extend_from_slice(&buf[..n]);
    }
    assert_eq!(String::from_utf8_lossy(&rest), "next\n");
}

/// Typing into a real terminal with keystroke timing obfuscation (on by
/// default): every character arrives, in order, and chaff never leaks into
/// the session.
#[test]
fn interactive_typing_with_keystroke_obfuscation() {
    let s = Server::start();
    let c = Client::paired(&s);
    let pty = nix::pty::openpty(None, None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let mut child = Command::new(QSH)
        .args(["-t", "-p", &s.port.to_string(), &dest(), "cat"])
        .env("HOME", c.home.path())
        .env("TERM", "xterm")
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    let mut master = std::fs::File::from(pty.master);
    nix::fcntl::fcntl(&master, nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    sleep(Duration::from_millis(800));
    let typed = "hello-qsh";
    for ch in typed.bytes() {
        master.write_all(&[ch]).unwrap();
        sleep(Duration::from_millis(30));
    }
    // Wait through the chaff tail, collecting the echo.
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let mut buf = [0u8; 4096];
        match master.read(&mut buf) {
            Ok(n) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => sleep(Duration::from_millis(20)),
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains(typed), "echo was {text:?}");
    assert!(!text.contains('\0'), "chaff leaked into the terminal: {text:?}");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn speed_test_command() {
    let s = Server::start();
    let c = Client::paired(&s);
    for t in ["quic", "tcp"] {
        let out = c.run(&["speed", "--transport", t, "--seconds", "1", "-p", &s.port.to_string(), &dest()]);
        assert!(out.status.success(), "{t}: {}", stderr(&out));
        let text = stdout(&out);
        for label in ["ping", "download", "upload", "Mbit/s"] {
            assert!(text.contains(label), "{t}: {text}");
        }
    }
}

/// `qsh ui` in a real terminal: lists the configured host, finds qshd on it, quits on `q`.
#[test]
fn ui_lists_hosts_and_quits() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::write(
        c.home.path().join(".config/qsh/config"),
        format!("Host box\n  HostName 127.0.0.1\n  Port {}\n  User {}\n", s.port, user()),
    )
    .unwrap();
    let pty = nix::pty::openpty(Some(&nix::pty::Winsize { ws_row: 30, ws_col: 100, ws_xpixel: 0, ws_ypixel: 0 }), None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let child = Command::new(QSH)
        .arg("ui")
        .env("HOME", c.home.path())
        .env("TERM", "xterm-256color")
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    // A failed check must not leave the ui running.
    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Killed(child);
    let mut master = std::fs::File::from(pty.master);
    nix::fcntl::fcntl(&master, nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    let mut screen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut buf = [0u8; 65536];
        match master.read(&mut buf) {
            Ok(n) if n > 0 => screen.extend_from_slice(&buf[..n]),
            _ => sleep(Duration::from_millis(50)),
        }
        let text = String::from_utf8_lossy(&screen);
        if text.contains("box") && text.contains("quic") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&screen).into_owned();
    assert!(text.contains("box"), "host missing from the menu");
    assert!(text.contains("quic"), "qshd was not detected over QUIC");
    master.write_all(b"q").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "ui did not quit on q");
        let _ = master.read(&mut [0u8; 65536]);
        sleep(Duration::from_millis(50));
    }
}

// ---------------------------------------------------------------------------
// v0.4: OpenSSH tools on top of qsh, forwarding, jump hosts, escapes, -f.

fn tree(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("sub/deep")).unwrap();
    std::fs::write(root.join("a.txt"), "alpha").unwrap();
    std::fs::write(root.join("sub/b.bin"), pseudo_random(300_000)).unwrap();
    std::fs::write(root.join("sub/deep/c"), "").unwrap();
}

fn same_tree(a: &std::path::Path, b: &std::path::Path) {
    for rel in ["a.txt", "sub/b.bin", "sub/deep/c"] {
        assert_eq!(std::fs::read(a.join(rel)).unwrap(), std::fs::read(b.join(rel)).unwrap(), "{rel}");
    }
}

#[test]
fn cp_recursive_roundtrip() {
    let s = Server::start();
    let c = Client::paired(&s);
    let src = c.home.path().join("proj");
    tree(&src);
    let port = s.port.to_string();
    for t in ["quic", "tcp"] {
        let out = c.run(&["cp", "-r", "--transport", t, "-p", &port, src.to_str().unwrap(), &format!("{}:up-{t}", dest())]);
        assert!(out.status.success(), "{t}: {}", stderr(&out));
        same_tree(&src, &s.home.path().join(format!("up-{t}")));
        let back = c.home.path().join(format!("back-{t}"));
        std::fs::create_dir(&back).unwrap();
        let out = c.run(&["cp", "-r", "--transport", t, "-p", &port, &format!("{}:up-{t}", dest()), back.to_str().unwrap()]);
        assert!(out.status.success(), "{t}: {}", stderr(&out));
        same_tree(&src, &back.join(format!("up-{t}")));
    }
}

#[test]
fn cp_recursive_edge_cases() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    // Names that look like options stay names.
    let src = c.home.path().join("-data");
    tree(&src);
    let out = c.run(&["cp", "-r", "-p", &port, src.to_str().unwrap(), &format!("{}:-backup", dest())]);
    assert!(out.status.success(), "{}", stderr(&out));
    same_tree(&src, &s.home.path().join("-backup"));
    // A remote path without a name (`host:`) copies its contents into the target.
    let whole = c.home.path().join("whole");
    let out = c.run(&["cp", "-r", "-p", &port, &format!("{}:", dest()), whole.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    same_tree(&src, &whole.join("-backup"));
    // A file the server cannot read makes the copy fail instead of silently ending early.
    if !nix_is_root() {
        let bad = s.home.path().join("bad");
        tree(&bad);
        std::fs::set_permissions(bad.join("a.txt"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let out = c.run(&["cp", "-r", "-p", &port, &format!("{}:bad", dest()), c.home.path().to_str().unwrap()]);
        assert!(!out.status.success(), "copy of an unreadable tree succeeded");
        assert!(stderr(&out).contains("copy incomplete"), "{}", stderr(&out));
    }
}

fn nix_is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

/// ssh's ProxyCommand leads to sshd, so qsh does not follow it, and never
/// connects around it either.
#[test]
fn proxy_command_is_not_bypassed() {
    let s = Server::start();
    let c = Client::paired(&s);
    let ssh = c.home.path().join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("config"), "Host 127.0.0.1\n  ProxyCommand nc %h %p\n").unwrap();
    let out = c.run(&["-p", &s.port.to_string(), &dest(), "true"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("ProxyCommand"), "{}", stderr(&out));
}

/// sftp, scp (SFTP mode), rsync and git, all with qsh as their transport.
#[test]
fn openssh_tools_over_qsh() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let env = |cmd: &mut Command| {
        cmd.env("HOME", c.home.path()).stdin(Stdio::null());
    };
    let have = |tool: &str| Command::new(tool).arg("-V").output().is_ok() || Command::new(tool).arg("--version").output().is_ok();

    if have("sftp") {
        let local = c.home.path().join("f.txt");
        std::fs::write(&local, "via sftp").unwrap();
        let batch = c.home.path().join("batch");
        std::fs::write(&batch, format!("put {} sftp.txt\nget sftp.txt {}\nls\n", local.display(), c.home.path().join("got.txt").display())).unwrap();
        let mut cmd = Command::new("sftp");
        cmd.args(["-S", QSH, "-P", &port, "-b", batch.to_str().unwrap(), &dest()]);
        env(&mut cmd);
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "sftp: {}", stderr(&out));
        assert_eq!(std::fs::read_to_string(s.home.path().join("sftp.txt")).unwrap(), "via sftp");
        assert_eq!(std::fs::read_to_string(c.home.path().join("got.txt")).unwrap(), "via sftp");
    }
    if have("scp") {
        let src = c.home.path().join("scp-tree");
        tree(&src);
        let mut cmd = Command::new("scp");
        cmd.args(["-S", QSH, "-P", &port, "-r", src.to_str().unwrap(), &format!("{}:scp-tree", dest())]);
        env(&mut cmd);
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "scp: {}", stderr(&out));
        same_tree(&src, &s.home.path().join("scp-tree"));
    }
    if have("rsync") {
        let src = c.home.path().join("rsync-src");
        tree(&src);
        let mut cmd = Command::new("rsync");
        cmd.args(["-a", "-e", &format!("{QSH} -p {port}"), &format!("{}/", src.display()), &format!("{}:rsync-dst/", dest())]);
        env(&mut cmd);
        let out = cmd.output().unwrap();
        let version = Command::new("rsync").arg("--version").output().map(|o| stdout(&o)).unwrap_or_default();
        let remote = Command::new("/usr/bin/rsync").arg("--version").output().map(|o| stdout(&o)).unwrap_or_default();
        assert!(
            out.status.success(),
            "rsync: {}\nlocal: {}\n/usr/bin/rsync: {}",
            stderr(&out),
            version.lines().next().unwrap_or_default(),
            remote.lines().next().unwrap_or_default()
        );
        same_tree(&src, &s.home.path().join("rsync-dst"));
    }
    if have("git") {
        let git = |args: &[&str], dir: &std::path::Path| {
            let mut cmd = Command::new("git");
            cmd.args(args).current_dir(dir).env("GIT_SSH_COMMAND", format!("{QSH} -p {port}"));
            env(&mut cmd);
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
        };
        let remote = s.home.path().join("repo.git");
        git(&["init", "-q", "--bare", remote.to_str().unwrap()], c.home.path());
        let work = c.home.path().join("work");
        std::fs::create_dir(&work).unwrap();
        git(&["init", "-q", "-b", "main"], &work);
        git(&["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "hi"], &work);
        git(&["push", "-q", &format!("{}:{}", dest(), remote.display()), "main"], &work);
        git(&["clone", "-q", &format!("{}:{}", dest(), remote.display()), "cloned"], c.home.path());
        assert!(c.home.path().join("cloned/.git").exists());
    }
}

#[test]
fn remote_forward_dynamic_socks_and_stdio() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = echo_server();
    let port = s.port.to_string();

    // -W: stdin/stdout to host:port through the server.
    let mut child = c
        .cmd(&["-p", &port, "-W", &format!("127.0.0.1:{target}"), &dest()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"stdio").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(stdout(&out), "echo:stdio");

    // Exercise explicit -W overrides and identical failure policy for -L
    // from the command line and the config.
    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let conflict = format!("127.0.0.1:{}:127.0.0.1:{target}", occupied.local_addr().unwrap().port());
    let stdio = format!("127.0.0.1:{target}");
    for (clear, exit, ok) in [("yes", "yes", true), ("no", "yes", false), ("no", "no", true)] {
        let out = c.run(&["-p", &port, "-W", &stdio, "-L", &conflict,
            &format!("-oClearAllForwardings={clear}"), &format!("-oExitOnForwardFailure={exit}"), &dest()]);
        assert_eq!(out.status.success(), ok, "clear={clear} exit={exit}: {}", stderr(&out));
    }

    // -R: the server listens, connections come back to the client side.
    let remote_port = free_port();
    let socks_port = free_port();
    let mut child = c
        .cmd(&["-p", &port, "-N", "-R", &format!("{remote_port}:127.0.0.1:{target}"), "-D", &socks_port.to_string(), &dest()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let connect = |p: u16| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", p)) {
                return s;
            }
            assert!(Instant::now() < deadline, "port {p} did not come up");
            sleep(Duration::from_millis(50));
        }
    };
    let mut sock = connect(remote_port);
    sock.write_all(b"reverse").unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    sock.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "echo:reverse");

    // -D: SOCKS5 CONNECT through the server.
    let mut sock = connect(socks_port);
    sock.write_all(&[5, 1, 0]).unwrap();
    let mut buf = [0u8; 2];
    sock.read_exact(&mut buf).unwrap();
    assert_eq!(buf, [5, 0]);
    let [hi, lo] = target.to_be_bytes();
    sock.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo]).unwrap();
    let mut rep = [0u8; 10];
    sock.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0, "SOCKS request failed");
    sock.write_all(b"socks").unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    sock.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "echo:socks");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn jump_host() {
    let bastion = Server::start();
    let inner = Server::start();
    let c = Client::paired(&bastion);
    let code = inner.pair_code();
    let out = c.run(&["pair", "-p", &inner.port.to_string(), &dest(), &code]);
    assert!(out.status.success(), "{}", stderr(&out));
    let jump = format!("{}:{}", dest(), bastion.port);
    let out = c.run(&["-v", "-J", &jump, "-p", &inner.port.to_string(), &dest(), "echo", "through-the-bastion"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "through-the-bastion\n");
    assert!(stderr(&out).contains("through a jump host"), "{}", stderr(&out));
}

#[test]
fn escape_sequence_disconnects() {
    let s = Server::start();
    let c = Client::paired(&s);
    let pty = nix::pty::openpty(None, None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let mut child = Command::new(QSH)
        .args(["-t", "-p", &s.port.to_string(), &dest(), "sleep", "60"])
        .env("HOME", c.home.path())
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    let mut master = std::fs::File::from(pty.master);
    sleep(Duration::from_millis(800));
    master.write_all(b"\r~.").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "~. did not end the session");
        sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(255));
}

#[test]
fn background_after_login() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = echo_server();
    let local = free_port();
    let start = Instant::now();
    // Like ssh -f, the background process keeps stdout/stderr, so do not capture them.
    let status = c
        .cmd(&["--transport", "tcp", "-f", "-N", "-L", &format!("{local}:127.0.0.1:{target}"), "-p", &s.port.to_string(), &dest()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(start.elapsed() < Duration::from_secs(5), "-f did not return");
    // The forward keeps working from the background process.
    let mut sock = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap();
    sock.write_all(b"bg").unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    sock.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "echo:bg");
    // Without a command or -N, -f is refused like in ssh.
    let out = c.run(&["-f", "-p", &s.port.to_string(), &dest()]);
    assert!(!out.status.success());
}

/// Installed as `ssh`: OpenSSH semantics, and the fallback finds the real ssh, not itself.
#[test]
fn installed_as_ssh() {
    let s = Server::start();
    let c = Client::paired(&s);
    let bin = tempfile::tempdir().unwrap();
    let ssh = bin.path().join("ssh");
    std::os::unix::fs::symlink(QSH, &ssh).unwrap();
    let fake = tempfile::tempdir().unwrap();
    let (path, log) = fake_openssh(fake.path());
    let path = format!("{}:{path}", bin.path().display());
    let run = |args: &[&str]| Command::new(&ssh).args(args).env("HOME", c.home.path()).env("PATH", &path).stdin(Stdio::null()).output().unwrap();
    // An explicit port: qshd answers there, so it is a qsh session.
    let out = run(&["-p", &s.port.to_string(), &dest(), "echo", "qsh-as-ssh"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "qsh-as-ssh\n");
    // `cp` is a host name for ssh, not a tool.
    let closed = closed_udp_port().to_string();
    let out = run(&["-p", &closed, "cp", "echo", "x"]);
    assert_eq!(out.status.code(), Some(7), "{}", stderr(&out));
    let calls = std::fs::read_to_string(&log).unwrap();
    assert_eq!(calls.trim(), format!("ssh -p {closed} -- cp echo x"));
    // -G works (git uses it to detect an OpenSSH-compatible client).
    let out = run(&["-G", "-p", "2222", "somehost"]);
    assert!(stdout(&out).contains("port 2222"), "{}", stdout(&out));
}

// ---------------------------------------------------------------------------
// v0.5: keys of any type, ssh-agent, authorized_keys options, certificates.

fn have(tool: &str) -> bool {
    Command::new("sh").args(["-c", &format!("command -v {tool}")]).output().is_ok_and(|o| o.status.success())
}

/// `ssh-keygen -t <kind>` without a passphrase; returns the private key path.
fn keygen(dir: &std::path::Path, name: &str, kind: &str) -> PathBuf {
    let path = dir.join(name);
    let out = Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-C", name, "-f"]).arg(&path).output().unwrap();
    assert!(out.status.success(), "ssh-keygen: {}", stderr(&out));
    path
}

fn public(path: &std::path::Path) -> String {
    std::fs::read_to_string(format!("{}.pub", path.display())).unwrap().trim().to_string()
}

/// A server whose ~/.ssh/authorized_keys holds `lines`, and a client with known host key.
fn server_with_keys(config: &str, lines: &[String]) -> (Server, Client) {
    let s = Server::start_with("127.0.0.1", config);
    let ssh = s.home.path().join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("authorized_keys"), lines.join("\n") + "\n").unwrap();
    (s, Client::new())
}

struct AgentProc {
    child: Child,
    sock: PathBuf,
    _dir: TempDir,
}

impl Drop for AgentProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_agent() -> AgentProc {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let child = Command::new("ssh-agent").args(["-D", "-a"]).arg(&sock).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "ssh-agent did not start");
        sleep(Duration::from_millis(20));
    }
    AgentProc { child, sock, _dir: dir }
}

#[test]
fn rsa_and_ecdsa_keys_from_files() {
    if !have("ssh-keygen") {
        return eprintln!("skipped: no ssh-keygen");
    }
    let keys = tempfile::tempdir().unwrap();
    let rsa = keygen(keys.path(), "rsa", "rsa");
    let ecdsa = keygen(keys.path(), "ecdsa", "ecdsa");
    let small = {
        let path = keys.path().join("small");
        let out = Command::new("ssh-keygen").args(["-q", "-t", "rsa", "-b", "1024", "-N", "", "-f"]).arg(&path).output().unwrap();
        out.status.success().then_some(path)
    };
    let mut lines = vec![public(&rsa), public(&ecdsa)];
    lines.extend(small.iter().map(|p| public(p)));
    let (s, c) = server_with_keys("", &lines);
    let port = s.port.to_string();
    for key in [&rsa, &ecdsa] {
        let out = c.run(&["--accept-new-host", "-p", &port, "-i", key.to_str().unwrap(), &dest(), "echo", "in"]);
        assert!(out.status.success(), "{}: {}", key.display(), stderr(&out));
        assert_eq!(stdout(&out), "in\n");
    }
    if let Some(small) = small {
        let out = c.run(&["--accept-new-host", "-p", &port, "-i", small.to_str().unwrap(), &dest(), "true"]);
        assert!(!out.status.success(), "a 1024-bit RSA key was accepted");
    }
    // An unknown key is still refused.
    let other = keygen(keys.path(), "other", "ecdsa");
    let out = c.run(&["--accept-new-host", "-p", &port, "-i", other.to_str().unwrap(), &dest(), "true"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("access denied"), "{}", stderr(&out));
}

#[test]
fn keys_from_ssh_agent() {
    if !have("ssh-agent") || !have("ssh-add") {
        return eprintln!("skipped: no ssh-agent");
    }
    let keys = tempfile::tempdir().unwrap();
    let ecdsa = keygen(keys.path(), "agent_ecdsa", "ecdsa");
    let rsa = keygen(keys.path(), "agent_rsa", "rsa");
    let (s, c) = server_with_keys("", &[public(&rsa)]);
    let agent = start_agent();
    for key in [&ecdsa, &rsa] {
        let out = Command::new("ssh-add").arg(key).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap();
        assert!(out.status.success(), "ssh-add: {}", stderr(&out));
    }
    // The key files are elsewhere: only the agent can sign.
    std::fs::remove_file(&rsa).unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec!["--accept-new-host", "-p"];
        let port = s.port.to_string();
        args.push(&port);
        args.extend_from_slice(extra);
        let d = dest();
        args.extend_from_slice(&[&d, "echo", "agent"]);
        c.cmd(&args).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap()
    };
    let out = run(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "agent\n");
    // IdentityAgent none: no agent, no key.
    let out = run(&["-o", "IdentityAgent=none"]);
    assert!(!out.status.success());
}

#[test]
fn authorized_keys_options_are_enforced() {
    if !have("ssh-keygen") {
        return eprintln!("skipped: no ssh-keygen");
    }
    let keys = tempfile::tempdir().unwrap();
    let forced = keygen(keys.path(), "forced", "ed25519");
    let limited = keygen(keys.path(), "limited", "ecdsa");
    let elsewhere = keygen(keys.path(), "elsewhere", "ecdsa");
    let target = echo_server();
    let lines = vec![
        format!(r#"command="echo forced:$SSH_ORIGINAL_COMMAND" {}"#, public(&forced)),
        format!(r#"no-pty,permitopen="127.0.0.1:{target}" {}"#, public(&limited)),
        format!(r#"from="203.0.113.0/24" {}"#, public(&elsewhere)),
        format!("unknown-option {}", public(&elsewhere)),
    ];
    let (s, c) = server_with_keys("", &lines);
    let port = s.port.to_string();
    let q = |key: &PathBuf, args: &[&str]| {
        let mut all = vec!["--accept-new-host", "-p", &port, "-i", key.to_str().unwrap()];
        all.extend_from_slice(args);
        c.run(&all)
    };
    // command=: whatever is asked, the forced command runs and sees the original.
    let out = q(&forced, &[&dest(), "id"]);
    assert_eq!(stdout(&out), "forced:id\n", "{}", stderr(&out));
    let f = keys.path().join("f.txt");
    std::fs::write(&f, "x").unwrap();
    let out = q(&forced, &["cp", f.to_str().unwrap(), &format!("{}:f.txt", dest())]);
    assert!(!out.status.success() && !s.home.path().join("f.txt").exists(), "cp despite command=");
    // no-pty: the session runs without a terminal.
    let out = q(&limited, &["-tt", &dest(), "sh", "-c", "'[ -t 0 ] && echo tty || echo no-tty'"]);
    assert_eq!(stdout(&out).trim(), "no-tty", "{}", stderr(&out));
    // permitopen: only the listed destination.
    let ok = q(&limited, &["-W", &format!("127.0.0.1:{target}"), &dest()]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    let other = echo_server();
    let denied = q(&limited, &["-W", &format!("127.0.0.1:{other}"), &dest()]);
    assert!(!denied.status.success());
    assert!(stderr(&denied).contains("not permitted"), "{}", stderr(&denied));
    // from=: the key does not work from this address (and the bad line is ignored).
    let out = q(&elsewhere, &[&dest(), "true"]);
    assert!(!out.status.success());
}

#[test]
fn user_certificates() {
    if !have("ssh-keygen") {
        return eprintln!("skipped: no ssh-keygen");
    }
    let keys = tempfile::tempdir().unwrap();
    let ca = keygen(keys.path(), "ca", "ed25519");
    let sign = |key: &PathBuf, extra: &[&str]| {
        let out = Command::new("ssh-keygen")
            .args(["-q", "-s", ca.to_str().unwrap(), "-I", "test-cert", "-V", "-5m:+1h"])
            .args(extra)
            .arg(format!("{}.pub", key.display()))
            .output()
            .unwrap();
        assert!(out.status.success(), "ssh-keygen -s: {}", stderr(&out));
    };
    // An Ed25519 key (used for TLS) and an ECDSA key, both with certificates.
    let ed = keygen(keys.path(), "ed", "ed25519");
    sign(&ed, &["-n", &user()]);
    let ec = keygen(keys.path(), "ec", "ecdsa");
    sign(&ec, &["-n", &user(), "-O", "force-command=echo from-cert"]);
    let wrong = keygen(keys.path(), "wrong", "ecdsa");
    sign(&wrong, &["-n", "somebody-else"]);
    // Without -V: valid forever (an end of 2^64-1).
    let forever = keygen(keys.path(), "forever", "ecdsa");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-s", ca.to_str().unwrap(), "-I", "forever-cert", "-n", &user()])
        .arg(format!("{}.pub", forever.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "ssh-keygen -s: {}", stderr(&out));

    // Trusted by the server for everyone.
    let ca_file = keys.path().join("user_ca.pub");
    std::fs::copy(format!("{}.pub", ca.display()), &ca_file).unwrap();
    let (s, c) = server_with_keys(&format!("trusted_user_ca_keys = \"{}\"\n", ca_file.display()), &[]);
    let port = s.port.to_string();
    let q = |key: &PathBuf, cmd: &str| c.run(&["--accept-new-host", "-p", &port, "-i", key.to_str().unwrap(), &dest(), cmd]);
    let out = q(&ed, "echo cert");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "cert\n");
    let out = q(&ec, "id");
    assert_eq!(stdout(&out), "from-cert\n", "force-command: {}", stderr(&out));
    assert!(!q(&wrong, "true").status.success(), "certificate for another principal accepted");
    let out = q(&forever, "echo forever");
    assert_eq!(stdout(&out), "forever\n", "a certificate valid forever: {}", stderr(&out));

    // A time-limited RSA CA signature must enforce the same restrictions.
    let rsa = keygen(keys.path(), "rsa-ca", "rsa");
    let signed = keygen(keys.path(), "rsa-signed", "ed25519");
    let rsa_ca = public(&rsa);
    let (rsa_server, rsa_client) = server_with_keys("", &[format!("cert-authority {rsa_ca}")]);
    for (option, permitted) in [("source-address=127.0.0.1/32", true), ("source-address=192.0.2.1/32", false)] {
        let out = Command::new("ssh-keygen")
            .args(["-q", "-s", rsa.to_str().unwrap(), "-I", "test-rsa", "-V", "-5m:+1h", "-n", &user(),
                "-O", "force-command=echo restricted", "-O", option])
            .arg(format!("{}.pub", signed.display())).output().unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        let out = rsa_client.run(&["--accept-new-host", "-o", "BatchMode=yes", "-p", &rsa_server.port.to_string(),
            "-i", signed.to_str().unwrap(), &dest(), "echo other"]);
        assert_eq!(out.status.success(), permitted, "{}", stderr(&out));
        if permitted { assert_eq!(stdout(&out), "restricted\n"); }
    }

    // Trusted by the user through a cert-authority line.
    let (s, c) = server_with_keys("", &[format!("cert-authority,principals=\"somebody-else\" {}", public(&ca))]);
    let out = c.run(&["--accept-new-host", "-p", &s.port.to_string(), "-i", wrong.to_str().unwrap(), &dest(), "echo", "ca-line"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "ca-line\n");
    let out = c.run(&["--accept-new-host", "-p", &s.port.to_string(), "-i", ed.to_str().unwrap(), &dest(), "true"]);
    assert!(!out.status.success(), "principal outside principals= accepted");

    // authorized_principals_file: the principals listed there, not the user name.
    let config = format!("trusted_user_ca_keys = \"{}\"\nauthorized_principals_file = \".ssh/principals\"\n", ca_file.display());
    let (s, c) = server_with_keys(&config, &[]);
    std::fs::write(s.home.path().join(".ssh/principals"), "command=\"echo via-principal\" somebody-else\n").unwrap();
    let port = s.port.to_string();
    let q = |key: &PathBuf| c.run(&["--accept-new-host", "-p", &port, "-i", key.to_str().unwrap(), &dest(), "id"]);
    let out = q(&wrong);
    assert_eq!(stdout(&out), "via-principal\n", "{}", stderr(&out));
    assert!(!q(&ed).status.success(), "the user name counted although the principals file does not list it");
}

#[test]
fn agent_forwarding() {
    if !have("ssh-agent") || !have("ssh-add") {
        return eprintln!("skipped: no ssh-agent");
    }
    let keys = tempfile::tempdir().unwrap();
    let key = keygen(keys.path(), "fwd", "ecdsa");
    let restricted = keygen(keys.path(), "restricted", "ed25519");
    let (s, c) = server_with_keys("", &[public(&key), format!("no-agent-forwarding {}", public(&restricted))]);
    let agent = start_agent();
    let out = Command::new("ssh-add").arg(&key).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap();
    assert!(out.status.success(), "ssh-add: {}", stderr(&out));
    let port = s.port.to_string();
    let run = |args: &[&str]| {
        let mut all = vec!["--accept-new-host", "-p", &port];
        all.extend_from_slice(args);
        c.cmd(&all).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap()
    };
    // With -A the remote side sees our agent's key; the socket is private to the user.
    let out = run(&["-A", &dest(), "sh -c 'ssh-add -l; ls -l $SSH_AUTH_SOCK'"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("fwd (ECDSA)"), "{text}");
    assert!(text.lines().last().unwrap_or_default().starts_with("srw------- "), "{text}");
    // Without -A there is no agent over there.
    let show = "sh -c 'echo [$SSH_AUTH_SOCK]'";
    let out = run(&[&dest(), show]);
    assert_eq!(stdout(&out), "[]\n");
    // no-agent-forwarding: refused with a warning, the session still runs.
    let out = run(&["-A", "-i", restricted.to_str().unwrap(), "-o", "IdentitiesOnly=yes", &dest(), show]);
    assert_eq!(stdout(&out), "[]\n", "{}", stderr(&out));
    assert!(stderr(&out).contains("agent forwarding refused"), "{}", stderr(&out));
}

/// An askpass program that answers with the lines of `answers`, one per call.
fn askpass_script(dir: &std::path::Path, answers: &[String]) -> PathBuf {
    let list = dir.join("answers");
    std::fs::write(&list, answers.join("\n") + "\n").unwrap();
    let _ = std::fs::remove_file(dir.join("count"));
    let script = dir.join("askpass.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nn=$(( $(cat '{1}' 2>/dev/null || echo 0) + 1 ))\necho $n > '{1}'\nsed -n \"${{n}}p\" '{0}'\necho \"$1\" >> '{2}'\n",
            list.display(),
            dir.join("count").display(),
            dir.join("asked").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    script
}

#[test]
fn one_time_codes() {
    use qsh::totp;
    let s = Server::start();
    let c = Client::paired(&s);
    let secret = b"0123456789abcdefghij";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let step = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let code = |s: u64| format!("{:06}", totp::code(secret, s));
    let dir = tempfile::tempdir().unwrap();
    let port = s.port.to_string();
    let login = |answers: &[String]| {
        let script = askpass_script(dir.path(), answers);
        c.cmd(&["-p", &port, &dest(), "echo", "in"]).env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").output().unwrap()
    };
    // A wrong code, then the right one.
    let now = step();
    let out = login(&["000000".to_string(), code(now)]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "in\n");
    assert!(std::fs::read_to_string(dir.path().join("asked")).unwrap().contains("One-time code"));
    // The same code cannot be used again.
    let out = login(&[code(now), code(now), code(now)]);
    assert!(!out.status.success(), "a code was accepted twice");
    // The next one works.
    let out = login(&[code(now + 1)]);
    assert!(out.status.success(), "{}", stderr(&out));
    // BatchMode never prompts.
    let out = c.run(&["-p", &port, "-o", "BatchMode=yes", &dest(), "true"]);
    assert!(!out.status.success());
    // A secret others can read is not used, and the login is refused (not let through).
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let out = login(&[code(now + 1)]);
    assert!(!out.status.success(), "a world-readable secret turned 2FA off");
}

/// The server gives up while the user fetches the code (Android stops Termux
/// meanwhile): the login starts over with the code already typed.
#[test]
fn one_time_code_survives_a_connection_lost_at_the_prompt() {
    use qsh::totp;
    let s = Server::start_with("127.0.0.1", "login_grace_time = 1\n");
    let c = Client::paired(&s);
    let secret = b"0123456789abcdefghij";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let dir = tempfile::tempdir().unwrap();
    let inner = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step))]);
    let script = dir.path().join("slow.sh");
    std::fs::write(&script, format!("#!/bin/sh\nsleep 2\nexec '{}' \"$@\"\n", inner.display())).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let port = s.port.to_string();
    let out = c.cmd(&["-p", &port, &dest(), "echo", "in"]).env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").output().unwrap();
    assert_eq!(stdout(&out), "in\n", "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(dir.path().join("count")).unwrap().trim(), "1", "the code was asked twice");
}

/// Pings work on a connection that resumed a session: a quiet terminal must
/// not count as a lost connection and reconnect over and over.
#[test]
fn quiet_session_stays_connected_after_a_resume() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let mut child = c
        .cmd(&["-tt", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-p", &port, &dest(), "sh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for pipe in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        });
    }
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    let pid = child.id().to_string();
    assert!(Command::new("kill").args(["-STOP", &pid]).status().unwrap().success());
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert!(Command::new("kill").args(["-CONT", &pid]).status().unwrap().success());
    wait_for_output(&rx, &mut seen, "reconnected", 30);
    std::thread::sleep(std::time::Duration::from_secs(6));
    seen.extend(rx.try_iter());
    assert_eq!(seen.matches("reconnected").count(), 1, "{seen}");
    let _ = child.kill();
    let _ = child.wait();
}

/// A terminal session, with what it prints, for a test of what survives.
fn terminal(mut command: Command) -> (Child, std::process::ChildStdin, std::sync::mpsc::Receiver<String>) {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for pipe in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        });
    }
    (child, stdin, rx)
}

/// Stops qsh long enough for its liveness check to give up, so that it
/// reconnects when it goes on.
fn lose_connection(child: &Child, rx: &std::sync::mpsc::Receiver<String>, seen: &mut String) {
    let pid = child.id().to_string();
    assert!(Command::new("kill").args(["-STOP", &pid]).status().unwrap().success());
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert!(Command::new("kill").args(["-CONT", &pid]).status().unwrap().success());
    wait_for_output(rx, seen, "reconnected", 30);
}

/// What the other end of a forward sends, tried until the forward is back.
fn hello_through(port: u16) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let mut text = String::new();
        let read = std::net::TcpStream::connect(("127.0.0.1", port)).and_then(|mut s| {
            s.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
            s.read_to_string(&mut text)
        });
        if read.is_ok() && !text.is_empty() {
            return text;
        }
        assert!(std::time::Instant::now() < deadline, "no answer through port {port}");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// `-L`, `-D` and `-R` do not keep a terminal session from surviving, and work after it.
#[test]
fn forwards_survive_a_reconnect() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let to = target.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut conn in target.incoming().map_while(Result::ok) {
            let _ = conn.write_all(b"hello");
        }
    });
    let (local, remote) = (free_port(), free_port());
    let (l, r) = (format!("{local}:127.0.0.1:{to}"), format!("{remote}:127.0.0.1:{to}"));
    let args = ["-tt", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-L", &l, "-R", &r, "-p", &port, &dest(), "sh"];
    let (mut child, mut stdin, rx) = terminal(c.cmd(&args));
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    assert_eq!(hello_through(local), "hello");
    assert_eq!(hello_through(remote), "hello");
    lose_connection(&child, &rx, &mut seen);
    assert_eq!(hello_through(local), "hello");
    assert_eq!(hello_through(remote), "hello");
    stdin.write_all(b"echo af$((3+3))ter\n").unwrap();
    wait_for_output(&rx, &mut seen, "af6ter", 10);
    assert!(!seen.contains("ended with the old connection"), "{seen}");
    let _ = child.kill();
    let _ = child.wait();
}

/// `totp_valid_for` limits what starts, not a forward an already-connected
/// session has; once `totp_valid_for` expires, a new `Hello::Resume` reconnect
/// must re-verify TOTP instead of extending the expired TOTP window forever.
#[test]
fn forwards_outlive_the_one_time_code() {
    use qsh::totp;
    let s = Server::start_with("127.0.0.1", "totp_valid_for = 2\n");
    let c = Client::paired(&s);
    let secret = b"0123456789abcdefghij";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let dir = tempfile::tempdir().unwrap();
    let script = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step))]);
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let to = target.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut conn in target.incoming().map_while(Result::ok) {
            let _ = conn.write_all(b"hello");
        }
    });
    let port = s.port.to_string();
    let local = free_port();
    let l = format!("{local}:127.0.0.1:{to}");
    let mut command = c.cmd(&["-tt", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-L", &l, "-p", &port, &dest(), "sh"]);
    command.env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force");
    let (mut child, mut stdin, rx) = terminal(command);
    let through = || {
        let mut text = String::new();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap();
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let _ = stream.read_to_string(&mut text);
        text
    };
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(through(), "hello", "the forward died with the one-time code");
    // Drop the connection after totp_valid_for has expired: auto-reconnect
    // (BatchMode) must be asked for a fresh one-time code, not silently resumed.
    let pid = nix::unistd::Pid::from_raw(child.id() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGSTOP).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(4));
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGCONT).unwrap();
    wait_for_output(&rx, &mut seen, "One-time code", 15);
    let _ = child.kill();
    let _ = child.wait();
}

/// With `ControlMaster` too, also once a later run has stopped the master
/// because of the expired code.
#[test]
fn forwards_through_a_master_outlive_the_one_time_code() {
    use qsh::totp;
    let s = Server::start_with("127.0.0.1", "totp_valid_for = 2\n");
    let c = Client::paired(&s);
    let secret = b"0123456789abcdefghij";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let ctl = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::write(c.home.path().join(".config/qsh/config"), format!("Host *\n    ControlMaster auto\n    ControlPersist 60\n    ControlPath {}/%C\n", ctl.path().display())).unwrap();
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let dir = tempfile::tempdir().unwrap();
    let script = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step))]);
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let to = target.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut conn in target.incoming().map_while(Result::ok) {
            let _ = conn.write_all(b"hello");
        }
    });
    let port = s.port.to_string();
    let local = free_port();
    let l = format!("{local}:127.0.0.1:{to}");
    let mut command = c.cmd(&["-tt", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-L", &l, "-p", &port, &dest(), "sh"]);
    command.env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force");
    let (mut child, mut stdin, rx) = terminal(command);
    let through = || {
        let mut text = String::new();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap();
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let _ = stream.read_to_string(&mut text);
        text
    };
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(through(), "hello", "the forward died with the one-time code");
    let script = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step + 1))]);
    let late = c.cmd(&["-p", &port, &dest(), "echo", "late"]).env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").output().unwrap();
    assert_eq!(stdout(&late), "late\n", "{}", stderr(&late));
    assert_eq!(through(), "hello", "the forward died with the master");
    let _ = child.kill();
    let _ = child.wait();
    let _ = c.run(&["-O", "exit", "-p", &port, &dest()]);
}

/// A session's programs have the agent's path in `SSH_AUTH_SOCK`, so it must
/// stay the same, and work, on the new connection.
#[test]
fn forwarded_agent_survives_a_reconnect() {
    if !have("ssh-agent") || !have("ssh-add") {
        return eprintln!("skipped: no ssh-agent");
    }
    let keys = tempfile::tempdir().unwrap();
    let key = keygen(keys.path(), "fwd", "ecdsa");
    let (s, c) = server_with_keys("", &[public(&key)]);
    let agent = start_agent();
    let out = Command::new("ssh-add").arg(&key).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap();
    assert!(out.status.success(), "ssh-add: {}", stderr(&out));
    let port = s.port.to_string();
    let mut command = c.cmd(&["--accept-new-host", "-tt", "-A", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-p", &port, &dest(), "sh"]);
    command.env("SSH_AUTH_SOCK", &agent.sock);
    let (mut child, mut stdin, rx) = terminal(command);
    let mut seen = String::new();
    stdin.write_all(b"ssh-add -l; echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    assert!(seen.contains("fwd (ECDSA)"), "{seen}");
    lose_connection(&child, &rx, &mut seen);
    seen.clear();
    // The agent comes back a moment after the session.
    for _ in 0..50 {
        stdin.write_all(b"ssh-add -l; echo af$((3+3))ter\n").unwrap();
        wait_for_output(&rx, &mut seen, "af6ter", 10);
        if seen.contains("fwd (ECDSA)") {
            break;
        }
        seen.clear();
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert!(seen.contains("fwd (ECDSA)"), "{seen}");
    let _ = child.kill();
    let _ = child.wait();
}

/// `UserKnownHostsFile none`: nothing is kept, which is no error.
#[test]
fn known_hosts_file_none_keeps_nothing() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let none = ["-o", "UserKnownHostsFile=none", "-o", "GlobalKnownHostsFile=none", "--accept-new-host", "-p", &port];
    let d = dest();
    let mut args = none.to_vec();
    args.extend([d.as_str(), "echo", "in"]);
    let out = c.run(&args);
    assert_eq!(stdout(&out), "in\n", "{}", stderr(&out));
    std::fs::write(c.home.path().join(".config/qsh/config"), "Host *\n    UserKnownHostsFile none\n").unwrap();
    let out = c.run(&["forget", "-p", &port, &d]);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// `totp_valid_for`: a shared connection opened with a one-time code works
/// without one, but only that long; then a new login asks for a code again.
#[test]
fn one_time_code_lasts_on_a_shared_connection_only_so_long() {
    use qsh::totp;
    let s = Server::start_with("127.0.0.1", "totp_valid_for = 3\n");
    let c = Client::paired(&s);
    let secret = b"0123456789abcdefghij";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let ctl = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::write(c.home.path().join(".config/qsh/config"), format!("Host *\n    ControlMaster auto\n    ControlPersist 60\n    ControlPath {}/%C\n", ctl.path().display())).unwrap();
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let dir = tempfile::tempdir().unwrap();
    let script = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step))]);
    let port = s.port.to_string();
    let run = |what: &str| c.cmd(&["-p", &port, &dest(), "echo", what]).env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").output().unwrap();
    assert_eq!(stdout(&run("first")), "first\n");
    // Through the master: no code asked; a session started then outlives
    // the code, with ServerAlive pings going on.
    std::fs::remove_file(dir.path().join("asked")).unwrap();
    let out = c
        .cmd(&["-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-p", &port, &dest(), "sleep 5; echo shared"])
        .env("SSH_ASKPASS", &script)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .output()
        .unwrap();
    assert_eq!(stdout(&out), "shared\n", "{}", stderr(&out));
    assert!(!dir.path().join("asked").exists(), "a code was asked through the master");
    // After totp_valid_for, the master's connection starts nothing new: qsh
    // logs in again, with the next code.
    let script = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step + 1))]);
    let late = c.cmd(&["-p", &port, &dest(), "echo", "late"]).env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").output().unwrap();
    assert_eq!(stdout(&late), "late\n", "{}", stderr(&late));
    assert!(std::fs::read_to_string(dir.path().join("asked")).unwrap().contains("One-time code"));
    let _ = c.run(&["-O", "exit", "-p", &port, &dest()]);
}

#[test]
fn one_time_codes_required() {
    let s = Server::start_with("127.0.0.1", "totp = \"required\"\n");
    let c = Client::paired(&s);
    let out = c.run(&["-p", &s.port.to_string(), &dest(), "true"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("qshd totp"), "{}", stderr(&out));
}

#[test]
fn host_certificates() {
    if !have("ssh-keygen") {
        return eprintln!("skipped: no ssh-keygen");
    }
    let keys = tempfile::tempdir().unwrap();
    let ca = keygen(keys.path(), "host_ca", "ed25519");
    let start = |principal: &str, forever: bool| {
        let home = tempfile::tempdir().unwrap();
        let out = Command::new(QSHD).arg("init").env("HOME", home.path()).output().unwrap();
        assert!(out.status.success(), "qshd init: {}", stderr(&out));
        let host_pub = home.path().join(".config/qsh/host_ed25519.pub");
        let mut sign = Command::new("ssh-keygen");
        sign.args(["-q", "-s", ca.to_str().unwrap(), "-I", "test-host", "-h", "-n", principal]);
        if !forever { sign.args(["-V", "-5m:+1h"]); }
        let out = sign
            .arg(&host_pub)
            .output()
            .unwrap();
        assert!(out.status.success(), "ssh-keygen -h: {}", stderr(&out));
        Server::start_in(home, "127.0.0.1:0", "")
    };
    let c = Client::new();
    assert!(c.run(&["keygen"]).status.success());
    let client_pub = std::fs::read_to_string(c.home.path().join(".config/qsh/id_ed25519.pub")).unwrap();
    let known = c.home.path().join(".config/qsh/known_hosts");
    std::fs::write(&known, format!("@cert-authority 127.0.0.1,[127.0.0.1]:* {}\n", public(&ca))).unwrap();
    let login = |s: &Server| {
        std::fs::write(s.authorized_keys(), &client_pub).unwrap();
        c.run(&["-o", "StrictHostKeyChecking=yes", "-p", &s.port.to_string(), &dest(), "echo", "trusted"])
    };
    // Signed for this host name: trusted without any prompt or known_hosts entry.
    let unlimited = start("127.0.0.1", true);
    let out = login(&unlimited);
    assert_eq!(stdout(&out), "trusted\n", "{}", stderr(&out));
    let good = start("127.0.0.1", false);
    let out = login(&good);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "trusted\n");
    // Signed for another name: not trusted (StrictHostKeyChecking=yes refuses).
    let other = start("other.example.com", false);
    assert!(!login(&other).status.success(), "certificate for another host accepted");
    // A revoked CA is not trusted either.
    let mut text = std::fs::read_to_string(&known).unwrap();
    text.push_str(&format!("@revoked * {}\n", public(&ca)));
    std::fs::write(&known, &text).unwrap();
    assert!(!login(&good).status.success(), "revoked CA accepted");
    // Not even with the host key pinned: a certificate from a revoked CA
    // means the host is refused (as OpenSSH does), not checked as a plain key.
    let host_key = std::fs::read_to_string(good.home.path().join(".config/qsh/host_ed25519.pub")).unwrap();
    let key = host_key.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    text.push_str(&format!("[127.0.0.1]:{} {key}\n", good.port));
    std::fs::write(&known, text).unwrap();
    let out = login(&good);
    assert!(!out.status.success(), "revoked CA accepted with a pinned key");
    assert!(stderr(&out).contains("certificate authority is revoked"), "{}", stderr(&out));
}

/// A UDP relay to `port` that can drop everything, like a network outage.
struct Relay {
    port: u16,
    blackhole: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

fn udp_relay(target: u16) -> Relay {
    udp_relay_with_delay(target, Duration::ZERO)
}

/// Sends each datagram on after `delay` (in order), like a long link.
fn delayed_sender(sock: UdpSocket, delay: Duration) -> std::sync::mpsc::Sender<(Vec<u8>, Option<std::net::SocketAddr>)> {
    let (tx, rx) = std::sync::mpsc::channel::<(Vec<u8>, Option<std::net::SocketAddr>)>();
    std::thread::spawn(move || {
        let mut queue: std::collections::VecDeque<(Instant, Vec<u8>, Option<std::net::SocketAddr>)> = std::collections::VecDeque::new();
        loop {
            let next = match queue.front() {
                Some((due, _, _)) => rx.recv_timeout(due.saturating_duration_since(Instant::now())),
                None => rx.recv().map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
            };
            match next {
                Ok((data, to)) => queue.push_back((Instant::now() + delay, data, to)),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            while queue.front().is_some_and(|(due, _, _)| *due <= Instant::now()) {
                let (_, data, to) = queue.pop_front().unwrap();
                let _ = match to {
                    Some(to) => sock.send_to(&data, to),
                    None => sock.send(&data),
                };
            }
        }
    });
    tx
}

fn udp_relay_with_delay(target: u16, delay: Duration) -> Relay {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").unwrap();
    back.connect(("127.0.0.1", target)).unwrap();
    let port = front.local_addr().unwrap().port();
    let blackhole = Arc::new(AtomicBool::new(false));
    let client = Arc::new(Mutex::new(None));
    {
        let (front, blackhole, client) = (front.try_clone().unwrap(), blackhole.clone(), client.clone());
        let to_server = delayed_sender(back.try_clone().unwrap(), delay);
        std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while let Ok((n, from)) = front.recv_from(&mut buf) {
                *client.lock().unwrap() = Some(from);
                if !blackhole.load(Ordering::SeqCst) {
                    let _ = to_server.send((buf[..n].to_vec(), None));
                }
            }
        });
    }
    let hole = blackhole.clone();
    let to_client = delayed_sender(front, delay);
    std::thread::spawn(move || {
        let blackhole = hole;
        let mut buf = [0u8; 65536];
        while let Ok(n) = back.recv(&mut buf) {
            let to = *client.lock().unwrap();
            if let (Some(to), false) = (to, blackhole.load(Ordering::SeqCst)) {
                let _ = to_client.send((buf[..n].to_vec(), Some(to)));
            }
        }
    });
    Relay { port, blackhole }
}

/// Reads the child's output until `needle` shows up (or panics after `secs`).
fn wait_for_output(rx: &std::sync::mpsc::Receiver<String>, seen: &mut String, needle: &str, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !seen.contains(needle) {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(chunk) => seen.push_str(&chunk),
            Err(_) => panic!("{needle:?} did not show up; output so far: {seen:?}"),
        }
    }
}

#[test]
fn session_survives_network_outage() {
    use std::sync::atomic::Ordering;
    let s = Server::start();
    let c = Client::paired(&s);
    let relay = udp_relay(s.port);
    let mut child = c
        .cmd(&[
            "-tt", "--transport", "quic", "--accept-new-host", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2",
            "-p", &relay.port.to_string(), &dest(), "sh",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for pipe in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        });
    }
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    // Output produced while the network is down must arrive after the reconnect.
    stdin.write_all(b"sleep 3; echo dur$((2+2))ing\n").unwrap();
    sleep(Duration::from_millis(300));
    relay.blackhole.store(true, Ordering::SeqCst);
    wait_for_output(&rx, &mut seen, "reconnecting", 15);
    sleep(Duration::from_secs(4));
    relay.blackhole.store(false, Ordering::SeqCst);
    wait_for_output(&rx, &mut seen, "reconnected", 30);
    wait_for_output(&rx, &mut seen, "dur4ing", 10);
    // The same shell is still there.
    stdin.write_all(b"echo af$((3+3))ter; exit 7\n").unwrap();
    wait_for_output(&rx, &mut seen, "af6ter", 10);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(7), "{seen}");
}

/// A persistent session drops nothing: output for a client that reads
/// slowly (it used to keep only the last MiB), and a paste larger than a
/// MiB (it used to be cut).
#[test]
fn persistent_session_loses_nothing() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let mut child = c.cmd(&["-tt", "-p", &port, &dest(), "seq 1 300000"]).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 16384];
    while let Ok(n @ 1..) = out.read(&mut buf) {
        got.extend_from_slice(&buf[..n]);
        sleep(Duration::from_millis(2));
    }
    assert!(child.wait().unwrap().success());
    let text = String::from_utf8_lossy(&got);
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 300000, "output lost (last line {:?})", lines.last());
    assert_eq!(lines.last(), Some(&"300000"));

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pasted");
    let data: Vec<u8> = (0..3_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let script = format!("stty raw -echo; echo READY; sleep 1; head -c {} > {}", data.len(), file.display());
    let mut child = c.cmd(&["-tt", "-p", &port, &dest(), &script]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("READY") {
        let n = out.read(&mut buf).unwrap();
        assert!(n > 0, "no READY");
        seen.extend_from_slice(&buf[..n]);
    }
    std::thread::spawn(move || while let Ok(1..) = out.read(&mut [0u8; 4096]) {});
    let mut stdin = child.stdin.take().unwrap();
    std::thread::spawn(move || stdin.write_all(&data).map(|()| data));
    // A stall fails the test instead of hanging it.
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let got = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
            panic!("the paste stalled after {got} bytes");
        }
        sleep(Duration::from_millis(100));
    };
    assert!(status.success());
    let expected: Vec<u8> = (0..3_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    assert!(std::fs::read(&file).unwrap() == expected, "the paste was cut or changed");
}

#[test]
fn hangup_ends_a_persistent_session() {
    let s = Server::start();
    let c = Client::paired(&s);
    // The session's shell is gone once the client quits normally (SIGTERM here).
    let mut child = c
        .cmd(&["-tt", "-p", &s.port.to_string(), &dest(), "sh", "-c", "'echo $$ > persist.pid; sleep 60'"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid_file = s.home.path().join("persist.pid");
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(&pid_file).map(|t| t.trim().is_empty()).unwrap_or(true) {
        assert!(Instant::now() < deadline, "session did not start");
        sleep(Duration::from_millis(50));
    }
    let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(child.id() as i32), nix::sys::signal::Signal::SIGTERM).unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok() {
        assert!(Instant::now() < deadline, "the session outlived the client's SIGTERM");
        sleep(Duration::from_millis(50));
    }
}

/// A login with a resume token skips the one-time code, so it must not give
/// more than the resumed session: no commands, files or forwarding.
#[test]
fn resume_login_can_only_resume() {
    use qsh::client::{self, ConnectOptions, Target};
    use qsh::proto::{read_msg, write_msg, PtySpec, Reply, Request};
    let s = Server::start();
    let c = Client::paired(&s);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut target = Target::parse_with(&dest(), Some(s.port), Some(c.home.path()), false).unwrap();
        target.identity_agent = Some(None);
        target.known_hosts_file = Some(c.home.path().join(".config/qsh/known_hosts"));
        let key = c.home.path().join(".config/qsh/id_ed25519");
        let opts = ConnectOptions { identities: vec![key], ..Default::default() };
        // A persistent session over a normal login.
        let conn = client::connect(&target, &opts).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let pty = PtySpec { term: "xterm".into(), cols: 80, rows: 24 };
        write_msg(&mut send, &Request::Persistent { command: Some("sleep 30".into()), env: vec![], pty }).await.unwrap();
        let Reply::Session { token } = read_msg(&mut recv).await.unwrap() else { panic!("no session") };
        // A resume login works, but only for Resume of that token.
        let resumed = client::connect(&target, &ConnectOptions { resume: Some(token.clone()), ..opts.clone() }).await.unwrap();
        for request in [
            Request::Exec { command: Some("id".into()), env: vec![], pty: None },
            Request::Download { path: ".config/qsh/authorized_keys".into() },
            Request::Subsystem { name: "sftp".into(), env: vec![] },
            Request::Resume { token: vec![0; 16], received: 0 },
        ] {
            let (mut send, mut recv) = resumed.open_bi().await.unwrap();
            write_msg(&mut send, &request).await.unwrap();
            match read_msg::<_, Reply>(&mut recv).await.unwrap() {
                Reply::Err(e) => assert!(e.contains("only resume"), "{e}"),
                other => panic!("{request:?} was answered with {other:?}"),
            }
        }
        // Forwards go on, as the session they belong to may have them.
        let (mut send, mut recv) = resumed.open_bi().await.unwrap();
        write_msg(&mut send, &Request::DirectTcp { host: "127.0.0.1".into(), port: s.port }).await.unwrap();
        assert!(matches!(read_msg::<_, Reply>(&mut recv).await.unwrap(), Reply::Ok));
        let (mut send, mut recv) = resumed.open_bi().await.unwrap();
        write_msg(&mut send, &Request::Resume { token, received: 0 }).await.unwrap();
        assert!(matches!(read_msg::<_, Reply>(&mut recv).await.unwrap(), Reply::Session { .. }));
        // An unknown token is refused at login.
        let refused = client::connect(&target, &ConnectOptions { resume: Some(vec![7; 16]), ..opts.clone() }).await;
        let err = refused.err().expect("unknown token accepted");
        assert!(format!("{err:#}").contains("session is gone"), "{err:#}");
        drop(conn);
    });
}

/// Like openrsync: stdin and stdout are one non-blocking socket.
#[test]
fn nonblocking_stdio_from_the_parent() {
    use std::os::fd::OwnedFd;
    let s = Server::start();
    let c = Client::paired(&s);
    let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    theirs.set_nonblocking(true).unwrap();
    let out = theirs.try_clone().unwrap();
    let mut child = c
        .cmd(&["-p", &s.port.to_string(), &dest(), "cat"])
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::from(OwnedFd::from(out)))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Give qsh time to start reading before any data is there.
    sleep(Duration::from_millis(500));
    ours.write_all(b"through a non-blocking socket\n").unwrap();
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    let mut text = String::new();
    ours.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = ours.read_to_string(&mut text);
    let status = child.wait().unwrap();
    assert_eq!(text, "through a non-blocking socket\n");
    assert!(status.success());
}

/// Wrong one-time codes are counted over all connections, so reconnecting
/// does not give a key thief unlimited guesses.
#[test]
fn one_time_code_guessing_is_limited_across_connections() {
    use qsh::totp;
    let s = Server::start();
    let c = Client::paired(&s);
    let secret = b"another secret bytes";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let port = s.port.to_string();
    let login = |answers: &[String]| {
        let script = askpass_script(dir.path(), answers);
        c.cmd(&["-p", &port, &dest(), "true"]).env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").output().unwrap()
    };
    let wrong = vec!["000000".to_string(); 3];
    for _ in 0..4 {
        assert!(!login(&wrong).status.success());
    }
    // Even the right code is refused now, until the window passes.
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let out = login(&[format!("{:06}", totp::code(secret, step))]);
    assert!(!out.status.success(), "the right code was accepted during the lockout");
    assert!(stderr(&out).contains("too many wrong one-time codes"), "{}", stderr(&out));
}

/// Two qshd of one user (another port, a user-mode one next to the system
/// one) share the secret: logins with one code at the same time on both
/// get in once.
#[test]
fn one_time_code_is_taken_once_across_servers() {
    use qsh::totp;
    let s = Server::start();
    let c = Client::paired(&s);
    let secret = b"a secret both share!";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    // The second qshd, on the same home.
    let mut second = Command::new(QSHD)
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("HOME", s.home.path())
        .env("QSHD_TEST_NO_TOTP_FLOOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(second.stderr.take().unwrap()).lines();
    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _second = Killed(second);
    let other_port = loop {
        let line = lines.next().expect("qshd exited before listening").unwrap();
        if let Some(rest) = line.split("listening on ").nth(1) {
            break rest.split_whitespace().next().unwrap().rsplit(':').next().unwrap().to_string();
        }
    };
    std::thread::spawn(move || lines.for_each(drop));
    // Not at the end of a step, so that every login gets the same code.
    while std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() % totp::STEP > totp::STEP - 8 {
        std::thread::sleep(Duration::from_millis(200));
    }
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let code = format!("{:06}", totp::code(secret, step));
    let ports = [s.port.to_string(), other_port];
    let logins: Vec<_> = (0..6)
        .map(|i| {
            let dir = tempfile::tempdir().unwrap();
            let script = askpass_script(dir.path(), std::slice::from_ref(&code));
            let child = c
                .cmd(&["--accept-new-host", "-p", &ports[i % 2], &dest(), "true"])
                .env("SSH_ASKPASS", &script)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            (dir, child)
        })
        .collect();
    let outs: Vec<_> = logins.into_iter().map(|(_dir, child)| child.wait_with_output().unwrap()).collect();
    let ok = outs.iter().filter(|o| o.status.success()).count();
    assert_eq!(ok, 1, "one code let {ok} logins in: {:?}", outs.iter().map(stderr).collect::<Vec<_>>());
}

/// Through a master, a command that ends without reading all its input
/// still gives its output and exit status, while more input is on the way.
#[test]
fn shared_session_keeps_output_after_input_is_refused() {
    let s = Server::start();
    let c = Client::paired(&s);
    let sock = c.home.path().join("master.sock");
    std::fs::write(c.home.path().join(".config/qsh/config"), format!("Host *\n    ControlMaster auto\n    ControlPersist 30\n    ControlPath {}\n", sock.display())).unwrap();
    let port = s.port.to_string();
    let out = c.run(&["-p", &port, &dest(), "true"]);
    assert!(out.status.success(), "{}", stderr(&out));
    for i in 0..10 {
        let mut child = c.cmd(&["-v", "-p", &port, &dest(), "head -c 3; exit 7"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // Input keeps coming after the command is gone.
        let feeder = std::thread::spawn(move || {
            let chunk = [b'x'; 65536];
            while stdin.write_all(&chunk).is_ok() {}
        });
        let out = child.wait_with_output().unwrap();
        feeder.join().unwrap();
        assert_eq!((stdout(&out).as_str(), out.status.code()), ("xxx", Some(7)), "run {i}: {}", stderr(&out));
        assert!(stderr(&out).contains("shared connection"), "{}", stderr(&out));
    }
    let _ = c.run(&["-O", "exit", "-p", &port, &dest()]);
}

/// `ControlMaster auto` + `ControlPersist` in qsh's config: the first run
/// leaves a master in the background, later runs (sessions, copies) go
/// through it without a login of their own, and `-O check|exit` talk to it.
#[test]
fn connection_sharing_with_a_background_master() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::write(c.home.path().join(".config/qsh/config"), "Host *\n    ControlMaster auto\n    ControlPersist 60\n    ControlPath /tmp/qsh-test-%C\n").unwrap();
    let port = s.port.to_string();
    let out = c.run(&["-p", &port, &dest(), "echo", "one"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "one\n");
    let out = c.run(&["-O", "check", "-p", &port, &dest()]);
    assert!(stderr(&out).contains("Master running"), "{}", stderr(&out));
    // Without the key on the server only the master's connection still works.
    std::fs::remove_file(s.authorized_keys()).unwrap();
    for i in 0..3 {
        let out = c.run(&["-v", "-p", &port, &dest(), "echo", &format!("via-master-{i}")]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("via-master-{i}\n"));
        assert!(stderr(&out).contains("shared connection"), "{}", stderr(&out));
    }
    let local = c.home.path().join("shared.txt");
    std::fs::write(&local, b"copied through the master").unwrap();
    let out = c.run(&["cp", "-p", &port, local.to_str().unwrap(), &format!("{}:shared.txt", dest())]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(s.home.path().join("shared.txt")).unwrap(), b"copied through the master");
    let mut child = c.cmd(&["-p", &port, &dest(), "wc", "-c"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(&[b'x'; 100_000]).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(stdout(&out).trim(), "100000");
    // A client killed while its command runs: the command ends on the server
    // too, as without a master (the master just sees the socket close).
    let pidfile = s.home.path().join("cmd.pid");
    let mut child = c.cmd(&["-p", &port, &dest(), "sh", "-c", &format!("'echo $$ > {}; exec sleep 300'", pidfile.display())]).spawn().unwrap();
    let pid = wait_for_file(&pidfile);
    assert!(std::path::Path::new(&format!("/proc/{pid}")).exists() || !cfg!(target_os = "linux"));
    child.kill().unwrap();
    let _ = child.wait();
    let gone = (0..50).any(|_| {
        sleep(Duration::from_millis(100));
        !process_alive(&pid)
    });
    assert!(gone, "the command outlived its client");
    // -R goes through the master (no login: the key is gone), held for as
    // long as its run lives: a run killed with SIGKILL gives the port back.
    let (rport, target) = (free_port(), echo_server());
    let spec = format!("{rport}:127.0.0.1:{target}");
    for round in 0..2 {
        let mut child = c.cmd(&["-o", "BatchMode=yes", "-R", &spec, "-p", &port, &dest(), "sleep", "30"]).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut sock = loop {
            if let Ok(sock) = std::net::TcpStream::connect(("127.0.0.1", rport)) {
                break sock;
            }
            assert!(Instant::now() < deadline, "round {round}: -R through the master did not come up");
            sleep(Duration::from_millis(50));
        };
        sock.write_all(b"held").unwrap();
        sock.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        sock.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "echo:held");
        child.kill().unwrap();
        let _ = child.wait();
        let freed = (0..50).any(|_| {
            sleep(Duration::from_millis(100));
            std::net::TcpStream::connect(("127.0.0.1", rport)).is_err()
        });
        assert!(freed, "round {round}: the master kept -R {spec} after its run was killed");
    }
    let out = c.run(&["-O", "exit", "-p", &port, &dest()]);
    assert!(out.status.success(), "{}", stderr(&out));
    sleep(Duration::from_millis(300));
    let out = c.run(&["-O", "check", "-p", &port, &dest()]);
    assert!(!out.status.success(), "the master is still there");
    let out = c.run(&["-o", "BatchMode=yes", "-p", &port, &dest(), "true"]);
    assert!(!out.status.success(), "logged in without a key");
}

/// Waits for a file to have content (a pid written by a remote command) and returns it.
fn wait_for_file(path: &std::path::Path) -> String {
    for _ in 0..100 {
        if let Ok(text) = std::fs::read_to_string(path) {
            if text.ends_with('\n') {
                return text.trim().to_string();
            }
        }
        sleep(Duration::from_millis(50));
    }
    panic!("{} never appeared", path.display());
}

fn process_alive(pid: &str) -> bool {
    Command::new("kill").args(["-0", pid]).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// `-M -f -N -S path`: a master in the foreground process (here sent to the
/// background with -f); `-S path` uses it.
#[test]
fn connection_sharing_with_an_explicit_socket() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let sock = c.home.path().join("master.sock");
    let sock = sock.to_str().unwrap();
    let status = c.cmd(&["-M", "-f", "-N", "-S", sock, "-p", &port, &dest()]).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
    assert!(status.success());
    std::fs::remove_file(s.authorized_keys()).unwrap();
    let out = c.run(&["-S", sock, "-p", &port, &dest(), "echo", "shared"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "shared\n");
    // Without -S this run has no master to use.
    let out = c.run(&["-p", &port, "-o", "BatchMode=yes", &dest(), "true"]);
    assert!(!out.status.success());
    let out = c.run(&["-S", sock, "-O", "exit", &dest()]);
    assert!(out.status.success(), "{}", stderr(&out));
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::path::Path::new(sock).exists() {
        assert!(Instant::now() < deadline, "the master did not exit");
        sleep(Duration::from_millis(50));
    }
}

/// A terminal session started through a master keeps running when the
/// master goes away: qsh logs in by itself and resumes it.
#[test]
fn shared_session_survives_the_master() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::write(c.home.path().join(".config/qsh/config"), "Host *\n    ControlMaster auto\n    ControlPersist 60\n    ControlPath /tmp/qsh-test-%C\n").unwrap();
    let port = s.port.to_string();
    assert!(c.run(&["-p", &port, &dest(), "true"]).status.success());
    let mut child = c
        .cmd(&["-tt", "-v", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-p", &port, &dest(), "sh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for pipe in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        });
    }
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    assert!(seen.contains("shared connection"), "{seen}");
    assert!(c.run(&["-O", "exit", "-p", &port, &dest()]).status.success());
    wait_for_output(&rx, &mut seen, "reconnected", 30);
    stdin.write_all(b"echo af$((3+3))ter; exit 7\n").unwrap();
    wait_for_output(&rx, &mut seen, "af6ter", 10);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(7), "{seen}");
}

/// On a slow link, typed characters show up before the server's echo, and
/// the screen ends up exactly as the server drew it.
#[test]
fn typing_is_predicted_on_a_slow_link() {
    let s = Server::start();
    let c = Client::paired(&s);
    let relay = udp_relay_with_delay(s.port, Duration::from_millis(150));
    let pty = nix::pty::openpty(Some(&nix::pty::Winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 }), None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let mut child = Command::new(QSH)
        .args(["-t", "--accept-new-host", "--transport", "quic", "-p", &relay.port.to_string(), &dest(), "env PS1=\'$ \' sh"])
        .env("HOME", c.home.path())
        .env("TERM", "xterm-256color")
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    let mut master = std::fs::File::from(pty.master);
    nix::fcntl::fcntl(&master, nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
    let mut screen = vt100::Parser::new(
        std::num::NonZeroU16::new(24).unwrap(),
        std::num::NonZeroU16::new(80).unwrap(),
        0,
    );
    let read_until = |master: &mut std::fs::File, screen: &mut vt100::Parser, what: &dyn Fn(&str) -> bool, secs: f64| {
        let deadline = Instant::now() + Duration::from_secs_f64(secs);
        loop {
            let mut buf = [0u8; 65536];
            match master.read(&mut buf) {
                Ok(n) if n > 0 => screen.process(&buf[..n]),
                _ => sleep(Duration::from_millis(5)),
            }
            if what(&screen.screen().contents()) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
        }
    };
    assert!(read_until(&mut master, &mut screen, &|t| t.contains("$ "), 15.0), "no prompt: {}", screen.screen().contents());
    // The first character confirms that the server echoes; it takes a round trip.
    master.write_all(b"e").unwrap();
    assert!(read_until(&mut master, &mut screen, &|t| t.contains("$ e"), 5.0));
    let started = Instant::now();
    master.write_all(b"c").unwrap();
    assert!(read_until(&mut master, &mut screen, &|t| t.contains("$ ec"), 5.0));
    let shown = started.elapsed();
    assert!(shown < Duration::from_millis(200), "the typed character took {shown:?} to show up");
    master.write_all(b"ho pre$((1+1))dicted\r").unwrap();
    assert!(read_until(&mut master, &mut screen, &|t| t.contains("\npre2dicted"), 10.0), "{}", screen.screen().contents());
    assert!(screen.screen().contents().contains("$ echo pre$((1+1))dicted\n"), "{}", screen.screen().contents());
    master.write_all(b"exit\r").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "qsh did not exit");
        let _ = master.read(&mut [0u8; 65536]);
        sleep(Duration::from_millis(20));
    }
}

/// `revoked_keys`: a key list or a KRL from `ssh-keygen -k` (keys,
/// certificate serials and key IDs); an unreadable list refuses everyone.
#[test]
fn revoked_keys_and_krl() {
    if !have("ssh-keygen") {
        return eprintln!("skipped: no ssh-keygen");
    }
    let keys = tempfile::tempdir().unwrap();
    let ca = keygen(keys.path(), "ca", "ed25519");
    let certified = keygen(keys.path(), "certified", "ed25519");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-s", ca.to_str().unwrap(), "-I", "laptop", "-z", "42", "-n", &user(), "-V", "-5m:+1h"])
        .arg(format!("{}.pub", certified.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let ec = keygen(keys.path(), "ec", "ecdsa");
    let ed = keygen(keys.path(), "ed", "ed25519");
    let list = keys.path().join("revoked");
    std::fs::write(&list, "").unwrap();
    let ca_file = keys.path().join("user_ca.pub");
    std::fs::copy(format!("{}.pub", ca.display()), &ca_file).unwrap();
    let config = format!("trusted_user_ca_keys = \"{}\"\nrevoked_keys = \"{}\"\n", ca_file.display(), list.display());
    let (s, c) = server_with_keys(&config, &[public(&ec), public(&ed)]);
    let port = s.port.to_string();
    let works = |key: &PathBuf| {
        let out = c.run(&["--accept-new-host", "-o", "BatchMode=yes", "-p", &port, "-i", key.to_str().unwrap(), &dest(), "true"]);
        if !out.status.success() {
            eprintln!("{}: {}", key.display(), stderr(&out));
        }
        out.status.success()
    };
    let krl = |extra: &[&str], input: &str| {
        let spec = keys.path().join("spec");
        std::fs::write(&spec, input).unwrap();
        let _ = std::fs::remove_file(&list);
        let out = Command::new("ssh-keygen").args(["-q", "-k", "-f", list.to_str().unwrap()]).args(extra).arg(&spec).output().unwrap();
        assert!(out.status.success(), "ssh-keygen -k: {}", stderr(&out));
    };
    assert!(works(&ec) && works(&ed) && works(&certified), "nothing is revoked yet");
    std::fs::write(&list, public(&ec) + "\n").unwrap();
    assert!(!works(&ec), "revoked by the text list");
    assert!(works(&ed));
    krl(&[], &public(&ed));
    assert!(!works(&ed), "revoked by a KRL");
    assert!(works(&ec));
    let ca_pub = format!("{}.pub", ca.display());
    krl(&["-s", &ca_pub], "serial: 40-45\n");
    assert!(!works(&certified), "certificate serial revoked");
    krl(&["-s", &ca_pub], "id: laptop\n");
    assert!(!works(&certified), "certificate key ID revoked");
    krl(&["-s", &ca_pub], "serial: 43\n");
    assert!(works(&certified), "another serial");
    krl(&[], &public(&ca));
    assert!(!works(&certified), "the CA itself revoked");
    // A certificate in the text list revokes its key, and only that.
    let cert_line = std::fs::read_to_string(format!("{}-cert.pub", certified.display())).unwrap();
    std::fs::write(&list, cert_line).unwrap();
    assert!(!works(&certified), "revoked by its certificate line");
    assert!(works(&ec) && works(&ed), "a certificate line must not break the list");
    std::fs::write(&list, "garbage\n").unwrap();
    assert!(!works(&ec) && !works(&ed), "a damaged list must refuse everyone");
}

/// `qsh multi`: a command on several hosts (named or from a group), output
/// prefixed per host, failures summed up at the end.
#[test]
fn command_on_several_hosts() {
    let a = Server::start();
    let b = Server::start();
    let c = Client::paired(&a);
    // The same client key on the second server.
    std::fs::create_dir_all(b.authorized_keys().parent().unwrap()).unwrap();
    std::fs::copy(a.authorized_keys(), b.authorized_keys()).unwrap();
    let host_a = format!("{}:{}", dest(), a.port);
    let host_b = format!("{}:{}", dest(), b.port);
    std::fs::write(c.home.path().join(".config/qsh/groups"), format!("both = [{host_a:?}, {host_b:?}]\n")).unwrap();
    let out = c.run(&["multi", "--accept-new-host", "-g", "both", "--", "echo", "hello", "from", "$HOME"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    for (host, server) in [(&host_a, &a), (&host_b, &b)] {
        let line = format!("{host} | hello from {}", server.home.path().display());
        assert!(text.lines().any(|l| l.trim_end() == line), "missing {line:?} in\n{text}");
    }
    // A failing command and an unreachable host are reported, and set the exit code.
    let dead = format!("{}:{}", dest(), free_port());
    let out = c.run(&["multi", "--transport", "tcp", &host_a, &dead, "--", "exit", "3"]);
    assert_eq!(out.status.code(), Some(255), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains(&format!("{host_a}: exit code 3")), "{err}");
    assert!(err.contains(&format!("{dead}: exit code 255")) && err.contains("qsh doctor"), "{err}");
    let out = c.run(&["multi", "-g", "nope", "--", "true"]);
    assert!(!out.status.success());
    // --json: one array at the end, for scripts.
    let out = c.run(&["multi", "--json", "--transport", "tcp", &host_a, &dead, "--", "echo", "hi;", "exit", "3"]);
    assert_eq!(out.status.code(), Some(255));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v[0]["host"], host_a.as_str());
    assert_eq!(v[0]["exit"], 3);
    assert_eq!(v[0]["stdout"][0], "hi");
    assert_eq!(v[1]["exit"], 255);
}

/// A server that has the whole file answers and closes the stream before
/// the client has written its end: the copy is complete, not an error.
#[test]
fn upload_is_complete_when_the_server_finishes_first() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let local = c.home.path().join("text.txt");
    let text: Vec<u8> = (0..50_000).flat_map(|i| format!("line {i}: the same old text again\n").into_bytes()).collect();
    std::fs::write(&local, &text).unwrap();
    for (t, flags) in [("quic", &["-C"][..]), ("tcp", &["-C"][..]), ("quic", &[][..])] {
        let remote = format!("{}:up-{t}-{}", dest(), flags.len());
        let mut args = vec!["cp", "--transport", t, "-p", &port];
        args.extend(flags);
        args.extend([local.to_str().unwrap(), &remote]);
        let out = c.cmd(&args).env("QSH_TEST_SLOW_UPLOAD_END", "1").output().unwrap();
        assert!(out.status.success(), "{t} {flags:?}: {}", stderr(&out));
        assert_eq!(std::fs::read(s.home.path().join(format!("up-{t}-{}", flags.len()))).unwrap(), text, "{t} {flags:?}");
    }
}

/// `qsh cp -C`: zstd-compressed copies, files and trees, both ways.
#[test]
fn compressed_copies() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let text: Vec<u8> = (0..200_000).flat_map(|i| format!("line {i}: the same old text again\n").into_bytes()).collect();
    let random = pseudo_random(1_000_000);
    let src = c.home.path().join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("text.txt"), &text).unwrap();
    std::fs::write(src.join("sub/random.bin"), &random).unwrap();
    for (t, file, data) in [("quic", "text.txt", &text), ("tcp", "sub/random.bin", &random)] {
        let local = src.join(file);
        let out = c.run(&["cp", "-C", "--transport", t, "-p", &port, local.to_str().unwrap(), &format!("{}:up-{t}", dest())]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(&std::fs::read(s.home.path().join(format!("up-{t}"))).unwrap(), data, "upload over {t}");
        let back = c.home.path().join(format!("down-{t}"));
        let out = c.run(&["cp", "-C", "--transport", t, "-p", &port, &format!("{}:up-{t}", dest()), back.to_str().unwrap()]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(&std::fs::read(&back).unwrap(), data, "download over {t}");
    }
    let out = c.run(&["cp", "-v", "-C", "-p", &port, &format!("{}:up-quic", dest()), c.home.path().join("v").to_str().unwrap()]);
    assert!(out.status.success() && !stderr(&out).contains("without compression"), "{}", stderr(&out));
    // `Compression yes` in the config works like -C.
    std::fs::write(c.home.path().join(".config/qsh/config"), "Host *\n    Compression yes\n").unwrap();
    let out = c.run(&["cp", "-r", "-p", &port, src.to_str().unwrap(), &format!("{}:tree", dest())]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(s.home.path().join("tree/text.txt")).unwrap(), text);
    let back = c.home.path().join("back");
    std::fs::create_dir(&back).unwrap();
    let out = c.run(&["cp", "-r", "-p", &port, &format!("{}:tree", dest()), back.to_str().unwrap()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(back.join("tree/sub/random.bin")).unwrap(), random);
    assert_eq!(std::fs::read(back.join("tree/text.txt")).unwrap(), text);
    // A failure inside a compressed tree download still reaches the client.
    let locked = s.home.path().join("tree/sub");
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let out = c.run(&["cp", "-r", "-p", &port, &format!("{}:tree", dest()), c.home.path().join("again").to_str().unwrap()]);
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    if nix::unistd::geteuid().is_root() {
        return; // root reads it anyway
    }
    assert!(!out.status.success(), "unreadable directory not reported");
}

/// A control socket that cannot be made (here: a path longer than Unix
/// sockets allow) only means no sharing; the command still runs.
#[test]
fn sharing_falls_back_when_the_socket_cannot_be_made() {
    let s = Server::start();
    let c = Client::paired(&s);
    let long = c.home.path().join("x".repeat(120));
    std::fs::create_dir_all(&long).unwrap();
    let config = format!("Host *\n    ControlMaster auto\n    ControlPersist 60\n    ControlPath {}/%C\n", long.display());
    std::fs::write(c.home.path().join(".config/qsh/config"), config).unwrap();
    let out = c.run(&["-p", &s.port.to_string(), &dest(), "echo", "still works"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "still works\n");
    assert!(stderr(&out).contains("not sharing"), "{}", stderr(&out));
}

/// A directory whose ancestors only root or this user can write to.
fn safe_dir() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let me = nix::unistd::geteuid().as_raw();
    let candidates = [PathBuf::from(env!("CARGO_TARGET_TMPDIR")), std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(".cache")];
    candidates.into_iter().find(|dir| {
        std::fs::create_dir_all(dir).is_ok()
            && dir.ancestors().all(|p| std::fs::metadata(p).is_ok_and(|m| (m.uid() == 0 || m.uid() == me) && m.mode() & 0o022 == 0))
    })
}

/// `authorized_keys_command`: keys printed by a program, with tokens; an
/// unsafe program (writable by others) is not run.
#[test]
fn keys_from_a_command() {
    let c = Client::new();
    let out = c.run(&["keygen"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let public = std::fs::read_to_string(c.home.path().join(".config/qsh/id_ed25519.pub")).unwrap();
    // Not below a directory others can write to (like /tmp): those are refused.
    let Some(base) = safe_dir() else {
        return eprintln!("skipped: no directory here that only root and this user can write to");
    };
    let dir = tempfile::tempdir_in(base).unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, &public).unwrap();
    let log = dir.path().join("log");
    let prog = dir.path().join("prog");
    std::fs::write(&prog, format!("#!/bin/sh\necho \"$@\" >> {}\ncat {}\n", log.display(), keys.display())).unwrap();
    std::fs::set_permissions(&prog, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let s = Server::start_with("127.0.0.1", &format!("authorized_keys_command = \"{} %u %t %f\"\n", prog.display()));
    let port = s.port.to_string();
    let out = c.run(&["--accept-new-host", "-p", &port, &dest(), "echo", "via-command"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "via-command\n");
    let args = std::fs::read_to_string(&log).unwrap();
    assert!(args.starts_with(&format!("{} ssh-ed25519 SHA256:", user())), "{args}");
    // Writable by others: refused, so the login fails.
    std::fs::set_permissions(&prog, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
    let out = c.run(&["-o", "BatchMode=yes", "-p", &port, &dest(), "true"]);
    assert!(!out.status.success(), "an unsafe command was used");
    // Too much output: refused at once, not after the command's time is up.
    std::fs::write(&prog, format!("#!/bin/sh\nhead -c 3000000 /dev/zero | tr '\\0' '#'\ncat {}\n", keys.display())).unwrap();
    std::fs::set_permissions(&prog, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let started = Instant::now();
    let out = c.run(&["-o", "BatchMode=yes", "-p", &port, &dest(), "true"]);
    assert!(!out.status.success(), "a command printing too much was used");
    assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    assert!(s.log().contains("printed more than"), "{}", s.log());
}

/// A host without an open port: it keeps `qsh -N -R` to a public qshd, and
/// clients reach it with `-J public`. The session is encrypted end to end
/// (the public host only relays the bytes).
#[test]
fn reaching_a_host_without_an_open_port() {
    let public = Server::start();
    let hidden = Server::start();
    let c = Client::paired(&public);
    // The client's key is accepted on the hidden host too.
    std::fs::create_dir_all(hidden.authorized_keys().parent().unwrap()).unwrap();
    std::fs::copy(public.authorized_keys(), hidden.authorized_keys()).unwrap();
    // The hidden host's tunnel (here run with the same key, as its own user would).
    let relay_port = free_port();
    let mut tunnel = c
        .cmd(&["-N", "-R", &format!("{relay_port}:127.0.0.1:{}", hidden.port), "-p", &public.port.to_string(), &dest()])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let jump = format!("{}:{}", dest(), public.port);
    let target = format!("{}@localhost:{relay_port}", user());
    let out = loop {
        let out = c.run(&["--accept-new-host", "-J", &jump, &target, "echo", "behind-nat"]);
        if out.status.success() || Instant::now() > deadline {
            break out;
        }
        sleep(Duration::from_millis(200));
    };
    let _ = tunnel.kill();
    let _ = tunnel.wait();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "behind-nat\n");
}

/// A host remembered as having no qshd (`--full` then goes to ssh) is
/// taken again as soon as a check finds qshd there.
#[test]
fn a_check_that_finds_qshd_clears_the_no_qshd_mark() {
    let s = Server::start();
    let c = Client::paired(&s);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mark = c.home.path().join(".config/qsh/no-qshd");
    std::fs::write(&mark, format!("[127.0.0.1]:{} {now}\n", s.port)).unwrap();
    let full = |c: &Client| c.cmd(&["--full", "-v", "-p", &s.port.to_string(), &dest(), "echo", "via-qshd"]).env("PATH", "/nonexistent").output().unwrap();
    // No ssh on PATH: handing over fails, which shows it was tried.
    assert!(!stdout(&full(&c)).contains("via-qshd"));
    assert!(c.run(&["doctor", &format!("{}:{}", dest(), s.port)]).status.success());
    assert!(!std::fs::read_to_string(&mark).unwrap().contains("127.0.0.1"));
    let out = full(&c);
    assert_eq!(stdout(&out).trim(), "via-qshd", "{}", stderr(&out));
}

/// `qsh doctor`: every step for a working host; a hint where it breaks.
#[test]
fn doctor_explains_problems() {
    let s = Server::start();
    let c = Client::paired(&s);
    let host = format!("{}:{}", dest(), s.port);
    let out = c.run(&["doctor", &host]);
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    for step in ["✓ quic", "✓ tcp", "✓ host key", "✓ login"] {
        assert!(text.contains(step), "{step} missing:\n{text}");
    }
    // A client whose key the server does not know.
    let stranger = Client::new();
    std::fs::create_dir_all(stranger.home.path().join(".config/qsh")).unwrap();
    std::fs::copy(c.home.path().join(".config/qsh/known_hosts"), stranger.home.path().join(".config/qsh/known_hosts")).unwrap();
    let out = stranger.run(&["doctor", &host]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("qsh pair"), "{}", stdout(&out));
    // Nothing listening.
    let out = c.run(&["doctor", &format!("{}:{}", dest(), free_port())]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("is qshd running"), "{}", stdout(&out));
    // --json: the same checks, with their hints, for scripts.
    let out = stranger.run(&["doctor", "--json", &host]);
    assert_eq!(out.status.code(), Some(1));
    let checks: Vec<serde_json::Value> = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(checks.iter().any(|c| c["status"] == "ok" && c["check"] == "quic"), "{checks:?}");
    let bad = checks.iter().find(|c| c["status"] == "bad").unwrap();
    assert!(bad["hints"].to_string().contains("qsh pair"), "{bad}");
    assert!(bad["section"].as_str().unwrap().contains(&host), "{bad}");
}

/// Findings of a review of connection sharing: `-f` does not wait for the
/// background master, `ssh` (a symlink to qsh) finds the same master, and
/// an attached `-N` client keeps the master beyond ControlPersist.
#[test]
fn connection_sharing_edge_cases() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::write(
        c.home.path().join(".config/qsh/config"),
        "Host *\n    ControlMaster auto\n    ControlPersist 2\n    ControlPath /tmp/qsh-test-%C\n",
    )
    .unwrap();
    let port = s.port.to_string();
    // -f returns once logged in, although the master lives on.
    let started = Instant::now();
    let status = c
        .cmd(&["-f", "-p", &port, &dest(), "sleep", "1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(started.elapsed() < Duration::from_secs(10), "-f waited {:?}", started.elapsed());
    // Started as `ssh`: the same master (same socket), --full kept.
    let bin = c.home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(QSH, bin.join("ssh")).unwrap();
    let out = Command::new(bin.join("ssh"))
        .args(["-O", "check", "-p", &port, &dest()])
        .env("HOME", c.home.path())
        .output()
        .unwrap();
    assert!(stderr(&out).contains("Master running"), "{}", stderr(&out));
    // An attached client with no stream open keeps the master alive.
    let mut attached = c.cmd(&["-N", "-p", &port, &dest()]).stderr(Stdio::piped()).spawn().unwrap();
    sleep(Duration::from_secs(4));
    assert!(attached.try_wait().unwrap().is_none(), "the -N client lost its master");
    let out = c.run(&["-O", "check", "-p", &port, &dest()]);
    assert!(stderr(&out).contains("Master running"), "{}", stderr(&out));
    let _ = attached.kill();
    let _ = attached.wait();
    // Then the master goes after ControlPersist.
    let deadline = Instant::now() + Duration::from_secs(10);
    while c.run(&["-O", "check", "-p", &port, &dest()]).status.success() {
        assert!(Instant::now() < deadline, "the master did not end");
        sleep(Duration::from_millis(200));
    }
}

/// A master whose own session ends waits for the sessions that share its
/// connection (it used to close the connection under them).
#[test]
fn master_waits_for_shared_sessions() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::write(c.home.path().join(".config/qsh/config"), "Host *\n    ControlMaster auto\n    ControlPath /tmp/qsh-test-%C\n").unwrap();
    let port = s.port.to_string();
    // The master's own -L ends with its session, not when it stops waiting.
    let (lport, target) = (free_port(), echo_server());
    let spec = format!("{lport}:127.0.0.1:{target}");
    let mut master = c.cmd(&["-L", &spec, "-p", &port, &dest(), "sleep 2"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !c.run(&["-O", "check", "-p", &port, &dest()]).status.success() {
        assert!(Instant::now() < deadline, "no master");
        sleep(Duration::from_millis(100));
    }
    assert!(std::net::TcpStream::connect(("127.0.0.1", lport)).is_ok(), "the master's -L is not up");
    let other = c.cmd(&["-p", &port, &dest(), "sleep 4; echo still-here"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    sleep(Duration::from_millis(3000));
    assert!(std::net::TcpStream::connect(("127.0.0.1", lport)).is_err(), "the waiting master kept its own -L");
    let out = other.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "still-here");
    assert!(master.wait().unwrap().success());
}

/// sshd-style server settings: allow/deny lists, `[[match]]`, forced
/// commands, environment, banner, limits, `~/.ssh/rc`, `-t`/`-T` and SIGHUP.
#[test]
fn server_policy() {
    let me = user();
    let banner_dir = tempfile::tempdir().unwrap();
    let banner = banner_dir.path().join("banner");
    std::fs::write(&banner, "Authorized use only\x1b[2J\n").unwrap();
    let config = format!(
        "allow_users = [\"{me}@127.0.0.0/8\"]\nbanner = \"{}\"\npermit_tty = false\n[set_env]\nQSH_TEST_SET = \"from-config\"\n\n[[match]]\naddress = \"127.0.0.1\"\nmax_sessions = 3\n",
        banner.display()
    );
    let s = Server::start_with("127.0.0.1", &config);
    let c = Client::paired(&s);
    let port = s.port.to_string();

    let out = c.run(&["-p", &port, &dest(), "echo $QSH_TEST_SET"]);
    assert_eq!(stdout(&out), "from-config\n", "{}", stderr(&out));
    assert!(stderr(&out).contains("Authorized use only"), "no banner: {}", stderr(&out));
    assert!(!stderr(&out).contains('\x1b'), "control characters in the banner reached the terminal");
    let out = c.run(&["-q", "-p", &port, &dest(), "true"]);
    assert!(!stderr(&out).contains("Authorized"), "-q shows no banner");
    let out = c.run(&["-tt", "-p", &port, &dest(), "/bin/sh", "-c", "'tty -s; echo $?'"]);
    assert_eq!(stdout(&out).trim(), "1", "permit_tty = false gave a terminal: {}", stderr(&out));

    // ~/.ssh/rc runs before the command, as the user.
    let ssh_dir = s.home.path().join(".ssh");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::write(ssh_dir.join("rc"), "echo rc-ran > \"$HOME/rc-marker\"\n").unwrap();
    let out = c.run(&["-p", &port, &dest(), "cat \"$HOME/rc-marker\"; echo $QSH_TEST_SET"]);
    assert_eq!(stdout(&out), "rc-ran\nfrom-config\n", "{}", stderr(&out));
    std::fs::remove_file(s.home.path().join("rc-marker")).unwrap();

    // `-t` checks a config, `-T` prints the settings for a login.
    let cfg_path = s.home.path().join(".config/qsh/qshd.toml");
    let check = |args: &[&str]| Command::new(QSHD).args(args).env("HOME", s.home.path()).output().unwrap();
    let out = check(&["-t"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = check(&["-T", "-C", &format!("user={me},addr=127.0.0.1")]);
    assert!(stdout(&out).contains("max_sessions = 3"), "{}", stdout(&out));
    let out = check(&["-T", "-C", &format!("user={me},addr=192.0.2.1")]);
    assert!(stdout(&out).contains("max_sessions = 10") && stdout(&out).contains("may not log in"), "{}", stdout(&out));
    // Without addr= the address-dependent settings would be guessed at.
    let out = check(&["-T", "-C", &format!("user={me}")]);
    assert!(!out.status.success() && stderr(&out).contains("give addr= in -C: allow_users"), "{}", stderr(&out));
    // A -c file that does not exist is an error, not the defaults.
    let out = check(&["-t", "-c", "/nonexistent/qshd.toml"]);
    assert!(!out.status.success() && stderr(&out).contains("not found"), "{}", stderr(&out));

    // A broken config on SIGHUP keeps the old one; a good one applies to new logins.
    std::fs::write(&cfg_path, "allow_users = 5").unwrap();
    assert!(!check(&["-t"]).status.success());
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(s.child.id() as i32), nix::sys::signal::Signal::SIGHUP).unwrap();
    sleep(Duration::from_millis(300));
    let out = c.run(&["-p", &port, &dest(), "true"]);
    assert!(out.status.success(), "broken reload must keep the old config: {}", stderr(&out));
    std::fs::write(
        &cfg_path,
        format!("deny_users = \"{me}\"\n[[match]]\nuser = \"{me}\"\nforce_command = \"echo forced:$SSH_ORIGINAL_COMMAND\"\n"),
    )
    .unwrap();
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(s.child.id() as i32), nix::sys::signal::Signal::SIGHUP).unwrap();
    sleep(Duration::from_millis(300));
    let out = c.run(&["-p", &port, &dest(), "true"]);
    assert!(!out.status.success() && stderr(&out).contains("denied"), "deny_users: {}", stderr(&out));
    // A config moved away on SIGHUP keeps the old one, not the defaults.
    std::fs::remove_file(&cfg_path).unwrap();
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(s.child.id() as i32), nix::sys::signal::Signal::SIGHUP).unwrap();
    sleep(Duration::from_millis(300));
    let out = c.run(&["-p", &port, &dest(), "true"]);
    assert!(!out.status.success() && stderr(&out).contains("denied"), "missing file on reload: {}", stderr(&out));
    std::fs::write(&cfg_path, format!("max_sessions = 0\n[[match]]\nuser = \"{me}\"\nforce_command = \"echo forced:$SSH_ORIGINAL_COMMAND\"\n")).unwrap();
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(s.child.id() as i32), nix::sys::signal::Signal::SIGHUP).unwrap();
    sleep(Duration::from_millis(300));
    let out = c.run(&["-p", &port, &dest(), "true"]);
    assert!(stderr(&out).contains("max_sessions"), "{}", stderr(&out));
    std::fs::write(&cfg_path, format!("[[match]]\nuser = \"{me}\"\nforce_command = \"echo forced:$SSH_ORIGINAL_COMMAND\"\n")).unwrap();
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(s.child.id() as i32), nix::sys::signal::Signal::SIGHUP).unwrap();
    sleep(Duration::from_millis(300));
    let _ = std::fs::remove_file(s.home.path().join("rc-marker"));
    let out = c.run(&["-p", &port, &dest(), "uname"]);
    assert_eq!(stdout(&out), "forced:uname\n", "{}", stderr(&out));
    // The user's rc file must not get around the server's forced command (as in sshd).
    assert!(!s.home.path().join("rc-marker").exists(), "~/.ssh/rc ran under force_command");
    std::fs::remove_file(ssh_dir.join("rc")).unwrap();
    let out = c.run(&["-p", &port, "cp", "/etc/hostname", &format!("{}:x", dest())]);
    assert!(!out.status.success(), "file transfer must be refused with a forced command");
}

/// The built-in SFTP server, with OpenSSH's sftp and scp (which uses SFTP).
#[test]
fn internal_sftp() {
    if !have("sftp") {
        return;
    }
    let s = Server::start_with("127.0.0.1", "[subsystems]\nsftp = \"internal-sftp\"\n");
    let c = Client::paired(&s);
    let port = s.port.to_string();
    // A client's "internal-sftp" is a command like any other, for the user's
    // shell (which may be nologin): only the server picks the built-in one.
    let out = c.run(&["-p", &port, &dest(), "internal-sftp"]);
    assert!(!out.status.success(), "internal-sftp ran as a client command: {}", stderr(&out));
    let sftp = |batch: &str| {
        let file = c.home.path().join("batch");
        std::fs::write(&file, batch).unwrap();
        Command::new("sftp")
            .args(["-S", QSH, "-P", &port, "-b", file.to_str().unwrap(), &dest()])
            .env("HOME", c.home.path())
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let local = c.home.path().join("data.bin");
    std::fs::write(&local, pseudo_random(300_000)).unwrap();
    let got = c.home.path().join("got.bin");
    let out = sftp(&format!(
        "mkdir d\ncd d\nput {} a.bin\nchmod 600 a.bin\nrename a.bin b.bin\nln -s b.bin link\nls -l\ndf\nget link {}\nrm link\n",
        local.display(),
        got.display()
    ));
    assert!(out.status.success(), "sftp: {}{}", stdout(&out), stderr(&out));
    assert_eq!(std::fs::read(&got).unwrap(), std::fs::read(&local).unwrap());
    let stored = s.home.path().join("d/b.bin");
    assert_eq!(std::fs::read(&stored).unwrap(), std::fs::read(&local).unwrap());
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&stored).unwrap().permissions()) & 0o777, 0o600);
    assert!(stdout(&out).contains("-rw-------"), "ls -l: {}", stdout(&out));
    assert!(!s.home.path().join("d/link").exists());
    let out = sftp("rm d/b.bin\nrmdir d\n");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!s.home.path().join("d").exists());

    if have("scp") {
        let out = Command::new("scp")
            .args(["-S", QSH, "-P", &port, local.to_str().unwrap(), &format!("{}:via-scp", dest())])
            .env("HOME", c.home.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "scp: {}", stderr(&out));
        assert_eq!(std::fs::read(s.home.path().join("via-scp")).unwrap(), std::fs::read(&local).unwrap());
    }

    // As a forced command, read-only: downloads work, uploads do not.
    let s = Server::start_with("127.0.0.1", "force_command = \"internal-sftp -R -d %d\"\n");
    let c2 = Client::paired(&s);
    std::fs::write(s.home.path().join("ro.txt"), "read only").unwrap();
    let batch = c2.home.path().join("batch");
    let got = c2.home.path().join("ro-got.txt");
    std::fs::write(&batch, format!("get ro.txt {}\n", got.display())).unwrap();
    let run = |batch: &std::path::Path| {
        Command::new("sftp")
            .args(["-S", QSH, "-P", &s.port.to_string(), "-b", batch.to_str().unwrap(), &dest()])
            .env("HOME", c2.home.path())
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let out = run(&batch);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&got).unwrap(), "read only");
    std::fs::write(&batch, format!("put {} up.txt\n", got.display())).unwrap();
    let out = run(&batch);
    assert!(!out.status.success(), "upload to a read-only internal-sftp worked");
    assert!(!s.home.path().join("up.txt").exists());
}

/// Per-source penalties: repeated failed logins from an address get its
/// connections dropped for a while; exempt addresses never are.
#[test]
fn per_source_penalties() {
    let s = Server::start_with("127.0.0.1", "per_source_penalties = \"authfail:10s min:15s\"\n");
    let paired = Client::paired(&s);
    let stranger = Client::new();
    let port = s.port.to_string();
    let attempt = |c: &Client| c.run(&["--accept-new-host", "--transport", "tcp", "-o", "BatchMode=yes", "-p", &port, &dest(), "echo", "in"]);
    assert_eq!(stdout(&attempt(&paired)), "in\n");
    for _ in 0..2 {
        let out = attempt(&stranger);
        assert!(stderr(&out).contains("denied"), "{}", stderr(&out));
    }
    let started = Instant::now();
    let out = attempt(&paired);
    assert!(!out.status.success(), "the address should be dropped now");
    assert!(started.elapsed() < Duration::from_secs(10), "dropping must be quick over TCP");
    assert!(!stderr(&out).contains("denied"), "dropped before any login: {}", stderr(&out));

    let s = Server::start_with("127.0.0.1", "per_source_penalties = \"authfail:10s min:15s\"\nper_source_penalty_exempt_list = \"127.0.0.0/8\"\n");
    let paired = Client::paired(&s);
    let port = s.port.to_string();
    for _ in 0..3 {
        stranger.run(&["--accept-new-host", "--transport", "tcp", "-o", "BatchMode=yes", "-p", &port, &dest(), "true"]);
    }
    let out = paired.run(&["--transport", "tcp", "-p", &port, &dest(), "echo", "exempt"]);
    assert_eq!(stdout(&out), "exempt\n", "{}", stderr(&out));
}

/// ssh_config session keywords in qsh's own config: ProxyCommand (TLS over
/// a program's stdio), SendEnv/SetEnv, RemoteCommand, SessionType,
/// LocalCommand, HostKeyAlias, ExitOnForwardFailure.
#[test]
fn client_session_keywords() {
    let s = Server::start_with("127.0.0.1", "accept_env = [\"LANG\", \"QSH_T_*\"]\n");
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let cfg_dir = c.home.path().join(".config/qsh");
    let marker = c.home.path().join("local-ran");
    let write_cfg = |text: &str| std::fs::write(cfg_dir.join("config"), text).unwrap();

    // ProxyCommand: qsh -W through the server to its own TCP port.
    write_cfg(&format!(
        "Host viaproxy\n  HostName 127.0.0.1\n  Port {port}\n  ProxyCommand {QSH} -W %h:%p -p {port} {}\n  HostKeyAlias 127.0.0.1\n",
        dest()
    ));
    let out = c.run(&["-l", &user(), "viaproxy", "echo", "proxied"]);
    assert_eq!(stdout(&out), "proxied\n", "ProxyCommand: {}", stderr(&out));

    // SendEnv / SetEnv (the server accepts QSH_T_*).
    write_cfg(&format!(
        "Host h\n  HostName 127.0.0.1\n  Port {port}\n  SendEnv QSH_T_SENT\n  SetEnv QSH_T_SET=\"set value\"\n  PermitLocalCommand yes\n  LocalCommand touch {}\n",
        marker.display()
    ));
    let out = c.cmd(&["-l", &user(), "h", "echo $QSH_T_SENT/$QSH_T_SET"]).env("QSH_T_SENT", "sent").output().unwrap();
    assert_eq!(stdout(&out), "sent/set value\n", "{}", stderr(&out));
    assert!(marker.exists(), "LocalCommand did not run");

    // RemoteCommand runs when the command line has none; both is an error.
    write_cfg(&format!("Host h\n  HostName 127.0.0.1\n  Port {port}\n  RemoteCommand echo remote-%n\n"));
    let out = c.run(&["-l", &user(), "h"]);
    assert_eq!(stdout(&out), "remote-h\n", "{}", stderr(&out));
    assert!(!c.run(&["-l", &user(), "h", "true"]).status.success());

    // SessionType none: like -N, with ExitOnForwardFailure a refused -R ends qsh.
    write_cfg(&format!("Host h\n  HostName 127.0.0.1\n  Port {port}\n  SessionType none\n  ExitOnForwardFailure yes\n"));
    let out = c.run(&["-l", &user(), "-R", "1:127.0.0.1:9", "h"]);
    assert!(!out.status.success() && stderr(&out).contains("only root"), "{}", stderr(&out));
}

/// `SetEnv TERM` sets the PTY type even when qshd rejects forwarded variables.
#[test]
fn set_env_term_is_the_terminal_type() {
    let s = Server::start_with("127.0.0.1", "accept_env = []\n");
    let c = Client::paired(&s);
    let port = s.port.to_string();
    for (set_env, local_term, expected) in [
        ("SetEnv=TERM=xterm-256color", Some("xterm-ghostty"), "xterm-256color"),
        ("SetEnv=TERM=", Some("xterm-ghostty"), "xterm-ghostty"),
        ("SetEnv=TERM=", None, "xterm-256color"),
    ] {
        // The first SetEnv wins; an empty first value falls back to local TERM.
        let mut cmd = c.cmd(&[
            "-tt", "-o", "SendEnv=TERM", "-o", set_env, "-o", "SetEnv=TERM=dumb", "-p", &port, &dest(), "test -t 0 && printf '%s\\n' \"$TERM\"",
        ]);
        match local_term {
            Some(term) => cmd.env("TERM", term),
            None => cmd.env_remove("TERM"),
        };
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{set_env}, local TERM={local_term:?}: {}", stderr(&out));
        assert_eq!(stdout(&out).trim_end_matches(['\r', '\n']), expected, "{set_env}, local TERM={local_term:?}");
    }
}

/// known_hosts: hashed names (HashKnownHosts), a global file, and
/// KnownHostsCommand; AddKeysToAgent with a real ssh-agent.
#[test]
fn known_hosts_sources_and_agent_adds() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let qsh_dir = c.home.path().join(".config/qsh");
    let kh = qsh_dir.join("known_hosts");
    let pinned = std::fs::read_to_string(&kh).unwrap();
    let hid = format!("[127.0.0.1]:{port}");
    assert!(pinned.contains(&hid));

    // HashKnownHosts: a newly accepted host is stored hashed, and found again.
    std::fs::remove_file(&kh).unwrap();
    let out = c.run(&["-o", "HashKnownHosts=yes", "--accept-new-host", "-p", &port, &dest(), "echo", "hashed"]);
    assert_eq!(stdout(&out), "hashed\n", "{}", stderr(&out));
    let text = std::fs::read_to_string(&kh).unwrap();
    assert!(text.starts_with("|1|") && !text.contains("127.0.0.1"), "{text}");
    let out = c.run(&["-o", "BatchMode=yes", "-p", &port, &dest(), "echo", "again"]);
    assert_eq!(stdout(&out), "again\n", "{}", stderr(&out));

    // A global file (read only) and a command's output also vouch for a host.
    std::fs::remove_file(&kh).unwrap();
    let global = c.home.path().join("global_known_hosts");
    std::fs::write(&global, &pinned).unwrap();
    let out = c.run(&["-o", "BatchMode=yes", "-o", &format!("GlobalKnownHostsFile={}", global.display()), "-p", &port, &dest(), "echo", "global"]);
    assert_eq!(stdout(&out), "global\n", "{}", stderr(&out));
    assert!(!kh.exists(), "nothing was added to the user's file");
    let out = c.run(&["-o", "BatchMode=yes", "-o", &format!("KnownHostsCommand=cat {}", global.display()), "-p", &port, &dest(), "echo", "command"]);
    assert_eq!(stdout(&out), "command\n", "{}", stderr(&out));
    let out = c.run(&["-o", "BatchMode=yes", "-p", &port, &dest(), "true"]);
    assert!(!out.status.success(), "without them the host is unknown");

    if !have("ssh-agent") || !have("ssh-add") || !have("ssh-keygen") {
        return eprintln!("skipped AddKeysToAgent: no ssh-agent");
    }
    std::fs::write(&kh, &pinned).unwrap();
    let keys = tempfile::tempdir().unwrap();
    let rsa = keygen(keys.path(), "add_rsa", "rsa");
    std::fs::write(s.home.path().join(".config/qsh/authorized_keys"), format!("{}\n", public(&rsa))).unwrap();
    let agent = start_agent();
    let listed = || Command::new("ssh-add").arg("-L").env("SSH_AUTH_SOCK", &agent.sock).output().unwrap();
    assert!(!stdout(&listed()).contains("ssh-rsa"));
    let out = c
        .cmd(&["-o", "AddKeysToAgent=yes", "-i", rsa.to_str().unwrap(), "-p", &port, &dest(), "echo", "added"])
        .env("SSH_AUTH_SOCK", &agent.sock)
        .output()
        .unwrap();
    assert_eq!(stdout(&out), "added\n", "{}", stderr(&out));
    let keys_in_agent = stdout(&listed());
    assert!(keys_in_agent.contains(public(&rsa).split_whitespace().nth(1).unwrap()), "{keys_in_agent}");
    // The agent can now log in on its own.
    std::fs::remove_file(&rsa).unwrap();
    let out = c.cmd(&["-p", &port, &dest(), "echo", "via-agent"]).env("SSH_AUTH_SOCK", &agent.sock).output().unwrap();
    assert_eq!(stdout(&out), "via-agent\n", "{}", stderr(&out));
}

/// A Unix socket echo server (like `echo_server`) at a new path.
fn unix_echo_server(dir: &std::path::Path) -> PathBuf {
    let path = dir.join(format!("echo-{}.sock", rand_suffix()));
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                let _ = s.write_all(b"unix:");
                let _ = s.write_all(&buf);
            });
        }
    });
    path
}

fn rand_suffix() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
}

fn talk_tcp(port: u16, text: &[u8]) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(Instant::now() < deadline, "port {port} did not come up");
        sleep(Duration::from_millis(50));
    };
    sock.write_all(text).unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    let _ = sock.read_to_string(&mut reply);
    reply
}

fn talk_unix(path: &std::path::Path, text: &[u8]) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        if let Ok(s) = std::os::unix::net::UnixStream::connect(path) {
            break s;
        }
        assert!(Instant::now() < deadline, "{} did not come up", path.display());
        sleep(Duration::from_millis(50));
    };
    sock.write_all(text).unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    let _ = sock.read_to_string(&mut reply);
    reply
}

/// Unix socket forwarding both ways, `-R port` as a SOCKS proxy on the
/// server, `-O forward`/`-O cancel` through a master, and `~C`.
#[test]
fn socket_forwards_and_runtime_changes() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let dir = tempfile::tempdir().unwrap();
    let remote_sock = unix_echo_server(dir.path());
    let tcp_echo = echo_server();

    // -L local socket -> remote socket; -L port -> remote socket;
    // -R remote socket -> local TCP; -R port (SOCKS on the server).
    let local_sock = dir.path().join("local.sock");
    let back_sock = dir.path().join("back.sock");
    let (lport, socks) = (free_port(), free_port());
    let mut child = c
        .cmd(&[
            "-p",
            &port,
            "-N",
            "-L",
            &format!("{}:{}", local_sock.display(), remote_sock.display()),
            "-L",
            &format!("{lport}:{}", remote_sock.display()),
            "-R",
            &format!("{}:127.0.0.1:{tcp_echo}", back_sock.display()),
            "-R",
            &socks.to_string(),
            &dest(),
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(talk_unix(&local_sock, b"a"), "unix:a");
    assert_eq!(talk_tcp(lport, b"b"), "unix:b");
    assert_eq!(talk_unix(&back_sock, b"c"), "echo:c");
    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&back_sock).unwrap().permissions()) & 0o777;
    assert_eq!(mode, 0o600, "stream_local_bind_mask 0177");
    // SOCKS5 to the server's port; the target is reached from the client side.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sock = loop {
        if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", socks)) {
            break s;
        }
        assert!(Instant::now() < deadline, "remote SOCKS port did not come up");
        sleep(Duration::from_millis(50));
    };
    sock.write_all(&[5, 1, 0]).unwrap();
    let mut buf = [0u8; 2];
    sock.read_exact(&mut buf).unwrap();
    let [hi, lo] = tcp_echo.to_be_bytes();
    sock.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo]).unwrap();
    let mut rep = [0u8; 10];
    sock.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0, "remote SOCKS request failed");
    sock.write_all(b"d").unwrap();
    sock.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    sock.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "echo:d");
    child.kill().unwrap();
    let _ = child.wait();

    // -O forward / -O cancel through a master.
    let master = dir.path().join("m.sock");
    let master = master.to_str().unwrap();
    let status = c.cmd(&["-M", "-f", "-N", "-S", master, "-p", &port, &dest()]).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
    assert!(status.success());
    let fport = free_port();
    let spec = format!("{fport}:127.0.0.1:{tcp_echo}");
    let out = c.run(&["-S", master, "-O", "forward", "-L", &spec, &dest()]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(talk_tcp(fport, b"e"), "echo:e");
    let out = c.run(&["-S", master, "-O", "cancel", "-L", &spec, &dest()]);
    assert!(out.status.success(), "{}", stderr(&out));
    sleep(Duration::from_millis(200));
    assert!(std::net::TcpStream::connect(("127.0.0.1", fport)).is_err(), "the forward was not cancelled");
    let _ = c.run(&["-S", master, "-O", "exit", &dest()]);

    // ~C in a terminal session.
    let pty = nix::pty::openpty(None, None).unwrap();
    let slave = || Stdio::from(std::fs::File::from(pty.slave.try_clone().unwrap()));
    let mut child = Command::new(QSH)
        .args(["-t", "-p", &port, &dest(), "sleep", "30"])
        .env("HOME", c.home.path())
        .stdin(slave())
        .stdout(slave())
        .stderr(slave())
        .spawn()
        .unwrap();
    let mut term = std::fs::File::from(pty.master);
    sleep(Duration::from_millis(800));
    let cport = free_port();
    term.write_all(format!("\r~C-L {cport}:127.0.0.1:{tcp_echo}\r").as_bytes()).unwrap();
    assert_eq!(talk_tcp(cport, b"f"), "echo:f");
    term.write_all(format!("\r~C-KL {cport}\r").as_bytes()).unwrap();
    sleep(Duration::from_millis(300));
    assert!(std::net::TcpStream::connect(("127.0.0.1", cport)).is_err(), "~C-KL did not cancel");
    term.write_all(b"\r~.").unwrap();
    let _ = child.wait();
}

/// X11 forwarding (-Y) end to end, with a fake X server that answers "OK"
/// only to the real cookie, and a program on the server that connects to
/// the forwarded display with the cookie its xauth entry holds.
#[test]
fn x11_forwarding() {
    if !have("xauth") || !have("python3") {
        return eprintln!("skipped: no xauth or python3");
    }
    // A fake X server on a free display.
    let (fake_display, listener) = (40..100)
        .find_map(|n| TcpListener::bind(("127.0.0.1", 6000 + n)).ok().map(|l| (n, l)))
        .expect("a free X11 port");
    let real = "0123456789abcdef0123456789abcdef";
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut head = [0u8; 12];
            if s.read_exact(&mut head).is_err() {
                continue;
            }
            let (n, d) = (u16::from_le_bytes([head[6], head[7]]) as usize, u16::from_le_bytes([head[8], head[9]]) as usize);
            let pad = |x: usize| (4 - x % 4) % 4;
            let mut rest = vec![0u8; n + pad(n) + d + pad(d)];
            let _ = s.read_exact(&mut rest);
            let data: String = rest[n + pad(n)..n + pad(n) + d].iter().map(|b| format!("{b:02x}")).collect();
            let _ = s.write_all(if data == "0123456789abcdef0123456789abcdef" { b"OK" } else { b"BAD" });
        }
    });
    let offset = (100..400).find(|n| TcpListener::bind(("127.0.0.1", 6000 + n)).is_ok()).unwrap();
    let s = Server::start_with("127.0.0.1", &format!("x11_forwarding = true\nx11_display_offset = {offset}\n"));
    let c = Client::paired(&s);
    let xauthority = c.home.path().join(".Xauthority");
    let display = format!("127.0.0.1:{fake_display}");
    let out = Command::new("xauth").arg("-f").arg(&xauthority).args(["add", &display, "MIT-MAGIC-COOKIE-1", real]).output().unwrap();
    assert!(out.status.success(), "xauth add: {}", stderr(&out));
    // On the server: the display, its cookie from xauth, and an X11 setup.
    let probe = r#"
import os, socket, struct, subprocess
d = os.environ["DISPLAY"]
n = int(d.split(":")[1].split(".")[0])
line = subprocess.run(["xauth", "list", "unix:" + d.split(":")[1]], capture_output=True, text=True).stdout.split()
proto, cookie = line[1].encode(), bytes.fromhex(line[2])
pad = lambda b: b + b"\0" * ((4 - len(b) % 4) % 4)
s = socket.create_connection(("127.0.0.1", 6000 + n))
s.sendall(struct.pack("<BxHHHHxx", ord("l"), 11, 0, len(proto), len(cookie)) + pad(proto) + pad(cookie))
print(d.split(":")[0], s.recv(16).decode())
"#;
    let out = c
        .cmd(&["-Y", "-p", &s.port.to_string(), &dest(), "python3", "-c", &format!("'{probe}'")])
        .env("DISPLAY", &display)
        .env("XAUTHORITY", &xauthority)
        .output()
        .unwrap();
    assert_eq!(stdout(&out).trim(), "localhost OK", "{}", stderr(&out));

    // Off on the server: a warning, and the session runs without a display.
    let s = Server::start();
    let c = Client::paired(&s);
    let out = c.cmd(&["-Y", "-p", &s.port.to_string(), &dest(), "echo", "${DISPLAY:-none}"]).env("DISPLAY", &display).env("XAUTHORITY", &xauthority).output().unwrap();
    assert!(stderr(&out).contains("X11 forwarding refused"), "{}", stderr(&out));
}

/// `-w` without the rights to create devices (or the server's consent)
/// fails with a reason; with ExitOnForwardFailure it ends qsh.
#[test]
fn tunnel_needs_rights() {
    if nix_is_root() {
        return;
    }
    let s = Server::start();
    let c = Client::paired(&s);
    let out = c.run(&["-w", "any", "-o", "ExitOnForwardFailure=yes", "-N", "-p", &s.port.to_string(), &dest()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("tunnel"), "{}", stderr(&out));
}

/// Under load, QUIC clients must first prove their address (a Retry), and
/// still get in.
#[test]
fn quic_retry_under_load() {
    let s = Server::start_with("127.0.0.1", "max_startups = 2\n");
    let c = Client::paired(&s);
    // A TCP connection that never starts TLS holds one of the two slots.
    let _idle = std::net::TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    sleep(Duration::from_millis(200));
    let out = c.run(&["--transport", "quic", "-p", &s.port.to_string(), &dest(), "echo", "in"]);
    assert_eq!(stdout(&out), "in\n", "{}", stderr(&out));
}

/// permit_open limits forwarding to some addresses: Unix sockets, which it
/// cannot name, are refused then (and permit_listen likewise).
#[test]
fn permit_open_also_limits_sockets() {
    let s = Server::start_with("127.0.0.1", "permit_open = [\"127.0.0.1:9\"]\npermit_listen = [\"127.0.0.1:9\"]\n");
    let c = Client::paired(&s);
    let dir = tempfile::tempdir().unwrap();
    let remote_sock = unix_echo_server(dir.path());
    let out = c.run(&["-p", &s.port.to_string(), "-W", remote_sock.to_str().unwrap(), &dest()]);
    assert!(!out.status.success() && stderr(&out).contains("permit_open"), "{}", stderr(&out));
    let back = dir.path().join("back.sock");
    let out = c.run(&["-p", &s.port.to_string(), "-o", "ExitOnForwardFailure=yes", "-R", &format!("{}:127.0.0.1:9", back.display()), &dest(), "true"]);
    assert!(!out.status.success() && !back.exists(), "{}", stderr(&out));
}

/// Starts `qsh -N` with forwards and waits until local `port` takes connections.
fn forwarding(c: &Client, s: &Server, transport: &str, forwards: &[String], port: u16) -> Child {
    let port_arg = s.port.to_string();
    let mut args = vec!["--transport", transport, "-p", &port_arg, "-N"];
    args.extend(forwards.iter().map(String::as_str));
    let d = dest();
    args.push(&d);
    let child = c.cmd(&args).stderr(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "port {port} did not come up");
        sleep(Duration::from_millis(50));
    }
    child
}

/// More connections at once than a connection allows streams (each side
/// opens up to 512): the rest wait. With TCP, yamux used to end the whole
/// connection at 128 streams.
#[test]
#[ignore = "heavy: CI runs it on its own (--ignored)"]
fn many_forwarded_connections_at_once() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = echo_server();
    for t in ["quic", "tcp"] {
        let (local, remote) = (free_port(), free_port());
        let fwd = ["-L".into(), format!("{local}:127.0.0.1:{target}"), "-R".into(), format!("{remote}:127.0.0.1:{target}")];
        let mut child = forwarding(&c, &s, t, &fwd, local);
        // -R: streams the server opens; they broke TCP connections (yamux).
        let ports = if t == "tcp" { vec![local, remote] } else { vec![local] };
        for port in ports {
            let n = 520;
            // All connections open before any ends (a failed one counts too).
            let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let threads: Vec<_> = (0..n)
                .map(|i| {
                    let opened = opened.clone();
                    std::thread::spawn(move || {
                        let text = format!("connection {i}");
                        let sock = std::net::TcpStream::connect(("127.0.0.1", port)).and_then(|mut s| s.write_all(text.as_bytes()).map(|()| s));
                        opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let deadline = Instant::now() + Duration::from_secs(20);
                        while opened.load(std::sync::atomic::Ordering::SeqCst) < n && Instant::now() < deadline {
                            sleep(Duration::from_millis(10));
                        }
                        let mut sock = sock.ok()?;
                        sock.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
                        sock.shutdown(std::net::Shutdown::Write).ok()?;
                        let mut reply = String::new();
                        sock.read_to_string(&mut reply).ok()?;
                        (reply == format!("echo:{text}")).then_some(())
                    })
                })
                .collect();
            let ok = threads.into_iter().filter_map(|t| t.join().unwrap()).count();
            assert_eq!(ok, n, "{t}, port {port}");
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Out of file descriptors, a local forward refuses connections for a while
/// but keeps listening.
#[test]
#[ignore = "heavy: CI runs it on its own (--ignored)"]
fn forward_survives_running_out_of_descriptors() {
    let s = Server::start();
    let c = Client::paired(&s);
    let target = echo_server();
    let local = free_port();
    let port = s.port.to_string();
    let spec = format!("{local}:127.0.0.1:{target}");
    let script = format!("ulimit -n 64 && exec '{QSH}' -p {port} -N -L {spec} {}", dest());
    let mut child = Command::new("sh")
        .args(["-c", &script])
        .env("HOME", c.home.path())
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(talk_tcp(local, b"first"), "echo:first");
    let socks: Vec<_> = (0..100).filter_map(|_| std::net::TcpStream::connect(("127.0.0.1", local)).ok()).collect();
    sleep(Duration::from_millis(500));
    drop(socks);
    sleep(Duration::from_millis(500));
    assert_eq!(talk_tcp(local, b"again"), "echo:again");
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Forwards whose readers stopped (a paused download) must not stall the
/// other streams of the connection.
#[test]
#[ignore = "heavy: CI runs it on its own (--ignored)"]
fn stuck_forwards_do_not_stall_the_connection() {
    let s = Server::start();
    let c = Client::paired(&s);
    let blaster = TcpListener::bind("127.0.0.1:0").unwrap();
    let blaster_port = blaster.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut sock in blaster.incoming().flatten() {
            std::thread::spawn(move || while sock.write_all(&[7u8; 65536]).is_ok() {});
        }
    });
    let target = echo_server();
    for t in ["quic", "tcp"] {
        let (stuck, local) = (free_port(), free_port());
        let fwd = ["-L".into(), format!("{stuck}:127.0.0.1:{blaster_port}"), "-L".into(), format!("{local}:127.0.0.1:{target}")];
        let mut child = forwarding(&c, &s, t, &fwd, local);
        // More than 32 MiB (the old window) at 8 MiB per stream.
        let unread: Vec<_> = (0..6).map(|_| std::net::TcpStream::connect(("127.0.0.1", stuck)).unwrap()).collect();
        sleep(Duration::from_secs(2));
        let mut sock = std::net::TcpStream::connect(("127.0.0.1", local)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        sock.write_all(b"still here").unwrap();
        sock.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        sock.read_to_string(&mut reply).expect(t);
        assert_eq!(reply, "echo:still here", "{t}");
        drop(unread);
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// ssh options qsh does not carry out are not passed over in silence: a
/// warning once connected, an error for unknown keywords, as in ssh.
#[test]
fn unsupported_ssh_options_are_reported() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let out = c.run(&["-p", &port, "-o", "PubkeyAuthentication=no", "-o", "Ciphers=aes128-ctr", &dest(), "echo", "ok"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "ok\n");
    assert!(stderr(&out).contains("PubkeyAuthentication no is not supported"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("Ciphers"), "{}", stderr(&out));
    let out = c.run(&["-q", "-p", &port, "-o", "PubkeyAuthentication=no", &dest(), "true"]);
    assert!(out.status.success() && stderr(&out).is_empty(), "{}", stderr(&out));
    let out = c.run(&["-p", &port, "-o", "Bogus=1", &dest(), "true"]);
    assert!(!out.status.success() && stderr(&out).contains("bad configuration option: Bogus"), "{}", stderr(&out));
    let out = c.run(&["-p", &port, "-o", "IgnoreUnknown=Bog*", "-o", "Bogus=1", &dest(), "true"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// Experimental NAT traversal: `qsh cp` through two `qsh punch` shims. On
/// loopback there is no NAT to punch, but the path is the same one a punched
/// hole carries, so this checks the shim end to end: qsh -> dial -> serve -> qshd.
#[test]
fn copy_through_a_punched_hole() {
    let s = Server::start();
    let c = Client::paired(&s);
    let (a, b, l) = (free_port(), free_port(), free_port());
    let mut serve = Command::new(QSH)
        .args([
            "punch", "serve", "--no-stun", "--to", &format!("127.0.0.1:{}", s.port),
            "--punch-port", &a.to_string(), "--peer", &format!("127.0.0.1:{b}"), "--id", "test-hole",
        ])
        .env("HOME", c.home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut dial = Command::new(QSH)
        .args([
            "punch", "dial", "--no-stun", "--peer", &format!("127.0.0.1:{a}"),
            "--punch-port", &b.to_string(), "--listen", &format!("127.0.0.1:{l}"), "--id", "test-hole",
        ])
        .env("HOME", c.home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let out = dial.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let mut ready = false;
    while let Ok(line) = rx.recv_timeout(Duration::from_secs(10)) {
        if line.contains("listening for qsh on") {
            ready = true;
            break;
        }
    }
    let file = c.home.path().join("hole.txt");
    std::fs::write(&file, b"through the hole\n").unwrap();
    let remote = format!("{}:hole.txt", dest());
    let mut last = None;
    for _ in 0..20 {
        if !ready {
            sleep(Duration::from_millis(250));
            continue;
        }
        let out = c.run(&["cp", "--transport", "quic", "--accept-new-host", "-p", &l.to_string(), file.to_str().unwrap(), &remote]);
        let done = out.status.success();
        last = Some(out);
        if done {
            break;
        }
        sleep(Duration::from_millis(250));
    }
    let _ = dial.kill();
    let _ = serve.kill();
    let _ = dial.wait();
    let _ = serve.wait();
    let out = last.expect("no copy attempt");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(s.home.path().join("hole.txt")).unwrap(), b"through the hole\n");
}

/// A master can sit on a connection that is dead without knowing it (a
/// phone waking up): a new run must log in on its own instead of failing.
#[test]
fn dead_master_connection_is_not_used() {
    let s = Server::start();
    let c = Client::paired(&s);
    let ctl = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::write(c.home.path().join(".config/qsh/config"), format!("Host *\n    ControlMaster auto\n    ControlPersist 60\n    ControlPath {}/%C\n", ctl.path().display())).unwrap();
    let port = s.port.to_string();
    let run = |what: &str| c.cmd(&["-p", &port, &dest(), "echo", what]).output().unwrap();
    assert_eq!(stdout(&run("first")), "first\n");
    let _s = s.restarted();
    let started = std::time::Instant::now();
    let out = run("second");
    assert_eq!(stdout(&out), "second\n", "{}", stderr(&out));
    assert!(started.elapsed() < std::time::Duration::from_secs(15), "took {:?}", started.elapsed());
    let _ = c.run(&["-O", "exit", "-p", &port, &dest()]);
}

/// Output is compressed unless turned off, and comes through whole either way.
#[test]
fn compressed_output_arrives_whole() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let plain = c.run(&["-v", "-o", "Compression=no", "-p", &port, &dest(), "seq 1 100000"]);
    assert!(stderr(&plain).contains("output is not compressed"), "{}", stderr(&plain));
    let packed = c.run(&["-v", "-p", &port, &dest(), "seq 1 100000"]);
    assert!(packed.status.success(), "{}", stderr(&packed));
    assert!(stderr(&packed).contains("output is compressed"), "{}", stderr(&packed));
    assert_eq!(packed.stdout, plain.stdout);
    let terminal = c.run(&["-C", "-tt", "-p", &port, &dest(), "seq 1 100000; head -c 200000 /dev/urandom | od -An -x | wc -l"]);
    assert!(terminal.status.success(), "{}", stderr(&terminal));
    assert!(stdout(&terminal).contains("100000\r\n"), "{}", stdout(&terminal));
}

/// `-N` keeps its forwards over a lost connection, with one-time codes on:
/// nothing can ask for a new one at that point.
#[test]
fn forwards_without_a_command_survive_a_reconnect() {
    use qsh::totp;
    // The server has to give up on the connection: unlike a session, -N
    // has nothing to notice a pause with while the connection still works.
    let s = Server::start_with("127.0.0.1", "client_alive_interval = 1\nclient_alive_count_max = 2\n");
    let c = Client::paired(&s);
    let secret = b"0123456789abcdefghij";
    let path = totp::secret_path(s.home.path());
    std::fs::write(&path, totp::base32_encode(secret)).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let dir = tempfile::tempdir().unwrap();
    let script = askpass_script(dir.path(), &[format!("{:06}", totp::code(secret, step))]);
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let to = target.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut conn in target.incoming().map_while(Result::ok) {
            let _ = conn.write_all(b"hello");
        }
    });
    let port = s.port.to_string();
    let local = free_port();
    let l = format!("{local}:127.0.0.1:{to}");
    let mut child = c
        .cmd(&["-N", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-L", &l, "-p", &port, &dest()])
        .env("SSH_ASKPASS", &script)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let errors = std::io::BufReader::new(child.stderr.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in errors.lines().map_while(Result::ok) {
            let _ = tx.send(format!("{line}\n"));
        }
    });
    assert_eq!(hello_through(local), "hello");
    let mut seen = String::new();
    lose_connection(&child, &rx, &mut seen);
    assert_eq!(hello_through(local), "hello");
    // The end of a -N is the end of what it held: the token is no use now.
    assert!(child.try_wait().unwrap().is_none(), "{seen}");
    let pid = child.id().to_string();
    assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    assert!(child.wait().unwrap().success());
}

/// A reconnect that takes long says why, instead of looking like a hang.
#[test]
fn slow_reconnect_says_why() {
    let s = Server::start();
    let c = Client::paired(&s);
    let port = s.port.to_string();
    let (mut child, mut stdin, rx) = terminal(c.cmd(&["-tt", "-o", "ServerAliveInterval=1", "-o", "ServerAliveCountMax=2", "-p", &port, &dest(), "sh"]));
    let mut seen = String::new();
    stdin.write_all(b"echo be$((1+1))fore\n").unwrap();
    wait_for_output(&rx, &mut seen, "be2fore", 10);
    drop(s);
    wait_for_output(&rx, &mut seen, "still reconnecting", 40);
    let _ = child.kill();
    let _ = child.wait();
}

/// `RestoreSession`: a killed qsh leaves its session, and the next run goes
/// back to it; a window still open keeps its own.
#[test]
fn killed_client_comes_back_to_its_session() {
    let s = Server::start();
    let c = Client::paired(&s);
    std::fs::write(c.home.path().join(".config/qsh/config"), "Host *\n    RestoreSession yes\n").unwrap();
    let port = s.port.to_string();
    let open = || {
        // A terminal for stdin, which `-tt` alone does not give.
        let mut command = Command::new("script");
        let line = format!("{QSH} -p {port} {}", dest());
        command.args(["-qfc", &line, "/dev/null"]).env("HOME", c.home.path()).env_remove("SSH_AUTH_SOCK");
        terminal(command)
    };
    // With these options only on Linux.
    if !cfg!(target_os = "linux") || !have("script") {
        return eprintln!("skipped: no script");
    }
    // Any login shell: `tty` names the session, the quotes keep the echo
    // of the command line from matching. Each call has its own mark: a
    // session comes back with its old screen, earlier marks included.
    let which = |stdin: &mut std::process::ChildStdin, rx: &std::sync::mpsc::Receiver<String>, seen: &mut String, mark: &str| {
        stdin.write_all(format!("tty; echo do\"\"ne{mark}\n").as_bytes()).unwrap();
        wait_for_output(rx, seen, &format!("done{mark}"), 20);
        let end = seen.rfind(&format!("done{mark}")).unwrap();
        let start = seen[..end].rfind(&format!("do\"\"ne{mark}")).unwrap_or(0);
        let text = &seen[start..end];
        let at = text.find("/dev/pts/").unwrap_or_else(|| panic!("{text}"));
        text[at..].split_whitespace().next().unwrap().to_string()
    };
    let (mut first, mut stdin, rx) = open();
    let mut seen = String::new();
    let session = which(&mut stdin, &rx, &mut seen, "1");
    let (mut second, mut stdin2, rx2) = open();
    let mut other = String::new();
    assert_ne!(which(&mut stdin2, &rx2, &mut other, "2"), session, "the second window took the first one's session");
    stdin2.write_all(b"exit\n").unwrap();
    let _ = second.wait();
    assert!(Command::new("pkill").args(["-KILL", "-P", &first.id().to_string()]).status().unwrap().success());
    let _ = first.kill();
    let _ = first.wait();
    let (mut third, mut stdin3, rx3) = open();
    let mut back = String::new();
    wait_for_output(&rx3, &mut back, "back in the session", 10);
    assert_eq!(which(&mut stdin3, &rx3, &mut back, "3"), session);
    stdin3.write_all(b"exit\n").unwrap();
    let _ = third.wait();
    let left: Vec<_> = std::fs::read_dir(c.home.path().join(".config/qsh/sessions")).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
}

/// `qshd -t` tells what would only show at login: a certificate clients
/// would refuse, a chroot it cannot do.
#[test]
fn config_check_warns_about_what_cannot_work() {
    if !have("ssh-keygen") {
        return eprintln!("skipped: no ssh-keygen");
    }
    let keys = tempfile::tempdir().unwrap();
    let ca = keygen(keys.path(), "host_ca", "ed25519");
    let home = tempfile::tempdir().unwrap();
    assert!(Command::new(QSHD).arg("init").env("HOME", home.path()).output().unwrap().status.success());
    let dir = home.path().join(".config/qsh");
    let host_pub = dir.join("host_ed25519.pub");
    let out = Command::new("ssh-keygen").args(["-q", "-s", ca.to_str().unwrap(), "-I", "old", "-h", "-n", "h", "-V", "20200101:20200201"]).arg(&host_pub).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let cert = dir.join("host_ed25519-cert.pub");
    std::fs::write(dir.join("qshd.toml"), format!("host_certificate = {:?}\nchroot_directory = \"/srv\"\n", cert.display().to_string())).unwrap();
    let out = Command::new(QSHD).arg("-t").env("HOME", home.path()).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("expired"), "{text}");
    if !nix::unistd::geteuid().is_root() {
        assert!(text.contains("chroot_directory needs qshd to run as root"), "{text}");
    }
    assert!(text.contains(&format!("qshd: read {}", dir.join("qshd.toml").display())), "{text}");
    // A [[match]] that changes how people log in is shown against the global value.
    std::fs::write(dir.join("qshd.toml"), "[[match]]\nuser = \"x\"\npassword_authentication = true\n").unwrap();
    let out = Command::new(QSHD).arg("-t").env("HOME", home.path()).output().unwrap();
    assert!(stderr(&out).contains("[[match]] #1 (user = x) changes password_authentication: false -> true"), "{}", stderr(&out));
    let empty = tempfile::tempdir().unwrap();
    let out = Command::new(QSHD).arg("-t").env("HOME", empty.path()).output().unwrap();
    assert!(out.status.success() && stderr(&out).contains("not found, using the defaults"), "{}", stderr(&out));
}

/// No external network, DNS or trust-store changes. The same proxy and
/// qshd are used for all requests. CI also runs ignored tests without proxies.
#[test]
#[ignore = "requires CADDY pointing to a Caddy executable with HTTP/3"]
fn native_caddy_tunnel() {
    proxy_tunnel("CADDY");
}

#[test]
#[ignore = "requires NGINX pointing to nginx with HTTP/2 and HTTP/3"]
fn native_nginx_tunnel() {
    proxy_tunnel("NGINX");
}

fn proxy_tunnel(kind: &str) {
    let Some(program) = std::env::var_os(kind) else {
        eprintln!("skipping proxy test, set {kind} to the absolute executable path");
        return;
    };
    struct Proxy(Child);
    impl Drop for Proxy {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let s = Server::start_with("127.0.0.1", "listen = '127.0.0.1:0'\nhttp_path = '/qshdpath'\n");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let ca = root.join("test.pem");
    std::fs::write(&ca, key.cert.pem()).unwrap();
    std::fs::write(root.join("test.key"), key.signing_key.serialize_pem()).unwrap();
    let port = free_port();
    let fallback = loop {
        let other = free_port();
        if other != port { break other; }
    };
    let proxy_log = root.join("proxy.log");
    let log = || std::fs::read_to_string(&proxy_log).unwrap();
    let mut cmd = Command::new(program);
    if kind == "NGINX" {
        std::fs::create_dir(root.join("logs")).unwrap();
        std::fs::write(root.join("nginx.conf"), format!(r#"
daemon off;
master_process off;
error_log stderr;
events {{}}
http {{
    access_log /dev/stderr;
    server {{
        listen 127.0.0.1:{port} ssl;
        listen 127.0.0.1:{port} quic reuseport;
        listen 127.0.0.1:{fallback} ssl;
        server_name localhost;
        http2 on;
        http3 on;
        ssl_certificate test.pem;
        ssl_certificate_key test.key;
        location = /qshdpath {{
            proxy_pass http://127.0.0.1:{};
            proxy_http_version 2;
            proxy_request_buffering off;
            proxy_buffering off;
            client_max_body_size 0;
        }}
    }}
}}
"#, s.port)).unwrap();
        cmd.arg("-p").arg(root).args(["-c", "nginx.conf"]);
    } else {
        let caddyfile = format!(r#"{{
    admin off
    auto_https off
    servers 127.0.0.1:{fallback} {{
        protocols h1 h2
    }}
}}
https://localhost:{port}, https://localhost:{fallback} {{
    bind 127.0.0.1
    tls test.pem test.key
    log
    handle /qshdpath {{
        reverse_proxy h2c://127.0.0.1:{}
    }}
    handle {{
        respond "website" 200
    }}
}}
"#, s.port);
        std::fs::write(root.join("Caddyfile"), caddyfile).unwrap();
        cmd.args(["run", "--config", "Caddyfile"]);
    }
    let mut proxy = Proxy(cmd.current_dir(root)
        .env("HOME", root).env("XDG_DATA_HOME", root).env("XDG_CONFIG_HOME", root)
        .stderr(std::fs::File::create(&proxy_log).unwrap()).stdout(Stdio::null()).spawn().unwrap());
    let start = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(proxy.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(5), "{}", log());
        sleep(Duration::from_millis(20));
    }
    let c = Client::new();
    let config = c.home.path().join(".config/qsh");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("config"), format!(
        "Host site\n  HostName localhost\n  Port {port}\n  HTTPSPath /qshdpath\nHost *\n  AddressFamily inet\n  HTTPSCAFile {}\n",
        ca.display())).unwrap();
    let url = format!("https://localhost:{port}/qshdpath");
    let out = c.cmd(&["--transport", "quic", "pair", &url]).env("QSH_PAIR_CODE", s.pair_code()).output().unwrap();
    assert!(out.status.success(), "pair: {}\n{}\n{}", stderr(&out), log(), s.log());
    for (mode, target, proto) in [("quic", url.as_str(), "HTTP/3"), ("tcp", "site", "HTTP/2"), ("auto", "site", "HTTP/3")] {
        let out = c.run(&["-v", "--transport", mode, target, "echo connected"]);
        assert!(out.status.success(), "{mode}: {}\n{}\n{}", stderr(&out), log(), s.log());
        assert_eq!(stdout(&out), "connected\n");
        assert!(stderr(&out).contains(proto), "{}", stderr(&out));
    }
    // Multiple simultaneous POSTs may share Caddy's h2c connection. Both
    // directions exceed the flow-control windows and carry arbitrary bytes.
    std::thread::scope(|scope| {
        for mode in ["quic", "tcp"] {
            let c = &c;
            scope.spawn(move || {
                let data: Vec<u8> = (0..=255).cycle().take(1024 * 1024).collect();
                let mut child = c.cmd(&["-T", "--transport", mode, "site", "cat"])
                    .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
                let mut input = child.stdin.take().unwrap();
                let bytes = data.clone();
                let writer = std::thread::spawn(move || input.write_all(&bytes));
                let out = child.wait_with_output().unwrap();
                assert!(out.status.success(), "{mode}: {}", stderr(&out));
                writer.join().unwrap().unwrap();
                assert_eq!(out.stdout.len(), data.len(), "{mode}");
                assert!(out.stdout == data, "{mode}: corrupted payload");
            });
        }
    });
    let out = c.run(&["--save", "web", &url, "true"]);
    assert!(out.status.success(), "save: {}", stderr(&out));
    let out = c.run(&["-G", "web"]);
    assert!(out.status.success() && stdout(&out).contains("httpspath /qshdpath"), "{} {}", stdout(&out), stderr(&out));
    let original = c.home.path().join("payload.bin");
    let copy = c.home.path().join("copy.bin");
    let data = pseudo_random(1024 * 1024 + 123);
    std::fs::write(&original, &data).unwrap();
    let out = c.run(&["cp", "--transport", "quic", original.to_str().unwrap(), "web:payload.bin"]);
    assert!(out.status.success(), "upload: {}", stderr(&out));
    let out = c.run(&["cp", "--transport", "tcp", "site:payload.bin", copy.to_str().unwrap()]);
    assert!(out.status.success(), "download: {}", stderr(&out));
    assert!(std::fs::read(copy).unwrap() == data);
    let url2 = format!("https://localhost:{fallback}/qshdpath");
    let out = c.run(&["-v", "--accept-new-host", &url2, "echo fallback"]);
    assert!(out.status.success() && stderr(&out).contains("HTTP/2"), "{}\n{}", stderr(&out), log());
    assert_eq!(stdout(&out), "fallback\n");
    let wrong = format!("https://localhost:{port}/wrong");
    let out = c.run(&["--transport", "tcp", &wrong, "echo wrong"]);
    assert!(!out.status.success() && stderr(&out).contains(if kind == "NGINX" { "404" } else { "did not return a qsh stream" }), "{}", stderr(&out));
    let out = Client::new().run(&["-4", "--transport", "tcp", &url, "echo untrusted"]);
    assert!(!out.status.success() && stderr(&out).contains("certificate"), "{}", stderr(&out));
    assert!(log().contains("HTTP/3.0") && log().contains("HTTP/2.0"), "{}", log());
}
