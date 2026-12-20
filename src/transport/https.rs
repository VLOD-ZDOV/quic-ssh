//! A single full-duplex POST per qsh connection. HTTPS terminates at the
//! reverse proxy. The body in each direction is still the normal qsh TLS
//! stream, with the same host key, exporter and yamux as a direct connection.
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use http::{header, Request, Response, StatusCode};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use super::{Bind, Family, Incoming, Mode, HANDSHAKE_TIMEOUT};

const MIME: &str = "application/qsh";
const BUFFER: usize = 64 * 1024;
const FRAME: usize = 16 * 1024;

pub(crate) fn check_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path.len() <= 2048
            && path
                .split('/')
                .skip(1)
                .all(|p| !matches!(p, "" | "." | ".."))
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b)),
        "expected a literal HTTP path such as /qshdpath, without query or fragment"
    );
    Ok(())
}

pub(crate) fn check_backend(addr: SocketAddr, tcp: bool, path: &str) -> Result<()> {
    ensure!(
        tcp && addr.ip().is_loopback(),
        "http_path requires tcp = true and a loopback listen address"
    );
    check_path(path)
}

// Stop polling a connection if its only consumer goes away, including on
// timeout during establishment. Dropping a bare JoinHandle detaches the task.
struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct Backend {
    pub addr: SocketAddr,
    incoming: Mutex<mpsc::Receiver<Incoming>>,
    _listener: Driver,
}

impl Backend {
    pub async fn bind(
        addr: SocketAddr,
        path: String,
        tls: Arc<rustls::ServerConfig>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(32);
        // One Caddy connection can carry many independent logins. Bound the
        // HTTP work before handing each stream to qshd's normal admission limits.
        let slots = Arc::new(tokio::sync::Semaphore::new(64));
        let task = tokio::spawn(async move {
            loop {
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    break;
                };
                let (socket, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        super::accept_failed(&e).await;
                        continue;
                    }
                };
                let (path, tx, tls) = (path.clone(), tx.clone(), tls.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = serve(socket, peer, &path, tls, tx).await {
                        tracing::debug!("h2c proxy connection ended: {e:#}");
                    }
                });
            }
        });
        Ok(Self {
            addr,
            incoming: Mutex::new(rx),
            _listener: Driver(task),
        })
    }

    pub async fn accept(&self) -> Result<Incoming> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .context("HTTP listener closed")
    }
}

async fn serve(
    socket: TcpStream,
    peer: SocketAddr,
    path: &str,
    tls: Arc<rustls::ServerConfig>,
    tx: mpsc::Sender<Incoming>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let local = socket.local_addr()?.ip();
    let mut conn = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(64)
            .max_header_list_size(16_384)
            .handshake::<_, Bytes>(socket),
    )
    .await??;
    loop {
        let next = tokio::select! {
            biased;
            _ = tx.closed() => break,
            result = conn.accept() => result,
            _ = tokio::time::sleep(Duration::from_secs(30)) => {
                if !conn.has_streams() { break; }
                continue;
            }
        };
        let Some(next) = next else { break };
        let (req, mut response) = next?;
        if req.method() != http::Method::POST
            || req.uri().path_and_query().map(|p| p.as_str()) != Some(path)
            || req
                .headers()
                .get(header::CONTENT_TYPE)
                .is_none_or(|v| v != MIME)
        {
            let _ = response.send_response(Response::builder().status(404).body(())?, true);
            continue;
        }
        let Ok(slot) = tx.try_reserve() else {
            let _ = response.send_response(Response::builder().status(503).body(())?, true);
            continue;
        };
        let ok = Response::builder()
            .header(header::CONTENT_TYPE, MIME)
            .header(header::CACHE_CONTROL, "no-store")
            .body(())?;
        let Ok(send) = response.send_response(ok, false) else {
            continue;
        };
        let stream = h2_pipe(send, req.into_body(), None);
        // Do not accept a claimed source address from HTTP headers.
        slot.send(Incoming::Http(stream, peer, tls.clone(), local));
    }
    Ok(())
}

fn request(uri: &http::Uri) -> Result<Request<()>> {
    Ok(Request::post(uri)
        .header(header::CONTENT_TYPE, MIME)
        .header(header::CACHE_CONTROL, "no-store")
        .body(())?)
}

fn check_response<T>(resp: &Response<T>) -> Result<()> {
    ensure!(
        resp.status() == StatusCode::OK,
        "HTTPS proxy returned HTTP {}",
        resp.status()
    );
    ensure!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == MIME),
        "HTTPS endpoint did not return a qsh stream"
    );
    Ok(())
}

fn h2_pipe(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    driver: Option<Driver>,
) -> DuplexStream {
    let (io, pipe) = tokio::io::duplex(BUFFER);
    tokio::spawn(async move {
        let _driver = driver;
        let (mut reader, mut writer) = tokio::io::split(pipe);
        let upload = async {
            let mut buf = [0; FRAME];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    send.send_data(Bytes::new(), true)?;
                    return Ok::<_, anyhow::Error>(());
                }
                let mut data = Bytes::copy_from_slice(&buf[..n]);
                while !data.is_empty() {
                    send.reserve_capacity(data.len());
                    let cap = futures::future::poll_fn(|cx| send.poll_capacity(cx))
                        .await
                        .context("HTTP/2 closed")??;
                    if cap > 0 {
                        send.send_data(data.split_to(cap.min(data.len())), false)?;
                    }
                }
            }
        };
        let download = async {
            while let Some(data) = recv.data().await {
                let data = data?;
                writer.write_all(&data).await?;
                recv.flow_control().release_capacity(data.len())?;
            }
            Ok::<_, anyhow::Error>(())
        };
        if let Err(e) = tokio::select! { r = upload => r, r = download => r } {
            tracing::debug!("HTTP/2 stream ended: {e:#}");
        }
    });
    io
}

async fn http2(
    addr: SocketAddr,
    local: Option<SocketAddr>,
    tls: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
    uri: &http::Uri,
) -> Result<DuplexStream> {
    let socket = match local {
        Some(local) => {
            let s = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            s.bind(local)?;
            s.connect(addr).await?
        }
        None => TcpStream::connect(addr).await?,
    };
    socket.set_nodelay(true)?;
    super::tcp::keep_alive(&socket, None);
    let outer = tokio_rustls::TlsConnector::from(tls)
        .connect(name, socket)
        .await?;
    ensure!(
        outer.get_ref().1.alpn_protocol() == Some(b"h2"),
        "proxy did not negotiate HTTP/2"
    );
    let (client, conn) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(16_384)
        .handshake(outer)
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let (response, send) = client.ready().await?.send_request(request(uri)?, false)?;
    let response = response.await?;
    check_response(&response)?;
    Ok(h2_pipe(send, response.into_body(), Some(driver)))
}

async fn http3(
    addr: SocketAddr,
    local: Option<SocketAddr>,
    tls: Arc<rustls::ClientConfig>,
    host: &str,
    uri: &http::Uri,
) -> Result<DuplexStream> {
    let any = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let endpoint = quinn::Endpoint::client(local.unwrap_or(any.parse()?))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    cfg.transport_config(Arc::new(transport));
    let conn = endpoint.connect_with(cfg, addr, host)?.await?;
    let (mut conn, mut client) = h3::client::builder()
        .max_field_section_size(16_384)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = conn.wait_idle().await;
    }));
    let mut stream = client.send_request(request(uri)?).await?;
    let response = stream.recv_response().await?;
    check_response(&response)?;
    let (mut send, mut recv) = stream.split();
    let (io, pipe) = tokio::io::duplex(BUFFER);
    tokio::spawn(async move {
        let _keep = (driver, client, endpoint);
        let (mut reader, mut writer) = tokio::io::split(pipe);
        let upload = async {
            let mut buf = [0; FRAME];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    send.finish().await?;
                    return Ok::<_, anyhow::Error>(());
                }
                send.send_data(Bytes::copy_from_slice(&buf[..n])).await?;
            }
        };
        let download = async {
            while let Some(mut data) = recv.recv_data().await? {
                writer.write_all_buf(&mut data).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        if let Err(e) = tokio::select! { r = upload => r, r = download => r } {
            tracing::debug!("HTTP/3 stream ended: {e:#}");
        }
    });
    Ok(io)
}

pub(crate) async fn connect(
    host: &str,
    port: u16,
    path: &str,
    ca: Option<&Path>,
    mode: Mode,
    family: Family,
    bind: &Bind,
) -> Result<(DuplexStream, SocketAddr, &'static str)> {
    check_path(path)?;
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()?;
    let name = ServerName::try_from(host.to_owned())?;
    let mut roots = rustls::RootCertStore::empty();
    if let Some(file) = ca {
        for cert in CertificateDer::pem_file_iter(file)
            .with_context(|| format!("HTTPSCAFile {}", file.display()))?
        {
            roots.add(cert?)?;
        }
        ensure!(!roots.is_empty(), "HTTPSCAFile contains no certificates");
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let addrs: Vec<_> = super::resolve(host, port, family)
        .await?
        .into_iter()
        .filter(|a| bind.allows(a))
        .collect();
    ensure!(!addrs.is_empty(), "no suitable addresses for {host}");
    // Reserve time for HTTP/2 even when a DNS answer has many addresses.
    let udp_deadline = tokio::time::Instant::now() + super::QUIC_TIMEOUT;
    let mut errors = Vec::new();
    for (proto, alpn) in [(Mode::Quic, b"h3"), (Mode::Tcp, b"h2")] {
        if mode != Mode::Auto && mode != proto {
            continue;
        }
        tls.alpn_protocols = vec![alpn.to_vec()];
        let config = Arc::new(tls.clone());
        for (index, &addr) in addrs.iter().enumerate() {
            let local = bind.local_for(&addr)?;
            let (version, result) = if proto == Mode::Quic {
                let attempt = http3(addr, local, config.clone(), host, &uri);
                let result = if mode == Mode::Auto {
                    let remaining =
                        udp_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let slice = remaining / (addrs.len() - index) as u32;
                    tokio::time::timeout(
                        slice.max(Duration::from_millis(500)).min(remaining),
                        attempt,
                    )
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("UDP timed out")))
                } else {
                    attempt.await
                };
                ("HTTP/3", result)
            } else {
                (
                    "HTTP/2",
                    http2(addr, local, config.clone(), name.clone(), &uri).await,
                )
            };
            match result {
                Ok(stream) => return Ok((stream, addr, version)),
                Err(e) => errors.push(format!("{version} {addr}: {e:#}")),
            }
        }
    }
    bail!("HTTPS tunnel to {host} failed: {}", errors.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_backends() {
        for addr in ["127.0.0.1:4422", "[::1]:4422"] {
            assert!(check_backend(addr.parse().unwrap(), true, "/qshdpath").is_ok());
            assert!(check_backend(addr.parse().unwrap(), false, "/qshdpath").is_err());
        }
        for addr in ["0.0.0.0:4422", "[::]:4422", "192.0.2.1:4422"] {
            assert!(check_backend(addr.parse().unwrap(), true, "/qshdpath").is_err());
        }
    }

    #[tokio::test]
    async fn backend_routes_only_exact_post_and_forwards_streams() {
        let tls =
            crate::tls::server_config(&crate::keys::Identity::generate(), None, false).unwrap();
        let backend = Backend::bind("127.0.0.1:0".parse().unwrap(), "/qsh".into(), Arc::new(tls))
            .await
            .unwrap();
        let socket = TcpStream::connect(backend.addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(socket).await.unwrap();
        let _driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        for (method, path, content_type) in [
            ("GET", "/qsh", MIME),
            ("POST", "/qsh/more", MIME),
            ("POST", "/qsh?key=value", MIME),
            ("POST", "/qsh", "text/plain"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(format!("http://localhost{path}"))
                .header(header::CONTENT_TYPE, content_type)
                .body(())
                .unwrap();
            let (resp, _) = client.send_request(req, true).unwrap();
            assert_eq!(resp.await.unwrap().status(), 404);
        }
        let req = request(&"https://localhost/qsh".parse().unwrap()).unwrap();
        let (resp, mut send) = client.send_request(req, false).unwrap();
        let resp = resp.await.unwrap();
        check_response(&resp).unwrap();
        let Incoming::Http(mut socket, addr, ..) = backend.accept().await.unwrap() else {
            panic!()
        };
        assert!(addr.ip().is_loopback());
        send.send_data(Bytes::from_static(b"request"), false)
            .unwrap();
        let mut buf = [0; 7];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"request");
        socket.write_all(b"response").await.unwrap();
        assert_eq!(
            resp.into_body().data().await.unwrap().unwrap(),
            &b"response"[..]
        );
    }
}
