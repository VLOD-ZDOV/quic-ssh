use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Result;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, TransportConfig, VarInt};
use rustls::pki_types::CertificateDer;

use super::{Conn, Inner, RecvHalf, SendHalf, EXPORTER_LABEL};

pub struct QuicConn {
    /// Client-owned endpoint; `None` on the server, where the listener owns it.
    endpoint: Option<Endpoint>,
    /// Explicit `-b`/`-B` bind address, if any; `migrate()` must stay on it
    /// rather than leaking traffic onto another interface.
    local_bind: Option<SocketAddr>,
    conn: quinn::Connection,
}

/// The client's connection-wide receive window (the server's is
/// `connection_buffer_mb`). Data waiting in a stream whose reader is stuck
/// (a forward nobody reads) counts against it until read, and when it is
/// full every stream stops, the session too; at 32 streams' worth (see
/// `stream_receive_window`) a few stuck forwards cannot do that.
const RECEIVE_WINDOW: u32 = 256 << 20;

/// `server`: start with the limits for a client that has not logged in
/// yet (see [`QuicConn::logged_in`]). `alive`: the server's probe
/// interval and how many probes may go unanswered.
fn transport_config(server: bool, alive: Option<super::Alive>) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    let (streams, window) = if server { (super::PREAUTH_STREAMS, super::PREAUTH_WINDOW) } else { (super::MAX_STREAMS, RECEIVE_WINDOW) };
    t.max_concurrent_bidi_streams(VarInt::from_u32(streams));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    let (keepalive, idle) = match alive {
        Some(a) => (a.interval, a.interval.saturating_mul(a.count.max(1))),
        None => (super::KEEPALIVE, super::IDLE_TIMEOUT),
    };
    t.keep_alive_interval(Some(keepalive));
    // QUIC allows idle timeouts up to 2^62 ms; clamp instead of disabling on overflow.
    t.max_idle_timeout(Some(idle.try_into().unwrap_or_else(|_| quinn::IdleTimeout::from(VarInt::MAX))));
    // Larger windows than the defaults so bulk copies are not window-limited
    // on long links. A server's is an eighth of its connection buffer, so
    // fewer than 8 stuck streams cannot fill it and stop the connection.
    // (The floor stays below an eighth of the smallest buffer, 1 MB.)
    let stream_window = if server { (super::server_buffer() / 8).clamp(64 << 10, 8 << 20) } else { 8 << 20 };
    t.stream_receive_window(VarInt::from_u32(stream_window));
    t.receive_window(VarInt::from_u32(window));
    t.send_window(32 << 20);
    // BBR instead of the default Cubic: it does not treat random loss (Wi-Fi,
    // mobile) as congestion; with 1% loss it keeps ~2x the throughput of Cubic.
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    // Enable RFC 9221 unreliable datagrams for UDP forwarding. Keep the server
    // receive buffer small (64 KiB) since transport parameters are negotiated
    // before login; UDP datagrams fit in a single packet and drain continuously.
    t.datagram_receive_buffer_size(Some(if server { 64 << 10 } else { 1 << 20 }));
    t.datagram_send_buffer_size(if server { 256 << 10 } else { 1 << 20 });
    Arc::new(t)
}

fn clean_err(e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{}", crate::proto::sanitize(&e.to_string(), 256))
}

pub fn server_endpoint(tls: Arc<rustls::ServerConfig>, addr: SocketAddr, alive: Option<super::Alive>, allow_migration: bool) -> Result<Endpoint> {
    let crypto = QuicServerConfig::try_from(tls)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.migration(allow_migration);
    cfg.transport_config(transport_config(true, alive));
    Ok(Endpoint::server(cfg, addr)?)
}

fn finish(endpoint: Option<Endpoint>, local_bind: Option<SocketAddr>, conn: quinn::Connection) -> Result<Conn> {
    // Read only this completed handshake, even when many dials race.
    let data = conn.handshake_data()
        .and_then(|d| d.downcast::<quinn_proto::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| anyhow::anyhow!("missing QUIC handshake metadata"))?;
    let post_quantum = data.negotiated_key_exchange_group == rustls::NamedGroup::X25519MLKEM768;
    let certs = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok());
    let (peer_key, host_cert) = super::peer_identity(certs.as_deref().map(Vec::as_slice))?;
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, b"")
        .map_err(|_| anyhow::anyhow!("TLS exporter failed"))?;
    let remote = conn.remote_address();
    let local_ip = conn.local_ip();
    Ok(Conn { inner: Inner::Quic(QuicConn { endpoint, local_bind, conn }), peer_key, exporter, remote, local_ip, trusted_ip: true, hops: Vec::new(), server_version: 3, host_cert, post_quantum })
}

/// `local`: the address to send from (`-b`/`-B`); any if `None`.
pub async fn connect(tls: Arc<rustls::ClientConfig>, addr: SocketAddr, local: Option<SocketAddr>) -> Result<Conn> {
    let any: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let bind = local.unwrap_or(any);
    let endpoint = Endpoint::client(bind)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cfg.transport_config(transport_config(false, None));
    let conn = endpoint.connect_with(cfg, addr, crate::tls::SERVER_NAME)?.await.map_err(clean_err)?;
    finish(Some(endpoint), local, conn)
}

pub async fn accept(incoming: quinn::Incoming) -> Result<Conn> {
    let conn = incoming.await.map_err(|e| clean_err(format!("quic handshake failed: {e}")))?;
    finish(None, None, conn)
}

impl QuicConn {
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    pub async fn open_bi(&self) -> Result<(SendHalf, RecvHalf)> {
        let (s, r) = self.conn.open_bi().await.map_err(clean_err)?;
        Ok((Box::new(s), Box::new(r)))
    }

    pub async fn accept_bi(&self) -> Option<(SendHalf, RecvHalf)> {
        match self.conn.accept_bi().await {
            Ok((s, r)) => Some((Box::new(s), Box::new(r))),
            Err(e) => {
                tracing::debug!("quic connection ended: {}", crate::proto::sanitize(&e.to_string(), 256));
                None
            }
        }
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    pub fn send_datagram(&self, data: bytes::Bytes) -> Result<()> {
        self.conn.send_datagram(data).map_err(|e| clean_err(format!("datagram send failed: {e}")))
    }

    pub async fn recv_datagram(&self) -> Option<bytes::Bytes> {
        match self.conn.read_datagram().await {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::debug!("quic datagram ended: {}", crate::proto::sanitize(&e.to_string(), 256));
                None
            }
        }
    }

    pub async fn closed(&self) {
        self.conn.closed().await;
    }

    pub fn logged_in(&self) {
        self.conn.set_receive_window(VarInt::from_u32(super::server_buffer()));
        self.conn.set_max_concurrent_bi_streams(VarInt::from_u32(super::MAX_STREAMS));
    }

    /// Rebinds the client QUIC endpoint to a fresh local UDP socket so QUIC
    /// connection migration (RFC 9000) can recover across Wi-Fi / VPN / IP
    /// changes without tearing down the session or forwards.
    pub fn migrate(&self) -> bool {
        let Some(endpoint) = &self.endpoint else { return false };
        let bind: SocketAddr = match self.local_bind {
            Some(local) => local,
            None if self.conn.remote_address().is_ipv4() => (Ipv4Addr::UNSPECIFIED, 0).into(),
            None => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let Ok(sock) = std::net::UdpSocket::bind(bind) else { return false };
        endpoint.rebind(sock).is_ok()
    }

    pub async fn close(&self) {
        self.conn.close(VarInt::from_u32(0), b"bye");
        if let Some(endpoint) = &self.endpoint {
            // Give the endpoint driver a moment to transmit CONNECTION_CLOSE. Waiting
            // for full idle would sit out the draining period (3×PTO, ~200 ms) for nothing.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), endpoint.wait_idle()).await;
        }
    }
}

#[tokio::test]
async fn concurrent_handshakes_report_their_own_group() {
    use crate::{keys::Identity, tls};
    use anyhow::Context;

    async fn pair(config: Arc<rustls::ServerConfig>) -> Result<(bool, bool)> {
        let endpoint = server_endpoint(config, (Ipv4Addr::LOCALHOST, 0).into(), None, true)?;
        let client = Arc::new(tls::client_config(&Identity::generate())?);
        let incoming = async { accept(endpoint.accept().await.context("listener closed")?).await };
        let (c, s) = tokio::try_join!(connect(client, endpoint.local_addr()?, None), incoming)?;
        Ok((c.post_quantum(), s.post_quantum()))
    }

    let current = Arc::new(tls::server_config(&Identity::generate(), None, false).unwrap());
    let legacy = tls::legacy_server_config();
    let both = async { tokio::try_join!(pair(current), pair(legacy)) };
    let results = tokio::time::timeout(std::time::Duration::from_secs(10), both).await.unwrap().unwrap();
    assert_eq!(results, ((true, true), (false, false)));
}

#[tokio::test]
async fn migrate_preserves_pinned_local_bind() {
    use crate::{keys::Identity, tls};

    let srv_cfg = Arc::new(tls::server_config(&Identity::generate(), None, false).unwrap());
    let endpoint = server_endpoint(srv_cfg, (Ipv4Addr::LOCALHOST, 0).into(), None, true).unwrap();
    let cli_cfg = Arc::new(tls::client_config(&Identity::generate()).unwrap());
    let local: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let incoming = async { accept(endpoint.accept().await.unwrap()).await };
    let (client, _server) = tokio::try_join!(connect(cli_cfg, endpoint.local_addr().unwrap(), Some(local)), incoming).unwrap();
    assert!(client.migrate());
    if let Inner::Quic(q) = &client.inner {
        assert_eq!(q.endpoint.as_ref().unwrap().local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    } else {
        panic!("expected QUIC");
    }
}
