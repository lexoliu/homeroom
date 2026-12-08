//! Host-side HTTP/3 WebTransport server powered by `skyzen` and
//! [`SessionTransport`] implementation for Home Room.
//!
//! Embeds Skyzen's native HTTP/3 + WebTransport server via
//! [`skyzen::runtime::native::serve`] so the macOS WaterUI host window owns its
//! full lifecycle without process signals or exits, mounts `/health` and
//! [`WEBTRANSPORT_PATH`] on Skyzen's [`Route`], and negotiates the
//! [`WEBTRANSPORT_SUBPROTOCOL`] subprotocol through [`WebTransportUpgrade`].

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use async_channel::{Receiver, bounded};
use bytes::Bytes;
use homeroom::auth::ChallengeBinding;
use homeroom::protocol::{
    ControlMessage, CursorAssetMessage, DEFAULT_MAX_DATAGRAM_PAYLOAD, StreamKind,
    WEBTRANSPORT_PATH, WEBTRANSPORT_SUBPROTOCOL,
};
use homeroom::session::{SessionError, SessionTransport};
use homeroom::wire_stream::{read_framed, read_stream_kind, write_framed, write_stream_kind};
use skyzen::routing::{CreateRouteNode as _, Route};
use skyzen::runtime::native::{
    NativeServerConfig, NativeServerError, ServerHandle, Shutdown, serve,
};
use skyzen::webtransport::{RecvStream, SendStream, WebTransportSession, WebTransportUpgrade};
use skyzen::{Method, Response, StatusCode};
use thiserror::Error;

use super::pairing::{
    PAIRING_PATH, PairDeviceRequest, PairDeviceResponse, PairingError, PairingManager,
};
use super::tailscale::TailscaleCert;

/// Bounded queue of newly established WebTransport sessions waiting to be
/// accepted by the host session loop.
const PENDING_SESSION_CAPACITY: usize = 8;

/// Errors raised while starting or accepting connections on [`HostWebTransportServer`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HostServerError {
    /// Starting Skyzen's embedded native HTTP/3 server failed.
    #[error("Skyzen HTTP/3 server failed to start: {0}")]
    Skyzen(#[from] NativeServerError),
    /// Skyzen started without reporting a bound TCP/UDP local address.
    #[error("Skyzen server did not report a bound local address")]
    MissingLocalAddr,
    /// Operating system CSPRNG failed when generating a session nonce.
    #[error("failed to generate random session nonce: {0}")]
    Random(String),
    /// Server shut down before another WebTransport session arrived.
    #[error("WebTransport server closed")]
    Closed,
}

/// TLS certificate material for [`HostWebTransportServer::start`].
#[derive(Clone)]
pub enum HostTlsMaterial {
    /// PEM certificate chain and private key files on disk (e.g. from `tailscale cert`).
    Files {
        /// Path to the PEM certificate chain.
        cert_path: PathBuf,
        /// Path to the PEM private key.
        key_path: PathBuf,
    },
    /// In-memory PEM certificate chain and private key bytes.
    Pem {
        /// PEM-encoded certificate chain.
        cert_pem: Vec<u8>,
        /// PEM-encoded private key.
        key_pem: Vec<u8>,
    },
}

impl fmt::Debug for HostTlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files {
                cert_path,
                key_path,
            } => f
                .debug_struct("Files")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
            Self::Pem { cert_pem, .. } => f
                .debug_struct("Pem")
                .field("cert_pem_len", &cert_pem.len())
                .field("key_pem", &"<redacted>")
                .finish(),
        }
    }
}

/// Configuration for [`HostWebTransportServer::start`].
#[derive(Debug, Clone)]
pub struct HostServerConfig {
    /// Local address and port to bind (use port `0` for ephemeral test ports).
    pub bind_addr: SocketAddr,
    /// TLS certificate chain and private key presented by the HTTP/3 server.
    pub tls: HostTlsMaterial,
    /// SHA-256 digest of the leaf DER certificate (bound into auth challenge).
    pub leaf_cert_sha256: [u8; 32],
    /// Optional one-time 6-digit pairing manager exposed on `POST /homeroom/pair`.
    pub pairing: Option<PairingManager>,
}

impl HostServerConfig {
    /// Builds server configuration from a provisioned [`TailscaleCert`].
    #[must_use]
    pub fn from_tailscale_cert(bind_addr: SocketAddr, cert: &TailscaleCert) -> Self {
        Self {
            bind_addr,
            tls: HostTlsMaterial::Files {
                cert_path: cert.cert_path.clone(),
                key_path: cert.key_path.clone(),
            },
            leaf_cert_sha256: cert.leaf_cert_sha256,
            pairing: None,
        }
    }

    /// Builds server configuration from in-memory PEM bytes.
    #[must_use]
    pub const fn from_pem(
        bind_addr: SocketAddr,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        leaf_cert_sha256: [u8; 32],
    ) -> Self {
        Self {
            bind_addr,
            tls: HostTlsMaterial::Pem { cert_pem, key_pem },
            leaf_cert_sha256,
            pairing: None,
        }
    }

    /// Attaches a [`PairingManager`] to handle `POST /homeroom/pair` requests.
    #[must_use]
    pub fn with_pairing(mut self, pairing: PairingManager) -> Self {
        self.pairing = Some(pairing);
        self
    }
}

/// Generates a fresh 32-byte cryptographically secure random host nonce.
///
/// # Errors
///
/// Returns [`HostServerError::Random`] if the OS RNG fails.
pub fn generate_host_nonce() -> Result<[u8; 32], HostServerError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|err| HostServerError::Random(err.to_string()))?;
    Ok(nonce)
}

fn json_pair_response(status: StatusCode, body: &PairDeviceResponse) -> Response {
    let mut response = Response::new(http_kit::Body::empty());
    *response.status_mut() = status;
    response.headers_mut().insert(
        http_kit::header::CONTENT_TYPE,
        http_kit::header::HeaderValue::from_static("application/json"),
    );
    if let Ok(encoded) = http_kit::Body::from_json(body) {
        *response.body_mut() = encoded;
    }
    response
}

fn handle_pair_request(pairing: Option<&PairingManager>, body: &str) -> Response {
    let Some(manager) = pairing else {
        return json_pair_response(
            StatusCode::FORBIDDEN,
            &PairDeviceResponse {
                paired: false,
                error: Some("Pairing is disabled on this host.".to_owned()),
            },
        );
    };
    let request: PairDeviceRequest = match serde_json::from_str(body) {
        Ok(req) => req,
        Err(err) => {
            return json_pair_response(
                StatusCode::BAD_REQUEST,
                &PairDeviceResponse {
                    paired: false,
                    error: Some(format!("Invalid pairing request: {err}")),
                },
            );
        }
    };
    match manager.redeem(request) {
        Ok(()) => json_pair_response(
            StatusCode::OK,
            &PairDeviceResponse {
                paired: true,
                error: None,
            },
        ),
        Err(err) => {
            let status = match err {
                PairingError::InvalidKey(_) => StatusCode::BAD_REQUEST,
                PairingError::StoreFailed(_) => StatusCode::INTERNAL_SERVER_ERROR,
                PairingError::NotActive
                | PairingError::Expired
                | PairingError::LockedOut
                | PairingError::InvalidCode => StatusCode::FORBIDDEN,
            };
            json_pair_response(
                status,
                &PairDeviceResponse {
                    paired: false,
                    error: Some(err.to_string()),
                },
            )
        }
    }
}

/// Live HTTP/3 WebTransport server backed by Skyzen's embedded [`ServerHandle`].
#[derive(Debug)]
pub struct HostWebTransportServer {
    local_addr: SocketAddr,
    http3_port: u16,
    leaf_cert_sha256: [u8; 32],
    sessions_rx: Receiver<WebTransportSession>,
    handle: ServerHandle,
}

impl HostWebTransportServer {
    /// Starts serving Home Room WebTransport on `config.bind_addr` via Skyzen.
    ///
    /// # Errors
    ///
    /// Returns [`HostServerError`] if Skyzen cannot load the TLS identity or
    /// bind the TCP/UDP listener.
    pub async fn start(config: HostServerConfig) -> Result<Self, HostServerError> {
        let (sessions_tx, sessions_rx) = bounded(PENDING_SESSION_CAPACITY);
        let native_cfg = match config.tls {
            HostTlsMaterial::Files {
                cert_path,
                key_path,
            } => NativeServerConfig::tcp(config.bind_addr).tls_files(cert_path, key_path),
            HostTlsMaterial::Pem { cert_pem, key_pem } => {
                NativeServerConfig::tcp(config.bind_addr).tls_pem(cert_pem, key_pem)
            }
        }
        .http3(true);

        let pairing = config.pairing;
        let handle = serve(native_cfg, move |_thread| {
            let sessions_tx = sessions_tx.clone();
            let pairing = pairing.clone();
            async move {
                Route::new((
                    "/health".at(|| async { "ok" }),
                    PAIRING_PATH.on(Method::POST, move |body: String| {
                        let pairing = pairing.clone();
                        async move { handle_pair_request(pairing.as_ref(), &body) }
                    }),
                    WEBTRANSPORT_PATH.on(Method::CONNECT, move |wt: WebTransportUpgrade| {
                        let sessions_tx = sessions_tx.clone();
                        async move {
                            wt.protocols([WEBTRANSPORT_SUBPROTOCOL]).on_upgrade(
                                move |session| async move {
                                    if sessions_tx.send(session.clone()).await.is_err() {
                                        session.close(1001, "host unavailable");
                                    }
                                },
                            )
                        }
                    }),
                ))
                .build()
            }
        })
        .await?;

        let local_addr = handle
            .local_addr()
            .ok_or(HostServerError::MissingLocalAddr)?;
        let http3_port = handle.http3_port().unwrap_or_else(|| local_addr.port());
        tracing::info!(
            %local_addr,
            http3_port,
            path = WEBTRANSPORT_PATH,
            "Home Room Skyzen WebTransport server listening"
        );

        Ok(Self {
            local_addr,
            http3_port,
            leaf_cert_sha256: config.leaf_cert_sha256,
            sessions_rx,
            handle,
        })
    }

    /// Actual bound local address (useful when binding port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Bound UDP port serving HTTP/3 and WebTransport.
    #[must_use]
    pub const fn http3_port(&self) -> u16 {
        self.http3_port
    }

    /// SHA-256 digest of the active leaf TLS certificate.
    #[must_use]
    pub const fn leaf_cert_sha256(&self) -> [u8; 32] {
        self.leaf_cert_sha256
    }

    /// Awaits the next accepted [`WebTransportSession`] on [`WEBTRANSPORT_PATH`].
    ///
    /// # Errors
    ///
    /// Returns [`HostServerError::Closed`] once the server shuts down.
    pub async fn accept_session(&self) -> Result<WebTransportSession, HostServerError> {
        self.sessions_rx
            .recv()
            .await
            .map_err(|_| HostServerError::Closed)
    }

    /// Awaits the next WebTransport session and completes its initial
    /// [`StreamKind::Control`] stream handshake.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the server closed or the peer opened an
    /// invalid initial stream.
    pub async fn accept_transport(&self) -> Result<HostWebTransport, SessionError> {
        let session = self
            .accept_session()
            .await
            .map_err(|err| SessionError::Transport(err.to_string()))?;
        HostWebTransport::accept(session, self.leaf_cert_sha256).await
    }

    /// Gracefully stops Skyzen's listeners, drains in-flight work, and waits
    /// for all serving threads to exit.
    pub async fn shutdown(self) -> Shutdown {
        self.handle.shutdown().await
    }
}

/// Host-side [`SessionTransport`] backed by a live Skyzen [`WebTransportSession`].
#[derive(Debug)]
pub struct HostWebTransport {
    session: WebTransportSession,
    leaf_cert_sha256: [u8; 32],
    ctrl_send: SendStream,
    ctrl_recv: Option<RecvStream>,
    cursor_send: Option<SendStream>,
}

impl HostWebTransport {
    /// Accepts the client's initial bidirectional [`StreamKind::Control`] stream.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the client closes before opening the control
    /// stream or sends an unexpected leading [`StreamKind`] tag.
    pub async fn accept(
        session: WebTransportSession,
        leaf_cert_sha256: [u8; 32],
    ) -> Result<Self, SessionError> {
        let (ctrl_send, mut ctrl_recv) = session
            .accept_bi()
            .await
            .map_err(|err| SessionError::Transport(err.to_string()))?;
        let kind = read_stream_kind(&mut ctrl_recv).await?;
        if kind != StreamKind::Control {
            return Err(SessionError::Handshake(format!(
                "expected initial Control stream (0x10), got {kind:?}"
            )));
        }
        Ok(Self {
            session,
            leaf_cert_sha256,
            ctrl_send,
            ctrl_recv: Some(ctrl_recv),
            cursor_send: None,
        })
    }

    /// Underlying Skyzen [`WebTransportSession`] handle (clonable for
    /// concurrent datagram/bulk-stream tasks).
    #[must_use]
    pub const fn raw_session(&self) -> &WebTransportSession {
        &self.session
    }

    /// Detaches the inbound control [`RecvStream`] so a concurrent reader task
    /// can feed control messages while `HostSession` continues sending frames.
    pub const fn take_control_recv(&mut self) -> Option<RecvStream> {
        self.ctrl_recv.take()
    }

    /// Closes the underlying WebTransport session cleanly.
    pub fn close(&self, code: u32, reason: &str) {
        self.session.close(code, reason.to_owned());
    }
}

impl SessionTransport for HostWebTransport {
    fn challenge_binding(&self) -> ChallengeBinding {
        ChallengeBinding::CertBound(self.leaf_cert_sha256)
    }

    fn max_datagram_payload(&self) -> usize {
        self.session
            .max_datagram_size()
            .unwrap_or(DEFAULT_MAX_DATAGRAM_PAYLOAD)
            .min(DEFAULT_MAX_DATAGRAM_PAYLOAD)
    }

    async fn send_datagram(&mut self, bytes: &[u8]) -> Result<(), SessionError> {
        self.session
            .send_datagram(Bytes::copy_from_slice(bytes))
            .await
            .map_err(|err| SessionError::Transport(err.to_string()))
    }

    async fn recv_datagram(&mut self) -> Result<Vec<u8>, SessionError> {
        self.session
            .recv_datagram()
            .await
            .map(|b| b.to_vec())
            .map_err(|err| SessionError::Transport(err.to_string()))
    }

    async fn send_control(&mut self, msg: &ControlMessage) -> Result<(), SessionError> {
        write_framed(&mut self.ctrl_send, msg).await
    }

    async fn recv_control(&mut self) -> Result<ControlMessage, SessionError> {
        let ctrl_recv = self
            .ctrl_recv
            .as_mut()
            .ok_or_else(|| SessionError::Transport("control receive stream detached".into()))?;
        read_framed(ctrl_recv).await
    }

    async fn send_cursor_asset(&mut self, asset: &CursorAssetMessage) -> Result<(), SessionError> {
        if self.cursor_send.is_none() {
            let mut stream = self
                .session
                .open_uni()
                .await
                .map_err(|err| SessionError::Transport(err.to_string()))?;
            write_stream_kind(&mut stream, StreamKind::CursorAsset).await?;
            self.cursor_send = Some(stream);
        }
        let stream = self
            .cursor_send
            .as_mut()
            .expect("cursor stream initialized");
        write_framed(stream, asset).await
    }

    async fn recv_cursor_asset(&mut self) -> Result<CursorAssetMessage, SessionError> {
        Err(SessionError::Transport(
            "host does not accept inbound cursor asset streams".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::client::transport::ClientWebTransport;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use homeroom::auth::StoredCredential;
    use homeroom::fec::{FecConfig, ReassemblyEvent};
    use homeroom::protocol::{
        AuthBindingKind, CursorImageFormat, DisplayMode, InputEvent, PointerButton,
        SignatureAlgorithm,
    };
    use homeroom::rate_control::{FeedbackTracker, RateControlConfig};
    use homeroom::session::{
        ClientAuthAssertion, ClientDatagramEvent, ClientSession, ClientSessionConfig,
        HostDatagramEvent, HostSession, HostSessionConfig, hash_cursor_asset,
    };
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};
    use sha2::{Digest as _, Sha256};
    use time::{Duration as TimeDelta, OffsetDateTime};

    use super::*;

    fn generate_short_lived_self_signed_cert() -> (Vec<u8>, Vec<u8>, [u8; 32]) {
        let now = OffsetDateTime::now_utc();
        let key = KeyPair::generate().expect("generate keypair");
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                .expect("cert params");
        params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // W3C WebTransport `serverCertificateHashes` requires validity <= 14 days.
        params.not_before = now - TimeDelta::hours(1);
        params.not_after = now + TimeDelta::days(7);
        let cert = params.self_signed(&key).expect("self-signed cert");
        let leaf_sha256: [u8; 32] = Sha256::digest(cert.der().as_ref()).into();
        (
            cert.pem().into_bytes(),
            key.serialize_pem().into_bytes(),
            leaf_sha256,
        )
    }

    fn sign_es256_assertion(
        sk: &SigningKey,
        rp_id: &str,
        challenge: &[u8; 32],
        sign_count: u32,
    ) -> ClientAuthAssertion {
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp_id}"}}"#,
            URL_SAFE_NO_PAD.encode(challenge)
        );
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut msg = auth_data.clone();
        msg.extend_from_slice(&Sha256::digest(client_data_json.as_bytes()));
        let sig: Signature = sk.sign(&msg);
        ClientAuthAssertion {
            algorithm: SignatureAlgorithm::Es256,
            credential_id: b"ipad-wt-passkey".to_vec(),
            authenticator_data: auth_data,
            client_data_json: client_data_json.into_bytes(),
            signature: sig.to_der().as_bytes().to_vec(),
            pq_signature: None,
        }
    }

    #[test]
    fn real_webtransport_skyzen_host_and_zenwave_client_end_to_end_session() {
        let (cert_pem, key_pem, leaf_sha256) = generate_short_lived_self_signed_cert();
        let sk = SigningKey::from_bytes(&[0x42; 32].into()).expect("valid signing key");
        let sec1 = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let mut creds = vec![StoredCredential {
            credential_id: b"ipad-wt-passkey".to_vec(),
            algorithm: SignatureAlgorithm::Es256,
            public_key_sec1: sec1,
            sign_count: 0,
        }];
        let display = DisplayMode {
            pixel_width: 2752,
            pixel_height: 2064,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        };
        let host_nonce = generate_host_nonce().expect("random host nonce");

        futures_lite::future::block_on(async {
            let server = HostWebTransportServer::start(HostServerConfig::from_pem(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                cert_pem,
                key_pem,
                leaf_sha256,
            ))
            .await
            .expect("start Skyzen HostWebTransportServer");
            let port = server.http3_port();
            let uri = format!("https://localhost:{port}{WEBTRANSPORT_PATH}");

            let (host_transport_res, client_transport_res) = futures_util::future::join(
                server.accept_transport(),
                ClientWebTransport::connect_pinned(&uri, leaf_sha256),
            )
            .await;

            let host_transport = host_transport_res.expect("host accepted WebTransport");
            let client_transport = client_transport_res.expect("client connected WebTransport");
            assert_eq!(
                client_transport.raw_session().protocol(),
                Some(WEBTRANSPORT_SUBPROTOCOL)
            );

            let mut host = HostSession::new(
                host_transport,
                HostSessionConfig {
                    rp_id: "homeroom.lightzen.dev".into(),
                    expected_web_origin: Some("https://homeroom.lightzen.dev".into()),
                    host_nonce,
                    leaf_cert_sha256: leaf_sha256,
                    rate_control: RateControlConfig::default(),
                    fec: FecConfig {
                        max_datagram_payload: 1100,
                        parity_ratio_bps: 2000,
                        min_parity_shards: 2,
                    },
                },
            )
            .expect("host session");
            let mut client = ClientSession::new(
                client_transport,
                ClientSessionConfig {
                    binding_kind: AuthBindingKind::CertBound,
                    supported_algorithms: vec![SignatureAlgorithm::Es256],
                    display,
                    max_reorder_frames: 3,
                    cursor_cache_capacity: 16,
                },
            );

            // 1. Real Passkey CertBound handshake over live HTTP/3 WebTransport Control stream.
            let (h_auth, c_auth) = futures_util::future::join(
                host.accept_handshake(&mut creds),
                client.connect_handshake(|rp_id, challenge, _| async move {
                    Ok(sign_es256_assertion(&sk, &rp_id, &challenge, 1))
                }),
            )
            .await;
            assert_eq!(h_auth.expect("host auth ok"), display);
            assert_eq!(c_auth.expect("client auth ok"), display);
            assert_eq!(creds[0].sign_count, 1);

            // 2. CodecConfig + FEC video frame over real QUIC datagrams.
            let hvcc = vec![1, 2, 3, 4, 5, 6];
            let (pub_res, ctrl_res) = futures_util::future::join(
                host.publish_codec_config(hvcc.clone(), display, None),
                client.transport_mut().recv_control(),
            )
            .await;
            let epoch = pub_res.expect("publish codec config");
            let ControlMessage::CodecConfig {
                codec_epoch,
                hvcc: recv_hvcc,
                ..
            } = ctrl_res.expect("recv codec config")
            else {
                panic!("expected CodecConfig");
            };
            assert_eq!(codec_epoch, epoch);
            assert_eq!(recv_hvcc, hvcc);
            client.set_codec_epoch(codec_epoch);

            let frame_bytes: Vec<u8> = (0usize..12_000)
                .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
                .collect();
            let (fid, _sent) = host
                .send_video_frame(16_667, true, true, &frame_bytes)
                .await
                .expect("send video datagrams");
            assert_eq!(fid, 1);

            let mut tracker = FeedbackTracker::new(std::time::Duration::from_millis(50));
            let mut assembled = None;
            while assembled.is_none() {
                let dgram = client
                    .transport_mut()
                    .recv_datagram()
                    .await
                    .expect("recv video datagram");
                if let ClientDatagramEvent::Video(events) =
                    client.ingest_datagram(&dgram).expect("ingest video")
                {
                    for ev in events {
                        if let Some(fb) = tracker.on_reassembly(&ev, 20_000) {
                            client.send_feedback(&fb).await.expect("send feedback");
                        }
                        if let ReassemblyEvent::Frame(f) = ev {
                            assembled = Some(f);
                        }
                    }
                }
            }
            assert_eq!(assembled.expect("frame reassembled").payload, frame_bytes);

            // Host receives client GCC feedback over real QUIC datagram.
            let fb_dgram = host
                .transport_mut()
                .recv_datagram()
                .await
                .expect("host recv feedback");
            assert!(matches!(
                host.ingest_datagram(&fb_dgram).expect("ingest feedback"),
                HostDatagramEvent::RateUpdate(_)
            ));

            // 3. Cursor bitmap over unidirectional CursorAsset stream + position datagram.
            let png = b"\x89PNG-cursor-test".to_vec();
            let cursor_id = hash_cursor_asset(32, 32, 4.0, 2.0, CursorImageFormat::Png, &png);
            let asset = CursorAssetMessage {
                cursor_id,
                width: 32,
                height: 32,
                hotspot_x: 4.0,
                hotspot_y: 2.0,
                format: CursorImageFormat::Png,
                data: png,
            };
            let (send_cur, recv_cur) = futures_util::future::join(
                host.send_cursor_update(640.0, 360.0, true, &asset),
                client.transport_mut().recv_cursor_asset(),
            )
            .await;
            send_cur.expect("send cursor update");
            let got_asset = recv_cur.expect("recv cursor asset");
            assert_eq!(got_asset.cursor_id, cursor_id);
            client.insert_cursor_asset(got_asset);

            let mut got_cursor_pos = false;
            while !got_cursor_pos {
                let dgram = client
                    .transport_mut()
                    .recv_datagram()
                    .await
                    .expect("recv cursor datagram");
                if let ClientDatagramEvent::Cursor(state) =
                    client.ingest_datagram(&dgram).expect("ingest cursor")
                {
                    assert_eq!(state.cursor_id, cursor_id);
                    assert!((state.x_px - 640.0).abs() < f32::EPSILON);
                    got_cursor_pos = true;
                }
            }

            // 4. Client input datagram -> Host deduplicator over real QUIC datagram.
            client
                .send_input(
                    (12.0, -6.0),
                    Some((652.0, 354.0)),
                    Some(InputEvent::PointerButton {
                        button: PointerButton::Primary,
                        pressed: true,
                    }),
                )
                .await
                .expect("send input datagram");
            let input_dgram = host
                .transport_mut()
                .recv_datagram()
                .await
                .expect("host recv input");
            match host.ingest_datagram(&input_dgram).expect("ingest input") {
                HostDatagramEvent::Input(applied) => {
                    assert_eq!(applied.relative_delta_px, (12.0, -6.0));
                    assert_eq!(applied.absolute_pos, Some((652.0, 354.0)));
                    assert_eq!(applied.new_events.len(), 1);
                }
                other => panic!("expected Input datagram, got {other:?}"),
            }

            client.transport_mut().close(0, "test complete");
            let shutdown = server.shutdown().await;
            assert_eq!(shutdown.severed, 0);
        });
    }
}
