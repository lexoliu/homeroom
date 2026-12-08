//! Transport-agnostic Home Room session state machines for host and client.
//!
//! Any WebTransport implementation (`skyzen` server, `zenwave` client, browser
//! `web_sys::WebTransport`, or in-memory test harness) plugs in by implementing
//! [`SessionTransport`]. All framing, Passkey handshake binding, Reed-Solomon
//! FEC, GCC rate control, cursor asset deduplication, and redundant input
//! delivery live here once.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;

use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::auth::{
    AuthError, ChallengeBinding, PasskeyAssertionInput, StoredCredential, compute_auth_challenge,
    verify_passkey_assertion,
};
use crate::fec::{
    EncodedFrameShards, FecConfig, FecEncoder, FecError, FrameReassembler, ReassemblyEvent,
};
use crate::protocol::{
    AppliedInput, AuthBindingKind, ControlMessage, CursorAssetMessage, CursorImageFormat,
    CursorStateDatagram, DatagramKind, DisplayMode, FeedbackDatagram, HdrMetadata, InputDatagram,
    InputDeduplicator, InputEvent, InputSenderState, PROTOCOL_VERSION, ProtocolError,
    SignatureAlgorithm, VideoShardFlags, seq_is_newer,
};
use crate::rate_control::{DelayGradientController, RateControlConfig, RateDecision};

/// Default maximum number of distinct cursor bitmaps cached on a client.
pub const DEFAULT_CURSOR_CACHE_CAPACITY: usize = 64;

/// Errors surfaced by [`HostSession`] or [`ClientSession`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SessionError {
    /// Underlying transport send or receive failed.
    #[error("transport error: {0}")]
    Transport(String),
    /// Wire framing error.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// FEC sharding or reconstruction error.
    #[error(transparent)]
    Fec(#[from] FecError),
    /// Authentication verification failure.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// Peer violated the expected handshake message order or protocol version.
    #[error("handshake protocol violation: {0}")]
    Handshake(String),
    /// Peer rejected authentication.
    #[error("authentication rejected: {0}")]
    AuthRejected(String),
}

/// Abstract WebTransport session surface implemented by `skyzen` (host),
/// `zenwave` (native client), or browser `WebTransport` (WASM client).
pub trait SessionTransport {
    /// Returns the TLS channel-binding material for this session.
    fn challenge_binding(&self) -> ChallengeBinding;

    /// Returns the maximum payload size in bytes accepted for a single datagram.
    fn max_datagram_payload(&self) -> usize;

    /// Sends one unreliable datagram.
    fn send_datagram(&mut self, bytes: &[u8]) -> impl Future<Output = Result<(), SessionError>>;

    /// Receives the next unreliable datagram.
    fn recv_datagram(&mut self) -> impl Future<Output = Result<Vec<u8>, SessionError>>;

    /// Sends one message on the reliable bidirectional control stream.
    fn send_control(
        &mut self,
        msg: &ControlMessage,
    ) -> impl Future<Output = Result<(), SessionError>>;

    /// Receives the next message from the reliable bidirectional control stream.
    fn recv_control(&mut self) -> impl Future<Output = Result<ControlMessage, SessionError>>;

    /// Sends one cursor bitmap asset on the reliable cursor-asset stream.
    fn send_cursor_asset(
        &mut self,
        asset: &CursorAssetMessage,
    ) -> impl Future<Output = Result<(), SessionError>>;

    /// Receives the next cursor bitmap asset from the cursor-asset stream.
    fn recv_cursor_asset(
        &mut self,
    ) -> impl Future<Output = Result<CursorAssetMessage, SessionError>>;
}

/// Computes a deterministic non-zero 64-bit content hash for a cursor bitmap and hotspot.
#[must_use]
pub fn hash_cursor_asset(
    width: u16,
    height: u16,
    hotspot_x: f32,
    hotspot_y: f32,
    format: CursorImageFormat,
    data: &[u8],
) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(width.to_le_bytes());
    hasher.update(height.to_le_bytes());
    hasher.update(hotspot_x.to_le_bytes());
    hasher.update(hotspot_y.to_le_bytes());
    hasher.update([match format {
        CursorImageFormat::Rgba8 => 1,
        CursorImageFormat::Png => 2,
    }]);
    hasher.update(data);
    let digest = hasher.finalize();
    let id = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    if id == 0 { 1 } else { id }
}

/// Bounded LRU cache of decoded/received cursor bitmaps on the client.
#[derive(Debug)]
pub struct CursorCache {
    capacity: usize,
    entries: HashMap<u64, CursorAssetMessage>,
    order: VecDeque<u64>,
}

impl CursorCache {
    /// Creates a cache holding up to `capacity` unique cursor bitmaps.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: HashMap::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
        }
    }

    /// Inserts or refreshes a cursor bitmap asset.
    pub fn insert(&mut self, asset: CursorAssetMessage) {
        let id = asset.cursor_id;
        if self.entries.contains_key(&id) {
            self.order.retain(|&existing| existing != id);
        } else if self.entries.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.order.push_back(id);
        self.entries.insert(id, asset);
    }

    /// Looks up a cached cursor asset by id.
    #[must_use]
    pub fn get(&self, cursor_id: u64) -> Option<&CursorAssetMessage> {
        self.entries.get(&cursor_id)
    }

    /// Number of currently cached cursor bitmaps.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Configuration for one accepted [`HostSession`].
#[derive(Debug, Clone)]
pub struct HostSessionConfig {
    /// WebAuthn Relying Party ID (e.g. `homeroom.lightzen.dev`).
    pub rp_id: String,
    /// Expected WebAuthn Origin when verifying browser WebTransport clients.
    pub expected_web_origin: Option<String>,
    /// Fresh 32-byte random nonce generated for this connection.
    pub host_nonce: [u8; 32],
    /// SHA-256 digest of the host's active leaf TLS certificate.
    pub leaf_cert_sha256: [u8; 32],
    /// Initial rate-control bounds.
    pub rate_control: RateControlConfig,
    /// Baseline FEC settings.
    pub fec: FecConfig,
}

/// Events produced when [`HostSession::ingest_datagram`] handles client traffic.
#[derive(Debug, Clone, PartialEq)]
pub enum HostDatagramEvent {
    /// Deduplicated pointer/keyboard/Pencil input ready to inject on macOS.
    Input(AppliedInput),
    /// Updated GCC bitrate/FEC/recovery decision from client feedback.
    RateUpdate(RateDecision),
    /// Stale or ignored datagram.
    Ignored,
}

/// Host-side Home Room session managing auth, FEC encoding, rate control,
/// cursor deduplication, and input deduplication.
#[derive(Debug)]
pub struct HostSession<T> {
    transport: T,
    config: HostSessionConfig,
    fec_encoder: FecEncoder,
    shard_slab: EncodedFrameShards,
    rate_ctrl: DelayGradientController,
    input_dedup: InputDeduplicator,
    sent_cursor_ids: HashSet<u64>,
    cursor_seq: u32,
    codec_epoch: u16,
    next_frame_id: u32,
}

impl<T: SessionTransport> HostSession<T> {
    /// Creates a new unauthenticated host session around `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Fec`] if the transport's datagram size is unusable.
    pub fn new(transport: T, mut config: HostSessionConfig) -> Result<Self, SessionError> {
        let mtu = transport
            .max_datagram_payload()
            .min(config.fec.max_datagram_payload);
        config.fec.max_datagram_payload = mtu;
        let fec_encoder = FecEncoder::new(config.fec)?;
        let rate_ctrl = DelayGradientController::new(config.rate_control);
        Ok(Self {
            transport,
            config,
            fec_encoder,
            shard_slab: EncodedFrameShards::default(),
            rate_ctrl,
            input_dedup: InputDeduplicator::new(),
            sent_cursor_ids: HashSet::new(),
            cursor_seq: 0,
            codec_epoch: 0,
            next_frame_id: 0,
        })
    }

    /// Runs the `ClientHello` → `ServerHello` → `AuthAssertion` → `AuthResult` handshake.
    ///
    /// Returns the negotiated [`DisplayMode`] on success and updates the matching
    /// [`StoredCredential::sign_count`] in place.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the handshake fails or authentication is rejected.
    pub async fn accept_handshake(
        &mut self,
        credentials: &mut [StoredCredential],
    ) -> Result<DisplayMode, SessionError> {
        let hello = self.transport.recv_control().await?;
        let ControlMessage::ClientHello {
            protocol_version,
            binding_kind,
            display,
            max_datagram_payload,
            ..
        } = hello
        else {
            return Err(SessionError::Handshake("expected ClientHello".into()));
        };
        if protocol_version != PROTOCOL_VERSION {
            let reason = format!(
                "unsupported protocol version {protocol_version} (host supports {PROTOCOL_VERSION})"
            );
            let _ = self
                .transport
                .send_control(&ControlMessage::AuthResult {
                    accepted: false,
                    reason: Some(reason.clone()),
                    active_display: None,
                })
                .await;
            return Err(SessionError::Handshake(reason));
        }

        // Negotiate safe MTU ceiling across host transport and client preference.
        let negotiated_mtu = self
            .fec_encoder
            .config()
            .max_datagram_payload
            .min(usize::from(max_datagram_payload));
        let mut fec_cfg = self.fec_encoder.config();
        fec_cfg.max_datagram_payload = negotiated_mtu;
        self.fec_encoder.set_config(fec_cfg)?;

        let allowed_credential_ids = credentials
            .iter()
            .map(|c| c.credential_id.clone())
            .collect();
        self.transport
            .send_control(&ControlMessage::ServerHello {
                protocol_version: PROTOCOL_VERSION,
                binding_kind,
                rp_id: self.config.rp_id.clone(),
                host_nonce: self.config.host_nonce,
                leaf_cert_sha256: self.config.leaf_cert_sha256,
                allowed_credential_ids,
            })
            .await?;

        let assertion_msg = self.transport.recv_control().await?;
        let ControlMessage::AuthAssertion {
            algorithm,
            credential_id,
            authenticator_data,
            client_data_json,
            signature,
            ..
        } = assertion_msg
        else {
            return Err(SessionError::Handshake("expected AuthAssertion".into()));
        };

        let binding = match binding_kind {
            AuthBindingKind::TlsExporter => self.transport.challenge_binding(),
            AuthBindingKind::CertBound => ChallengeBinding::CertBound(self.config.leaf_cert_sha256),
        };
        let expected_challenge = compute_auth_challenge(&binding, &self.config.host_nonce);
        let expected_origin = match binding_kind {
            AuthBindingKind::CertBound => self.config.expected_web_origin.as_deref(),
            AuthBindingKind::TlsExporter => None,
        };

        let Some(stored) = credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
        else {
            let reason = "unknown credential ID".to_owned();
            let _ = self
                .transport
                .send_control(&ControlMessage::AuthResult {
                    accepted: false,
                    reason: Some(reason.clone()),
                    active_display: None,
                })
                .await;
            return Err(SessionError::AuthRejected(reason));
        };

        let input = PasskeyAssertionInput {
            algorithm,
            authenticator_data: &authenticator_data,
            client_data_json: &client_data_json,
            signature_der: &signature,
        };
        match verify_passkey_assertion(
            stored,
            &self.config.rp_id,
            expected_origin,
            &expected_challenge,
            &input,
        ) {
            Ok(new_sign_count) => {
                stored.sign_count = new_sign_count;
                self.transport
                    .send_control(&ControlMessage::AuthResult {
                        accepted: true,
                        reason: None,
                        active_display: Some(display),
                    })
                    .await?;
                Ok(display)
            }
            Err(err) => {
                let reason = err.to_string();
                let _ = self
                    .transport
                    .send_control(&ControlMessage::AuthResult {
                        accepted: false,
                        reason: Some(reason),
                        active_display: None,
                    })
                    .await;
                Err(SessionError::Auth(err))
            }
        }
    }

    /// Publishes a new out-of-band `hvcC` + optional HDR metadata epoch on the control stream.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Transport`] on stream write failure.
    pub async fn publish_codec_config(
        &mut self,
        hvcc: Vec<u8>,
        display: DisplayMode,
        hdr_metadata: Option<HdrMetadata>,
    ) -> Result<u16, SessionError> {
        self.codec_epoch = self.codec_epoch.wrapping_add(1).max(1);
        self.transport
            .send_control(&ControlMessage::CodecConfig {
                codec_epoch: self.codec_epoch,
                hvcc,
                display,
                hdr_metadata,
            })
            .await?;
        Ok(self.codec_epoch)
    }

    /// Shards one encoded HEVC frame with adaptive Reed-Solomon FEC and transmits
    /// all resulting datagrams over the transport.
    ///
    /// Returns `(frame_id, datagrams_sent)`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if FEC encoding or datagram transmission fails.
    pub async fn send_video_frame(
        &mut self,
        pts_us: u32,
        is_keyframe: bool,
        is_ltr_ref: bool,
        encoded_bytes: &[u8],
    ) -> Result<(u32, usize), SessionError> {
        self.send_video_frame_paced(pts_us, is_keyframe, is_ltr_ref, encoded_bytes, |_| async {})
            .await
    }

    /// Shards one encoded HEVC frame with adaptive Reed-Solomon FEC and
    /// transmits datagrams in micro-paced bursts using [`crate::rate_control::MicroPacer`]
    /// so large keyframes do not overflow Wi-Fi / UDP send buffers.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if FEC encoding or datagram transmission fails.
    pub async fn send_video_frame_paced<F, Fut>(
        &mut self,
        pts_us: u32,
        is_keyframe: bool,
        is_ltr_ref: bool,
        encoded_bytes: &[u8],
        mut sleep: F,
    ) -> Result<(u32, usize), SessionError>
    where
        F: FnMut(core::time::Duration) -> Fut,
        Fut: core::future::Future<Output = ()>,
    {
        self.next_frame_id = self.next_frame_id.wrapping_add(1).max(1);
        let frame_id = self.next_frame_id;
        let mut flags = VideoShardFlags::empty();
        if is_keyframe {
            flags = flags.union(VideoShardFlags::KEYFRAME);
        }
        if is_ltr_ref {
            flags = flags.union(VideoShardFlags::LTR_REF);
        }
        self.fec_encoder.encode_frame_into(
            self.codec_epoch,
            frame_id,
            pts_us,
            flags,
            encoded_bytes,
            &mut self.shard_slab,
        )?;
        let count = self.shard_slab.len();
        let pacer = crate::rate_control::MicroPacer::default();
        let frame_interval = core::time::Duration::from_nanos(
            1_000_000_000 / u64::from(self.config.rate_control.frame_rate_hz.max(1)),
        );
        let (burst, gap) = pacer.schedule(count, frame_interval);
        let burst = burst.max(1);

        for idx in 0..count {
            if let Some(dgram) = self.shard_slab.get(idx) {
                self.transport.send_datagram(dgram).await?;
            }
            if !gap.is_zero() && (idx + 1) % burst == 0 && idx + 1 < count {
                sleep(gap).await;
            }
        }
        Ok((frame_id, count))
    }

    /// Sends a local cursor update, transmitting the cursor bitmap on the asset
    /// stream only if `asset.cursor_id` has not yet been sent in this session.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on transport write failure.
    pub async fn send_cursor_update(
        &mut self,
        x_px: f32,
        y_px: f32,
        visible: bool,
        asset: &CursorAssetMessage,
    ) -> Result<(), SessionError> {
        if self.sent_cursor_ids.insert(asset.cursor_id) {
            self.transport.send_cursor_asset(asset).await?;
        }
        self.cursor_seq = self.cursor_seq.wrapping_add(1);
        let state = CursorStateDatagram {
            seq: self.cursor_seq,
            cursor_id: asset.cursor_id,
            x_px,
            y_px,
            visible,
        };
        self.transport.send_datagram(&state.to_bytes()).await
    }

    /// Processes one client-to-host datagram (input or feedback).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on malformed wire payloads.
    pub fn ingest_datagram(&mut self, bytes: &[u8]) -> Result<HostDatagramEvent, SessionError> {
        let &tag = bytes.first().ok_or(ProtocolError::Truncated {
            expected: 1,
            actual: 0,
        })?;
        match DatagramKind::try_from(tag)? {
            DatagramKind::Input => {
                let pkt = InputDatagram::decode(bytes)?;
                Ok(self
                    .input_dedup
                    .ingest(&pkt)
                    .map_or(HostDatagramEvent::Ignored, HostDatagramEvent::Input))
            }
            DatagramKind::Feedback => {
                let fb = FeedbackDatagram::decode(bytes)?;
                let decision = self.rate_ctrl.on_feedback(&fb);
                let mut cfg = self.fec_encoder.config();
                if cfg.parity_ratio_bps != decision.fec_ratio_bps {
                    cfg.parity_ratio_bps = decision.fec_ratio_bps;
                    self.fec_encoder.set_config(cfg)?;
                }
                Ok(HostDatagramEvent::RateUpdate(decision))
            }
            DatagramKind::VideoShard | DatagramKind::CursorState => Ok(HostDatagramEvent::Ignored),
        }
    }

    /// Returns the current target video bitrate computed by GCC rate control.
    #[must_use]
    pub const fn target_bitrate_bps(&self) -> u64 {
        self.rate_ctrl.target_bitrate_bps()
    }

    /// Accesses the underlying transport.
    #[must_use]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Unwraps and returns the underlying transport after handshake completion.
    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }
}

/// Passkey assertion returned by the platform authenticator during client handshake.
#[derive(Debug, Clone)]
pub struct ClientAuthAssertion {
    /// Signature algorithm used.
    pub algorithm: SignatureAlgorithm,
    /// Credential identifier.
    pub credential_id: Vec<u8>,
    /// Raw `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// Raw `clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// Primary signature bytes.
    pub signature: Vec<u8>,
    /// Optional post-quantum signature bytes.
    pub pq_signature: Option<Vec<u8>>,
}

/// Configuration for a [`ClientSession`].
#[derive(Debug, Clone)]
pub struct ClientSessionConfig {
    /// Preferred channel-binding mode (`TlsExporter` on native, `CertBound` on browser).
    pub binding_kind: AuthBindingKind,
    /// Supported client signature algorithms.
    pub supported_algorithms: Vec<SignatureAlgorithm>,
    /// Requested virtual display geometry and HDR capability.
    pub display: DisplayMode,
    /// Maximum incomplete older frames kept before reporting unrecoverable loss.
    pub max_reorder_frames: u32,
    /// Cursor bitmap cache capacity.
    pub cursor_cache_capacity: usize,
}

/// Events produced when [`ClientSession::ingest_datagram`] processes a host datagram.
#[derive(Debug, Clone, PartialEq)]
pub enum ClientDatagramEvent {
    /// Completed video frames and/or unrecoverable-frame alerts.
    Video(Vec<ReassemblyEvent>),
    /// Updated local cursor position/visibility to draw on the Metal/WebGPU overlay.
    Cursor(CursorStateDatagram),
    /// Stale out-of-order or unrecognized datagram.
    Ignored,
}

/// Client-side Home Room session managing auth, zero-wait FEC reassembly,
/// feedback generation, cursor caching, and redundant input sending.
#[derive(Debug)]
pub struct ClientSession<T> {
    transport: T,
    config: ClientSessionConfig,
    reassembler: FrameReassembler,
    cursor_cache: CursorCache,
    last_cursor_seq: Option<u32>,
    input_sender: InputSenderState,
}

impl<T: SessionTransport> ClientSession<T> {
    /// Creates a new client session around `transport`.
    #[must_use]
    pub fn new(transport: T, config: ClientSessionConfig) -> Self {
        let reassembler = FrameReassembler::new(config.max_reorder_frames);
        let cursor_cache = CursorCache::new(config.cursor_cache_capacity);
        Self {
            transport,
            config,
            reassembler,
            cursor_cache,
            last_cursor_seq: None,
            input_sender: InputSenderState::new(),
        }
    }

    /// Runs the client half of the Passkey authentication handshake.
    ///
    /// `sign_challenge` receives `(rp_id, expected_challenge, allowed_credential_ids)`
    /// and asynchronously invokes the platform Passkey provider
    /// (`ASAuthorization` on Apple or `navigator.credentials.get` in browsers).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on transport, protocol, or authentication failure.
    pub async fn connect_handshake<F, Fut>(
        &mut self,
        sign_challenge: F,
    ) -> Result<DisplayMode, SessionError>
    where
        F: FnOnce(String, [u8; 32], Vec<Vec<u8>>) -> Fut,
        Fut: Future<Output = Result<ClientAuthAssertion, SessionError>>,
    {
        let max_dgram = u16::try_from(self.transport.max_datagram_payload()).unwrap_or(u16::MAX);
        self.transport
            .send_control(&ControlMessage::ClientHello {
                protocol_version: PROTOCOL_VERSION,
                binding_kind: self.config.binding_kind,
                supported_algorithms: self.config.supported_algorithms.clone(),
                display: self.config.display,
                max_datagram_payload: max_dgram,
            })
            .await?;

        let server_hello = self.transport.recv_control().await?;
        let ControlMessage::ServerHello {
            binding_kind,
            rp_id,
            host_nonce,
            leaf_cert_sha256,
            allowed_credential_ids,
            ..
        } = server_hello
        else {
            return Err(SessionError::Handshake("expected ServerHello".into()));
        };

        let binding = match binding_kind {
            AuthBindingKind::TlsExporter => self.transport.challenge_binding(),
            AuthBindingKind::CertBound => ChallengeBinding::CertBound(leaf_cert_sha256),
        };
        let challenge = compute_auth_challenge(&binding, &host_nonce);
        let assertion = sign_challenge(rp_id, challenge, allowed_credential_ids).await?;

        self.transport
            .send_control(&ControlMessage::AuthAssertion {
                algorithm: assertion.algorithm,
                credential_id: assertion.credential_id,
                authenticator_data: assertion.authenticator_data,
                client_data_json: assertion.client_data_json,
                signature: assertion.signature,
                pq_signature: assertion.pq_signature,
            })
            .await?;

        let result = self.transport.recv_control().await?;
        match result {
            ControlMessage::AuthResult {
                accepted: true,
                active_display: Some(mode),
                ..
            } => Ok(mode),
            ControlMessage::AuthResult {
                accepted: false,
                reason,
                ..
            } => Err(SessionError::AuthRejected(
                reason.unwrap_or_else(|| "rejected by host".into()),
            )),
            _ => Err(SessionError::Handshake("expected AuthResult".into())),
        }
    }

    /// Updates the active codec epoch when [`ControlMessage::CodecConfig`] arrives.
    pub fn set_codec_epoch(&mut self, epoch: u16) {
        self.reassembler.set_epoch(epoch);
    }

    /// Stores a cursor bitmap asset received from [`StreamKind::CursorAsset`](crate::protocol::StreamKind::CursorAsset).
    pub fn insert_cursor_asset(&mut self, asset: CursorAssetMessage) {
        self.cursor_cache.insert(asset);
    }

    /// Looks up a cached cursor bitmap by id.
    #[must_use]
    pub fn cursor_asset(&self, cursor_id: u64) -> Option<&CursorAssetMessage> {
        self.cursor_cache.get(cursor_id)
    }

    /// Processes one host-to-client datagram (video shard or cursor position).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on malformed payloads.
    pub fn ingest_datagram(&mut self, bytes: &[u8]) -> Result<ClientDatagramEvent, SessionError> {
        let &tag = bytes.first().ok_or(ProtocolError::Truncated {
            expected: 1,
            actual: 0,
        })?;
        match DatagramKind::try_from(tag)? {
            DatagramKind::VideoShard => {
                let events = self.reassembler.ingest(bytes)?;
                Ok(ClientDatagramEvent::Video(events))
            }
            DatagramKind::CursorState => {
                let state = CursorStateDatagram::decode(bytes)?;
                if let Some(prev) = self.last_cursor_seq
                    && !seq_is_newer(state.seq, prev)
                {
                    return Ok(ClientDatagramEvent::Ignored);
                }
                self.last_cursor_seq = Some(state.seq);
                Ok(ClientDatagramEvent::Cursor(state))
            }
            DatagramKind::Input | DatagramKind::Feedback => Ok(ClientDatagramEvent::Ignored),
        }
    }

    /// Accumulates relative pointer motion and sends an [`InputDatagram`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on encoding or transport failure.
    pub async fn send_input(
        &mut self,
        relative_delta_px: (f32, f32),
        absolute_pos: Option<(f32, f32)>,
        event: Option<InputEvent>,
    ) -> Result<(), SessionError> {
        if relative_delta_px != (0.0, 0.0) {
            self.input_sender
                .add_relative_motion(relative_delta_px.0, relative_delta_px.1);
        }
        if let Some(ev) = event {
            self.input_sender.push_event(ev);
        }
        let pkt = self.input_sender.build_datagram(absolute_pos);
        let bytes = pkt.to_bytes()?;
        self.transport.send_datagram(&bytes).await
    }

    /// Sends one arrival-delay / loss [`FeedbackDatagram`] to the host.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on transport write failure.
    pub async fn send_feedback(&mut self, fb: &FeedbackDatagram) -> Result<(), SessionError> {
        self.transport.send_datagram(&fb.to_bytes()).await
    }

    /// Accesses the underlying transport.
    #[must_use]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Unwraps and returns the underlying transport after handshake completion.
    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }
}

#[cfg(test)]
mod tests {
    use async_channel::{Receiver, Sender, unbounded};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    use super::*;
    use crate::protocol::PointerButton;

    struct InMemoryTransport {
        binding: ChallengeBinding,
        max_dgram: usize,
        tx_dgram: Sender<Vec<u8>>,
        rx_dgram: Receiver<Vec<u8>>,
        tx_ctrl: Sender<ControlMessage>,
        rx_ctrl: Receiver<ControlMessage>,
        tx_cursor: Sender<CursorAssetMessage>,
        rx_cursor: Receiver<CursorAssetMessage>,
    }

    fn memory_transport_pair(
        host_binding: ChallengeBinding,
        client_binding: ChallengeBinding,
    ) -> (InMemoryTransport, InMemoryTransport) {
        let (h2c_d_tx, h2c_d_rx) = unbounded();
        let (c2h_d_tx, c2h_d_rx) = unbounded();
        let (h2c_c_tx, h2c_c_rx) = unbounded();
        let (c2h_c_tx, c2h_c_rx) = unbounded();
        let (h2c_cur_tx, h2c_cur_rx) = unbounded();
        let (c2h_cur_tx, c2h_cur_rx) = unbounded();
        (
            InMemoryTransport {
                binding: host_binding,
                max_dgram: 1200,
                tx_dgram: h2c_d_tx,
                rx_dgram: c2h_d_rx,
                tx_ctrl: h2c_c_tx,
                rx_ctrl: c2h_c_rx,
                tx_cursor: h2c_cur_tx,
                rx_cursor: c2h_cur_rx,
            },
            InMemoryTransport {
                binding: client_binding,
                max_dgram: 1200,
                tx_dgram: c2h_d_tx,
                rx_dgram: h2c_d_rx,
                tx_ctrl: c2h_c_tx,
                rx_ctrl: h2c_c_rx,
                tx_cursor: c2h_cur_tx,
                rx_cursor: h2c_cur_rx,
            },
        )
    }

    impl SessionTransport for InMemoryTransport {
        fn challenge_binding(&self) -> ChallengeBinding {
            self.binding
        }

        fn max_datagram_payload(&self) -> usize {
            self.max_dgram
        }

        async fn send_datagram(&mut self, bytes: &[u8]) -> Result<(), SessionError> {
            self.tx_dgram
                .send(bytes.to_vec())
                .await
                .map_err(|e| SessionError::Transport(e.to_string()))
        }

        async fn recv_datagram(&mut self) -> Result<Vec<u8>, SessionError> {
            self.rx_dgram
                .recv()
                .await
                .map_err(|e| SessionError::Transport(e.to_string()))
        }

        async fn send_control(&mut self, msg: &ControlMessage) -> Result<(), SessionError> {
            self.tx_ctrl
                .send(msg.clone())
                .await
                .map_err(|e| SessionError::Transport(e.to_string()))
        }

        async fn recv_control(&mut self) -> Result<ControlMessage, SessionError> {
            self.rx_ctrl
                .recv()
                .await
                .map_err(|e| SessionError::Transport(e.to_string()))
        }

        async fn send_cursor_asset(
            &mut self,
            asset: &CursorAssetMessage,
        ) -> Result<(), SessionError> {
            self.tx_cursor
                .send(asset.clone())
                .await
                .map_err(|e| SessionError::Transport(e.to_string()))
        }

        async fn recv_cursor_asset(&mut self) -> Result<CursorAssetMessage, SessionError> {
            self.rx_cursor
                .recv()
                .await
                .map_err(|e| SessionError::Transport(e.to_string()))
        }
    }

    fn make_credential(sk: &SigningKey) -> StoredCredential {
        let sec1 = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        StoredCredential {
            credential_id: b"ipad-passkey-1".to_vec(),
            algorithm: SignatureAlgorithm::Es256,
            public_key_sec1: sec1,
            sign_count: 0,
        }
    }

    fn sign_assertion(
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
            credential_id: b"ipad-passkey-1".to_vec(),
            authenticator_data: auth_data,
            client_data_json: client_data_json.into_bytes(),
            signature: sig.to_der().as_bytes().to_vec(),
            pq_signature: None,
        }
    }

    #[test]
    fn end_to_end_session_auth_lossy_video_cursor_and_input() {
        futures_lite::future::block_on(async {
            let sk = SigningKey::from_bytes(&[0x33; 32].into()).unwrap();
            let mut creds = vec![make_credential(&sk)];
            let exporter = ChallengeBinding::TlsExporter([0x77; 32]);
            let (host_t, client_t) = memory_transport_pair(exporter, exporter);

            let display = DisplayMode {
                pixel_width: 2752,
                pixel_height: 2064,
                scale_factor: 2.0,
                refresh_hz: 120,
                hdr_pq: true,
            };
            let mut host = HostSession::new(
                host_t,
                HostSessionConfig {
                    rp_id: "homeroom.lightzen.dev".into(),
                    expected_web_origin: Some("https://homeroom.lightzen.dev".into()),
                    host_nonce: [0x12; 32],
                    leaf_cert_sha256: [0xab; 32],
                    rate_control: RateControlConfig::default(),
                    fec: FecConfig {
                        max_datagram_payload: 1200,
                        parity_ratio_bps: 2000,
                        min_parity_shards: 2,
                    },
                },
            )
            .unwrap();
            let mut client = ClientSession::new(
                client_t,
                ClientSessionConfig {
                    binding_kind: AuthBindingKind::TlsExporter,
                    supported_algorithms: vec![SignatureAlgorithm::Es256],
                    display,
                    max_reorder_frames: 3,
                    cursor_cache_capacity: 16,
                },
            );

            // 1. Concurrent Passkey handshake over paired transport.
            let (h_res, c_res) = futures_lite::future::zip(
                host.accept_handshake(&mut creds),
                client.connect_handshake(|rp_id, challenge, _| async move {
                    Ok(sign_assertion(&sk, &rp_id, &challenge, 1))
                }),
            )
            .await;
            assert_eq!(h_res.unwrap(), display);
            assert_eq!(c_res.unwrap(), display);
            assert_eq!(creds[0].sign_count, 1);

            // 2. Codec config + multi-block 4K keyframe with simulated 10% packet drop.
            let epoch = host
                .publish_codec_config(vec![1, 2, 3, 4], display, None)
                .await
                .unwrap();
            let ControlMessage::CodecConfig { codec_epoch, .. } =
                client.transport_mut().recv_control().await.unwrap()
            else {
                panic!("expected CodecConfig");
            };
            assert_eq!(codec_epoch, epoch);
            client.set_codec_epoch(codec_epoch);

            let frame: Vec<u8> = (0usize..180_000)
                .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
                .collect();
            let (fid, sent) = host
                .send_video_frame(16_666, true, true, &frame)
                .await
                .unwrap();
            assert_eq!(fid, 1);

            let mut recovered_frame = None;
            for idx in 0..sent {
                let dgram = client.transport_mut().recv_datagram().await.unwrap();
                // Drop every 10th datagram to force Reed-Solomon recovery.
                if idx % 10 == 0 {
                    continue;
                }
                if let ClientDatagramEvent::Video(evs) = client.ingest_datagram(&dgram).unwrap() {
                    for ev in evs {
                        if let ReassemblyEvent::Frame(f) = ev {
                            recovered_frame = Some(f);
                        }
                    }
                }
            }
            let rf = recovered_frame.expect("FEC must recover 10% drop");
            assert_eq!(rf.payload, frame);
            assert!(rf.recovered_shards > 0);

            // 3. Cursor deduplication: asset sent once across two position updates.
            let rgba = vec![255u8; 16 * 16 * 4];
            let cursor_id = hash_cursor_asset(16, 16, 1.0, 1.0, CursorImageFormat::Rgba8, &rgba);
            let asset = CursorAssetMessage {
                cursor_id,
                width: 16,
                height: 16,
                hotspot_x: 1.0,
                hotspot_y: 1.0,
                format: CursorImageFormat::Rgba8,
                data: rgba,
            };
            host.send_cursor_update(100.0, 200.0, true, &asset)
                .await
                .unwrap();
            host.send_cursor_update(120.0, 210.0, true, &asset)
                .await
                .unwrap();
            let recv_asset = client.transport_mut().recv_cursor_asset().await.unwrap();
            client.insert_cursor_asset(recv_asset);
            assert!(client.cursor_asset(cursor_id).is_some());

            let c1 = client.transport_mut().recv_datagram().await.unwrap();
            let c2 = client.transport_mut().recv_datagram().await.unwrap();
            // Deliver c2 before c1: c1 must be ignored as stale!
            assert!(matches!(
                client.ingest_datagram(&c2).unwrap(),
                ClientDatagramEvent::Cursor(s) if s.x_px == 120.0
            ));
            assert_eq!(
                client.ingest_datagram(&c1).unwrap(),
                ClientDatagramEvent::Ignored
            );

            // 4. Input delivery survives 2 dropped packets with zero drift.
            client
                .send_input(
                    (5.0, -2.0),
                    None,
                    Some(InputEvent::PointerButton {
                        button: PointerButton::Primary,
                        pressed: true,
                    }),
                )
                .await
                .unwrap();
            client
                .send_input(
                    (3.0, 4.0),
                    None,
                    Some(InputEvent::PointerButton {
                        button: PointerButton::Primary,
                        pressed: false,
                    }),
                )
                .await
                .unwrap();
            let _dropped = host.transport_mut().recv_datagram().await.unwrap();
            let arrived = host.transport_mut().recv_datagram().await.unwrap();
            match host.ingest_datagram(&arrived).unwrap() {
                HostDatagramEvent::Input(applied) => {
                    assert_eq!(applied.relative_delta_px, (8.0, 2.0));
                    assert_eq!(applied.new_events.len(), 2);
                    assert_eq!(applied.lost_events, 0);
                }
                other => panic!("expected Input event, got {other:?}"),
            }
        });
    }

    #[test]
    fn relayed_assertion_on_different_tls_exporter_is_rejected() {
        futures_lite::future::block_on(async {
            let sk = SigningKey::from_bytes(&[0x55; 32].into()).unwrap();
            let mut creds = vec![make_credential(&sk)];
            let (host_t, client_t) = memory_transport_pair(
                ChallengeBinding::TlsExporter([0x11; 32]),
                ChallengeBinding::TlsExporter([0x22; 32]),
            );
            let display = DisplayMode {
                pixel_width: 1920,
                pixel_height: 1080,
                scale_factor: 2.0,
                refresh_hz: 60,
                hdr_pq: false,
            };
            let mut host = HostSession::new(
                host_t,
                HostSessionConfig {
                    rp_id: "homeroom.lightzen.dev".into(),
                    expected_web_origin: None,
                    host_nonce: [0x99; 32],
                    leaf_cert_sha256: [0x88; 32],
                    rate_control: RateControlConfig::default(),
                    fec: FecConfig::default(),
                },
            )
            .unwrap();
            let mut client = ClientSession::new(
                client_t,
                ClientSessionConfig {
                    binding_kind: AuthBindingKind::TlsExporter,
                    supported_algorithms: vec![SignatureAlgorithm::Es256],
                    display,
                    max_reorder_frames: 2,
                    cursor_cache_capacity: 8,
                },
            );

            let (h_res, c_res) = futures_lite::future::zip(
                host.accept_handshake(&mut creds),
                client.connect_handshake(|rp_id, challenge, _| async move {
                    Ok(sign_assertion(&sk, &rp_id, &challenge, 1))
                }),
            )
            .await;
            assert!(matches!(h_res, Err(SessionError::Auth(_))));
            assert!(matches!(c_res, Err(SessionError::AuthRejected(_))));
        });
    }
}
