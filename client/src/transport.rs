//! Cross-platform WebTransport client transport powered by `zenwave`.
//!
//! Uses `quinn` on native iPadOS/macOS/Linux/Windows and W3C `WebTransport` on
//! `wasm32-unknown-unknown`, exposing one [`ClientWebTransport`] implementation
//! of [`homeroom::session::SessionTransport`].

use bytes::Bytes;
use homeroom::HostName;
use homeroom::auth::ChallengeBinding;
use homeroom::protocol::{
    ControlMessage, CursorAssetMessage, DEFAULT_MAX_DATAGRAM_PAYLOAD, DEFAULT_WEBTRANSPORT_PORT,
    StreamKind, WEBTRANSPORT_PATH, WEBTRANSPORT_SUBPROTOCOL,
};
use homeroom::session::{SessionError, SessionTransport};
use homeroom::wire_stream::{read_framed, read_stream_kind, write_framed, write_stream_kind};
use thiserror::Error;
use zenwave::webtransport::{
    CongestionControl, RecvStream, SendStream, WebTransportConfig, WebTransportError,
    WebTransportSession, connect_with,
};

/// Errors returned while establishing a [`ClientWebTransport`] connection.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientTransportError {
    /// Building the underlying `zenwave` direct QUIC transport failed.
    #[error("failed to initialize client transport: {0}")]
    TransportBuilder(String),
    /// WebTransport / HTTP/3 connection or handshake failed.
    #[error(transparent)]
    WebTransport(#[from] WebTransportError),
    /// Initial Home Room control stream could not be opened.
    #[error(transparent)]
    Session(#[from] SessionError),
}

/// Builds the canonical Home Room WebTransport URI (`https://<host>:<port>/homeroom/v1`).
#[must_use]
pub fn build_webtransport_uri(host: &HostName, port: u16) -> String {
    format!("https://{}:{port}{WEBTRANSPORT_PATH}", host.as_str())
}

/// Client-side [`SessionTransport`] backed by a live `zenwave` [`WebTransportSession`].
#[derive(Debug)]
pub struct ClientWebTransport {
    session: WebTransportSession,
    ctrl_send: SendStream,
    ctrl_recv: RecvStream,
    cursor_recv: Option<RecvStream>,
    pinned_cert_sha256: Option<[u8; 32]>,
}

impl ClientWebTransport {
    /// Connects to a Home Room host over Tailscale using the OS trust store
    /// (Let's Encrypt certificates provisioned via `tailscale cert`).
    ///
    /// # Errors
    ///
    /// Returns [`ClientTransportError`] if dialing, TLS verification, or opening
    /// the initial [`StreamKind::Control`] stream fails.
    pub async fn connect_host(host: &HostName, port: u16) -> Result<Self, ClientTransportError> {
        let uri = build_webtransport_uri(host, port);
        Self::connect_uri(&uri, None).await
    }

    /// Connects to a Home Room host on [`DEFAULT_WEBTRANSPORT_PORT`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientTransportError`] on connection failure.
    pub async fn connect_default_port(host: &HostName) -> Result<Self, ClientTransportError> {
        Self::connect_host(host, DEFAULT_WEBTRANSPORT_PORT).await
    }

    /// Connects to `uri` trusting a specific short-lived leaf TLS certificate
    /// SHA-256 digest via W3C `serverCertificateHashes` (used for self-signed
    /// loopback tests and ephemeral sessions).
    ///
    /// # Errors
    ///
    /// Returns [`ClientTransportError`] on connection, hash verification, or
    /// control-stream setup failure.
    pub async fn connect_pinned(
        uri: &str,
        leaf_cert_sha256: [u8; 32],
    ) -> Result<Self, ClientTransportError> {
        Self::connect_uri(uri, Some(leaf_cert_sha256)).await
    }

    async fn connect_uri(
        uri: &str,
        pinned_cert_sha256: Option<[u8; 32]>,
    ) -> Result<Self, ClientTransportError> {
        let mut wt_cfg = WebTransportConfig::default()
            .with_congestion_control(CongestionControl::LowLatency)
            .with_protocol(WEBTRANSPORT_SUBPROTOCOL);
        if let Some(hash) = pinned_cert_sha256 {
            wt_cfg = wt_cfg.with_server_certificate_hash(hash);
        }

        #[cfg(not(target_arch = "wasm32"))]
        let transport = zenwave::Transport::builder()
            .proxy(zenwave::Proxy::none())
            .build()
            .map_err(|err| ClientTransportError::TransportBuilder(err.to_string()))?;
        #[cfg(target_arch = "wasm32")]
        let transport = zenwave::Transport::system();

        let session = connect_with(uri, &transport, wt_cfg).await?;
        let (mut ctrl_send, ctrl_recv) = session.open_bi().await?;
        write_stream_kind(&mut ctrl_send, StreamKind::Control).await?;

        Ok(Self {
            session,
            ctrl_send,
            ctrl_recv,
            cursor_recv: None,
            pinned_cert_sha256,
        })
    }

    /// Underlying `zenwave` [`WebTransportSession`] handle (clonable for
    /// concurrent datagram/bulk-stream tasks).
    #[must_use]
    pub const fn raw_session(&self) -> &WebTransportSession {
        &self.session
    }

    /// Splits out mutable references to the bidirectional control stream halves
    /// so concurrent send and receive tasks can run without lock contention.
    pub fn split_control(&mut self) -> (&mut SendStream, &mut RecvStream) {
        (&mut self.ctrl_send, &mut self.ctrl_recv)
    }

    /// Gracefully closes the underlying WebTransport session.
    pub fn close(&self, code: u32, reason: &str) {
        self.session.close(code, reason.to_owned());
    }
}

impl SessionTransport for ClientWebTransport {
    fn challenge_binding(&self) -> ChallengeBinding {
        ChallengeBinding::CertBound(self.pinned_cert_sha256.unwrap_or([0u8; 32]))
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
        read_framed(&mut self.ctrl_recv).await
    }

    async fn send_cursor_asset(&mut self, _asset: &CursorAssetMessage) -> Result<(), SessionError> {
        Err(SessionError::Transport(
            "client does not send cursor asset streams".into(),
        ))
    }

    async fn recv_cursor_asset(&mut self) -> Result<CursorAssetMessage, SessionError> {
        if self.cursor_recv.is_none() {
            loop {
                let mut stream = self
                    .session
                    .accept_uni()
                    .await
                    .map_err(|err| SessionError::Transport(err.to_string()))?;
                let kind = read_stream_kind(&mut stream).await?;
                if kind == StreamKind::CursorAsset {
                    self.cursor_recv = Some(stream);
                    break;
                }
                tracing::debug!(
                    ?kind,
                    "ignoring non-cursor unidirectional stream in cursor reader"
                );
            }
        }
        let stream = self
            .cursor_recv
            .as_mut()
            .expect("cursor stream initialized");
        read_framed(stream).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_canonical_webtransport_uri() {
        let host: HostName = "mac-studio.tail1234.ts.net".parse().unwrap();
        assert_eq!(
            build_webtransport_uri(&host, DEFAULT_WEBTRANSPORT_PORT),
            "https://mac-studio.tail1234.ts.net:4433/homeroom/v1"
        );
    }
}
