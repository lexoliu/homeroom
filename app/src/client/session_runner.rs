//! Live client-side WebTransport session runner wiring `ClientWebTransport`,
//! Passkey authentication, FEC reassembly, GCC feedback, hardware HEVC Main10
//! decoding, zero-copy `ExternalFrameView` presentation, local cursor caching,
//! and surface input transmission.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::thread;
use std::time::{Duration, Instant};

use async_channel::{Receiver, Sender, bounded};
use bytes::Bytes;
use futures_util::future::FutureExt as _;
use homeroom::HostName;
use homeroom::fec::{FrameReassembler, ReassemblyEvent};
use homeroom::protocol::{
    AuthBindingKind, ControlMessage, CursorAssetMessage, CursorStateDatagram, DatagramKind,
    DisplayMode, InputDatagram, KeyframeReason, SignatureAlgorithm, StreamKind,
};
use homeroom::rate_control::FeedbackTracker;
use homeroom::session::{
    ClientSession, ClientSessionConfig, DEFAULT_CURSOR_CACHE_CAPACITY, SessionError,
};
use homeroom::wire_stream::{read_framed, read_stream_kind, write_framed};
use thiserror::Error;
use waterui::graphics::input::{SurfaceInputEvent, SurfaceInputHandling};
use zenwave::webtransport::WebTransportSession;

use super::cursor::{ClientCursorState, RenderedCursor};
use super::device_key::{DeviceKeyError, LocalDeviceKey};
use super::input::{ClientInputEncoder, ClientSurfaceAction};
use super::transport::{ClientTransportError, ClientWebTransport};
use super::video::{ClientVideoDecoder, ClientVideoOutput, RemoteDesktopSource};

/// Default client arrival-delay feedback interval (50 ms = 20 Hz GCC loop).
const FEEDBACK_INTERVAL: Duration = Duration::from_millis(50);

/// Bounded capacity for outbound input datagrams so slow networks drop stale
/// motion instead of queuing latency.
const OUTBOUND_INPUT_CAPACITY: usize = 64;

/// Bounded capacity for outbound control messages (`DisplayConfigUpdate`, `RequestKeyframe`, `Pong`).
const OUTBOUND_CONTROL_CAPACITY: usize = 32;

/// Bounded capacity for host cursor bitmap updates.
const CURSOR_ASSET_CAPACITY: usize = 16;

/// Bounded capacity for reassembled video frames handed to the hardware decode
/// thread so momentary GPU stalls drop stale frames instead of growing latency.
const DECODE_QUEUE_CAPACITY: usize = 8;

/// Maximum frames buffered on the decode thread while waiting for an incoming
/// `CodecConfig` on the reliable control stream.
const PRE_CONFIG_FRAME_BUFFER: usize = 4;

/// Minimum interval between client-initiated recovery keyframe requests.
const KEYFRAME_REQUEST_COOLDOWN: Duration = Duration::from_millis(250);

/// Settle delay before sending `DisplayConfigUpdate` to the host so window
/// mounting and live edge-dragging never spam virtual display teardowns.
const RESIZE_DEBOUNCE_DELAY: Duration = Duration::from_millis(300);

/// Commands delivered from the async network loop to the dedicated single-owner
/// hardware video decode & Metal presentation thread.
enum VideoDecodeCommand {
    /// Wake up immediately after `RemoteDesktopSource::start` attaches a GPU
    /// `FrameOutput` so any already-decoded first keyframe presents at once.
    FlushOutput,
    Configure {
        codec_epoch: u16,
        display: DisplayMode,
        hvcc: Vec<u8>,
    },
    DecodeFrame {
        codec_epoch: u16,
        frame_id: u32,
        pts: Duration,
        payload: Vec<u8>,
    },
}

/// Errors raised while connecting or authenticating a live Home Room session.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientRunnerError {
    /// Establishing the underlying WebTransport connection failed.
    #[error(transparent)]
    Transport(#[from] ClientTransportError),
    /// This device is not yet paired with the target Mac host.
    #[error("This device is not paired with the target Mac yet.")]
    NotPaired,
    /// Local device key storage or signing failed.
    #[error(transparent)]
    DeviceKey(#[from] DeviceKeyError),
    /// Handshake or wire session setup failed.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// Spawning the dedicated hardware video decode thread failed.
    #[error("failed to spawn video decode worker: {0}")]
    DecodeWorker(#[source] std::io::Error),
}

/// Outbound handle owned by the client UI to forward input events and disconnect cleanly.
#[derive(Debug, Clone)]
pub struct ActiveClientHandle {
    session: WebTransportSession,
    encoder: Rc<RefCell<ClientInputEncoder>>,
    input_tx: Sender<InputDatagram>,
    resize_tx: Sender<DisplayMode>,
    resize_drain: Receiver<DisplayMode>,
}

impl ActiveClientHandle {
    /// Translates a WaterUI [`SurfaceInputEvent`] and enqueues any resulting
    /// wire datagram or debounced display-mode update without blocking the UI
    /// thread. Returns `(updated_display_mode, handling)` where `handling`
    /// indicates whether the remote-desktop surface claimed the event over
    /// host application shortcuts.
    pub fn handle_surface_input(
        &self,
        event: &SurfaceInputEvent,
    ) -> (Option<DisplayMode>, SurfaceInputHandling) {
        let outcome = self.encoder.borrow_mut().handle_event(event);
        let updated = match outcome.action {
            ClientSurfaceAction::None => None,
            ClientSurfaceAction::SendInput(pkt) => {
                let _ = self.input_tx.try_send(pkt);
                None
            }
            ClientSurfaceAction::UpdateDisplayMode(mode) => {
                // Latest-wins overwrite inside a capacity-1 channel.
                while let Err(async_channel::TrySendError::Full(next)) =
                    self.resize_tx.try_send(mode)
                {
                    if self.resize_drain.try_recv().is_err() {
                        let _ = self.resize_tx.try_send(next);
                        break;
                    }
                }
                Some(mode)
            }
            ClientSurfaceAction::PasteText(text) => {
                tracing::debug!(bytes = text.len(), "surface paste event received");
                None
            }
        };
        (updated, outcome.handling)
    }

    /// Gracefully closes the active WebTransport session.
    pub fn disconnect(&self) {
        self.session.close(0, "client disconnected");
    }
}

/// Running client session bundle returned by [`connect_and_start`].
#[derive(Debug)]
pub struct StartedClientSession {
    /// Negotiated display mode confirmed by the host.
    pub active_display: DisplayMode,
    /// WaterUI [`RemoteDesktopSource`] to mount in `remote_desktop_view`.
    pub video_source: RemoteDesktopSource,
    /// Non-blocking UI handle for forwarding surface input and disconnecting.
    pub handle: ActiveClientHandle,
    /// Channel delivering local cursor overlay updates for UI rendering.
    pub cursor_rx: Receiver<Option<RenderedCursor>>,
    /// Fires once when the underlying WebTransport session ends or drops.
    pub session_closed_rx: Receiver<()>,
}

/// Connects to `host` on `port` over WebTransport, completes Passkey `CertBound`
/// authentication, and spawns concurrent background tasks for video decode,
/// FEC/GCC feedback, cursor assets, control frames, and input datagrams.
///
/// # Errors
///
/// Returns [`ClientRunnerError`] if dialing, TLS verification, or Passkey
/// authentication fails.
pub async fn connect_and_start(
    host: &HostName,
    port: u16,
    requested_display: DisplayMode,
) -> Result<StartedClientSession, ClientRunnerError> {
    let transport = ClientWebTransport::connect_host(host, port).await?;
    let mut session = ClientSession::new(
        transport,
        ClientSessionConfig {
            binding_kind: AuthBindingKind::CertBound,
            supported_algorithms: vec![SignatureAlgorithm::Es256],
            display: requested_display,
            max_reorder_frames: 3,
            cursor_cache_capacity: DEFAULT_CURSOR_CACHE_CAPACITY,
        },
    );

    let not_paired = std::rc::Rc::new(std::cell::Cell::new(false));
    let not_paired_cb = std::rc::Rc::clone(&not_paired);

    let active_display = match session
        .connect_handshake(|rp_id, challenge, allowed| {
            let not_paired = std::rc::Rc::clone(&not_paired_cb);
            async move {
                let mut key = LocalDeviceKey::load_or_create()
                    .map_err(|err| SessionError::Transport(err.to_string()))?;
                match key.sign_session_challenge(&rp_id, &challenge, &allowed) {
                    Ok(assertion) => Ok(assertion),
                    Err(DeviceKeyError::NotPaired) => {
                        not_paired.set(true);
                        Err(SessionError::Transport("device not paired".to_owned()))
                    }
                    Err(err) => Err(SessionError::Transport(err.to_string())),
                }
            }
        })
        .await
    {
        Ok(display) => display,
        Err(err) if not_paired.get() => {
            tracing::info!(%host, "target Mac has not paired this device yet");
            let _ = err;
            return Err(ClientRunnerError::NotPaired);
        }
        Err(SessionError::AuthRejected(reason)) => {
            tracing::warn!(%host, %reason, "host rejected authentication; device may need re-pairing");
            return Err(ClientRunnerError::NotPaired);
        }
        Err(err) => return Err(ClientRunnerError::Session(err)),
    };

    let (raw_video_source, video_output) = RemoteDesktopSource::new(active_display.hdr_pq);
    let (input_tx, input_rx) = bounded::<InputDatagram>(OUTBOUND_INPUT_CAPACITY);
    let (control_tx, control_rx) = bounded::<ControlMessage>(OUTBOUND_CONTROL_CAPACITY);
    let (resize_tx, resize_rx) = bounded::<DisplayMode>(1);
    let (codec_tx, codec_rx) = bounded::<(u16, DisplayMode, Vec<u8>)>(8);
    let (asset_tx, asset_rx) = bounded::<CursorAssetMessage>(CURSOR_ASSET_CAPACITY);
    let (cursor_tx, cursor_rx) = bounded::<Option<RenderedCursor>>(32);
    let (decode_tx, decode_rx) = bounded::<VideoDecodeCommand>(DECODE_QUEUE_CAPACITY);

    let wakeup_decode_tx = decode_tx.clone();
    let video_source = raw_video_source.with_attach_wakeup(move || {
        let _ = wakeup_decode_tx.try_send(VideoDecodeCommand::FlushOutput);
    });

    spawn_video_decode_worker(video_output, decode_rx, control_tx.clone())?;

    let wt_session = session.transport_mut().raw_session().clone();
    let handle = ActiveClientHandle {
        session: wt_session.clone(),
        encoder: Rc::new(RefCell::new(ClientInputEncoder::new(active_display))),
        input_tx,
        resize_tx,
        resize_drain: resize_rx.clone(),
    };

    let (closed_tx, session_closed_rx) = bounded::<()>(1);

    // Spawn concurrent background session loops on WaterUI's multithreaded pool.
    waterui::task::spawn(async move {
        let mut transport = session.into_transport();
        let raw_in = wt_session.clone();
        let raw_out = wt_session.clone();
        let raw_uni = wt_session.clone();
        let ctrl_tx_for_datagrams = control_tx.clone();
        let ctrl_tx_for_resize = control_tx.clone();
        let ctrl_tx_for_ctrl = control_tx.clone();

        let datagram_loop = run_datagram_and_video_loop(
            raw_in,
            active_display,
            decode_tx,
            codec_rx,
            asset_rx,
            cursor_tx,
            ctrl_tx_for_datagrams,
        )
        .fuse();
        let input_send_loop = run_input_send_loop(raw_out, input_rx).fuse();
        let uni_accept_loop = run_cursor_asset_loop(raw_uni, asset_tx).fuse();
        let resize_loop = run_resize_debounce_loop(resize_rx, ctrl_tx_for_resize).fuse();
        let control_loop =
            run_control_loop(&mut transport, control_rx, codec_tx, ctrl_tx_for_ctrl).fuse();
        futures_util::pin_mut!(
            datagram_loop,
            input_send_loop,
            uni_accept_loop,
            resize_loop,
            control_loop
        );

        futures_util::select! {
            () = datagram_loop => {}
            () = control_loop => {}
            () = input_send_loop => {}
            () = uni_accept_loop => {}
            () = resize_loop => {}
        }
        wt_session.close(0, "session ended");
        let _ = closed_tx.try_send(());
    })
    .detach();

    Ok(StartedClientSession {
        active_display,
        video_source,
        handle,
        cursor_rx,
        session_closed_rx,
    })
}

async fn run_input_send_loop(session: WebTransportSession, input_rx: Receiver<InputDatagram>) {
    while let Ok(pkt) = input_rx.recv().await {
        match pkt.to_bytes() {
            Ok(bytes) => {
                if let Err(err) = session.send_datagram(Bytes::from(bytes)).await {
                    tracing::debug!(%err, "stopping input sender loop");
                    break;
                }
            }
            Err(err) => tracing::warn!(%err, "failed to encode input datagram"),
        }
    }
}

async fn run_cursor_asset_loop(session: WebTransportSession, asset_tx: Sender<CursorAssetMessage>) {
    loop {
        let Ok(mut stream) = session.accept_uni().await else {
            break;
        };
        let Ok(kind) = read_stream_kind(&mut stream).await else {
            continue;
        };
        if kind != StreamKind::CursorAsset {
            tracing::debug!(?kind, "ignoring non-cursor unidirectional stream");
            continue;
        }
        while let Ok(asset) = read_framed::<_, CursorAssetMessage>(&mut stream).await {
            if asset_tx.send(asset).await.is_err() {
                return;
            }
        }
    }
}

async fn run_control_loop(
    transport: &mut ClientWebTransport,
    control_rx: Receiver<ControlMessage>,
    codec_tx: Sender<(u16, DisplayMode, Vec<u8>)>,
    pong_tx: Sender<ControlMessage>,
) {
    let (mut ctrl_send, mut ctrl_recv) = transport.split_control();
    let send_task = async {
        while let Ok(msg) = control_rx.recv().await {
            if write_framed(&mut ctrl_send, &msg).await.is_err() {
                break;
            }
        }
    };
    let recv_task = async {
        while let Ok(msg) = read_framed::<_, ControlMessage>(&mut ctrl_recv).await {
            match msg {
                ControlMessage::CodecConfig {
                    codec_epoch,
                    hvcc,
                    display,
                    ..
                } => {
                    if codec_tx.send((codec_epoch, display, hvcc)).await.is_err() {
                        break;
                    }
                }
                ControlMessage::Ping { nonce, sent_us } => {
                    let _ = pong_tx.try_send(ControlMessage::Pong { nonce, sent_us });
                }
                _ => {}
            }
        }
    };
    let send_task = send_task.fuse();
    let recv_task = recv_task.fuse();
    futures_util::pin_mut!(send_task, recv_task);
    futures_util::select! {
        () = send_task => {}
        () = recv_task => {}
    }
}

async fn run_resize_debounce_loop(
    resize_rx: Receiver<DisplayMode>,
    control_tx: Sender<ControlMessage>,
) {
    while let Ok(mut pending) = resize_rx.recv().await {
        #[cfg(not(target_arch = "wasm32"))]
        loop {
            let next_fut = resize_rx.recv().fuse();
            let timer_fut = async_io::Timer::after(RESIZE_DEBOUNCE_DELAY).fuse();
            futures_util::pin_mut!(next_fut, timer_fut);
            futures_util::select! {
                res = next_fut => match res {
                    Ok(newer) => pending = newer,
                    Err(_) => return,
                },
                _ = timer_fut => break,
            }
        }
        if control_tx
            .send(ControlMessage::DisplayConfigUpdate(pending))
            .await
            .is_err()
        {
            break;
        }
    }
}

fn spawn_video_decode_worker(
    video_output: ClientVideoOutput,
    decode_rx: Receiver<VideoDecodeCommand>,
    control_tx: Sender<ControlMessage>,
) -> Result<(), ClientRunnerError> {
    thread::Builder::new()
        .name("homeroom-video-decode".to_owned())
        .spawn(move || {
            let mut presenter = video_output.into_presenter();
            let mut decoder: Option<ClientVideoDecoder> = None;
            let mut pending_pre_config: VecDeque<(u16, u32, Duration, Vec<u8>)> =
                VecDeque::with_capacity(PRE_CONFIG_FRAME_BUFFER);
            let mut last_kf_request: Option<Instant> = None;

            let mut request_keyframe = |frame_id: u32| {
                let due = last_kf_request
                    .is_none_or(|prev| prev.elapsed() >= KEYFRAME_REQUEST_COOLDOWN);
                if due {
                    last_kf_request = Some(Instant::now());
                    let _ = control_tx.try_send(ControlMessage::RequestKeyframe(
                        KeyframeReason::PacketLoss {
                            lost_frame_id: frame_id,
                        },
                    ));
                }
            };

            while let Ok(cmd) = decode_rx.recv_blocking() {
                match cmd {
                    VideoDecodeCommand::FlushOutput => {
                        if let Err(err) = presenter.flush_pending() {
                            tracing::debug!(%err, "failed to flush cached first frame");
                        }
                    }
                    VideoDecodeCommand::Configure {
                        codec_epoch,
                        display,
                        hvcc,
                    } => match ClientVideoDecoder::open(codec_epoch, display, &hvcc) {
                        Ok(mut dec) => {
                            let color = dec.frame_color();
                            // Drain any frames of this epoch that arrived over UDP
                            // datagrams ahead of `CodecConfig` on the control stream.
                            while let Some((ep, frame_id, pts, payload)) =
                                pending_pre_config.pop_front()
                            {
                                if ep != codec_epoch {
                                    continue;
                                }
                                match dec.decode_access_unit(ep, &payload, pts) {
                                    Ok(decoded_frames) => {
                                        for decoded in decoded_frames {
                                            if let Err(err) =
                                                presenter.present_decoded(decoded, color)
                                            {
                                                tracing::debug!(%err, "failed to present buffered frame");
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(%err, frame_id, "hardware decode error on buffered frame");
                                        request_keyframe(frame_id);
                                    }
                                }
                            }
                            decoder = Some(dec);
                        }
                        Err(err) => {
                            tracing::error!(%err, codec_epoch, "failed to open hardware HEVC decoder");
                        }
                    },
                    VideoDecodeCommand::DecodeFrame {
                        codec_epoch,
                        frame_id,
                        pts,
                        payload,
                    } => {
                        let waiting_for_epoch = match decoder.as_ref() {
                            None => true,
                            Some(dec) if codec_epoch > dec.codec_epoch() => true,
                            Some(_) => false,
                        };
                        if waiting_for_epoch {
                            if pending_pre_config.len() >= PRE_CONFIG_FRAME_BUFFER {
                                pending_pre_config.pop_front();
                            }
                            pending_pre_config.push_back((codec_epoch, frame_id, pts, payload));
                            continue;
                        }
                        let Some(dec) = decoder.as_mut() else {
                            continue;
                        };
                        let color = dec.frame_color();
                        match dec.decode_access_unit(codec_epoch, &payload, pts) {
                            Ok(decoded_frames) => {
                                for decoded in decoded_frames {
                                    if let Err(err) = presenter.present_decoded(decoded, color) {
                                        tracing::debug!(%err, "failed to present decoded frame");
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(%err, frame_id, "hardware decode error");
                                request_keyframe(frame_id);
                            }
                        }
                    }
                }
            }
        })
        .map(|_| ())
        .map_err(ClientRunnerError::DecodeWorker)
}

async fn run_datagram_and_video_loop(
    session: WebTransportSession,
    initial_display: DisplayMode,
    decode_tx: Sender<VideoDecodeCommand>,
    codec_rx: Receiver<(u16, DisplayMode, Vec<u8>)>,
    asset_rx: Receiver<CursorAssetMessage>,
    cursor_tx: Sender<Option<RenderedCursor>>,
    control_tx: Sender<ControlMessage>,
) {
    let start = Instant::now();
    let mut reassembler = FrameReassembler::new(3);
    let mut feedback = FeedbackTracker::new(FEEDBACK_INTERVAL);
    let mut cursor_state = ClientCursorState::new(initial_display);

    loop {
        // Drain pending codec epoch updates and cursor assets ahead of the next datagram.
        while let Ok((codec_epoch, display, hvcc)) = codec_rx.try_recv() {
            reassembler.set_epoch(codec_epoch);
            cursor_state.set_display(display);
            let _ = decode_tx
                .send(VideoDecodeCommand::Configure {
                    codec_epoch,
                    display,
                    hvcc,
                })
                .await;
        }
        while let Ok(asset) = asset_rx.try_recv() {
            if let Some(rendered) = cursor_state.insert_asset(asset) {
                let _ = cursor_tx.try_send(Some(rendered));
            }
        }

        let dgram_fut = session.recv_datagram().fuse();
        let codec_fut = codec_rx.recv().fuse();
        let asset_fut = asset_rx.recv().fuse();
        futures_util::pin_mut!(dgram_fut, codec_fut, asset_fut);

        futures_util::select! {
            res = dgram_fut => {
                let Ok(bytes) = res else {
                    break;
                };
                let Some(&tag) = bytes.first() else {
                    continue;
                };
                match DatagramKind::try_from(tag) {
                    Ok(DatagramKind::VideoShard) => {
                        let rx_us = u32::try_from(start.elapsed().as_micros()).unwrap_or(u32::MAX);
                        let Ok(events) = reassembler.ingest(&bytes) else {
                            continue;
                        };
                        for ev in events {
                            if let Some(fb) = feedback.on_reassembly(&ev, rx_us) {
                                let _ = session.send_datagram(Bytes::copy_from_slice(&fb.to_bytes())).await;
                            }
                            match ev {
                                ReassemblyEvent::Frame(frame) => {
                                    let pts = Duration::from_micros(u64::from(frame.pts_us));
                                    if decode_tx
                                        .try_send(VideoDecodeCommand::DecodeFrame {
                                            codec_epoch: frame.codec_epoch,
                                            frame_id: frame.frame_id,
                                            pts,
                                            payload: frame.payload,
                                        })
                                        .is_err()
                                    {
                                        tracing::debug!(
                                            frame_id = frame.frame_id,
                                            "decode queue full; requesting recovery keyframe"
                                        );
                                        let _ = control_tx.try_send(
                                            ControlMessage::RequestKeyframe(
                                                KeyframeReason::PacketLoss {
                                                    lost_frame_id: frame.frame_id,
                                                },
                                            ),
                                        );
                                    }
                                }
                                ReassemblyEvent::Unrecoverable { frame_id } => {
                                    let _ = control_tx.try_send(ControlMessage::RequestKeyframe(
                                        KeyframeReason::PacketLoss { lost_frame_id: frame_id },
                                    ));
                                }
                            }
                        }
                    }
                    Ok(DatagramKind::CursorState) => {
                        if let Ok(state) = CursorStateDatagram::decode(&bytes)
                            && let Some(update) = cursor_state.apply_state(state)
                        {
                            let _ = cursor_tx.try_send(update);
                        }
                    }
                    _ => {}
                }
            }
            res = codec_fut => {
                if let Ok((codec_epoch, display, hvcc)) = res {
                    reassembler.set_epoch(codec_epoch);
                    cursor_state.set_display(display);
                    let _ = decode_tx
                        .send(VideoDecodeCommand::Configure {
                            codec_epoch,
                            display,
                            hvcc,
                        })
                        .await;
                }
            }
            res = asset_fut => {
                if let Ok(asset) = res
                    && let Some(rendered) = cursor_state.insert_asset(asset)
                {
                    let _ = cursor_tx.try_send(Some(rendered));
                }
            }
        }
    }
}
