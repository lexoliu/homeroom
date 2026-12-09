//! Live macOS host session runner wiring [`HostWebTransportServer`],
//! Passkey authentication via [`HostCredentialStore`], main-thread
//! [`VirtualDisplay`] + [`DisplayStream`] + [`MacCursorObserver`], and a
//! dedicated off-main-thread [`HostVideoEncoder`] + [`MacInputInjector`] worker.

use std::pin::Pin;
use std::thread;
use std::time::{Duration, Instant};

use async_channel::{Receiver, Sender, bounded};
use futures_core::Stream;
use futures_util::StreamExt as _;
use futures_util::future::FutureExt as _;
use homeroom::fec::FecConfig;
use homeroom::protocol::{
    AppliedInput, ControlMessage, CursorAssetMessage, CursorStateDatagram, DisplayMode,
};
use homeroom::rate_control::RateControlConfig;
use homeroom::session::{HostDatagramEvent, HostSession, HostSessionConfig, SessionTransport as _};
use homeroom::wire_stream::read_framed;
use objc2_foundation::MainThreadMarker;
use waterkit_automation::{DisplayHost, VirtualDisplay};
use waterkit_screen::{DisplayStream, PixelBuffer};

use super::credentials::HostCredentialStore;
use super::cursor::MacCursorObserver;
use super::input::{DisplayBounds, MacInputInjector};
use super::passkey::DEFAULT_RP_ID;
use super::transport::{HostWebTransport, HostWebTransportServer, generate_host_nonce};
use super::video::{
    HostVideoEncoder, display_mode_to_stream_config, display_mode_to_virtual_config,
    display_mode_to_virtual_mode,
};

/// Default serial number assigned to the Home Room virtual display.
const VIRTUAL_DISPLAY_SERIAL: u32 = 0x4852_0001;

/// Bounded capacity for encoded frames flowing from the encode thread to QUIC.
const PIPELINE_EVENT_CAPACITY: usize = 8;

/// Bounded capacity for inbound client datagrams and control frames.
const INBOUND_CHANNEL_CAPACITY: usize = 64;

type FrameStream = Pin<Box<dyn Stream<Item = PixelBuffer> + Send>>;

/// Commands sent from background session tasks to the macOS main-thread actor
/// that owns `DisplayHost`, `VirtualDisplay`, `DisplayStream`, and `NSCursor`.
pub enum MainThreadDisplayCommand {
    /// Creates the virtual display and starts ScreenCaptureKit capture.
    Start {
        /// Negotiated display geometry and HDR mode.
        mode: DisplayMode,
        /// One-shot reply carrying `(bounds, frame_stream)` or an error message.
        reply: Sender<Result<(DisplayBounds, FrameStream), String>>,
    },
    /// Reconfigures the active virtual display and capture stream in place.
    Reconfigure {
        /// New display geometry and HDR mode.
        mode: DisplayMode,
        /// One-shot reply carrying `(new_bounds, frame_stream)` or an error message.
        reply: Sender<Result<(DisplayBounds, FrameStream), String>>,
    },
    /// Samples the macOS pointer position and system cursor bitmap on the main thread.
    SampleCursor {
        /// Channel receiving the cursor state and optional changed PNG asset.
        reply: Sender<(CursorStateDatagram, Option<CursorAssetMessage>)>,
    },
    /// Tears down the virtual display and ScreenCaptureKit stream cleanly.
    Stop,
}

impl std::fmt::Debug for MainThreadDisplayCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start { mode, .. } => f.debug_struct("Start").field("mode", mode).finish(),
            Self::Reconfigure { mode, .. } => {
                f.debug_struct("Reconfigure").field("mode", mode).finish()
            }
            Self::SampleCursor { .. } => f.write_str("SampleCursor"),
            Self::Stop => f.write_str("Stop"),
        }
    }
}

fn display_bounds(display: &VirtualDisplay, mode: DisplayMode) -> DisplayBounds {
    let rect = display.bounds();
    DisplayBounds {
        origin_x: rect.x(),
        origin_y: rect.y(),
        width_pt: rect.width(),
        height_pt: rect.height(),
        stream_width_px: f64::from(mode.pixel_width),
        stream_height_px: f64::from(mode.pixel_height),
    }
}

/// Switches `display_id` to the exact macOS display mode matching `mode`'s
/// logical point size and backing pixel size when macOS's `CGVirtualDisplay`
/// defaulted to a 2x-larger scaled HiDPI mode (which makes UI half-size).
fn select_matching_display_mode(display_id: u32, mode: DisplayMode) {
    use objc2_core_foundation::{CFBoolean, CFDictionary};
    use objc2_core_graphics::{
        CGDisplayCopyAllDisplayModes, CGDisplayCopyDisplayMode, CGDisplayMode,
        CGDisplaySetDisplayMode, CGError, kCGDisplayShowDuplicateLowResolutionModes,
    };

    let scale = if mode.scale_factor >= 1.5 {
        2usize
    } else {
        1usize
    };
    let target_w_px = mode.pixel_width as usize;
    let target_h_px = mode.pixel_height as usize;
    let target_w_pt = target_w_px.div_ceil(scale);
    let target_h_pt = target_h_px.div_ceil(scale);

    if let Some(current) = CGDisplayCopyDisplayMode(display_id)
        && CGDisplayMode::width(Some(&current)) == target_w_pt
        && CGDisplayMode::height(Some(&current)) == target_h_pt
        && CGDisplayMode::pixel_width(Some(&current)) == target_w_px
        && CGDisplayMode::pixel_height(Some(&current)) == target_h_px
    {
        return;
    }

    // CoreGraphics hides HiDPI / duplicate-resolution modes unless
    // `kCGDisplayShowDuplicateLowResolutionModes` is explicitly enabled.
    // SAFETY: `kCGDisplayShowDuplicateLowResolutionModes` is an immutable system CFString.
    let dup_key = unsafe { kCGDisplayShowDuplicateLowResolutionModes };
    let options = CFDictionary::from_slices(&[dup_key], &[CFBoolean::new(true)]);
    // SAFETY: `options` is a valid CFDictionary; CoreGraphics returns a CFArray of `CGDisplayMode`s.
    let Some(modes) =
        (unsafe { CGDisplayCopyAllDisplayModes(display_id, Some(options.as_opaque())) })
    else {
        return;
    };
    let count = modes.count();
    let mut exact_match: Option<*const CGDisplayMode> = None;
    for idx in 0..count {
        // SAFETY: `idx < count` and CoreGraphics populates this array with `CGDisplayModeRef`s.
        let raw = unsafe { modes.value_at_index(idx) }.cast::<CGDisplayMode>();
        if raw.is_null() {
            continue;
        }
        // SAFETY: `raw` is a valid non-null `CGDisplayMode` owned by `modes` for this loop.
        let candidate = unsafe { &*raw };
        if CGDisplayMode::width(Some(candidate)) == target_w_pt
            && CGDisplayMode::height(Some(candidate)) == target_h_pt
            && CGDisplayMode::pixel_width(Some(candidate)) == target_w_px
            && CGDisplayMode::pixel_height(Some(candidate)) == target_h_px
        {
            exact_match = Some(raw);
            break;
        }
    }

    if let Some(raw) = exact_match {
        // SAFETY: `raw` points to a valid `CGDisplayMode` kept alive by `modes`.
        let matched = unsafe { &*raw };
        // SAFETY: `options` is `None`.
        let status = unsafe { CGDisplaySetDisplayMode(display_id, Some(matched), None) };
        if status != CGError::Success {
            tracing::warn!(
                ?status,
                display_id,
                target_w_pt,
                target_h_pt,
                target_w_px,
                target_h_px,
                "failed to select exact HiDPI display mode"
            );
        }
    } else {
        tracing::warn!(
            display_id,
            target_w_pt,
            target_h_pt,
            target_w_px,
            target_h_px,
            mode_count = count,
            "no exact HiDPI CGDisplayMode matched requested display geometry"
        );
    }
}

/// Promotes a virtual display to be macOS's primary (`main`) display at global
/// origin `(0, 0)` while a remote session is active so the Dock, Spotlight, and
/// newly launched applications appear on the streamed display, and restores the
/// previous primary display on drop.
struct MainDisplayGuard {
    previous_main: u32,
}

impl MainDisplayGuard {
    fn promote(display: &VirtualDisplay) -> Option<Self> {
        let target_id = display.id();
        let previous_main = objc2_core_graphics::CGMainDisplayID();
        if previous_main == target_id {
            return None;
        }
        let width_pt = display.bounds().width().round();
        #[allow(clippy::cast_possible_truncation)]
        let sibling_x = width_pt.clamp(1.0, f64::from(i32::MAX)) as i32;
        if let Err(err) = configure_main_display(target_id, Some((previous_main, sibling_x))) {
            tracing::warn!(%err, target_id, previous_main, "failed to promote virtual display to main");
            return None;
        }
        Some(Self { previous_main })
    }

    fn retarget(&mut self, display: &VirtualDisplay) {
        let target_id = display.id();
        if objc2_core_graphics::CGMainDisplayID() == target_id {
            return;
        }
        let width_pt = display.bounds().width().round();
        #[allow(clippy::cast_possible_truncation)]
        let sibling_x = width_pt.clamp(1.0, f64::from(i32::MAX)) as i32;
        if let Err(err) = configure_main_display(target_id, Some((self.previous_main, sibling_x))) {
            tracing::warn!(%err, target_id, "failed to re-promote recreated virtual display to main");
        }
    }
}

impl Drop for MainDisplayGuard {
    fn drop(&mut self) {
        if self.previous_main != 0
            && objc2_core_graphics::CGMainDisplayID() != self.previous_main
            && let Err(err) = configure_main_display(self.previous_main, None)
        {
            tracing::debug!(%err, previous_main = self.previous_main, "failed to restore previous main display");
        }
    }
}

fn configure_main_display(main_id: u32, sibling: Option<(u32, i32)>) -> Result<(), String> {
    use std::ptr;

    use objc2_core_graphics::{
        CGBeginDisplayConfiguration, CGCancelDisplayConfiguration, CGCompleteDisplayConfiguration,
        CGConfigureDisplayOrigin, CGConfigureOption, CGDisplayConfigRef, CGError,
    };

    let mut cfg: CGDisplayConfigRef = ptr::null_mut();
    // SAFETY: `cfg` is a valid out-pointer for CoreGraphics display configuration.
    let begin = unsafe { CGBeginDisplayConfiguration(&raw mut cfg) };
    if begin != CGError::Success {
        return Err(format!("CGBeginDisplayConfiguration failed: {begin:?}"));
    }
    // SAFETY: `cfg` was initialized by `CGBeginDisplayConfiguration`.
    let set_main = unsafe { CGConfigureDisplayOrigin(cfg, main_id, 0, 0) };
    if set_main != CGError::Success {
        // SAFETY: `cfg` is active and not yet completed.
        unsafe { CGCancelDisplayConfiguration(cfg) };
        return Err(format!(
            "CGConfigureDisplayOrigin(main) failed: {set_main:?}"
        ));
    }
    if let Some((sibling_id, sibling_x)) = sibling
        && sibling_id != 0
        && sibling_id != main_id
    {
        // SAFETY: `cfg` is active and placing the prior main beside `(0, 0)` avoids overlap.
        let set_sib = unsafe { CGConfigureDisplayOrigin(cfg, sibling_id, sibling_x, 0) };
        if set_sib != CGError::Success {
            tracing::debug!(
                ?set_sib,
                sibling_id,
                "unable to offset previous main display"
            );
        }
    }
    // SAFETY: `cfg` is active; completing consumes it for this login session.
    let done = unsafe { CGCompleteDisplayConfiguration(cfg, CGConfigureOption::ForSession) };
    if done == CGError::Success {
        Ok(())
    } else {
        Err(format!("CGCompleteDisplayConfiguration failed: {done:?}"))
    }
}

/// Runs on the macOS main thread (`waterui::task::spawn_local`) so `DisplayHost`
/// (`MainThreadMarker`) and AppKit cursor sampling never touch a worker thread.
pub async fn run_main_thread_display_actor(cmd_rx: Receiver<MainThreadDisplayCommand>) {
    let Some(mtm) = MainThreadMarker::new() else {
        tracing::error!("run_main_thread_display_actor must run on the macOS main thread");
        return;
    };
    let mut display_host = DisplayHost::new(mtm);
    let mut active_display: Option<VirtualDisplay> = None;
    let mut active_stream: Option<DisplayStream> = None;
    let mut main_display_guard: Option<MainDisplayGuard> = None;
    let mut cursor_observer: Option<MacCursorObserver> = None;

    while let Ok(cmd) = cmd_rx.recv().await {
        match cmd {
            MainThreadDisplayCommand::Start { mode, reply } => {
                active_stream = None;
                main_display_guard = None;
                active_display = None;
                cursor_observer = None;

                let outcome = async {
                    let vcfg =
                        display_mode_to_virtual_config("Home Room", VIRTUAL_DISPLAY_SERIAL, mode)
                            .map_err(|err| err.to_string())?;
                    let display =
                        VirtualDisplay::new(&vcfg, &mut display_host).map_err(|e| e.to_string())?;
                    select_matching_display_mode(display.id(), mode);
                    let guard = MainDisplayGuard::promote(&display);
                    let scfg = display_mode_to_stream_config(mode).map_err(|e| e.to_string())?;
                    let mut stream = DisplayStream::new(display.id(), scfg)
                        .await
                        .map_err(|e| e.to_string())?;
                    stream.resume().await.map_err(|e| e.to_string())?;
                    let bounds = display_bounds(&display, mode);
                    let frames: FrameStream = Box::pin(stream.frames());
                    Ok::<_, String>((display, stream, guard, bounds, frames))
                }
                .await;

                match outcome {
                    Ok((display, stream, guard, bounds, frames)) => {
                        active_display = Some(display);
                        active_stream = Some(stream);
                        main_display_guard = guard;
                        cursor_observer = Some(MacCursorObserver::new(bounds));
                        let _ = reply.send(Ok((bounds, frames))).await;
                    }
                    Err(err) => {
                        let _ = reply.send(Err(err)).await;
                    }
                }
            }
            MainThreadDisplayCommand::Reconfigure { mode, reply } => {
                let vmode_res = display_mode_to_virtual_mode(mode).map_err(|e| e.to_string());
                let scfg_res = display_mode_to_stream_config(mode).map_err(|e| e.to_string());
                let outcome = match (vmode_res, scfg_res) {
                    (Ok(vmode), Ok(scfg)) => {
                        let needs_recreate = match active_display.as_mut() {
                            Some(display) => match display.apply_mode(vmode) {
                                Ok(()) => Ok(false),
                                Err(waterkit_automation::Error::ExceedsMaxPixels { .. }) => {
                                    Ok(true)
                                }
                                Err(err) => Err(err.to_string()),
                            },
                            None => Err("virtual display not started".to_owned()),
                        };
                        match needs_recreate {
                            Ok(false) => {
                                if let (Some(display), Some(stream)) =
                                    (active_display.as_ref(), active_stream.as_mut())
                                {
                                    select_matching_display_mode(display.id(), mode);
                                    match stream.update_config(scfg).await {
                                        Ok(()) => {
                                            let bounds = display_bounds(display, mode);
                                            let frames: FrameStream = Box::pin(stream.frames());
                                            Ok((bounds, frames))
                                        }
                                        Err(err) => Err(err.to_string()),
                                    }
                                } else {
                                    Err("display stream not started".to_owned())
                                }
                            }
                            Ok(true) => {
                                active_stream = None;
                                active_display = None;
                                async {
                                    let vcfg = display_mode_to_virtual_config(
                                        "Home Room",
                                        VIRTUAL_DISPLAY_SERIAL,
                                        mode,
                                    )
                                    .map_err(|err| err.to_string())?;
                                    let display = VirtualDisplay::new(&vcfg, &mut display_host)
                                        .map_err(|e| e.to_string())?;
                                    select_matching_display_mode(display.id(), mode);
                                    if let Some(guard) = main_display_guard.as_mut() {
                                        guard.retarget(&display);
                                    } else {
                                        main_display_guard = MainDisplayGuard::promote(&display);
                                    }
                                    let mut stream = DisplayStream::new(display.id(), scfg)
                                        .await
                                        .map_err(|e| e.to_string())?;
                                    stream.resume().await.map_err(|e| e.to_string())?;
                                    let bounds = display_bounds(&display, mode);
                                    let frames: FrameStream = Box::pin(stream.frames());
                                    active_display = Some(display);
                                    active_stream = Some(stream);
                                    Ok::<_, String>((bounds, frames))
                                }
                                .await
                            }
                            Err(err) => Err(err),
                        }
                    }
                    (Err(err), _) | (_, Err(err)) => Err(err),
                };

                match outcome {
                    Ok((bounds, frames)) => {
                        if let Some(observer) = cursor_observer.as_mut() {
                            observer.set_bounds(bounds);
                        } else {
                            cursor_observer = Some(MacCursorObserver::new(bounds));
                        }
                        let _ = reply.send(Ok((bounds, frames))).await;
                    }
                    Err(err) => {
                        let _ = reply.send(Err(err)).await;
                    }
                }
            }
            MainThreadDisplayCommand::SampleCursor { reply } => {
                if let Some(observer) = cursor_observer.as_mut()
                    && let Ok(sample) = observer.sample()
                {
                    let _ = reply.try_send(sample);
                }
            }
            MainThreadDisplayCommand::Stop => {
                active_stream = None;
                main_display_guard = None;
                active_display = None;
                cursor_observer = None;
            }
        }
    }
}

enum EncodeCommand {
    Reconfigure {
        mode: DisplayMode,
        bounds: DisplayBounds,
        frames: FrameStream,
    },
    SetBitrate(u64),
    ForceKeyframe,
    InjectInput(AppliedInput),
    Stop,
}

enum PipelineEvent {
    CodecConfig {
        hvcc: Vec<u8>,
        display: DisplayMode,
    },
    VideoFrame {
        pts_us: u32,
        is_keyframe: bool,
        data: Vec<u8>,
    },
    Failed(String),
}

/// Accepts incoming Skyzen WebTransport sessions concurrently so a newly
/// authenticated client immediately takes over from a stale or half-open
/// previous session without waiting for QUIC idle timeout.
pub async fn run_accept_loop(
    server: HostWebTransportServer,
    display_tx: Sender<MainThreadDisplayCommand>,
    stop_rx: Receiver<()>,
) {
    let (auth_tx, auth_rx) = bounded::<(HostSession<HostWebTransport>, DisplayMode, u64)>(4);
    let mut active_session: Option<(Sender<()>, Receiver<()>)> = None;

    loop {
        let stop_fut = stop_rx.recv().fuse();
        let accept_fut = server.accept_transport().fuse();
        let auth_fut = auth_rx.recv().fuse();
        futures_util::pin_mut!(stop_fut, accept_fut, auth_fut);

        futures_util::select! {
            _ = stop_fut => break,
            res = accept_fut => match res {
                Ok(transport) => {
                    let leaf_sha256 = server.leaf_cert_sha256();
                    let tx = auth_tx.clone();
                    waterui::task::spawn(async move {
                        if let Some(authed) = authenticate_session(transport, leaf_sha256).await {
                            let _ = tx.send(authed).await;
                        }
                    })
                    .detach();
                }
                Err(err) => {
                    tracing::debug!(%err, "WebTransport accept loop ending");
                    break;
                }
            },
            res = auth_fut => {
                let Ok((host, active_display, initial_bitrate)) = res else {
                    break;
                };
                if let Some((preempt_tx, done_rx)) = active_session.take() {
                    let _ = preempt_tx.try_send(());
                    let _ = done_rx.recv().await;
                }
                let (preempt_tx, preempt_rx) = bounded::<()>(1);
                let (done_tx, done_rx) = bounded::<()>(1);
                let session_display_tx = display_tx.clone();
                let session_stop_rx = stop_rx.clone();
                waterui::task::spawn(async move {
                    stream_authenticated_session(
                        host,
                        active_display,
                        initial_bitrate,
                        &session_display_tx,
                        &session_stop_rx,
                        &preempt_rx,
                    )
                    .await;
                    let _ = session_display_tx.send(MainThreadDisplayCommand::Stop).await;
                    let _ = done_tx.try_send(());
                })
                .detach();
                active_session = Some((preempt_tx, done_rx));
            }
        }
    }

    if let Some((preempt_tx, done_rx)) = active_session.take() {
        let _ = preempt_tx.try_send(());
        let _ = done_rx.recv().await;
    }
    let _ = display_tx.send(MainThreadDisplayCommand::Stop).await;
    let shutdown = server.shutdown().await;
    tracing::info!(
        severed = shutdown.severed,
        "Home Room Skyzen WebTransport server stopped"
    );
}

async fn authenticate_session(
    transport: HostWebTransport,
    leaf_cert_sha256: [u8; 32],
) -> Option<(HostSession<HostWebTransport>, DisplayMode, u64)> {
    let store_path = match HostCredentialStore::default_path() {
        Ok(path) => path,
        Err(err) => {
            tracing::error!(%err, "unable to resolve host Passkey store path");
            transport.close(1011, "credential store unavailable");
            return None;
        }
    };
    let mut store = match HostCredentialStore::load(&store_path) {
        Ok(store) => store,
        Err(err) => {
            tracing::error!(%err, "unable to load host Passkey store");
            transport.close(1011, "credential store unreadable");
            return None;
        }
    };
    let host_nonce = match generate_host_nonce() {
        Ok(nonce) => nonce,
        Err(err) => {
            tracing::error!(%err, "failed to generate session nonce");
            transport.close(1011, "rng unavailable");
            return None;
        }
    };

    let rate_cfg = RateControlConfig::default();
    let initial_bitrate = rate_cfg.initial_bitrate_bps;
    let mut host = match HostSession::new(
        transport,
        HostSessionConfig {
            rp_id: DEFAULT_RP_ID.to_owned(),
            expected_web_origin: Some(format!("https://{DEFAULT_RP_ID}")),
            host_nonce,
            leaf_cert_sha256,
            rate_control: rate_cfg,
            fec: FecConfig {
                parity_ratio_bps: rate_cfg.min_fec_bps,
                ..FecConfig::default()
            },
        },
    ) {
        Ok(session) => session,
        Err(err) => {
            tracing::error!(%err, "failed to initialize HostSession");
            return None;
        }
    };

    let active_display = match host.accept_handshake(&mut store.credentials).await {
        Ok(display) => display,
        Err(err) => {
            tracing::warn!(%err, "client Passkey handshake failed");
            host.transport_mut().close(1008, "authentication failed");
            return None;
        }
    };
    if let Err(err) = store.save(&store_path) {
        tracing::error!(%err, "failed to persist updated Passkey sign_count");
    }

    Some((host, active_display, initial_bitrate))
}

async fn stream_authenticated_session(
    mut host: HostSession<HostWebTransport>,
    active_display: DisplayMode,
    initial_bitrate: u64,
    display_tx: &Sender<MainThreadDisplayCommand>,
    stop_rx: &Receiver<()>,
    preempt_rx: &Receiver<()>,
) {
    let (start_reply_tx, start_reply_rx) = bounded(1);
    if display_tx
        .send(MainThreadDisplayCommand::Start {
            mode: active_display,
            reply: start_reply_tx,
        })
        .await
        .is_err()
    {
        host.transport_mut()
            .close(1011, "display actor unavailable");
        return;
    }
    let (initial_bounds, initial_frames) = match start_reply_rx.recv().await {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            tracing::error!(%err, "failed to start virtual display capture");
            host.transport_mut().close(1011, &err);
            return;
        }
        Err(_) => {
            host.transport_mut().close(1011, "display actor closed");
            return;
        }
    };

    let Some(mut ctrl_recv) = host.transport_mut().take_control_recv() else {
        return;
    };
    let raw_session = host.transport_mut().raw_session().clone();

    let (dgram_tx, dgram_rx) = bounded::<Vec<u8>>(INBOUND_CHANNEL_CAPACITY);
    let (ctrl_tx, ctrl_rx) = bounded::<ControlMessage>(INBOUND_CHANNEL_CAPACITY);
    let (cmd_tx, cmd_rx) = bounded::<EncodeCommand>(INBOUND_CHANNEL_CAPACITY);
    let (ev_tx, ev_rx) = bounded::<PipelineEvent>(PIPELINE_EVENT_CAPACITY);
    let (cursor_tx, cursor_rx) = bounded::<(CursorStateDatagram, Option<CursorAssetMessage>)>(16);

    if let Err(err) = spawn_encode_worker(
        active_display,
        initial_bounds,
        initial_frames,
        initial_bitrate,
        cmd_rx,
        ev_tx,
    ) {
        tracing::error!(%err, "failed to spawn macOS encode worker");
        host.transport_mut().close(1011, "encode worker failed");
        return;
    }

    let dgram_reader = waterui::task::spawn(async move {
        while let Ok(bytes) = raw_session.recv_datagram().await {
            if dgram_tx.send(bytes.to_vec()).await.is_err() {
                break;
            }
        }
    });
    let ctrl_reader = waterui::task::spawn(async move {
        while let Ok(msg) = read_framed::<_, ControlMessage>(&mut ctrl_recv).await {
            if ctrl_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut last_cursor_asset: Option<CursorAssetMessage> = None;

    loop {
        let stop_fut = stop_rx.recv().fuse();
        let preempt_fut = preempt_rx.recv().fuse();
        let dgram_fut = dgram_rx.recv().fuse();
        let ctrl_fut = ctrl_rx.recv().fuse();
        let ev_fut = ev_rx.recv().fuse();
        let cursor_fut = cursor_rx.recv().fuse();
        futures_util::pin_mut!(
            stop_fut,
            preempt_fut,
            dgram_fut,
            ctrl_fut,
            ev_fut,
            cursor_fut
        );

        futures_util::select! {
            _ = stop_fut => break,
            _ = preempt_fut => break,
            res = dgram_fut => {
                let Ok(bytes) = res else {
                    break;
                };
                match host.ingest_datagram(&bytes) {
                    Ok(HostDatagramEvent::Input(applied)) => {
                        let _ = cmd_tx.try_send(EncodeCommand::InjectInput(applied));
                    }
                    Ok(HostDatagramEvent::RateUpdate(decision)) => {
                        let _ = cmd_tx.try_send(EncodeCommand::SetBitrate(decision.target_bitrate_bps));
                        if decision.request_recovery_frame {
                            let _ = cmd_tx.try_send(EncodeCommand::ForceKeyframe);
                        }
                    }
                    Ok(HostDatagramEvent::Ignored) => {}
                    Err(err) => tracing::debug!(%err, "ignoring malformed client datagram"),
                }
            }
            res = ctrl_fut => {
                let Ok(msg) = res else {
                    break;
                };
                match msg {
                    ControlMessage::DisplayConfigUpdate(mode) => {
                        let (reply_tx, reply_rx) = bounded(1);
                        if display_tx
                            .send(MainThreadDisplayCommand::Reconfigure {
                                mode,
                                reply: reply_tx,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        match reply_rx.recv().await {
                            Ok(Ok((bounds, frames))) => {
                                let _ = cmd_tx
                                    .send(EncodeCommand::Reconfigure { mode, bounds, frames })
                                    .await;
                            }
                            Ok(Err(err)) => {
                                tracing::error!(%err, "failed to reconfigure virtual display");
                                host.transport_mut().close(1011, &err);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    ControlMessage::RequestKeyframe(_) => {
                        let _ = cmd_tx.try_send(EncodeCommand::ForceKeyframe);
                    }
                    ControlMessage::Ping { nonce, sent_us }
                        if host.transport_mut().send_control(&ControlMessage::Pong { nonce, sent_us }).await.is_err() => {
                            break;
                        }
                    _ => {}
                }
            }
            res = ev_fut => {
                let Ok(event) = res else {
                    break;
                };
                match event {
                    PipelineEvent::CodecConfig { hvcc, display } => {
                        if host.publish_codec_config(hvcc, display, None).await.is_err() {
                            break;
                        }
                    }
                    PipelineEvent::VideoFrame { pts_us, is_keyframe, data } => {
                        if host
                            .send_video_frame_paced(pts_us, is_keyframe, is_keyframe, &data, |gap| async move {
                                async_io::Timer::after(gap).await;
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = display_tx.try_send(MainThreadDisplayCommand::SampleCursor {
                            reply: cursor_tx.clone(),
                        });
                    }
                    PipelineEvent::Failed(reason) => {
                        tracing::error!(%reason, "host encode pipeline stopped");
                        host.transport_mut().close(1011, &reason);
                        break;
                    }
                }
            }
            res = cursor_fut => {
                if let Ok((state, asset)) = res {
                    if let Some(new_asset) = asset {
                        last_cursor_asset = Some(new_asset);
                    }
                    if let Some(ref current) = last_cursor_asset
                        && host
                            .send_cursor_update(state.x_px, state.y_px, state.visible, current)
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
            }
        }
    }

    let _ = cmd_tx.try_send(EncodeCommand::Stop);
    host.transport_mut().close(0, "session ended");
    drop(dgram_reader);
    drop(ctrl_reader);
}

fn spawn_encode_worker(
    initial_mode: DisplayMode,
    initial_bounds: DisplayBounds,
    initial_frames: FrameStream,
    initial_bitrate_bps: u64,
    cmd_rx: Receiver<EncodeCommand>,
    ev_tx: Sender<PipelineEvent>,
) -> Result<(), std::io::Error> {
    thread::Builder::new()
        .name("homeroom-host-encode".to_owned())
        .spawn(move || {
            futures_lite::future::block_on(run_encode_worker(
                initial_mode,
                initial_bounds,
                initial_frames,
                initial_bitrate_bps,
                cmd_rx,
                ev_tx,
            ));
        })
        .map(|_| ())
}

async fn run_encode_worker(
    initial_mode: DisplayMode,
    initial_bounds: DisplayBounds,
    mut frames: FrameStream,
    initial_bitrate_bps: u64,
    cmd_rx: Receiver<EncodeCommand>,
    ev_tx: Sender<PipelineEvent>,
) {
    let mut mode = initial_mode;
    let mut encoder = match HostVideoEncoder::open(mode, initial_bitrate_bps) {
        Ok(enc) => enc,
        Err(err) => {
            let _ = ev_tx.send(PipelineEvent::Failed(err.to_string())).await;
            return;
        }
    };
    let mut injector = MacInputInjector::new(initial_bounds);
    let mut current_bitrate = initial_bitrate_bps;
    let mut force_keyframe = true;
    let start = Instant::now();

    loop {
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                EncodeCommand::Stop => return,
                EncodeCommand::ForceKeyframe => force_keyframe = true,
                EncodeCommand::SetBitrate(bps) => {
                    current_bitrate = bps;
                    if let Err(err) = encoder.set_bitrate(bps) {
                        tracing::debug!(%err, bps, "failed to adjust encoder bitrate");
                    }
                }
                EncodeCommand::InjectInput(applied) => injector.apply(&applied),
                EncodeCommand::Reconfigure {
                    mode: new_mode,
                    bounds,
                    frames: new_frames,
                } => match HostVideoEncoder::open(new_mode, current_bitrate) {
                    Ok(new_enc) => {
                        mode = new_mode;
                        encoder = new_enc;
                        injector.set_bounds(bounds);
                        frames = new_frames;
                        force_keyframe = true;
                    }
                    Err(err) => {
                        let _ = ev_tx.send(PipelineEvent::Failed(err.to_string())).await;
                        return;
                    }
                },
            }
        }

        let cmd_fut = cmd_rx.recv().fuse();
        let frame_fut = frames.next().fuse();
        futures_util::pin_mut!(cmd_fut, frame_fut);

        futures_util::select! {
            res = cmd_fut => {
                match res {
                    Ok(EncodeCommand::Stop) | Err(_) => return,
                    Ok(EncodeCommand::ForceKeyframe) => force_keyframe = true,
                    Ok(EncodeCommand::SetBitrate(bps)) => {
                        current_bitrate = bps;
                        let _ = encoder.set_bitrate(bps);
                    }
                    Ok(EncodeCommand::InjectInput(applied)) => injector.apply(&applied),
                    Ok(EncodeCommand::Reconfigure {
                        mode: new_mode,
                        bounds,
                        frames: new_frames,
                    }) => match HostVideoEncoder::open(new_mode, current_bitrate) {
                        Ok(new_enc) => {
                            mode = new_mode;
                            encoder = new_enc;
                            injector.set_bounds(bounds);
                            frames = new_frames;
                            force_keyframe = true;
                        }
                        Err(err) => {
                            let _ = ev_tx.send(PipelineEvent::Failed(err.to_string())).await;
                            return;
                        }
                    },
                }
            }
            maybe_frame = frame_fut => {
                let Some(frame) = maybe_frame else {
                    break;
                };
                if frame.width() != mode.pixel_width || frame.height() != mode.pixel_height {
                    // Discard stale pre-resize buffers queued before `update_config` completed.
                    continue;
                }
                match encoder.encode_pixel_buffer(&frame, force_keyframe) {
                    Ok(encoded) => {
                        force_keyframe = false;
                        if let Some(hvcc) = encoded.hvcc
                            && ev_tx
                                .send(PipelineEvent::CodecConfig { hvcc, display: mode })
                                .await
                                .is_err()
                        {
                            return;
                        }
                        let fallback_pts = start.elapsed();
                        for pkt in encoded.packets {
                            let pts = if pkt.pts.is_zero() {
                                fallback_pts
                            } else {
                                Duration::from_secs_f64(pkt.pts.as_secs_f64())
                            };
                            let pts_us = u32::try_from(pts.as_micros()).unwrap_or(u32::MAX);
                            if ev_tx
                                .try_send(PipelineEvent::VideoFrame {
                                    pts_us,
                                    is_keyframe: pkt.is_keyframe,
                                    data: pkt.data,
                                })
                                .is_err()
                            {
                                // Dropping a P-frame in an endless-GOP stream breaks
                                // downstream references; request an IDR on the next frame.
                                force_keyframe = true;
                            }
                        }
                    }
                    Err(err) => tracing::warn!(%err, "failed to encode captured pixel buffer"),
                }
            }
        }
    }
}
