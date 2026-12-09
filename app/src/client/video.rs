//! Zero-copy hardware HEVC decoding and HDR EDR presentation via WaterUI's
//! [`ExternalFrameView`] and `waterkit-codec`.
//!
//! On Apple platforms (iPadOS / macOS), [`ClientVideoDecoder`] decodes incoming
//! HEVC Main10 PQ (or NV12 SDR) access units to `IOSurface`-backed frames, and
//! [`ClientVideoPresenter::present_decoded`] imports those planes in place onto
//! WaterUI's GPU device via [`DecodedFrameUploader`] and publishes them as an
//! [`ExternalFrame`] with [`FrameColor::BT2020_PQ`] (or [`FrameColor::BT709_VIDEO`]).

use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use homeroom::protocol::DisplayMode;
use thiserror::Error;
use waterkit_codec::{
    CodecError, CodecType, DecodePacket, DecodedFrame, DecodedFrameUploader, Decoder, DecoderConfig,
};
use waterui::graphics::gpu::RetiredOutput;
use waterui::graphics::gpu::interop::{ExternalFrame, FrameColor, InvalidFrame};
use waterui::graphics::input::{SurfaceInputEvent, SurfaceInputHandling};
use waterui::graphics::{ExternalFrameSource, ExternalFrameView, FrameOutput};

/// Errors raised while decoding or presenting remote video frames on the client.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientVideoError {
    /// Hardware video decoder failed to open or decode a packet.
    #[error("video decoder error: {0}")]
    Codec(#[from] CodecError),
    /// Imported GPU plane textures failed WaterUI's external-frame contract.
    #[error("invalid external frame: {0}")]
    InvalidFrame(#[from] InvalidFrame),
    /// Presentation target was retired by the WaterUI host.
    #[error("presentation target retired")]
    Retired(#[from] RetiredOutput),
}

/// Real-time hardware HEVC decoder scoped to one [`DisplayMode`] and `codec_epoch`.
#[derive(Debug)]
pub struct ClientVideoDecoder {
    decoder: Decoder,
    codec_epoch: u16,
    display: DisplayMode,
}

impl ClientVideoDecoder {
    /// Opens a real-time hardware HEVC decoder configured from the host's
    /// out-of-band `hvcC` configuration record.
    ///
    /// # Errors
    ///
    /// Returns [`ClientVideoError::Codec`] if the decoder cannot be initialized.
    pub fn open(
        codec_epoch: u16,
        display: DisplayMode,
        hvcc: &[u8],
    ) -> Result<Self, ClientVideoError> {
        let cfg = DecoderConfig::new(CodecType::H265, display.pixel_width, display.pixel_height)
            .codec_config(hvcc)
            .real_time(true);
        let decoder = Decoder::open(cfg)?;
        Ok(Self {
            decoder,
            codec_epoch,
            display,
        })
    }

    /// Active codec epoch.
    #[must_use]
    pub const fn codec_epoch(&self) -> u16 {
        self.codec_epoch
    }

    /// Active negotiated [`DisplayMode`].
    #[must_use]
    pub const fn display(&self) -> DisplayMode {
        self.display
    }

    /// WaterUI [`FrameColor`] matching this stream's SDR or BT.2020 PQ HDR signal.
    #[must_use]
    pub const fn frame_color(&self) -> FrameColor {
        frame_color_for_display(self.display)
    }

    /// Decodes one reassembled HEVC access unit, ignoring stale epochs cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`ClientVideoError::Codec`] if hardware decoding fails.
    pub fn decode_access_unit(
        &mut self,
        codec_epoch: u16,
        access_unit: &[u8],
        pts: Duration,
    ) -> Result<Vec<DecodedFrame>, ClientVideoError> {
        if codec_epoch != self.codec_epoch {
            return Ok(Vec::new());
        }
        let mut frames = Vec::new();
        for frame in self.decoder.decode(DecodePacket::new(access_unit, pts)) {
            frames.push(frame?);
        }
        Ok(frames)
    }
}

/// Selects [`FrameColor::BT2020_PQ`] for 10-bit HDR streams and
/// [`FrameColor::BT709_VIDEO`] for 8-bit SDR streams.
#[must_use]
pub const fn frame_color_for_display(display: DisplayMode) -> FrameColor {
    if display.hdr_pq {
        FrameColor::BT2020_PQ
    } else {
        FrameColor::BT709_VIDEO
    }
}

/// Single-owner presenter held by the client decode worker.
///
/// Receives GPU presentation outputs over a lock-free channel from
/// [`RemoteDesktopSource::start`] and keeps [`DecodedFrameUploader`] unshared
/// while importing `IOSurface` planes onto WaterUI's GPU device.
#[derive(Debug)]
pub struct ClientVideoPresenter {
    output_rx: Receiver<FrameOutput>,
    output: Option<FrameOutput>,
    uploader: DecodedFrameUploader,
    /// Latest decoded frame cached when decode completes before the UI attaches
    /// its GPU [`FrameOutput`], flushed immediately on [`Self::flush_pending`].
    pending_frame: Option<(DecodedFrame, FrameColor)>,
}

impl ClientVideoPresenter {
    /// Checks for a newly attached GPU [`FrameOutput`] and immediately presents
    /// any cached first frame without waiting for the next network packet.
    ///
    /// # Errors
    ///
    /// Returns [`ClientVideoError`] if presenting the cached frame fails.
    pub fn flush_pending(&mut self) -> Result<bool, ClientVideoError> {
        self.drain_output_updates();
        if self.output.is_some()
            && let Some((decoded, color)) = self.pending_frame.take()
        {
            return self.present_now(decoded, color);
        }
        Ok(false)
    }

    fn drain_output_updates(&mut self) {
        while let Ok(next_output) = self.output_rx.try_recv() {
            self.output = Some(next_output);
            self.uploader = DecodedFrameUploader::new();
        }
    }

    /// Imports a hardware-decoded frame in place onto WaterUI's GPU device and
    /// publishes it to the single-slot mailbox.
    ///
    /// If the UI layer has not attached a GPU device yet, caches the latest
    /// decoded frame so it presents immediately once attached.
    ///
    /// # Errors
    ///
    /// Returns [`ClientVideoError::InvalidFrame`] or [`ClientVideoError::Retired`].
    pub fn present_decoded(
        &mut self,
        decoded: DecodedFrame,
        color: FrameColor,
    ) -> Result<bool, ClientVideoError> {
        self.drain_output_updates();
        if self.output.is_none() {
            self.pending_frame = Some((decoded, color));
            return Ok(false);
        }
        self.pending_frame = None;
        self.present_now(decoded, color)
    }

    fn present_now(
        &mut self,
        decoded: DecodedFrame,
        color: FrameColor,
    ) -> Result<bool, ClientVideoError> {
        let Some(output) = self.output.as_ref() else {
            self.pending_frame = Some((decoded, color));
            return Ok(false);
        };
        if output.is_retired() {
            self.output = None;
            self.pending_frame = Some((decoded, color));
            return Err(ClientVideoError::Retired(RetiredOutput));
        }

        #[cfg(target_vendor = "apple")]
        let attachments = decoded
            .cv_pixel_buffer()
            .map(waterui::graphics::gpu::interop::metal::VideoAttachments::from_pixel_buffer)
            .transpose()?;

        let gpu_frame = self
            .uploader
            .upload(decoded, output.device(), output.queue());
        #[cfg(target_vendor = "apple")]
        let mut external = ExternalFrame::yuv(
            gpu_frame.y_texture().clone(),
            gpu_frame.uv_texture().clone(),
            color,
        )?;
        #[cfg(target_vendor = "apple")]
        {
            external.attachments = attachments;
        }
        #[cfg(not(target_vendor = "apple"))]
        let external = ExternalFrame::yuv(
            gpu_frame.y_texture().clone(),
            gpu_frame.uv_texture().clone(),
            color,
        )?;

        output.present(external)?;
        Ok(true)
    }
}

/// `Send` output channel returned by [`RemoteDesktopSource::new`] so the
/// thread-local [`ClientVideoPresenter`] (whose GPU texture cache is `!Send`)
/// can be constructed directly on the dedicated decode thread.
#[derive(Debug)]
pub struct ClientVideoOutput {
    output_rx: Receiver<FrameOutput>,
}

impl ClientVideoOutput {
    /// Materializes the single-owner [`ClientVideoPresenter`] on the decode thread.
    #[must_use]
    pub fn into_presenter(self) -> ClientVideoPresenter {
        ClientVideoPresenter {
            output_rx: self.output_rx,
            output: None,
            uploader: DecodedFrameUploader::new(),
            pending_frame: None,
        }
    }
}

/// WaterUI [`ExternalFrameSource`] feeding the remote desktop layer.
pub struct RemoteDesktopSource {
    output_tx: Sender<FrameOutput>,
    on_attach: Option<Box<dyn Fn() + Send>>,
    hdr_pq: bool,
}

impl std::fmt::Debug for RemoteDesktopSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteDesktopSource")
            .field("hdr_pq", &self.hdr_pq)
            .finish_non_exhaustive()
    }
}

impl RemoteDesktopSource {
    /// Creates a matched `(source, output)` pair for one remote desktop view.
    #[must_use]
    pub fn new(hdr_pq: bool) -> (Self, ClientVideoOutput) {
        let (output_tx, output_rx) = mpsc::channel();
        (
            Self {
                output_tx,
                on_attach: None,
                hdr_pq,
            },
            ClientVideoOutput { output_rx },
        )
    }

    /// Registers a non-blocking wakeup callback invoked immediately when the
    /// UI attaches its GPU [`FrameOutput`].
    #[must_use]
    pub fn with_attach_wakeup(mut self, wakeup: impl Fn() + Send + 'static) -> Self {
        self.on_attach = Some(Box::new(wakeup));
        self
    }
}

impl ExternalFrameSource for RemoteDesktopSource {
    fn start(&mut self, output: FrameOutput) {
        let _ = self.output_tx.send(output);
        if let Some(wakeup) = &self.on_attach {
            wakeup();
        }
    }

    fn is_opaque(&self) -> bool {
        true
    }

    fn preferred_surface_hdr(&self) -> Option<bool> {
        Some(self.hdr_pq)
    }
}

/// Builds the interactive WaterUI remote-desktop view backed by `source` and
/// routed into `on_input`.
#[must_use]
pub fn remote_desktop_view<R>(
    source: RemoteDesktopSource,
    hdr_pq: bool,
    on_input: impl Fn(&SurfaceInputEvent) -> R + 'static,
) -> ExternalFrameView
where
    R: Into<SurfaceInputHandling>,
{
    let view = ExternalFrameView::new(source).on_input(on_input);
    if hdr_pq {
        view.prefer_hdr_surface()
    } else {
        view.prefer_sdr_surface()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_bt2020_pq_for_hdr_and_bt709_for_sdr() {
        let hdr = DisplayMode {
            pixel_width: 2752,
            pixel_height: 2064,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        };
        assert_eq!(frame_color_for_display(hdr), FrameColor::BT2020_PQ);

        let sdr = DisplayMode {
            hdr_pq: false,
            ..hdr
        };
        assert_eq!(frame_color_for_display(sdr), FrameColor::BT709_VIDEO);
    }

    #[test]
    fn remote_desktop_view_honors_hdr_preference() {
        let (source, _handle) = RemoteDesktopSource::new(true);
        let view = remote_desktop_view(source, true, |_| {});
        assert!(view.is_opaque());
        assert!(view.wants_input_events());
        assert_eq!(view.resolved_hdr_preference(), Some(true));
    }
}
