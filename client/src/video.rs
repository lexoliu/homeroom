//! Zero-copy hardware HEVC decoding and HDR EDR presentation via WaterUI's
//! [`ExternalFrameView`] and `waterkit-codec`.
//!
//! On Apple platforms (iPadOS / macOS), [`ClientVideoDecoder`] decodes incoming
//! HEVC Main10 PQ (or NV12 SDR) access units to `IOSurface`-backed frames, and
//! [`ClientVideoPresenter::present_decoded`] imports those planes in place onto
//! WaterUI's GPU device via [`DecodedFrameUploader`] and publishes them as an
//! [`ExternalFrame`] with [`FrameColor::BT2020_PQ`] (or [`FrameColor::BT709_VIDEO`]).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use homeroom::protocol::DisplayMode;
use thiserror::Error;
use waterkit_codec::{
    CodecError, CodecType, DecodePacket, DecodedFrame, DecodedFrameUploader, Decoder, DecoderConfig,
};
use waterui::graphics::gpu::RetiredOutput;
use waterui::graphics::gpu::interop::{ExternalFrame, FrameColor, InvalidFrame};
use waterui::graphics::input::SurfaceInputEvent;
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

#[derive(Debug, Default)]
struct OutputSlot {
    epoch: u64,
    output: Option<FrameOutput>,
}

/// Single-owner presenter held by the client decode worker.
///
/// Keeps `DecodedFrameUploader` unshared (zero lock held during IOSurface
/// import) while tracking GPU device replacements published by
/// [`RemoteDesktopSource::start`].
#[derive(Debug)]
pub struct ClientVideoPresenter {
    slot: Arc<Mutex<OutputSlot>>,
    uploader: DecodedFrameUploader,
    uploader_epoch: u64,
}

impl ClientVideoPresenter {
    /// Imports a hardware-decoded frame in place onto WaterUI's GPU device and
    /// publishes it to the single-slot mailbox.
    ///
    /// Returns `Ok(false)` if the UI layer has not attached a GPU device yet.
    ///
    /// # Errors
    ///
    /// Returns [`ClientVideoError::InvalidFrame`] or [`ClientVideoError::Retired`].
    pub fn present_decoded(
        &mut self,
        decoded: DecodedFrame,
        color: FrameColor,
    ) -> Result<bool, ClientVideoError> {
        let (epoch, output) = {
            let mut guard = self.slot.lock().expect("output slot mutex poisoned");
            let Some(output) = guard.output.clone() else {
                return Ok(false);
            };
            if output.is_retired() {
                guard.output = None;
                return Err(ClientVideoError::Retired(RetiredOutput));
            }
            (guard.epoch, output)
        };
        if epoch != self.uploader_epoch {
            self.uploader = DecodedFrameUploader::new();
            self.uploader_epoch = epoch;
        }
        let gpu_frame = self
            .uploader
            .upload(decoded, output.device(), output.queue());
        let external = ExternalFrame::yuv(
            gpu_frame.y_texture().clone(),
            gpu_frame.uv_texture().clone(),
            color,
        )?;
        output.present(external)?;
        Ok(true)
    }
}

/// WaterUI [`ExternalFrameSource`] feeding the remote desktop layer.
#[derive(Debug)]
pub struct RemoteDesktopSource {
    slot: Arc<Mutex<OutputSlot>>,
    hdr_pq: bool,
}

impl RemoteDesktopSource {
    /// Creates a matched `(source, presenter)` pair for one remote desktop view.
    #[must_use]
    pub fn new(hdr_pq: bool) -> (Self, ClientVideoPresenter) {
        let slot = Arc::new(Mutex::new(OutputSlot::default()));
        (
            Self {
                slot: Arc::clone(&slot),
                hdr_pq,
            },
            ClientVideoPresenter {
                slot,
                uploader: DecodedFrameUploader::new(),
                uploader_epoch: 0,
            },
        )
    }
}

impl ExternalFrameSource for RemoteDesktopSource {
    fn start(&mut self, output: FrameOutput) {
        let mut guard = self.slot.lock().expect("output slot mutex poisoned");
        guard.epoch = guard.epoch.wrapping_add(1);
        guard.output = Some(output);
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
pub fn remote_desktop_view(
    source: RemoteDesktopSource,
    hdr_pq: bool,
    on_input: impl Fn(&SurfaceInputEvent) + 'static,
) -> ExternalFrameView {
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
