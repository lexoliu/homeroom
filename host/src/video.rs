//! macOS zero-copy HDR virtual display, ScreenCaptureKit capture, and
//! VideoToolbox low-latency HEVC Main10 encoding pipeline.
//!
//! Frames stay in `IOSurface`-backed `CVPixelBuffer` memory from
//! `waterkit-screen::DisplayStream` straight into
//! `waterkit-codec::Encoder::encode_pixel_buffer` with zero CPU copies.

use core::num::NonZeroU32;
use std::time::Duration;

use homeroom::protocol::{ControlMessage, DisplayMode};
use thiserror::Error;
use waterkit_automation::{
    BackingScale, DisplayHost, DynamicRange, Error as AutomationError, RefreshRate, VirtualDisplay,
    VirtualDisplayConfig, VirtualDisplayMode,
};
use waterkit_codec::{
    CodecError, CodecType, EncodeFrameOptions, EncodedPacket, Encoder, EncoderConfig,
    InputPixelFormat, LatencyMode,
};
use waterkit_screen::{
    CaptureDynamicRange, DisplayStream, DisplayStreamConfig, Error as ScreenError, PixelBuffer,
    PixelFormat,
};
use waterkit_video_core::{
    ColorPrimaries, ColorRange, MatrixCoefficients, TransferFunction, VideoColorInfo,
};

use crate::input::DisplayBounds;

/// Errors raised while setting up or driving the macOS host video pipeline.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VideoPipelineError {
    /// Display mode dimensions or refresh rate are invalid.
    #[error("invalid display mode: {0}")]
    InvalidDisplayMode(&'static str),
    /// Creating or reconfiguring the virtual display failed.
    #[error("virtual display error: {0}")]
    VirtualDisplay(#[from] AutomationError),
    /// Opening or reconfiguring ScreenCaptureKit failed.
    #[error("screen capture error: {0}")]
    ScreenCapture(#[from] ScreenError),
    /// Opening or driving the VideoToolbox hardware encoder failed.
    #[error("video encoder error: {0}")]
    Codec(#[from] CodecError),
}

/// Maps a Home Room [`DisplayMode`] into a [`VirtualDisplayMode`] in points.
///
/// # Errors
///
/// Returns [`VideoPipelineError::InvalidDisplayMode`] if dimensions or refresh
/// rate are zero or out of range.
pub fn display_mode_to_virtual_mode(
    mode: DisplayMode,
) -> Result<VirtualDisplayMode, VideoPipelineError> {
    if mode.pixel_width == 0 || mode.pixel_height == 0 {
        return Err(VideoPipelineError::InvalidDisplayMode(
            "pixel dimensions must be non-zero",
        ));
    }
    let scale = if mode.scale_factor >= 1.5 {
        BackingScale::X2
    } else {
        BackingScale::X1
    };
    let factor = scale.factor();
    let width_pt = NonZeroU32::new(mode.pixel_width.div_ceil(factor)).ok_or(
        VideoPipelineError::InvalidDisplayMode("point width is zero"),
    )?;
    let height_pt = NonZeroU32::new(mode.pixel_height.div_ceil(factor)).ok_or(
        VideoPipelineError::InvalidDisplayMode("point height is zero"),
    )?;
    let refresh_rate = RefreshRate::new(f32::from(mode.refresh_hz))
        .map_err(|_| VideoPipelineError::InvalidDisplayMode("refresh_hz must be positive"))?;
    let dynamic_range = if mode.hdr_pq {
        DynamicRange::Hdr
    } else {
        DynamicRange::Sdr
    };

    Ok(VirtualDisplayMode::new(width_pt, height_pt)
        .scale(scale)
        .refresh_rate(refresh_rate)
        .dynamic_range(dynamic_range))
}

/// Builds a [`VirtualDisplayConfig`] sized so landscape/portrait rotation fits
/// inside `max_pixels` for in-place [`VirtualDisplay::apply_mode`] updates.
///
/// # Errors
///
/// Returns [`VideoPipelineError::InvalidDisplayMode`] if `mode` is invalid.
pub fn display_mode_to_virtual_config(
    name: impl Into<String>,
    serial: u32,
    mode: DisplayMode,
) -> Result<VirtualDisplayConfig, VideoPipelineError> {
    let vmode = display_mode_to_virtual_mode(mode)?;
    let max_dim = mode.pixel_width.max(mode.pixel_height);
    let max_px = NonZeroU32::new(max_dim).ok_or(VideoPipelineError::InvalidDisplayMode(
        "max pixel dim is zero",
    ))?;

    Ok(
        VirtualDisplayConfig::new(name, vmode.width(), vmode.height(), serial)
            .scale(vmode.scale_factor())
            .refresh_rate(vmode.rate())
            .dynamic_range(vmode.range())
            .max_pixels(max_px, max_px),
    )
}

/// Builds a [`DisplayStreamConfig`] with system cursor hidden (`shows_cursor = false`)
/// and 10-bit P010 canonical PQ HDR when [`DisplayMode::hdr_pq`] is enabled.
///
/// # Errors
///
/// Returns [`VideoPipelineError::InvalidDisplayMode`] if dimensions or refresh
/// rate are zero.
pub fn display_mode_to_stream_config(
    mode: DisplayMode,
) -> Result<DisplayStreamConfig, VideoPipelineError> {
    let width = NonZeroU32::new(mode.pixel_width).ok_or(VideoPipelineError::InvalidDisplayMode(
        "pixel_width is zero",
    ))?;
    let height = NonZeroU32::new(mode.pixel_height).ok_or(
        VideoPipelineError::InvalidDisplayMode("pixel_height is zero"),
    )?;
    let fps = NonZeroU32::new(u32::from(mode.refresh_hz))
        .ok_or(VideoPipelineError::InvalidDisplayMode("refresh_hz is zero"))?;

    let (pixel_format, dynamic_range) = if mode.hdr_pq {
        (
            PixelFormat::Ycbcr420TenBitVideo,
            CaptureDynamicRange::HdrCanonicalDisplay,
        )
    } else {
        (PixelFormat::Ycbcr420Video, CaptureDynamicRange::Sdr)
    };

    Ok(DisplayStreamConfig::new(width, height)
        .frame_rate(fps)
        .pixel_format(pixel_format)
        .dynamic_range(dynamic_range)
        .shows_cursor(false))
}

/// Builds a low-latency [`EncoderConfig`] for Apple VideoToolbox (`hevc.rtvc`),
/// using 10-bit P010 BT.2020 PQ Main10 when `mode.hdr_pq` is true, endless GOP,
/// and LTR support.
#[must_use]
pub fn display_mode_to_encoder_config(
    mode: DisplayMode,
    initial_bitrate_bps: u64,
) -> EncoderConfig {
    let (pixel_format, color) = if mode.hdr_pq {
        (
            InputPixelFormat::P010,
            VideoColorInfo {
                matrix: MatrixCoefficients::Bt2020NonConstantLuminance,
                primaries: ColorPrimaries::Bt2020,
                transfer: TransferFunction::Pq,
                range: ColorRange::Limited,
                content_light_level: None,
                dolby_vision: false,
            },
        )
    } else {
        (
            InputPixelFormat::Nv12,
            VideoColorInfo {
                matrix: MatrixCoefficients::Bt709,
                primaries: ColorPrimaries::Bt709,
                transfer: TransferFunction::Sdr,
                range: ColorRange::Limited,
                content_light_level: None,
                dolby_vision: false,
            },
        )
    };

    EncoderConfig::new(CodecType::H265, mode.pixel_width, mode.pixel_height)
        .pixel_format(pixel_format)
        .color(color)
        .latency_mode(LatencyMode::LowLatency)
        .bitrate(initial_bitrate_bps)
        .frame_rate(u32::from(mode.refresh_hz.max(1)))
        .enable_ltr(true)
}

/// Result of encoding one captured [`PixelBuffer`] on the host.
#[derive(Debug)]
pub struct EncodedHostFrame {
    /// Out-of-band `hvcC` configuration emitted once after the first frame of a
    /// codec epoch, ready to send on [`StreamKind::Control`](homeroom::protocol::StreamKind::Control).
    pub codec_config: Option<ControlMessage>,
    /// Encoded access units produced for this input frame (normally 1 in `LowLatency` mode).
    pub packets: Vec<EncodedPacket>,
}

/// Stateful VideoToolbox hardware encoder tracking `codec_epoch` and out-of-band `hvcC`.
#[derive(Debug)]
pub struct HostVideoEncoder {
    encoder: Encoder,
    display: DisplayMode,
    codec_epoch: u16,
    sent_codec_config: bool,
    frame_duration: Duration,
}

impl HostVideoEncoder {
    /// Opens a low-latency hardware HEVC encoder for `display` at `initial_bitrate_bps`.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if VideoToolbox rejects the configuration.
    pub fn open(
        display: DisplayMode,
        initial_bitrate_bps: u64,
        codec_epoch: u16,
    ) -> Result<Self, VideoPipelineError> {
        let cfg = display_mode_to_encoder_config(display, initial_bitrate_bps);
        let encoder = Encoder::open(cfg)?;
        let fps = u64::from(display.refresh_hz.max(1));
        Ok(Self {
            encoder,
            display,
            codec_epoch,
            sent_codec_config: false,
            frame_duration: Duration::from_nanos(1_000_000_000 / fps),
        })
    }

    /// Active codec epoch matching [`VideoShardHeader::codec_epoch`](homeroom::protocol::VideoShardHeader::codec_epoch).
    #[must_use]
    pub const fn codec_epoch(&self) -> u16 {
        self.codec_epoch
    }

    /// Updates target average bitrate live in response to congestion control feedback.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if VideoToolbox rejects the update.
    pub fn set_bitrate(&mut self, bits_per_second: u64) -> Result<(), VideoPipelineError> {
        self.encoder.set_bitrate(bits_per_second)?;
        Ok(())
    }

    /// Encodes a captured [`PixelBuffer`] directly from its `IOSurface`-backed
    /// `CVPixelBuffer` with zero CPU pixel copies.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if encoding fails.
    pub fn encode_pixel_buffer(
        &mut self,
        frame: &PixelBuffer,
        force_keyframe: bool,
    ) -> Result<EncodedHostFrame, VideoPipelineError> {
        let opts = EncodeFrameOptions {
            pts: Some(frame.presentation_time()),
            duration: Some(self.frame_duration),
            force_keyframe,
        };
        let packets = self
            .encoder
            .encode_pixel_buffer(frame.cv_pixel_buffer(), opts)?;
        let codec_config = if !self.sent_codec_config
            && let Some(hvcc) = self.encoder.codec_config()
        {
            self.sent_codec_config = true;
            Some(ControlMessage::CodecConfig {
                codec_epoch: self.codec_epoch,
                hvcc,
                display: self.display,
                hdr_metadata: None,
            })
        } else {
            None
        };
        Ok(EncodedHostFrame {
            codec_config,
            packets,
        })
    }
}

/// Full macOS host video pipeline owning the [`VirtualDisplay`],
/// [`DisplayStream`], and [`HostVideoEncoder`].
#[derive(Debug)]
pub struct HostDisplayPipeline {
    display: VirtualDisplay,
    stream: DisplayStream,
    encoder: HostVideoEncoder,
    mode: DisplayMode,
}

impl HostDisplayPipeline {
    /// Creates the virtual display, starts ScreenCaptureKit capture (without
    /// composited cursor), and opens the low-latency VideoToolbox encoder.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError`] if display creation, ScreenCaptureKit, or
    /// VideoToolbox setup fails.
    pub async fn start(
        name: impl Into<String>,
        serial: u32,
        mode: DisplayMode,
        initial_bitrate_bps: u64,
        host: &mut DisplayHost,
    ) -> Result<Self, VideoPipelineError> {
        let vcfg = display_mode_to_virtual_config(name, serial, mode)?;
        let display = VirtualDisplay::new(&vcfg, host)?;
        let scfg = display_mode_to_stream_config(mode)?;
        let mut stream = DisplayStream::new(display.id(), scfg).await?;
        stream.resume().await?;
        let encoder = HostVideoEncoder::open(mode, initial_bitrate_bps, 0)?;
        Ok(Self {
            display,
            stream,
            encoder,
            mode,
        })
    }

    /// Reconfigures display mode, capture stream, and encoder in place on
    /// client resize / rotation / HDR toggle without tearing down the virtual display.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError`] if mode switching or stream/encoder setup fails.
    pub async fn reconfigure(
        &mut self,
        mode: DisplayMode,
        bitrate_bps: u64,
    ) -> Result<DisplayBounds, VideoPipelineError> {
        let vmode = display_mode_to_virtual_mode(mode)?;
        self.display.apply_mode(vmode)?;
        let scfg = display_mode_to_stream_config(mode)?;
        self.stream.update_config(scfg).await?;
        let next_epoch = self.encoder.codec_epoch().wrapping_add(1);
        self.encoder = HostVideoEncoder::open(mode, bitrate_bps, next_epoch)?;
        self.mode = mode;
        Ok(self.bounds())
    }

    /// Current virtual display bounds in macOS global coordinates for input clamping
    /// and cursor observation.
    #[must_use]
    pub fn bounds(&self) -> DisplayBounds {
        let rect = self.display.bounds();
        DisplayBounds {
            origin_x: rect.x(),
            origin_y: rect.y(),
            width_pt: rect.width(),
            height_pt: rect.height(),
            scale_factor: f64::from(self.display.scale().factor()),
        }
    }

    /// Active [`DisplayMode`].
    #[must_use]
    pub const fn mode(&self) -> DisplayMode {
        self.mode
    }

    /// Cloned async stream of captured zero-copy [`PixelBuffer`]s.
    pub fn frames(&self) -> impl futures_core::Stream<Item = PixelBuffer> + Send + 'static {
        self.stream.frames()
    }

    /// Mutable access to the hardware encoder.
    pub fn encoder_mut(&mut self) -> &mut HostVideoEncoder {
        &mut self.encoder
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipad_pro_hdr_mode() -> DisplayMode {
        DisplayMode {
            pixel_width: 2752,
            pixel_height: 2064,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        }
    }

    #[test]
    fn maps_hdr_ipad_mode_to_virtual_display_and_p010_low_latency_encoder() {
        let mode = ipad_pro_hdr_mode();
        let vcfg = display_mode_to_virtual_config("Home Room", 42, mode).expect("valid vcfg");
        assert_eq!(vcfg.mode().width().get(), 1376);
        assert_eq!(vcfg.mode().height().get(), 1032);
        assert_eq!(vcfg.mode().scale_factor(), BackingScale::X2);
        assert_eq!(vcfg.mode().range(), DynamicRange::Hdr);

        let scfg = display_mode_to_stream_config(mode).expect("valid stream config");
        assert_eq!(
            scfg,
            DisplayStreamConfig::new(
                NonZeroU32::new(2752).expect("non-zero"),
                NonZeroU32::new(2064).expect("non-zero"),
            )
            .frame_rate(NonZeroU32::new(60).expect("non-zero"))
            .pixel_format(PixelFormat::Ycbcr420TenBitVideo)
            .dynamic_range(CaptureDynamicRange::HdrCanonicalDisplay)
            .shows_cursor(false)
        );

        let ecfg = display_mode_to_encoder_config(mode, 25_000_000);
        assert_eq!(ecfg.codec(), CodecType::H265);
        assert_eq!(ecfg.width(), 2752);
        assert_eq!(ecfg.height(), 2064);
        assert_eq!(ecfg.input_pixel_format(), InputPixelFormat::P010);
        assert_eq!(ecfg.latency(), LatencyMode::LowLatency);
        assert_eq!(ecfg.target_bitrate(), Some(25_000_000));
        assert_eq!(ecfg.target_frame_rate(), Some(60));
        assert_eq!(ecfg.max_keyframe_interval(), None);
        assert!(ecfg.ltr_enabled());
        assert_eq!(ecfg.color_info().transfer, TransferFunction::Pq);
        assert_eq!(ecfg.color_info().primaries, ColorPrimaries::Bt2020);
    }

    #[test]
    fn maps_sdr_mode_to_nv12_and_bt709() {
        let mode = DisplayMode {
            pixel_width: 1920,
            pixel_height: 1080,
            scale_factor: 1.0,
            refresh_hz: 60,
            hdr_pq: false,
        };
        let vmode = display_mode_to_virtual_mode(mode).expect("valid sdr mode");
        assert_eq!(vmode.scale_factor(), BackingScale::X1);
        assert_eq!(vmode.range(), DynamicRange::Sdr);

        let ecfg = display_mode_to_encoder_config(mode, 12_000_000);
        assert_eq!(ecfg.input_pixel_format(), InputPixelFormat::Nv12);
        assert_eq!(ecfg.color_info().transfer, TransferFunction::Sdr);
        assert_eq!(ecfg.color_info().primaries, ColorPrimaries::Bt709);
    }
}
