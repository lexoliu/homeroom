//! macOS zero-copy HDR virtual display, ScreenCaptureKit capture, and
//! VideoToolbox low-latency HEVC Main10 encoding pipeline.
//!
//! Frames stay in `IOSurface`-backed `CVPixelBuffer` memory from
//! `waterkit-screen::DisplayStream` straight into
//! `waterkit-codec::Encoder::encode_pixel_buffer` with zero CPU copies.

use core::num::NonZeroU32;
use std::time::Duration;

use homeroom::protocol::DisplayMode;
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

use super::input::DisplayBounds;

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

/// Virtual display descriptor pixel ceiling in both axes (6K Pro Display XDR,
/// 5K Studio Display, 16" MacBook Pro Retina, and 13" iPad Pro in either
/// orientation) so enlarging a client window switches mode in place without
/// exceeding `max_pixels`.
const VIRTUAL_DISPLAY_MAX_PIXELS: u32 = 6144;

/// Builds a [`VirtualDisplayConfig`] sized so enlarging the window or rotating
/// between landscape and portrait fits inside `max_pixels` for in-place
/// [`VirtualDisplay::apply_mode`] updates.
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
    let max_dim = mode
        .pixel_width
        .max(mode.pixel_height)
        .max(VIRTUAL_DISPLAY_MAX_PIXELS);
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

/// Result of encoding one frame on the host.
#[derive(Debug)]
pub struct EncodedHostFrame {
    /// Out-of-band `hvcC` configuration emitted once after the first frame of this
    /// encoder instance, ready to pass to
    /// [`HostSession::publish_codec_config`](homeroom::session::HostSession::publish_codec_config).
    pub hvcc: Option<Vec<u8>>,
    /// Encoded access units produced for this input frame (normally 1 in `LowLatency` mode).
    pub packets: Vec<EncodedPacket>,
}

/// Stateful VideoToolbox hardware encoder tracking out-of-band `hvcC` publication.
#[derive(Debug)]
pub struct HostVideoEncoder {
    encoder: Encoder,
    display: DisplayMode,
    emitted_hvcc: bool,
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
    ) -> Result<Self, VideoPipelineError> {
        let cfg = display_mode_to_encoder_config(display, initial_bitrate_bps);
        let encoder = Encoder::open(cfg)?;
        let fps = u64::from(display.refresh_hz.max(1));
        Ok(Self {
            encoder,
            display,
            emitted_hvcc: false,
            frame_duration: Duration::from_nanos(1_000_000_000 / fps),
        })
    }

    /// Active [`DisplayMode`] this encoder is configured for.
    #[must_use]
    pub const fn display(&self) -> DisplayMode {
        self.display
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
        Ok(self.finish_encode(packets))
    }

    /// Encodes a CPU-resident 10-bit P010 frame (used for HDR hardware tests and
    /// synthetic sources).
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if encoding fails.
    pub fn encode_p010(
        &mut self,
        p010: &[u8],
        pts: Duration,
        force_keyframe: bool,
    ) -> Result<EncodedHostFrame, VideoPipelineError> {
        let opts = EncodeFrameOptions {
            pts: Some(pts),
            duration: Some(self.frame_duration),
            force_keyframe,
        };
        let packets = self.encoder.encode_p010(p010, opts)?;
        Ok(self.finish_encode(packets))
    }

    /// Encodes a CPU-resident 8-bit NV12 frame.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if encoding fails.
    pub fn encode_nv12(
        &mut self,
        nv12: &[u8],
        pts: Duration,
        force_keyframe: bool,
    ) -> Result<EncodedHostFrame, VideoPipelineError> {
        let opts = EncodeFrameOptions {
            pts: Some(pts),
            duration: Some(self.frame_duration),
            force_keyframe,
        };
        let packets = self.encoder.encode_nv12(nv12, opts)?;
        Ok(self.finish_encode(packets))
    }

    /// Flushes any buffered frames from the VideoToolbox encoder.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if flushing fails.
    pub fn flush(&mut self) -> Result<Vec<EncodedPacket>, VideoPipelineError> {
        Ok(self.encoder.flush()?)
    }

    fn finish_encode(&mut self, packets: Vec<EncodedPacket>) -> EncodedHostFrame {
        let hvcc = if !self.emitted_hvcc
            && let Some(hvcc) = self.encoder.codec_config()
        {
            self.emitted_hvcc = true;
            Some(hvcc)
        } else {
            None
        };
        EncodedHostFrame { hvcc, packets }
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
        let encoder = HostVideoEncoder::open(mode, initial_bitrate_bps)?;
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
        self.encoder = HostVideoEncoder::open(mode, bitrate_bps)?;
        self.mode = mode;
        Ok(self.bounds())
    }

    /// Updates target encoder bitrate live in response to GCC feedback.
    ///
    /// # Errors
    ///
    /// Returns [`VideoPipelineError::Codec`] if VideoToolbox rejects the update.
    pub fn set_bitrate(&mut self, bits_per_second: u64) -> Result<(), VideoPipelineError> {
        self.encoder.set_bitrate(bits_per_second)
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
            stream_width_px: f64::from(self.mode.pixel_width),
            stream_height_px: f64::from(self.mode.pixel_height),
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

    #[test]
    fn small_initial_window_still_reserves_headroom_for_enlarging_in_place() {
        let small = DisplayMode {
            pixel_width: 1600,
            pixel_height: 1054,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        };
        let vcfg = display_mode_to_virtual_config("Home Room", 42, small).expect("valid vcfg");
        assert_eq!(vcfg.mode().width().get(), 800);
        assert_eq!(vcfg.mode().height().get(), 527);
        const {
            assert!(VIRTUAL_DISPLAY_MAX_PIXELS >= 6016);
        }
    }

    #[test]
    #[ignore = "requires Apple VideoToolbox XPC; run with STOW_TEST_SANDBOX=off"]
    fn hardware_hevc_main10_pq_encode_fec_recovery_and_decode_roundtrip() {
        use homeroom::fec::{
            EncodedFrameShards, FecConfig, FecEncoder, FrameReassembler, ReassemblyEvent,
        };
        use homeroom::protocol::{VideoShardFlags, VideoShardHeader};
        use waterkit_codec::{DecodePacket, Decoder, DecoderConfig};

        let mode = DisplayMode {
            pixel_width: 640,
            pixel_height: 360,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        };
        let mut encoder = HostVideoEncoder::open(mode, 8_000_000).expect("open P010 HEVC encoder");

        // Build synthetic 10-bit P010 frames (Y: W*H u16, UV: W*(H/2) u16, MSB-aligned 10-bit).
        let y_samples = (mode.pixel_width * mode.pixel_height) as usize;
        let uv_samples = (mode.pixel_width * (mode.pixel_height / 2)) as usize;
        let mut p010 = vec![0u8; (y_samples + uv_samples) * 2];

        let mut fec = FecEncoder::new(FecConfig {
            max_datagram_payload: 1200,
            parity_ratio_bps: 2000,
            min_parity_shards: 2,
        })
        .expect("valid FEC config");
        let mut reassembler = FrameReassembler::new(3);
        reassembler.set_epoch(1);
        let mut shard_slab = EncodedFrameShards::default();

        let mut hvcc = None;
        let mut decoder: Option<Decoder> = None;
        let mut decoded_count = 0usize;

        for frame_idx in 0u32..5 {
            // Vary luma gradient each frame so P-frames carry real motion/delta.
            for (i, chunk) in p010[..y_samples * 2]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .enumerate()
            {
                #[allow(clippy::cast_possible_truncation)]
                let code10 = (64 + ((i + frame_idx as usize * 37) % 800)) as u16;
                let sample = code10 << 6;
                chunk.copy_from_slice(&sample.to_le_bytes());
            }
            for chunk in p010[y_samples * 2..].as_chunks_mut::<2>().0 {
                // Neutral 10-bit chroma (512 << 6 = 0x8000).
                chunk.copy_from_slice(&(512u16 << 6).to_le_bytes());
            }

            if frame_idx == 2 {
                encoder
                    .set_bitrate(12_000_000)
                    .expect("live bitrate update");
            }

            let pts = Duration::from_micros(u64::from(frame_idx) * 16_667);
            let encoded = encoder
                .encode_p010(&p010, pts, frame_idx == 0)
                .expect("encode P010 frame");
            if let Some(cfg) = encoded.hvcc {
                assert!(!cfg.is_empty());
                // ISO/IEC 14496-15 HEVCDecoderConfigurationRecord (`hvcC`):
                // byte 1[4:0] = general_profile_idc (2 = Main10),
                // byte 16[1:0] = chromaFormat (1 = 4:2:0),
                // byte 17[2:0] = bitDepthLumaMinus8 (2 = 10-bit),
                // byte 18[2:0] = bitDepthChromaMinus8 (2 = 10-bit).
                assert!(cfg.len() >= 23, "hvcC too short: {} bytes", cfg.len());
                assert_eq!(cfg[1] & 0x1f, 2, "expected HEVC Main10 profile in hvcC");
                assert_eq!(cfg[16] & 0x03, 1, "expected 4:2:0 chroma in hvcC");
                assert_eq!(cfg[17] & 0x07, 2, "expected 10-bit luma in hvcC");
                assert_eq!(cfg[18] & 0x07, 2, "expected 10-bit chroma in hvcC");
                hvcc = Some(cfg);
            }

            for pkt in encoded.packets {
                let Some(cfg) = hvcc.as_deref() else {
                    panic!("packet emitted before hvcC");
                };
                let dec = decoder.get_or_insert_with(|| {
                    Decoder::open(
                        DecoderConfig::new(CodecType::H265, mode.pixel_width, mode.pixel_height)
                            .codec_config(cfg)
                            .real_time(true),
                    )
                    .expect("open real-time HEVC Main10 decoder")
                });

                let flags = if pkt.is_keyframe {
                    VideoShardFlags::KEYFRAME
                } else {
                    VideoShardFlags::empty()
                };
                fec.encode_frame_into(
                    1,
                    frame_idx + 1,
                    frame_idx * 16_667,
                    flags,
                    &pkt.data,
                    &mut shard_slab,
                )
                .expect("FEC encode");

                // Simulate losing shard 0 of every block to prove real RS recovery on live HEVC AUs.
                for datagram in shard_slab.iter() {
                    let (hdr, _) = VideoShardHeader::decode(datagram).expect("valid header");
                    if hdr.shard_idx == 0 {
                        continue;
                    }
                    for ev in reassembler.ingest(datagram).expect("FEC ingest") {
                        if let ReassemblyEvent::Frame(rebuilt) = ev {
                            assert!(rebuilt.recovered_shards >= 1);
                            assert_eq!(rebuilt.payload, pkt.data);
                            for decoded in dec.decode(DecodePacket::new(
                                &rebuilt.payload,
                                Duration::from_micros(u64::from(rebuilt.pts_us)),
                            )) {
                                let frame = decoded.expect("hardware decode succeeded");
                                assert_eq!(frame.width(), mode.pixel_width);
                                assert_eq!(frame.height(), mode.pixel_height);
                                assert!(
                                    frame.io_surface().is_some(),
                                    "expected zero-copy IOSurface"
                                );
                                assert!(
                                    frame.cv_pixel_buffer().is_some(),
                                    "expected CVPixelBuffer handle"
                                );
                                decoded_count += 1;
                            }
                        }
                    }
                }
            }
        }

        let _ = encoder.flush().expect("flush encoder");
        assert!(hvcc.is_some(), "encoder never emitted hvcC");
        assert_eq!(decoded_count, 5, "expected all 5 10-bit PQ frames decoded");
    }
}
