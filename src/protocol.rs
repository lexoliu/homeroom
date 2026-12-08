//! Wire protocol for Home Room v1 over WebTransport (HTTP/3 over QUIC).
//!
//! Two transport surfaces are used to eliminate head-of-line blocking:
//! - **Datagrams** carry latency-critical, loss-tolerant traffic with compact
//!   fixed binary headers: video shards with Reed-Solomon FEC (`0x01`),
//!   host-to-client cursor positions (`0x02`), client-to-host pointer/input
//!   packets with cumulative relative deltas and a sliding discrete event tail
//!   (`0x03`), and arrival-delay/loss feedback (`0x04`).
//! - **Streams** carry reliable, multiplexed control and bulk data prefixed by
//!   a 1-byte [`StreamKind`] tag followed by length-prefixed `postcard` frames
//!   (or raw bulk bytes for lazy clipboard payloads and dragged files).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// WebTransport endpoint path served by the Home Room host.
pub const WEBTRANSPORT_PATH: &str = "/homeroom/v1";

/// WebTransport application subprotocol negotiated via `wt-available-protocols` / `wt-protocol`.
pub const WEBTRANSPORT_SUBPROTOCOL: &str = "homeroom-v1";

/// Default UDP port on which the Home Room host serves HTTP/3 WebTransport over Tailscale.
///
/// Port 4433 avoids requiring privileged port binding on macOS while remaining
/// reachable directly over the tailnet (`https://<magicdns>:4433/homeroom/v1`).
pub const DEFAULT_WEBTRANSPORT_PORT: u16 = 4433;

/// Conservative maximum payload size for a single WebTransport datagram.
///
/// Tailscale WireGuard defaults to a 1280-byte MTU; subtracting IPv4/IPv6, UDP,
/// QUIC short header, AEAD tag, and the 1-byte HTTP/3 WebTransport Quarter
/// Stream ID leaves ~1222 bytes. 1200 bytes stays below the MTU with headroom
/// and keeps the video shard payload (1200 - 16 = 1184 bytes) 16-byte aligned
/// for NEON SIMD Reed-Solomon coding.
pub const DEFAULT_MAX_DATAGRAM_PAYLOAD: usize = 1200;

/// Fixed byte length of [`VideoShardHeader`].
pub const VIDEO_SHARD_HEADER_LEN: usize = 16;

/// Fixed byte length of [`CursorStateDatagram`].
pub const CURSOR_STATE_DATAGRAM_LEN: usize = 22;

/// Fixed byte length of [`FeedbackDatagram`].
pub const FEEDBACK_DATAGRAM_LEN: usize = 21;

/// Maximum serialized byte size accepted for a single control/metadata frame
/// (16 MiB, ample for high-DPI cursor assets while bounding untrusted reads).
pub const MAX_CONTROL_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Number of recent discrete input events re-sent in each [`InputDatagram`]
/// tail so up to `INPUT_REDUNDANCY_WINDOW - 1` consecutive packet drops recover
/// in 0 RTT without stalling subsequent keys or clicks.
pub const INPUT_REDUNDANCY_WINDOW: usize = 4;

/// Fixed-point sub-pixel scale for cumulative pointer deltas (`1 / 256` px).
pub const POINTER_DELTA_SUBPIXEL_SCALE: f32 = 256.0;

/// Errors returned while encoding or decoding wire messages.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The buffer is shorter than the required fixed header or declared length.
    #[error("truncated frame: expected at least {expected} bytes, got {actual}")]
    Truncated {
        /// Minimum required length.
        expected: usize,
        /// Actual bytes supplied.
        actual: usize,
    },
    /// Unknown leading datagram type tag.
    #[error("unknown datagram type tag 0x{0:02x}")]
    UnknownDatagramType(u8),
    /// Unknown leading stream type tag.
    #[error("unknown stream kind tag 0x{0:02x}")]
    UnknownStreamKind(u8),
    /// A video shard header violates FEC invariants.
    #[error("invalid video shard header: {0}")]
    InvalidVideoShard(&'static str),
    /// A control stream frame exceeds [`MAX_CONTROL_FRAME_LEN`].
    #[error("control frame too large ({size} bytes, max {max})")]
    FrameTooLarge {
        /// Declared payload size.
        size: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// `postcard` serialization or deserialization failed.
    #[error("wire codec error: {0}")]
    Codec(String),
}

/// First byte of every WebTransport datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DatagramKind {
    /// Video frame shard (data or Reed-Solomon parity).
    VideoShard = 0x01,
    /// Host-to-client local cursor coordinates and active asset id.
    CursorState = 0x02,
    /// Client-to-host cumulative pointer motion and redundant discrete input tail.
    Input = 0x03,
    /// Client-to-host arrival timestamps and loss/FEC telemetry for GCC rate control.
    Feedback = 0x04,
}

impl TryFrom<u8> for DatagramKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::VideoShard),
            0x02 => Ok(Self::CursorState),
            0x03 => Ok(Self::Input),
            0x04 => Ok(Self::Feedback),
            other => Err(ProtocolError::UnknownDatagramType(other)),
        }
    }
}

/// First byte of every WebTransport stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    /// Bidirectional session control, handshake, auth, and display/codec negotiation.
    Control = 0x10,
    /// Unidirectional host-to-client cursor bitmap cache updates.
    CursorAsset = 0x11,
    /// Bidirectional clipboard metadata offers (UTIs and change counts).
    ClipboardMeta = 0x12,
    /// Unidirectional lazy clipboard payload transfer.
    ClipboardPayload = 0x13,
    /// Unidirectional drag-and-drop file transfer.
    FileDrag = 0x14,
}

impl TryFrom<u8> for StreamKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x10 => Ok(Self::Control),
            0x11 => Ok(Self::CursorAsset),
            0x12 => Ok(Self::ClipboardMeta),
            0x13 => Ok(Self::ClipboardPayload),
            0x14 => Ok(Self::FileDrag),
            other => Err(ProtocolError::UnknownStreamKind(other)),
        }
    }
}

/// Bit flags carried in [`VideoShardHeader::flags`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct VideoShardFlags(u8);

impl VideoShardFlags {
    /// The frame is an IDR keyframe.
    pub const KEYFRAME: Self = Self(1 << 0);
    /// This shard is a Reed-Solomon parity shard (`shard_idx >= data_shards`).
    pub const PARITY: Self = Self(1 << 1);
    /// The frame is marked as a Long-Term Reference (LTR) recovery anchor.
    pub const LTR_REF: Self = Self(1 << 2);
    /// This FEC block is the final block of `frame_id`.
    pub const LAST_BLOCK: Self = Self(1 << 3);

    /// Empty flag set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Raw wire bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Constructs flags from raw wire bits, masking unknown reserved bits.
    #[must_use]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & 0x0f)
    }

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `other` are set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// 16-byte fixed little-endian header at the start of every `0x01` video datagram.
///
/// The exact 16-byte length keeps the immediately following shard payload
/// 16-byte aligned for AArch64 NEON SIMD Reed-Solomon operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VideoShardHeader {
    /// Frame and shard attributes.
    pub flags: VideoShardFlags,
    /// Codec configuration epoch; mismatches are dropped immediately on resize/reconfig.
    pub codec_epoch: u16,
    /// Monotonically increasing frame number within the session.
    pub frame_id: u32,
    /// Relative presentation timestamp in microseconds (wraps every ~71.6 minutes).
    pub pts_us: u32,
    /// FEC block index within `frame_id` (`0` for single-block frames).
    pub block_idx: u8,
    /// Shard index inside this block (`0..data_shards` = data, `data_shards..` = parity).
    pub shard_idx: u8,
    /// Number of original data shards `K` in this block (`1..=128`).
    pub data_shards: u8,
    /// Number of Reed-Solomon parity shards `P` in this block (`0..=127`).
    pub parity_shards: u8,
}

impl VideoShardHeader {
    /// Validates shard index and FEC counts.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidVideoShard`] if counts are out of range
    /// or inconsistent with `flags`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.data_shards == 0 || self.data_shards > 128 {
            return Err(ProtocolError::InvalidVideoShard(
                "data_shards must be in 1..=128",
            ));
        }
        let total = u16::from(self.data_shards) + u16::from(self.parity_shards);
        if total > 255 || u16::from(self.shard_idx) >= total {
            return Err(ProtocolError::InvalidVideoShard(
                "shard_idx exceeds data_shards + parity_shards",
            ));
        }
        let is_parity = self.shard_idx >= self.data_shards;
        if is_parity != self.flags.contains(VideoShardFlags::PARITY) {
            return Err(ProtocolError::InvalidVideoShard(
                "PARITY flag does not match shard_idx",
            ));
        }
        Ok(())
    }

    /// Encodes the header into a 16-byte array.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; VIDEO_SHARD_HEADER_LEN] {
        let epoch = self.codec_epoch.to_le_bytes();
        let frame = self.frame_id.to_le_bytes();
        let pts = self.pts_us.to_le_bytes();
        [
            DatagramKind::VideoShard as u8,
            self.flags.bits(),
            epoch[0],
            epoch[1],
            frame[0],
            frame[1],
            frame[2],
            frame[3],
            pts[0],
            pts[1],
            pts[2],
            pts[3],
            self.block_idx,
            self.shard_idx,
            self.data_shards,
            self.parity_shards,
        ]
    }

    /// Decodes the header from the front of `buf`, returning `(header, payload)`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if `buf` is too short, has the wrong type tag,
    /// or fails invariant validation.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), ProtocolError> {
        if buf.len() < VIDEO_SHARD_HEADER_LEN {
            return Err(ProtocolError::Truncated {
                expected: VIDEO_SHARD_HEADER_LEN,
                actual: buf.len(),
            });
        }
        if buf[0] != DatagramKind::VideoShard as u8 {
            return Err(ProtocolError::UnknownDatagramType(buf[0]));
        }
        let header = Self {
            flags: VideoShardFlags::from_bits_truncate(buf[1]),
            codec_epoch: u16::from_le_bytes([buf[2], buf[3]]),
            frame_id: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            pts_us: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            block_idx: buf[12],
            shard_idx: buf[13],
            data_shards: buf[14],
            parity_shards: buf[15],
        };
        header.validate()?;
        Ok((header, &buf[VIDEO_SHARD_HEADER_LEN..]))
    }
}

/// Host-to-client local cursor state datagram (`0x02`, 22 bytes).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CursorStateDatagram {
    /// Monotonic cursor sequence number; older out-of-order datagrams are ignored.
    pub seq: u32,
    /// Content-hashed cursor image identifier previously sent on [`StreamKind::CursorAsset`].
    pub cursor_id: u64,
    /// Cursor X position in display pixels.
    pub x_px: f32,
    /// Cursor Y position in display pixels.
    pub y_px: f32,
    /// Whether the cursor should be drawn.
    pub visible: bool,
}

impl CursorStateDatagram {
    /// Encodes into a fixed 22-byte datagram.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; CURSOR_STATE_DATAGRAM_LEN] {
        let mut out = [0u8; CURSOR_STATE_DATAGRAM_LEN];
        out[0] = DatagramKind::CursorState as u8;
        out[1..5].copy_from_slice(&self.seq.to_le_bytes());
        out[5..13].copy_from_slice(&self.cursor_id.to_le_bytes());
        out[13..17].copy_from_slice(&self.x_px.to_le_bytes());
        out[17..21].copy_from_slice(&self.y_px.to_le_bytes());
        out[21] = u8::from(self.visible);
        out
    }

    /// Decodes a fixed 22-byte cursor state datagram.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if `buf` is truncated or has the wrong tag.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < CURSOR_STATE_DATAGRAM_LEN {
            return Err(ProtocolError::Truncated {
                expected: CURSOR_STATE_DATAGRAM_LEN,
                actual: buf.len(),
            });
        }
        if buf[0] != DatagramKind::CursorState as u8 {
            return Err(ProtocolError::UnknownDatagramType(buf[0]));
        }
        Ok(Self {
            seq: u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
            cursor_id: u64::from_le_bytes([
                buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12],
            ]),
            x_px: f32::from_le_bytes([buf[13], buf[14], buf[15], buf[16]]),
            y_px: f32::from_le_bytes([buf[17], buf[18], buf[19], buf[20]]),
            visible: (buf[21] & 1) != 0,
        })
    }
}

/// Client-to-host arrival timing and recovery telemetry (`0x04`, 21 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedbackDatagram {
    /// Most recent `frame_id` whose last shard arrived at the client.
    pub echo_frame_id: u32,
    /// Host send timestamp in relative microseconds (echoed from video header).
    pub host_tx_us: u32,
    /// Client arrival timestamp in relative microseconds.
    pub client_rx_us: u32,
    /// Number of shards recovered via Reed-Solomon since the previous feedback.
    pub fec_recovered_shards: u16,
    /// `0` if none, otherwise the latest frame that failed FEC recovery (triggers LTR/IDR).
    pub unrecoverable_frame_id: u32,
    /// Observed shard loss rate in permille (`0..=1000`).
    pub loss_permille: u16,
}

impl FeedbackDatagram {
    /// Encodes into a fixed 21-byte datagram.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FEEDBACK_DATAGRAM_LEN] {
        let mut out = [0u8; FEEDBACK_DATAGRAM_LEN];
        out[0] = DatagramKind::Feedback as u8;
        out[1..5].copy_from_slice(&self.echo_frame_id.to_le_bytes());
        out[5..9].copy_from_slice(&self.host_tx_us.to_le_bytes());
        out[9..13].copy_from_slice(&self.client_rx_us.to_le_bytes());
        out[13..15].copy_from_slice(&self.fec_recovered_shards.to_le_bytes());
        out[15..19].copy_from_slice(&self.unrecoverable_frame_id.to_le_bytes());
        out[19..21].copy_from_slice(&self.loss_permille.to_le_bytes());
        out
    }

    /// Decodes a fixed 21-byte feedback datagram.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if `buf` is truncated or has the wrong tag.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < FEEDBACK_DATAGRAM_LEN {
            return Err(ProtocolError::Truncated {
                expected: FEEDBACK_DATAGRAM_LEN,
                actual: buf.len(),
            });
        }
        if buf[0] != DatagramKind::Feedback as u8 {
            return Err(ProtocolError::UnknownDatagramType(buf[0]));
        }
        Ok(Self {
            echo_frame_id: u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
            host_tx_us: u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
            client_rx_us: u32::from_le_bytes([buf[9], buf[10], buf[11], buf[12]]),
            fec_recovered_shards: u16::from_le_bytes([buf[13], buf[14]]),
            unrecoverable_frame_id: u32::from_le_bytes([buf[15], buf[16], buf[17], buf[18]]),
            loss_permille: u16::from_le_bytes([buf[19], buf[20]]),
        })
    }
}

/// Phase of a continuous trackpad/scroll or gesture sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GesturePhase {
    /// Non-phased discrete wheel click.
    None,
    /// Fingers touched down / gesture started.
    Began,
    /// Gesture moved.
    Changed,
    /// Fingers lifted cleanly.
    Ended,
    /// Gesture cancelled by the OS.
    Cancelled,
    /// Momentum coasting phase after lift.
    Momentum,
}

/// Mouse/trackpad button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PointerButton {
    /// Primary (left) button.
    Primary,
    /// Secondary (right) button.
    Secondary,
    /// Middle button.
    Middle,
    /// Additional mouse button (`3..`).
    Other(u8),
}

/// Discrete or phased input event carried inside [`InputDatagram`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum InputEvent {
    /// Keyboard press or release using USB HID Usage Page 0x07 usage code.
    Key {
        /// USB HID keyboard usage code.
        hid_usage: u16,
        /// `true` on key down, `false` on key up.
        pressed: bool,
        /// Modifier bitmask (bit0=Shift, bit1=Ctrl, bit2=Alt/Opt, bit3=Meta/Cmd).
        modifiers: u8,
    },
    /// Pointer button transition.
    PointerButton {
        /// Which button changed state.
        button: PointerButton,
        /// `true` on press, `false` on release.
        pressed: bool,
    },
    /// Pixel-precise scroll delta with trackpad phase.
    Scroll {
        /// Horizontal scroll in points.
        dx: f32,
        /// Vertical scroll in points.
        dy: f32,
        /// Trackpad/scroll phase.
        phase: GesturePhase,
    },
    /// Trackpad/touchscreen pinch magnification delta.
    Pinch {
        /// Incremental magnification factor.
        magnification: f32,
        /// Gesture phase.
        phase: GesturePhase,
    },
    /// Trackpad rotation delta in degrees.
    Rotate {
        /// Incremental rotation angle in degrees.
        degrees: f32,
        /// Gesture phase.
        phase: GesturePhase,
    },
    /// Apple Pencil / stylus tablet sample mapped to CGEvent tablet fields.
    Pencil {
        /// X coordinate in display pixels.
        x_px: f32,
        /// Y coordinate in display pixels.
        y_px: f32,
        /// Normalized tip pressure (`0.0..=1.0`).
        pressure: f32,
        /// X tilt (`-1.0..=1.0`).
        tilt_x: f32,
        /// Y tilt (`-1.0..=1.0`).
        tilt_y: f32,
        /// Whether the tip is contacting the surface.
        in_contact: bool,
    },
}

/// Monotonically numbered discrete input event for 0-RTT loss recovery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SequencedInputEvent {
    /// Monotonically increasing per-event sequence number (starts at 1).
    pub input_seq: u32,
    /// The input payload.
    pub event: InputEvent,
}

/// Client-to-host low-latency input datagram (`0x03`).
///
/// Relative pointer deltas are carried as wrapping cumulative 1/256-pixel
/// counters so lost packets cause zero cursor drift; discrete events carry the
/// last [`INPUT_REDUNDANCY_WINDOW`] events so single/double/triple drops
/// recover in 0 RTT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputDatagram {
    /// Monotonic datagram sequence number.
    pub seq: u32,
    /// Cumulative relative pointer X displacement in `1/256` px fixed-point.
    pub acc_dx_256: i32,
    /// Cumulative relative pointer Y displacement in `1/256` px fixed-point.
    pub acc_dy_256: i32,
    /// Optional absolute pointer position `(x_px, y_px)` when pointer is unlocked.
    pub absolute_pos: Option<(f32, f32)>,
    /// Sliding window of the most recent discrete input events.
    pub recent_events: Vec<SequencedInputEvent>,
}

impl InputDatagram {
    /// Encodes this input datagram with its leading `0x03` tag.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::Codec`] if `postcard` serialization fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut buf = Vec::with_capacity(64);
        buf.push(DatagramKind::Input as u8);
        let body =
            postcard::to_allocvec(self).map_err(|err| ProtocolError::Codec(err.to_string()))?;
        buf.extend_from_slice(&body);
        Ok(buf)
    }

    /// Decodes an input datagram including its leading `0x03` tag.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if `buf` is empty, has the wrong tag, or fails
    /// deserialization.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        let (&tag, rest) = buf.split_first().ok_or(ProtocolError::Truncated {
            expected: 1,
            actual: 0,
        })?;
        if tag != DatagramKind::Input as u8 {
            return Err(ProtocolError::UnknownDatagramType(tag));
        }
        postcard::from_bytes(rest).map_err(|err| ProtocolError::Codec(err.to_string()))
    }
}

/// Sender-side accumulator that builds [`InputDatagram`] packets with
/// cumulative pointer counters and a sliding tail of recent discrete events.
#[derive(Debug, Default)]
pub struct InputSenderState {
    next_datagram_seq: u32,
    next_input_seq: u32,
    acc_dx_256: i32,
    acc_dy_256: i32,
    frac_x: f32,
    frac_y: f32,
    recent: Vec<SequencedInputEvent>,
}

impl InputSenderState {
    /// Creates a fresh sender state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accumulates relative pointer motion in pixels (preserving sub-pixel fractions).
    pub fn add_relative_motion(&mut self, dx_px: f32, dy_px: f32) {
        let sx = dx_px * POINTER_DELTA_SUBPIXEL_SCALE + self.frac_x;
        let sy = dy_px * POINTER_DELTA_SUBPIXEL_SCALE + self.frac_y;
        let ix = sx.trunc();
        let iy = sy.trunc();
        self.frac_x = sx - ix;
        self.frac_y = sy - iy;
        // Sub-pixel increments per sample easily fit in i32.
        #[allow(clippy::cast_possible_truncation)]
        {
            self.acc_dx_256 = self.acc_dx_256.wrapping_add(ix as i32);
            self.acc_dy_256 = self.acc_dy_256.wrapping_add(iy as i32);
        }
    }

    /// Appends a discrete event into the sliding redundancy tail.
    pub fn push_event(&mut self, event: InputEvent) {
        self.next_input_seq = self.next_input_seq.wrapping_add(1);
        if self.next_input_seq == 0 {
            self.next_input_seq = 1;
        }
        self.recent.push(SequencedInputEvent {
            input_seq: self.next_input_seq,
            event,
        });
        if self.recent.len() > INPUT_REDUNDANCY_WINDOW {
            let excess = self.recent.len() - INPUT_REDUNDANCY_WINDOW;
            self.recent.drain(..excess);
        }
    }

    /// Produces the next [`InputDatagram`] snapshot to send over WebTransport.
    pub fn build_datagram(&mut self, absolute_pos: Option<(f32, f32)>) -> InputDatagram {
        self.next_datagram_seq = self.next_datagram_seq.wrapping_add(1);
        InputDatagram {
            seq: self.next_datagram_seq,
            acc_dx_256: self.acc_dx_256,
            acc_dy_256: self.acc_dy_256,
            absolute_pos,
            recent_events: self.recent.clone(),
        }
    }
}

/// Output produced when the host ingests an [`InputDatagram`].
#[derive(Debug, Clone, PartialEq)]
pub struct AppliedInput {
    /// Net relative pointer delta `(dx_px, dy_px)` since the previous accepted datagram.
    pub relative_delta_px: (f32, f32),
    /// Latest absolute pointer position, if reported.
    pub absolute_pos: Option<(f32, f32)>,
    /// Newly observed discrete events in strictly increasing `input_seq` order.
    pub new_events: Vec<InputEvent>,
    /// Number of discrete events permanently lost because a burst exceeded the redundancy window.
    pub lost_events: u32,
}

/// Host-side deduplicator for incoming [`InputDatagram`] packets.
#[derive(Debug, Default)]
pub struct InputDeduplicator {
    initialized: bool,
    last_datagram_seq: u32,
    last_acc_dx_256: i32,
    last_acc_dy_256: i32,
    last_input_seq: u32,
}

impl InputDeduplicator {
    /// Creates a fresh deduplicator for a new session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes an incoming [`InputDatagram`], returning `None` if it arrived
    /// older than the latest already-applied datagram.
    pub fn ingest(&mut self, pkt: &InputDatagram) -> Option<AppliedInput> {
        if self.initialized && !seq_is_newer(pkt.seq, self.last_datagram_seq) {
            return None;
        }
        let (dx_256, dy_256) = if self.initialized {
            (
                pkt.acc_dx_256.wrapping_sub(self.last_acc_dx_256),
                pkt.acc_dy_256.wrapping_sub(self.last_acc_dy_256),
            )
        } else {
            (pkt.acc_dx_256, pkt.acc_dy_256)
        };
        self.initialized = true;
        self.last_datagram_seq = pkt.seq;
        self.last_acc_dx_256 = pkt.acc_dx_256;
        self.last_acc_dy_256 = pkt.acc_dy_256;

        let mut new_events = Vec::new();
        let mut lost_events = 0u32;
        for item in &pkt.recent_events {
            if seq_is_newer(item.input_seq, self.last_input_seq) {
                if self.last_input_seq != 0 {
                    let gap = item.input_seq.wrapping_sub(self.last_input_seq);
                    if gap > 1 {
                        lost_events = lost_events.saturating_add(gap - 1);
                    }
                }
                self.last_input_seq = item.input_seq;
                new_events.push(item.event.clone());
            }
        }

        #[allow(clippy::cast_precision_loss)]
        let relative_delta_px = (
            dx_256 as f32 / POINTER_DELTA_SUBPIXEL_SCALE,
            dy_256 as f32 / POINTER_DELTA_SUBPIXEL_SCALE,
        );

        Some(AppliedInput {
            relative_delta_px,
            absolute_pos: pkt.absolute_pos,
            new_events,
            lost_events,
        })
    }
}

/// Serial-number arithmetic comparison (`a > b` modulo `2^32`).
#[must_use]
pub const fn seq_is_newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < (1u32 << 31)
}

/// How the authentication challenge binds to the WebTransport TLS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthBindingKind {
    /// Native client binds using RFC 5705 QUIC TLS exporter material + host nonce.
    TlsExporter,
    /// Browser WebTransport client binds using leaf TLS certificate SHA-256 + host nonce.
    CertBound,
}

/// Cryptographic signature algorithm used for client authentication.
///
/// Designed for algorithm agility so post-quantum ML-DSA signatures can be
/// layered or substituted alongside platform ES256 passkeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// WebAuthn / Passkey ECDSA P-256 with SHA-256 (COSE alg `-7`).
    Es256,
    /// NIST FIPS 204 ML-DSA-65 post-quantum signature.
    MlDsa65,
    /// Hybrid ES256 passkey assertion paired with an ML-DSA-65 signature.
    HybridEs256MlDsa65,
}

/// Client display parameters requested for the host's virtual display.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DisplayMode {
    /// Physical pixel width (e.g. `2752` for 13" iPad Pro).
    pub pixel_width: u32,
    /// Physical pixel height (e.g. `2064` for 13" iPad Pro).
    pub pixel_height: u32,
    /// Backing scale factor (e.g. `2.0` for HiDPI).
    pub scale_factor: f32,
    /// Target refresh rate in Hz (e.g. `60` or `120`).
    pub refresh_hz: u16,
    /// Whether the client can decode and display 10-bit PQ HDR.
    pub hdr_pq: bool,
}

/// Out-of-band HDR static metadata carried alongside `hvcC`.
///
/// VideoToolbox does not emit mastering-display or CLL SEI in-band, so the
/// session transmits these values on the reliable control stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HdrMetadata {
    /// Raw 24-byte SMPTE ST 2086 Mastering Display Color Volume payload.
    pub mastering_display_color_volume: Vec<u8>,
    /// Raw 4-byte CTA-861.3 Content Light Level Info payload.
    pub content_light_level_info: Vec<u8>,
}

/// Why the client is requesting an immediate recovery frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyframeReason {
    /// Initial stream startup or decoder reset.
    Initial,
    /// FEC could not reconstruct a lost frame; LTR fallback preferred if available.
    PacketLoss {
        /// Last frame id that could not be recovered.
        lost_frame_id: u32,
    },
    /// Client display or codec epoch changed.
    Reconfigure,
}

/// Messages exchanged on the bidirectional [`StreamKind::Control`] stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlMessage {
    /// First message sent by the client after opening the control stream.
    ClientHello {
        /// Protocol version (`PROTOCOL_VERSION`).
        protocol_version: u16,
        /// Preferred session binding mode.
        binding_kind: AuthBindingKind,
        /// Signature algorithms the client can produce.
        supported_algorithms: Vec<SignatureAlgorithm>,
        /// Desired virtual display geometry and capabilities.
        display: DisplayMode,
        /// Maximum datagram payload size the client will accept.
        max_datagram_payload: u16,
    },
    /// Host reply carrying the per-connection challenge nonce and active cert digest.
    ServerHello {
        /// Negotiated protocol version.
        protocol_version: u16,
        /// Selected binding mode.
        binding_kind: AuthBindingKind,
        /// Relying Party ID (e.g. `homeroom.lightzen.dev`).
        rp_id: String,
        /// Fresh 32-byte random host nonce for this connection.
        host_nonce: [u8; 32],
        /// SHA-256 digest of the host's leaf TLS certificate.
        leaf_cert_sha256: [u8; 32],
        /// Allowed credential IDs registered on this host.
        allowed_credential_ids: Vec<Vec<u8>>,
    },
    /// Client Passkey (and optional post-quantum) authentication response.
    AuthAssertion {
        /// Signature algorithm used.
        algorithm: SignatureAlgorithm,
        /// WebAuthn credential identifier.
        credential_id: Vec<u8>,
        /// Raw `authenticatorData` bytes.
        authenticator_data: Vec<u8>,
        /// Raw `clientDataJSON` bytes.
        client_data_json: Vec<u8>,
        /// Primary signature bytes (ASN.1 DER for ES256).
        signature: Vec<u8>,
        /// Optional secondary post-quantum signature for hybrid mode.
        pq_signature: Option<Vec<u8>>,
    },
    /// Host authentication verdict.
    AuthResult {
        /// `true` if authentication succeeded and media streaming may begin.
        accepted: bool,
        /// Human-readable rejection reason when `accepted` is `false`.
        reason: Option<String>,
        /// Active virtual display mode created by the host when accepted.
        active_display: Option<DisplayMode>,
    },
    /// Out-of-band HEVC decoder configuration (`hvcC`) and optional HDR metadata.
    CodecConfig {
        /// Monotonic epoch matching [`VideoShardHeader::codec_epoch`].
        codec_epoch: u16,
        /// Raw ISO/IEC 14496-15 `hvcC` configuration record.
        hvcc: Vec<u8>,
        /// Active display mode for this epoch.
        display: DisplayMode,
        /// Optional static HDR metadata when `display.hdr_pq` is true.
        hdr_metadata: Option<HdrMetadata>,
    },
    /// Dynamic display resize / refresh rate / HDR change request from client.
    DisplayConfigUpdate(DisplayMode),
    /// Client request for an immediate LTR recovery frame or IDR keyframe.
    RequestKeyframe(KeyframeReason),
    /// Round-trip latency probe.
    Ping {
        /// Echoed nonce.
        nonce: u64,
        /// Sender monotonic timestamp in microseconds.
        sent_us: u64,
    },
    /// Reply to [`ControlMessage::Ping`].
    Pong {
        /// Echoed nonce.
        nonce: u64,
        /// Original sender timestamp.
        sent_us: u64,
    },
}

/// Pixel encoding for a cached cursor asset on [`StreamKind::CursorAsset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CursorImageFormat {
    /// Straight-alpha 8-bit RGBA (`width * height * 4` bytes).
    Rgba8,
    /// PNG-compressed bitmap for large custom cursors.
    Png,
}

/// Cursor bitmap sent once per unique `cursor_id` on [`StreamKind::CursorAsset`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CursorAssetMessage {
    /// Content hash referenced by [`CursorStateDatagram::cursor_id`].
    pub cursor_id: u64,
    /// Bitmap width in pixels.
    pub width: u16,
    /// Bitmap height in pixels.
    pub height: u16,
    /// Hotspot X in bitmap pixels.
    pub hotspot_x: f32,
    /// Hotspot Y in bitmap pixels.
    pub hotspot_y: f32,
    /// Image payload format.
    pub format: CursorImageFormat,
    /// Encoded image bytes.
    pub data: Vec<u8>,
}

/// One UTI representation advertised by a clipboard item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardTypeOffer {
    /// Apple Uniform Type Identifier (e.g. `public.utf8-plain-text`, `public.png`).
    pub uti: String,
    /// Known byte size if available without eagerly materializing the payload.
    pub byte_len: Option<u64>,
}

/// Metadata for a single pasteboard item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardItemMeta {
    /// Offered representations in priority order.
    pub offers: Vec<ClipboardTypeOffer>,
}

/// Metadata message exchanged on [`StreamKind::ClipboardMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardMetaMessage {
    /// Announces a new local clipboard state without sending large payloads.
    Offer {
        /// Monotonic pasteboard change token for echo suppression.
        change_count: u64,
        /// Items currently on the pasteboard.
        items: Vec<ClipboardItemMeta>,
    },
    /// Requests lazy delivery of one item representation over [`StreamKind::ClipboardPayload`].
    Fetch {
        /// Target change token.
        change_count: u64,
        /// Zero-based item index.
        item_index: u32,
        /// Requested UTI.
        uti: String,
    },
}

/// Leading header sent on a dedicated [`StreamKind::ClipboardPayload`] or
/// [`StreamKind::FileDrag`] unidirectional stream before raw payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BulkTransferHeader {
    /// Lazy clipboard representation bytes.
    ClipboardPayload {
        /// Change token being fulfilled.
        change_count: u64,
        /// Item index.
        item_index: u32,
        /// Representation UTI.
        uti: String,
        /// Exact payload byte length following this header.
        total_bytes: u64,
    },
    /// File transferred during cross-device drag-and-drop.
    FileDrag {
        /// Unique drag transfer identifier.
        transfer_id: u64,
        /// Suggested leaf filename (sanitized by the receiver).
        file_name: String,
        /// Representation UTI.
        uti: String,
        /// Exact byte length following this header.
        total_bytes: u64,
    },
}

/// Encodes any `Serialize` stream message with a 4-byte little-endian length prefix.
///
/// # Errors
///
/// Returns [`ProtocolError::FrameTooLarge`] or [`ProtocolError::Codec`].
pub fn encode_length_prefixed<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
    let payload =
        postcard::to_allocvec(msg).map_err(|err| ProtocolError::Codec(err.to_string()))?;
    if payload.len() > MAX_CONTROL_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            size: payload.len(),
            max: MAX_CONTROL_FRAME_LEN,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge {
        size: payload.len(),
        max: MAX_CONTROL_FRAME_LEN,
    })?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodes one length-prefixed `postcard` frame from the start of `buf`,
/// returning `(message, bytes_consumed)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Truncated`] if more bytes are needed,
/// [`ProtocolError::FrameTooLarge`] if the declared length exceeds
/// [`MAX_CONTROL_FRAME_LEN`], or [`ProtocolError::Codec`] on malformed payload.
pub fn decode_length_prefixed<T: for<'de> Deserialize<'de>>(
    buf: &[u8],
) -> Result<(T, usize), ProtocolError> {
    if buf.len() < 4 {
        return Err(ProtocolError::Truncated {
            expected: 4,
            actual: buf.len(),
        });
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_CONTROL_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            size: len,
            max: MAX_CONTROL_FRAME_LEN,
        });
    }
    let total = 4 + len;
    if buf.len() < total {
        return Err(ProtocolError::Truncated {
            expected: total,
            actual: buf.len(),
        });
    }
    let msg = postcard::from_bytes(&buf[4..total])
        .map_err(|err| ProtocolError::Codec(err.to_string()))?;
    Ok((msg, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_shard_header_round_trip() {
        let header = VideoShardHeader {
            flags: VideoShardFlags::KEYFRAME.union(VideoShardFlags::LAST_BLOCK),
            codec_epoch: 3,
            frame_id: 42_001,
            pts_us: 1_234_567,
            block_idx: 0,
            shard_idx: 7,
            data_shards: 16,
            parity_shards: 4,
        };
        let mut wire = header.to_bytes().to_vec();
        wire.extend_from_slice(b"payload-bytes");

        let (decoded, payload) = VideoShardHeader::decode(&wire).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(payload, b"payload-bytes");
    }

    #[test]
    fn video_shard_rejects_mismatched_parity_flag() {
        let header = VideoShardHeader {
            flags: VideoShardFlags::empty(),
            codec_epoch: 1,
            frame_id: 1,
            pts_us: 0,
            block_idx: 0,
            shard_idx: 4,
            data_shards: 4,
            parity_shards: 2,
        };
        let wire = header.to_bytes();
        assert!(matches!(
            VideoShardHeader::decode(&wire),
            Err(ProtocolError::InvalidVideoShard(_))
        ));
    }

    #[test]
    fn cursor_and_feedback_datagrams_round_trip() {
        let cursor = CursorStateDatagram {
            seq: 99,
            cursor_id: 0xdead_beef_cafe_babe,
            x_px: 1376.5,
            y_px: 1032.25,
            visible: true,
        };
        assert_eq!(
            CursorStateDatagram::decode(&cursor.to_bytes()).unwrap(),
            cursor
        );

        let fb = FeedbackDatagram {
            echo_frame_id: 1200,
            host_tx_us: 500_000,
            client_rx_us: 506_200,
            fec_recovered_shards: 3,
            unrecoverable_frame_id: 0,
            loss_permille: 12,
        };
        assert_eq!(FeedbackDatagram::decode(&fb.to_bytes()).unwrap(), fb);
    }

    #[test]
    fn input_redundancy_recovers_three_consecutive_dropped_packets() {
        let mut sender = InputSenderState::new();
        let mut receiver = InputDeduplicator::new();

        sender.add_relative_motion(10.5, -4.25);
        sender.push_event(InputEvent::Key {
            hid_usage: 0x04,
            pressed: true,
            modifiers: 0,
        });
        let p1 = sender.build_datagram(None);

        // Drop p2, p3, p4 on the wire; only p1 and p5 arrive.
        sender.add_relative_motion(2.5, 1.25);
        sender.push_event(InputEvent::Key {
            hid_usage: 0x04,
            pressed: false,
            modifiers: 0,
        });
        let _p2 = sender.build_datagram(None);

        sender.add_relative_motion(3.0, 2.0);
        sender.push_event(InputEvent::PointerButton {
            button: PointerButton::Primary,
            pressed: true,
        });
        let _p3 = sender.build_datagram(None);

        sender.add_relative_motion(4.0, 1.0);
        sender.push_event(InputEvent::PointerButton {
            button: PointerButton::Primary,
            pressed: false,
        });
        let _p4 = sender.build_datagram(None);

        sender.add_relative_motion(0.5, 0.0);
        sender.push_event(InputEvent::Scroll {
            dx: 0.0,
            dy: -12.0,
            phase: GesturePhase::Changed,
        });
        let p5 = sender.build_datagram(None);

        // Verify wire round-trip too.
        let p5_decoded = InputDatagram::decode(&p5.to_bytes().unwrap()).unwrap();
        assert_eq!(p5_decoded, p5);

        let a1 = receiver.ingest(&p1).unwrap();
        assert_eq!(a1.relative_delta_px, (10.5, -4.25));
        assert_eq!(a1.new_events.len(), 1);
        assert_eq!(a1.lost_events, 0);

        let a5 = receiver.ingest(&p5_decoded).unwrap();
        // Exact sum of p2+p3+p4+p5 relative motion with zero drift!
        assert_eq!(a5.relative_delta_px, (10.0, 4.25));
        assert_eq!(a5.new_events.len(), 4);
        assert_eq!(a5.lost_events, 0);

        // Out-of-order late arrival of p2 is ignored.
        assert!(receiver.ingest(&_p2).is_none());
    }

    #[test]
    fn control_message_length_prefixed_round_trip() {
        let msg = ControlMessage::ClientHello {
            protocol_version: PROTOCOL_VERSION,
            binding_kind: AuthBindingKind::TlsExporter,
            supported_algorithms: vec![
                SignatureAlgorithm::Es256,
                SignatureAlgorithm::HybridEs256MlDsa65,
            ],
            display: DisplayMode {
                pixel_width: 2752,
                pixel_height: 2064,
                scale_factor: 2.0,
                refresh_hz: 120,
                hdr_pq: true,
            },
            max_datagram_payload: 1200,
        };
        let wire = encode_length_prefixed(&msg).unwrap();
        let (decoded, consumed) = decode_length_prefixed::<ControlMessage>(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, msg);
    }
}
