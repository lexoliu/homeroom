//! Low-latency Reed-Solomon FEC video framing and zero-wait frame reassembly.
//!
//! Built on [`reed_solomon_simd`] (Leopard-RS `O(n log n)` with AArch64 NEON
//! acceleration). Each video frame is split into one or more FEC blocks whose
//! datagram shards stay below the configured MTU ceiling and align to 16 bytes.
//!
//! On the receiver, a frame is emitted the instant every block has received all
//! its original data shards—never waiting for trailing parity shards—or as soon
//! as enough data + parity shards arrive to reconstruct the missing ones.

use std::collections::BTreeMap;

use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};
use thiserror::Error;

use crate::protocol::{
    DEFAULT_MAX_DATAGRAM_PAYLOAD, ProtocolError, VIDEO_SHARD_HEADER_LEN, VideoShardFlags,
    VideoShardHeader,
};

/// Maximum original data shards per FEC block (`128 * ~1184 B ≈ 151 KiB`).
pub const MAX_DATA_SHARDS_PER_BLOCK: usize = 128;

/// Maximum parity shards per FEC block (`128 + 127 = 255` fits `u8` shard index).
pub const MAX_PARITY_SHARDS_PER_BLOCK: usize = 127;

/// Prefix bytes stored at the beginning of each block's data stream holding the
/// exact unpadded byte length of that block (`u32` LE).
const BLOCK_LEN_PREFIX: usize = 4;

/// Errors returned by [`FecEncoder`] or [`FrameReassembler`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FecError {
    /// The input frame is empty or exceeds the maximum representable size.
    #[error("invalid frame size ({0} bytes)")]
    InvalidFrameSize(usize),
    /// Configured `max_datagram_payload` is too small to carry header + aligned payload.
    #[error("max_datagram_payload ({0} bytes) is too small")]
    DatagramTooSmall(usize),
    /// Wire header validation failed.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Underlying Reed-Solomon codec error.
    #[error("reed-solomon error: {0}")]
    Codec(String),
}

/// Parameters controlling FEC sharding and redundancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecConfig {
    /// Maximum byte size of a single encoded datagram (header + shard payload).
    pub max_datagram_payload: usize,
    /// Target parity redundancy in basis points (`500` = 5%, `2500` = 25%).
    pub parity_ratio_bps: u16,
    /// Minimum parity shards per block when `parity_ratio_bps > 0`.
    pub min_parity_shards: u8,
}

impl Default for FecConfig {
    fn default() -> Self {
        Self {
            max_datagram_payload: DEFAULT_MAX_DATAGRAM_PAYLOAD,
            parity_ratio_bps: 1000, // 10% baseline parity
            min_parity_shards: 1,
        }
    }
}

impl FecConfig {
    /// Computes the 16-byte-aligned shard payload capacity for this MTU.
    ///
    /// # Errors
    ///
    /// Returns [`FecError::DatagramTooSmall`] if fewer than 32 payload bytes fit.
    pub fn max_shard_payload_len(&self) -> Result<usize, FecError> {
        let Some(raw) = self
            .max_datagram_payload
            .checked_sub(VIDEO_SHARD_HEADER_LEN)
        else {
            return Err(FecError::DatagramTooSmall(self.max_datagram_payload));
        };
        // Align down to 16 bytes for NEON SIMD and reed-solomon-simd even-size requirement.
        let aligned = raw & !15;
        if aligned < 32 {
            return Err(FecError::DatagramTooSmall(self.max_datagram_payload));
        }
        Ok(aligned)
    }

    fn parity_count_for(&self, data_shards: usize) -> usize {
        if self.parity_ratio_bps == 0 {
            return 0;
        }
        let scaled = (data_shards * usize::from(self.parity_ratio_bps)).div_ceil(10_000);
        scaled
            .max(usize::from(self.min_parity_shards))
            .min(MAX_PARITY_SHARDS_PER_BLOCK)
    }
}

/// Contiguous slab of wire-ready video datagrams produced by [`FecEncoder`].
///
/// Storing all shards of a frame in one `Vec<u8>` avoids per-packet heap
/// allocations on the 60/120 fps hot path.
#[derive(Debug, Default)]
pub struct EncodedFrameShards {
    buf: Vec<u8>,
    ranges: Vec<(usize, usize)>,
}

impl EncodedFrameShards {
    /// Number of datagrams produced for this frame.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Returns `true` if no datagrams are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Iterates over every ready-to-send datagram slice in transmit order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.ranges
            .iter()
            .map(|&(start, end)| &self.buf[start..end])
    }

    /// Returns datagram `index` if present.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&[u8]> {
        self.ranges
            .get(index)
            .map(|&(start, end)| &self.buf[start..end])
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.ranges.clear();
    }

    fn push_datagram(&mut self, header: &VideoShardHeader, payload: &[u8]) {
        let start = self.buf.len();
        self.buf.extend_from_slice(&header.to_bytes());
        self.buf.extend_from_slice(payload);
        let end = self.buf.len();
        self.ranges.push((start, end));
    }
}

/// Reusable encoder that shards video frames and appends Reed-Solomon parity.
#[derive(Debug)]
pub struct FecEncoder {
    config: FecConfig,
    scratch_block: Vec<u8>,
}

impl FecEncoder {
    /// Creates an encoder with `config`.
    ///
    /// # Errors
    ///
    /// Returns [`FecError::DatagramTooSmall`] if `config.max_datagram_payload` is invalid.
    pub fn new(config: FecConfig) -> Result<Self, FecError> {
        let _ = config.max_shard_payload_len()?;
        Ok(Self {
            config,
            scratch_block: Vec::new(),
        })
    }

    /// Updates FEC configuration (e.g. dynamic parity ratio from rate control).
    ///
    /// # Errors
    ///
    /// Returns [`FecError::DatagramTooSmall`] if `config.max_datagram_payload` is invalid.
    pub fn set_config(&mut self, config: FecConfig) -> Result<(), FecError> {
        let _ = config.max_shard_payload_len()?;
        self.config = config;
        Ok(())
    }

    /// Returns the active [`FecConfig`].
    #[must_use]
    pub const fn config(&self) -> FecConfig {
        self.config
    }

    /// Encodes `frame_bytes` into wire-ready datagrams stored in `out`.
    ///
    /// # Errors
    ///
    /// Returns [`FecError`] if `frame_bytes` is empty or exceeds the maximum
    /// 256-block frame ceiling.
    pub fn encode_frame_into(
        &mut self,
        codec_epoch: u16,
        frame_id: u32,
        pts_us: u32,
        base_flags: VideoShardFlags,
        frame_bytes: &[u8],
        out: &mut EncodedFrameShards,
    ) -> Result<(), FecError> {
        if frame_bytes.is_empty() {
            return Err(FecError::InvalidFrameSize(0));
        }
        let max_shard_len = self.config.max_shard_payload_len()?;
        let max_block_bytes = MAX_DATA_SHARDS_PER_BLOCK * max_shard_len - BLOCK_LEN_PREFIX;
        let block_count = frame_bytes.len().div_ceil(max_block_bytes);
        if block_count > 256 {
            return Err(FecError::InvalidFrameSize(frame_bytes.len()));
        }

        out.clear();
        let clean_base = VideoShardFlags::from_bits_truncate(
            base_flags.bits()
                & !(VideoShardFlags::PARITY.bits() | VideoShardFlags::LAST_BLOCK.bits()),
        );

        for (block_idx, chunk) in frame_bytes.chunks(max_block_bytes).enumerate() {
            let is_last_block = block_idx + 1 == block_count;
            let block_flags = if is_last_block {
                clean_base.union(VideoShardFlags::LAST_BLOCK)
            } else {
                clean_base
            };
            let total_with_prefix = BLOCK_LEN_PREFIX + chunk.len();
            let data_shards = total_with_prefix.div_ceil(max_shard_len).max(1);
            // Compute the tightest 16-byte aligned shard size for this block so
            // small P-frames do not waste bandwidth on zero padding.
            let shard_len = total_with_prefix
                .div_ceil(data_shards)
                .next_multiple_of(16)
                .max(16)
                .min(max_shard_len);
            let parity_shards = self.config.parity_count_for(data_shards);

            self.scratch_block.clear();
            self.scratch_block.resize(data_shards * shard_len, 0);
            let chunk_len_u32 = u32::try_from(chunk.len())
                .map_err(|_| FecError::InvalidFrameSize(frame_bytes.len()))?;
            self.scratch_block[..BLOCK_LEN_PREFIX].copy_from_slice(&chunk_len_u32.to_le_bytes());
            self.scratch_block[BLOCK_LEN_PREFIX..BLOCK_LEN_PREFIX + chunk.len()]
                .copy_from_slice(chunk);

            let block_idx_u8 = u8::try_from(block_idx)
                .map_err(|_| FecError::InvalidFrameSize(frame_bytes.len()))?;
            let data_shards_u8 = u8::try_from(data_shards)
                .map_err(|_| FecError::InvalidFrameSize(frame_bytes.len()))?;
            let parity_shards_u8 = u8::try_from(parity_shards)
                .map_err(|_| FecError::InvalidFrameSize(frame_bytes.len()))?;

            for shard_idx in 0..data_shards {
                let offset = shard_idx * shard_len;
                let header = VideoShardHeader {
                    flags: block_flags,
                    codec_epoch,
                    frame_id,
                    pts_us,
                    block_idx: block_idx_u8,
                    shard_idx: u8::try_from(shard_idx).expect("data_shards <= 128"),
                    data_shards: data_shards_u8,
                    parity_shards: parity_shards_u8,
                };
                out.push_datagram(&header, &self.scratch_block[offset..offset + shard_len]);
            }

            if parity_shards > 0 {
                let mut rs = ReedSolomonEncoder::new(data_shards, parity_shards, shard_len)
                    .map_err(|err| FecError::Codec(err.to_string()))?;
                for shard_idx in 0..data_shards {
                    let offset = shard_idx * shard_len;
                    rs.add_original_shard(&self.scratch_block[offset..offset + shard_len])
                        .map_err(|err| FecError::Codec(err.to_string()))?;
                }
                let result = rs
                    .encode()
                    .map_err(|err| FecError::Codec(err.to_string()))?;
                for (p_idx, parity) in result.recovery_iter().enumerate() {
                    let header = VideoShardHeader {
                        flags: block_flags.union(VideoShardFlags::PARITY),
                        codec_epoch,
                        frame_id,
                        pts_us,
                        block_idx: block_idx_u8,
                        shard_idx: u8::try_from(data_shards + p_idx)
                            .expect("data_shards + parity_shards <= 255"),
                        data_shards: data_shards_u8,
                        parity_shards: parity_shards_u8,
                    };
                    out.push_datagram(&header, parity);
                }
            }
        }
        Ok(())
    }
}

/// Completed video frame ready to hand immediately to the hardware decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledFrame {
    /// Codec configuration epoch.
    pub codec_epoch: u16,
    /// Frame sequence number.
    pub frame_id: u32,
    /// Relative presentation timestamp in microseconds.
    pub pts_us: u32,
    /// Whether this frame is an IDR keyframe.
    pub is_keyframe: bool,
    /// Whether this frame is an LTR recovery anchor.
    pub is_ltr_ref: bool,
    /// Total original data shards reconstructed using Reed-Solomon parity.
    pub recovered_shards: u16,
    /// Total original data shards across all FEC blocks in this frame.
    pub total_data_shards: u32,
    /// Exact reassembled encoded bitstream bytes.
    pub payload: Vec<u8>,
}

/// Events yielded by [`FrameReassembler::ingest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyEvent {
    /// A complete frame was assembled (either directly or via FEC recovery).
    Frame(ReassembledFrame),
    /// An older incomplete frame was evicted without enough shards; trigger LTR/IDR.
    Unrecoverable {
        /// Frame id that could not be recovered.
        frame_id: u32,
    },
}

#[derive(Debug)]
struct BlockBuffer {
    data_shards: usize,
    parity_shards: usize,
    shard_len: usize,
    received_data: Vec<Option<Vec<u8>>>,
    received_parity: Vec<Option<Vec<u8>>>,
    data_count: usize,
    parity_count: usize,
    completed: Option<(Vec<u8>, u16)>,
}

impl BlockBuffer {
    fn new(data_shards: usize, parity_shards: usize, shard_len: usize) -> Self {
        Self {
            data_shards,
            parity_shards,
            shard_len,
            received_data: vec![None; data_shards],
            received_parity: vec![None; parity_shards],
            data_count: 0,
            parity_count: 0,
            completed: None,
        }
    }

    fn insert(&mut self, shard_idx: usize, payload: &[u8]) -> Result<bool, FecError> {
        if self.completed.is_some() {
            return Ok(true);
        }
        if payload.len() != self.shard_len {
            return Err(FecError::Protocol(ProtocolError::InvalidVideoShard(
                "inconsistent shard length within FEC block",
            )));
        }
        if shard_idx < self.data_shards {
            if self.received_data[shard_idx].is_none() {
                self.received_data[shard_idx] = Some(payload.to_vec());
                self.data_count += 1;
            }
        } else {
            let p_idx = shard_idx - self.data_shards;
            if p_idx < self.parity_shards && self.received_parity[p_idx].is_none() {
                self.received_parity[p_idx] = Some(payload.to_vec());
                self.parity_count += 1;
            }
        }

        // Fast path: all original data shards arrived -> zero wait for parity!
        if self.data_count == self.data_shards {
            let mut raw = Vec::with_capacity(self.data_shards * self.shard_len);
            for shard in self.received_data.iter().flatten() {
                raw.extend_from_slice(shard);
            }
            let trimmed = extract_block_payload(&raw)?;
            self.completed = Some((trimmed, 0));
            return Ok(true);
        }

        // Recovery path: enough total shards arrived -> NEON Reed-Solomon decode!
        if self.data_count + self.parity_count >= self.data_shards {
            let missing_data = self.data_shards - self.data_count;
            let mut decoder =
                ReedSolomonDecoder::new(self.data_shards, self.parity_shards, self.shard_len)
                    .map_err(|err| FecError::Codec(err.to_string()))?;
            for (idx, slot) in self.received_data.iter().enumerate() {
                if let Some(shard) = slot {
                    decoder
                        .add_original_shard(idx, shard)
                        .map_err(|err| FecError::Codec(err.to_string()))?;
                }
            }
            for (idx, slot) in self.received_parity.iter().enumerate() {
                if let Some(shard) = slot {
                    decoder
                        .add_recovery_shard(idx, shard)
                        .map_err(|err| FecError::Codec(err.to_string()))?;
                }
            }
            let result = decoder
                .decode()
                .map_err(|err| FecError::Codec(err.to_string()))?;
            for (idx, restored) in result.restored_original_iter() {
                self.received_data[idx] = Some(restored.to_vec());
            }
            let mut raw = Vec::with_capacity(self.data_shards * self.shard_len);
            for slot in &self.received_data {
                let shard = slot.as_ref().ok_or_else(|| {
                    FecError::Codec("decoder did not restore all missing original shards".into())
                })?;
                raw.extend_from_slice(shard);
            }
            let trimmed = extract_block_payload(&raw)?;
            let recovered = u16::try_from(missing_data).unwrap_or(u16::MAX);
            self.completed = Some((trimmed, recovered));
            return Ok(true);
        }

        Ok(false)
    }
}

fn extract_block_payload(raw: &[u8]) -> Result<Vec<u8>, FecError> {
    if raw.len() < BLOCK_LEN_PREFIX {
        return Err(FecError::Protocol(ProtocolError::Truncated {
            expected: BLOCK_LEN_PREFIX,
            actual: raw.len(),
        }));
    }
    let len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if BLOCK_LEN_PREFIX + len > raw.len() {
        return Err(FecError::Protocol(ProtocolError::InvalidVideoShard(
            "decoded block length exceeds shard capacity",
        )));
    }
    Ok(raw[BLOCK_LEN_PREFIX..BLOCK_LEN_PREFIX + len].to_vec())
}

#[derive(Debug)]
struct FrameAssembly {
    codec_epoch: u16,
    pts_us: u32,
    is_keyframe: bool,
    is_ltr_ref: bool,
    expected_blocks: Option<usize>,
    blocks: BTreeMap<u8, BlockBuffer>,
}

/// Zero-wait frame reassembler tracking active frames for one codec epoch.
#[derive(Debug)]
pub struct FrameReassembler {
    active_epoch: Option<u16>,
    highest_emitted_frame: Option<u32>,
    max_reorder_frames: u32,
    in_flight: BTreeMap<u32, FrameAssembly>,
}

impl FrameReassembler {
    /// Creates a reassembler keeping at most `max_reorder_frames` incomplete
    /// older frames before declaring them unrecoverable.
    #[must_use]
    pub fn new(max_reorder_frames: u32) -> Self {
        Self {
            active_epoch: None,
            highest_emitted_frame: None,
            max_reorder_frames: max_reorder_frames.max(1),
            in_flight: BTreeMap::new(),
        }
    }

    /// Sets the active codec epoch, discarding any incomplete frames from older epochs.
    pub fn set_epoch(&mut self, epoch: u16) {
        if self.active_epoch != Some(epoch) {
            self.active_epoch = Some(epoch);
            self.in_flight.clear();
        }
    }

    /// Ingests one raw `0x01` video datagram and returns any completed frames or
    /// unrecoverable-frame alerts.
    ///
    /// # Errors
    ///
    /// Returns [`FecError`] if the datagram header or FEC shard data is malformed.
    pub fn ingest(&mut self, datagram: &[u8]) -> Result<Vec<ReassemblyEvent>, FecError> {
        let (header, payload) = VideoShardHeader::decode(datagram)?;
        if payload.is_empty() || !payload.len().is_multiple_of(2) {
            return Err(FecError::Protocol(ProtocolError::InvalidVideoShard(
                "video shard payload must be a non-empty multiple of 2 bytes",
            )));
        }

        if let Some(active) = self.active_epoch {
            if header.codec_epoch < active {
                return Ok(Vec::new());
            }
            if header.codec_epoch > active {
                // New epoch datagrams can overtake `CodecConfig` on the
                // reliable control stream; advance immediately instead of
                // dropping the new epoch's initial keyframe.
                self.active_epoch = Some(header.codec_epoch);
                self.in_flight.clear();
            }
        } else {
            self.active_epoch = Some(header.codec_epoch);
        }

        // Drop shards for frames already emitted or older than our latest emitted frame.
        if let Some(emitted) = self.highest_emitted_frame
            && header.frame_id <= emitted
        {
            return Ok(Vec::new());
        }

        let mut events = Vec::new();
        let entry = self
            .in_flight
            .entry(header.frame_id)
            .or_insert_with(|| FrameAssembly {
                codec_epoch: header.codec_epoch,
                pts_us: header.pts_us,
                is_keyframe: header.flags.contains(VideoShardFlags::KEYFRAME),
                is_ltr_ref: header.flags.contains(VideoShardFlags::LTR_REF),
                expected_blocks: None,
                blocks: BTreeMap::new(),
            });

        if header.flags.contains(VideoShardFlags::LAST_BLOCK) {
            entry.expected_blocks = Some(usize::from(header.block_idx) + 1);
        }

        let block = entry.blocks.entry(header.block_idx).or_insert_with(|| {
            BlockBuffer::new(
                usize::from(header.data_shards),
                usize::from(header.parity_shards),
                payload.len(),
            )
        });
        block.insert(usize::from(header.shard_idx), payload)?;

        let frame_complete = entry.expected_blocks.is_some_and(|expected| {
            entry.blocks.len() == expected
                && (0..expected).all(|idx| {
                    u8::try_from(idx)
                        .ok()
                        .and_then(|k| entry.blocks.get(&k))
                        .is_some_and(|b| b.completed.is_some())
                })
        });

        if frame_complete && let Some(finished) = self.in_flight.remove(&header.frame_id) {
            let mut full_payload = Vec::new();
            let mut total_recovered = 0u16;
            let mut total_data_shards = 0u32;
            for block in finished.blocks.into_values() {
                total_data_shards =
                    total_data_shards.saturating_add(u32::try_from(block.data_shards).unwrap_or(0));
                if let Some((bytes, recovered)) = block.completed {
                    full_payload.extend_from_slice(&bytes);
                    total_recovered = total_recovered.saturating_add(recovered);
                }
            }

            // Evict any strictly older incomplete frames now that a newer frame completed.
            let stale_ids: Vec<u32> = self
                .in_flight
                .keys()
                .copied()
                .filter(|&id| id < header.frame_id)
                .collect();
            for stale_id in stale_ids {
                self.in_flight.remove(&stale_id);
                events.push(ReassemblyEvent::Unrecoverable { frame_id: stale_id });
            }

            self.highest_emitted_frame = Some(header.frame_id);
            events.push(ReassemblyEvent::Frame(ReassembledFrame {
                codec_epoch: finished.codec_epoch,
                frame_id: header.frame_id,
                pts_us: finished.pts_us,
                is_keyframe: finished.is_keyframe,
                is_ltr_ref: finished.is_ltr_ref,
                recovered_shards: total_recovered,
                total_data_shards,
                payload: full_payload,
            }));
        }

        // Also prune frames that fall further behind than `max_reorder_frames`.
        let cutoff = header.frame_id.saturating_sub(self.max_reorder_frames);
        let expired: Vec<u32> = self
            .in_flight
            .keys()
            .copied()
            .filter(|&id| id < cutoff)
            .collect();
        for id in expired {
            self.in_flight.remove(&id);
            events.push(ReassemblyEvent::Unrecoverable { frame_id: id });
        }

        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_frame(size: usize, seed: u8) -> Vec<u8> {
        (0..size)
            .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 5)) as u8))
            .collect()
    }

    #[test]
    fn zero_wait_emits_as_soon_as_data_shards_arrive() {
        let mut encoder = FecEncoder::new(FecConfig {
            max_datagram_payload: 1200,
            parity_ratio_bps: 2000, // 20% parity
            min_parity_shards: 2,
        })
        .unwrap();
        let mut shards = EncodedFrameShards::default();
        let frame = synthetic_frame(24_000, 0x11);
        encoder
            .encode_frame_into(1, 10, 16_666, VideoShardFlags::empty(), &frame, &mut shards)
            .unwrap();

        let (h0, _) = VideoShardHeader::decode(shards.get(0).unwrap()).unwrap();
        let data_count = usize::from(h0.data_shards);
        assert!(shards.len() > data_count);

        let mut reassembler = FrameReassembler::new(3);
        let mut emitted = None;
        // Feed ONLY data shards; parity shards are never delivered.
        for i in 0..data_count {
            for ev in reassembler.ingest(shards.get(i).unwrap()).unwrap() {
                emitted = Some(ev);
            }
        }
        match emitted {
            Some(ReassemblyEvent::Frame(rebuilt)) => {
                assert_eq!(rebuilt.frame_id, 10);
                assert_eq!(rebuilt.recovered_shards, 0);
                assert_eq!(rebuilt.payload, frame);
            }
            other => panic!("expected frame without waiting for parity, got {other:?}"),
        }
    }

    #[test]
    fn recovers_multi_shard_loss_and_multi_block_4k_keyframe() {
        let mut encoder = FecEncoder::new(FecConfig {
            max_datagram_payload: 1200,
            parity_ratio_bps: 2000,
            min_parity_shards: 2,
        })
        .unwrap();
        let mut shards = EncodedFrameShards::default();
        // ~280 KiB forces 2 FEC blocks (128 data shards per block at 1184 B = ~151 KiB).
        let keyframe = synthetic_frame(280_000, 0x5a);
        encoder
            .encode_frame_into(
                2,
                1,
                0,
                VideoShardFlags::KEYFRAME.union(VideoShardFlags::LTR_REF),
                &keyframe,
                &mut shards,
            )
            .unwrap();

        let mut reassembler = FrameReassembler::new(3);
        let mut emitted = None;
        // Drop shard 0, 5, 17 from every block (well within 20% parity).
        for datagram in shards.iter() {
            let (hdr, _) = VideoShardHeader::decode(datagram).unwrap();
            if matches!(hdr.shard_idx, 0 | 5 | 17) {
                continue;
            }
            for ev in reassembler.ingest(datagram).unwrap() {
                if matches!(ev, ReassemblyEvent::Frame(_)) {
                    emitted = Some(ev);
                }
            }
        }
        match emitted {
            Some(ReassemblyEvent::Frame(rebuilt)) => {
                assert!(rebuilt.is_keyframe);
                assert!(rebuilt.is_ltr_ref);
                assert_eq!(rebuilt.recovered_shards, 6);
                assert_eq!(rebuilt.payload, keyframe);
            }
            other => panic!("expected reconstructed multi-block keyframe, got {other:?}"),
        }
    }

    #[test]
    fn reports_unrecoverable_when_newer_frame_completes() {
        let mut encoder = FecEncoder::new(FecConfig::default()).unwrap();
        let mut s1 = EncodedFrameShards::default();
        let mut s2 = EncodedFrameShards::default();
        encoder
            .encode_frame_into(
                1,
                5,
                1000,
                VideoShardFlags::empty(),
                &synthetic_frame(5000, 1),
                &mut s1,
            )
            .unwrap();
        encoder
            .encode_frame_into(
                1,
                6,
                2000,
                VideoShardFlags::empty(),
                &synthetic_frame(5000, 2),
                &mut s2,
            )
            .unwrap();

        let mut reassembler = FrameReassembler::new(3);
        // Only 1 shard of frame 5 arrives.
        assert!(reassembler.ingest(s1.get(0).unwrap()).unwrap().is_empty());

        // Frame 6 arrives in full -> frame 5 must be reported unrecoverable immediately.
        let mut events = Vec::new();
        for datagram in s2.iter() {
            events.extend(reassembler.ingest(datagram).unwrap());
        }
        assert!(events.contains(&ReassemblyEvent::Unrecoverable { frame_id: 5 }));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, ReassemblyEvent::Frame(f) if f.frame_id == 6))
        );
    }

    #[test]
    fn advances_epoch_when_newer_epoch_datagram_arrives_before_control_update() {
        let mut encoder = FecEncoder::new(FecConfig::default()).unwrap();
        let mut shards = EncodedFrameShards::default();
        let frame = synthetic_frame(8_000, 0x33);
        encoder
            .encode_frame_into(2, 10, 0, VideoShardFlags::KEYFRAME, &frame, &mut shards)
            .unwrap();

        let mut reassembler = FrameReassembler::new(3);
        reassembler.set_epoch(1);

        let mut emitted = None;
        for dgram in shards.iter() {
            for ev in reassembler.ingest(dgram).unwrap() {
                if matches!(ev, ReassemblyEvent::Frame(_)) {
                    emitted = Some(ev);
                }
            }
        }
        match emitted {
            Some(ReassemblyEvent::Frame(rebuilt)) => {
                assert_eq!(rebuilt.codec_epoch, 2);
                assert_eq!(rebuilt.payload, frame);
            }
            other => panic!("expected frame from newer epoch 2, got {other:?}"),
        }
    }
}
