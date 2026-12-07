//! Delay-gradient congestion control (GCC-style), adaptive FEC sizing, and
//! micro-pacing for low-latency video streaming over WebTransport datagrams.
//!
//! Instead of waiting for packet loss (which means the Wi-Fi 7 or router queue
//! has already bloated), [`DelayGradientController`] monitors inter-frame
//! one-way arrival delay gradients and trims bitrate the moment queueing starts.

use core::time::Duration;

use crate::fec::ReassemblyEvent;
use crate::protocol::FeedbackDatagram;

/// Configuration knobs for [`DelayGradientController`].
///
/// Operational bounds (bitrates, frame rate, FEC floor/ceiling) are caller
/// settings rather than hardcoded constants so operators and host presets can
/// tune them at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateControlConfig {
    /// Minimum target video bitrate in bits per second.
    pub min_bitrate_bps: u64,
    /// Maximum target video bitrate in bits per second.
    pub max_bitrate_bps: u64,
    /// Starting video bitrate in bits per second.
    pub initial_bitrate_bps: u64,
    /// Target display refresh rate in Hz.
    pub frame_rate_hz: u16,
    /// Minimum FEC parity redundancy in basis points when the link is clean (e.g. `500` = 5%).
    pub min_fec_bps: u16,
    /// Maximum FEC parity redundancy in basis points under burst loss (e.g. `3500` = 35%).
    pub max_fec_bps: u16,
    /// Delay-gradient overuse threshold in microseconds per frame (default `2_000` us = 2 ms).
    pub overuse_threshold_us: i64,
}

impl Default for RateControlConfig {
    fn default() -> Self {
        Self {
            min_bitrate_bps: 15_000_000,
            max_bitrate_bps: 150_000_000,
            initial_bitrate_bps: 80_000_000,
            frame_rate_hz: 60,
            min_fec_bps: 500,
            max_fec_bps: 3500,
            overuse_threshold_us: 2_000,
        }
    }
}

/// Network queueing state estimated from one-way delay gradients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Queueing delay is stable; safe to ramp bitrate up slowly.
    Normal,
    /// Queueing delay is rising; back off bitrate immediately to prevent bufferbloat.
    Overusing,
    /// Queueing delay is draining after congestion; hold bitrate steady.
    Underusing,
}

/// Control action produced after processing a [`FeedbackDatagram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDecision {
    /// New target bitrate in bits per second for `VTCompressionSession`.
    pub target_bitrate_bps: u64,
    /// New FEC parity ratio in basis points for [`crate::fec::FecConfig`].
    pub fec_ratio_bps: u16,
    /// Estimated link queueing state.
    pub link_state: LinkState,
    /// Whether the host should emit an immediate LTR recovery frame or IDR keyframe.
    pub request_recovery_frame: bool,
}

/// GCC-style delay-gradient bitrate and adaptive FEC controller.
#[derive(Debug)]
pub struct DelayGradientController {
    config: RateControlConfig,
    target_bitrate_bps: u64,
    fec_ratio_bps: u16,
    prev_host_tx_us: Option<u32>,
    prev_client_rx_us: Option<u32>,
    ewma_gradient_us: f64,
    consecutive_overuse: u8,
    last_unrecoverable_frame: u32,
}

impl DelayGradientController {
    /// Creates a new controller with `config`.
    #[must_use]
    pub fn new(config: RateControlConfig) -> Self {
        let initial = config
            .initial_bitrate_bps
            .clamp(config.min_bitrate_bps, config.max_bitrate_bps);
        Self {
            config,
            target_bitrate_bps: initial,
            fec_ratio_bps: config.min_fec_bps,
            prev_host_tx_us: None,
            prev_client_rx_us: None,
            ewma_gradient_us: 0.0,
            consecutive_overuse: 0,
            last_unrecoverable_frame: 0,
        }
    }

    /// Returns the current target video bitrate in bits per second.
    #[must_use]
    pub const fn target_bitrate_bps(&self) -> u64 {
        self.target_bitrate_bps
    }

    /// Returns the current adaptive FEC redundancy ratio in basis points.
    #[must_use]
    pub const fn fec_ratio_bps(&self) -> u16 {
        self.fec_ratio_bps
    }

    /// Updates bitrate and FEC targets from a client [`FeedbackDatagram`].
    pub fn on_feedback(&mut self, fb: &FeedbackDatagram) -> RateDecision {
        // Compute one-way inter-arrival delay gradient: (rx_delta - tx_delta).
        // Wrapping i32 arithmetic handles the 32-bit microsecond rollover cleanly.
        let mut link_state = LinkState::Normal;
        if let (Some(prev_tx), Some(prev_rx)) = (self.prev_host_tx_us, self.prev_client_rx_us) {
            let d_tx = i64::from(fb.host_tx_us.wrapping_sub(prev_tx).cast_signed());
            let d_rx = i64::from(fb.client_rx_us.wrapping_sub(prev_rx).cast_signed());
            if d_tx > 0 && d_rx >= 0 && d_tx < 5_000_000 {
                let gradient = (d_rx - d_tx) as f64;
                // EWMA smoothing alpha = 0.25 balances fast overuse detection with Wi-Fi jitter rejection.
                self.ewma_gradient_us = 0.75 * self.ewma_gradient_us + 0.25 * gradient;
                let threshold = self.config.overuse_threshold_us as f64;
                if self.ewma_gradient_us > threshold {
                    self.consecutive_overuse = self.consecutive_overuse.saturating_add(1);
                    if self.consecutive_overuse >= 2 {
                        link_state = LinkState::Overusing;
                    }
                } else if self.ewma_gradient_us < -threshold {
                    self.consecutive_overuse = 0;
                    link_state = LinkState::Underusing;
                } else {
                    self.consecutive_overuse = 0;
                }
            }
        }
        self.prev_host_tx_us = Some(fb.host_tx_us);
        self.prev_client_rx_us = Some(fb.client_rx_us);

        let request_recovery_frame = fb.unrecoverable_frame_id != 0
            && fb.unrecoverable_frame_id != self.last_unrecoverable_frame;
        if request_recovery_frame {
            self.last_unrecoverable_frame = fb.unrecoverable_frame_id;
        }

        // Loss above 5% (50 permille) or sustained overuse triggers multiplicative decrease (0.85x).
        if link_state == LinkState::Overusing || fb.loss_permille >= 50 || request_recovery_frame {
            self.target_bitrate_bps = (self.target_bitrate_bps * 85 / 100)
                .clamp(self.config.min_bitrate_bps, self.config.max_bitrate_bps);
        } else if link_state == LinkState::Normal && fb.loss_permille <= 5 {
            // Additive increase (~4% or +1 Mbps floor per clean feedback step).
            let step = (self.target_bitrate_bps / 25).max(1_000_000);
            self.target_bitrate_bps = self
                .target_bitrate_bps
                .saturating_add(step)
                .clamp(self.config.min_bitrate_bps, self.config.max_bitrate_bps);
        }

        // Adaptive FEC: cover 2.5x observed loss rate plus a quick bump on FEC/unrecoverable events,
        // decaying smoothly back to min_fec_bps on clean links.
        let loss_driven_bps = u32::from(fb.loss_permille) * 25;
        let recovery_floor = if request_recovery_frame {
            u32::from(self.config.max_fec_bps)
        } else if fb.fec_recovered_shards > 0 {
            u32::from(self.config.min_fec_bps) + 1000
        } else {
            u32::from(self.config.min_fec_bps)
        };
        let desired_fec = loss_driven_bps.max(recovery_floor).clamp(
            u32::from(self.config.min_fec_bps),
            u32::from(self.config.max_fec_bps),
        );
        let desired_fec_u16 = u16::try_from(desired_fec).unwrap_or(self.config.max_fec_bps);
        if desired_fec_u16 > self.fec_ratio_bps {
            self.fec_ratio_bps = desired_fec_u16;
        } else {
            // Decay gently (~100 bps per feedback) so transient bursts stay protected briefly.
            self.fec_ratio_bps = self.fec_ratio_bps.saturating_sub(100).max(desired_fec_u16);
        }

        RateDecision {
            target_bitrate_bps: self.target_bitrate_bps,
            fec_ratio_bps: self.fec_ratio_bps,
            link_state,
            request_recovery_frame,
        }
    }
}

/// Computes micro-pacing intervals for spreading a frame's datagram burst.
///
/// Sending 60–150 datagrams in a single microsecond burst causes Wi-Fi 7 TXOP
/// queue tail-drops. Spreading them across a short fraction of the frame budget
/// (e.g. 20–25%, capped at 2 ms) avoids bursts while adding negligible latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroPacer {
    max_burst_window: Duration,
    shards_per_burst: usize,
}

impl Default for MicroPacer {
    fn default() -> Self {
        Self {
            // Cap pacing spread at 2 ms so even at 60 Hz (16.6 ms frame) it never eats budget.
            max_burst_window: Duration::from_millis(2),
            shards_per_burst: 4,
        }
    }
}

impl MicroPacer {
    /// Creates a pacer with explicit burst window and group size.
    #[must_use]
    pub const fn new(max_burst_window: Duration, shards_per_burst: usize) -> Self {
        Self {
            max_burst_window,
            shards_per_burst: if shards_per_burst == 0 {
                1
            } else {
                shards_per_burst
            },
        }
    }

    /// Returns `(burst_size, gap_between_bursts)` for sending `shard_count` datagrams
    /// inside a frame of `frame_interval`.
    #[must_use]
    pub fn schedule(&self, shard_count: usize, frame_interval: Duration) -> (usize, Duration) {
        if shard_count <= self.shards_per_burst {
            return (shard_count.max(1), Duration::ZERO);
        }
        let budget = (frame_interval / 4).min(self.max_burst_window);
        let bursts = shard_count.div_ceil(self.shards_per_burst);
        let gaps = u32::try_from(bursts.saturating_sub(1)).unwrap_or(u32::MAX);
        if gaps == 0 {
            return (self.shards_per_burst, Duration::ZERO);
        }
        (self.shards_per_burst, budget / gaps)
    }
}

/// Client-side arrival-time and loss telemetry collector that produces
/// [`FeedbackDatagram`] packets for the host's [`DelayGradientController`].
///
/// Emits feedback periodically at `report_interval_us`, immediately on the
/// first completed frame (to seed the delay-gradient baseline), and
/// immediately whenever a frame fails FEC recovery so the host can issue an
/// LTR/IDR recovery frame without waiting for the next interval tick.
#[derive(Debug, Clone)]
pub struct FeedbackTracker {
    report_interval_us: u32,
    last_report_rx_us: Option<u32>,
    latest_frame: Option<(u32, u32, u32)>,
    window_expected_shards: u64,
    window_lost_shards: u64,
    window_recovered_shards: u16,
    pending_unrecoverable_frame: u32,
}

impl FeedbackTracker {
    /// Creates a tracker emitting periodic feedback every `report_interval`.
    #[must_use]
    pub fn new(report_interval: Duration) -> Self {
        let interval_us = u32::try_from(report_interval.as_micros())
            .unwrap_or(u32::MAX)
            .max(1);
        Self {
            report_interval_us: interval_us,
            last_report_rx_us: None,
            latest_frame: None,
            window_expected_shards: 0,
            window_lost_shards: 0,
            window_recovered_shards: 0,
            pending_unrecoverable_frame: 0,
        }
    }

    /// Records one [`ReassemblyEvent`] observed at client monotonic timestamp
    /// `client_rx_us`, returning a [`FeedbackDatagram`] when a report is due.
    pub fn on_reassembly(
        &mut self,
        event: &ReassemblyEvent,
        client_rx_us: u32,
    ) -> Option<FeedbackDatagram> {
        let mut urgent = false;
        match event {
            ReassemblyEvent::Frame(frame) => {
                self.latest_frame = Some((frame.frame_id, frame.pts_us, client_rx_us));
                let expected = u64::from(frame.total_data_shards.max(1));
                let recovered = u64::from(frame.recovered_shards);
                self.window_expected_shards = self.window_expected_shards.saturating_add(expected);
                self.window_lost_shards = self.window_lost_shards.saturating_add(recovered);
                self.window_recovered_shards = self
                    .window_recovered_shards
                    .saturating_add(frame.recovered_shards);
                if self.last_report_rx_us.is_none() {
                    urgent = true;
                }
            }
            ReassemblyEvent::Unrecoverable { frame_id } => {
                self.pending_unrecoverable_frame = *frame_id;
                // Count at least one lost frame's worth of shards so loss_permille
                // reflects severe loss even when no shards of that frame completed.
                self.window_expected_shards = self.window_expected_shards.saturating_add(1);
                self.window_lost_shards = self.window_lost_shards.saturating_add(1);
                urgent = true;
            }
        }

        let due = urgent
            || self
                .last_report_rx_us
                .is_some_and(|prev| client_rx_us.wrapping_sub(prev) >= self.report_interval_us);
        if due { self.emit(client_rx_us) } else { None }
    }

    /// Flushes pending telemetry if at least one frame or unrecoverable loss
    /// was observed since the previous report.
    pub fn flush(&mut self, client_rx_us: u32) -> Option<FeedbackDatagram> {
        if self.window_expected_shards == 0 && self.pending_unrecoverable_frame == 0 {
            return None;
        }
        self.emit(client_rx_us)
    }

    fn emit(&mut self, client_rx_us: u32) -> Option<FeedbackDatagram> {
        let (echo_frame_id, host_tx_us, frame_rx_us) =
            self.latest_frame
                .unwrap_or((self.pending_unrecoverable_frame, 0, client_rx_us));
        if echo_frame_id == 0 && self.pending_unrecoverable_frame == 0 {
            return None;
        }
        let loss_permille = if self.window_expected_shards == 0 {
            0
        } else {
            let scaled = self
                .window_lost_shards
                .saturating_mul(1000)
                .checked_div(self.window_expected_shards)
                .unwrap_or(0)
                .min(1000);
            u16::try_from(scaled).unwrap_or(1000)
        };
        let fb = FeedbackDatagram {
            echo_frame_id,
            host_tx_us,
            client_rx_us: frame_rx_us,
            fec_recovered_shards: self.window_recovered_shards,
            unrecoverable_frame_id: self.pending_unrecoverable_frame,
            loss_permille,
        };
        self.last_report_rx_us = Some(client_rx_us);
        self.window_expected_shards = 0;
        self.window_lost_shards = 0;
        self.window_recovered_shards = 0;
        self.pending_unrecoverable_frame = 0;
        Some(fb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_on_rising_delay_gradient_and_ramps_on_clean_link() {
        let mut ctrl = DelayGradientController::new(RateControlConfig::default());
        let start_bps = ctrl.target_bitrate_bps();

        // Seed baseline timestamps.
        let _ = ctrl.on_feedback(&FeedbackDatagram {
            echo_frame_id: 1,
            host_tx_us: 100_000,
            client_rx_us: 105_000,
            fec_recovered_shards: 0,
            unrecoverable_frame_id: 0,
            loss_permille: 0,
        });

        // Clean zero-gradient feedback ramps bitrate up.
        let d1 = ctrl.on_feedback(&FeedbackDatagram {
            echo_frame_id: 2,
            host_tx_us: 116_666,
            client_rx_us: 121_666,
            fec_recovered_shards: 0,
            unrecoverable_frame_id: 0,
            loss_permille: 0,
        });
        assert_eq!(d1.link_state, LinkState::Normal);
        assert!(d1.target_bitrate_bps > start_bps);

        // Sustained rising queueing delay (+12 ms per frame) triggers overuse backoff.
        let mut last = d1;
        for step in 1..=4u32 {
            last = ctrl.on_feedback(&FeedbackDatagram {
                echo_frame_id: 2 + step,
                host_tx_us: 116_666 + step * 16_666,
                client_rx_us: 121_666 + step * 28_666,
                fec_recovered_shards: 0,
                unrecoverable_frame_id: 0,
                loss_permille: 0,
            });
        }
        assert_eq!(last.link_state, LinkState::Overusing);
        assert!(last.target_bitrate_bps < d1.target_bitrate_bps);
    }

    #[test]
    fn raises_fec_and_requests_recovery_on_unrecoverable_frame() {
        let mut ctrl = DelayGradientController::new(RateControlConfig::default());
        let d = ctrl.on_feedback(&FeedbackDatagram {
            echo_frame_id: 50,
            host_tx_us: 1_000_000,
            client_rx_us: 1_005_000,
            fec_recovered_shards: 2,
            unrecoverable_frame_id: 49,
            loss_permille: 80,
        });
        assert!(d.request_recovery_frame);
        assert_eq!(d.fec_ratio_bps, 3500);

        // Duplicate report for the same unrecoverable frame does not spam IDR.
        let d2 = ctrl.on_feedback(&FeedbackDatagram {
            echo_frame_id: 51,
            host_tx_us: 1_016_666,
            client_rx_us: 1_021_666,
            fec_recovered_shards: 0,
            unrecoverable_frame_id: 49,
            loss_permille: 0,
        });
        assert!(!d2.request_recovery_frame);
    }

    #[test]
    fn micro_pacer_bounds_total_spread() {
        let pacer = MicroPacer::default();
        let (burst, gap) = pacer.schedule(80, Duration::from_micros(16_667));
        assert_eq!(burst, 4);
        assert!(gap > Duration::ZERO);
        // 20 bursts -> 19 gaps <= 2 ms total.
        assert!(gap * 19 <= Duration::from_millis(2));
    }

    #[test]
    fn feedback_tracker_closes_gcc_loop_on_clean_and_lossy_frames() {
        use crate::fec::ReassembledFrame;

        let mut tracker = FeedbackTracker::new(Duration::from_millis(50));
        let mut ctrl = DelayGradientController::new(RateControlConfig::default());
        let initial_bps = ctrl.target_bitrate_bps();

        // First completed frame emits immediately to seed GCC baseline.
        let fb1 = tracker
            .on_reassembly(
                &ReassemblyEvent::Frame(ReassembledFrame {
                    codec_epoch: 1,
                    frame_id: 1,
                    pts_us: 100_000,
                    is_keyframe: true,
                    is_ltr_ref: true,
                    recovered_shards: 0,
                    total_data_shards: 20,
                    payload: vec![1, 2, 3],
                }),
                105_000,
            )
            .expect("first frame seeds baseline");
        let _ = ctrl.on_feedback(&fb1);

        // Frame 2 arrives 16.6ms later (within 50ms interval): no feedback yet.
        assert!(
            tracker
                .on_reassembly(
                    &ReassemblyEvent::Frame(ReassembledFrame {
                        codec_epoch: 1,
                        frame_id: 2,
                        pts_us: 116_667,
                        is_keyframe: false,
                        is_ltr_ref: false,
                        recovered_shards: 0,
                        total_data_shards: 20,
                        payload: vec![4],
                    }),
                    121_667,
                )
                .is_none()
        );

        // Frame 5 arrives >50ms after fb1 with zero loss -> ramps bitrate up.
        let fb2 = tracker
            .on_reassembly(
                &ReassemblyEvent::Frame(ReassembledFrame {
                    codec_epoch: 1,
                    frame_id: 5,
                    pts_us: 166_667,
                    is_keyframe: false,
                    is_ltr_ref: false,
                    recovered_shards: 0,
                    total_data_shards: 20,
                    payload: vec![5],
                }),
                171_667,
            )
            .expect("interval elapsed");
        assert_eq!(fb2.loss_permille, 0);
        let d_clean = ctrl.on_feedback(&fb2);
        assert!(d_clean.target_bitrate_bps > initial_bps);

        // Unrecoverable loss fires feedback immediately without waiting 50ms.
        let fb_loss = tracker
            .on_reassembly(&ReassemblyEvent::Unrecoverable { frame_id: 6 }, 180_000)
            .expect("unrecoverable triggers urgent feedback");
        assert_eq!(fb_loss.unrecoverable_frame_id, 6);
        let d_loss = ctrl.on_feedback(&fb_loss);
        assert!(d_loss.request_recovery_frame);
        assert!(d_loss.target_bitrate_bps < d_clean.target_bitrate_bps);
    }
}
