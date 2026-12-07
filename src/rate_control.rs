//! Delay-gradient congestion control (GCC-style), adaptive FEC sizing, and
//! micro-pacing for low-latency video streaming over WebTransport datagrams.
//!
//! Instead of waiting for packet loss (which means the Wi-Fi 7 or router queue
//! has already bloated), [`DelayGradientController`] monitors inter-frame
//! one-way arrival delay gradients and trims bitrate the moment queueing starts.

use core::time::Duration;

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
}
