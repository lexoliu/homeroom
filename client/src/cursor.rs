//! Client-side local cursor asset cache and HiDPI overlay geometry.
//!
//! Because Home Room captures the host virtual display with `shows_cursor = false`,
//! cursor position arrives at up to 240 Hz on [`CursorStateDatagram`] and unique
//! bitmaps arrive once on [`StreamKind::CursorAsset`](homeroom::protocol::StreamKind::CursorAsset).
//! [`ClientCursorState`] caches bitmaps behind [`Arc<[u8]>`] so pointer moves perform
//! zero bitmap copies and compute hotspot-aligned logical coordinates directly for
//! WaterUI overlay rendering.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use homeroom::protocol::{
    CursorAssetMessage, CursorImageFormat, CursorStateDatagram, DisplayMode, seq_is_newer,
};
use homeroom::session::DEFAULT_CURSOR_CACHE_CAPACITY;

#[derive(Debug, Clone)]
struct CachedCursorAsset {
    width: u16,
    height: u16,
    hotspot_x: f32,
    hotspot_y: f32,
    format: CursorImageFormat,
    data: Arc<[u8]>,
}

/// Ready-to-render local cursor snapshot in logical client points.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedCursor {
    /// Content hash identifying the active cursor image.
    pub cursor_id: u64,
    /// Top-left X offset in logical surface points (hotspot already subtracted).
    pub left_pt: f32,
    /// Top-left Y offset in logical surface points (hotspot already subtracted).
    pub top_pt: f32,
    /// Logical cursor width in surface points.
    pub width_pt: f32,
    /// Logical cursor height in surface points.
    pub height_pt: f32,
    /// Pixel format of [`Self::data`].
    pub format: CursorImageFormat,
    /// Shared reference to the encoded cursor bitmap (zero copy per motion update).
    pub data: Arc<[u8]>,
}

/// Stateful client cursor cache and HiDPI coordinate mapper.
#[derive(Debug)]
pub struct ClientCursorState {
    capacity: usize,
    display: DisplayMode,
    assets: HashMap<u64, CachedCursorAsset>,
    lru: VecDeque<u64>,
    last_seq: Option<u32>,
    latest_state: Option<CursorStateDatagram>,
}

impl ClientCursorState {
    /// Creates a cursor overlay tracker for `display` with default LRU capacity.
    #[must_use]
    pub fn new(display: DisplayMode) -> Self {
        Self::with_capacity(display, DEFAULT_CURSOR_CACHE_CAPACITY)
    }

    /// Creates a cursor overlay tracker with an explicit bitmap cache capacity.
    #[must_use]
    pub fn with_capacity(display: DisplayMode, capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            display,
            assets: HashMap::with_capacity(cap),
            lru: VecDeque::with_capacity(cap),
            last_seq: None,
            latest_state: None,
        }
    }

    /// Updates the negotiated [`DisplayMode`] after a viewport resize or scale change.
    pub fn set_display(&mut self, display: DisplayMode) {
        self.display = display;
    }

    /// Caches a cursor bitmap received on `StreamKind::CursorAsset`.
    ///
    /// If the latest cursor state already references this `cursor_id`, returns the
    /// newly renderable [`RenderedCursor`].
    pub fn insert_asset(&mut self, asset: CursorAssetMessage) -> Option<RenderedCursor> {
        let id = asset.cursor_id;
        if self.assets.contains_key(&id) {
            self.lru.retain(|&existing| existing != id);
        } else if self.assets.len() >= self.capacity
            && let Some(evicted) = self.lru.pop_front()
        {
            self.assets.remove(&evicted);
        }
        self.lru.push_back(id);
        self.assets.insert(
            id,
            CachedCursorAsset {
                width: asset.width,
                height: asset.height,
                hotspot_x: asset.hotspot_x,
                hotspot_y: asset.hotspot_y,
                format: asset.format,
                data: Arc::from(asset.data),
            },
        );
        self.current_rendered()
    }

    /// Applies one incoming [`CursorStateDatagram`], ignoring out-of-order packets.
    ///
    /// Returns `Some(Some(cursor))` when the overlay should draw `cursor`,
    /// `Some(None)` when the cursor became hidden or its asset is not yet cached,
    /// and `None` when the datagram was stale/out-of-order.
    pub fn apply_state(&mut self, state: CursorStateDatagram) -> Option<Option<RenderedCursor>> {
        if let Some(prev) = self.last_seq
            && !seq_is_newer(state.seq, prev)
        {
            return None;
        }
        self.last_seq = Some(state.seq);
        self.latest_state = Some(state);
        Some(self.current_rendered())
    }

    /// Resolves the current cursor snapshot for overlay rendering, or `None`
    /// if hidden or waiting for its bitmap asset.
    #[must_use]
    pub fn current_rendered(&self) -> Option<RenderedCursor> {
        let state = self.latest_state?;
        if !state.visible {
            return None;
        }
        let asset = self.assets.get(&state.cursor_id)?;
        let scale = self.display.scale_factor.max(1.0);
        Some(RenderedCursor {
            cursor_id: state.cursor_id,
            left_pt: (state.x_px - asset.hotspot_x) / scale,
            top_pt: (state.y_px - asset.hotspot_y) / scale,
            width_pt: f32::from(asset.width) / scale,
            height_pt: f32::from(asset.height) / scale,
            format: asset.format,
            data: Arc::clone(&asset.data),
        })
    }

    /// Number of cached cursor assets.
    #[must_use]
    pub fn cached_assets(&self) -> usize {
        self.assets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipad_display() -> DisplayMode {
        DisplayMode {
            pixel_width: 2752,
            pixel_height: 2064,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        }
    }

    #[test]
    fn maps_hidpi_hotspot_shares_arc_and_ignores_stale_datagrams() {
        let mut state = ClientCursorState::with_capacity(ipad_display(), 2);
        let arrow = CursorAssetMessage {
            cursor_id: 101,
            width: 32,
            height: 44,
            hotspot_x: 6.0,
            hotspot_y: 4.0,
            format: CursorImageFormat::Png,
            data: vec![0x89, b'P', b'N', b'G'],
        };

        // Cursor state arriving before its asset stays hidden until asset arrives.
        let before = state.apply_state(CursorStateDatagram {
            seq: 10,
            cursor_id: 101,
            x_px: 206.0,
            y_px: 104.0,
            visible: true,
        });
        assert_eq!(before, Some(None));

        // Asset arrival immediately resolves hotspot-adjusted logical coordinates at 2x scale.
        let rendered1 = state.insert_asset(arrow).expect("cursor now renderable");
        assert!((rendered1.left_pt - 100.0).abs() < f32::EPSILON);
        assert!((rendered1.top_pt - 50.0).abs() < f32::EPSILON);
        assert!((rendered1.width_pt - 16.0).abs() < f32::EPSILON);
        assert!((rendered1.height_pt - 22.0).abs() < f32::EPSILON);

        // Next motion update reuses the exact same Arc backing buffer (zero bitmap copy).
        let rendered2 = state
            .apply_state(CursorStateDatagram {
                seq: 11,
                cursor_id: 101,
                x_px: 406.0,
                y_px: 204.0,
                visible: true,
            })
            .flatten()
            .expect("updated cursor");
        assert!(Arc::ptr_eq(&rendered1.data, &rendered2.data));
        assert!((rendered2.left_pt - 200.0).abs() < f32::EPSILON);

        // Out-of-order stale sequence is ignored.
        assert!(
            state
                .apply_state(CursorStateDatagram {
                    seq: 9,
                    cursor_id: 101,
                    x_px: 0.0,
                    y_px: 0.0,
                    visible: true,
                })
                .is_none()
        );

        // Invisible datagram hides overlay.
        assert_eq!(
            state.apply_state(CursorStateDatagram {
                seq: 12,
                cursor_id: 101,
                x_px: 0.0,
                y_px: 0.0,
                visible: false,
            }),
            Some(None)
        );
    }
}
