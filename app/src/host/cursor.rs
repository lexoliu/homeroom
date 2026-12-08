//! Host-side native cursor observation and bitmap hashing for low-latency
//! client-side cursor rendering.
//!
//! Because Home Room captures the virtual display with `shows_cursor = false`,
//! cursor position and shape are sent separately: [`CursorStateDatagram`] over
//! unreliable datagrams at up to 240 Hz, and [`CursorAssetMessage`] once per
//! unique content-hashed cursor bitmap over [`StreamKind::CursorAsset`](homeroom::protocol::StreamKind::CursorAsset).

use homeroom::protocol::{CursorAssetMessage, CursorImageFormat, CursorStateDatagram};
use homeroom::session::hash_cursor_asset;
use thiserror::Error;

use super::input::DisplayBounds;

/// Errors raised when sampling the host cursor on macOS.
#[derive(Debug, Error)]
pub enum CursorCaptureError {
    /// Reading the current pointer location via `CGEvent` failed.
    #[error("failed to query current cursor location from CoreGraphics")]
    LocationUnavailable,
    /// `NSCursor` returned an image that could not be serialized to PNG.
    #[error("failed to encode system cursor bitmap: {0}")]
    BitmapUnavailable(&'static str),
}

/// Computes a deterministic non-zero 64-bit content identifier for a cursor asset.
#[must_use]
pub fn compute_cursor_id(
    width: u16,
    height: u16,
    hotspot_x: f32,
    hotspot_y: f32,
    format: CursorImageFormat,
    data: &[u8],
) -> u64 {
    hash_cursor_asset(width, height, hotspot_x, hotspot_y, format, data)
}

/// Stateful host cursor observer that tracks the active virtual display bounds
/// and emits [`CursorAssetMessage`] only when the cursor bitmap changes.
#[derive(Debug)]
pub struct MacCursorObserver {
    bounds: DisplayBounds,
    last_cursor_id: u64,
    #[cfg(target_os = "macos")]
    last_raw_hash: u64,
    next_seq: u32,
}

impl MacCursorObserver {
    /// Creates an observer scoped to `bounds`.
    #[must_use]
    pub const fn new(bounds: DisplayBounds) -> Self {
        Self {
            bounds,
            last_cursor_id: 0,
            #[cfg(target_os = "macos")]
            last_raw_hash: 0,
            next_seq: 0,
        }
    }

    /// Updates the virtual display geometry after an in-place resize.
    pub const fn set_bounds(&mut self, bounds: DisplayBounds) {
        self.bounds = bounds;
    }

    /// Builds a [`CursorStateDatagram`] and optional [`CursorAssetMessage`] from
    /// an already-sampled global pointer position and optional cursor image.
    pub fn record_sample(
        &mut self,
        global_x_pt: f64,
        global_y_pt: f64,
        asset: Option<CursorAssetMessage>,
    ) -> (CursorStateDatagram, Option<CursorAssetMessage>) {
        self.next_seq = self.next_seq.wrapping_add(1);
        let (x_px, y_px, visible) =
            match self.bounds.global_pt_to_client_px(global_x_pt, global_y_pt) {
                Some((x, y)) => (x, y, true),
                None => (0.0, 0.0, false),
            };
        let mut new_asset = None;
        if let Some(candidate) = asset
            && candidate.cursor_id != self.last_cursor_id
        {
            self.last_cursor_id = candidate.cursor_id;
            new_asset = Some(candidate);
        }
        let datagram = CursorStateDatagram {
            seq: self.next_seq,
            cursor_id: self.last_cursor_id,
            x_px,
            y_px,
            visible,
        };
        (datagram, new_asset)
    }

    /// Queries the live macOS cursor position and system cursor shape.
    ///
    /// # Errors
    ///
    /// Returns [`CursorCaptureError`] if CoreGraphics cannot report the pointer
    /// location or AppKit cannot encode the active cursor bitmap.
    #[cfg(target_os = "macos")]
    pub fn sample(
        &mut self,
    ) -> Result<(CursorStateDatagram, Option<CursorAssetMessage>), CursorCaptureError> {
        use objc2_core_graphics::CGEvent;

        let event = CGEvent::new(None).ok_or(CursorCaptureError::LocationUnavailable)?;
        let loc = CGEvent::location(Some(&event));
        let asset = capture_current_system_cursor_if_changed(&mut self.last_raw_hash)?;
        Ok(self.record_sample(loc.x, loc.y, asset))
    }
}

/// Captures `NSCursor.currentSystemCursor` as a PNG [`CursorAssetMessage`] only
/// when its raw TIFF bytes or hotspot changed since `last_raw_hash`, avoiding
/// per-frame PNG compression on the macOS main thread.
#[cfg(target_os = "macos")]
fn capture_current_system_cursor_if_changed(
    last_raw_hash: &mut u64,
) -> Result<Option<CursorAssetMessage>, CursorCaptureError> {
    use objc2_app_kit::{NSBitmapImageFileType, NSBitmapImageRep, NSCursor};
    use objc2_foundation::NSDictionary;

    #[expect(
        deprecated,
        reason = "NSCursor::currentSystemCursor is the only public AppKit API returning another app's cursor image when shows_cursor is disabled for client-side cursor rendering"
    )]
    let Some(cursor) = NSCursor::currentSystemCursor() else {
        return Ok(None);
    };
    let image = cursor.image();
    let logical_size = image.size();
    let hot = cursor.hotSpot();
    let tiff = image
        .TIFFRepresentation()
        .ok_or(CursorCaptureError::BitmapUnavailable(
            "NSImage.TIFFRepresentation returned nil",
        ))?;
    let tiff_bytes = tiff.to_vec();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let raw_hash = compute_cursor_id(
        logical_size.width.round().max(0.0) as u16,
        logical_size.height.round().max(0.0) as u16,
        hot.x as f32,
        hot.y as f32,
        CursorImageFormat::Png,
        &tiff_bytes,
    );
    if raw_hash == *last_raw_hash {
        return Ok(None);
    }

    let bitmap = NSBitmapImageRep::imageRepWithData(&tiff).ok_or(
        CursorCaptureError::BitmapUnavailable("NSBitmapImageRep.imageRepWithData returned nil"),
    )?;
    let properties = NSDictionary::new();
    // SAFETY: `NSBitmapImageFileType::PNG` and an empty properties dictionary are valid.
    let png = unsafe {
        bitmap.representationUsingType_properties(NSBitmapImageFileType::PNG, &properties)
    }
    .ok_or(CursorCaptureError::BitmapUnavailable(
        "NSBitmapImageRep PNG encoding returned nil",
    ))?;

    let width = u16::try_from(bitmap.pixelsWide()).map_err(|_| {
        CursorCaptureError::BitmapUnavailable("cursor pixel width does not fit u16")
    })?;
    let height = u16::try_from(bitmap.pixelsHigh()).map_err(|_| {
        CursorCaptureError::BitmapUnavailable("cursor pixel height does not fit u16")
    })?;
    let scale_x = if logical_size.width > 0.0 {
        f64::from(width) / logical_size.width
    } else {
        1.0
    };
    let scale_y = if logical_size.height > 0.0 {
        f64::from(height) / logical_size.height
    } else {
        1.0
    };
    #[allow(clippy::cast_possible_truncation)]
    let hotspot_x = (hot.x * scale_x) as f32;
    #[allow(clippy::cast_possible_truncation)]
    let hotspot_y = (hot.y * scale_y) as f32;
    let data = png.to_vec();
    let cursor_id = compute_cursor_id(
        width,
        height,
        hotspot_x,
        hotspot_y,
        CursorImageFormat::Png,
        &data,
    );
    *last_raw_hash = raw_hash;

    Ok(Some(CursorAssetMessage {
        cursor_id,
        width,
        height,
        hotspot_x,
        hotspot_y,
        format: CursorImageFormat::Png,
        data,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_bounds() -> DisplayBounds {
        DisplayBounds {
            origin_x: 1920.0,
            origin_y: 0.0,
            width_pt: 1376.0,
            height_pt: 1032.0,
            stream_width_px: 2752.0,
            stream_height_px: 2064.0,
        }
    }

    fn dummy_asset(tag: &[u8]) -> CursorAssetMessage {
        let cursor_id = compute_cursor_id(32, 32, 4.0, 2.0, CursorImageFormat::Png, tag);
        CursorAssetMessage {
            cursor_id,
            width: 32,
            height: 32,
            hotspot_x: 4.0,
            hotspot_y: 2.0,
            format: CursorImageFormat::Png,
            data: tag.to_vec(),
        }
    }

    #[test]
    fn emits_cursor_asset_only_when_shape_changes_and_masks_outside_display() {
        let mut observer = MacCursorObserver::new(test_bounds());
        let arrow = dummy_asset(b"arrow-png");
        let ibeam = dummy_asset(b"ibeam-png");
        assert_ne!(arrow.cursor_id, ibeam.cursor_id);

        // First sample inside virtual display emits asset and maps pixels at 2x scale.
        let (state1, asset1) = observer.record_sample(1920.0 + 100.0, 50.0, Some(arrow.clone()));
        assert!(state1.visible);
        assert!((state1.x_px - 200.0).abs() < f32::EPSILON);
        assert!((state1.y_px - 100.0).abs() < f32::EPSILON);
        assert_eq!(state1.cursor_id, arrow.cursor_id);
        assert_eq!(asset1, Some(arrow.clone()));

        // Same shape at a new position suppresses asset re-upload.
        let (state2, asset2) = observer.record_sample(1920.0 + 200.0, 75.0, Some(arrow));
        assert!(state2.visible);
        assert!(state2.seq > state1.seq);
        assert!(asset2.is_none());

        // Pointer moved onto physical display outside virtual display becomes invisible.
        let (state3, asset3) = observer.record_sample(500.0, 300.0, Some(ibeam.clone()));
        assert!(!state3.visible);
        assert_eq!(state3.cursor_id, ibeam.cursor_id);
        assert_eq!(asset3, Some(ibeam));
    }
}
