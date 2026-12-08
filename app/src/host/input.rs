//! Keyboard, pointer, scroll, and Apple Pencil input mapping and macOS
//! `CGEvent` injection scoped to the Home Room virtual display.

use homeroom::protocol::{AppliedInput, GesturePhase, InputEvent, PointerButton};

/// Bounding rectangle of the target virtual display in macOS global display
/// coordinates (points, top-left origin of the primary display) paired with the
/// encoded stream pixel dimensions sent by the client.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayBounds {
    /// Global X origin of the virtual display in points.
    pub origin_x: f64,
    /// Global Y origin of the virtual display in points.
    pub origin_y: f64,
    /// Virtual display width in points.
    pub width_pt: f64,
    /// Virtual display height in points.
    pub height_pt: f64,
    /// Encoded client video width in pixels (the coordinate range of inbound `x_px`).
    pub stream_width_px: f64,
    /// Encoded client video height in pixels (the coordinate range of inbound `y_px`).
    pub stream_height_px: f64,
}

impl DisplayBounds {
    /// Converts client pixel coordinates into clamped global macOS display points.
    #[must_use]
    pub fn client_px_to_global_pt(&self, x_px: f32, y_px: f32) -> (f64, f64) {
        let scale_x = (self.stream_width_px / self.width_pt.max(1.0)).max(f64::EPSILON);
        let scale_y = (self.stream_height_px / self.height_pt.max(1.0)).max(f64::EPSILON);
        let local_x = (f64::from(x_px) / scale_x).clamp(0.0, (self.width_pt - 1.0).max(0.0));
        let local_y = (f64::from(y_px) / scale_y).clamp(0.0, (self.height_pt - 1.0).max(0.0));
        (self.origin_x + local_x, self.origin_y + local_y)
    }

    /// Clamps a global point strictly inside this virtual display so remote
    /// input cannot escape onto the Mac's physical displays.
    #[must_use]
    pub fn clamp_global_pt(&self, x: f64, y: f64) -> (f64, f64) {
        let max_x = self.origin_x + (self.width_pt - 1.0).max(0.0);
        let max_y = self.origin_y + (self.height_pt - 1.0).max(0.0);
        (x.clamp(self.origin_x, max_x), y.clamp(self.origin_y, max_y))
    }

    /// Maps a global macOS display point into client display pixels when the
    /// point lies inside this virtual display; returns `None` when outside.
    #[must_use]
    pub fn global_pt_to_client_px(&self, x: f64, y: f64) -> Option<(f32, f32)> {
        if x < self.origin_x
            || y < self.origin_y
            || x >= self.origin_x + self.width_pt
            || y >= self.origin_y + self.height_pt
        {
            return None;
        }
        let scale_x = (self.stream_width_px / self.width_pt.max(1.0)).max(f64::EPSILON);
        let scale_y = (self.stream_height_px / self.height_pt.max(1.0)).max(f64::EPSILON);
        #[allow(clippy::cast_possible_truncation)]
        let px_x = ((x - self.origin_x) * scale_x) as f32;
        #[allow(clippy::cast_possible_truncation)]
        let px_y = ((y - self.origin_y) * scale_y) as f32;
        Some((px_x, px_y))
    }
}

/// Tracks the remote pointer's clamped global coordinates and pressed buttons
/// so mouse drag events select the correct `CGEventType` (`LeftMouseDragged`, etc.).
#[derive(Debug, Clone)]
pub struct PointerState {
    bounds: DisplayBounds,
    x_pt: f64,
    y_pt: f64,
    primary_down: bool,
    secondary_down: bool,
    other_down: bool,
}

impl PointerState {
    /// Initializes the pointer at the center of `bounds`.
    #[must_use]
    pub fn new(bounds: DisplayBounds) -> Self {
        Self {
            x_pt: bounds.origin_x + bounds.width_pt * 0.5,
            y_pt: bounds.origin_y + bounds.height_pt * 0.5,
            bounds,
            primary_down: false,
            secondary_down: false,
            other_down: false,
        }
    }

    /// Updates virtual display geometry after a dynamic resize.
    pub fn set_bounds(&mut self, bounds: DisplayBounds) {
        self.bounds = bounds;
        (self.x_pt, self.y_pt) = self.bounds.clamp_global_pt(self.x_pt, self.y_pt);
    }

    /// Applies relative pixel motion or absolute pixel placement from [`AppliedInput`],
    /// returning the new clamped global `(x_pt, y_pt)` if position changed.
    pub fn apply_motion(
        &mut self,
        relative_delta_px: (f32, f32),
        absolute_pos: Option<(f32, f32)>,
    ) -> Option<(f64, f64)> {
        let prev = (self.x_pt, self.y_pt);
        if let Some((ax, ay)) = absolute_pos {
            (self.x_pt, self.y_pt) = self.bounds.client_px_to_global_pt(ax, ay);
        } else if relative_delta_px != (0.0, 0.0) {
            let scale_x =
                (self.bounds.stream_width_px / self.bounds.width_pt.max(1.0)).max(f64::EPSILON);
            let scale_y =
                (self.bounds.stream_height_px / self.bounds.height_pt.max(1.0)).max(f64::EPSILON);
            let nx = self.x_pt + f64::from(relative_delta_px.0) / scale_x;
            let ny = self.y_pt + f64::from(relative_delta_px.1) / scale_y;
            (self.x_pt, self.y_pt) = self.bounds.clamp_global_pt(nx, ny);
        }
        if (self.x_pt - prev.0).abs() > f64::EPSILON || (self.y_pt - prev.1).abs() > f64::EPSILON {
            Some((self.x_pt, self.y_pt))
        } else {
            None
        }
    }

    /// Records a button state change.
    pub fn set_button(&mut self, button: PointerButton, pressed: bool) {
        match button {
            PointerButton::Primary => self.primary_down = pressed,
            PointerButton::Secondary => self.secondary_down = pressed,
            PointerButton::Middle | PointerButton::Other(_) => self.other_down = pressed,
        }
    }

    /// Current global coordinates in points.
    #[must_use]
    pub const fn position_pt(&self) -> (f64, f64) {
        (self.x_pt, self.y_pt)
    }

    /// Current target display bounds.
    #[must_use]
    pub const fn bounds(&self) -> DisplayBounds {
        self.bounds
    }
}

/// Maps a USB HID Keyboard/Keypad Page (`0x07`) usage code to a macOS ANSI
/// virtual keycode (`Carbon/HIToolbox/Events.h` `kVK_*`).
#[must_use]
pub const fn hid_usage_to_macos_keycode(hid_usage: u16) -> Option<u16> {
    // Source: USB HID Usage Tables 1.4 §10 (Page 0x07) & macOS HIToolbox Events.h.
    let code = match hid_usage {
        0x04 => 0x00, // A
        0x05 => 0x0B, // B
        0x06 => 0x08, // C
        0x07 => 0x02, // D
        0x08 => 0x0E, // E
        0x09 => 0x03, // F
        0x0A => 0x05, // G
        0x0B => 0x04, // H
        0x0C => 0x22, // I
        0x0D => 0x26, // J
        0x0E => 0x28, // K
        0x0F => 0x25, // L
        0x10 => 0x2E, // M
        0x11 => 0x2D, // N
        0x12 => 0x1F, // O
        0x13 => 0x23, // P
        0x14 => 0x0C, // Q
        0x15 => 0x0F, // R
        0x16 => 0x01, // S
        0x17 => 0x11, // T
        0x18 => 0x20, // U
        0x19 => 0x09, // V
        0x1A => 0x0D, // W
        0x1B => 0x07, // X
        0x1C => 0x10, // Y
        0x1D => 0x06, // Z
        0x1E => 0x12, // 1
        0x1F => 0x13, // 2
        0x20 => 0x14, // 3
        0x21 => 0x15, // 4
        0x22 => 0x17, // 5
        0x23 => 0x16, // 6
        0x24 => 0x1A, // 7
        0x25 => 0x1C, // 8
        0x26 => 0x19, // 9
        0x27 => 0x1D, // 0
        0x28 => 0x24, // Return
        0x29 => 0x35, // Escape
        0x2A => 0x33, // Backspace (Delete)
        0x2B => 0x30, // Tab
        0x2C => 0x31, // Space
        0x2D => 0x1B, // Minus
        0x2E => 0x18, // Equal
        0x2F => 0x21, // LeftBracket
        0x30 => 0x1E, // RightBracket
        0x31 => 0x2A, // Backslash
        0x33 => 0x29, // Semicolon
        0x34 => 0x27, // Quote
        0x35 => 0x32, // Grave
        0x36 => 0x2B, // Comma
        0x37 => 0x2F, // Period
        0x38 => 0x2C, // Slash
        0x39 => 0x39, // CapsLock
        0x3A => 0x7A, // F1
        0x3B => 0x78, // F2
        0x3C => 0x63, // F3
        0x3D => 0x76, // F4
        0x3E => 0x60, // F5
        0x3F => 0x61, // F6
        0x40 => 0x62, // F7
        0x41 => 0x64, // F8
        0x42 => 0x65, // F9
        0x43 => 0x6D, // F10
        0x44 => 0x67, // F11
        0x45 => 0x6F, // F12
        0x4A => 0x73, // Home
        0x4B => 0x74, // PageUp
        0x4C => 0x75, // ForwardDelete
        0x4D => 0x77, // End
        0x4E => 0x79, // PageDown
        0x4F => 0x7C, // RightArrow
        0x50 => 0x7B, // LeftArrow
        0x51 => 0x7D, // DownArrow
        0x52 => 0x7E, // UpArrow
        0xE0 => 0x3B, // LeftControl
        0xE1 => 0x38, // LeftShift
        0xE2 => 0x3A, // LeftOption
        0xE3 => 0x37, // LeftCommand
        0xE4 => 0x3E, // RightControl
        0xE5 => 0x3C, // RightShift
        0xE6 => 0x3D, // RightOption
        0xE7 => 0x36, // RightCommand
        _ => return None,
    };
    Some(code)
}

/// macOS `CGEvent` injector for keyboard, pointer, scroll, and Pencil input.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct MacInputInjector {
    pointer: PointerState,
    pencil_down: bool,
}

#[cfg(target_os = "macos")]
impl MacInputInjector {
    /// Creates an injector clamped to `bounds`.
    #[must_use]
    pub fn new(bounds: DisplayBounds) -> Self {
        Self {
            pointer: PointerState::new(bounds),
            pencil_down: false,
        }
    }

    /// Updates virtual display geometry after resize.
    pub fn set_bounds(&mut self, bounds: DisplayBounds) {
        self.pointer.set_bounds(bounds);
    }

    /// Applies one deduplicated [`AppliedInput`] batch via `CGEvent::post`.
    pub fn apply(&mut self, input: &AppliedInput) {
        use objc2_core_foundation::CGPoint;
        use objc2_core_graphics::{
            CGEvent, CGEventField, CGEventFlags, CGEventMouseSubtype, CGEventTapLocation,
            CGEventType, CGMomentumScrollPhase, CGMouseButton, CGScrollEventUnit, CGScrollPhase,
        };

        if let Some((x, y)) = self
            .pointer
            .apply_motion(input.relative_delta_px, input.absolute_pos)
        {
            let (ev_type, button) = if self.pointer.primary_down {
                (CGEventType::LeftMouseDragged, CGMouseButton::Left)
            } else if self.pointer.secondary_down {
                (CGEventType::RightMouseDragged, CGMouseButton::Right)
            } else if self.pointer.other_down {
                (CGEventType::OtherMouseDragged, CGMouseButton::Center)
            } else {
                (CGEventType::MouseMoved, CGMouseButton::Left)
            };
            if let Some(ev) = CGEvent::new_mouse_event(None, ev_type, CGPoint::new(x, y), button) {
                CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
            }
        }

        for event in &input.new_events {
            match *event {
                InputEvent::Key {
                    hid_usage,
                    pressed,
                    modifiers,
                } => {
                    let Some(vk) = hid_usage_to_macos_keycode(hid_usage) else {
                        tracing::debug!(hid_usage, "unmapped HID keyboard usage");
                        continue;
                    };
                    if let Some(ev) = CGEvent::new_keyboard_event(None, vk, pressed) {
                        let mut flags = CGEventFlags::empty();
                        if (modifiers & (1 << 0)) != 0 {
                            flags |= CGEventFlags::MaskShift;
                        }
                        if (modifiers & (1 << 1)) != 0 {
                            flags |= CGEventFlags::MaskControl;
                        }
                        if (modifiers & (1 << 2)) != 0 {
                            flags |= CGEventFlags::MaskAlternate;
                        }
                        if (modifiers & (1 << 3)) != 0 {
                            flags |= CGEventFlags::MaskCommand;
                        }
                        CGEvent::set_flags(Some(&ev), flags);
                        CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
                    }
                }
                InputEvent::PointerButton { button, pressed } => {
                    self.pointer.set_button(button, pressed);
                    let (x, y) = self.pointer.position_pt();
                    let (ev_type, cg_btn) = match (button, pressed) {
                        (PointerButton::Primary, true) => {
                            (CGEventType::LeftMouseDown, CGMouseButton::Left)
                        }
                        (PointerButton::Primary, false) => {
                            (CGEventType::LeftMouseUp, CGMouseButton::Left)
                        }
                        (PointerButton::Secondary, true) => {
                            (CGEventType::RightMouseDown, CGMouseButton::Right)
                        }
                        (PointerButton::Secondary, false) => {
                            (CGEventType::RightMouseUp, CGMouseButton::Right)
                        }
                        (PointerButton::Middle | PointerButton::Other(_), true) => {
                            (CGEventType::OtherMouseDown, CGMouseButton::Center)
                        }
                        (PointerButton::Middle | PointerButton::Other(_), false) => {
                            (CGEventType::OtherMouseUp, CGMouseButton::Center)
                        }
                    };
                    if let Some(ev) =
                        CGEvent::new_mouse_event(None, ev_type, CGPoint::new(x, y), cg_btn)
                    {
                        CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
                    }
                }
                InputEvent::Scroll { dx, dy, phase } => {
                    #[allow(clippy::cast_possible_truncation)]
                    let (ix, iy) = (dx.round() as i32, dy.round() as i32);
                    if let Some(ev) = CGEvent::new_scroll_wheel_event2(
                        None,
                        CGScrollEventUnit::Pixel,
                        2,
                        iy,
                        ix,
                        0,
                    ) {
                        let scroll_phase = match phase {
                            GesturePhase::Began => CGScrollPhase::Began.0,
                            GesturePhase::Changed => CGScrollPhase::Changed.0,
                            GesturePhase::Ended => CGScrollPhase::Ended.0,
                            GesturePhase::Cancelled => CGScrollPhase::Cancelled.0,
                            GesturePhase::None | GesturePhase::Momentum => 0,
                        };
                        let momentum_phase = if phase == GesturePhase::Momentum {
                            CGMomentumScrollPhase::Continue.0
                        } else {
                            CGMomentumScrollPhase::None.0
                        };
                        CGEvent::set_integer_value_field(
                            Some(&ev),
                            CGEventField::ScrollWheelEventScrollPhase,
                            i64::from(scroll_phase),
                        );
                        CGEvent::set_integer_value_field(
                            Some(&ev),
                            CGEventField::ScrollWheelEventMomentumPhase,
                            i64::from(momentum_phase),
                        );
                        CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
                    }
                }
                InputEvent::Pencil {
                    x_px,
                    y_px,
                    pressure,
                    tilt_x,
                    tilt_y,
                    in_contact,
                } => {
                    let (x, y) = self.pointer.bounds().client_px_to_global_pt(x_px, y_px);
                    let ev_type = match (self.pencil_down, in_contact) {
                        (false, true) => CGEventType::LeftMouseDown,
                        (true, true) => CGEventType::LeftMouseDragged,
                        (true, false) => CGEventType::LeftMouseUp,
                        (false, false) => CGEventType::MouseMoved,
                    };
                    self.pencil_down = in_contact;
                    if let Some(ev) = CGEvent::new_mouse_event(
                        None,
                        ev_type,
                        CGPoint::new(x, y),
                        CGMouseButton::Left,
                    ) {
                        CGEvent::set_integer_value_field(
                            Some(&ev),
                            CGEventField::MouseEventSubtype,
                            i64::from(CGEventMouseSubtype::TabletPoint.0),
                        );
                        CGEvent::set_double_value_field(
                            Some(&ev),
                            CGEventField::TabletEventPointPressure,
                            f64::from(pressure.clamp(0.0, 1.0)),
                        );
                        CGEvent::set_double_value_field(
                            Some(&ev),
                            CGEventField::TabletEventTiltX,
                            f64::from(tilt_x.clamp(-1.0, 1.0)),
                        );
                        CGEvent::set_double_value_field(
                            Some(&ev),
                            CGEventField::TabletEventTiltY,
                            f64::from(tilt_y.clamp(-1.0, 1.0)),
                        );
                        CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&ev));
                    }
                }
                InputEvent::Pinch { .. } | InputEvent::Rotate { .. } => {
                    // Synthesized gesture events are wired in the gesture milestone.
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_usage_mapping_covers_core_keys() {
        assert_eq!(hid_usage_to_macos_keycode(0x04), Some(0x00)); // A
        assert_eq!(hid_usage_to_macos_keycode(0x28), Some(0x24)); // Return
        assert_eq!(hid_usage_to_macos_keycode(0x29), Some(0x35)); // Escape
        assert_eq!(hid_usage_to_macos_keycode(0xE3), Some(0x37)); // Left Command
        assert_eq!(hid_usage_to_macos_keycode(0x00), None);
    }

    #[test]
    fn pointer_state_clamps_to_virtual_display_bounds() {
        let bounds = DisplayBounds {
            origin_x: 1920.0,
            origin_y: 0.0,
            width_pt: 1376.0,
            height_pt: 1032.0,
            stream_width_px: 2752.0,
            stream_height_px: 2064.0,
        };
        let mut state = PointerState::new(bounds);
        // Move far left/up: must clamp to virtual display origin, never leak onto primary display.
        let pos = state.apply_motion((-50_000.0, -50_000.0), None).unwrap();
        assert_eq!(pos, (1920.0, 0.0));

        // Absolute placement at bottom-right iPad Pro 13" pixel (2752, 2064).
        let pos2 = state
            .apply_motion((0.0, 0.0), Some((2752.0, 2064.0)))
            .unwrap();
        assert_eq!(pos2, (1920.0 + 1375.0, 1031.0));
    }

    #[test]
    fn pointer_mapping_stays_accurate_when_display_points_differ_from_nominal_scale() {
        // Virtual display running at 3024x1572 pt while stream is 3024x1572 px (effective 1x ratio).
        let bounds = DisplayBounds {
            origin_x: 0.0,
            origin_y: 0.0,
            width_pt: 3024.0,
            height_pt: 1572.0,
            stream_width_px: 3024.0,
            stream_height_px: 1572.0,
        };
        assert_eq!(
            bounds.client_px_to_global_pt(1512.0, 786.0),
            (1512.0, 786.0)
        );
        assert_eq!(
            bounds.global_pt_to_client_px(1512.0, 786.0),
            Some((1512.0, 786.0))
        );
    }
}
