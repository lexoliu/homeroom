//! Translates WaterUI [`SurfaceInputEvent`]s from the remote-desktop view
//! into Home Room [`InputDatagram`] packets and [`DisplayMode`] updates.

use homeroom::protocol::{
    DisplayMode, GesturePhase, InputDatagram, InputEvent, InputSenderState, PointerButton,
};
use waterui::graphics::input::{
    Code, GesturePhase as UiGesturePhase, Modifiers, Point, ScrollPhase, ScrollUnit, Size,
    SurfaceInputEvent, SurfaceInputHandling, SurfacePointerButton,
};

/// Pixel equivalent of one discrete mouse-wheel line notch (standard macOS/W3C
/// scroll line height for smooth remote scroll scaling).
const SCROLL_PIXELS_PER_LINE: f64 = 24.0;

/// Action emitted by [`ClientInputEncoder`] in response to a [`SurfaceInputEvent`].
#[derive(Debug, Clone, PartialEq)]
pub enum ClientSurfaceAction {
    /// No wire traffic required for this event.
    None,
    /// Send a low-latency input datagram to the host.
    SendInput(InputDatagram),
    /// Notify the host that the client's remote-desktop viewport changed size/scale.
    UpdateDisplayMode(DisplayMode),
    /// User invoked the OS paste command on the focused remote-desktop view.
    PasteText(String),
}

/// Result of handling one [`SurfaceInputEvent`] on the remote-desktop view.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientSurfaceOutcome {
    /// Outbound wire or viewport action to perform.
    pub action: ClientSurfaceAction,
    /// Whether the remote-desktop surface claims the event over host app shortcuts.
    pub handling: SurfaceInputHandling,
}

impl ClientSurfaceOutcome {
    const fn ignored(action: ClientSurfaceAction) -> Self {
        Self {
            action,
            handling: SurfaceInputHandling::Ignored,
        }
    }

    const fn handled(action: ClientSurfaceAction) -> Self {
        Self {
            action,
            handling: SurfaceInputHandling::Handled,
        }
    }
}

/// Maps WaterUI surface input events onto the host display coordinate space and
/// maintains [`InputSenderState`] for 0-RTT loss recovery.
#[derive(Debug)]
pub struct ClientInputEncoder {
    sender: InputSenderState,
    surface_size: Size,
    surface_scale: f32,
    host_display: DisplayMode,
    last_pointer_px: Option<(f32, f32)>,
    /// Non-modifier HID keys pressed while `Meta` (Command) was held.
    ///
    /// macOS AppKit withholds `keyUp:` for keys released while Command is down,
    /// so we synthesize their release when `Meta` clears or focus leaves.
    meta_pressed_keys: Vec<u16>,
}

impl ClientInputEncoder {
    /// Creates an encoder targeting `host_display`.
    #[must_use]
    pub fn new(host_display: DisplayMode) -> Self {
        let scale = host_display.scale_factor.max(1.0);
        Self {
            sender: InputSenderState::new(),
            surface_size: Size::new(
                f64::from(host_display.pixel_width) / f64::from(scale),
                f64::from(host_display.pixel_height) / f64::from(scale),
            ),
            surface_scale: scale,
            host_display,
            last_pointer_px: None,
            meta_pressed_keys: Vec::new(),
        }
    }

    /// Updates the active host display mode negotiated with the server.
    pub fn set_host_display(&mut self, host_display: DisplayMode) {
        self.host_display = host_display;
    }

    /// Translates a [`SurfaceInputEvent`] from the remote-desktop view.
    pub fn handle_event(&mut self, event: &SurfaceInputEvent) -> ClientSurfaceOutcome {
        match event {
            SurfaceInputEvent::Resize { size, scale } => {
                self.surface_size = *size;
                self.surface_scale = scale.max(1.0);
                let px_w = round_even_positive_u32(size.width * f64::from(self.surface_scale));
                let px_h = round_even_positive_u32(size.height * f64::from(self.surface_scale));
                if px_w == 0 || px_h == 0 {
                    return ClientSurfaceOutcome::ignored(ClientSurfaceAction::None);
                }
                let updated = DisplayMode {
                    pixel_width: px_w,
                    pixel_height: px_h,
                    scale_factor: self.surface_scale,
                    refresh_hz: self.host_display.refresh_hz,
                    hdr_pq: self.host_display.hdr_pq,
                };
                let width_delta = updated.pixel_width.abs_diff(self.host_display.pixel_width);
                let height_delta = updated
                    .pixel_height
                    .abs_diff(self.host_display.pixel_height);
                let scale_changed =
                    (updated.scale_factor - self.host_display.scale_factor).abs() > 0.01;
                if width_delta <= 4 && height_delta <= 4 && !scale_changed {
                    return ClientSurfaceOutcome::ignored(ClientSurfaceAction::None);
                }
                self.host_display = updated;
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::UpdateDisplayMode(updated))
            }
            SurfaceInputEvent::PointerMove { position } => {
                let pos = self.map_point(*position);
                if let Some(prev) = self.last_pointer_px {
                    self.sender
                        .add_relative_motion(pos.0 - prev.0, pos.1 - prev.1);
                }
                self.last_pointer_px = Some(pos);
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::SendInput(
                    self.sender.build_datagram(Some(pos)),
                ))
            }
            SurfaceInputEvent::PointerButton {
                pressed,
                button,
                position,
                ..
            } => {
                let pos = self.map_point(*position);
                self.last_pointer_px = Some(pos);
                self.sender.push_event(InputEvent::PointerButton {
                    button: map_pointer_button(*button),
                    pressed: *pressed,
                });
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::SendInput(
                    self.sender.build_datagram(Some(pos)),
                ))
            }
            SurfaceInputEvent::Scroll {
                position,
                delta_x,
                delta_y,
                unit,
                phase,
            } => {
                let pos = self.map_point(*position);
                self.last_pointer_px = Some(pos);
                let factor = match unit {
                    ScrollUnit::Pixel => 1.0,
                    ScrollUnit::Line => SCROLL_PIXELS_PER_LINE,
                };
                // W3C WheelEvent uses positive deltaY for scrolling down (content moves up);
                // macOS CGEvent scroll deltas follow the opposite sign convention.
                #[allow(clippy::cast_possible_truncation)]
                let dx = (-*delta_x * factor) as f32;
                #[allow(clippy::cast_possible_truncation)]
                let dy = (-*delta_y * factor) as f32;
                self.sender.push_event(InputEvent::Scroll {
                    dx,
                    dy,
                    phase: map_scroll_phase(*phase),
                });
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::SendInput(
                    self.sender.build_datagram(Some(pos)),
                ))
            }
            SurfaceInputEvent::Key {
                pressed,
                code,
                modifiers,
                ..
            } => {
                if is_local_window_shortcut(*code, *modifiers) {
                    return ClientSurfaceOutcome::ignored(ClientSurfaceAction::None);
                }
                let Some(hid_usage) = w3c_code_to_hid_usage(*code) else {
                    return ClientSurfaceOutcome::ignored(ClientSurfaceAction::None);
                };
                let wire_modifiers = map_modifiers(*modifiers);
                if *pressed {
                    if modifiers.contains(Modifiers::META)
                        && !is_meta_modifier_key(*code)
                        && !self.meta_pressed_keys.contains(&hid_usage)
                    {
                        self.meta_pressed_keys.push(hid_usage);
                    }
                } else if is_meta_modifier_key(*code) && !modifiers.contains(Modifiers::META) {
                    self.release_meta_chord_keys(wire_modifiers);
                } else {
                    self.meta_pressed_keys.retain(|&usage| usage != hid_usage);
                }
                self.sender.push_event(InputEvent::Key {
                    hid_usage,
                    pressed: *pressed,
                    modifiers: wire_modifiers,
                });
                ClientSurfaceOutcome::handled(ClientSurfaceAction::SendInput(
                    self.sender.build_datagram(self.last_pointer_px),
                ))
            }
            SurfaceInputEvent::Modifiers(modifiers) => {
                if !modifiers.contains(Modifiers::META) && !self.meta_pressed_keys.is_empty() {
                    self.release_meta_chord_keys(map_modifiers(*modifiers));
                    return ClientSurfaceOutcome::ignored(ClientSurfaceAction::SendInput(
                        self.sender.build_datagram(self.last_pointer_px),
                    ));
                }
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::None)
            }
            SurfaceInputEvent::Focus(false) => {
                if !self.meta_pressed_keys.is_empty() {
                    self.release_meta_chord_keys(0);
                    return ClientSurfaceOutcome::ignored(ClientSurfaceAction::SendInput(
                        self.sender.build_datagram(self.last_pointer_px),
                    ));
                }
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::None)
            }
            SurfaceInputEvent::Paste(text) => ClientSurfaceOutcome::ignored(
                ClientSurfaceAction::PasteText(text.as_str().to_owned()),
            ),
            SurfaceInputEvent::Focus(true)
            | SurfaceInputEvent::TextInput(_)
            | SurfaceInputEvent::CompositionStart
            | SurfaceInputEvent::CompositionUpdate { .. }
            | SurfaceInputEvent::CompositionCommit(_)
            | SurfaceInputEvent::CompositionCancel => {
                ClientSurfaceOutcome::ignored(ClientSurfaceAction::None)
            }
        }
    }

    fn release_meta_chord_keys(&mut self, modifiers: u8) {
        for hid_usage in self.meta_pressed_keys.drain(..) {
            self.sender.push_event(InputEvent::Key {
                hid_usage,
                pressed: false,
                modifiers,
            });
        }
    }

    fn map_point(&self, point: Point) -> (f32, f32) {
        let host_w = f64::from(self.host_display.pixel_width);
        let host_h = f64::from(self.host_display.pixel_height);
        let norm_x = if self.surface_size.width > 0.0 {
            (point.x / self.surface_size.width).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let norm_y = if self.surface_size.height > 0.0 {
            (point.y / self.surface_size.height).clamp(0.0, 1.0)
        } else {
            0.0
        };
        #[allow(clippy::cast_possible_truncation)]
        ((norm_x * host_w) as f32, (norm_y * host_h) as f32)
    }
}

fn is_local_window_shortcut(code: Code, modifiers: Modifiers) -> bool {
    // Keep macOS's standard fullscreen toggle (`Ctrl+Cmd+F`) local so the user
    // can enter or exit fullscreen even while the remote desktop is focused.
    code == Code::KeyF
        && modifiers.contains(Modifiers::META)
        && modifiers.contains(Modifiers::CONTROL)
        && !modifiers.contains(Modifiers::ALT)
        && !modifiers.contains(Modifiers::SHIFT)
}

const fn is_meta_modifier_key(code: Code) -> bool {
    matches!(code, Code::MetaLeft | Code::MetaRight)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn round_even_positive_u32(value: f64) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        0
    } else {
        // Align to 2-pixel boundaries for 4:2:0 YCbCr (P010/NV12) and 2x Retina virtual displays.
        let rounded = value.round().min(f64::from(u32::MAX)) as u32;
        (rounded & !1).max(2)
    }
}

/// Converts a W3C [`SurfacePointerButton`] to Home Room's wire [`PointerButton`].
#[must_use]
pub const fn map_pointer_button(button: SurfacePointerButton) -> PointerButton {
    match button {
        SurfacePointerButton::Primary => PointerButton::Primary,
        SurfacePointerButton::Secondary => PointerButton::Secondary,
        SurfacePointerButton::Middle => PointerButton::Middle,
        SurfacePointerButton::Back => PointerButton::Other(3),
        SurfacePointerButton::Forward => PointerButton::Other(4),
    }
}

/// Converts a WaterUI [`ScrollPhase`] to Home Room's wire [`GesturePhase`].
#[must_use]
pub const fn map_scroll_phase(phase: ScrollPhase) -> GesturePhase {
    match phase {
        ScrollPhase::Discrete => GesturePhase::None,
        ScrollPhase::Contact(UiGesturePhase::Started) => GesturePhase::Began,
        ScrollPhase::Contact(UiGesturePhase::Moved) => GesturePhase::Changed,
        ScrollPhase::Contact(UiGesturePhase::Ended) => GesturePhase::Ended,
        ScrollPhase::Contact(UiGesturePhase::Cancelled) => GesturePhase::Cancelled,
        ScrollPhase::Momentum(_) => GesturePhase::Momentum,
    }
}

/// Encodes W3C [`Modifiers`] into Home Room's 4-bit modifier bitmask
/// (`bit0=Shift`, `bit1=Ctrl`, `bit2=Alt/Opt`, `bit3=Meta/Cmd`).
#[must_use]
pub const fn map_modifiers(modifiers: Modifiers) -> u8 {
    let mut bits = 0u8;
    if modifiers.contains(Modifiers::SHIFT) {
        bits |= 1 << 0;
    }
    if modifiers.contains(Modifiers::CONTROL) {
        bits |= 1 << 1;
    }
    if modifiers.contains(Modifiers::ALT) {
        bits |= 1 << 2;
    }
    if modifiers.contains(Modifiers::META) {
        bits |= 1 << 3;
    }
    bits
}

/// Maps a W3C physical key [`Code`] to its USB HID Usage Page `0x07` usage ID.
#[must_use]
pub const fn w3c_code_to_hid_usage(code: Code) -> Option<u16> {
    let usage = match code {
        Code::KeyA => 0x04,
        Code::KeyB => 0x05,
        Code::KeyC => 0x06,
        Code::KeyD => 0x07,
        Code::KeyE => 0x08,
        Code::KeyF => 0x09,
        Code::KeyG => 0x0A,
        Code::KeyH => 0x0B,
        Code::KeyI => 0x0C,
        Code::KeyJ => 0x0D,
        Code::KeyK => 0x0E,
        Code::KeyL => 0x0F,
        Code::KeyM => 0x10,
        Code::KeyN => 0x11,
        Code::KeyO => 0x12,
        Code::KeyP => 0x13,
        Code::KeyQ => 0x14,
        Code::KeyR => 0x15,
        Code::KeyS => 0x16,
        Code::KeyT => 0x17,
        Code::KeyU => 0x18,
        Code::KeyV => 0x19,
        Code::KeyW => 0x1A,
        Code::KeyX => 0x1B,
        Code::KeyY => 0x1C,
        Code::KeyZ => 0x1D,
        Code::Digit1 => 0x1E,
        Code::Digit2 => 0x1F,
        Code::Digit3 => 0x20,
        Code::Digit4 => 0x21,
        Code::Digit5 => 0x22,
        Code::Digit6 => 0x23,
        Code::Digit7 => 0x24,
        Code::Digit8 => 0x25,
        Code::Digit9 => 0x26,
        Code::Digit0 => 0x27,
        Code::Enter => 0x28,
        Code::Escape => 0x29,
        Code::Backspace => 0x2A,
        Code::Tab => 0x2B,
        Code::Space => 0x2C,
        Code::Minus => 0x2D,
        Code::Equal => 0x2E,
        Code::BracketLeft => 0x2F,
        Code::BracketRight => 0x30,
        Code::Backslash => 0x31,
        Code::Semicolon => 0x33,
        Code::Quote => 0x34,
        Code::Backquote => 0x35,
        Code::Comma => 0x36,
        Code::Period => 0x37,
        Code::Slash => 0x38,
        Code::CapsLock => 0x39,
        Code::F1 => 0x3A,
        Code::F2 => 0x3B,
        Code::F3 => 0x3C,
        Code::F4 => 0x3D,
        Code::F5 => 0x3E,
        Code::F6 => 0x3F,
        Code::F7 => 0x40,
        Code::F8 => 0x41,
        Code::F9 => 0x42,
        Code::F10 => 0x43,
        Code::F11 => 0x44,
        Code::F12 => 0x45,
        Code::Insert => 0x49,
        Code::Home => 0x4A,
        Code::PageUp => 0x4B,
        Code::Delete => 0x4C,
        Code::End => 0x4D,
        Code::PageDown => 0x4E,
        Code::ArrowRight => 0x4F,
        Code::ArrowLeft => 0x50,
        Code::ArrowDown => 0x51,
        Code::ArrowUp => 0x52,
        Code::ControlLeft => 0xE0,
        Code::ShiftLeft => 0xE1,
        Code::AltLeft => 0xE2,
        Code::MetaLeft => 0xE3,
        Code::ControlRight => 0xE4,
        Code::ShiftRight => 0xE5,
        Code::AltRight => 0xE6,
        Code::MetaRight => 0xE7,
        _ => return None,
    };
    Some(usage)
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use homeroom::protocol::InputDeduplicator;
    use waterui::graphics::input::{Key, NamedKey};

    use super::*;

    fn test_display() -> DisplayMode {
        DisplayMode {
            pixel_width: 2752,
            pixel_height: 2064,
            scale_factor: 2.0,
            refresh_hz: 60,
            hdr_pq: true,
        }
    }

    #[test]
    fn maps_surface_pointer_keys_and_scroll_through_deduplicator() {
        let mut encoder = ClientInputEncoder::new(test_display());
        let mut dedup = InputDeduplicator::new();

        // Resize viewport to match 13" iPad Pro logical points at 2x scale.
        assert_eq!(
            encoder
                .handle_event(&SurfaceInputEvent::Resize {
                    size: Size::new(1376.0, 1032.0),
                    scale: 2.0,
                })
                .action,
            ClientSurfaceAction::None
        );

        // Move pointer to center (688, 516 pt -> 1376, 1032 px).
        let ClientSurfaceAction::SendInput(d1) = encoder
            .handle_event(&SurfaceInputEvent::PointerMove {
                position: Point::new(688.0, 516.0),
            })
            .action
        else {
            panic!("expected SendInput");
        };
        assert_eq!(d1.absolute_pos, Some((1376.0, 1032.0)));
        let _ = dedup.ingest(&d1).expect("first datagram accepted");

        // Drop the primary click datagram on the wire, then deliver a key press datagram.
        let ClientSurfaceAction::SendInput(dropped_click) = encoder
            .handle_event(&SurfaceInputEvent::PointerButton {
                pressed: true,
                button: SurfacePointerButton::Primary,
                position: Point::new(688.0, 516.0),
                click_count: NonZeroU32::new(1).expect("non-zero"),
            })
            .action
        else {
            panic!("expected click SendInput");
        };
        assert_eq!(dropped_click.recent_events.len(), 1);

        let key_outcome = encoder.handle_event(&SurfaceInputEvent::Key {
            pressed: true,
            key: Key::Character("c".into()),
            code: Code::KeyC,
            modifiers: Modifiers::META,
            repeat: false,
        });
        assert_eq!(key_outcome.handling, SurfaceInputHandling::Handled);
        let ClientSurfaceAction::SendInput(key_pkt) = key_outcome.action else {
            panic!("expected key SendInput");
        };
        // Host deduplicator recovers both the dropped click and the Cmd+C key press in 0 RTT.
        let applied = dedup.ingest(&key_pkt).expect("key datagram accepted");
        assert_eq!(applied.lost_events, 0);
        assert_eq!(applied.new_events.len(), 2);
        assert_eq!(
            applied.new_events[0],
            InputEvent::PointerButton {
                button: PointerButton::Primary,
                pressed: true,
            }
        );
        assert_eq!(
            applied.new_events[1],
            InputEvent::Key {
                hid_usage: 0x06,
                pressed: true,
                modifiers: 1 << 3,
            }
        );
    }

    #[test]
    fn emits_display_mode_update_on_viewport_resize() {
        let mut encoder = ClientInputEncoder::new(test_display());
        let outcome = encoder.handle_event(&SurfaceInputEvent::Resize {
            size: Size::new(1032.0, 1376.0),
            scale: 2.0,
        });
        assert_eq!(outcome.handling, SurfaceInputHandling::Ignored);
        assert_eq!(
            outcome.action,
            ClientSurfaceAction::UpdateDisplayMode(DisplayMode {
                pixel_width: 2064,
                pixel_height: 2752,
                scale_factor: 2.0,
                refresh_hz: 60,
                hdr_pq: true,
            })
        );
    }

    #[test]
    fn claims_remote_command_shortcuts_keeps_fullscreen_local_and_releases_meta_chords() {
        let mut encoder = ClientInputEncoder::new(test_display());
        let mut dedup = InputDeduplicator::new();

        // Ctrl+Cmd+F stays local so macOS toggles Home Room fullscreen.
        let fullscreen = encoder.handle_event(&SurfaceInputEvent::Key {
            pressed: true,
            key: Key::Character("f".into()),
            code: Code::KeyF,
            modifiers: Modifiers::META | Modifiers::CONTROL,
            repeat: false,
        });
        assert_eq!(fullscreen.handling, SurfaceInputHandling::Ignored);
        assert_eq!(fullscreen.action, ClientSurfaceAction::None);

        // Cmd+W is claimed by the remote desktop view and forwarded to the host.
        let cmd_w = encoder.handle_event(&SurfaceInputEvent::Key {
            pressed: true,
            key: Key::Character("w".into()),
            code: Code::KeyW,
            modifiers: Modifiers::META,
            repeat: false,
        });
        assert_eq!(cmd_w.handling, SurfaceInputHandling::Handled);
        let ClientSurfaceAction::SendInput(cmd_w_pkt) = cmd_w.action else {
            panic!("expected Cmd+W SendInput");
        };
        let applied = dedup.ingest(&cmd_w_pkt).expect("Cmd+W datagram accepted");
        assert_eq!(
            applied.new_events,
            vec![InputEvent::Key {
                hid_usage: 0x1A,
                pressed: true,
                modifiers: 1 << 3,
            }]
        );

        // Releasing Command synthesizes a release for KeyW before releasing MetaLeft.
        let release_meta = encoder.handle_event(&SurfaceInputEvent::Key {
            pressed: false,
            key: Key::Named(NamedKey::Meta),
            code: Code::MetaLeft,
            modifiers: Modifiers::empty(),
            repeat: false,
        });
        let ClientSurfaceAction::SendInput(release_pkt) = release_meta.action else {
            panic!("expected MetaLeft release SendInput");
        };
        let applied = dedup
            .ingest(&release_pkt)
            .expect("MetaLeft release accepted");
        assert_eq!(
            applied.new_events,
            vec![
                InputEvent::Key {
                    hid_usage: 0x1A,
                    pressed: false,
                    modifiers: 0,
                },
                InputEvent::Key {
                    hid_usage: 0xE3,
                    pressed: false,
                    modifiers: 0,
                },
            ]
        );
    }
}
