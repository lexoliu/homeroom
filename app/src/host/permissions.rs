//! macOS privacy permission checks and system registration prompts for the
//! Home Room host (Screen Recording and HID event injection).

use objc2_core_graphics::{
    CGPreflightPostEventAccess, CGPreflightScreenCaptureAccess, CGRequestPostEventAccess,
    CGRequestScreenCaptureAccess,
};

/// Current macOS privacy grants required to stream a virtual display and inject
/// remote keyboard and pointer events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostPermissions {
    /// Whether `ScreenCaptureKit` is permitted to capture display frames.
    pub screen_recording: bool,
    /// Whether `CGEvent::post` is permitted to inject remote HID events.
    pub post_events: bool,
}

impl HostPermissions {
    /// Reads the current macOS permission status without showing system dialogs.
    #[must_use]
    pub fn check() -> Self {
        Self {
            screen_recording: CGPreflightScreenCaptureAccess(),
            post_events: CGPreflightPostEventAccess(),
        }
    }

    /// Triggers the macOS Screen Recording prompt so Home Room registers in
    /// System Settings → Privacy & Security → Screen & System Audio Recording.
    #[must_use]
    pub fn request_screen_recording() -> bool {
        CGRequestScreenCaptureAccess()
    }

    /// Triggers the macOS HID event-posting prompt so Home Room registers in
    /// System Settings → Privacy & Security for remote input injection.
    #[must_use]
    pub fn request_post_events() -> bool {
        CGRequestPostEventAccess()
    }
}
