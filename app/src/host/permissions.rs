//! macOS privacy permission checks, system registration prompts, and direct
//! System Settings deep links for the Home Room host.

use std::process::Command;

use objc2_core_graphics::{
    CGPreflightPostEventAccess, CGPreflightScreenCaptureAccess, CGRequestPostEventAccess,
    CGRequestScreenCaptureAccess,
};

const SCREEN_RECORDING_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";
const INPUT_CONTROL_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";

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

    /// Whether all macOS privacy permissions required for hosting are granted.
    #[must_use]
    pub const fn all_granted(self) -> bool {
        self.screen_recording && self.post_events
    }

    /// Triggers the macOS Screen Recording prompt so Home Room registers in
    /// System Settings and opens the Screen & System Audio Recording pane.
    #[must_use]
    pub fn request_screen_recording() -> bool {
        let granted = CGRequestScreenCaptureAccess();
        if !granted {
            open_settings_url(SCREEN_RECORDING_SETTINGS_URL);
        }
        granted
    }

    /// Triggers the macOS HID event-posting prompt so Home Room registers in
    /// System Settings and opens the Accessibility / Input pane.
    #[must_use]
    pub fn request_post_events() -> bool {
        let granted = CGRequestPostEventAccess();
        if !granted {
            open_settings_url(INPUT_CONTROL_SETTINGS_URL);
        }
        granted
    }
}

fn open_settings_url(url: &str) {
    let _ = Command::new("/usr/bin/open").arg(url).spawn();
}
