//! Home Room: remote desktop from an iPad client to a Mac host over a direct
//! Tailscale path.
//!
//! This crate holds the platform-independent types shared by `homeroom-host`
//! (macOS) and `homeroom-client` (iPadOS).

#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod host_name;

pub use host_name::{HostName, HostNameError};
