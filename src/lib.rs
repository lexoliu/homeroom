//! Home Room: remote desktop from an iPad (or browser) client to a Mac host
//! over a direct Tailscale WebTransport path.
//!
//! This crate holds the platform-independent core shared by `homeroom-app`
//! (macOS host + client, iPadOS/iOS client) and future WebAssembly clients:
//! validated host names, the v1 wire protocol, Reed-Solomon SIMD FEC video
//! framing, delay-gradient congestion control, Passkey authentication, and the
//! transport-agnostic session state machines.

#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

pub mod auth;
pub mod clipboard;
#[cfg(feature = "clipboard")]
pub mod clipboard_bridge;
pub mod drag;
pub mod fec;
mod host_name;
pub mod protocol;
pub mod rate_control;
pub mod session;
pub mod wire_stream;

pub use host_name::{HostName, HostNameError};
