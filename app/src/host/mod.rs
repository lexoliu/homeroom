//! macOS Home Room host subsystem: Tailscale TLS provisioning, embedded Skyzen
//! WebTransport server, Passkey credential store, HDR virtual display capture,
//! VideoToolbox HEVC Main10 encoding, cursor observation, and input injection.

pub mod credentials;
pub mod cursor;
pub mod input;
pub mod pairing;
pub mod passkey;
pub mod permissions;
pub mod session_runner;
pub mod tailscale;
pub mod transport;
pub mod video;
