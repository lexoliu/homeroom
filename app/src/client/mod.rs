//! Cross-platform Home Room client subsystem: WebTransport connection, Passkey
//! assertion signing, hardware HEVC Main10 decoding, cursor overlay, and input
//! encoding.

pub mod cursor;
pub mod device_key;
pub mod discovery;
pub mod input;
pub mod passkey;
pub mod session_runner;
pub mod transport;
pub mod video;
