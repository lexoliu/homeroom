//! Platform clipboard adapter bridging `waterkit-clipboard` with
//! [`ClipboardSyncEngine`](crate::clipboard::ClipboardSyncEngine).
//!
//! Shared by both `homeroom-host` (macOS) and `homeroom-client` (iPadOS) so
//! UTI mapping, echo suppression, and lazy payload reading live in one place.

use std::path::PathBuf;

use thiserror::Error;
use waterkit_clipboard::{Clipboard, ClipboardError, ClipboardStream};

use crate::clipboard::{ClipboardAction, ClipboardSyncConfig, ClipboardSyncEngine};
use crate::protocol::{ClipboardItemMeta, ClipboardTypeOffer};

/// Apple UTI for UTF-8 plain text.
pub const UTI_PLAIN_TEXT: &str = "public.utf8-plain-text";
/// Apple UTI for HTML snippets.
pub const UTI_HTML: &str = "public.html";
/// Apple UTI for PNG images.
pub const UTI_PNG: &str = "public.png";
/// Apple UTI for file URLs.
pub const UTI_FILE_URL: &str = "public.file-url";

/// Errors raised when bridging the local OS clipboard with Home Room's wire protocol.
#[derive(Debug, Error)]
pub enum ClipboardBridgeError {
    /// Underlying OS pasteboard operation failed.
    #[error("clipboard error: {0}")]
    Platform(#[from] ClipboardError),
    /// Remote text or HTML payload was not valid UTF-8.
    #[error("invalid UTF-8 payload for {uti}: {source}")]
    InvalidUtf8 {
        /// Representation UTI that failed decoding.
        uti: String,
        /// Underlying UTF-8 error.
        source: std::str::Utf8Error,
    },
}

/// Echo-suppressing local OS clipboard bridge backed by `waterkit-clipboard`.
#[derive(Debug)]
pub struct LocalClipboardBridge {
    clipboard: Clipboard,
    engine: ClipboardSyncEngine,
    next_change_count: u64,
}

impl LocalClipboardBridge {
    /// Opens the platform clipboard with the given synchronization settings.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardBridgeError::Platform`] if the OS clipboard cannot be opened.
    pub fn new(config: ClipboardSyncConfig) -> Result<Self, ClipboardBridgeError> {
        Ok(Self {
            clipboard: Clipboard::new()?,
            engine: ClipboardSyncEngine::new(config),
            next_change_count: 0,
        })
    }

    /// Starts an event-driven watcher for OS clipboard mutations.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardBridgeError::Platform`] if watching cannot start.
    pub async fn watch(&self) -> Result<ClipboardStream, ClipboardBridgeError> {
        Ok(self.clipboard.watch().await?)
    }

    /// Queries the OS clipboard's advertised representations without eagerly
    /// materializing large payloads, advancing [`ClipboardSyncEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardBridgeError::Platform`] if format inspection fails.
    pub fn on_local_clipboard_changed(&mut self) -> Result<ClipboardAction, ClipboardBridgeError> {
        let items = inspect_offers(&self.clipboard)?;
        self.next_change_count = self.next_change_count.wrapping_add(1);
        Ok(self.engine.on_local_change(self.next_change_count, items))
    }

    /// Handles an incoming remote clipboard metadata offer and decides whether
    /// any small representation should be fetched eagerly.
    pub fn on_remote_offer(
        &mut self,
        remote_change_count: u64,
        items: Vec<ClipboardItemMeta>,
    ) -> ClipboardAction {
        self.engine.on_remote_offer(remote_change_count, items)
    }

    /// Lazily reads the requested UTI bytes from the local OS clipboard in
    /// response to a peer's [`ClipboardMetaMessage::Fetch`](crate::protocol::ClipboardMetaMessage::Fetch).
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardBridgeError::Platform`] if reading the clipboard fails.
    pub async fn read_payload(&self, uti: &str) -> Result<Option<Vec<u8>>, ClipboardBridgeError> {
        match uti {
            UTI_PLAIN_TEXT => Ok(self.clipboard.text().await?.map(String::into_bytes)),
            UTI_HTML => Ok(self.clipboard.html().await?.map(String::into_bytes)),
            UTI_PNG => Ok(self.clipboard.binary("image/png").await?),
            UTI_FILE_URL => {
                let paths = self.clipboard.files().await?;
                if paths.is_empty() {
                    return Ok(None);
                }
                Ok(Some(encode_file_url_list(&paths).into_bytes()))
            }
            custom => Ok(self.clipboard.binary(custom).await?),
        }
    }

    /// Writes a received remote representation into the local OS clipboard and
    /// marks the resulting change token to suppress ping-pong echoes.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardBridgeError`] if UTF-8 decoding or pasteboard writing fails.
    pub fn apply_remote_payload(
        &mut self,
        uti: &str,
        bytes: &[u8],
    ) -> Result<(), ClipboardBridgeError> {
        match uti {
            UTI_PLAIN_TEXT => {
                let text = std::str::from_utf8(bytes).map_err(|source| {
                    ClipboardBridgeError::InvalidUtf8 {
                        uti: uti.to_owned(),
                        source,
                    }
                })?;
                self.clipboard.set_text(text)?;
            }
            UTI_HTML => {
                let html = std::str::from_utf8(bytes).map_err(|source| {
                    ClipboardBridgeError::InvalidUtf8 {
                        uti: uti.to_owned(),
                        source,
                    }
                })?;
                self.clipboard.set_html(html, None)?;
            }
            UTI_PNG => {
                self.clipboard.set_binary(bytes, "image/png")?;
            }
            custom => {
                self.clipboard.set_binary(bytes, custom)?;
            }
        }
        self.next_change_count = self.next_change_count.wrapping_add(1);
        self.engine
            .mark_local_write_from_remote(self.next_change_count);
        Ok(())
    }
}

/// Inspects currently available clipboard types without copying payloads.
fn inspect_offers(clipboard: &Clipboard) -> Result<Vec<ClipboardItemMeta>, ClipboardError> {
    let mut offers = Vec::new();
    if clipboard.has_files()? {
        offers.push(ClipboardTypeOffer {
            uti: UTI_FILE_URL.to_owned(),
            byte_len: None,
        });
    }
    if clipboard.has_image()? {
        offers.push(ClipboardTypeOffer {
            uti: UTI_PNG.to_owned(),
            byte_len: None,
        });
    }
    if clipboard.has_html()? {
        offers.push(ClipboardTypeOffer {
            uti: UTI_HTML.to_owned(),
            byte_len: None,
        });
    }
    if clipboard.has_text()? {
        offers.push(ClipboardTypeOffer {
            uti: UTI_PLAIN_TEXT.to_owned(),
            byte_len: None,
        });
    }
    if offers.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![ClipboardItemMeta { offers }])
    }
}

/// Formats file paths as a newline-separated `text/uri-list` payload.
#[must_use]
pub fn encode_file_url_list(paths: &[PathBuf]) -> String {
    let mut out = String::new();
    for (idx, path) in paths.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str("file://");
        for byte in path.to_string_lossy().as_bytes() {
            match *byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                    out.push(char::from(*byte));
                }
                other => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "%{other:02X}");
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_cjk_and_space_file_urls() {
        let paths = vec![
            PathBuf::from("/Users/lexoliu/Documents/报告 日本語 한국어.txt"),
            PathBuf::from("/tmp/plain_file.png"),
        ];
        let encoded = encode_file_url_list(&paths);
        let lines: Vec<&str> = encoded.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("file:///Users/lexoliu/Documents/"));
        assert!(lines[0].contains("%20"));
        assert!(!lines[0].contains(' '));
        assert_eq!(lines[1], "file:///tmp/plain_file.png");
    }
}
