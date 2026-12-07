//! Bidirectional drag-and-drop transfer state machine and safe filename
//! sanitization for Home Room.
//!
//! Each dragged file streams over its own unidirectional WebTransport stream
//! ([`StreamKind::FileDrag`](crate::protocol::StreamKind::FileDrag)) with an
//! explicit byte length, progress tracking, and cancellation support.

use std::collections::HashMap;

use thiserror::Error;

/// Direction of a cross-device drag transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragDirection {
    /// File dragged from the iPad client onto the Mac host.
    ClientToHost,
    /// File dragged off the Mac host edge into the iPad client.
    HostToClient,
}

/// Lifecycle state of one dragged file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    /// Transfer is actively streaming bytes.
    InProgress {
        /// Bytes received so far.
        received_bytes: u64,
        /// Declared total byte length.
        total_bytes: u64,
    },
    /// All declared bytes arrived cleanly.
    Completed {
        /// Total bytes written.
        total_bytes: u64,
    },
    /// Transfer was cancelled by either peer or failed mid-stream.
    Cancelled {
        /// Human-readable cancellation reason.
        reason: String,
    },
}

/// Metadata and live state for one active drag-and-drop file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DragTransfer {
    /// Unique transfer identifier assigned by the sender.
    pub transfer_id: u64,
    /// Transfer direction.
    pub direction: DragDirection,
    /// Sanitized leaf filename safe to create inside a staging directory.
    pub safe_file_name: String,
    /// Apple UTI describing the file payload.
    pub uti: String,
    /// Current transfer status.
    pub status: TransferStatus,
}

/// Errors returned by [`DragTransferRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DragError {
    /// A transfer with this ID already exists.
    #[error("duplicate drag transfer id {0}")]
    DuplicateTransfer(u64),
    /// Referenced transfer ID is unknown.
    #[error("unknown drag transfer id {0}")]
    UnknownTransfer(u64),
    /// Received chunk would exceed the declared `total_bytes`.
    #[error("drag transfer {transfer_id} overflowed declared size ({received} > {declared})")]
    SizeOverflow {
        /// Transfer identifier.
        transfer_id: u64,
        /// Cumulative bytes after this chunk.
        received: u64,
        /// Declared total bytes.
        declared: u64,
    },
    /// Transfer is already completed or cancelled.
    #[error("drag transfer {0} is no longer active")]
    NotActive(u64),
}

/// Tracks concurrent bidirectional drag-and-drop file transfers.
#[derive(Debug, Default)]
pub struct DragTransferRegistry {
    transfers: HashMap<u64, DragTransfer>,
}

impl DragTransferRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new incoming or outgoing drag transfer, sanitizing `raw_file_name`.
    ///
    /// # Errors
    ///
    /// Returns [`DragError::DuplicateTransfer`] if `transfer_id` is already tracked.
    pub fn start(
        &mut self,
        transfer_id: u64,
        direction: DragDirection,
        raw_file_name: &str,
        uti: String,
        total_bytes: u64,
    ) -> Result<&DragTransfer, DragError> {
        if self.transfers.contains_key(&transfer_id) {
            return Err(DragError::DuplicateTransfer(transfer_id));
        }
        let status = if total_bytes == 0 {
            TransferStatus::Completed { total_bytes: 0 }
        } else {
            TransferStatus::InProgress {
                received_bytes: 0,
                total_bytes,
            }
        };
        let entry = DragTransfer {
            transfer_id,
            direction,
            safe_file_name: sanitize_leaf_filename(raw_file_name),
            uti,
            status,
        };
        self.transfers.insert(transfer_id, entry);
        Ok(self.transfers.get(&transfer_id).expect("just inserted"))
    }

    /// Advances progress by `chunk_bytes`, transitioning to [`TransferStatus::Completed`]
    /// once `received_bytes == total_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`DragError`] if the transfer is unknown, inactive, or overflows.
    pub fn record_chunk(
        &mut self,
        transfer_id: u64,
        chunk_bytes: u64,
    ) -> Result<&TransferStatus, DragError> {
        let transfer = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(DragError::UnknownTransfer(transfer_id))?;
        match transfer.status {
            TransferStatus::InProgress {
                received_bytes,
                total_bytes,
            } => {
                let next = received_bytes.saturating_add(chunk_bytes);
                if next > total_bytes {
                    return Err(DragError::SizeOverflow {
                        transfer_id,
                        received: next,
                        declared: total_bytes,
                    });
                }
                transfer.status = if next == total_bytes {
                    TransferStatus::Completed { total_bytes }
                } else {
                    TransferStatus::InProgress {
                        received_bytes: next,
                        total_bytes,
                    }
                };
                Ok(&transfer.status)
            }
            TransferStatus::Completed { .. } | TransferStatus::Cancelled { .. } => {
                Err(DragError::NotActive(transfer_id))
            }
        }
    }

    /// Marks an active transfer as cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`DragError::UnknownTransfer`] if `transfer_id` is absent.
    pub fn cancel(&mut self, transfer_id: u64, reason: impl Into<String>) -> Result<(), DragError> {
        let transfer = self
            .transfers
            .get_mut(&transfer_id)
            .ok_or(DragError::UnknownTransfer(transfer_id))?;
        transfer.status = TransferStatus::Cancelled {
            reason: reason.into(),
        };
        Ok(())
    }

    /// Removes and returns a finished or cancelled transfer record.
    pub fn remove(&mut self, transfer_id: u64) -> Option<DragTransfer> {
        self.transfers.remove(&transfer_id)
    }

    /// Looks up a transfer by ID.
    #[must_use]
    pub fn get(&self, transfer_id: u64) -> Option<&DragTransfer> {
        self.transfers.get(&transfer_id)
    }
}

/// Sanitizes an untrusted peer-supplied filename into a safe single path
/// component suitable for creating inside a staging directory.
///
/// Strips directory components, control characters, path separators (`/` and
/// `\`), and macOS HFS/Finder colon separators (`:`), avoids `.` / `..` and
/// hidden dot-prefixed names, and caps length to 255 UTF-8 bytes (APFS limit).
#[must_use]
pub fn sanitize_leaf_filename(raw: &str) -> String {
    // Take only the final path segment across both POSIX and Windows separators.
    let leaf = raw
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("");

    let mut cleaned = String::with_capacity(leaf.len().min(255));
    for ch in leaf.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '\0') {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > 255 {
            break;
        }
        cleaned.push(ch);
    }

    // Strip leading dots/spaces to avoid hidden files or `.` / `..` traversal.
    let trimmed = cleaned.trim_start_matches(['.', ' ']).trim_end();
    if trimmed.is_empty() {
        "dropped-file".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_traversal_separators_and_preserves_cjk() {
        assert_eq!(sanitize_leaf_filename("../../etc/passwd"), "passwd");
        assert_eq!(
            sanitize_leaf_filename(r"C:\Users\me\secret.txt"),
            "secret.txt"
        );
        assert_eq!(sanitize_leaf_filename("...hidden"), "hidden");
        assert_eq!(sanitize_leaf_filename("///..///"), "dropped-file");
        // CJK filenames (Chinese, Japanese, Korean) survive intact.
        assert_eq!(
            sanitize_leaf_filename("设计稿_仕様書_문서.pdf"),
            "设计稿_仕様書_문서.pdf"
        );
    }

    #[test]
    fn registry_tracks_progress_completion_and_overflow() {
        let mut reg = DragTransferRegistry::new();
        let tr = reg
            .start(
                7,
                DragDirection::ClientToHost,
                "../photos/风景_風景_풍경.heic",
                "public.heic".into(),
                1000,
            )
            .unwrap();
        assert_eq!(tr.safe_file_name, "风景_風景_풍경.heic");

        assert_eq!(
            reg.record_chunk(7, 400).unwrap(),
            &TransferStatus::InProgress {
                received_bytes: 400,
                total_bytes: 1000,
            }
        );
        assert!(matches!(
            reg.record_chunk(7, 700),
            Err(DragError::SizeOverflow { .. })
        ));
        assert_eq!(
            reg.record_chunk(7, 600).unwrap(),
            &TransferStatus::Completed { total_bytes: 1000 }
        );
        assert!(matches!(
            reg.record_chunk(7, 1),
            Err(DragError::NotActive(7))
        ));
    }
}
