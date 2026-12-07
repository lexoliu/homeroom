//! Bidirectional drag-and-drop transfer state machine and safe filename
//! sanitization for Home Room.
//!
//! Each dragged file streams over its own unidirectional WebTransport stream
//! ([`StreamKind::FileDrag`](crate::protocol::StreamKind::FileDrag)) with an
//! explicit byte length, progress tracking, and cancellation support.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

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

/// Errors raised while staging dragged files on local storage.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DragStagingError {
    /// Drag transfer state machine rejected the operation.
    #[error(transparent)]
    Drag(#[from] DragError),
    /// Filesystem I/O failed while creating, writing, or finalizing a staged file.
    #[error("drag staging I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug)]
struct ActiveStagedFile {
    part_path: PathBuf,
    final_path: PathBuf,
    file: File,
}

/// Safe local staging directory backing incoming cross-device drag-and-drop
/// file transfers.
///
/// Incoming transfers stream into exclusive `.part-<id>` temporary files and
/// atomically rename to a collision-free sanitized leaf filename only once the
/// declared byte count completes. Cancelled or dropped incomplete transfers
/// remove their temporary `.part` files automatically.
#[derive(Debug)]
pub struct DragStagingStore {
    staging_dir: PathBuf,
    registry: DragTransferRegistry,
    active_files: HashMap<u64, ActiveStagedFile>,
}

impl DragStagingStore {
    /// Opens or creates `staging_dir` for staging dragged files.
    ///
    /// # Errors
    ///
    /// Returns [`DragStagingError::Io`] if `staging_dir` cannot be created.
    pub fn new(staging_dir: PathBuf) -> Result<Self, DragStagingError> {
        fs::create_dir_all(&staging_dir)?;
        Ok(Self {
            staging_dir,
            registry: DragTransferRegistry::new(),
            active_files: HashMap::new(),
        })
    }

    /// Root staging directory path.
    #[must_use]
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Looks up live transfer metadata.
    #[must_use]
    pub fn get(&self, transfer_id: u64) -> Option<&DragTransfer> {
        self.registry.get(transfer_id)
    }

    /// Starts staging a new incoming dragged file, returning `Some(final_path)`
    /// immediately if `total_bytes == 0`, or `None` while chunks are pending.
    ///
    /// # Errors
    ///
    /// Returns [`DragStagingError`] on duplicate transfer ID or filesystem failure.
    pub fn begin_incoming(
        &mut self,
        transfer_id: u64,
        direction: DragDirection,
        raw_file_name: &str,
        uti: String,
        total_bytes: u64,
    ) -> Result<Option<PathBuf>, DragStagingError> {
        let safe_name = self
            .registry
            .start(transfer_id, direction, raw_file_name, uti, total_bytes)?
            .safe_file_name
            .clone();
        let final_path = self.pick_unique_final_path(&safe_name);
        let part_path = self.staging_dir.join(format!(".part-{transfer_id}"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)?;
        if total_bytes == 0 {
            drop(file);
            fs::rename(&part_path, &final_path)?;
            return Ok(Some(final_path));
        }
        self.active_files.insert(
            transfer_id,
            ActiveStagedFile {
                part_path,
                final_path,
                file,
            },
        );
        Ok(None)
    }

    /// Appends one chunk of bytes to an active staged transfer, returning
    /// `Ok(Some(final_path))` when the final byte arrives and atomic rename succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`DragStagingError`] on unknown/overflowing transfer or I/O error.
    pub fn write_chunk(
        &mut self,
        transfer_id: u64,
        chunk: &[u8],
    ) -> Result<Option<PathBuf>, DragStagingError> {
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let status = self.registry.record_chunk(transfer_id, chunk_len)?.clone();
        let Some(active) = self.active_files.get_mut(&transfer_id) else {
            return Err(DragError::NotActive(transfer_id).into());
        };
        active.file.write_all(chunk)?;
        if matches!(status, TransferStatus::Completed { .. }) {
            let mut completed = self
                .active_files
                .remove(&transfer_id)
                .ok_or(DragError::NotActive(transfer_id))?;
            completed.file.flush()?;
            drop(completed.file);
            fs::rename(&completed.part_path, &completed.final_path)?;
            return Ok(Some(completed.final_path));
        }
        Ok(None)
    }

    /// Cancels an active transfer and deletes its partial `.part` file.
    ///
    /// # Errors
    ///
    /// Returns [`DragStagingError`] if `transfer_id` is unknown.
    pub fn cancel(
        &mut self,
        transfer_id: u64,
        reason: impl Into<String>,
    ) -> Result<(), DragStagingError> {
        self.registry.cancel(transfer_id, reason)?;
        if let Some(active) = self.active_files.remove(&transfer_id) {
            drop(active.file);
            let _ = fs::remove_file(&active.part_path);
        }
        Ok(())
    }

    fn pick_unique_final_path(&self, safe_name: &str) -> PathBuf {
        let initial = self.staging_dir.join(safe_name);
        if !self.is_path_claimed(&initial) {
            return initial;
        }
        let path = Path::new(safe_name);
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("dropped-file");
        let ext = path.extension().and_then(|e| e.to_str());
        for idx in 2u32.. {
            let candidate_name = match ext {
                Some(ext) if !ext.is_empty() => format!("{stem} ({idx}).{ext}"),
                _ => format!("{stem} ({idx})"),
            };
            let candidate = self.staging_dir.join(candidate_name);
            if !self.is_path_claimed(&candidate) {
                return candidate;
            }
        }
        initial
    }

    fn is_path_claimed(&self, candidate: &Path) -> bool {
        candidate.exists()
            || self
                .active_files
                .values()
                .any(|active| active.final_path == candidate)
    }
}

impl Drop for DragStagingStore {
    fn drop(&mut self) {
        for (_, active) in self.active_files.drain() {
            drop(active.file);
            let _ = fs::remove_file(&active.part_path);
        }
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

    #[test]
    fn staging_store_writes_dedups_cjk_names_and_cleans_cancelled_parts() {
        let dir =
            std::env::temp_dir().join(format!("homeroom-drag-staging-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = DragStagingStore::new(dir.clone()).unwrap();

        // First CJK file completes atomically across two chunks.
        assert!(
            store
                .begin_incoming(
                    1,
                    DragDirection::ClientToHost,
                    "../docs/设计稿_仕様書_문서.txt",
                    "public.utf8-plain-text".into(),
                    11,
                )
                .unwrap()
                .is_none()
        );
        assert!(store.write_chunk(1, b"hello ").unwrap().is_none());
        let p1 = store
            .write_chunk(1, b"world")
            .unwrap()
            .expect("completed path");
        assert_eq!(p1.file_name().unwrap(), "设计稿_仕様書_문서.txt");
        assert_eq!(fs::read(&p1).unwrap(), b"hello world");

        // Second file with identical leaf name picks collision-free `(2)` suffix.
        let p2 = store
            .begin_incoming(
                2,
                DragDirection::ClientToHost,
                "设计稿_仕様書_문서.txt",
                "public.utf8-plain-text".into(),
                0,
            )
            .unwrap()
            .expect("zero-byte file completes immediately");
        assert_eq!(p2.file_name().unwrap(), "设计稿_仕様書_문서 (2).txt");
        assert_eq!(fs::read(&p2).unwrap(), b"");

        // Cancelled transfer cleans up its `.part` file.
        store
            .begin_incoming(
                3,
                DragDirection::HostToClient,
                "large.bin",
                "public.data".into(),
                100,
            )
            .unwrap();
        store.write_chunk(3, b"partial").unwrap();
        assert!(dir.join(".part-3").exists());
        store.cancel(3, "user cancelled").unwrap();
        assert!(!dir.join(".part-3").exists());

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}
