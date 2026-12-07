//! Bidirectional clipboard synchronization state machine with echo suppression,
//! UTI preference ordering, and lazy payload fetch planning.
//!
//! Both macOS (`NSPasteboard`) and iPadOS (`UIPasteboard`) expose a monotonic
//! `changeCount` plus UTI-typed items. [`ClipboardSyncEngine`] prevents ping-pong
//! loops when a remote offer is written into the local pasteboard and decides
//! which representations should be fetched eagerly versus lazily on paste.

use std::collections::BTreeSet;

use sha2::{Digest as _, Sha256};

use crate::protocol::{ClipboardItemMeta, ClipboardMetaMessage, ClipboardTypeOffer};

/// Runtime settings controlling clipboard fetch behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardSyncConfig {
    /// Representations at or below this size may be prefetched eagerly; larger
    /// payloads stay lazy until the user pastes.
    pub eager_fetch_threshold_bytes: u64,
}

impl Default for ClipboardSyncConfig {
    fn default() -> Self {
        Self {
            // 256 KiB covers typical text/HTML snippets while keeping images/files lazy.
            eager_fetch_threshold_bytes: 256 * 1024,
        }
    }
}

/// Ordered UTI preference list used when selecting the best representation of a
/// clipboard item to materialize.
pub const DEFAULT_UTI_PREFERENCE: &[&str] = &[
    "public.file-url",
    "public.png",
    "public.tiff",
    "public.jpeg",
    "public.html",
    "public.rtf",
    "public.utf8-plain-text",
];

/// Action returned by [`ClipboardSyncEngine`] after observing a local or remote change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardAction {
    /// No wire traffic needed (duplicate or echo of a remote write).
    Ignore,
    /// Broadcast a fresh local offer over [`StreamKind::ClipboardMeta`](crate::protocol::StreamKind::ClipboardMeta).
    SendOffer(ClipboardMetaMessage),
    /// Install a remote offer as lazy promises (and optionally prefetch small UTIs).
    ApplyRemoteOffer {
        /// Remote change token.
        remote_change_count: u64,
        /// Advertised items.
        items: Vec<ClipboardItemMeta>,
        /// Representations small enough to prefetch immediately without stalling paste.
        eager_fetches: Vec<ClipboardMetaMessage>,
    },
}

/// Echo-suppressing bidirectional clipboard synchronization engine.
#[derive(Debug)]
pub struct ClipboardSyncEngine {
    config: ClipboardSyncConfig,
    last_local_change_count: Option<u64>,
    last_remote_change_count: Option<u64>,
    /// Content digest of the most recent remote payload applied locally; if the
    /// OS fires a local `changeCount` bump with the same digest, we suppress the echo.
    suppressed_local_digest: Option<[u8; 32]>,
    /// Local `changeCount` assigned by the OS immediately after writing a remote offer.
    suppressed_local_change_count: Option<u64>,
}

impl ClipboardSyncEngine {
    /// Creates a fresh engine with `config`.
    #[must_use]
    pub const fn new(config: ClipboardSyncConfig) -> Self {
        Self {
            config,
            last_local_change_count: None,
            last_remote_change_count: None,
            suppressed_local_digest: None,
            suppressed_local_change_count: None,
        }
    }

    /// Computes a stable SHA-256 digest of a clipboard item list's metadata or payload
    /// for content-level echo suppression.
    #[must_use]
    pub fn digest_items(items: &[ClipboardItemMeta]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(items.len().to_le_bytes());
        for item in items {
            hasher.update(item.offers.len().to_le_bytes());
            for offer in &item.offers {
                hasher.update(offer.uti.len().to_le_bytes());
                hasher.update(offer.uti.as_bytes());
                if let Some(len) = offer.byte_len {
                    hasher.update([1]);
                    hasher.update(len.to_le_bytes());
                } else {
                    hasher.update([0]);
                }
            }
        }
        hasher.finalize().into()
    }

    /// Records the OS `changeCount` observed immediately after writing a remote
    /// offer into the local pasteboard so the resulting local watch notification
    /// does not bounce back to the peer.
    pub fn mark_local_write_from_remote(&mut self, new_local_change_count: u64) {
        self.suppressed_local_change_count = Some(new_local_change_count);
        self.last_local_change_count = Some(new_local_change_count);
    }

    /// Called when the local pasteboard observer detects a new `change_count`.
    pub fn on_local_change(
        &mut self,
        local_change_count: u64,
        items: Vec<ClipboardItemMeta>,
    ) -> ClipboardAction {
        if self.last_local_change_count == Some(local_change_count)
            || self.suppressed_local_change_count == Some(local_change_count)
        {
            return ClipboardAction::Ignore;
        }
        self.last_local_change_count = Some(local_change_count);

        if items.is_empty() {
            return ClipboardAction::Ignore;
        }

        let digest = Self::digest_items(&items);
        if self.suppressed_local_digest == Some(digest) {
            self.suppressed_local_digest = None;
            return ClipboardAction::Ignore;
        }

        ClipboardAction::SendOffer(ClipboardMetaMessage::Offer {
            change_count: local_change_count,
            items,
        })
    }

    /// Called when a [`ClipboardMetaMessage::Offer`] arrives from the peer.
    pub fn on_remote_offer(
        &mut self,
        remote_change_count: u64,
        items: Vec<ClipboardItemMeta>,
    ) -> ClipboardAction {
        if let Some(prev) = self.last_remote_change_count
            && remote_change_count <= prev
        {
            return ClipboardAction::Ignore;
        }
        self.last_remote_change_count = Some(remote_change_count);
        self.suppressed_local_digest = Some(Self::digest_items(&items));

        let mut eager_fetches = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            let Ok(item_index) = u32::try_from(idx) else {
                break;
            };
            if let Some(chosen) = select_preferred_uti(&item.offers, DEFAULT_UTI_PREFERENCE)
                && chosen
                    .byte_len
                    .is_some_and(|len| len <= self.config.eager_fetch_threshold_bytes)
            {
                eager_fetches.push(ClipboardMetaMessage::Fetch {
                    change_count: remote_change_count,
                    item_index,
                    uti: chosen.uti.clone(),
                });
            }
        }

        ClipboardAction::ApplyRemoteOffer {
            remote_change_count,
            items,
            eager_fetches,
        }
    }
}

/// Picks the highest-priority representation from `offers` matching `preference`,
/// falling back to the first advertised UTI if none match the preferred list.
#[must_use]
pub fn select_preferred_uti<'a>(
    offers: &'a [ClipboardTypeOffer],
    preference: &[&str],
) -> Option<&'a ClipboardTypeOffer> {
    for &wanted in preference {
        if let Some(found) = offers.iter().find(|o| o.uti == wanted) {
            return Some(found);
        }
    }
    offers.first()
}

/// Deduplicates UTI offers on an item while preserving priority order.
#[must_use]
pub fn deduplicate_offers(offers: Vec<ClipboardTypeOffer>) -> Vec<ClipboardTypeOffer> {
    let mut seen = BTreeSet::new();
    offers
        .into_iter()
        .filter(|o| seen.insert(o.uti.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_item(bytes: u64) -> ClipboardItemMeta {
        ClipboardItemMeta {
            offers: vec![
                ClipboardTypeOffer {
                    uti: "public.utf8-plain-text".into(),
                    byte_len: Some(bytes),
                },
                ClipboardTypeOffer {
                    uti: "public.html".into(),
                    byte_len: Some(bytes + 64),
                },
            ],
        }
    }

    #[test]
    fn suppresses_echo_when_remote_offer_is_applied_locally() {
        let mut engine = ClipboardSyncEngine::new(ClipboardSyncConfig::default());

        // Remote sends a small CJK text offer (Chinese, Japanese, Korean).
        let sample = "你好世界 こんにちは 세계";
        let remote_items = vec![text_item(sample.len() as u64)];
        let action = engine.on_remote_offer(42, remote_items.clone());
        match action {
            ClipboardAction::ApplyRemoteOffer {
                remote_change_count,
                eager_fetches,
                ..
            } => {
                assert_eq!(remote_change_count, 42);
                // Small HTML/text offer should be prefetched eagerly (HTML outranks plain text).
                assert_eq!(eager_fetches.len(), 1);
                assert!(matches!(
                    &eager_fetches[0],
                    ClipboardMetaMessage::Fetch { uti, .. } if uti == "public.html"
                ));
            }
            other => panic!("expected ApplyRemoteOffer, got {other:?}"),
        }

        // Local pasteboard bumps change_count because we wrote the remote offer.
        engine.mark_local_write_from_remote(7);
        assert_eq!(
            engine.on_local_change(7, remote_items.clone()),
            ClipboardAction::Ignore
        );

        // Even if the OS bumps once more with identical content, digest suppresses the echo.
        assert_eq!(
            engine.on_local_change(8, remote_items),
            ClipboardAction::Ignore
        );

        // A genuinely new local copy is broadcast.
        let large_image = vec![ClipboardItemMeta {
            offers: vec![ClipboardTypeOffer {
                uti: "public.png".into(),
                byte_len: Some(4 * 1024 * 1024),
            }],
        }];
        assert!(matches!(
            engine.on_local_change(9, large_image),
            ClipboardAction::SendOffer(ClipboardMetaMessage::Offer {
                change_count: 9,
                ..
            })
        ));
    }

    #[test]
    fn large_remote_payload_stays_lazy() {
        let mut engine = ClipboardSyncEngine::new(ClipboardSyncConfig::default());
        let huge_file = vec![ClipboardItemMeta {
            offers: vec![ClipboardTypeOffer {
                uti: "public.png".into(),
                byte_len: Some(8 * 1024 * 1024),
            }],
        }];
        match engine.on_remote_offer(1, huge_file) {
            ClipboardAction::ApplyRemoteOffer { eager_fetches, .. } => {
                assert!(eager_fetches.is_empty());
            }
            other => panic!("expected lazy ApplyRemoteOffer, got {other:?}"),
        }
    }
}
