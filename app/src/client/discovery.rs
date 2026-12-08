//! Merging auto-discovered Tailnet Macs with user-saved Macs and probing
//! live `/health` reachability concurrently with bounded concurrency.

use std::collections::HashSet;
use std::time::Duration;

use futures_util::stream::{self, StreamExt as _};
use homeroom::HostName;
use homeroom::protocol::DEFAULT_WEBTRANSPORT_PORT;
use serde::{Deserialize, Serialize};

/// Bounded concurrency for simultaneous `/health` probes across discovered Macs.
const MAX_CONCURRENT_PROBES: usize = 4;

/// Per-host timeout for probing `https://<host>:<port>/health`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// A Mac explicitly saved or previously connected to by the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMac {
    /// Friendly display label shown on the device card.
    pub label: String,
    /// Validated MagicDNS hostname.
    pub host_name: HostName,
    /// Host WebTransport port.
    #[serde(default = "default_port")]
    pub port: u16,
}

const fn default_port() -> u16 {
    DEFAULT_WEBTRANSPORT_PORT
}

/// Live reachability of a Mac in the device list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacReachability {
    /// Initial state before `/health` probe finishes.
    Checking,
    /// Home Room is running on the target Mac and responding on `/health`.
    Ready,
    /// The Mac is online on Tailscale, but Home Room is not accepting connections.
    AppClosed,
    /// The Mac is offline or unreachable right now.
    Offline,
}

impl MacReachability {
    const fn sort_rank(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Checking => 1,
            Self::AppClosed => 2,
            Self::Offline => 3,
        }
    }
}

/// Where a Mac entry originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacSource {
    /// Auto-discovered from the local Tailscale peer list.
    Tailnet,
    /// Manually added or previously connected by the user.
    Saved,
}

/// A single Mac card shown in the Home Room device list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacEntry {
    /// Friendly device title (e.g. `Lexo's Mac mini`).
    pub display_name: String,
    /// Validated MagicDNS name.
    pub dns_name: HostName,
    /// Host port.
    pub port: u16,
    /// Whether Tailscale reported the peer online (always `true` for saved-only).
    pub tailscale_online: bool,
    /// Current Home Room reachability.
    pub reachability: MacReachability,
    /// Origin of this entry (only `Saved` entries offer manual removal).
    pub source: MacSource,
}

/// Minimal peer descriptor passed from platform discovery into the shared
/// device-list merger so this module compiles identically on iOS/iPadOS/macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Friendly host name.
    pub host_name: String,
    /// Validated MagicDNS name.
    pub dns_name: HostName,
    /// Whether Tailscale reports the peer online.
    pub online: bool,
}

/// Derives a readable short display name from a MagicDNS hostname when no
/// explicit label is known (e.g. `lexos-mac-mini.tail123.ts.net` -> `lexos-mac-mini`).
#[must_use]
pub fn default_label_for_host(dns_name: &HostName) -> String {
    dns_name
        .as_str()
        .split('.')
        .next()
        .filter(|segment| !segment.is_empty())
        .unwrap_or_else(|| dns_name.as_str())
        .to_owned()
}

/// Combines auto-discovered Tailnet Macs with saved Macs, deduplicating by
/// MagicDNS name while preserving Tailscale's friendly name and online state.
#[must_use]
pub fn merge_entries(peers: &[DiscoveredPeer], saved: &[SavedMac]) -> Vec<MacEntry> {
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(peers.len() + saved.len());

    for peer in peers {
        if !seen.insert(peer.dns_name.clone()) {
            continue;
        }
        let reachability = if peer.online {
            MacReachability::Checking
        } else {
            MacReachability::Offline
        };
        entries.push(MacEntry {
            display_name: peer.host_name.clone(),
            dns_name: peer.dns_name.clone(),
            port: DEFAULT_WEBTRANSPORT_PORT,
            tailscale_online: peer.online,
            reachability,
            source: MacSource::Tailnet,
        });
    }

    for mac in saved {
        if !seen.insert(mac.host_name.clone()) {
            continue;
        }
        let display_name = if mac.label.trim().is_empty() {
            default_label_for_host(&mac.host_name)
        } else {
            mac.label.clone()
        };
        entries.push(MacEntry {
            display_name,
            dns_name: mac.host_name.clone(),
            port: mac.port,
            tailscale_online: true,
            reachability: MacReachability::Checking,
            source: MacSource::Saved,
        });
    }

    sort_entries(&mut entries);
    entries
}

/// Sorts entries with ready Macs first, then checking, then app-closed, then
/// offline, breaking ties alphabetically by display name.
pub fn sort_entries(entries: &mut [MacEntry]) {
    entries.sort_by(|a, b| {
        a.reachability
            .sort_rank()
            .cmp(&b.reachability.sort_rank())
            .then_with(|| {
                a.display_name
                    .to_lowercase()
                    .cmp(&b.display_name.to_lowercase())
            })
    });
}

/// Probes `/health` concurrently across all online entries with a bounded
/// concurrency limit and short timeout, returning updated entries sorted by
/// reachability.
pub async fn probe_entries(entries: Vec<MacEntry>) -> Vec<MacEntry> {
    let mut probed: Vec<MacEntry> = stream::iter(entries)
        .map(|mut entry| async move {
            if !entry.tailscale_online {
                entry.reachability = MacReachability::Offline;
                return entry;
            }
            let healthy = probe_single_health(&entry.dns_name, entry.port).await;
            entry.reachability = if healthy {
                MacReachability::Ready
            } else if entry.source == MacSource::Tailnet {
                MacReachability::AppClosed
            } else {
                MacReachability::Offline
            };
            entry
        })
        .buffer_unordered(MAX_CONCURRENT_PROBES)
        .collect()
        .await;

    sort_entries(&mut probed);
    probed
}

#[cfg(not(target_arch = "wasm32"))]
async fn probe_single_health(dns_name: &HostName, port: u16) -> bool {
    use futures_lite::future::or;
    use zenwave::{Client as _, Method};

    let url = format!("https://{}:{port}/health", dns_name.as_str());
    let probe = async {
        let Ok(transport) = zenwave::Transport::builder()
            .proxy(zenwave::Proxy::none())
            .build()
        else {
            return false;
        };
        let mut client = zenwave::client_with(transport);
        let Ok(request) = client.method(Method::GET, url) else {
            return false;
        };
        matches!(request.await, Ok(resp) if resp.status().is_success())
    };
    let timeout = async {
        async_io::Timer::after(PROBE_TIMEOUT).await;
        false
    };
    or(probe, timeout).await
}

#[cfg(target_arch = "wasm32")]
async fn probe_single_health(dns_name: &HostName, port: u16) -> bool {
    let url = format!("https://{}:{port}/health", dns_name.as_str());
    matches!(zenwave::get(url).await, Ok(resp) if resp.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_and_deduplicates_tailnet_and_saved_hosts() {
        let mini_dns = HostName::parse("lexos-mac-mini.tailc5bd94.ts.net").unwrap();
        let studio_dns = HostName::parse("mac-studio.tailc5bd94.ts.net").unwrap();
        let peers = vec![DiscoveredPeer {
            host_name: "Lexo's Mac mini".to_owned(),
            dns_name: mini_dns.clone(),
            online: true,
        }];
        let saved = vec![
            SavedMac {
                label: "mini".to_owned(),
                host_name: mini_dns.clone(),
                port: DEFAULT_WEBTRANSPORT_PORT,
            },
            SavedMac {
                label: "Mac Studio".to_owned(),
                host_name: studio_dns.clone(),
                port: DEFAULT_WEBTRANSPORT_PORT,
            },
        ];

        let merged = merge_entries(&peers, &saved);
        assert_eq!(merged.len(), 2);
        // Tailnet peer takes precedence for display name and source.
        let mini = merged.iter().find(|e| e.dns_name == mini_dns).unwrap();
        assert_eq!(mini.display_name, "Lexo's Mac mini");
        assert_eq!(mini.source, MacSource::Tailnet);
        let studio = merged.iter().find(|e| e.dns_name == studio_dns).unwrap();
        assert_eq!(studio.display_name, "Mac Studio");
        assert_eq!(studio.source, MacSource::Saved);
    }

    #[test]
    fn sorts_ready_before_closed_and_offline() {
        let a = HostName::parse("alpha.tail1.ts.net").unwrap();
        let b = HostName::parse("beta.tail1.ts.net").unwrap();
        let c = HostName::parse("gamma.tail1.ts.net").unwrap();
        let mut entries = vec![
            MacEntry {
                display_name: "Alpha".to_owned(),
                dns_name: a,
                port: 4433,
                tailscale_online: false,
                reachability: MacReachability::Offline,
                source: MacSource::Tailnet,
            },
            MacEntry {
                display_name: "Beta".to_owned(),
                dns_name: b,
                port: 4433,
                tailscale_online: true,
                reachability: MacReachability::AppClosed,
                source: MacSource::Tailnet,
            },
            MacEntry {
                display_name: "Gamma".to_owned(),
                dns_name: c,
                port: 4433,
                tailscale_online: true,
                reachability: MacReachability::Ready,
                source: MacSource::Tailnet,
            },
        ];
        sort_entries(&mut entries);
        assert_eq!(entries[0].display_name, "Gamma");
        assert_eq!(entries[1].display_name, "Beta");
        assert_eq!(entries[2].display_name, "Alpha");
    }
}
