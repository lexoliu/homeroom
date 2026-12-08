//! Probing this Mac's Tailscale coordinates and discovering other Macs on the
//! tailnet through the Tailscale CLI bundled in `/Applications/Tailscale.app`.
//!
//! The GUI app ships a dual-mode GUI/CLI binary at a well-known path that
//! switches into CLI mode when `TERM` is set and reports tailnet state as JSON.
//! Everything here is blocking I/O; callers run it on a background executor.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use homeroom::{HostName, HostNameError};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tracing::{debug, instrument};

/// The Tailscale CLI inside the macOS app bundle.
const TAILSCALE_CLI: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";

/// This Mac's reachability inside the tailnet, as `tailscale status` sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetSelf {
    /// Friendly device name reported by Tailscale (e.g. `Lexo's Mac mini`).
    pub host_name: String,
    /// MagicDNS name without the FQDN trailing dot, e.g. `mac.tail-abc.ts.net`.
    pub dns_name: HostName,
    /// This node's tailnet IPv4 address, the `100.x.y.z` clients dial.
    pub tailnet_ipv4: Ipv4Addr,
}

/// Another macOS peer on the same tailnet discovered from `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetPeer {
    /// Friendly device name reported by Tailscale (e.g. `Lexo's Mac mini`).
    pub host_name: String,
    /// MagicDNS name without the trailing dot.
    pub dns_name: HostName,
    /// Whether Tailscale currently reports the peer as online.
    pub online: bool,
}

/// Combined snapshot of this Mac and other macOS peers on the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetSnapshot {
    /// Coordinates for this Mac.
    pub this_mac: TailnetSelf,
    /// Other macOS devices on the same tailnet, sorted online-first then by name.
    pub mac_peers: Vec<TailnetPeer>,
}

/// Why this Mac's Tailscale coordinates cannot be shown.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TailscaleError {
    /// `/Applications/Tailscale.app` is not installed.
    #[error("Tailscale is not installed. Install Tailscale for macOS and sign in.")]
    CliMissing {
        /// The expected CLI location.
        path: &'static str,
    },
    /// The CLI exists but could not be executed.
    #[error("Could not run Tailscale: {source}")]
    SpawnFailed {
        /// The CLI location that failed.
        path: &'static str,
        /// The underlying OS error.
        source: io::Error,
    },
    /// `tailscale status` itself reported failure.
    #[error("Tailscale returned an error ({status}): {stderr}")]
    StatusFailed {
        /// The process exit status.
        status: ExitStatus,
        /// What the CLI printed to stderr.
        stderr: String,
    },
    /// The JSON output did not match the schema we read.
    #[error("Tailscale returned an unexpected response: {source}")]
    MalformedJson {
        /// The deserialization error.
        source: serde_json::Error,
    },
    /// The daemon answered but is not in `Running` state.
    #[error("Tailscale is turned off ({state}). Open Tailscale to connect.")]
    NotRunning {
        /// The reported `BackendState` value.
        state: String,
    },
    /// The `Self` node carried no MagicDNS name.
    #[error("Enable MagicDNS in your Tailscale admin console to share this Mac.")]
    NoDnsName,
    /// The `Self` node carried an invalid MagicDNS name.
    #[error("Tailscale reported an invalid MagicDNS name: {source}")]
    InvalidDnsName {
        /// Validation failure from [`HostName::parse`].
        #[from]
        source: HostNameError,
    },
    /// The `Self` node carried no tailnet IPv4.
    #[error("Tailscale has not assigned an IPv4 address to this Mac yet.")]
    NoIpv4,
    /// `tailscale cert` failed to provision a TLS certificate for this MagicDNS name.
    #[error("Could not provision a Tailscale HTTPS certificate ({status}): {stderr}")]
    CertFailed {
        /// Exit status from `tailscale cert`.
        status: ExitStatus,
        /// CLI stderr output.
        stderr: String,
    },
    /// The PEM file did not contain a valid `BEGIN CERTIFICATE` block.
    #[error("invalid TLS certificate PEM: {0}")]
    MalformedCertPem(&'static str),
}

/// Provisioned Tailscale HTTPS certificate and key paths plus leaf SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleCert {
    /// Path to the PEM certificate chain file.
    pub cert_path: PathBuf,
    /// Path to the PEM private key file.
    pub key_path: PathBuf,
    /// SHA-256 digest of the leaf DER certificate (used in WebTransport `CertBound` auth).
    pub leaf_cert_sha256: [u8; 32],
}

#[derive(Debug, Deserialize)]
struct StatusOutput {
    #[serde(rename = "BackendState")]
    backend_state: String,
    #[serde(rename = "Self")]
    self_node: Option<SelfNode>,
    #[serde(rename = "Peer", default)]
    peers: BTreeMap<String, PeerNode>,
}

#[derive(Debug, Deserialize)]
struct SelfNode {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName")]
    dns_name: String,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PeerNode {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "Online", default)]
    online: bool,
}

/// Builds a [`Command`] for the bundled Tailscale CLI.
///
/// `/Applications/Tailscale.app/Contents/MacOS/Tailscale` is a dual-mode
/// GUI/CLI binary that inspects `TERM` to decide whether to run as a CLI tool.
/// macOS LaunchServices launches GUI apps without `TERM`, which otherwise
/// causes Tailscale to attempt a second GUI launch, log `CLIError error 3` to
/// stderr, and exit 0 with empty stdout.
fn tailscale_command() -> Command {
    let mut cmd = Command::new(TAILSCALE_CLI);
    cmd.env("TERM", "dumb");
    cmd
}

/// Opens the Tailscale macOS application so the user can sign in or connect.
pub fn open_tailscale_app() {
    let _ = Command::new("/usr/bin/open")
        .args(["-a", "Tailscale"])
        .spawn();
}

fn parse_status_json(bytes: &[u8]) -> Result<TailnetSnapshot, TailscaleError> {
    let status: StatusOutput =
        serde_json::from_slice(bytes).map_err(|source| TailscaleError::MalformedJson { source })?;
    debug!(state = %status.backend_state, "tailscale backend state");
    if status.backend_state != "Running" {
        return Err(TailscaleError::NotRunning {
            state: status.backend_state,
        });
    }
    let Some(self_node) = status.self_node else {
        return Err(TailscaleError::NoDnsName);
    };
    if self_node.dns_name.trim().is_empty() {
        return Err(TailscaleError::NoDnsName);
    }
    let dns_name = HostName::parse(&self_node.dns_name)?;
    let tailnet_ipv4 = self_node
        .tailscale_ips
        .iter()
        .find_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .ok_or(TailscaleError::NoIpv4)?;
    let host_name = if self_node.host_name.trim().is_empty() {
        dns_name.as_str().to_owned()
    } else {
        self_node.host_name.trim().to_owned()
    };

    let mut mac_peers: Vec<TailnetPeer> = status
        .peers
        .into_values()
        .filter(|peer| peer.os.eq_ignore_ascii_case("macos"))
        .filter_map(|peer| {
            let parsed_dns = HostName::parse(&peer.dns_name).ok()?;
            if parsed_dns == dns_name {
                return None;
            }
            let display = if peer.host_name.trim().is_empty() {
                parsed_dns.as_str().to_owned()
            } else {
                peer.host_name.trim().to_owned()
            };
            Some(TailnetPeer {
                host_name: display,
                dns_name: parsed_dns,
                online: peer.online,
            })
        })
        .collect();

    mac_peers.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| a.host_name.to_lowercase().cmp(&b.host_name.to_lowercase()))
    });

    Ok(TailnetSnapshot {
        this_mac: TailnetSelf {
            host_name,
            dns_name,
            tailnet_ipv4,
        },
        mac_peers,
    })
}

/// Queries `tailscale status --json` for this Mac's coordinates and other
/// macOS peers on the tailnet.
///
/// # Errors
///
/// Fails with a descriptive [`TailscaleError`] when Tailscale is missing,
/// stopped, or reports incomplete coordinates.
#[instrument]
pub fn tailnet_snapshot() -> Result<TailnetSnapshot, TailscaleError> {
    if !Path::new(TAILSCALE_CLI).exists() {
        return Err(TailscaleError::CliMissing {
            path: TAILSCALE_CLI,
        });
    }
    let output = tailscale_command()
        .args(["status", "--json"])
        .output()
        .map_err(|source| TailscaleError::SpawnFailed {
            path: TAILSCALE_CLI,
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(TailscaleError::StatusFailed {
            status: output.status,
            stderr,
        });
    }
    if output.stdout.iter().all(u8::is_ascii_whitespace) {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(TailscaleError::StatusFailed {
            status: output.status,
            stderr: if stderr.is_empty() {
                "empty response from Tailscale CLI".to_owned()
            } else {
                stderr
            },
        });
    }
    parse_status_json(&output.stdout)
}

/// Queries `tailscale status --json` for this node's MagicDNS name and IPv4.
///
/// # Errors
///
/// Fails with a descriptive [`TailscaleError`] when Tailscale is missing,
/// stopped, or reports incomplete coordinates; there is intentionally no
/// fallback source.
#[instrument]
pub fn self_status() -> Result<TailnetSelf, TailscaleError> {
    tailnet_snapshot().map(|snapshot| snapshot.this_mac)
}

/// Provisions or renews a Let's Encrypt TLS certificate for `dns_name` via
/// `tailscale cert` so both native and browser WebTransport clients trust it
/// without self-signed prompts.
///
/// # Errors
///
/// Returns [`TailscaleError`] if the CLI is missing, `tailscale cert` fails
/// (for example when HTTPS certificates are not enabled on the tailnet), or the
/// emitted PEM cannot be parsed.
#[instrument(skip(cert_path, key_path))]
pub fn provision_tls_cert(
    dns_name: &HostName,
    cert_path: &Path,
    key_path: &Path,
) -> Result<TailscaleCert, TailscaleError> {
    if !Path::new(TAILSCALE_CLI).exists() {
        return Err(TailscaleError::CliMissing {
            path: TAILSCALE_CLI,
        });
    }
    for path in [cert_path, key_path] {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| TailscaleError::SpawnFailed {
                path: TAILSCALE_CLI,
                source,
            })?;
        }
    }
    let output = tailscale_command()
        .args(["cert", "--cert-file", "-", "--key-file", "-"])
        .arg(dns_name.as_str())
        .output()
        .map_err(|source| TailscaleError::SpawnFailed {
            path: TAILSCALE_CLI,
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(TailscaleError::CertFailed {
            status: output.status,
            stderr,
        });
    }
    let combined_pem = String::from_utf8(output.stdout)
        .map_err(|_| TailscaleError::MalformedCertPem("non-UTF-8 output from tailscale cert"))?;
    let (cert_pem, key_pem) = split_cert_and_key_pem(&combined_pem)?;
    let leaf_cert_sha256 = leaf_cert_sha256_from_pem(&cert_pem)?;
    fs::write(cert_path, cert_pem.as_bytes()).map_err(|source| TailscaleError::SpawnFailed {
        path: TAILSCALE_CLI,
        source,
    })?;
    write_private_file(key_path, key_pem.as_bytes()).map_err(|source| {
        TailscaleError::SpawnFailed {
            path: TAILSCALE_CLI,
            source,
        }
    })?;
    Ok(TailscaleCert {
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        leaf_cert_sha256,
    })
}

fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

/// Splits the combined PEM stream emitted by `tailscale cert --cert-file - --key-file -`
/// into `(certificate_chain_pem, private_key_pem)`.
///
/// Using stdout (`-`) works identically with both standalone Tailscale and the
/// sandboxed Mac App Store build of Tailscale (`io.tailscale.ipn.macos`),
/// which cannot write directly into another app's `Application Support` folder.
///
/// # Errors
///
/// Returns [`TailscaleError::MalformedCertPem`] if either the certificate chain
/// or the private key block is missing.
pub fn split_cert_and_key_pem(combined: &str) -> Result<(String, String), TailscaleError> {
    let mut certs = String::new();
    let mut keys = String::new();
    let mut current: Option<(&mut String, String)> = None;

    for line in combined.lines() {
        let trimmed = line.trim();
        if let Some((target, end_marker)) = &mut current {
            target.push_str(trimmed);
            target.push('\n');
            if trimmed == end_marker {
                current = None;
            }
            continue;
        }
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            certs.push_str(trimmed);
            certs.push('\n');
            current = Some((&mut certs, "-----END CERTIFICATE-----".to_owned()));
        } else if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
            && label.ends_with("PRIVATE KEY")
        {
            keys.push_str(trimmed);
            keys.push('\n');
            current = Some((&mut keys, format!("-----END {label}-----")));
        }
    }

    if current.is_some() {
        return Err(TailscaleError::MalformedCertPem("truncated PEM block"));
    }
    if certs.is_empty() {
        return Err(TailscaleError::MalformedCertPem(
            "missing CERTIFICATE block",
        ));
    }
    if keys.is_empty() {
        return Err(TailscaleError::MalformedCertPem(
            "missing PRIVATE KEY block",
        ));
    }
    Ok((certs, keys))
}

/// Extracts the first `CERTIFICATE` block from a PEM chain and returns the
/// SHA-256 digest of its DER bytes.
///
/// # Errors
///
/// Returns [`TailscaleError::MalformedCertPem`] if no valid PEM certificate is found.
pub fn leaf_cert_sha256_from_pem(pem: &str) -> Result<[u8; 32], TailscaleError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN).ok_or(TailscaleError::MalformedCertPem(
        "missing BEGIN CERTIFICATE",
    ))? + BEGIN.len();
    let rest = &pem[start..];
    let end = rest
        .find(END)
        .ok_or(TailscaleError::MalformedCertPem("missing END CERTIFICATE"))?;
    let b64: String = rest[..end]
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return Err(TailscaleError::MalformedCertPem("empty certificate block"));
    }
    let der = STANDARD
        .decode(b64)
        .map_err(|_| TailscaleError::MalformedCertPem("invalid base64"))?;
    Ok(Sha256::digest(&der).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_first_certificate_in_pem_chain() {
        let leaf_der = b"fake-leaf-certificate-der-bytes";
        let intermediate_der = b"fake-intermediate-der";
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(leaf_der),
            STANDARD.encode(intermediate_der),
        );
        let expected: [u8; 32] = Sha256::digest(leaf_der).into();
        assert_eq!(leaf_cert_sha256_from_pem(&pem).unwrap(), expected);
    }

    #[test]
    fn parses_self_and_filters_macos_peers_online_first() {
        let json = br#"{
            "BackendState": "Running",
            "Self": {
                "HostName": "My MacBook Pro",
                "DNSName": "mbp.tail123.ts.net.",
                "TailscaleIPs": ["100.64.0.1", "fd7a:115c::1"]
            },
            "Peer": {
                "k1": {
                    "HostName": "iPad Pro",
                    "DNSName": "ipad.tail123.ts.net.",
                    "OS": "iOS",
                    "Online": true
                },
                "k2": {
                    "HostName": "Studio Mac",
                    "DNSName": "studio.tail123.ts.net.",
                    "OS": "macOS",
                    "Online": false
                },
                "k3": {
                    "HostName": "Mac mini",
                    "DNSName": "mini.tail123.ts.net.",
                    "OS": "macOS",
                    "Online": true
                }
            }
        }"#;
        let snapshot = parse_status_json(json).expect("valid status json");
        assert_eq!(snapshot.this_mac.host_name, "My MacBook Pro");
        assert_eq!(snapshot.this_mac.dns_name.as_str(), "mbp.tail123.ts.net");
        assert_eq!(snapshot.mac_peers.len(), 2);
        assert_eq!(snapshot.mac_peers[0].host_name, "Mac mini");
        assert!(snapshot.mac_peers[0].online);
        assert_eq!(snapshot.mac_peers[1].host_name, "Studio Mac");
        assert!(!snapshot.mac_peers[1].online);
    }

    #[test]
    fn splits_combined_cert_and_ec_private_key_pem() {
        let combined = "\
-----BEGIN CERTIFICATE-----
QUFBQQ==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
QkJCQg==
-----END CERTIFICATE-----
-----BEGIN EC PRIVATE KEY-----
S0VZWQ==
-----END EC PRIVATE KEY-----
";
        let (certs, key) = split_cert_and_key_pem(combined).expect("valid combined PEM");
        assert!(certs.contains("QUFBQQ=="));
        assert!(certs.contains("QkJCQg=="));
        assert!(!certs.contains("PRIVATE KEY"));
        assert!(key.contains("BEGIN EC PRIVATE KEY"));
        assert!(key.contains("S0VZWQ=="));
    }
}
