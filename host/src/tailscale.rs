//! Probing this Mac's Tailscale coordinates through the Tailscale CLI bundled
//! in `/Applications/Tailscale.app`.
//!
//! The GUI app ships a CLI at a well-known path that reports this node's
//! MagicDNS name and tailnet addresses as JSON. Everything here is blocking I/O;
//! callers run it on a background executor.

use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, ExitStatus};

use homeroom::{HostName, HostNameError};
use serde::Deserialize;
use thiserror::Error;
use tracing::{debug, instrument};

/// The Tailscale CLI inside the macOS app bundle.
const TAILSCALE_CLI: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";

/// This Mac's reachability inside the tailnet, as `tailscale status` sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetSelf {
    /// MagicDNS name without the FQDN trailing dot, e.g. `mac.tail-abc.ts.net`.
    pub dns_name: HostName,
    /// This node's tailnet IPv4 address, the `100.x.y.z` clients dial.
    pub tailnet_ipv4: Ipv4Addr,
}

/// Why this Mac's Tailscale coordinates cannot be shown.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TailscaleError {
    /// `/Applications/Tailscale.app` is not installed.
    #[error(
        "Tailscale is not installed: `{path}` does not exist. \
         Install Tailscale for macOS and sign in to your tailnet."
    )]
    CliMissing {
        /// The expected CLI location.
        path: &'static str,
    },
    /// The CLI exists but could not be executed.
    #[error("failed to run `{path}`: {source}")]
    SpawnFailed {
        /// The CLI location that failed.
        path: &'static str,
        /// The underlying OS error.
        source: io::Error,
    },
    /// `tailscale status` itself reported failure.
    #[error("`tailscale status` failed ({status}): {stderr}")]
    StatusFailed {
        /// The process exit status.
        status: ExitStatus,
        /// What the CLI printed to stderr.
        stderr: String,
    },
    /// The JSON output did not match the schema we read.
    #[error("`tailscale status --json` returned malformed output: {source}")]
    MalformedJson {
        /// The deserialization error.
        source: serde_json::Error,
    },
    /// The daemon answered but is not in `Running` state.
    #[error(
        "Tailscale is not running (backend state `{state}`): \
         open Tailscale and connect to your tailnet."
    )]
    NotRunning {
        /// The reported `BackendState` value.
        state: String,
    },
    /// The `Self` node carried no MagicDNS name.
    #[error(
        "`tailscale status` reports no MagicDNS name for this Mac: enable MagicDNS in your tailnet DNS settings."
    )]
    NoDnsName,
    /// The `Self` node carried an invalid MagicDNS name.
    #[error("`tailscale status` reported an invalid MagicDNS name: {source}")]
    InvalidDnsName {
        /// Validation failure from [`HostName::parse`].
        #[from]
        source: HostNameError,
    },
    /// The `Self` node carried no tailnet IPv4.
    #[error("`tailscale status` reports no tailnet IPv4 address for this Mac.")]
    NoIpv4,
}

#[derive(Debug, Deserialize)]
struct StatusOutput {
    #[serde(rename = "BackendState")]
    backend_state: String,
    #[serde(rename = "Self")]
    self_node: Option<SelfNode>,
}

#[derive(Debug, Deserialize)]
struct SelfNode {
    #[serde(rename = "DNSName")]
    dns_name: String,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Vec<String>,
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
    if !Path::new(TAILSCALE_CLI).exists() {
        return Err(TailscaleError::CliMissing {
            path: TAILSCALE_CLI,
        });
    }
    let output = Command::new(TAILSCALE_CLI)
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
    let status: StatusOutput = serde_json::from_slice(&output.stdout)
        .map_err(|source| TailscaleError::MalformedJson { source })?;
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
    Ok(TailnetSelf {
        dns_name,
        tailnet_ipv4,
    })
}
