//! Home Room host: a macOS window showing how an iPad client reaches this Mac
//! over Tailscale.
//!
//! The coordinates come from the Tailscale CLI bundled in
//! `/Applications/Tailscale.app`; there is no fallback source. When Tailscale is
//! missing or not connected the window says so in plain text instead.

use waterui::app::{App, Windows};
use waterui::prelude::*;
use waterui::preview;
use waterui::task::{spawn, spawn_local};
use waterui::window::Window;

pub mod credentials;
pub mod cursor;
pub mod input;
pub mod passkey;
pub mod tailscale;
#[cfg(target_os = "macos")]
pub mod video;

use credentials::HostCredentialStore;
use tailscale::TailnetSelf;

/// What the window currently knows about this Mac's Tailscale presence.
#[derive(Debug, Clone)]
enum HostStatus {
    /// A `tailscale status` query is in flight.
    Checking,
    /// This Mac is reachable on the tailnet.
    Ready {
        /// MagicDNS name clients should dial.
        dns_name: Str,
        /// Tailnet IPv4 clients can use as fallback.
        tailnet_ipv4: Str,
    },
    /// Tailscale cannot serve this Mac right now; carries the on-screen reason.
    Unavailable(Str),
}

/// Runs one `tailscale status` probe off the UI thread and publishes the result.
fn probe(status: Binding<HostStatus>) {
    status.set(HostStatus::Checking);
    spawn_local(async move {
        let outcome = spawn(async move { tailscale::self_status() }).await;
        status.set(match outcome {
            Ok(TailnetSelf {
                dns_name,
                tailnet_ipv4,
            }) => {
                tracing::info!(%dns_name, %tailnet_ipv4, "tailscale coordinates ready");
                HostStatus::Ready {
                    dns_name: Str::from(dns_name.to_string()),
                    tailnet_ipv4: Str::from(tailnet_ipv4.to_string()),
                }
            }
            Err(error) => {
                tracing::error!(%error, "tailscale probe failed");
                HostStatus::Unavailable(Str::from(error.to_string()))
            }
        });
    })
    .detach();
}

/// The probe outcome, rendered for the user.
fn status_view(status: &Binding<HostStatus>) -> impl View + use<> {
    let retry = status.clone();
    watch(status.clone(), move |state| match state {
        HostStatus::Checking => AnyView::new(text("Checking Tailscale…")),
        HostStatus::Ready {
            dns_name,
            tailnet_ipv4,
        } => AnyView::new(vstack((
            text("This Mac is reachable over Tailscale"),
            Divider,
            hstack((text("MagicDNS name").bold(true), spacer(), text(dns_name))),
            hstack((
                text("Tailnet IPv4").bold(true),
                spacer(),
                text(tailnet_ipv4),
            )),
            text("Enter the MagicDNS name on your iPad to connect."),
        ))),
        HostStatus::Unavailable(reason) => {
            let retry = retry.clone();
            AnyView::new(vstack((
                text("Tailscale is not ready").bold(true),
                text(reason),
                button("Check again").action(move || probe(retry.clone())),
            )))
        }
    })
}

fn passkey_summary() -> Str {
    match HostCredentialStore::default_path().and_then(|p| HostCredentialStore::load(&p)) {
        Ok(store) if store.credentials.is_empty() => Str::from("No Passkey registered yet."),
        Ok(store) => Str::from(format!(
            "{} Passkey(s) authorized for {}.",
            store.credentials.len(),
            passkey::DEFAULT_RP_ID
        )),
        Err(error) => {
            tracing::error!(%error, "failed to load passkey credential store");
            Str::from(format!("Could not read Passkey store: {error}"))
        }
    }
}

fn register_passkey(passkey_status: Binding<Str>, account_name: String) {
    passkey_status.set(Str::from("Waiting for Touch ID / Passkey confirmation…"));
    spawn_local(async move {
        match passkey::register_default_passkey(passkey::DEFAULT_RP_ID, &account_name).await {
            Ok((_cred, total)) => {
                passkey_status.set(Str::from(format!(
                    "Passkey registered ({total} authorized for {}).",
                    passkey::DEFAULT_RP_ID
                )));
            }
            Err(error) => {
                tracing::error!(%error, "passkey registration failed");
                passkey_status.set(Str::from(format!("Passkey registration failed: {error}")));
            }
        }
    })
    .detach();
}

#[preview]
fn main() -> impl View {
    let status = binding(HostStatus::Checking);
    let passkey_status = binding(passkey_summary());
    let register_action = {
        let passkey_status = passkey_status.clone();
        let status = status.clone();
        move || {
            let account = match status.snapshot() {
                HostStatus::Ready { dns_name, .. } => dns_name.as_str().to_owned(),
                _ => "homeroom-host".to_owned(),
            };
            register_passkey(passkey_status.clone(), account);
        }
    };
    let view = vstack((
        text("Home Room").font_size(24),
        Divider,
        status_view(&status),
        Divider,
        hstack((
            text("Passkey").bold(true),
            spacer(),
            button("Register Passkey").action(register_action),
        )),
        text(passkey_status),
        spacer(),
    ))
    .padding();
    // Post-mount territory: this builder runs with the local executor
    // installed, so the probe's `spawn_local` schedules immediately.
    probe(status);
    view
}

/// WaterUI entry point: a single window titled "Home Room".
pub fn app(env: Environment) -> App<impl Windows> {
    App::new(env).window(Window::new("Home Room", main))
}
