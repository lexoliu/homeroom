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
pub mod input;
mod tailscale;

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

#[preview]
fn main() -> impl View {
    let status = binding(HostStatus::Checking);
    let view = vstack((
        text("Home Room").font_size(24),
        Divider,
        status_view(&status),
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
