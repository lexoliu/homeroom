//! Home Room host: a macOS window showing how an iPad client reaches this Mac
//! over Tailscale and hosting the embedded Skyzen WebTransport endpoint.
//!
//! The coordinates come from the Tailscale CLI bundled in
//! `/Applications/Tailscale.app`; there is no fallback source. When Tailscale is
//! missing or not connected the window says so in plain text instead.

#[cfg(target_os = "macos")]
use std::net::{IpAddr, SocketAddr};

#[cfg(target_os = "macos")]
use homeroom::protocol::{DEFAULT_WEBTRANSPORT_PORT, WEBTRANSPORT_PATH};
#[cfg(target_os = "macos")]
use waterkit_fs::WaterFs;
use waterui::app::{App, Windows};
use waterui::prelude::*;
use waterui::preview;
use waterui::task::{spawn, spawn_local};
use waterui::window::Window;

pub mod credentials;
pub mod cursor;
pub mod input;
pub mod passkey;
#[cfg(target_os = "macos")]
pub mod session_runner;
pub mod tailscale;
#[cfg(target_os = "macos")]
pub mod transport;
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

#[cfg(target_os = "macos")]
fn start_host_server(
    tailnet: TailnetSelf,
    server_status: Binding<Str>,
    stop_rx: async_channel::Receiver<()>,
) {
    server_status.set(Str::from(
        "Provisioning Tailscale HTTPS certificate and starting WebTransport…",
    ));
    spawn_local(async move {
        let cert_result = spawn(async move {
            let dir = WaterFs::documents_dir().map_err(|err| err.to_string())?;
            let cert_path = dir.join("tailscale-cert.pem");
            let key_path = dir.join("tailscale-key.pem");
            let cert = tailscale::provision_tls_cert(&tailnet.dns_name, &cert_path, &key_path)
                .map_err(|err| err.to_string())?;
            Ok::<_, String>((tailnet, cert))
        })
        .await;

        let (tailnet, cert) = match cert_result {
            Ok(pair) => pair,
            Err(error) => {
                tracing::error!(%error, "failed to provision Tailscale TLS certificate");
                server_status.set(Str::from(format!("WebTransport unavailable: {error}")));
                return;
            }
        };

        let bind_addr =
            SocketAddr::new(IpAddr::V4(tailnet.tailnet_ipv4), DEFAULT_WEBTRANSPORT_PORT);
        let cfg = transport::HostServerConfig::from_tailscale_cert(bind_addr, &cert);
        let server = match transport::HostWebTransportServer::start(cfg).await {
            Ok(server) => server,
            Err(error) => {
                tracing::error!(%error, %bind_addr, "failed to start Skyzen WebTransport server");
                server_status.set(Str::from(format!("WebTransport failed to start: {error}")));
                return;
            }
        };

        let port = server.http3_port();
        server_status.set(Str::from(format!(
            "Listening on https://{}:{port}{WEBTRANSPORT_PATH}",
            tailnet.dns_name
        )));

        let (display_tx, display_rx) = async_channel::bounded(16);
        spawn_local(session_runner::run_main_thread_display_actor(display_rx)).detach();
        spawn(session_runner::run_accept_loop(server, display_tx, stop_rx)).detach();
    })
    .detach();
}

/// Runs one `tailscale status` probe off the UI thread and publishes the result.
fn probe(
    status: Binding<HostStatus>,
    #[cfg(target_os = "macos")] server_status: Binding<Str>,
    #[cfg(target_os = "macos")] server_stop: std::rc::Rc<
        std::cell::RefCell<Option<async_channel::Sender<()>>>,
    >,
) {
    status.set(HostStatus::Checking);
    #[cfg(target_os = "macos")]
    {
        if let Some(prev) = server_stop.borrow_mut().take() {
            let _ = prev.try_send(());
        }
        server_status.set(Str::from("Waiting for Tailscale…"));
    }
    spawn_local(async move {
        let outcome = spawn(async move { tailscale::self_status() }).await;
        match outcome {
            Ok(tailnet) => {
                tracing::info!(
                    dns_name = %tailnet.dns_name,
                    tailnet_ipv4 = %tailnet.tailnet_ipv4,
                    "tailscale coordinates ready"
                );
                status.set(HostStatus::Ready {
                    dns_name: Str::from(tailnet.dns_name.to_string()),
                    tailnet_ipv4: Str::from(tailnet.tailnet_ipv4.to_string()),
                });
                #[cfg(target_os = "macos")]
                {
                    let (stop_tx, stop_rx) = async_channel::bounded(1);
                    *server_stop.borrow_mut() = Some(stop_tx);
                    start_host_server(tailnet, server_status, stop_rx);
                }
            }
            Err(error) => {
                tracing::error!(%error, "tailscale probe failed");
                status.set(HostStatus::Unavailable(Str::from(error.to_string())));
                #[cfg(target_os = "macos")]
                server_status.set(Str::from("WebTransport stopped."));
            }
        }
    })
    .detach();
}

/// The probe outcome, rendered for the user.
fn status_view(
    status: &Binding<HostStatus>,
    #[cfg(target_os = "macos")] server_status: &Binding<Str>,
    #[cfg(target_os = "macos")] server_stop: &std::rc::Rc<
        std::cell::RefCell<Option<async_channel::Sender<()>>>,
    >,
) -> impl View + use<> {
    let retry = status.clone();
    #[cfg(target_os = "macos")]
    let retry_server = server_status.clone();
    #[cfg(target_os = "macos")]
    let retry_stop = std::rc::Rc::clone(server_stop);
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
            #[cfg(target_os = "macos")]
            let retry_server = retry_server.clone();
            #[cfg(target_os = "macos")]
            let retry_stop = std::rc::Rc::clone(&retry_stop);
            AnyView::new(vstack((
                text("Tailscale is not ready").bold(true),
                text(reason),
                button("Check again").action(move || {
                    probe(
                        retry.clone(),
                        #[cfg(target_os = "macos")]
                        retry_server.clone(),
                        #[cfg(target_os = "macos")]
                        std::rc::Rc::clone(&retry_stop),
                    );
                }),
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
    let server_status = binding(Str::from("WebTransport idle."));
    #[cfg(target_os = "macos")]
    let server_stop = std::rc::Rc::new(std::cell::RefCell::new(None));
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
        status_view(
            &status,
            #[cfg(target_os = "macos")]
            &server_status,
            #[cfg(target_os = "macos")]
            &server_stop,
        ),
        Divider,
        hstack((text("WebTransport").bold(true), spacer())),
        text(server_status.clone()),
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
    probe(
        status,
        #[cfg(target_os = "macos")]
        server_status,
        #[cfg(target_os = "macos")]
        server_stop,
    );
    view
}

/// WaterUI entry point: a single window titled "Home Room".
pub fn app(env: Environment) -> App<impl Windows> {
    App::new(env).window(Window::new("Home Room", main))
}
