//! Home Room: unified remote desktop application over Tailscale WebTransport
//! with Passkey authentication, 10-bit PQ HDR HEVC Main10 zero-copy streaming,
//! and low-latency input forwarding.
//!
//! On macOS, Home Room runs both the Host server (serving this Mac over
//! Tailscale via an embedded Skyzen WebTransport server and HDR virtual
//! display) and the Client (connecting out to another Mac). On iPadOS, iOS,
//! and other platforms, it runs the Client directly.

use std::path::PathBuf;
use std::rc::Rc;

pub mod client;
#[cfg(target_os = "macos")]
pub mod host;

use homeroom::HostName;
use homeroom::protocol::{DEFAULT_WEBTRANSPORT_PORT, DisplayMode};
use serde::{Deserialize, Serialize};
use waterkit_fs::{FsError, WaterFs};
use waterui::app::{App, Windows};
use waterui::component::text_field::KeyboardType;
use waterui::prelude::*;
use waterui::preview;
use waterui::task::spawn_local;
use waterui::window::Window;

use crate::client::session_runner::{ActiveClientHandle, connect_and_start};
use crate::client::video::{RemoteDesktopSource, remote_desktop_view};

/// Where the client settings JSON lives inside the app's documents directory.
const SETTINGS_FILE: &str = "homeroom.json";

/// Default requested display geometry (13" iPad Pro HiDPI 60 Hz) before the
/// first `SurfaceInputEvent::Resize` reports the exact window size.
const DEFAULT_CLIENT_WIDTH_PX: u32 = 2752;
const DEFAULT_CLIENT_HEIGHT_PX: u32 = 2064;
const DEFAULT_CLIENT_SCALE: f32 = 2.0;
const DEFAULT_CLIENT_REFRESH_HZ: u16 = 60;

const fn default_true() -> bool {
    true
}

const fn default_port() -> u16 {
    DEFAULT_WEBTRANSPORT_PORT
}

/// Everything the client persists between launches.
#[derive(Debug, Serialize, Deserialize)]
struct ClientSettings {
    /// The validated MagicDNS name of the Mac this client connects to.
    host_name: Option<HostName>,
    /// WebTransport UDP port on the Mac host (defaults to [`DEFAULT_WEBTRANSPORT_PORT`]).
    #[serde(default = "default_port")]
    port: u16,
    /// Whether to request 10-bit PQ HDR capture and EDR presentation.
    #[serde(default = "default_true")]
    hdr_pq: bool,
}

impl Default for ClientSettings {
    fn default() -> Self {
        Self {
            host_name: None,
            port: DEFAULT_WEBTRANSPORT_PORT,
            hdr_pq: true,
        }
    }
}

/// Live connection state rendered by the client view.
#[derive(Clone)]
enum ClientScreenState {
    Disconnected,
    Connecting(Str),
    Connected {
        host_label: Str,
        hdr_pq: bool,
        handle: ActiveClientHandle,
        source: Rc<std::cell::RefCell<Option<RemoteDesktopSource>>>,
    },
}

/// Subdirectory under the desktop application support directory for Home Room
/// settings, Passkey credentials, and provisioned Tailscale TLS certificates.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
const APP_SUPPORT_DIR_NAME: &str = "dev.lightzen.homeroom";

/// Returns the app-private persistent data directory without touching
/// TCC-protected user folders such as `~/Documents` on macOS.
///
/// # Errors
///
/// Returns [`FsError`] if the platform data directory cannot be resolved or
/// created.
pub fn app_data_dir() -> Result<PathBuf, FsError> {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let dir = dirs::data_local_dir()
            .ok_or(FsError::NoDocumentsDir)?
            .join(APP_SUPPORT_DIR_NAME);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        WaterFs::documents_dir()
    }
}

fn settings_path() -> Result<PathBuf, FsError> {
    Ok(app_data_dir()?.join(SETTINGS_FILE))
}

fn load_settings(status: &Binding<Str>) -> ClientSettings {
    match settings_path() {
        Err(error) => {
            tracing::error!(%error, "documents directory unavailable");
            status.set(Str::from(
                "Saved settings could not be read; enter the host name again.",
            ));
            ClientSettings::default()
        }
        Ok(path) => match WaterFs::load_json_store::<ClientSettings>(&path) {
            Ok(settings) => settings,
            Err(error) => {
                tracing::error!(%error, path = %path.display(), "settings store unreadable");
                status.set(Str::from(
                    "Saved settings could not be read; enter the host name again.",
                ));
                ClientSettings::default()
            }
        },
    }
}

fn persist_settings(settings: &ClientSettings) -> Result<(), FsError> {
    WaterFs::write_json_store(&settings_path()?, settings)
}

fn save_settings(host: &Binding<Str>, hdr_pq: bool, status: &Binding<Str>) -> Option<HostName> {
    let input = host.snapshot();
    match input.as_str().parse::<HostName>() {
        Ok(host_name) => {
            let settings = ClientSettings {
                host_name: Some(host_name.clone()),
                port: DEFAULT_WEBTRANSPORT_PORT,
                hdr_pq,
            };
            match persist_settings(&settings) {
                Ok(()) => {
                    tracing::info!(%host_name, hdr_pq, "client settings saved");
                    status.set(Str::from(format!("Saved — target host: {host_name}.")));
                    Some(host_name)
                }
                Err(error) => {
                    tracing::error!(%error, "failed to persist host name");
                    status.set(Str::from(format!("Could not save settings: {error}")));
                    Some(host_name)
                }
            }
        }
        Err(error) => {
            tracing::warn!(%error, "host name rejected");
            status.set(Str::from(error.to_string()));
            None
        }
    }
}

fn start_connection(
    host_binding: &Binding<Str>,
    hdr_binding: &Binding<bool>,
    status: &Binding<Str>,
    screen: &Binding<ClientScreenState>,
) {
    let hdr_pq = hdr_binding.snapshot();
    let Some(host_name) = save_settings(host_binding, hdr_pq, status) else {
        return;
    };
    let label = Str::from(host_name.as_str().to_owned());
    status.set(Str::from(format!("Connecting to {host_name}…")));
    screen.set(ClientScreenState::Connecting(label.clone()));

    let status = status.clone();
    let screen = screen.clone();
    let requested = DisplayMode {
        pixel_width: DEFAULT_CLIENT_WIDTH_PX,
        pixel_height: DEFAULT_CLIENT_HEIGHT_PX,
        scale_factor: DEFAULT_CLIENT_SCALE,
        refresh_hz: DEFAULT_CLIENT_REFRESH_HZ,
        hdr_pq,
    };

    spawn_local(async move {
        match connect_and_start(&host_name, DEFAULT_WEBTRANSPORT_PORT, requested).await {
            Ok(started) => {
                status.set(Str::from(format!("Connected to {host_name}.")));
                screen.set(ClientScreenState::Connected {
                    host_label: label,
                    hdr_pq: started.active_display.hdr_pq,
                    handle: started.handle,
                    source: Rc::new(std::cell::RefCell::new(Some(started.video_source))),
                });
            }
            Err(error) => {
                tracing::error!(%error, %host_name, "connection failed");
                status.set(Str::from(format!("Connection failed: {error}")));
                screen.set(ClientScreenState::Disconnected);
            }
        }
    })
    .detach();
}

fn client_view(
    host: Binding<Str>,
    hdr_pq: Binding<bool>,
    status: Binding<Str>,
    screen: Binding<ClientScreenState>,
) -> impl View + use<> {
    let screen_for_watch = screen.clone();
    watch(screen, move |state| match state {
        ClientScreenState::Disconnected => {
            let save_action = {
                let host = host.clone();
                let hdr = hdr_pq.clone();
                let status = status.clone();
                move || {
                    let _ = save_settings(&host, hdr.snapshot(), &status);
                }
            };
            let connect_action = {
                let host = host.clone();
                let hdr = hdr_pq.clone();
                let status = status.clone();
                let screen = screen_for_watch.clone();
                move || start_connection(&host, &hdr, &status, &screen)
            };

            AnyView::new(
                vstack((
                    text("Connect to a Mac").font_size(20),
                    text("Enter the MagicDNS name shown on the target Mac's Home Room window."),
                    TextField::new("Host MagicDNS name", &host)
                        .prompt("mac.tail-abc123.ts.net")
                        .keyboard(KeyboardType::URL),
                    toggle("10-bit PQ HDR", &hdr_pq),
                    hstack((
                        button("Save").action(save_action),
                        button("Connect").action(connect_action),
                    )),
                    text(status.clone()),
                    spacer(),
                ))
                .padding(),
            )
        }
        ClientScreenState::Connecting(host_label) => AnyView::new(
            vstack((
                text("Connect to a Mac").font_size(20),
                text(format!("Connecting to {host_label} via WebTransport…")),
                text(status.clone()),
                spacer(),
            ))
            .padding(),
        ),
        ClientScreenState::Connected {
            host_label,
            hdr_pq,
            handle,
            source,
        } => {
            let disconnect = {
                let handle = handle.clone();
                let screen = screen_for_watch.clone();
                let status = status.clone();
                move || {
                    handle.disconnect();
                    status.set(Str::from("Disconnected."));
                    screen.set(ClientScreenState::Disconnected);
                }
            };
            let input_handle = handle.clone();
            let desktop = source.borrow_mut().take().map_or_else(
                || AnyView::new(text("Remote display active.")),
                |video_source| {
                    AnyView::new(remote_desktop_view(video_source, hdr_pq, move |ev| {
                        input_handle.handle_surface_input(ev);
                    }))
                },
            );
            AnyView::new(vstack((
                hstack((
                    text(host_label).bold(true),
                    spacer(),
                    button("Disconnect").action(disconnect),
                ))
                .padding(),
                desktop,
            )))
        }
    })
}

#[cfg(target_os = "macos")]
mod macos_ui {
    use std::cell::RefCell;
    use std::net::{IpAddr, SocketAddr};
    use std::rc::Rc;

    use homeroom::protocol::{DEFAULT_WEBTRANSPORT_PORT, WEBTRANSPORT_PATH};
    use waterui::prelude::*;
    use waterui::task::{spawn, spawn_local};

    use crate::host::credentials::HostCredentialStore;
    use crate::host::permissions::HostPermissions;
    use crate::host::tailscale::{self, TailnetSelf};
    use crate::host::{passkey, session_runner, transport};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MacMode {
        Host,
        Client,
    }

    #[derive(Debug, Clone)]
    pub enum HostStatus {
        Checking,
        Ready { dns_name: Str, tailnet_ipv4: Str },
        Unavailable(Str),
    }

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
                let dir = crate::app_data_dir().map_err(|err| err.to_string())?;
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

    pub fn probe(
        status: Binding<HostStatus>,
        server_status: Binding<Str>,
        server_stop: Rc<RefCell<Option<async_channel::Sender<()>>>>,
    ) {
        status.set(HostStatus::Checking);
        if let Some(prev) = server_stop.borrow_mut().take() {
            let _ = prev.try_send(());
        }
        server_status.set(Str::from("Waiting for Tailscale…"));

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
                    let (stop_tx, stop_rx) = async_channel::bounded(1);
                    *server_stop.borrow_mut() = Some(stop_tx);
                    start_host_server(tailnet, server_status, stop_rx);
                }
                Err(error) => {
                    tracing::error!(%error, "tailscale probe failed");
                    status.set(HostStatus::Unavailable(Str::from(error.to_string())));
                    server_status.set(Str::from("WebTransport stopped."));
                }
            }
        })
        .detach();
    }

    fn status_view(
        status: &Binding<HostStatus>,
        server_status: &Binding<Str>,
        server_stop: &Rc<RefCell<Option<async_channel::Sender<()>>>>,
    ) -> impl View + use<> {
        let retry = status.clone();
        let retry_server = server_status.clone();
        let retry_stop = Rc::clone(server_stop);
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
                text("Enter the MagicDNS name on your iPad or another Mac to connect."),
            ))),
            HostStatus::Unavailable(reason) => {
                let retry = retry.clone();
                let retry_server = retry_server.clone();
                let retry_stop = Rc::clone(&retry_stop);
                AnyView::new(vstack((
                    text("Tailscale is not ready").bold(true),
                    text(reason),
                    button("Check again").action(move || {
                        probe(retry.clone(), retry_server.clone(), Rc::clone(&retry_stop));
                    }),
                )))
            }
        })
    }

    fn permissions_summary(perms: HostPermissions) -> Str {
        let screen = if perms.screen_recording {
            "Granted"
        } else {
            "Not granted"
        };
        let input = if perms.post_events {
            "Granted"
        } else {
            "Not granted"
        };
        Str::from(format!(
            "Screen Recording: {screen} · Input Control: {input}"
        ))
    }

    pub fn passkey_summary() -> Str {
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

    pub fn host_view(
        status: Binding<HostStatus>,
        server_status: Binding<Str>,
        server_stop: Rc<RefCell<Option<async_channel::Sender<()>>>>,
        passkey_status: Binding<Str>,
        perm_status: Binding<Str>,
    ) -> impl View + use<> {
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
        let req_screen = {
            let perm_status = perm_status.clone();
            move || {
                let _ = HostPermissions::request_screen_recording();
                perm_status.set(permissions_summary(HostPermissions::check()));
            }
        };
        let req_input = {
            let perm_status = perm_status.clone();
            move || {
                let _ = HostPermissions::request_post_events();
                perm_status.set(permissions_summary(HostPermissions::check()));
            }
        };
        let refresh_perms = {
            let perm_status = perm_status.clone();
            move || {
                perm_status.set(permissions_summary(HostPermissions::check()));
            }
        };

        vstack((
            status_view(&status, &server_status, &server_stop),
            Divider,
            hstack((text("WebTransport").bold(true), spacer())),
            text(server_status),
            Divider,
            hstack((
                text("macOS Permissions").bold(true),
                spacer(),
                button("Request Screen Recording").action(req_screen),
                button("Request Input Control").action(req_input),
                button("Refresh").action(refresh_perms),
            )),
            text(perm_status),
            Divider,
            hstack((
                text("Passkey").bold(true),
                spacer(),
                button("Register Passkey").action(register_action),
            )),
            text(passkey_status),
            spacer(),
        ))
        .padding()
    }

    pub fn initial_perm_summary() -> Str {
        permissions_summary(HostPermissions::check())
    }
}

#[preview]
fn main() -> impl View {
    let client_status = binding(Str::default());
    let settings = load_settings(&client_status);
    let client_host = binding(
        settings
            .host_name
            .as_ref()
            .map_or_else(Str::default, |name| Str::from(name.as_str().to_owned())),
    );
    let client_hdr_pq = binding(settings.hdr_pq);
    let client_screen = binding(ClientScreenState::Disconnected);

    #[cfg(not(target_os = "macos"))]
    {
        vstack((
            text("Home Room").font_size(24).padding(),
            client_view(client_host, client_hdr_pq, client_status, client_screen),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        use std::cell::RefCell;

        use macos_ui::{
            HostStatus, MacMode, host_view, initial_perm_summary, passkey_summary, probe,
        };

        let mode = binding(MacMode::Host);
        let host_status = binding(HostStatus::Checking);
        let server_status = binding(Str::from("WebTransport idle."));
        let server_stop = Rc::new(RefCell::new(None));
        let passkey_status = binding(passkey_summary());
        let perm_status = binding(initial_perm_summary());

        // Start Tailscale probe + WebTransport host server immediately on launch.
        probe(
            host_status.clone(),
            server_status.clone(),
            Rc::clone(&server_stop),
        );

        let show_host = {
            let mode = mode.clone();
            move || mode.set(MacMode::Host)
        };
        let show_client = {
            let mode = mode.clone();
            move || mode.set(MacMode::Client)
        };

        let body = watch(mode, move |active| match active {
            MacMode::Host => AnyView::new(host_view(
                host_status.clone(),
                server_status.clone(),
                Rc::clone(&server_stop),
                passkey_status.clone(),
                perm_status.clone(),
            )),
            MacMode::Client => AnyView::new(client_view(
                client_host.clone(),
                client_hdr_pq.clone(),
                client_status.clone(),
                client_screen.clone(),
            )),
        });

        vstack((
            hstack((
                text("Home Room").font_size(24),
                spacer(),
                button("This Mac (Host)").action(show_host),
                button("Connect (Client)").action(show_client),
            ))
            .padding(),
            Divider,
            body,
        ))
    }
}

/// WaterUI entry point: unified Home Room window.
pub fn app(env: Environment) -> App<impl Windows> {
    App::new(env).window(Window::new("Home Room", main))
}
