//! Home Room client: an iPad/Web app connecting to a Mac over Tailscale
//! WebTransport with Passkey auth, 4K60 HDR HEVC Main10 zero-copy rendering,
//! and low-latency input forwarding.

use std::path::PathBuf;
use std::rc::Rc;

pub mod cursor;
pub mod input;
pub mod passkey;
pub mod session_runner;
pub mod transport;
pub mod video;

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

use crate::session_runner::{ActiveClientHandle, connect_and_start};
use crate::video::{RemoteDesktopSource, remote_desktop_view};

/// Where the settings JSON lives inside the app's documents directory.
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
    /// The validated MagicDNS name of the Mac this iPad connects to.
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

/// Live connection state rendered by the client root view.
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

/// The file the settings JSON is written to.
fn settings_path() -> Result<PathBuf, FsError> {
    Ok(WaterFs::documents_dir()?.join(SETTINGS_FILE))
}

/// Reads the persisted settings, reporting an unreadable store on `status`.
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

/// Writes the settings JSON to the documents directory.
fn persist(settings: &ClientSettings) -> Result<(), FsError> {
    WaterFs::write_json_store(&settings_path()?, settings)
}

/// Validates and persists the entered host name and HDR preference.
fn save_settings(host: &Binding<Str>, hdr_pq: bool, status: &Binding<Str>) -> Option<HostName> {
    let input = host.snapshot();
    match input.as_str().parse::<HostName>() {
        Ok(host_name) => {
            let settings = ClientSettings {
                host_name: Some(host_name.clone()),
                port: DEFAULT_WEBTRANSPORT_PORT,
                hdr_pq,
            };
            match persist(&settings) {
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

#[preview]
fn main() -> impl View {
    let status = binding(Str::default());
    let settings = load_settings(&status);
    let host = binding(
        settings
            .host_name
            .as_ref()
            .map_or_else(Str::default, |name| Str::from(name.as_str().to_owned())),
    );
    let hdr_pq = binding(settings.hdr_pq);
    let screen = binding(ClientScreenState::Disconnected);

    let host_for_watch = host.clone();
    let hdr_for_watch = hdr_pq.clone();
    let status_for_watch = status.clone();
    let screen_for_watch = screen.clone();

    watch(screen, move |state| match state {
        ClientScreenState::Disconnected => {
            let save_action = {
                let host = host_for_watch.clone();
                let hdr = hdr_for_watch.clone();
                let status = status_for_watch.clone();
                move || {
                    let _ = save_settings(&host, hdr.snapshot(), &status);
                }
            };
            let connect_action = {
                let host = host_for_watch.clone();
                let hdr = hdr_for_watch.clone();
                let status = status_for_watch.clone();
                let screen = screen_for_watch.clone();
                move || start_connection(&host, &hdr, &status, &screen)
            };

            AnyView::new(
                vstack((
                    text("Home Room").font_size(24),
                    text("Enter the MagicDNS name shown on your Mac's Home Room window."),
                    TextField::new("Host MagicDNS name", &host_for_watch)
                        .prompt("mac.tail-abc123.ts.net")
                        .keyboard(KeyboardType::URL),
                    toggle("10-bit PQ HDR", &hdr_for_watch),
                    hstack((
                        button("Save").action(save_action),
                        button("Connect").action(connect_action),
                    )),
                    text(status_for_watch.clone()),
                    spacer(),
                ))
                .padding(),
            )
        }
        ClientScreenState::Connecting(host_label) => AnyView::new(
            vstack((
                text("Home Room").font_size(24),
                text(format!("Connecting to {host_label} via WebTransport…")),
                text(status_for_watch.clone()),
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
                let status = status_for_watch.clone();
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

/// WaterUI entry point: a single window for the iPad.
pub fn app(env: Environment) -> App<impl Windows> {
    App::new(env).window(Window::new("Home Room", main))
}
