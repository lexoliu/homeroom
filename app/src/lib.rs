//! Home Room: remote desktop application over Tailscale WebTransport with
//! paired P-256 device authentication, 10-bit PQ HDR HEVC Main10 zero-copy
//! streaming, and low-latency input forwarding.
//!
//! On macOS, Home Room automatically shares this Mac in the background when
//! enabled and presents a unified device-first interface for connecting to
//! other Macs on your tailnet. On iPadOS, iOS, and other platforms, it presents
//! the same device list for connecting to your Macs.

use std::cell::{Cell, RefCell};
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
use waterui::navigation::{
    NavigationToolbar, NavigationToolbarItem, NavigationToolbarPlacement, NavigationView,
};
use waterui::prelude::*;
use waterui::preview;
use waterui::task::spawn_local;
use waterui::window::{Window, WindowState};

use crate::client::device_key::pair_with_host;
use crate::client::discovery::{
    DiscoveredPeer, MacEntry, MacReachability, MacSource, SavedMac, default_label_for_host,
    merge_entries, probe_entries,
};
use crate::client::session_runner::{ActiveClientHandle, ClientRunnerError, connect_and_start};
use crate::client::video::{RemoteDesktopSource, remote_desktop_view};

/// Settings file stored in the app-private data directory.
const SETTINGS_FILE: &str = "homeroom.json";

/// Default requested display geometry before the client has observed and
/// persisted its actual window viewport size.
#[cfg(target_os = "macos")]
const DEFAULT_CLIENT_WIDTH_PX: u32 = 1920;
#[cfg(target_os = "macos")]
const DEFAULT_CLIENT_HEIGHT_PX: u32 = 1200;
#[cfg(not(target_os = "macos"))]
const DEFAULT_CLIENT_WIDTH_PX: u32 = 2752;
#[cfg(not(target_os = "macos"))]
const DEFAULT_CLIENT_HEIGHT_PX: u32 = 2064;
const DEFAULT_CLIENT_SCALE: f32 = 2.0;
const DEFAULT_CLIENT_REFRESH_HZ: u16 = 60;

/// Last observed remote-desktop viewport dimensions persisted so subsequent
/// sessions open at the exact right resolution without a startup resize.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct SavedDisplay {
    pixel_width: u32,
    pixel_height: u32,
    scale_factor: f32,
}

/// Status dot RGB colors matching macOS semantic system tones.
fn color_ready() -> Color {
    Color::srgb(52, 199, 89)
}

fn color_warning() -> Color {
    Color::srgb(255, 159, 10)
}

fn color_offline() -> Color {
    Color::srgb(142, 142, 147)
}

const fn default_true() -> bool {
    true
}

const fn default_port() -> u16 {
    DEFAULT_WEBTRANSPORT_PORT
}

/// Everything Home Room persists between launches.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AppSettings {
    /// Legacy single host field kept only to migrate existing `homeroom.json`
    /// transparently into `saved_hosts`.
    #[serde(default, skip_serializing)]
    host_name: Option<HostName>,
    /// Legacy single port field paired with `host_name`.
    #[serde(default = "default_port", skip_serializing)]
    port: u16,
    /// Macs explicitly added or previously connected to, most recent first.
    #[serde(default)]
    saved_hosts: Vec<SavedMac>,
    /// Whether to request 10-bit PQ HDR capture and EDR presentation.
    #[serde(default = "default_true")]
    hdr_pq: bool,
    /// Whether this Mac accepts incoming remote desktop connections.
    #[serde(default = "default_true")]
    sharing_enabled: bool,
    /// Last observed viewport geometry for avoiding a redundant reconfigure on connect.
    #[serde(default)]
    last_display: Option<SavedDisplay>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            host_name: None,
            port: DEFAULT_WEBTRANSPORT_PORT,
            saved_hosts: Vec::new(),
            hdr_pq: true,
            sharing_enabled: true,
            last_display: None,
        }
    }
}

impl AppSettings {
    fn normalize(mut self) -> Self {
        if let Some(legacy_host) = self.host_name.take()
            && !self
                .saved_hosts
                .iter()
                .any(|saved| saved.host_name == legacy_host)
        {
            self.saved_hosts.insert(
                0,
                SavedMac {
                    label: default_label_for_host(&legacy_host),
                    host_name: legacy_host,
                    port: self.port,
                },
            );
        }
        self
    }

    fn remember_host(&mut self, label: String, host_name: HostName, port: u16) {
        self.saved_hosts.retain(|item| item.host_name != host_name);
        self.saved_hosts.insert(
            0,
            SavedMac {
                label,
                host_name,
                port,
            },
        );
    }

    fn remove_host(&mut self, host_name: &HostName) {
        self.saved_hosts.retain(|item| &item.host_name != host_name);
    }
}

/// Target host awaiting one-time 6-digit pairing code entry on the client.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PairingTarget {
    display_name: String,
    host_name: HostName,
    port: u16,
}

/// Live client session state rendered by the main window.
#[derive(Clone)]
enum ClientScreenState {
    Devices,
    Connecting {
        generation: u64,
        display_name: Str,
        dns_name: Str,
    },
    Connected {
        generation: u64,
        display_name: Str,
        hdr_pq: bool,
        handle: ActiveClientHandle,
        source: Rc<RefCell<Option<RemoteDesktopSource>>>,
    },
}

/// Shared UI state for the device list, pairing prompt, and connection lifecycle.
#[derive(Clone)]
struct ClientController {
    settings: Rc<RefCell<AppSettings>>,
    screen: Binding<ClientScreenState>,
    devices: Binding<Vec<MacEntry>>,
    hdr_pq: Binding<bool>,
    notice: Binding<Option<Str>>,
    add_sheet_open: Binding<bool>,
    manual_host: Binding<Str>,
    manual_error: Binding<Option<Str>>,
    pair_sheet_open: Binding<bool>,
    pair_target: Binding<Option<PairingTarget>>,
    pair_code_input: Binding<Str>,
    pair_error: Binding<Option<Str>>,
    pair_submitting: Binding<bool>,
    local_device_name: Rc<RefCell<String>>,
    tailnet_peers: Rc<RefCell<Vec<DiscoveredPeer>>>,
    connect_gen: Rc<Cell<u64>>,
}

impl ClientController {
    fn new(settings: AppSettings) -> Self {
        let hdr_pq = settings.hdr_pq;
        let initial_devices = merge_entries(&[], &settings.saved_hosts);
        Self {
            settings: Rc::new(RefCell::new(settings)),
            screen: binding(ClientScreenState::Devices),
            devices: binding(initial_devices),
            hdr_pq: binding(hdr_pq),
            notice: binding(None),
            add_sheet_open: binding(false),
            manual_host: binding(Str::default()),
            manual_error: binding(None),
            pair_sheet_open: binding(false),
            pair_target: binding(None),
            pair_code_input: binding(Str::default()),
            pair_error: binding(None),
            pair_submitting: binding(false),
            local_device_name: Rc::new(RefCell::new("Home Room Client".to_owned())),
            tailnet_peers: Rc::new(RefCell::new(Vec::new())),
            connect_gen: Rc::new(Cell::new(0)),
        }
    }

    fn set_local_device_name(&self, name: String) {
        if !name.trim().is_empty() {
            *self.local_device_name.borrow_mut() = name;
        }
    }

    fn persist(&self) {
        let snapshot = self.settings.borrow().clone();
        if let Err(error) = persist_settings(&snapshot) {
            tracing::error!(%error, "failed to persist app settings");
        }
    }

    fn update_tailnet_peers(&self, peers: Vec<DiscoveredPeer>) {
        *self.tailnet_peers.borrow_mut() = peers;
        self.refresh_device_reachability();
    }

    fn refresh_device_reachability(&self) {
        let peers = self.tailnet_peers.borrow().clone();
        let saved = self.settings.borrow().saved_hosts.clone();
        let previous = self.devices.snapshot();

        // Preserve previously known reachability while re-probing so cards
        // never flicker back to "Checking..." on periodic refresh.
        let mut merged = merge_entries(&peers, &saved);
        for entry in &mut merged {
            if let Some(prev) = previous.iter().find(|p| p.dns_name == entry.dns_name)
                && entry.tailscale_online == prev.tailscale_online
            {
                entry.reachability = prev.reachability;
            }
        }
        if merged != previous {
            self.devices.set(merged.clone());
        }

        let devices = self.devices.clone();
        spawn_local(async move {
            let probed = probe_entries(merged).await;
            if devices.snapshot() != probed {
                devices.set(probed);
            }
        })
        .detach();
    }

    fn connect_to(&self, display_name: String, host_name: HostName, port: u16) {
        let hdr_pq = self.hdr_pq.snapshot();
        {
            let mut settings = self.settings.borrow_mut();
            settings.hdr_pq = hdr_pq;
            settings.remember_host(display_name.clone(), host_name.clone(), port);
        }
        self.persist();
        self.notice.set(None);
        self.add_sheet_open.set(false);
        self.manual_error.set(None);

        let generation = self.connect_gen.get().wrapping_add(1);
        self.connect_gen.set(generation);

        let display_label = Str::from(display_name.clone());
        let dns_label = Str::from(host_name.as_str().to_owned());
        self.screen.set(ClientScreenState::Connecting {
            generation,
            display_name: display_label.clone(),
            dns_name: dns_label,
        });

        let (pixel_width, pixel_height, scale_factor) = self.settings.borrow().last_display.map_or(
            (
                DEFAULT_CLIENT_WIDTH_PX,
                DEFAULT_CLIENT_HEIGHT_PX,
                DEFAULT_CLIENT_SCALE,
            ),
            |saved| (saved.pixel_width, saved.pixel_height, saved.scale_factor),
        );
        let requested = DisplayMode {
            pixel_width,
            pixel_height,
            scale_factor,
            refresh_hz: DEFAULT_CLIENT_REFRESH_HZ,
            hdr_pq,
        };

        let controller = self.clone();
        spawn_local(async move {
            let outcome = connect_and_start(&host_name, port, requested).await;
            let still_current = matches!(
                controller.screen.snapshot(),
                ClientScreenState::Connecting {
                    generation: active,
                    ..
                } if active == generation
            );
            match outcome {
                Ok(started) if still_current => {
                    let closed_rx = started.session_closed_rx;
                    let disconnect_controller = controller.clone();
                    let disconnected_label = display_name;
                    controller.screen.set(ClientScreenState::Connected {
                        generation,
                        display_name: display_label,
                        hdr_pq: started.active_display.hdr_pq,
                        handle: started.handle,
                        source: Rc::new(RefCell::new(Some(started.video_source))),
                    });
                    spawn_local(async move {
                        let _ = closed_rx.recv().await;
                        let same_session = matches!(
                            disconnect_controller.screen.snapshot(),
                            ClientScreenState::Connected {
                                generation: active,
                                ..
                            } if active == generation
                        );
                        if same_session {
                            disconnect_controller.notice.set(Some(Str::from(format!(
                                "Disconnected from {disconnected_label}."
                            ))));
                            disconnect_controller.screen.set(ClientScreenState::Devices);
                            disconnect_controller.refresh_device_reachability();
                        }
                    })
                    .detach();
                }
                Ok(started) => {
                    started.handle.disconnect();
                }
                Err(ClientRunnerError::NotPaired) if still_current => {
                    controller.screen.set(ClientScreenState::Devices);
                    controller.open_pairing_sheet(PairingTarget {
                        display_name,
                        host_name,
                        port,
                    });
                }
                Err(error) if still_current => {
                    tracing::error!(%error, %host_name, "connection failed");
                    controller
                        .notice
                        .set(Some(Str::from(friendly_connection_error(
                            &display_name,
                            &error,
                        ))));
                    controller.screen.set(ClientScreenState::Devices);
                    controller.refresh_device_reachability();
                }
                Err(_) => {}
            }
        })
        .detach();
    }

    fn open_pairing_sheet(&self, target: PairingTarget) {
        self.pair_target.set(Some(target));
        self.pair_code_input.set(Str::default());
        self.pair_error.set(None);
        self.pair_submitting.set(false);
        self.pair_sheet_open.set(true);
    }

    fn submit_pairing_code(&self) {
        if self.pair_submitting.snapshot() {
            return;
        }
        let Some(target) = self.pair_target.snapshot() else {
            return;
        };
        let raw_code = self.pair_code_input.snapshot();
        let digits: String = raw_code
            .as_str()
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if digits.len() != 6 {
            self.pair_error.set(Some(Str::from(
                "Enter the 6-digit code shown on the host Mac.",
            )));
            return;
        }

        self.pair_error.set(None);
        self.pair_submitting.set(true);

        let device_name = self.local_device_name.borrow().clone();
        let controller = self.clone();
        spawn_local(async move {
            let result =
                pair_with_host(&target.host_name, target.port, &digits, &device_name).await;
            controller.pair_submitting.set(false);
            match result {
                Ok(()) => {
                    controller.pair_sheet_open.set(false);
                    controller.pair_code_input.set(Str::default());
                    controller.pair_error.set(None);
                    controller.connect_to(target.display_name, target.host_name, target.port);
                }
                Err(err) => {
                    controller.pair_error.set(Some(Str::from(err.to_string())));
                }
            }
        })
        .detach();
    }

    fn connect_manual(&self) {
        let raw = self.manual_host.snapshot();
        match raw.as_str().trim().parse::<HostName>() {
            Ok(host_name) => {
                let label = default_label_for_host(&host_name);
                self.manual_host.set(Str::default());
                self.connect_to(label, host_name, DEFAULT_WEBTRANSPORT_PORT);
            }
            Err(_) => {
                self.manual_error.set(Some(Str::from(
                    "Enter a valid Tailscale address, such as mac.tail-abc123.ts.net.",
                )));
            }
        }
    }

    fn cancel_connecting(&self) {
        self.connect_gen.set(self.connect_gen.get().wrapping_add(1));
        self.screen.set(ClientScreenState::Devices);
        self.refresh_device_reachability();
    }

    fn disconnect_active(&self) {
        if let ClientScreenState::Connected { handle, .. } = self.screen.snapshot() {
            handle.disconnect();
        }
        self.screen.set(ClientScreenState::Devices);
        self.refresh_device_reachability();
    }

    fn remove_saved(&self, host_name: &HostName) {
        self.settings.borrow_mut().remove_host(host_name);
        self.persist();
        self.refresh_device_reachability();
    }
}

fn friendly_connection_error(target_name: &str, error: &impl std::fmt::Display) -> String {
    let raw = error.to_string();
    let lower = raw.to_lowercase();
    if lower.contains("refused")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("connect")
    {
        format!("Could not reach {target_name}. Make sure Home Room is open on that Mac.")
    } else {
        format!("Could not connect to {target_name}: {raw}")
    }
}

/// Subdirectory under the desktop application support directory for Home Room
/// settings, paired device keys, and provisioned Tailscale TLS certificates.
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

fn load_settings() -> AppSettings {
    match settings_path().and_then(|path| WaterFs::load_json_store::<AppSettings>(&path)) {
        Ok(settings) => settings.normalize(),
        Err(error) => {
            tracing::warn!(%error, "using default app settings");
            AppSettings::default()
        }
    }
}

fn persist_settings(settings: &AppSettings) -> Result<(), FsError> {
    WaterFs::write_json_store(&settings_path()?, settings)
}

fn status_dot(color: Color) -> impl View {
    Circle.fill(color).size(10.0, 10.0)
}

fn reachability_meta(reachability: MacReachability) -> (Color, &'static str) {
    match reachability {
        MacReachability::Ready => (color_ready(), "Ready to connect"),
        MacReachability::Checking => (color_offline(), "Checking availability…"),
        MacReachability::AppClosed => (color_warning(), "Online · Open Home Room on this Mac"),
        MacReachability::Offline => (color_offline(), "Offline"),
    }
}

fn device_card(entry: MacEntry, controller: ClientController) -> impl View {
    let (dot_color, status_text) = reachability_meta(entry.reachability);
    let is_ready = entry.reachability == MacReachability::Ready;
    let is_saved = entry.source == MacSource::Saved;

    let connect_controller = controller.clone();
    let connect_name = entry.display_name.clone();
    let connect_dns = entry.dns_name.clone();
    let connect_port = entry.port;
    let connect_action = move || {
        connect_controller.connect_to(connect_name.clone(), connect_dns.clone(), connect_port);
    };

    let connect_btn = if is_ready {
        AnyView::new(
            button("Connect")
                .bordered_prominent()
                .action(connect_action),
        )
    } else {
        AnyView::new(button("Connect").bordered().action(connect_action))
    };

    let trailing = if is_saved {
        let remove_controller = controller;
        let remove_dns = entry.dns_name.clone();
        AnyView::new(hstack((
            button("Remove")
                .plain()
                .size(ControlSize::Small)
                .action(move || remove_controller.remove_saved(&remove_dns)),
            connect_btn,
        )))
    } else {
        connect_btn
    };

    card(
        hstack((
            status_dot(dot_color),
            VStack::new(
                HorizontalAlignment::Leading,
                2.0,
                (
                    text(entry.display_name).headline().bold(true),
                    text(format!("{} · {status_text}", entry.dns_name.as_str()))
                        .caption()
                        .foreground(color_offline()),
                ),
            ),
            spacer(),
            trailing,
        ))
        .padding(),
    )
}

fn pair_device_sheet_view(controller: ClientController) -> impl View {
    let target = controller.pair_target.clone();
    let code_input = controller.pair_code_input.clone();
    let error = controller.pair_error.clone();
    let submitting = controller.pair_submitting.clone();
    let cancel_controller = controller.clone();
    let submit_controller = controller;

    VStack::new(
        HorizontalAlignment::Leading,
        12.0,
        (
            hstack((
                watch(target.clone(), |t| {
                    let title = t.map_or_else(
                        || "Pair with Mac".to_owned(),
                        |info| format!("Pair with {}", info.display_name),
                    );
                    AnyView::new(text(title).title().bold(true))
                }),
                spacer(),
                button("Cancel").plain().action(move || {
                    cancel_controller.pair_error.set(None);
                    cancel_controller.pair_sheet_open.set(false);
                }),
            )),
            watch(target, |t| {
                let host_label = t.map_or_else(
                    || "your Mac".to_owned(),
                    |info| info.display_name,
                );
                AnyView::new(
                    text(format!(
                        "On {host_label}, open Home Room → This Mac → Pair Device, then enter the 6-digit code below."
                    ))
                    .subheadline()
                    .foreground(color_offline()),
                )
            }),
            TextField::new("6-digit code", &code_input).prompt("123 456"),
            watch(error, |err| match err {
                Some(msg) => AnyView::new(text(msg).caption().foreground(color_warning())),
                None => AnyView::new(()),
            }),
            spacer(),
            hstack((
                spacer(),
                watch(submitting, move |busy| {
                    if busy {
                        AnyView::new(hstack((loading(), text("Pairing…").subheadline())))
                    } else {
                        let c = submit_controller.clone();
                        AnyView::new(
                            button("Pair & Connect")
                                .bordered_prominent()
                                .action(move || c.submit_pairing_code()),
                        )
                    }
                }),
            )),
        ),
    )
    .padding()
}

fn add_mac_sheet_view(controller: ClientController) -> impl View {
    let close_controller = controller.clone();
    let connect_controller = controller.clone();
    let hdr_binding = controller.hdr_pq.clone();
    let hdr_persist = controller.clone();
    let manual_error = controller.manual_error.clone();

    VStack::new(
        HorizontalAlignment::Leading,
        12.0,
        (
            hstack((
                text("Connect to a Mac").title().bold(true),
                spacer(),
                button("Cancel").plain().action(move || {
                    close_controller.manual_error.set(None);
                    close_controller.add_sheet_open.set(false);
                }),
            )),
            text("Enter the Tailscale address shown in Home Room on your Mac.")
                .subheadline()
                .foreground(color_offline()),
            TextField::new("Tailscale address", &controller.manual_host)
                .prompt("mac.tail-abc123.ts.net")
                .keyboard(KeyboardType::URL),
            watch(manual_error, |err| match err {
                Some(msg) => AnyView::new(text(msg).caption().foreground(color_warning())),
                None => AnyView::new(()),
            }),
            Divider,
            hstack((
                VStack::new(
                    HorizontalAlignment::Leading,
                    2.0,
                    (
                        text("10-bit PQ HDR").bold(true),
                        text("Stream full dynamic range when supported by both devices.")
                            .caption()
                            .foreground(color_offline()),
                    ),
                ),
                spacer(),
                toggle("", &hdr_binding),
            )),
            spacer(),
            hstack((
                spacer(),
                button("Connect").bordered_prominent().action(move || {
                    hdr_persist.settings.borrow_mut().hdr_pq = hdr_persist.hdr_pq.snapshot();
                    hdr_persist.persist();
                    connect_controller.connect_manual();
                }),
            )),
        ),
    )
    .padding()
}

fn device_list_body(controller: ClientController) -> impl View {
    let devices = controller.devices.clone();
    let notice = controller.notice.clone();
    let empty_controller = controller.clone();
    let list_controller = controller.clone();
    let dismiss_controller = controller;

    VStack::new(
        HorizontalAlignment::Leading,
        10.0,
        (
            watch(notice, move |maybe_msg| match maybe_msg {
                Some(msg) => {
                    let dismiss = dismiss_controller.clone();
                    AnyView::new(card(
                        hstack((
                            status_dot(color_warning()),
                            text(msg).subheadline(),
                            spacer(),
                            button("Dismiss")
                                .plain()
                                .size(ControlSize::Small)
                                .action(move || dismiss.notice.set(None)),
                        ))
                        .padding(),
                    ))
                }
                None => AnyView::new(()),
            }),
            watch(devices, move |entries| {
                if entries.is_empty() {
                    let c = empty_controller.clone();
                    let connect_c = empty_controller.clone();
                    let manual_error = empty_controller.manual_error.clone();
                    AnyView::new(card(
                        VStack::new(
                            HorizontalAlignment::Leading,
                            10.0,
                            (
                                text("Connect to a Mac").headline().bold(true),
                                text("Open Home Room on your Mac, then enter its Tailscale address to connect.")
                                    .subheadline()
                                    .foreground(color_offline()),
                                TextField::new("Tailscale address", &c.manual_host)
                                    .prompt("mac.tail-abc123.ts.net")
                                    .keyboard(KeyboardType::URL),
                                watch(manual_error, |err| match err {
                                    Some(msg) => AnyView::new(
                                        text(msg).caption().foreground(color_warning()),
                                    ),
                                    None => AnyView::new(()),
                                }),
                                hstack((
                                    toggle("10-bit PQ HDR", &c.hdr_pq),
                                    spacer(),
                                    button("Connect")
                                        .bordered_prominent()
                                        .action(move || connect_c.connect_manual()),
                                )),
                            ),
                        )
                        .padding(),
                    ))
                } else {
                    let cards: Vec<AnyView> = entries
                        .into_iter()
                        .map(|entry| AnyView::new(device_card(entry, list_controller.clone())))
                        .collect();
                    AnyView::new(scroll(vstack(cards)))
                }
            }),
        ),
    )
}

fn connecting_view(display_name: Str, dns_name: Str, controller: ClientController) -> impl View {
    vstack((
        spacer(),
        card(
            vstack((
                loading(),
                text(format!("Connecting to {display_name}"))
                    .title()
                    .bold(true),
                text(dns_name).caption().foreground(color_offline()),
                text("Establishing encrypted session…")
                    .subheadline()
                    .foreground(color_offline()),
                button("Cancel")
                    .bordered()
                    .action(move || controller.cancel_connecting()),
            ))
            .padding(),
        ),
        spacer(),
    ))
    .padding()
}

fn connected_view(
    hdr_pq: bool,
    handle: ActiveClientHandle,
    source: Rc<RefCell<Option<RemoteDesktopSource>>>,
    controller: ClientController,
) -> impl View {
    let resize_controller = controller;
    let input_handle = handle;
    source.borrow_mut().take().map_or_else(
        || AnyView::new(text("Remote display active.")),
        |video_source| {
            AnyView::new(remote_desktop_view(video_source, hdr_pq, move |ev| {
                let (updated, handling) = input_handle.handle_surface_input(ev);
                if let Some(updated) = updated {
                    let saved = SavedDisplay {
                        pixel_width: updated.pixel_width,
                        pixel_height: updated.pixel_height,
                        scale_factor: updated.scale_factor,
                    };
                    let changed = resize_controller.settings.borrow().last_display != Some(saved);
                    if changed {
                        resize_controller.settings.borrow_mut().last_display = Some(saved);
                        resize_controller.persist();
                    }
                }
                handling
            }))
        },
    )
}

#[cfg(target_os = "macos")]
mod macos_host_ui {
    use std::cell::RefCell;
    use std::net::{IpAddr, SocketAddr};
    use std::rc::Rc;
    use std::time::Duration;

    use homeroom::protocol::DEFAULT_WEBTRANSPORT_PORT;
    use waterui::prelude::*;
    use waterui::task::{spawn, spawn_local};

    use crate::client::discovery::DiscoveredPeer;
    use crate::host::credentials::HostCredentialStore;
    use crate::host::pairing::PairingManager;
    use crate::host::permissions::HostPermissions;
    use crate::host::tailscale::{self, TailnetSelf};
    use crate::host::{session_runner, transport};
    use crate::{ClientController, color_offline, color_ready, color_warning, status_dot};

    /// Background cadence for refreshing macOS permissions, paired devices, and Tailscale peers.
    const REFRESH_INTERVAL: Duration = Duration::from_secs(3);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum TailscaleState {
        Checking,
        Connected(TailnetSelf),
        Unavailable(Str),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ServerState {
        Stopped,
        Starting,
        Listening,
        Failed(Str),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HostReadiness {
        pub sharing_enabled: bool,
        pub tailscale: TailscaleState,
        pub server: ServerState,
        pub permissions: HostPermissions,
        pub paired_count: usize,
        pub active_pairing_code: Option<Str>,
    }

    impl HostReadiness {
        pub fn missing_steps(&self) -> usize {
            let mut missing = 0;
            if !matches!(self.tailscale, TailscaleState::Connected(_)) {
                missing += 1;
            }
            if !self.permissions.screen_recording {
                missing += 1;
            }
            if !self.permissions.post_events {
                missing += 1;
            }
            if self.paired_count == 0 {
                missing += 1;
            }
            missing
        }

        pub fn is_ready(&self) -> bool {
            self.sharing_enabled
                && self.missing_steps() == 0
                && matches!(self.server, ServerState::Listening)
        }
    }

    #[derive(Clone)]
    pub struct HostController {
        pub state: Binding<HostReadiness>,
        pub sheet_open: Binding<bool>,
        pub sharing_toggle: Binding<bool>,
        pairing: PairingManager,
        client: ClientController,
        server_stop: Rc<RefCell<Option<async_channel::Sender<()>>>>,
        attempted_tailnet: Rc<RefCell<Option<TailnetSelf>>>,
    }

    impl HostController {
        pub fn new(client: ClientController) -> Self {
            let sharing_enabled = client.settings.borrow().sharing_enabled;
            let initial_paired = count_paired_devices();
            let initial = HostReadiness {
                sharing_enabled,
                tailscale: TailscaleState::Checking,
                server: ServerState::Stopped,
                permissions: HostPermissions::check(),
                paired_count: initial_paired,
                active_pairing_code: None,
            };
            Self {
                state: binding(initial),
                sheet_open: binding(false),
                sharing_toggle: binding(sharing_enabled),
                pairing: PairingManager::new(),
                client,
                server_stop: Rc::new(RefCell::new(None)),
                attempted_tailnet: Rc::new(RefCell::new(None)),
            }
        }

        /// Starts the background monitor that discovers Tailnet Macs, checks
        /// macOS permissions, and keeps the Host server running when sharing
        /// is enabled.
        pub fn start_monitoring(&self) {
            let host = self.clone();
            spawn_local(async move {
                loop {
                    host.poll_once().await;
                    async_io::Timer::after(REFRESH_INTERVAL).await;
                }
            })
            .detach();
        }

        fn set_state_if_changed(&self, next: HostReadiness) {
            if self.state.snapshot() != next {
                self.state.set(next);
            }
        }

        async fn poll_once(&self) {
            let desired_sharing = self.sharing_toggle.snapshot();
            let prev_sharing = self.client.settings.borrow().sharing_enabled;
            if desired_sharing != prev_sharing {
                self.client.settings.borrow_mut().sharing_enabled = desired_sharing;
                self.client.persist();
            }

            let permissions = HostPermissions::check();
            let paired_count = count_paired_devices();
            let active_code = self
                .pairing
                .current_code()
                .map(|info| Str::from(info.formatted));
            let snapshot_result = spawn(async move { tailscale::tailnet_snapshot() }).await;

            let mut next = self.state.snapshot();
            next.sharing_enabled = desired_sharing;
            next.permissions = permissions;
            next.paired_count = paired_count;
            next.active_pairing_code = active_code;

            match snapshot_result {
                Ok(snapshot) => {
                    self.client
                        .set_local_device_name(snapshot.this_mac.host_name.clone());
                    let peers: Vec<DiscoveredPeer> = snapshot
                        .mac_peers
                        .into_iter()
                        .map(|p| DiscoveredPeer {
                            host_name: p.host_name,
                            dns_name: p.dns_name,
                            online: p.online,
                        })
                        .collect();
                    if matches!(
                        self.client.screen.snapshot(),
                        crate::ClientScreenState::Devices
                    ) {
                        self.client.update_tailnet_peers(peers);
                    }

                    next.tailscale = TailscaleState::Connected(snapshot.this_mac.clone());
                    if desired_sharing {
                        let already_attempted =
                            self.attempted_tailnet.borrow().as_ref() == Some(&snapshot.this_mac);
                        if !already_attempted {
                            self.set_state_if_changed(next);
                            self.start_server(snapshot.this_mac);
                            return;
                        }
                    } else {
                        self.stop_server();
                        next.server = ServerState::Stopped;
                    }
                }
                Err(error) => {
                    self.stop_server();
                    next.tailscale = TailscaleState::Unavailable(Str::from(error.to_string()));
                    next.server = ServerState::Stopped;
                }
            }

            self.set_state_if_changed(next);
        }

        pub fn retry_server(&self) {
            if let TailscaleState::Connected(tailnet) = self.state.snapshot().tailscale {
                self.start_server(tailnet);
            }
        }

        fn stop_server(&self) {
            if let Some(stop_tx) = self.server_stop.borrow_mut().take() {
                let _ = stop_tx.try_send(());
            }
            self.pairing.clear();
            *self.attempted_tailnet.borrow_mut() = None;
        }

        fn start_server(&self, tailnet: TailnetSelf) {
            self.stop_server();
            *self.attempted_tailnet.borrow_mut() = Some(tailnet.clone());

            let (stop_tx, stop_rx) = async_channel::bounded(1);
            *self.server_stop.borrow_mut() = Some(stop_tx);

            let mut starting = self.state.snapshot();
            starting.server = ServerState::Starting;
            self.set_state_if_changed(starting);

            let state = self.state.clone();
            let pairing = self.pairing.clone();
            spawn_local(async move {
                let cert_result = spawn(async move {
                    let dir = crate::app_data_dir().map_err(|err| err.to_string())?;
                    let cert_path = dir.join("tailscale-cert.pem");
                    let key_path = dir.join("tailscale-key.pem");
                    let cert =
                        tailscale::provision_tls_cert(&tailnet.dns_name, &cert_path, &key_path)
                            .map_err(|err| err.to_string())?;
                    Ok::<_, String>((tailnet, cert))
                })
                .await;

                let (tailnet, cert) = match cert_result {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::error!(%error, "failed to provision Tailscale TLS certificate");
                        let mut s = state.snapshot();
                        s.server = ServerState::Failed(Str::from(format!(
                            "Could not obtain a Tailscale HTTPS certificate: {error}"
                        )));
                        if state.snapshot() != s {
                            state.set(s);
                        }
                        return;
                    }
                };

                let bind_addr =
                    SocketAddr::new(IpAddr::V4(tailnet.tailnet_ipv4), DEFAULT_WEBTRANSPORT_PORT);
                let cfg = transport::HostServerConfig::from_tailscale_cert(bind_addr, &cert)
                    .with_pairing(pairing);
                let server = match transport::HostWebTransportServer::start(cfg).await {
                    Ok(server) => server,
                    Err(error) => {
                        tracing::error!(%error, %bind_addr, "failed to start host server");
                        let mut s = state.snapshot();
                        s.server = ServerState::Failed(Str::from(format!(
                            "Could not start sharing service: {error}"
                        )));
                        if state.snapshot() != s {
                            state.set(s);
                        }
                        return;
                    }
                };

                let mut listening = state.snapshot();
                listening.server = ServerState::Listening;
                if state.snapshot() != listening {
                    state.set(listening);
                }

                let (display_tx, display_rx) = async_channel::bounded(16);
                spawn_local(session_runner::run_main_thread_display_actor(display_rx)).detach();
                spawn(session_runner::run_accept_loop(server, display_tx, stop_rx)).detach();
            })
            .detach();
        }

        pub fn generate_pairing_code(&self) {
            let generated = self.pairing.generate_code();
            let mut next = self.state.snapshot();
            next.active_pairing_code = Some(Str::from(generated.formatted));
            self.set_state_if_changed(next);
        }
    }

    fn count_paired_devices() -> usize {
        HostCredentialStore::default_path()
            .and_then(|path| HostCredentialStore::load(&path))
            .map_or(0, |store| store.credentials.len())
    }

    /// Compact header pill showing this Mac's sharing status.
    pub fn this_mac_pill(host: HostController) -> impl View {
        let state = host.state.clone();
        watch(state, move |readiness| {
            let (dot_color, label) = if !readiness.sharing_enabled {
                (color_offline(), "This Mac · Off")
            } else if readiness.is_ready() {
                (color_ready(), "This Mac · Ready")
            } else {
                (color_warning(), "This Mac · Setup")
            };
            let open_host = host.clone();
            AnyView::new(
                hstack((
                    status_dot(dot_color),
                    button(label)
                        .borderless()
                        .size(ControlSize::Small)
                        .action(move || open_host.sheet_open.set(true)),
                ))
                .spacing(6.0),
            )
        })
    }

    /// Bottom setup callout shown only while sharing is enabled and incomplete.
    pub fn setup_callout(host: HostController) -> impl View {
        let state = host.state.clone();
        watch(state, move |readiness| {
            if !readiness.sharing_enabled {
                return AnyView::new(());
            }
            let missing = readiness.missing_steps();
            if missing == 0 && !matches!(readiness.server, ServerState::Failed(_)) {
                return AnyView::new(());
            }
            let subtitle = match &readiness.server {
                ServerState::Failed(msg) => msg.as_str().to_owned(),
                _ if missing == 1 => {
                    "1 step left before your other devices can connect to this Mac.".to_owned()
                }
                _ => {
                    format!(
                        "{missing} steps left before your other devices can connect to this Mac."
                    )
                }
            };
            let open_host = host.clone();
            AnyView::new(card(
                hstack((
                    status_dot(color_warning()),
                    VStack::new(
                        HorizontalAlignment::Leading,
                        2.0,
                        (
                            text("Finish setting up this Mac").bold(true),
                            text(subtitle).caption().foreground(color_offline()),
                        ),
                    ),
                    spacer(),
                    button("Set Up…")
                        .bordered_prominent()
                        .size(ControlSize::Small)
                        .action(move || open_host.sheet_open.set(true)),
                ))
                .padding(),
            ))
        })
    }

    /// Guided sheet for enabling sharing, granting permissions, and pairing devices.
    pub fn share_sheet_view(host: HostController) -> impl View {
        let state = host.state.clone();
        let done_host = host.clone();
        let sharing_toggle = host.sharing_toggle.clone();

        VStack::new(
            HorizontalAlignment::Leading,
            12.0,
            (
                hstack((
                    text("Share This Mac").title().bold(true),
                    spacer(),
                    button("Done")
                        .bordered_prominent()
                        .action(move || done_host.sheet_open.set(false)),
                )),
                hstack((
                    VStack::new(
                        HorizontalAlignment::Leading,
                        2.0,
                        (
                            text("Allow remote connections").bold(true),
                            text("Keep this Mac reachable to your devices over Tailscale.")
                                .caption()
                                .foreground(color_offline()),
                        ),
                    ),
                    spacer(),
                    toggle("", &sharing_toggle),
                )),
                Divider,
                watch(state, move |readiness| {
                    let tailscale_row = match &readiness.tailscale {
                        TailscaleState::Connected(info) => checklist_row(
                            color_ready(),
                            "Tailscale",
                            format!("Connected · {}", info.dns_name),
                            AnyView::new(()),
                        ),
                        TailscaleState::Checking => checklist_row(
                            color_offline(),
                            "Tailscale",
                            "Checking Tailscale…".to_owned(),
                            AnyView::new(()),
                        ),
                        TailscaleState::Unavailable(reason) => checklist_row(
                            color_warning(),
                            "Tailscale",
                            reason.as_str().to_owned(),
                            AnyView::new(
                                button("Open Tailscale")
                                    .bordered()
                                    .size(ControlSize::Small)
                                    .action(tailscale::open_tailscale_app),
                            ),
                        ),
                    };

                    let screen_row = if readiness.permissions.screen_recording {
                        checklist_row(
                            color_ready(),
                            "Screen Recording",
                            "Allowed".to_owned(),
                            AnyView::new(()),
                        )
                    } else {
                        let h = host.clone();
                        checklist_row(
                            color_warning(),
                            "Screen Recording",
                            "Required to stream this Mac's display.".to_owned(),
                            AnyView::new(
                                button("Allow…")
                                    .bordered()
                                    .size(ControlSize::Small)
                                    .action(move || {
                                        let _ = HostPermissions::request_screen_recording();
                                        let mut s = h.state.snapshot();
                                        s.permissions = HostPermissions::check();
                                        h.set_state_if_changed(s);
                                    }),
                            ),
                        )
                    };

                    let input_row = if readiness.permissions.post_events {
                        checklist_row(
                            color_ready(),
                            "Input Control",
                            "Allowed".to_owned(),
                            AnyView::new(()),
                        )
                    } else {
                        let h = host.clone();
                        checklist_row(
                            color_warning(),
                            "Input Control",
                            "Required for remote mouse and keyboard control.".to_owned(),
                            AnyView::new(
                                button("Allow…")
                                    .bordered()
                                    .size(ControlSize::Small)
                                    .action(move || {
                                        let _ = HostPermissions::request_post_events();
                                        let mut s = h.state.snapshot();
                                        s.permissions = HostPermissions::check();
                                        h.set_state_if_changed(s);
                                    }),
                            ),
                        )
                    };

                    let pair_host = host.clone();
                    let pair_button = if readiness.paired_count == 0
                        && readiness.active_pairing_code.is_none()
                    {
                        AnyView::new(
                            button("Pair Device")
                                .bordered_prominent()
                                .size(ControlSize::Small)
                                .action(move || pair_host.generate_pairing_code()),
                        )
                    } else {
                        let label = if readiness.active_pairing_code.is_some() {
                            "New Code"
                        } else {
                            "Pair Device"
                        };
                        AnyView::new(
                            button(label)
                                .bordered()
                                .size(ControlSize::Small)
                                .action(move || pair_host.generate_pairing_code()),
                        )
                    };

                    let paired_subtitle = if readiness.paired_count == 0 {
                        "Pair your MacBook or iPad with a 6-digit one-time code.".to_owned()
                    } else if readiness.paired_count == 1 {
                        "1 paired device authorized.".to_owned()
                    } else {
                        format!("{} paired devices authorized.", readiness.paired_count)
                    };

                    let pair_row = checklist_row(
                        if readiness.paired_count > 0 {
                            color_ready()
                        } else {
                            color_warning()
                        },
                        "Paired Devices",
                        paired_subtitle,
                        pair_button,
                    );

                    let active_code_card = match &readiness.active_pairing_code {
                        Some(code) => AnyView::new(card(
                            VStack::new(
                                HorizontalAlignment::Leading,
                                4.0,
                                (
                                    text("Pairing Code").caption().foreground(color_offline()),
                                    text(code.clone()).font_size(28).bold(true),
                                    text("Enter this code on your other Mac or iPad within 2 minutes.")
                                        .caption()
                                        .foreground(color_offline()),
                                ),
                            )
                            .padding(),
                        )),
                        None => AnyView::new(()),
                    };

                    let server_footer = match (&readiness.tailscale, &readiness.server) {
                        (_, ServerState::Failed(msg)) => {
                            let retry_host = host.clone();
                            AnyView::new(hstack((
                                text(msg.clone()).caption().foreground(color_warning()),
                                spacer(),
                                button("Retry")
                                    .bordered()
                                    .size(ControlSize::Small)
                                    .action(move || retry_host.retry_server()),
                            )))
                        }
                        (TailscaleState::Connected(info), ServerState::Listening) => AnyView::new(
                            text(format!(
                                "Address for iPad or another Mac: {}",
                                info.dns_name
                            ))
                            .caption()
                            .foreground(color_offline()),
                        ),
                        _ => AnyView::new(()),
                    };

                    AnyView::new(VStack::new(
                        HorizontalAlignment::Leading,
                        10.0,
                        (
                            card(
                                VStack::new(
                                    HorizontalAlignment::Leading,
                                    10.0,
                                    (
                                        tailscale_row,
                                        Divider,
                                        screen_row,
                                        Divider,
                                        input_row,
                                        Divider,
                                        pair_row,
                                    ),
                                )
                                .padding(),
                            ),
                            active_code_card,
                            server_footer,
                        ),
                    ))
                }),
                spacer(),
            ),
        )
        .padding()
    }

    fn checklist_row(
        dot_color: Color,
        title: &'static str,
        subtitle: String,
        action: AnyView,
    ) -> impl View {
        hstack((
            status_dot(dot_color),
            VStack::new(
                HorizontalAlignment::Leading,
                2.0,
                (
                    text(title).bold(true),
                    text(subtitle).caption().foreground(color_offline()),
                ),
            ),
            spacer(),
            action,
        ))
    }
}

#[preview]
fn main() -> impl View {
    root_view(
        binding(WindowState::Normal),
        binding(Str::from("Home Room")),
    )
}

fn root_view(window_state: Binding<WindowState>, window_title: Binding<Str>) -> impl View {
    let settings = load_settings();
    let controller = ClientController::new(settings);
    controller.refresh_device_reachability();

    #[cfg(target_os = "macos")]
    let host_controller = {
        let host = macos_host_ui::HostController::new(controller.clone());
        host.start_monitoring();
        host
    };

    let screen = controller.screen.clone();
    let add_sheet_binding = controller.add_sheet_open.clone();
    let add_sheet_controller = controller.clone();
    let pair_sheet_binding = controller.pair_sheet_open.clone();
    let pair_sheet_controller = controller.clone();

    #[cfg(target_os = "macos")]
    let share_sheet_binding = host_controller.sheet_open.clone();
    #[cfg(target_os = "macos")]
    let share_sheet_host = host_controller.clone();

    let is_devices = screen
        .map(|state| matches!(state, ClientScreenState::Devices))
        .computed();
    let is_connected = screen
        .map(|state| matches!(state, ClientScreenState::Connected { .. }))
        .computed();
    let connected_mode = screen
        .map(|state| match state {
            ClientScreenState::Connected { hdr_pq: true, .. } => Str::from("HDR"),
            ClientScreenState::Connected { hdr_pq: false, .. } => Str::from("SDR"),
            _ => Str::default(),
        })
        .computed();
    let show_toolbar = window_state
        .zip(&is_connected)
        .map(|(state, connected)| !(connected && state == WindowState::Fullscreen))
        .computed();

    let title_sync = window_title.clone();
    let screen_title = screen
        .map(|state| match state {
            ClientScreenState::Devices => Str::from("Home Room"),
            ClientScreenState::Connecting { display_name, .. }
            | ClientScreenState::Connected { display_name, .. } => display_name,
        })
        .computed();

    let add_c = controller.clone();
    let add_button = button("Add Mac")
        .borderless()
        .size(ControlSize::Small)
        .action(move || {
            add_c.manual_error.set(None);
            add_c.add_sheet_open.set(true);
        });

    let toggle_window_state = window_state;
    let toggle_fullscreen = move || {
        let next = if toggle_window_state.snapshot() == WindowState::Fullscreen {
            WindowState::Normal
        } else {
            WindowState::Fullscreen
        };
        toggle_window_state.set(next);
    };

    let disconnect_controller = controller.clone();
    let disconnect = move || {
        disconnect_controller.disconnect_active();
    };

    #[cfg(target_os = "macos")]
    let body_host = host_controller.clone();
    let body_controller = controller;
    let body = watch(screen, move |state| match state {
        ClientScreenState::Devices => {
            #[cfg(target_os = "macos")]
            let footer = AnyView::new(macos_host_ui::setup_callout(body_host.clone()));
            #[cfg(not(target_os = "macos"))]
            let footer = AnyView::new(());

            AnyView::new(
                VStack::new(
                    HorizontalAlignment::Leading,
                    12.0,
                    (device_list_body(body_controller.clone()), spacer(), footer),
                )
                .padding(),
            )
        }
        ClientScreenState::Connecting {
            display_name,
            dns_name,
            ..
        } => AnyView::new(connecting_view(
            display_name,
            dns_name,
            body_controller.clone(),
        )),
        ClientScreenState::Connected {
            hdr_pq,
            handle,
            source,
            ..
        } => AnyView::new(connected_view(
            hdr_pq,
            handle,
            source,
            body_controller.clone(),
        )),
    })
    .on_change(&screen_title, move |next_title: Str| {
        if title_sync.snapshot() != next_title {
            title_sync.set(next_title);
        }
    });

    let connected_status = NavigationToolbarItem::new(
        NavigationToolbarPlacement::Status,
        hstack((
            status_dot(color_ready()),
            text(connected_mode).caption().foreground(color_offline()),
        ))
        .spacing(6.0),
    )
    .visible(is_connected.clone());

    let connected_controls = NavigationToolbarItem::new(
        NavigationToolbarPlacement::TopBarTrailing,
        hstack((
            button("Full Screen")
                .borderless()
                .size(ControlSize::Small)
                .action(toggle_fullscreen),
            button("Disconnect")
                .borderless()
                .size(ControlSize::Small)
                .action(disconnect),
        ))
        .spacing(8.0),
    )
    .visible(is_connected);

    let devices_add_item =
        NavigationToolbarItem::new(NavigationToolbarPlacement::PrimaryAction, add_button)
            .visible(is_devices.clone());

    #[cfg(target_os = "macos")]
    let toolbar = NavigationToolbar::default()
        .item(
            NavigationToolbarItem::new(
                NavigationToolbarPlacement::Status,
                macos_host_ui::this_mac_pill(host_controller),
            )
            .visible(is_devices),
        )
        .item(connected_status)
        .item(devices_add_item)
        .item(connected_controls);

    #[cfg(not(target_os = "macos"))]
    let toolbar = NavigationToolbar::default()
        .item(connected_status)
        .item(devices_add_item)
        .item(connected_controls);

    // On macOS, leave the NavigationView title empty so the reactive Window title
    // owns NSWindow.title without a single-shot NavigationView title overwriting it.
    #[cfg(target_os = "macos")]
    let nav = NavigationView::new("", body)
        .navigation_bar_visibility(show_toolbar)
        .navigation_toolbar(toolbar);

    #[cfg(not(target_os = "macos"))]
    let nav = NavigationView::new(text(window_title), body)
        .navigation_bar_visibility(show_toolbar)
        .navigation_toolbar(toolbar);

    let content = nav
        .sheet(Sheet::new(&add_sheet_binding, move || {
            add_mac_sheet_view(add_sheet_controller.clone())
        }))
        .sheet(Sheet::new(&pair_sheet_binding, move || {
            pair_device_sheet_view(pair_sheet_controller.clone())
        }));

    #[cfg(target_os = "macos")]
    let content = content.sheet(Sheet::new(&share_sheet_binding, move || {
        macos_host_ui::share_sheet_view(share_sheet_host.clone())
    }));

    content
}

/// WaterUI entry point: unified Home Room window.
pub fn app(env: Environment) -> App<impl Windows> {
    let window_state = binding(WindowState::Normal);
    let window_title = binding(Str::from("Home Room"));
    let content_window_state = window_state.clone();
    let content_window_title = window_title.clone();
    App::new(env).window(
        Window::new(text(window_title), move || {
            root_view(content_window_state.clone(), content_window_title.clone())
        })
        .state(&window_state),
    )
}
