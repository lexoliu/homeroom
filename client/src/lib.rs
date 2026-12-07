//! Home Room client: an iPad app that remembers which Mac to connect to.
//!
//! The screen asks for the host's Tailscale MagicDNS name, validates it with
//! [`homeroom::HostName`], and persists it as JSON in the app's documents
//! directory so the next launch restores it.

use std::path::PathBuf;

pub mod cursor;
pub mod input;
pub mod passkey;
pub mod video;

use homeroom::HostName;
use serde::{Deserialize, Serialize};
use waterkit_fs::{FsError, WaterFs};
use waterui::app::{App, Windows};
use waterui::component::text_field::KeyboardType;
use waterui::prelude::*;
use waterui::preview;
use waterui::window::Window;

/// Where the settings JSON lives inside the app's documents directory.
const SETTINGS_FILE: &str = "homeroom.json";

/// Everything the client persists between launches.
#[derive(Debug, Default, Serialize, Deserialize)]
struct ClientSettings {
    /// The validated MagicDNS name of the Mac this iPad connects to.
    host_name: Option<HostName>,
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

/// Validates the field's contents and persists a good name.
///
/// Feedback lands in the on-screen status line: the saved name on success, a
/// human-readable validation or storage error otherwise.
fn save_host(host: &Binding<Str>, status: &Binding<Str>) {
    let input = host.snapshot();
    match input.as_str().parse::<HostName>() {
        Ok(host_name) => {
            let settings = ClientSettings {
                host_name: Some(host_name.clone()),
            };
            match persist(&settings) {
                Ok(()) => {
                    tracing::info!(%host_name, "host name saved");
                    status.set(Str::from(format!("Saved — will connect to {host_name}.")));
                }
                Err(error) => {
                    tracing::error!(%error, "failed to persist host name");
                    status.set(Str::from(format!("Could not save the host name: {error}")));
                }
            }
        }
        Err(error) => {
            tracing::warn!(%error, "host name rejected");
            status.set(Str::from(error.to_string()));
        }
    }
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
    let save = {
        let host = host.clone();
        let status = status.clone();
        move || save_host(&host, &status)
    };

    vstack((
        text("Home Room").font_size(24),
        text("Enter the MagicDNS name shown on your Mac's Home Room window."),
        TextField::new("Host MagicDNS name", &host)
            .prompt("mac.tail-abc123.ts.net")
            .keyboard(KeyboardType::URL),
        button("Save").action(save),
        text(status),
        spacer(),
    ))
    .padding()
}

/// WaterUI entry point: a single window for the iPad.
pub fn app(env: Environment) -> App<impl Windows> {
    App::new(env).window(Window::new("Home Room", main))
}
