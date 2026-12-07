//! Persistent Passkey credential store on the macOS host.
//!
//! Stores registered [`StoredCredential`] entries (credential ID, algorithm,
//! SEC1 public key, and monotonic `sign_count`) as JSON in the host's local
//! data directory via `waterkit-fs`.

use std::path::PathBuf;

use homeroom::auth::{AuthError, StoredCredential, extract_passkey_credential};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use waterkit_fs::{FsError, WaterFs};

/// File name inside the host's application data directory.
const CREDENTIALS_FILE: &str = "passkeys.json";

/// Errors returned while loading, registering, or persisting host credentials.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CredentialStoreError {
    /// Filesystem read/write failure.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// Registration `attestationObject` failed validation.
    #[error(transparent)]
    Auth(#[from] AuthError),
}

/// On-disk list of Passkey credentials trusted by this Mac host.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HostCredentialStore {
    /// Authorized Passkey credentials.
    pub credentials: Vec<StoredCredential>,
}

impl HostCredentialStore {
    /// Returns the JSON store path inside the host's documents directory.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialStoreError::Fs`] if the directory cannot be resolved.
    pub fn default_path() -> Result<PathBuf, CredentialStoreError> {
        Ok(WaterFs::documents_dir()?.join(CREDENTIALS_FILE))
    }

    /// Loads the credential store from `path` (returning an empty store if absent).
    ///
    /// # Errors
    ///
    /// Returns [`CredentialStoreError::Fs`] if an existing file cannot be parsed.
    pub fn load(path: &std::path::Path) -> Result<Self, CredentialStoreError> {
        Ok(WaterFs::load_json_store(path)?)
    }

    /// Atomically persists the credential store to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialStoreError::Fs`] on write failure.
    pub fn save(&self, path: &std::path::Path) -> Result<(), CredentialStoreError> {
        Ok(WaterFs::write_json_store(path, self)?)
    }

    /// Parses an `ASAuthorization` registration `attestationObject`, appends or
    /// replaces the credential by ID, and returns a reference to it.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialStoreError::Auth`] if the attestation payload is invalid.
    pub fn register_from_attestation(
        &mut self,
        attestation_object: &[u8],
        expected_rp_id: &str,
    ) -> Result<&StoredCredential, CredentialStoreError> {
        let cred = extract_passkey_credential(attestation_object, expected_rp_id)?;
        if let Some(pos) = self
            .credentials
            .iter()
            .position(|existing| existing.credential_id == cred.credential_id)
        {
            self.credentials[pos] = cred;
            Ok(&self.credentials[pos])
        } else {
            self.credentials.push(cred);
            Ok(self.credentials.last().expect("just pushed"))
        }
    }
}
