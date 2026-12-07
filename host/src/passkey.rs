//! Host-side Passkey registration via `waterkit-passkey` (`ASAuthorization` on macOS).
//!
//! Creates a discoverable ES256 Passkey under [`DEFAULT_RP_ID`] synced across
//! the user's Apple devices via iCloud Keychain, extracts the COSE P-256 public
//! key, and persists it in [`HostCredentialStore`].

use std::time::{SystemTime, UNIX_EPOCH};

use homeroom::auth::StoredCredential;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use waterkit_passkey::{
    Challenge, PasskeyClient, PasskeyError, PublicKeyAlgorithm, RelyingParty, UserEntity, UserId,
};

use crate::credentials::{CredentialStoreError, HostCredentialStore};

/// Default WebAuthn Relying Party ID hosting `/.well-known/apple-app-site-association`.
pub const DEFAULT_RP_ID: &str = "homeroom.lightzen.dev";

/// Errors returned during host Passkey registration.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HostPasskeyError {
    /// Platform Passkey ceremony failed or was cancelled.
    #[error(transparent)]
    Passkey(#[from] PasskeyError),
    /// Extracting or persisting the registered credential failed.
    #[error(transparent)]
    Store(#[from] CredentialStoreError),
}

/// Registers a new Passkey on this Mac, stores its public key in the default
/// [`HostCredentialStore`], and returns `(credential, total_registered)`.
///
/// # Errors
///
/// Returns [`HostPasskeyError`] if registration fails, is cancelled, or cannot
/// be persisted.
pub async fn register_default_passkey(
    rp_id: &str,
    account_name: &str,
) -> Result<(StoredCredential, usize), HostPasskeyError> {
    let rp = RelyingParty::new(rp_id, "Home Room")?;
    let client = PasskeyClient::new(rp).with_pub_key_algorithms(vec![PublicKeyAlgorithm::Es256])?;

    let entropy = registration_entropy(account_name);
    let user_id = UserId::new(entropy[..16].to_vec())?;
    let user = UserEntity::new(user_id, account_name, format!("Home Room ({account_name})"))?;
    let challenge = Challenge::new(entropy.to_vec())?;

    let registration = client.register(user, challenge).await?;

    let path = HostCredentialStore::default_path()?;
    let mut store = HostCredentialStore::load(&path)?;
    let stored = store
        .register_from_attestation(registration.attestation_object(), rp_id)?
        .clone();
    store.save(&path)?;
    Ok((stored, store.credentials.len()))
}

fn registration_entropy(account_name: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"homeroom-passkey-reg-v1");
    hasher.update(account_name.as_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.finalize().into()
}
