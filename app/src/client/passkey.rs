//! Client-side Passkey assertion signing via `waterkit-passkey` (`ASAuthorization` on iPadOS).

use homeroom::protocol::SignatureAlgorithm;
use homeroom::session::ClientAuthAssertion;
use thiserror::Error;
use waterkit_passkey::{
    AuthenticateOptions, Challenge, CredentialDescriptor, CredentialId, PasskeyError, RpId,
};

/// Errors returned when signing a Home Room session challenge with a Passkey.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientPasskeyError {
    /// Platform Passkey ceremony failed or was cancelled.
    #[error(transparent)]
    Passkey(#[from] PasskeyError),
}

/// Prompts Face ID / Touch ID on iPadOS to sign `challenge` bound to the
/// current WebTransport session and returns a [`ClientAuthAssertion`].
///
/// # Errors
///
/// Returns [`ClientPasskeyError::Passkey`] if options are invalid or the user
/// cancels authentication.
pub async fn sign_session_challenge(
    rp_id: &str,
    challenge: &[u8; 32],
    allowed_credential_ids: &[Vec<u8>],
) -> Result<ClientAuthAssertion, ClientPasskeyError> {
    let mut options =
        AuthenticateOptions::new(RpId::new(rp_id)?, Challenge::new(challenge.to_vec())?);
    for raw_id in allowed_credential_ids {
        options = options.allow_credential(CredentialDescriptor::new(CredentialId::new(
            raw_id.clone(),
        )?));
    }
    let result = waterkit_passkey::authenticate(options).await?;
    Ok(ClientAuthAssertion {
        algorithm: SignatureAlgorithm::Es256,
        credential_id: result.credential_id().as_bytes().to_vec(),
        authenticator_data: result.authenticator_data().to_vec(),
        client_data_json: result.client_data_json().to_vec(),
        signature: result.signature().to_vec(),
        pq_signature: None,
    })
}
