//! Persistent local P-256 (`ES256`) device identity and one-time 6-digit
//! pairing client for Home Room.
//!
//! Stores a per-device P-256 signing keypair in the app-private data directory
//! (`device-key.json`, `0600` on Unix). Once paired with a Mac host via its
//! one-time 6-digit code, subsequent connections authenticate automatically
//! using channel-bound (`CertBound`) ES256 assertions verified by
//! `homeroom::auth::verify_passkey_assertion`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use homeroom::HostName;
use homeroom::protocol::SignatureAlgorithm;
use homeroom::session::ClientAuthAssertion;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// File name inside `app_data_dir()` storing this device's P-256 identity.
const DEVICE_KEY_FILE: &str = "device-key.json";

/// Pairing endpoint path on the Mac host.
const PAIRING_PATH: &str = "/homeroom/pair";

/// Timeout for `POST /homeroom/pair`.
const PAIRING_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors raised while loading, signing with, or pairing the local device key.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DeviceKeyError {
    /// Host has not authorized this device yet; prompt for the 6-digit pairing code.
    #[error("This device is not paired with the target Mac yet.")]
    NotPaired,
    /// Reading or writing `device-key.json` failed.
    #[error("Could not access local device key: {0}")]
    Storage(String),
    /// Operating system CSPRNG failed while generating a new keypair.
    #[error("Could not generate device keypair: {0}")]
    Random(String),
    /// Stored private key bytes were invalid.
    #[error("Stored device key is corrupted")]
    CorruptedKey,
    /// Host rejected the pairing code or was unreachable.
    #[error("{0}")]
    PairingFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDeviceKey {
    credential_id: Vec<u8>,
    secret_scalar: Vec<u8>,
    sign_count: u32,
}

#[derive(Debug, Serialize)]
struct PairRequestBody {
    code: String,
    device_name: String,
    credential_id: Vec<u8>,
    public_key_sec1: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct PairResponseBody {
    paired: bool,
    #[serde(default)]
    error: Option<String>,
}

/// Persistent local P-256 device identity used to sign channel-bound session
/// challenges without requiring paid Apple Associated Domains entitlements.
#[derive(Debug, Clone)]
pub struct LocalDeviceKey {
    path: PathBuf,
    inner: StoredDeviceKey,
}

impl LocalDeviceKey {
    /// Loads this device's persistent P-256 key from `app_data_dir()`,
    /// generating and saving a fresh keypair on first launch.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceKeyError`] if the key file cannot be read, generated,
    /// or written.
    pub fn load_or_create() -> Result<Self, DeviceKeyError> {
        let dir = crate::app_data_dir().map_err(|err| DeviceKeyError::Storage(err.to_string()))?;
        Self::load_or_create_at(dir.join(DEVICE_KEY_FILE))
    }

    /// Loads or creates a device key at an explicit path (used by tests).
    ///
    /// # Errors
    ///
    /// Returns [`DeviceKeyError`] on I/O, JSON, or key-generation failure.
    pub fn load_or_create_at(path: PathBuf) -> Result<Self, DeviceKeyError> {
        if path.exists() {
            let bytes = fs::read(&path).map_err(|err| DeviceKeyError::Storage(err.to_string()))?;
            let inner: StoredDeviceKey = serde_json::from_slice(&bytes)
                .map_err(|err| DeviceKeyError::Storage(err.to_string()))?;
            let _ = SigningKey::from_slice(&inner.secret_scalar)
                .map_err(|_| DeviceKeyError::CorruptedKey)?;
            return Ok(Self { path, inner });
        }

        let mut credential_id = vec![0u8; 16];
        getrandom::fill(&mut credential_id)
            .map_err(|err| DeviceKeyError::Random(err.to_string()))?;

        let signing = loop {
            let mut scalar = [0u8; 32];
            getrandom::fill(&mut scalar).map_err(|err| DeviceKeyError::Random(err.to_string()))?;
            if let Ok(key) = SigningKey::from_slice(&scalar) {
                break key;
            }
        };

        let inner = StoredDeviceKey {
            credential_id,
            secret_scalar: signing.to_bytes().to_vec(),
            sign_count: 0,
        };
        let key = Self { path, inner };
        key.save()?;
        Ok(key)
    }

    /// Raw credential identifier advertised to the host during pairing and auth.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.inner.credential_id
    }

    /// Uncompressed 65-byte SEC1 P-256 public key (`0x04 || X || Y`).
    ///
    /// # Errors
    ///
    /// Returns [`DeviceKeyError::CorruptedKey`] if the stored scalar is invalid.
    pub fn public_key_sec1(&self) -> Result<Vec<u8>, DeviceKeyError> {
        let signing = SigningKey::from_slice(&self.inner.secret_scalar)
            .map_err(|_| DeviceKeyError::CorruptedKey)?;
        Ok(signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec())
    }

    /// Signs a WebTransport channel-bound `challenge` for `rp_id`, returning
    /// [`DeviceKeyError::NotPaired`] immediately if `allowed_credential_ids`
    /// does not include this device's credential ID.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceKeyError::NotPaired`] when this device is not yet
    /// authorized by the host, or storage/signing errors otherwise.
    pub fn sign_session_challenge(
        &mut self,
        rp_id: &str,
        challenge: &[u8; 32],
        allowed_credential_ids: &[Vec<u8>],
    ) -> Result<ClientAuthAssertion, DeviceKeyError> {
        if !allowed_credential_ids
            .iter()
            .any(|id| id.as_slice() == self.inner.credential_id.as_slice())
        {
            return Err(DeviceKeyError::NotPaired);
        }

        let signing = SigningKey::from_slice(&self.inner.secret_scalar)
            .map_err(|_| DeviceKeyError::CorruptedKey)?;

        let next_count = self.inner.sign_count.saturating_add(1);
        let rp_id_hash = Sha256::digest(rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_hash);
        // Flags: UP (0x01) | UV (0x04) = 0x05.
        auth_data.push(0x05);
        auth_data.extend_from_slice(&next_count.to_be_bytes());

        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": format!("https://{rp_id}"),
        })
        .to_string()
        .into_bytes();

        let client_data_hash = Sha256::digest(&client_data_json);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        let sig: DerSignature = signing.sign(&signed_msg);

        self.inner.sign_count = next_count;
        self.save()?;

        Ok(ClientAuthAssertion {
            algorithm: SignatureAlgorithm::Es256,
            credential_id: self.inner.credential_id.clone(),
            authenticator_data: auth_data,
            client_data_json,
            signature: sig.as_bytes().to_vec(),
            pq_signature: None,
        })
    }

    fn save(&self) -> Result<(), DeviceKeyError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| DeviceKeyError::Storage(err.to_string()))?;
        }
        let encoded = serde_json::to_vec_pretty(&self.inner)
            .map_err(|err| DeviceKeyError::Storage(err.to_string()))?;
        write_private_key_file(&self.path, &encoded)
            .map_err(|err| DeviceKeyError::Storage(err.to_string()))
    }
}

fn write_private_key_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

/// Submits this device's public key and the user-entered 6-digit code to the
/// target Mac host (`POST https://<host>:<port>/homeroom/pair`).
///
/// # Errors
///
/// Returns [`DeviceKeyError`] if the code is rejected, expired, or the host
/// cannot be reached.
pub async fn pair_with_host(
    host: &HostName,
    port: u16,
    code: &str,
    device_name: &str,
) -> Result<(), DeviceKeyError> {
    let key = LocalDeviceKey::load_or_create()?;
    let payload = PairRequestBody {
        code: code.trim().to_owned(),
        device_name: device_name.to_owned(),
        credential_id: key.credential_id().to_vec(),
        public_key_sec1: key.public_key_sec1()?,
    };
    let url = format!("https://{}:{port}{PAIRING_PATH}", host.as_str());
    post_pair_request(&url, &payload).await
}

fn parse_pair_response(
    status_code: u16,
    is_success: bool,
    text: &str,
) -> Result<(), DeviceKeyError> {
    match serde_json::from_str::<PairResponseBody>(text) {
        Ok(parsed) if is_success && parsed.paired => Ok(()),
        Ok(parsed) => {
            let message = parsed
                .error
                .filter(|msg| !msg.is_empty())
                .unwrap_or_else(|| {
                    if is_success {
                        "Host rejected pairing request.".to_owned()
                    } else {
                        format!("Pairing failed (HTTP {status_code}).")
                    }
                });
            Err(DeviceKeyError::PairingFailed(message))
        }
        Err(err) if is_success => Err(DeviceKeyError::PairingFailed(format!(
            "Invalid pairing response from host: {err}"
        ))),
        Err(_) => Err(DeviceKeyError::PairingFailed(format!(
            "Pairing failed (HTTP {status_code})."
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn post_pair_request(url: &str, payload: &PairRequestBody) -> Result<(), DeviceKeyError> {
    use futures_lite::future::or;
    use zenwave::{Client as _, Method};

    let transport = zenwave::Transport::builder()
        .proxy(zenwave::Proxy::none())
        .build()
        .map_err(|err| DeviceKeyError::PairingFailed(err.to_string()))?;
    let mut client = zenwave::client_with(transport);
    let send_fut = async {
        let req = client
            .method(Method::POST, url)
            .map_err(|err| DeviceKeyError::PairingFailed(err.to_string()))?
            .json_body(payload)
            .map_err(|err| DeviceKeyError::PairingFailed(err.to_string()))?;
        let resp = req
            .await
            .map_err(|err| DeviceKeyError::PairingFailed(format!("Could not reach host: {err}")))?;
        let status = resp.status();
        let text = resp.into_body().into_string().await.unwrap_or_default();
        parse_pair_response(status.as_u16(), status.is_success(), &text)
    };

    let timeout_fut = async {
        async_io::Timer::after(PAIRING_TIMEOUT).await;
        Err(DeviceKeyError::PairingFailed(
            "Pairing request timed out. Make sure Home Room is open on the host Mac.".to_owned(),
        ))
    };

    or(send_fut, timeout_fut).await
}

#[cfg(target_arch = "wasm32")]
async fn post_pair_request(url: &str, payload: &PairRequestBody) -> Result<(), DeviceKeyError> {
    use zenwave::{Client as _, Method};

    let mut client = zenwave::client();
    let req = client
        .method(Method::POST, url)
        .map_err(|err| DeviceKeyError::PairingFailed(err.to_string()))?
        .json_body(payload)
        .map_err(|err| DeviceKeyError::PairingFailed(err.to_string()))?;
    let resp = req
        .await
        .map_err(|err| DeviceKeyError::PairingFailed(format!("Could not reach host: {err}")))?;
    let status = resp.status();
    let text = resp.into_body().into_string().await.unwrap_or_default();
    parse_pair_response(status.as_u16(), status.is_success(), &text)
}

#[cfg(test)]
mod tests {
    use homeroom::auth::{
        ChallengeBinding, PasskeyAssertionInput, StoredCredential, compute_auth_challenge,
        verify_passkey_assertion,
    };

    use super::*;

    #[test]
    fn device_key_signs_and_verifies_with_core_auth_and_rejects_unpaired() {
        let dir = std::env::temp_dir().join(format!("homeroom-devkey-test-{}", std::process::id()));
        let path = dir.join("device-key.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut key = LocalDeviceKey::load_or_create_at(path.clone()).expect("create key");
        let challenge =
            compute_auth_challenge(&ChallengeBinding::CertBound([0x11; 32]), &[0x22; 32]);

        // Unpaired host (empty or mismatched allowed list) yields NotPaired.
        assert!(matches!(
            key.sign_session_challenge("homeroom.lightzen.dev", &challenge, &[]),
            Err(DeviceKeyError::NotPaired)
        ));

        let stored = StoredCredential {
            credential_id: key.credential_id().to_vec(),
            algorithm: SignatureAlgorithm::Es256,
            public_key_sec1: key.public_key_sec1().unwrap(),
            sign_count: 0,
        };
        let assertion = key
            .sign_session_challenge(
                "homeroom.lightzen.dev",
                &challenge,
                std::slice::from_ref(&stored.credential_id),
            )
            .expect("paired sign must succeed");

        let new_count = verify_passkey_assertion(
            &stored,
            "homeroom.lightzen.dev",
            Some("https://homeroom.lightzen.dev"),
            &challenge,
            &PasskeyAssertionInput {
                algorithm: assertion.algorithm,
                authenticator_data: &assertion.authenticator_data,
                client_data_json: &assertion.client_data_json,
                signature_der: &assertion.signature,
            },
        )
        .expect("host must verify device key assertion");
        assert_eq!(new_count, 1);

        // Reloading from disk preserves credential_id and incremented sign_count.
        let reloaded = LocalDeviceKey::load_or_create_at(path).expect("reload key");
        assert_eq!(reloaded.credential_id(), key.credential_id());
        assert_eq!(reloaded.inner.sign_count, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_pair_response_requires_paired_true_on_success() {
        assert!(parse_pair_response(200, true, r#"{"paired":true}"#).is_ok());

        let err = parse_pair_response(200, true, r#"{"paired":false,"error":"Wrong code"}"#)
            .expect_err("paired=false must fail even on 200");
        assert_eq!(err.to_string(), "Wrong code");

        let err = parse_pair_response(200, true, r#"{"paired":false}"#)
            .expect_err("paired=false without error must use fallback");
        assert_eq!(err.to_string(), "Host rejected pairing request.");

        let err =
            parse_pair_response(200, true, "not-json").expect_err("invalid JSON on 200 must fail");
        assert!(
            err.to_string()
                .starts_with("Invalid pairing response from host:")
        );

        let err = parse_pair_response(403, false, r#"{"paired":false,"error":"Expired"}"#)
            .expect_err("non-success status must fail");
        assert_eq!(err.to_string(), "Expired");

        let err = parse_pair_response(500, false, "")
            .expect_err("non-success status without body must include HTTP status");
        assert_eq!(err.to_string(), "Pairing failed (HTTP 500).");
    }
}
