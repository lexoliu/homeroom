//! One-time 6-digit device pairing manager for the macOS Home Room host.
//!
//! Pairing is off by default. When the user clicks **Pair Device** on the host
//! Mac, [`PairingManager::generate_code`] mints a single-use 6-digit numeric
//! code valid for 2 minutes with a strict 5-attempt lockout. A connecting
//! client submits its P-256 device public key alongside the code to
//! `POST /homeroom/pair` over the Tailscale Let's Encrypt HTTPS listener.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::credentials::HostCredentialStore;

/// HTTPS route path exposed by the host for redeeming one-time pairing codes.
pub const PAIRING_PATH: &str = "/homeroom/pair";

/// Validity window for a generated 6-digit pairing code.
pub const PAIRING_CODE_TTL: Duration = Duration::from_secs(120);

/// Maximum failed verification attempts before the active code is invalidated.
const MAX_PAIRING_ATTEMPTS: u8 = 5;

/// JSON request payload sent by a client to `POST /homeroom/pair`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairDeviceRequest {
    /// 6-digit pairing code (spaces or hyphens are ignored on verification).
    pub code: String,
    /// Human-readable client device label (for logging).
    pub device_name: String,
    /// Client's persistent credential ID (1..=128 bytes).
    pub credential_id: Vec<u8>,
    /// Client's 65-byte uncompressed SEC1 P-256 public key.
    pub public_key_sec1: Vec<u8>,
}

/// JSON response payload returned by `POST /homeroom/pair`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairDeviceResponse {
    /// Whether pairing succeeded and the client key was stored.
    pub paired: bool,
    /// Optional human-readable error message when `paired == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Public view of an active pairing code shown in the macOS host UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePairingCode {
    /// Raw 6 ASCII digits (`"482917"`).
    pub digits: String,
    /// Display-formatted code (`"482 917"`).
    pub formatted: String,
    /// Seconds remaining until expiry when snapshotted.
    pub seconds_remaining: u64,
}

/// Rejection reasons returned by [`PairingManager::redeem`].
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairingError {
    /// No active pairing session is open on this Mac.
    #[error("No active pairing code on this Mac. Click Pair Device on the host Mac first.")]
    NotActive,
    /// The code expired before it was submitted.
    #[error("Pairing code expired. Generate a new code on the host Mac.")]
    Expired,
    /// Too many wrong attempts invalidated the code.
    #[error("Too many incorrect attempts. Generate a new code on the host Mac.")]
    LockedOut,
    /// The submitted 6-digit code did not match.
    #[error("Incorrect pairing code. Check the 6-digit code on the host Mac and try again.")]
    InvalidCode,
    /// The client submitted an invalid P-256 public key or credential ID.
    #[error("Invalid device key: {0}")]
    InvalidKey(String),
    /// Persisting the paired device key to disk failed.
    #[error("Could not save paired device key: {0}")]
    StoreFailed(String),
}

#[derive(Debug)]
struct ActivePairing {
    digits: [u8; 6],
    expires_at: Instant,
    failed_attempts: u8,
}

/// Thread-safe one-time pairing code coordinator shared between the host UI
/// and Skyzen's `POST /homeroom/pair` handler.
#[derive(Debug, Clone)]
pub struct PairingManager {
    active: Arc<Mutex<Option<ActivePairing>>>,
    credentials_path: Option<PathBuf>,
}

impl Default for PairingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingManager {
    /// Creates a pairing manager persisting redeemed keys to
    /// [`HostCredentialStore::default_path`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: Arc::new(Mutex::new(None)),
            credentials_path: None,
        }
    }

    /// Creates a pairing manager persisting redeemed keys to an explicit file
    /// path (used by integration tests).
    #[must_use]
    pub fn with_credentials_path(path: PathBuf) -> Self {
        Self {
            active: Arc::new(Mutex::new(None)),
            credentials_path: Some(path),
        }
    }

    /// Generates a fresh single-use 6-digit pairing code valid for 2 minutes,
    /// replacing any previous active code.
    ///
    /// # Panics
    ///
    /// Panics if the OS CSPRNG (`getrandom`) fails or the internal mutex is poisoned.
    #[must_use]
    pub fn generate_code(&self) -> ActivePairingCode {
        let mut raw = [0u8; 4];
        getrandom::fill(&mut raw).expect("OS CSPRNG unavailable for pairing code");
        let value = u32::from_le_bytes(raw) % 1_000_000;
        let digits_str = format!("{value:06}");
        let mut digits = [0u8; 6];
        digits.copy_from_slice(digits_str.as_bytes());
        let formatted = format!("{} {}", &digits_str[..3], &digits_str[3..]);

        let mut guard = self.active.lock().expect("pairing mutex poisoned");
        *guard = Some(ActivePairing {
            digits,
            expires_at: Instant::now() + PAIRING_CODE_TTL,
            failed_attempts: 0,
        });
        drop(guard);

        ActivePairingCode {
            digits: digits_str,
            formatted,
            seconds_remaining: PAIRING_CODE_TTL.as_secs(),
        }
    }

    /// Cancels any active pairing code immediately.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.active.lock() {
            *guard = None;
        }
    }

    /// Returns the currently active pairing code if one exists and has not expired.
    #[must_use]
    pub fn current_code(&self) -> Option<ActivePairingCode> {
        let mut guard = self.active.lock().ok()?;
        let now = Instant::now();
        let active = guard.as_ref()?;
        if now >= active.expires_at {
            *guard = None;
            return None;
        }
        let digits_str = std::str::from_utf8(&active.digits).ok()?.to_owned();
        let formatted = format!("{} {}", &digits_str[..3], &digits_str[3..]);
        let seconds_remaining = active.expires_at.saturating_duration_since(now).as_secs();
        Some(ActivePairingCode {
            digits: digits_str,
            formatted,
            seconds_remaining,
        })
    }

    /// Verifies `request` against the active pairing code, consumes the code
    /// on match, and saves the client's P-256 public key into [`HostCredentialStore`].
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] when no code is active, the code is expired or
    /// mismatched, attempt limits are exceeded, or the key cannot be stored.
    pub fn redeem(&self, request: PairDeviceRequest) -> Result<(), PairingError> {
        let submitted_digits: Vec<u8> = request.code.bytes().filter(u8::is_ascii_digit).collect();

        let mut guard = self.active.lock().expect("pairing mutex poisoned");
        let now = Instant::now();
        let Some(active) = guard.as_mut() else {
            return Err(PairingError::NotActive);
        };
        if now >= active.expires_at {
            *guard = None;
            return Err(PairingError::Expired);
        }

        let matched =
            submitted_digits.len() == 6 && constant_time_eq_6(&active.digits, &submitted_digits);
        if !matched {
            active.failed_attempts = active.failed_attempts.saturating_add(1);
            if active.failed_attempts >= MAX_PAIRING_ATTEMPTS {
                *guard = None;
                return Err(PairingError::LockedOut);
            }
            return Err(PairingError::InvalidCode);
        }

        // Validate and persist the client key before consuming the code so a
        // malformed request does not silently break an active ceremony, while
        // still consuming on any valid redemption.
        let store_path = match &self.credentials_path {
            Some(path) => path.clone(),
            None => HostCredentialStore::default_path()
                .map_err(|err| PairingError::StoreFailed(err.to_string()))?,
        };
        let mut store = HostCredentialStore::load(&store_path)
            .map_err(|err| PairingError::StoreFailed(err.to_string()))?;
        store
            .register_device_key(request.credential_id, request.public_key_sec1)
            .map_err(|err| PairingError::InvalidKey(err.to_string()))?;
        store
            .save(&store_path)
            .map_err(|err| PairingError::StoreFailed(err.to_string()))?;

        // Single-use: consume the pairing code immediately.
        *guard = None;
        tracing::info!(device = %request.device_name, "paired new Home Room client device");
        Ok(())
    }
}

fn constant_time_eq_6(a: &[u8; 6], b: &[u8]) -> bool {
    if b.len() != 6 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..6 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;

    use super::*;

    fn sample_request(code: &str) -> PairDeviceRequest {
        let mut secret = [0u8; 32];
        secret[0] = 0x42;
        secret[31] = 0x19;
        let signing = SigningKey::from_slice(&secret).unwrap();
        let pub_sec1 = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        PairDeviceRequest {
            code: code.to_owned(),
            device_name: "Test MacBook".to_owned(),
            credential_id: b"test-device-cred-01".to_vec(),
            public_key_sec1: pub_sec1,
        }
    }

    #[test]
    fn redeems_valid_code_once_and_persists_device_key() {
        let dir = std::env::temp_dir().join(format!("homeroom-pair-test-{}", std::process::id()));
        let path = dir.join("passkeys.json");
        let _ = std::fs::remove_dir_all(&dir);

        let manager = PairingManager::with_credentials_path(path.clone());
        assert_eq!(
            manager.redeem(sample_request("123456")),
            Err(PairingError::NotActive)
        );

        let code = manager.generate_code();
        assert_eq!(code.digits.len(), 6);
        assert!(manager.current_code().is_some());

        // Accepts formatted spacing ("123 456").
        manager
            .redeem(sample_request(&code.formatted))
            .expect("valid code must succeed");
        assert!(manager.current_code().is_none());

        // Single-use: replaying the same code fails.
        assert_eq!(
            manager.redeem(sample_request(&code.digits)),
            Err(PairingError::NotActive)
        );

        // Credential persisted on disk.
        let store = HostCredentialStore::load(&path).unwrap();
        assert_eq!(store.credentials.len(), 1);
        assert_eq!(store.credentials[0].credential_id, b"test-device-cred-01");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locks_out_after_five_wrong_attempts() {
        let dir = std::env::temp_dir().join(format!("homeroom-pair-lock-{}", std::process::id()));
        let path = dir.join("passkeys.json");
        let manager = PairingManager::with_credentials_path(path);
        let code = manager.generate_code();
        let wrong = if code.digits == "000000" {
            "111111"
        } else {
            "000000"
        };

        for _ in 0..4 {
            assert_eq!(
                manager.redeem(sample_request(wrong)),
                Err(PairingError::InvalidCode)
            );
        }
        assert_eq!(
            manager.redeem(sample_request(wrong)),
            Err(PairingError::LockedOut)
        );
        assert!(manager.current_code().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
