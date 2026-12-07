//! Passkey (WebAuthn) credential extraction, challenge channel binding, and
//! assertion verification for Home Room.
//!
//! Supports both native WebTransport clients (binding the challenge to RFC 5705
//! QUIC TLS exporter material + host nonce) and browser WebTransport clients
//! (binding to the host's leaf TLS certificate digest + host nonce alongside
//! WebAuthn Origin verification).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::protocol::SignatureAlgorithm;

/// Domain separation prefix for Home Room authentication challenges.
const CHALLENGE_DOMAIN: &[u8] = b"homeroom-auth-v1";

/// Minimum byte length of WebAuthn `authenticatorData` (32B rpIdHash + 1B flags + 4B signCount).
const MIN_AUTH_DATA_LEN: usize = 37;

/// Authenticator data flag: User Present (UP).
const FLAG_UP: u8 = 0x01;
/// Authenticator data flag: User Verified (UV, e.g. Face ID / Touch ID).
const FLAG_UV: u8 = 0x04;
/// Authenticator data flag: Attested Credential Data Included (AT).
const FLAG_AT: u8 = 0x40;

/// Errors returned while parsing passkey registrations or verifying assertions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// CBOR decoding of `attestationObject` or COSE public key failed.
    #[error("malformed CBOR payload: {0}")]
    MalformedCbor(String),
    /// `authenticatorData` is truncated or missing required fields.
    #[error("malformed authenticatorData: {0}")]
    MalformedAuthData(&'static str),
    /// `clientDataJSON` could not be parsed or failed field validation.
    #[error("invalid clientDataJSON: {0}")]
    InvalidClientData(String),
    /// The relying party ID hash did not match the expected RP ID.
    #[error("relying party ID hash mismatch")]
    RpIdMismatch,
    /// User presence or user verification flag was not set.
    #[error("passkey assertion missing required user verification flag")]
    UserVerificationRequired,
    /// The credential's public key is not a supported algorithm/curve.
    #[error("unsupported COSE public key: {0}")]
    UnsupportedKey(&'static str),
    /// Signature decoding or cryptographic verification failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// Sign count went backwards on a counter-supporting authenticator (possible clone).
    #[error("sign counter regression (stored {stored}, received {received})")]
    SignCountRegression {
        /// Previously recorded counter.
        stored: u32,
        /// Counter reported in this assertion.
        received: u32,
    },
    /// Signature algorithm is not yet supported for verification.
    #[error("unsupported signature algorithm: {0:?}")]
    UnsupportedAlgorithm(SignatureAlgorithm),
}

/// Transport channel-binding input mixed into the per-connection Passkey challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeBinding {
    /// Native client: 32-byte RFC 5705 QUIC TLS exporter material.
    TlsExporter([u8; 32]),
    /// Browser WebTransport client: 32-byte SHA-256 of the host's leaf TLS certificate.
    CertBound([u8; 32]),
}

/// Computes the 32-byte WebAuthn challenge bound to this WebTransport session.
#[must_use]
pub fn compute_auth_challenge(binding: &ChallengeBinding, host_nonce: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHALLENGE_DOMAIN);
    match binding {
        ChallengeBinding::TlsExporter(material) => {
            hasher.update([0x01]);
            hasher.update(material);
        }
        ChallengeBinding::CertBound(cert_sha256) => {
            hasher.update([0x02]);
            hasher.update(cert_sha256);
        }
    }
    hasher.update(host_nonce);
    hasher.finalize().into()
}

/// Persisted Passkey credential registered on the Mac host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    /// Raw WebAuthn credential identifier.
    pub credential_id: Vec<u8>,
    /// Signature algorithm of this credential.
    pub algorithm: SignatureAlgorithm,
    /// Uncompressed 65-byte SEC1 P-256 public key (`0x04 || X || Y`) for ES256.
    pub public_key_sec1: Vec<u8>,
    /// Last accepted WebAuthn signature counter (`0` when authenticator uses constant 0).
    pub sign_count: u32,
}

/// Assertion inputs received from a connecting client.
#[derive(Debug, Clone, Copy)]
pub struct PasskeyAssertionInput<'a> {
    /// Signature algorithm claimed by the client.
    pub algorithm: SignatureAlgorithm,
    /// Raw `authenticatorData` bytes.
    pub authenticator_data: &'a [u8],
    /// Raw `clientDataJSON` bytes.
    pub client_data_json: &'a [u8],
    /// Raw ASN.1 DER ECDSA signature bytes.
    pub signature_der: &'a [u8],
}

/// Extracts a [`StoredCredential`] from an Apple `ASAuthorization` registration
/// `attestationObject` (CBOR map containing `authData` with attested COSE public key).
///
/// # Errors
///
/// Returns [`AuthError`] if CBOR parsing fails, `rpIdHash` mismatches, the `AT`
/// flag is absent, or the COSE key is not a valid ES256 P-256 key.
pub fn extract_passkey_credential(
    attestation_object: &[u8],
    expected_rp_id: &str,
) -> Result<StoredCredential, AuthError> {
    let root: Value = ciborium::from_reader(attestation_object)
        .map_err(|err| AuthError::MalformedCbor(err.to_string()))?;
    let auth_data = cbor_map_get_bytes(&root, "authData")
        .ok_or_else(|| AuthError::MalformedCbor("missing authData bytes".into()))?;

    if auth_data.len() < MIN_AUTH_DATA_LEN {
        return Err(AuthError::MalformedAuthData("shorter than 37 bytes"));
    }
    verify_rp_id_hash(&auth_data[..32], expected_rp_id)?;
    let flags = auth_data[32];
    if (flags & FLAG_AT) == 0 {
        return Err(AuthError::MalformedAuthData(
            "AT (attested credential data) flag not set",
        ));
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Attested credential data: 16-byte AAGUID + 2-byte big-endian credIdLen + credId + COSE key.
    let rest = &auth_data[MIN_AUTH_DATA_LEN..];
    if rest.len() < 18 {
        return Err(AuthError::MalformedAuthData(
            "truncated attested credential header",
        ));
    }
    let cred_id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
    if rest.len() < 18 + cred_id_len {
        return Err(AuthError::MalformedAuthData("truncated credential ID"));
    }
    let credential_id = rest[18..18 + cred_id_len].to_vec();
    let cose_bytes = &rest[18 + cred_id_len..];
    let public_key_sec1 = parse_cose_es256_key(cose_bytes)?;

    Ok(StoredCredential {
        credential_id,
        algorithm: SignatureAlgorithm::Es256,
        public_key_sec1,
        sign_count,
    })
}

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

/// Verifies a WebAuthn Passkey assertion against `stored`, the expected RP ID,
/// optional expected Origin (enforced for browser WebTransport clients), and the
/// channel-bound 32-byte `expected_challenge`.
///
/// Returns the updated `sign_count` to persist on success.
///
/// # Errors
///
/// Returns [`AuthError`] on any mismatch or invalid signature.
pub fn verify_passkey_assertion(
    stored: &StoredCredential,
    expected_rp_id: &str,
    expected_origin: Option<&str>,
    expected_challenge: &[u8; 32],
    assertion: &PasskeyAssertionInput<'_>,
) -> Result<u32, AuthError> {
    if assertion.algorithm != SignatureAlgorithm::Es256
        || stored.algorithm != SignatureAlgorithm::Es256
    {
        return Err(AuthError::UnsupportedAlgorithm(assertion.algorithm));
    }
    if assertion.authenticator_data.len() < MIN_AUTH_DATA_LEN {
        return Err(AuthError::MalformedAuthData("shorter than 37 bytes"));
    }

    verify_rp_id_hash(&assertion.authenticator_data[..32], expected_rp_id)?;

    let flags = assertion.authenticator_data[32];
    if (flags & FLAG_UP) == 0 || (flags & FLAG_UV) == 0 {
        return Err(AuthError::UserVerificationRequired);
    }

    let new_sign_count = u32::from_be_bytes([
        assertion.authenticator_data[33],
        assertion.authenticator_data[34],
        assertion.authenticator_data[35],
        assertion.authenticator_data[36],
    ]);
    if (stored.sign_count > 0 || new_sign_count > 0) && new_sign_count <= stored.sign_count {
        return Err(AuthError::SignCountRegression {
            stored: stored.sign_count,
            received: new_sign_count,
        });
    }

    let client_data: ClientDataJson = serde_json::from_slice(assertion.client_data_json)
        .map_err(|err| AuthError::InvalidClientData(err.to_string()))?;
    if client_data.kind != "webauthn.get" {
        return Err(AuthError::InvalidClientData(format!(
            "unexpected type `{}`",
            client_data.kind
        )));
    }
    let expected_b64 = URL_SAFE_NO_PAD.encode(expected_challenge);
    if client_data.challenge != expected_b64 {
        return Err(AuthError::InvalidClientData(
            "challenge mismatch (possible relay)".into(),
        ));
    }
    if let Some(expected_origin) = expected_origin
        && client_data.origin != expected_origin
    {
        return Err(AuthError::InvalidClientData(format!(
            "origin `{}` did not match expected `{expected_origin}`",
            client_data.origin
        )));
    }

    let client_data_hash = Sha256::digest(assertion.client_data_json);
    let mut signed_msg =
        Vec::with_capacity(assertion.authenticator_data.len() + client_data_hash.len());
    signed_msg.extend_from_slice(assertion.authenticator_data);
    signed_msg.extend_from_slice(&client_data_hash);

    let verifying_key = VerifyingKey::from_sec1_bytes(&stored.public_key_sec1)
        .map_err(|_| AuthError::UnsupportedKey("invalid SEC1 P-256 key"))?;
    let signature =
        Signature::from_der(assertion.signature_der).map_err(|_| AuthError::InvalidSignature)?;
    verifying_key
        .verify(&signed_msg, &signature)
        .map_err(|_| AuthError::InvalidSignature)?;

    Ok(new_sign_count)
}

fn verify_rp_id_hash(actual: &[u8], expected_rp_id: &str) -> Result<(), AuthError> {
    let expected = Sha256::digest(expected_rp_id.as_bytes());
    if actual != expected.as_slice() {
        return Err(AuthError::RpIdMismatch);
    }
    Ok(())
}

fn parse_cose_es256_key(cose_bytes: &[u8]) -> Result<Vec<u8>, AuthError> {
    let mut cursor = std::io::Cursor::new(cose_bytes);
    let value: Value = ciborium::from_reader(&mut cursor)
        .map_err(|err| AuthError::MalformedCbor(err.to_string()))?;
    let Value::Map(entries) = value else {
        return Err(AuthError::MalformedCbor(
            "COSE key is not a CBOR map".into(),
        ));
    };

    let mut kty: Option<i128> = None;
    let mut alg: Option<i128> = None;
    let mut crv: Option<i128> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;

    for (k, v) in entries {
        let Some(key_int) = cbor_int(&k) else {
            continue;
        };
        match key_int {
            1 => kty = cbor_int(&v),
            3 => alg = cbor_int(&v),
            -1 => crv = cbor_int(&v),
            -2 => {
                if let Value::Bytes(b) = v {
                    x = Some(b);
                }
            }
            -3 => {
                if let Value::Bytes(b) = v {
                    y = Some(b);
                }
            }
            _ => {}
        }
    }

    // COSE EC2 (kty=2), ES256 (alg=-7), P-256 (crv=1).
    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err(AuthError::UnsupportedKey("expected COSE EC2 ES256 P-256"));
    }
    let (Some(x), Some(y)) = (x, y) else {
        return Err(AuthError::UnsupportedKey("missing P-256 x/y coordinates"));
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(AuthError::UnsupportedKey(
            "P-256 x/y coordinates must be 32 bytes each",
        ));
    }

    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    // Validate point lies on P-256 at extraction time.
    let _ = VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| AuthError::UnsupportedKey("point is not on P-256 curve"))?;
    Ok(sec1)
}

fn cbor_map_get_bytes<'a>(value: &'a Value, key: &str) -> Option<&'a [u8]> {
    let Value::Map(entries) = value else {
        return None;
    };
    entries.iter().find_map(|(k, v)| match (k, v) {
        (Value::Text(name), Value::Bytes(bytes)) if name == key => Some(bytes.as_slice()),
        _ => None,
    })
}

fn cbor_int(value: &Value) -> Option<i128> {
    match value {
        Value::Integer(int) => Some(i128::from(*int)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;

    use super::*;

    fn test_signing_key() -> SigningKey {
        // Deterministic test-only scalar (never used in production).
        let bytes: [u8; 32] = [0x42; 32];
        SigningKey::from_bytes(&bytes.into()).unwrap()
    }

    fn build_attestation_object(rp_id: &str, cred_id: &[u8], signing_key: &SigningKey) -> Vec<u8> {
        let vk = signing_key.verifying_key();
        let sec1 = vk.to_sec1_point(false);
        let x = sec1.x().unwrap().as_slice().to_vec();
        let y = sec1.y().unwrap().as_slice().to_vec();

        let cose_key = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer((-7).into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (Value::Integer((-2).into()), Value::Bytes(x)),
            (Value::Integer((-3).into()), Value::Bytes(y)),
        ]);
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose_key, &mut cose_bytes).unwrap();

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(FLAG_UP | FLAG_UV | FLAG_AT);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(u16::try_from(cred_id.len()).unwrap()).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose_bytes);

        let attestation = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&attestation, &mut out).unwrap();
        out
    }

    #[test]
    fn registration_extraction_and_assertion_verification_round_trip() {
        let rp_id = "homeroom.lightzen.dev";
        let origin = "https://homeroom.lightzen.dev";
        let cred_id = b"test-cred-01";
        let sk = test_signing_key();

        let att = build_attestation_object(rp_id, cred_id, &sk);
        let stored = extract_passkey_credential(&att, rp_id).unwrap();
        assert_eq!(stored.credential_id, cred_id);
        assert_eq!(stored.public_key_sec1.len(), 65);

        let binding = ChallengeBinding::TlsExporter([0xaa; 32]);
        let nonce = [0xbb; 32];
        let challenge = compute_auth_challenge(&binding, &nonce);

        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}"}}"#,
            URL_SAFE_NO_PAD.encode(challenge)
        );

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(FLAG_UP | FLAG_UV);
        auth_data.extend_from_slice(&1u32.to_be_bytes());

        let mut signed_msg = auth_data.clone();
        signed_msg.extend_from_slice(&Sha256::digest(client_data_json.as_bytes()));
        let sig: Signature = sk.sign(&signed_msg);
        let sig_der = sig.to_der();

        let input = PasskeyAssertionInput {
            algorithm: SignatureAlgorithm::Es256,
            authenticator_data: &auth_data,
            client_data_json: client_data_json.as_bytes(),
            signature_der: sig_der.as_bytes(),
        };

        let new_count =
            verify_passkey_assertion(&stored, rp_id, Some(origin), &challenge, &input).unwrap();
        assert_eq!(new_count, 1);

        // Relayed assertion signed for a different TLS exporter binding must be rejected!
        let attacker_binding = ChallengeBinding::TlsExporter([0xcc; 32]);
        let attacker_challenge = compute_auth_challenge(&attacker_binding, &nonce);
        assert!(matches!(
            verify_passkey_assertion(&stored, rp_id, Some(origin), &attacker_challenge, &input),
            Err(AuthError::InvalidClientData(_))
        ));

        // Origin mismatch must be rejected for browser WebTransport clients!
        assert!(matches!(
            verify_passkey_assertion(
                &stored,
                rp_id,
                Some("https://evil.example"),
                &challenge,
                &input
            ),
            Err(AuthError::InvalidClientData(_))
        ));
    }
}
