//! Optional Ed25519 authenticity for finalized reports.
//!
//! Integrity and authenticity are deliberately separate:
//! - `report.integrity` is a SHA-256 seal: it detects accidental or naive
//!   modification, but anyone can recompute it.
//! - `report.sig.json` is a detached Ed25519 signature over the canonical JSON
//!   representation of the report, produced with a private key that never
//!   enters the case directory. Verifying it requires the matching public key
//!   to be explicitly trusted.
//!
//! Signing the canonical representation (not the on-disk formatting) means a
//! signature survives pretty-printing but not any change to report content.

use ed25519_dalek::{Signature, Signer, Verifier};
use layertrace_core::{from_hex, sha256_hex, to_hex};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separator so a signature cannot be replayed as another kind.
pub const SIGNING_DOMAIN: &[u8] = b"layertrace.report.signature.v1\0";
/// Schema of the detached signature file.
pub const SIGNATURE_SCHEMA_VERSION: &str = "layertrace.signature.v1";

pub use ed25519_dalek::SigningKey;
pub use ed25519_dalek::VerifyingKey;

/// Detached signature record stored next to a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureRecord {
    pub schema_version: String,
    pub algorithm: String,
    /// SHA-256 of the public key bytes (hex).
    pub key_id: String,
    /// Raw public key (64 hex characters).
    pub public_key: String,
    /// Ed25519 signature over the domain-separated canonical report (128 hex).
    pub signature: String,
    /// SHA-256 of the canonical report representation (hex).
    pub report_sha256: String,
    pub signed_at: String,
    pub tool_version: String,
}

/// Errors raised while parsing keys or building signatures.
#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("invalid hex: {0}")]
    Hex(String),

    #[error("expected a 32-byte key, got {0} bytes")]
    BadKeyLength(usize),

    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("invalid signature encoding: {0}")]
    BadSignature(String),

    #[error("trust store error: {0}")]
    TrustStore(String),

    #[error("key '{0}' is not present in the trust store")]
    UnknownKey(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Deterministic canonical bytes of a report: the same serialization used by
/// the integrity seal (ordered structs, `BTreeMap`, no map iteration order).
pub fn canonical_report_bytes<T: Serialize>(report: &T) -> Result<Vec<u8>, SignatureError> {
    Ok(serde_json::to_vec(report)?)
}

/// Domain-separated message actually signed.
pub fn signing_message(canonical: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + canonical.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(canonical);
    message
}

/// Key identifier: SHA-256 of the raw public key.
pub fn key_id(key: &VerifyingKey) -> String {
    sha256_hex(key.as_bytes())
}

/// Lowercase hex of the raw public key.
pub fn public_key_hex(key: &VerifyingKey) -> String {
    to_hex(key.as_bytes())
}

/// Build a signing key from a 32-byte seed.
pub fn signing_key_from_seed(seed: [u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&seed)
}

/// The public key corresponding to a signing key.
pub fn verifying_key_of(key: &SigningKey) -> VerifyingKey {
    key.verifying_key()
}

/// Read the first non-empty, non-comment line of a key file.
fn first_data_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Parse a private signing key from hex (32-byte seed).
pub fn parse_signing_key(text: &str) -> Result<SigningKey, SignatureError> {
    let line = first_data_line(text).ok_or(SignatureError::BadKeyLength(0))?;
    let bytes = from_hex(line).map_err(|error| SignatureError::Hex(error.to_string()))?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::BadKeyLength(line.len() / 2))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a public verifying key from hex (32 bytes).
pub fn parse_verifying_key(text: &str) -> Result<VerifyingKey, SignatureError> {
    let line = first_data_line(text).ok_or(SignatureError::BadKeyLength(0))?;
    let bytes = from_hex(line).map_err(|error| SignatureError::Hex(error.to_string()))?;
    let raw: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SignatureError::BadKeyLength(line.len() / 2))?;
    VerifyingKey::from_bytes(&raw)
        .map_err(|error| SignatureError::InvalidPublicKey(error.to_string()))
}

/// Parse a trust store: one hex public key per line, `#` comments allowed.
pub fn parse_trust_store(text: &str) -> Result<Vec<VerifyingKey>, SignatureError> {
    let mut keys = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = from_hex(line).map_err(|error| SignatureError::Hex(error.to_string()))?;
        let raw: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| SignatureError::BadKeyLength(line.len() / 2))?;
        let key = VerifyingKey::from_bytes(&raw)
            .map_err(|error| SignatureError::InvalidPublicKey(error.to_string()))?;
        if !keys.iter().any(|existing: &VerifyingKey| existing == &key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Sign a report's canonical representation.
pub fn sign_report<T: Serialize>(
    report: &T,
    key: &SigningKey,
    signed_at: &str,
    tool_version: &str,
) -> Result<SignatureRecord, SignatureError> {
    let canonical = canonical_report_bytes(report)?;
    let message = signing_message(&canonical);
    let signature = key.sign(&message);
    let public = key.verifying_key();
    Ok(SignatureRecord {
        schema_version: SIGNATURE_SCHEMA_VERSION.into(),
        algorithm: "ed25519".into(),
        key_id: key_id(&public),
        public_key: public_key_hex(&public),
        signature: to_hex(&signature.to_bytes()),
        report_sha256: sha256_hex(&canonical),
        signed_at: signed_at.to_string(),
        tool_version: tool_version.to_string(),
    })
}

/// Cryptographic verification of a detached signature, without any trust
/// decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureVerification {
    Valid { key_id: String },
    InvalidSignature,
    KeyIdMismatch { recorded: String, actual: String },
    Malformed(String),
}

/// Check the signature against the report content.
pub fn verify_report_signature<T: Serialize>(
    report: &T,
    record: &SignatureRecord,
) -> SignatureVerification {
    if record.schema_version != SIGNATURE_SCHEMA_VERSION {
        return SignatureVerification::Malformed(format!(
            "unsupported signature schema '{}'",
            record.schema_version
        ));
    }
    if record.algorithm != "ed25519" {
        return SignatureVerification::Malformed(format!(
            "unsupported signature algorithm '{}'",
            record.algorithm
        ));
    }
    let public_key = match parse_verifying_key(&record.public_key) {
        Ok(key) => key,
        Err(error) => return SignatureVerification::Malformed(error.to_string()),
    };
    let actual_id = key_id(&public_key);
    if actual_id != record.key_id {
        return SignatureVerification::KeyIdMismatch {
            recorded: record.key_id.clone(),
            actual: actual_id,
        };
    }
    let canonical = match canonical_report_bytes(report) {
        Ok(bytes) => bytes,
        Err(error) => return SignatureVerification::Malformed(error.to_string()),
    };
    let signature_bytes = match from_hex(&record.signature) {
        Ok(bytes) => bytes,
        Err(error) => return SignatureVerification::Malformed(format!("signature: {error}")),
    };
    let signature_array: [u8; 64] = match signature_bytes.as_slice().try_into() {
        Ok(array) => array,
        Err(_) => {
            return SignatureVerification::Malformed(format!(
                "signature must be 64 bytes, got {}",
                signature_bytes.len()
            ));
        }
    };
    let signature = Signature::from_bytes(&signature_array);
    match public_key.verify(&signing_message(&canonical), &signature) {
        Ok(()) => SignatureVerification::Valid { key_id: actual_id },
        Err(_) => SignatureVerification::InvalidSignature,
    }
}

/// Authenticity decision: cryptographic validity *and* an explicit trust
/// anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authenticity {
    Trusted { key_id: String },
    UntrustedKey { key_id: String },
    InvalidSignature,
    KeyIdMismatch { recorded: String, actual: String },
    Malformed(String),
}

/// Verify a signature and decide whether its key is trusted.
pub fn verify_authenticity<T: Serialize>(
    report: &T,
    record: &SignatureRecord,
    trusted_keys: &[VerifyingKey],
) -> Authenticity {
    match verify_report_signature(report, record) {
        SignatureVerification::Valid { key_id } => {
            if trusted_keys.iter().any(|key| self::key_id(key) == key_id) {
                Authenticity::Trusted { key_id }
            } else {
                Authenticity::UntrustedKey { key_id }
            }
        }
        SignatureVerification::InvalidSignature => Authenticity::InvalidSignature,
        SignatureVerification::KeyIdMismatch { recorded, actual } => {
            Authenticity::KeyIdMismatch { recorded, actual }
        }
        SignatureVerification::Malformed(message) => Authenticity::Malformed(message),
    }
}

/// Schema of the on-disk trust store.
pub const TRUST_STORE_SCHEMA_VERSION: &str = "layertrace.trust.v1";

/// One entry of the local trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    /// SHA-256 of the public key (hex).
    pub key_id: String,
    /// Raw public key (hex).
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub imported_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Local, independently established trust anchors.
///
/// A public key embedded in a report is never trusted automatically: it must
/// appear here (or be supplied explicitly on the command line) and must not be
/// revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    pub schema_version: String,
    pub keys: Vec<TrustedKey>,
}

/// State of a key in the trust store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    Trusted,
    Revoked,
    Unknown,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self::empty()
    }
}

impl TrustStore {
    pub fn empty() -> Self {
        Self {
            schema_version: TRUST_STORE_SCHEMA_VERSION.into(),
            keys: Vec::new(),
        }
    }

    /// In-memory store containing exactly `keys` (used by `--trusted-key`).
    pub fn from_keys(keys: &[VerifyingKey], imported_at: &str) -> Self {
        let mut store = Self::empty();
        for key in keys {
            store.import(*key, None, imported_at);
        }
        store
    }

    /// Structural validation: schema, key encoding, key-id consistency and
    /// duplicate detection. A trust store with a mismatched key id is
    /// rejected rather than silently trusted.
    pub fn validate(&self) -> Result<(), SignatureError> {
        if self.schema_version != TRUST_STORE_SCHEMA_VERSION {
            return Err(SignatureError::TrustStore(format!(
                "unsupported trust store schema '{}'",
                self.schema_version
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.keys {
            let key = parse_verifying_key(&entry.public_key)?;
            let actual = key_id(&key);
            if actual != entry.key_id {
                return Err(SignatureError::TrustStore(format!(
                    "key id '{}' does not match its public key ('{actual}')",
                    entry.key_id
                )));
            }
            if !seen.insert(entry.key_id.clone()) {
                return Err(SignatureError::TrustStore(format!(
                    "duplicate key id '{}'",
                    entry.key_id
                )));
            }
        }
        Ok(())
    }

    pub fn status(&self, key_id: &str) -> TrustStatus {
        match self.keys.iter().find(|entry| entry.key_id == key_id) {
            Some(entry) if entry.revoked_at.is_some() => TrustStatus::Revoked,
            Some(_) => TrustStatus::Trusted,
            None => TrustStatus::Unknown,
        }
    }

    /// Non-revoked keys as usable trust anchors.
    pub fn active_keys(&self) -> Vec<VerifyingKey> {
        self.keys
            .iter()
            .filter(|entry| entry.revoked_at.is_none())
            .filter_map(|entry| parse_verifying_key(&entry.public_key).ok())
            .collect()
    }

    /// Import a key. An existing (possibly revoked) entry is never replaced or
    /// un-revoked; its current status is returned instead.
    pub fn import(
        &mut self,
        key: VerifyingKey,
        label: Option<String>,
        imported_at: &str,
    ) -> TrustStatus {
        let id = key_id(&key);
        if let Some(entry) = self.keys.iter().find(|entry| entry.key_id == id) {
            return if entry.revoked_at.is_some() {
                TrustStatus::Revoked
            } else {
                TrustStatus::Trusted
            };
        }
        self.keys.push(TrustedKey {
            key_id: id,
            public_key: public_key_hex(&key),
            label,
            imported_at: imported_at.to_string(),
            revoked_at: None,
        });
        TrustStatus::Trusted
    }

    /// Revoke a key. Returns whether this call changed the entry.
    pub fn revoke(&mut self, key_id: &str, revoked_at: &str) -> Result<bool, SignatureError> {
        match self.keys.iter_mut().find(|entry| entry.key_id == key_id) {
            Some(entry) => {
                if entry.revoked_at.is_some() {
                    Ok(false)
                } else {
                    entry.revoked_at = Some(revoked_at.to_string());
                    Ok(true)
                }
            }
            None => Err(SignatureError::UnknownKey(key_id.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
    struct Sample {
        case_id: String,
        counts: BTreeMap<String, u64>,
    }

    fn sample() -> Sample {
        let mut counts = BTreeMap::new();
        counts.insert("a".into(), 1);
        Sample {
            case_id: "case-1".into(),
            counts,
        }
    }

    fn key(seed: u8) -> SigningKey {
        signing_key_from_seed([seed; 32])
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let report = sample();
        let signing = key(1);
        let record = sign_report(&report, &signing, "2026-01-01T00:00:00Z", "0.1.2").unwrap();
        let public = verifying_key_of(&signing);
        assert_eq!(record.key_id, key_id(&public));
        assert_eq!(record.public_key, public_key_hex(&public));
        assert_eq!(record.algorithm, "ed25519");
        assert_eq!(
            verify_report_signature(&report, &record),
            SignatureVerification::Valid {
                key_id: record.key_id.clone()
            }
        );
        assert_eq!(
            verify_authenticity(&report, &record, &[public]),
            Authenticity::Trusted {
                key_id: record.key_id.clone()
            }
        );
    }

    #[test]
    fn signature_is_deterministic() {
        let report = sample();
        let signing = key(2);
        let first = sign_report(&report, &signing, "t", "v").unwrap();
        let second = sign_report(&report, &signing, "t", "v").unwrap();
        assert_eq!(first.signature, second.signature);
    }

    #[test]
    fn modified_report_is_rejected() {
        let mut report = sample();
        let signing = key(3);
        let record = sign_report(&report, &signing, "t", "v").unwrap();
        report.counts.insert("a".into(), 99);
        assert_eq!(
            verify_report_signature(&report, &record),
            SignatureVerification::InvalidSignature
        );
        assert_eq!(
            verify_authenticity(&report, &record, &[verifying_key_of(&signing)]),
            Authenticity::InvalidSignature
        );
    }

    #[test]
    fn reformatting_does_not_break_the_signature() {
        let report = sample();
        let signing = key(4);
        let record = sign_report(&report, &signing, "t", "v").unwrap();
        // Round-trip through pretty JSON: canonical bytes are unchanged.
        let pretty = serde_json::to_vec_pretty(&report).unwrap();
        let restored: Sample = serde_json::from_slice(&pretty).unwrap();
        assert_eq!(restored, report);
        assert!(matches!(
            verify_report_signature(&restored, &record),
            SignatureVerification::Valid { .. }
        ));
    }

    #[test]
    fn untrusted_and_unknown_keys_are_distinguished() {
        let report = sample();
        let signing = key(5);
        let record = sign_report(&report, &signing, "t", "v").unwrap();

        assert_eq!(
            verify_authenticity(&report, &record, &[]),
            Authenticity::UntrustedKey {
                key_id: record.key_id.clone()
            }
        );
        assert_eq!(
            verify_authenticity(&report, &record, &[verifying_key_of(&key(6))]),
            Authenticity::UntrustedKey {
                key_id: record.key_id.clone()
            }
        );
    }

    #[test]
    fn key_id_mismatch_is_detected() {
        let report = sample();
        let record = sign_report(&report, &key(7), "t", "v").unwrap();
        let mut tampered = record.clone();
        tampered.key_id = key_id(&verifying_key_of(&key(8)));
        match verify_report_signature(&report, &tampered) {
            SignatureVerification::KeyIdMismatch { recorded, actual } => {
                assert_eq!(recorded, tampered.key_id);
                assert_ne!(recorded, actual);
            }
            other => panic!("expected key id mismatch, got {other:?}"),
        }
    }

    #[test]
    fn malformed_records_fail_closed() {
        let report = sample();
        let record = sign_report(&report, &key(9), "t", "v").unwrap();

        let mut bad_schema = record.clone();
        bad_schema.schema_version = "other".into();
        assert!(matches!(
            verify_report_signature(&report, &bad_schema),
            SignatureVerification::Malformed(_)
        ));

        let mut bad_hex = record.clone();
        bad_hex.signature = "zz".into();
        assert!(matches!(
            verify_report_signature(&report, &bad_hex),
            SignatureVerification::Malformed(_)
        ));

        let mut short_signature = record.clone();
        short_signature.signature = "ab".into();
        assert!(matches!(
            verify_report_signature(&report, &short_signature),
            SignatureVerification::Malformed(_)
        ));

        let mut bad_key = record.clone();
        bad_key.public_key = "00".into();
        assert!(matches!(
            verify_report_signature(&report, &bad_key),
            SignatureVerification::Malformed(_)
        ));
    }

    #[test]
    fn key_text_parsing() {
        let signing = key(10);
        let public = verifying_key_of(&signing);
        let seed_hex = layertrace_core::to_hex(&[10u8; 32]);

        let parsed = parse_signing_key(&format!("# comment\n{seed_hex}\n")).unwrap();
        assert_eq!(verifying_key_of(&parsed), public);

        let public_hex = public_key_hex(&public);
        assert_eq!(parse_verifying_key(&public_hex).unwrap(), public);

        let store = format!("# trusted\n{public_hex}\n{public_hex}\n");
        let keys = parse_trust_store(&store).unwrap();
        assert_eq!(keys.len(), 1, "duplicates are collapsed");

        assert!(parse_signing_key("").is_err());
        assert!(parse_signing_key("zz").is_err());
        assert!(parse_signing_key("abcd").is_err());
        assert!(parse_trust_store("not hex").is_err());
    }

    #[test]
    fn private_key_never_appears_in_the_signature_record() {
        let seed = [42u8; 32];
        let signing = signing_key_from_seed(seed);
        let record = sign_report(&sample(), &signing, "t", "v").unwrap();
        let json = serde_json::to_string(&record).unwrap();
        assert!(!json.contains(&layertrace_core::to_hex(&seed)));
        assert!(record.public_key.len() == 64);
    }

    #[test]
    fn trust_store_import_revoke_and_validate() {
        let public = verifying_key_of(&key(20));
        let other = verifying_key_of(&key(21));
        let mut store = TrustStore::empty();
        assert_eq!(store.status(&key_id(&public)), TrustStatus::Unknown);
        assert_eq!(
            store.import(public, Some("backup".into()), "2026-01-01T00:00:00Z"),
            TrustStatus::Trusted
        );
        assert_eq!(store.status(&key_id(&public)), TrustStatus::Trusted);
        assert_eq!(store.active_keys(), vec![public]);
        assert!(store.validate().is_ok());

        // Re-import is idempotent and never replaces the label.
        assert_eq!(
            store.import(public, None, "2026-01-02T00:00:00Z"),
            TrustStatus::Trusted
        );
        assert_eq!(store.keys.len(), 1);
        assert_eq!(store.keys[0].label.as_deref(), Some("backup"));

        assert!(
            store
                .revoke(&key_id(&public), "2026-02-01T00:00:00Z")
                .unwrap()
        );
        assert_eq!(store.status(&key_id(&public)), TrustStatus::Revoked);
        assert!(store.active_keys().is_empty());
        // Re-import does not un-revoke.
        assert_eq!(
            store.import(public, None, "2026-03-01T00:00:00Z"),
            TrustStatus::Revoked
        );
        // Revoking twice is a no-op; unknown keys are an error.
        assert!(
            !store
                .revoke(&key_id(&public), "2026-02-02T00:00:00Z")
                .unwrap()
        );
        assert!(store.revoke(&key_id(&other), "x").is_err());
        assert!(store.validate().is_ok());
    }

    #[test]
    fn trust_store_rejects_mismatched_or_duplicate_entries() {
        let public = verifying_key_of(&key(22));
        let mut store = TrustStore::from_keys(&[public], "t");
        store.keys[0].key_id = key_id(&verifying_key_of(&key(23)));
        assert!(matches!(
            store.validate(),
            Err(SignatureError::TrustStore(_))
        ));

        let mut store = TrustStore::from_keys(&[public], "t");
        let duplicate = store.keys[0].clone();
        store.keys.push(duplicate);
        assert!(matches!(
            store.validate(),
            Err(SignatureError::TrustStore(_))
        ));
    }
}
