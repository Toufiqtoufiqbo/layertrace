//! Report serialization and integrity sealing.
//!
//! A report is sealed with SHA-256 over its UTF-8 JSON serialization with
//! `integrity.value` set to the empty string. Re-serializing the parsed report
//! reproduces the same bytes because the schema uses ordered structs and
//! `BTreeMap` (never `HashMap`), so any field modification is detectable.

use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;
use thiserror::Error;

pub mod signing;

/// Human-readable statement of what the integrity digest covers.
pub const INTEGRITY_COVERS: &str = "SHA-256 over the UTF-8 JSON serialization of this report with integrity.value set to the empty string";

/// Integrity seal stored inside a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Integrity {
    pub algorithm: String,
    pub value: String,
    pub covers: String,
}

impl Integrity {
    pub fn empty() -> Self {
        Self {
            algorithm: "sha256".into(),
            value: String::new(),
            covers: INTEGRITY_COVERS.into(),
        }
    }
}

impl Default for Integrity {
    fn default() -> Self {
        Self::empty()
    }
}

/// Errors raised while reading or writing reports.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Compute the SHA-256 of the JSON serialization of `payload`.
pub fn compute_integrity<T: Serialize>(payload: &T) -> Result<String, ReportError> {
    let bytes = serde_json::to_vec(payload)?;
    Ok(layertrace_core::sha256_hex(&bytes))
}

/// Verify an integrity seal against the payload it covers.
///
/// The caller is responsible for clearing `integrity.value` in the payload
/// before calling this function.
pub fn verify_integrity<T: Serialize>(
    payload: &T,
    integrity: &Integrity,
) -> Result<bool, ReportError> {
    if integrity.algorithm != "sha256" {
        return Ok(false);
    }
    Ok(compute_integrity(payload)? == integrity.value)
}

/// Write a value as pretty JSON, creating parent directories.
pub fn write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), ReportError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_vec_pretty(value)?;
    std::fs::write(path, data)?;
    Ok(())
}

/// Read a JSON value from disk.
pub fn read_json_file<T: DeserializeOwned>(path: &Path) -> Result<T, ReportError> {
    let data = std::fs::read(path)?;
    Ok(serde_json::from_slice(&data)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        name: String,
        counts: BTreeMap<String, u64>,
        integrity: Integrity,
    }

    fn sample() -> Sample {
        let mut counts = BTreeMap::new();
        counts.insert("z".into(), 1);
        counts.insert("a".into(), 2);
        Sample {
            name: "case".into(),
            counts,
            integrity: Integrity::empty(),
        }
    }

    #[test]
    fn sealing_is_deterministic_and_tamper_evident() {
        let mut first = sample();
        first.integrity.value = compute_integrity(&first).unwrap();
        let mut second = sample();
        second.integrity.value = compute_integrity(&second).unwrap();
        assert_eq!(first.integrity.value, second.integrity.value);

        // Verification follows the documented contract: the payload has the
        // integrity value cleared.
        let mut payload = first.clone();
        payload.integrity.value.clear();
        assert!(verify_integrity(&payload, &first.integrity).unwrap());

        let mut tampered = payload;
        tampered.counts.insert("a".into(), 3);
        assert!(!verify_integrity(&tampered, &first.integrity).unwrap());
    }

    #[test]
    fn map_order_is_canonical() {
        let mut a = sample();
        a.counts = [("x".to_string(), 1), ("y".to_string(), 2)]
            .into_iter()
            .collect();
        let mut b = sample();
        b.counts = [("y".to_string(), 2), ("x".to_string(), 1)]
            .into_iter()
            .collect();
        a.integrity.value = compute_integrity(&a).unwrap();
        b.integrity.value = compute_integrity(&b).unwrap();
        assert_eq!(a.integrity.value, b.integrity.value);
    }

    #[test]
    fn unknown_algorithm_fails_verification() {
        let mut value = sample();
        value.integrity.value = compute_integrity(&value).unwrap();
        value.integrity.algorithm = "md5".into();
        assert!(!verify_integrity(&value, &value.integrity).unwrap());
    }

    #[test]
    fn json_file_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/report.json");
        let mut value = sample();
        value.integrity.value = compute_integrity(&value).unwrap();
        write_json_file(&path, &value).unwrap();
        let restored: Sample = read_json_file(&path).unwrap();
        assert_eq!(restored, value);
        let mut payload = restored.clone();
        payload.integrity.value.clear();
        assert!(verify_integrity(&payload, &restored.integrity).unwrap());
    }

    #[test]
    fn invalid_json_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("broken.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(matches!(
            read_json_file::<Sample>(&path),
            Err(ReportError::Json(_))
        ));
    }
}
