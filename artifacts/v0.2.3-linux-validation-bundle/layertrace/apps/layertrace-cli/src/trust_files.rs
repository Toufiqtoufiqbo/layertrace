//! Trust-store file I/O: validated loading and atomic replacement.

use std::fs;
use std::io::Write;
use std::path::Path;

use layertrace_reporting::signing::TrustStore;

use crate::CliError;

/// Load and validate a trust store. A missing file is an empty store (the
/// caller decides whether that is acceptable for its operation).
pub fn load(path: &Path) -> Result<TrustStore, CliError> {
    if !path.exists() {
        return Ok(TrustStore::empty());
    }
    let text = fs::read_to_string(path)?;
    let store: TrustStore = serde_json::from_str(&text)?;
    store.validate()?;
    Ok(store)
}

/// Atomically replace the trust store after validating it.
pub fn save(path: &Path, store: &TrustStore) -> Result<(), CliError> {
    store.validate()?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".lt-trust-")
        .tempfile_in(parent)?;
    temp.write_all(serde_json::to_vec_pretty(store)?.as_slice())?;
    temp.flush()?;
    temp.persist(path)
        .map_err(|error| CliError::Io(error.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use layertrace_reporting::signing::{TrustStatus, VerifyingKey, key_id};

    fn public_key(seed: u8) -> VerifyingKey {
        let signing = layertrace_reporting::signing::signing_key_from_seed([seed; 32]);
        layertrace_reporting::signing::verifying_key_of(&signing)
    }

    #[test]
    fn missing_store_is_empty_and_roundtrip_preserves_revocation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/trust.json");
        let store = load(&path).unwrap();
        assert!(store.keys.is_empty());

        let mut store = TrustStore::empty();
        let key = public_key(1);
        store.import(key, Some("test".into()), "2026-01-01T00:00:00Z");
        store.revoke(&key_id(&key), "2026-02-01T00:00:00Z").unwrap();
        save(&path, &store).unwrap();

        let loaded = load(&path).unwrap();
        assert_eq!(loaded, store);
        assert_eq!(loaded.status(&key_id(&key)), TrustStatus::Revoked);
    }

    #[test]
    fn mismatched_key_id_is_rejected_on_load() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("trust.json");
        let mut store = TrustStore::empty();
        store.import(public_key(2), None, "t");
        store.keys[0].key_id = key_id(&public_key(3));
        fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();
        assert!(load(&path).is_err());
    }

    #[test]
    fn malformed_json_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("trust.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(load(&path).is_err());
    }
}
