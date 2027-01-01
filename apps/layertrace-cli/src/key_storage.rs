//! Private-key storage and protection.
//!
//! Key files are created exclusively (never overwritten), written through a
//! temporary file and atomically persisted, and encrypted at rest with Windows
//! DPAPI under the current user. On Windows the file ACL is reduced to the
//! current user. Private seeds are never printed, logged or embedded in a
//! report.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use base64::Engine;
use layertrace_core::from_hex;
use layertrace_reporting::signing::{
    SigningKey, key_id, public_key_hex, signing_key_from_seed, verifying_key_of,
};

use crate::CliError;

const KEY_FILE_HEADER: &str = "layertrace-ed25519-v1";
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"layertrace.signing.v1";

/// Result of generating a key pair.
#[derive(Debug, Clone)]
pub struct KeygenOutcome {
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub key_id: String,
    pub protection: &'static str,
}

/// Generate a new key pair in `out_dir`. Refuses to overwrite existing files.
pub fn generate_keypair(out_dir: &Path) -> Result<KeygenOutcome, CliError> {
    fs::create_dir_all(out_dir)?;
    let private_key_path = out_dir.join("signing.key");
    let public_key_path = out_dir.join("signing.pub");
    if private_key_path.exists() || public_key_path.exists() {
        return Err(CliError::KeyExists(if private_key_path.exists() {
            private_key_path
        } else {
            public_key_path
        }));
    }

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|error| CliError::Random(error.to_string()))?;
    let signing_key = signing_key_from_seed(seed);
    let public = verifying_key_of(&signing_key);

    write_atomic_noclobber(
        &public_key_path,
        format!("{}\n", public_key_hex(&public)).as_bytes(),
    )?;
    let (contents, protection) = protect_seed(&seed)?;
    write_atomic_noclobber(&private_key_path, contents.as_bytes())?;
    harden_key_file(&private_key_path)?;

    Ok(KeygenOutcome {
        private_key_path,
        public_key_path,
        key_id: key_id(&public),
        protection,
    })
}

/// Load a signing key from a protected or legacy key file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    let text = fs::read_to_string(path)?;
    parse_key_file(&text)
}

/// Parse the key-file format (or a legacy raw-hex seed).
pub fn parse_key_file(text: &str) -> Result<SigningKey, CliError> {
    let trimmed = text.trim_start();
    if !trimmed.starts_with(KEY_FILE_HEADER) {
        // V0.1.2 compatibility: a bare hex seed.
        return layertrace_reporting::signing::parse_signing_key(text)
            .map_err(|error| CliError::KeyStorage(error.to_string()));
    }

    let mut protection: Option<String> = None;
    let mut data: Option<String> = None;
    for line in trimmed.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim() {
            "protection" => protection = Some(value.trim().to_string()),
            "data" => data = Some(value.trim().to_string()),
            _ => {}
        }
    }
    let data = data.ok_or_else(|| CliError::KeyStorage("key file has no data field".into()))?;
    match protection.as_deref() {
        Some("dpapi-user") => {
            #[cfg(windows)]
            {
                let blob = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|error| CliError::KeyStorage(format!("invalid key data: {error}")))?;
                let plain = crate::dpapi::unprotect(&blob, DPAPI_ENTROPY).map_err(|error| {
                    CliError::KeyStorage(format!("cannot unprotect key: {error}"))
                })?;
                let seed: [u8; 32] = plain.try_into().map_err(|values: Vec<u8>| {
                    CliError::KeyStorage(format!("expected a 32-byte seed, got {}", values.len()))
                })?;
                Ok(signing_key_from_seed(seed))
            }
            #[cfg(not(windows))]
            {
                let _ = data;
                Err(CliError::KeyStorage(
                    "a DPAPI-protected key can only be read on Windows by its owner".into(),
                ))
            }
        }
        Some("none") => {
            let bytes = from_hex(&data)
                .map_err(|error| CliError::KeyStorage(format!("invalid key data: {error}")))?;
            let seed: [u8; 32] = bytes.try_into().map_err(|values: Vec<u8>| {
                CliError::KeyStorage(format!("expected a 32-byte seed, got {}", values.len()))
            })?;
            Ok(signing_key_from_seed(seed))
        }
        other => Err(CliError::KeyStorage(format!(
            "unknown key protection '{}'",
            other.unwrap_or("(none)")
        ))),
    }
}

#[cfg(windows)]
fn protect_seed(seed: &[u8; 32]) -> Result<(String, &'static str), CliError> {
    let blob = crate::dpapi::protect(seed, DPAPI_ENTROPY)
        .map_err(|error| CliError::KeyProtection(format!("DPAPI failed: {error}")))?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
    Ok((
        format!("{KEY_FILE_HEADER}\nprotection: dpapi-user\ndata: {encoded}\n"),
        "dpapi-user",
    ))
}

#[cfg(not(windows))]
fn protect_seed(seed: &[u8; 32]) -> Result<(String, &'static str), CliError> {
    Ok((
        format!(
            "{KEY_FILE_HEADER}\nprotection: none\ndata: {}\n",
            layertrace_core::to_hex(seed)
        ),
        "none",
    ))
}

/// Atomic, no-clobber file creation in the target directory.
fn write_atomic_noclobber(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".lt-key-")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.flush()?;
    temp.persist_noclobber(path)
        .map_err(|error| CliError::Io(error.error))?;
    Ok(())
}

/// Restrict the key file ACL to the current user (Windows only).
#[cfg(windows)]
fn harden_key_file(path: &Path) -> Result<(), CliError> {
    let user = std::env::var("USERNAME")
        .map_err(|_| CliError::KeyProtection("USERNAME is not set".into()))?;
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("{user}:(F)"))
        .output()?;
    if !output.status.success() {
        return Err(CliError::KeyProtection(format!(
            "icacls failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn harden_key_file(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use layertrace_core::to_hex;

    #[test]
    fn keypair_roundtrip_and_no_overwrite() {
        let directory = tempfile::tempdir().unwrap();
        let outcome = generate_keypair(directory.path()).unwrap();
        assert!(outcome.private_key_path.is_file());
        assert!(outcome.public_key_path.is_file());

        let signing = load_signing_key(&outcome.private_key_path).unwrap();
        let public = verifying_key_of(&signing);
        assert_eq!(key_id(&public), outcome.key_id);
        assert_eq!(
            fs::read_to_string(&outcome.public_key_path).unwrap().trim(),
            public_key_hex(&public)
        );

        // A second generation must never silently replace the key.
        let error = generate_keypair(directory.path()).unwrap_err();
        assert!(matches!(error, CliError::KeyExists(_)));

        // No temporary files are left behind.
        let leftovers: Vec<String> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".lt-key-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn corrupted_or_truncated_key_files_fail() {
        let directory = tempfile::tempdir().unwrap();
        let outcome = generate_keypair(directory.path()).unwrap();
        let text = fs::read_to_string(&outcome.private_key_path).unwrap();

        let mut corrupted = text.clone();
        let marker = "data: ";
        let index = corrupted.find(marker).unwrap() + marker.len();
        // Replace the first encoded byte with a character that is invalid in
        // both Base64 (DPAPI-protected keys) and hex (unprotected keys), so the
        // test exercises corruption on every platform.
        corrupted.replace_range(index..index + 1, "!");
        assert!(parse_key_file(&corrupted).is_err());

        let truncated = &text[..text.len() / 2];
        assert!(parse_key_file(truncated).is_err());

        // Interrupted write: header only, no data field.
        assert!(parse_key_file(KEY_FILE_HEADER).is_err());
    }

    #[test]
    fn unprotected_key_file_rejects_invalid_hex_data() {
        let seed = [7u8; 32];
        let hex_seed = to_hex(&seed);
        let valid = format!("{KEY_FILE_HEADER}\nprotection: none\ndata: {hex_seed}\n");
        let parsed = parse_key_file(&valid).unwrap();
        assert_eq!(
            verifying_key_of(&parsed),
            verifying_key_of(&signing_key_from_seed(seed))
        );

        let corrupted = format!(
            "{KEY_FILE_HEADER}\nprotection: none\ndata: !{}\n",
            &hex_seed[1..]
        );
        assert!(parse_key_file(&corrupted).is_err());
    }

    #[test]
    fn legacy_raw_hex_seed_is_accepted() {
        let seed = [7u8; 32];
        let parsed = parse_key_file(&to_hex(&seed)).unwrap();
        assert_eq!(
            verifying_key_of(&parsed),
            verifying_key_of(&signing_key_from_seed(seed))
        );
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_key_file_does_not_contain_the_seed() {
        let directory = tempfile::tempdir().unwrap();
        let outcome = generate_keypair(directory.path()).unwrap();
        let text = fs::read_to_string(&outcome.private_key_path).unwrap();
        assert!(text.contains("protection: dpapi-user"));
        let signing = load_signing_key(&outcome.private_key_path).unwrap();
        // Recover the seed only to assert it is absent from the file.
        let seed = signing.to_bytes();
        assert!(!text.contains(&to_hex(&seed)));
    }
}
