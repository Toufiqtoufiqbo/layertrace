//! Hashing and hexadecimal helpers.
//!
//! SHA-256 is the only digest used by LayerTrace: artifact identities, layer
//! edges, evidence identifiers and report integrity all derive from it.

use crate::error::CoreError;
use sha2::{Digest, Sha256};

/// Length of a lowercase hexadecimal SHA-256 digest.
pub const SHA256_HEX_LEN: usize = 64;

/// Compute the raw SHA-256 digest of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compute the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(&sha256_digest(bytes))
}

/// Encode bytes as lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode a hexadecimal string, ignoring surrounding whitespace.
///
/// Only ASCII hex digits are accepted; no separators are allowed inside.
pub fn from_hex(input: &str) -> Result<Vec<u8>, CoreError> {
    let trimmed = input.trim();
    if trimmed.len() % 2 != 0 {
        return Err(CoreError::InvalidHex(format!(
            "odd number of hex digits ({})",
            trimmed.len()
        )));
    }
    let raw = trimmed.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = hex_value(pair[0]).ok_or_else(|| {
            CoreError::InvalidHex(format!("invalid hex digit at byte 0x{:02x}", pair[0]))
        })?;
        let lo = hex_value(pair[1]).ok_or_else(|| {
            CoreError::InvalidHex(format!("invalid hex digit at byte 0x{:02x}", pair[1]))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Whether `value` is a canonical lowercase SHA-256 hex digest.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == SHA256_HEX_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_roundtrip() {
        let data = [0u8, 1, 15, 16, 127, 128, 254, 255];
        let encoded = to_hex(&data);
        assert_eq!(encoded, "00010f107f80feff");
        assert_eq!(from_hex(&encoded).unwrap(), data);
        assert_eq!(from_hex("  ABcd ").unwrap(), vec![0xab, 0xcd]);
    }

    #[test]
    fn hex_rejects_invalid() {
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
        assert!(from_hex("0x12").is_err());
        assert!(from_hex("").unwrap().is_empty());
    }

    #[test]
    fn sha256_hex_shape() {
        assert!(is_sha256_hex(&sha256_hex(b"layertrace")));
        assert!(!is_sha256_hex("ABC"));
        assert!(!is_sha256_hex(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        ));
    }
}
