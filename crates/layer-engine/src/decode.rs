//! Conservative encoding detection.
//!
//! Base64 is only accepted when the whole payload is a strict Base64 stream
//! and the decoded bytes are plausible (a known binary signature or mostly
//! printable text). Hex is only accepted when the whole payload is hex text
//! with an even number of digits. A wrong guess is worse than a missed layer.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

use crate::embedded::has_known_binary_signature;
use crate::graph::TransformKind;

/// Encoding that was successfully decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeEncoding {
    Base64,
    Hex,
}

impl DecodeEncoding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Base64 => "base64",
            Self::Hex => "hex",
        }
    }

    pub fn transform(self) -> TransformKind {
        match self {
            Self::Base64 => TransformKind::Base64Decode,
            Self::Hex => TransformKind::HexDecode,
        }
    }
}

/// A payload that was decoded successfully, with a human-readable rationale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeCandidate {
    pub encoding: DecodeEncoding,
    pub decoded: Vec<u8>,
    pub input_len: u64,
    pub detail: String,
}

/// Minimum hex text length (after whitespace removal): 16 decoded bytes.
const MIN_HEX_DIGITS: usize = 32;
/// Minimum Base64 text length: 8 decoded bytes.
const MIN_BASE64_CHARS: usize = 16;

/// Detect a clearly valid hex payload spanning the whole input.
pub fn hex_candidate(bytes: &[u8]) -> Option<DecodeCandidate> {
    hex_candidate_limited(bytes, u64::MAX)
}

/// Like [`hex_candidate`], but refuses payloads whose decoded size would
/// exceed `max_decoded` **before** allocating anything.
pub fn hex_candidate_limited(bytes: &[u8], max_decoded: u64) -> Option<DecodeCandidate> {
    let cleaned_len = bytes
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .count();
    if cleaned_len < MIN_HEX_DIGITS || cleaned_len % 2 != 0 {
        return None;
    }
    if (cleaned_len / 2) as u64 > max_decoded {
        return None;
    }
    let cleaned: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if !cleaned.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    // Pure decimal digits are ambiguous with ordinary numbers; require at
    // least one a-f digit before claiming a hex encoding.
    if !cleaned.iter().any(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    let text = std::str::from_utf8(&cleaned).ok()?;
    let decoded = layertrace_core::from_hex(text).ok()?;
    if decoded.is_empty() {
        return None;
    }
    Some(DecodeCandidate {
        encoding: DecodeEncoding::Hex,
        input_len: cleaned.len() as u64,
        detail: format!(
            "{} hex digits decoded to {} bytes",
            cleaned.len(),
            decoded.len()
        ),
        decoded,
    })
}

/// Detect a clearly valid Base64 payload spanning the whole input.
pub fn base64_candidate(bytes: &[u8]) -> Option<DecodeCandidate> {
    base64_candidate_limited(bytes, u64::MAX)
}

/// Like [`base64_candidate`], but refuses payloads whose decoded size would
/// exceed `max_decoded` **before** allocating anything.
pub fn base64_candidate_limited(bytes: &[u8], max_decoded: u64) -> Option<DecodeCandidate> {
    let cleaned_len = bytes
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .count();
    if cleaned_len < MIN_BASE64_CHARS {
        return None;
    }
    // Tight upper bound of the decoded size, computed without allocating.
    let groups = (cleaned_len / 4) as u64;
    let upper_bound = match cleaned_len % 4 {
        0 => groups.saturating_mul(3),
        2 => groups.saturating_mul(3).saturating_add(1),
        3 => groups.saturating_mul(3).saturating_add(2),
        _ => return None,
    };
    if upper_bound > max_decoded {
        return None;
    }
    let cleaned: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if !cleaned
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        return None;
    }
    let first_padding = cleaned.iter().position(|byte| *byte == b'=');
    if let Some(index) = first_padding {
        if cleaned.len() - index > 2 || cleaned[index..].iter().any(|byte| *byte != b'=') {
            return None;
        }
    }
    let text = std::str::from_utf8(&cleaned).ok()?;
    let decoded = match cleaned.len() % 4 {
        0 => STANDARD.decode(text).ok()?,
        2 | 3 => STANDARD_NO_PAD.decode(text.trim_end_matches('=')).ok()?,
        _ => return None,
    };
    if decoded.len() < 8 {
        return None;
    }
    let known = has_known_binary_signature(&decoded);
    let printable = is_mostly_printable(&decoded);
    if !known && !printable {
        return None;
    }
    Some(DecodeCandidate {
        encoding: DecodeEncoding::Base64,
        input_len: cleaned.len() as u64,
        detail: format!(
            "{} base64 characters decoded to {} bytes ({})",
            cleaned.len(),
            decoded.len(),
            if known {
                "known signature"
            } else {
                "printable text"
            }
        ),
        decoded,
    })
}

/// True when the bytes are valid UTF-8 and at least 90% of characters are
/// printable (or common whitespace).
pub fn is_mostly_printable(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut total = 0usize;
    let mut printable = 0usize;
    for ch in text.chars() {
        total += 1;
        if !ch.is_control() || matches!(ch, '\n' | '\r' | '\t') {
            printable += 1;
        }
    }
    total > 0 && printable * 100 >= total * 90
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limited_decoders_refuse_oversized_payloads_before_decoding() {
        // 2 MiB of hex text decodes to 1 MiB.
        let hex_text = "ab".repeat(1024 * 1024);
        assert!(hex_candidate_limited(hex_text.as_bytes(), 1024 * 1024).is_some());
        assert!(hex_candidate_limited(hex_text.as_bytes(), 1024 * 1024 - 1).is_none());

        // "QUJD" repeats decode to exactly 3 MiB of "ABC".
        let b64_text = "QUJD".repeat(1024 * 1024);
        assert!(base64_candidate_limited(b64_text.as_bytes(), 3 * 1024 * 1024).is_some());
        assert!(base64_candidate_limited(b64_text.as_bytes(), 3 * 1024 * 1024 - 1).is_none());
    }

    #[test]
    fn decodes_valid_base64() {
        let candidate = base64_candidate(b"SGVsbG8sIExheWVyVHJhY2Uh").unwrap();
        assert_eq!(candidate.encoding, DecodeEncoding::Base64);
        assert_eq!(candidate.decoded, b"Hello, LayerTrace!");
    }

    #[test]
    fn decodes_padded_base64_with_whitespace() {
        let candidate = base64_candidate(b"SGVsbG8s\nIExheWVyVHJhY2Uh").unwrap();
        assert_eq!(candidate.decoded, b"Hello, LayerTrace!");
    }

    #[test]
    fn rejects_invalid_base64() {
        assert!(base64_candidate(b"not base64 at all!!!").is_none());
        assert!(base64_candidate(b"abc").is_none()); // too short
        assert!(base64_candidate(b"AAAA=AAA").is_none()); // padding in the middle
        assert!(base64_candidate(b"AAAAAAAAAAAAAAAAAAAAAAAAA").is_none()); // len % 4 == 1
    }

    #[test]
    fn rejects_base64_that_decodes_to_garbage() {
        // Valid alphabet and length, but decodes to non-printable binary.
        assert!(base64_candidate(b"/////////////////////w==").is_none());
    }

    #[test]
    fn decodes_valid_hex() {
        let candidate = hex_candidate(b"48656c6c6f2c204c61796572547261636521").unwrap();
        assert_eq!(candidate.encoding, DecodeEncoding::Hex);
        assert_eq!(candidate.decoded, b"Hello, LayerTrace!");
    }

    #[test]
    fn decodes_hex_with_whitespace() {
        let candidate =
            hex_candidate(b"48 65 6c 6c 6f 2c 20 4c 61 79 65 72 54 72 61 63 65").unwrap();
        assert_eq!(candidate.decoded, b"Hello, LayerTrace");
    }

    #[test]
    fn rejects_invalid_hex() {
        assert!(hex_candidate(b"not hex at all, but long enough to matter").is_none());
        assert!(hex_candidate(b"48656c6c6f2c204c6179657254726163652").is_none()); // odd
        assert!(hex_candidate(b"12345678901234567890123456789012").is_none()); // digits only
        assert!(hex_candidate(b"4865").is_none()); // too short
    }

    #[test]
    fn printable_ratio() {
        assert!(is_mostly_printable(b"hello world"));
        assert!(!is_mostly_printable(&[0u8, 1, 2, 3, 4]));
        assert!(!is_mostly_printable(&[0xff, 0xfe]));
    }

    proptest::proptest! {
        #[test]
        fn base64_roundtrip_decodes_every_encodable_payload(data in proptest::collection::vec(any_printable(), 12..256)) {
            let encoded = STANDARD.encode(&data);
            let candidate = base64_candidate(encoded.as_bytes()).expect("valid printable base64 must be accepted");
            proptest::prop_assert_eq!(candidate.decoded, data);
        }

        #[test]
        fn hex_roundtrip_decodes_every_payload(data in proptest::collection::vec(proptest::num::u8::ANY, 16..256)) {
            let encoded = layertrace_core::to_hex(&data);
            // The heuristic requires at least one letter; a-f always appear in
            // the hex alphabet for arbitrary bytes unless every nibble is a digit.
            if encoded.bytes().any(|b| b.is_ascii_alphabetic()) {
                let candidate = hex_candidate(encoded.as_bytes()).expect("valid hex must be accepted");
                proptest::prop_assert_eq!(candidate.decoded, data);
            }
        }
    }

    /// Printable ASCII generator: keeps the Base64 round-trip meaningful.
    fn any_printable() -> impl proptest::strategy::Strategy<Value = u8> {
        proptest::sample::select((0x20u8..=0x7E).collect::<Vec<u8>>())
    }
}
