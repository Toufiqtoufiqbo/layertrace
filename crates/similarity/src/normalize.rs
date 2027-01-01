//! Normalization helpers with explicit, documented rules.
//!
//! Every helper here is pure and deterministic. The rule list returned by
//! [`normalization_records`] is stored in every fingerprint so raw and
//! normalized forms can be compared and the reason for every change is
//! reconstructible.

use crate::fingerprint::{NormalizationRecord, NormalizedFingerprint};

/// Version of the documented normalization rules. Bump this whenever any
/// `normalize_*` rule changes so snapshot/query bindings cannot silently reuse
/// structurally different cached fingerprints.
pub const NORMALIZATION_VERSION: &str = "layertrace.similarity.normalization.v1";

/// Bound a string to `max_bytes` on a UTF-8 boundary, marking truncation with
/// a deterministic suffix. Returns `(bounded, was_truncated)`.
pub fn bound_string(value: &str, max_bytes: usize) -> (String, bool) {
    if value.len() <= max_bytes {
        return (value.to_string(), false);
    }
    const SUFFIX: &str = "...";
    let budget = max_bytes.saturating_sub(SUFFIX.len()).max(1);
    let mut end = budget.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(&value[..end]);
    out.push_str(SUFFIX);
    (out, true)
}

/// Normalize a section or symbol name: trim ASCII whitespace, fold ASCII
/// uppercase to lowercase. No `_` stripping, demangling or version stripping.
pub fn normalize_name(value: &str, max_bytes: usize) -> String {
    let trimmed = value.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    let folded = trimmed.to_ascii_lowercase();
    bound_string(&folded, max_bytes).0
}

/// Normalize an import library or dylib path: keep the basename, fold case.
pub fn normalize_library(value: &str, max_bytes: usize) -> String {
    let trimmed = value.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    let base = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed);
    let folded = base.to_ascii_lowercase();
    bound_string(&folded, max_bytes).0
}

/// Bit-length bucket: 0 for zero, otherwise floor(log2(n)) + 1.
pub fn bit_length_bucket(value: u64) -> u32 {
    if value == 0 {
        0
    } else {
        (64 - value.leading_zeros()).min(63)
    }
}

/// Relative-size bucket: round(part * 32 / total), clamped to 0..=32.
/// Uses 128-bit intermediate arithmetic so large file sizes cannot overflow.
pub fn relative_fraction_bucket(part: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    let scaled = (part as u128)
        .saturating_mul(32)
        .saturating_add((total as u128) / 2)
        / (total as u128);
    scaled.min(32) as u32
}

/// Quantize rounded entropy (`0.0..=8.0`) into 0.5-wide bands `0..=16`.
pub fn entropy_band(entropy: f64) -> u32 {
    if !entropy.is_finite() {
        return 0;
    }
    (entropy.clamp(0.0, 8.0) * 2.0).round() as u32
}

/// Scale rounded entropy to 1/10000 as an exact integer.
pub fn entropy_scaled(entropy: f64) -> u32 {
    if !entropy.is_finite() {
        return 0;
    }
    (entropy.clamp(0.0, 8.0) * 10_000.0).round() as u32
}

/// Relation between virtual and raw section sizes.
pub fn virtual_to_raw_relation(virtual_size: u64, raw_size: u64) -> &'static str {
    match (virtual_size, raw_size) {
        (0, 0) => "both_zero",
        (_, 0) => "raw_zero",
        (0, _) => "virtual_zero",
        (v, r) if v == r => "equal",
        (v, r) if v > r => "virtual_larger",
        _ => "raw_larger",
    }
}

/// Permission triplet `r`/`w`/`x` with `-` for absent bits.
pub fn permission_triplet(readable: bool, writable: bool, executable: bool) -> String {
    let mut out = String::with_capacity(3);
    out.push(if readable { 'r' } else { '-' });
    out.push(if writable { 'w' } else { '-' });
    out.push(if executable { 'x' } else { '-' });
    out
}

/// Deterministic rule list stored in each fingerprint.
pub fn normalization_records() -> Vec<NormalizationRecord> {
    let record = |field: &str, action: &str, reason: &str| NormalizationRecord {
        field: field.to_string(),
        action: action.to_string(),
        reason: reason.to_string(),
    };
    vec![
        record(
            "exact_identity.sha256",
            "kept separate from structural tokens",
            "whole-file hash answers exact byte identity only and must not drive structural similarity",
        ),
        record(
            "raw.file_metadata.pe_timestamp",
            "removed from normalized metadata",
            "linker build timestamp is build metadata, not executable structure",
        ),
        record(
            "raw.file_metadata.entry_point",
            "replaced by entry_point_present and entry_point_section",
            "absolute entry address/RVA is relocation and image-base sensitive",
        ),
        record(
            "raw.sections[].virtual_address",
            "removed from normalized sections",
            "absolute virtual addresses change under rebasing without changing structural shape",
        ),
        record(
            "raw.sections[].file_offset",
            "removed from normalized sections",
            "file offsets change with layout and alignment padding",
        ),
        record(
            "raw.sections[].virtual_size,file_size",
            "reduced to size buckets and virtual-to-raw relation",
            "exact sizes include alignment padding while coarse shape is structural",
        ),
        record(
            "raw.sections[].entropy_scaled",
            "reduced to 0.5 entropy band",
            "minor compression/compiler variation should not erase structural agreement",
        ),
        record(
            "raw.sections[].name",
            "NUL/whitespace trimmed and ASCII lowercase",
            "case-only decoration is non-semantic",
        ),
        record(
            "raw.sections order",
            "order-insensitive descriptor set plus separate order token",
            "section reordering preserves structural similarity while the order difference stays visible",
        ),
        record(
            "raw.import_libraries",
            "basename extracted and ASCII lowercased, sorted unique",
            "filesystem path prefixes and case are non-semantic",
        ),
        record(
            "raw.imported_functions,exports[].name",
            "trimmed, ASCII lowercased, sorted unique",
            "symbol case and declaration order are non-semantic; no underscore stripping or demangling is assumed",
        ),
        record(
            "raw.exports[].ordinal,address",
            "excluded from normalized tokens",
            "export ordinals and link-time addresses depend on link layout",
        ),
        record(
            "raw.file_metadata.size",
            "reduced to bit-length bucket",
            "coarse scale feature; exact size stays in raw and exact identity",
        ),
        record(
            "raw.content_chunks",
            "hashed from section slice bytes only; offsets/lengths not hashed",
            "content features describe bytes independent of file layout",
        ),
        record(
            "raw.relocation_sensitive bytes",
            "retained; not masked",
            "currently parsed data does not prove relocation locations, so masking would manufacture false similarity",
        ),
        record(
            "pe.checksum",
            "not synthesized",
            "current parser does not expose a checksum field; no unproven feature is added",
        ),
    ]
}

/// Stable domain-separated digest of a normalized fingerprint. The input path
/// and raw-only metadata are not part of the normalized form.
pub fn normalized_digest(normalized: &NormalizedFingerprint) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(normalized)?;
    Ok(domain_digest(
        "layertrace.similarity.fingerprint.normalized.v1",
        &bytes,
    ))
}

/// SHA-256 over a domain tag plus bytes, lowercase hex.
pub fn domain_digest(domain: &str, bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(bytes);
    layertrace_core::to_hex(&hasher.finalize())
}
