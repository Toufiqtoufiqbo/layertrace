//! Bounded scanning for container/executable signatures embedded at non-zero
//! offsets. Candidates are leads, not facts: only containers that parse are
//! extracted, executables are recorded as embedded signatures.

use layertrace_file_intelligence::{FileKind, detect};
use memchr::memchr;

/// A signature occurrence found inside an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedCandidate {
    pub offset: u64,
    pub kind: FileKind,
    pub signature: &'static str,
}

const MAGIC_TABLE: &[(&[u8], FileKind, &str)] = &[
    (b"PK\x03\x04", FileKind::Zip, "ZIP local file header"),
    (b"\x1F\x8B\x08", FileKind::Gzip, "GZIP member header"),
    (b"MZ", FileKind::Pe, "MZ header"),
    (b"\x7FELF", FileKind::Elf, "ELF header"),
    (b"7z\xBC\xAF\x27\x1C", FileKind::SevenZip, "7-Zip header"),
    (b"Rar!\x1A\x07", FileKind::Rar, "RAR header"),
];

/// Whether the bytes begin with a recognized structured binary format.
pub fn has_known_binary_signature(bytes: &[u8]) -> bool {
    detect(bytes).kind.is_structured_binary()
}

/// Find at most `limit` embedded signature candidates, ordered by offset.
///
/// Offset 0 is skipped: the artifact itself is already represented by its
/// root layer. MZ candidates are only reported when they contain a real PE
/// header.
pub fn find_embedded(bytes: &[u8], limit: usize) -> Vec<EmbeddedCandidate> {
    if limit == 0 {
        return Vec::new();
    }
    let mut found: Vec<EmbeddedCandidate> = Vec::new();
    'outer: for (magic, kind, name) in MAGIC_TABLE {
        // Ask for one extra raw occurrence: offset 0 is always skipped below.
        for offset in find_all(bytes, magic, limit.saturating_add(1)) {
            if offset == 0 {
                continue;
            }
            if *kind == FileKind::Pe && !is_pe_at(bytes, offset) {
                continue;
            }
            if found
                .iter()
                .any(|candidate| candidate.offset == offset as u64)
            {
                continue;
            }
            found.push(EmbeddedCandidate {
                offset: offset as u64,
                kind: *kind,
                signature: name,
            });
            if found.len() >= limit {
                break 'outer;
            }
        }
    }
    found.sort_by_key(|candidate| candidate.offset);
    found
}

/// All occurrences of `needle` in `haystack`, capped at `limit`.
fn find_all(haystack: &[u8], needle: &[u8], limit: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return out;
    }
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        let Some(position) = memchr(needle[0], &haystack[start..]) else {
            break;
        };
        let absolute = start + position;
        if haystack
            .get(absolute..absolute + needle.len())
            .is_some_and(|window| window == needle)
        {
            out.push(absolute);
            if out.len() >= limit {
                break;
            }
        }
        start = absolute + 1;
    }
    out
}

/// Structurally validate a PE header at `offset`.
pub fn is_pe_at(bytes: &[u8], offset: usize) -> bool {
    let Some(mz) = bytes.get(offset..offset + 0x40) else {
        return false;
    };
    if &mz[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([mz[0x3C], mz[0x3D], mz[0x3E], mz[0x3F]]) as usize;
    offset
        .checked_add(e_lfanew)
        .and_then(|pe_offset| bytes.get(pe_offset..pe_offset + 4))
        .is_some_and(|signature| signature == b"PE\0\0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe_at(prefix: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; prefix + 0x80];
        bytes[prefix..prefix + 2].copy_from_slice(b"MZ");
        bytes[prefix + 0x3C..prefix + 0x40].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[prefix + 0x40..prefix + 0x44].copy_from_slice(b"PE\0\0");
        bytes
    }

    #[test]
    fn finds_zip_after_prefix() {
        let mut bytes = b"stub data".to_vec();
        bytes.extend_from_slice(b"PK\x03\x04rest of archive");
        let found = find_embedded(&bytes, 8);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 9);
        assert_eq!(found[0].kind, FileKind::Zip);
    }

    #[test]
    fn skips_offset_zero() {
        let mut bytes = b"PK\x03\x04".to_vec();
        bytes.extend_from_slice(&[0u8; 32]);
        assert!(find_embedded(&bytes, 8).is_empty());
    }

    #[test]
    fn validates_pe_before_reporting() {
        let pe = pe_at(100);
        let found = find_embedded(&pe, 8);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 100);

        let mut broken = pe;
        broken[100 + 0x40] = b'X';
        assert!(find_embedded(&broken, 8).is_empty());
    }

    #[test]
    fn respects_limit_and_ordering() {
        let mut bytes = Vec::new();
        for _ in 0..10 {
            bytes.extend_from_slice(b"AAAA\x1F\x8B\x08BBBB");
        }
        let found = find_embedded(&bytes, 3);
        assert_eq!(found.len(), 3);
        assert!(found.windows(2).all(|pair| pair[0].offset < pair[1].offset));
    }

    #[test]
    fn handles_short_input() {
        assert!(find_embedded(b"", 8).is_empty());
        assert!(find_embedded(b"MZ", 8).is_empty());
        assert!(find_embedded(b"\x7F", 8).is_empty());
    }
}
