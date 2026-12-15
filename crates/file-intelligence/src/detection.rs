use layertrace_core::Confidence;

use crate::kind::FileKind;
use crate::magic::{Signature, match_signature};

/// Result of content-based identification.
#[derive(Debug, Clone)]
pub struct FileTypeDetection {
    pub kind: FileKind,
    pub mime: Option<&'static str>,
    pub signature: Option<&'static str>,
    pub description: String,
    pub confidence: Confidence,
    pub matched_offset: u64,
}

impl FileTypeDetection {
    fn from_signature(signature: &'static Signature) -> Self {
        Self {
            kind: signature.kind,
            mime: Some(signature.mime),
            signature: Some(signature.name),
            description: format!(
                "{} signature matched at offset {}",
                signature.name, signature.offset
            ),
            confidence: Confidence::Confirmed,
            matched_offset: signature.offset as u64,
        }
    }

    fn empty() -> Self {
        Self {
            kind: FileKind::Empty,
            mime: None,
            signature: None,
            description: "zero-byte file".into(),
            confidence: Confidence::Confirmed,
            matched_offset: 0,
        }
    }

    fn unknown(description: impl Into<String>, signature: Option<&'static str>) -> Self {
        Self {
            kind: FileKind::Unknown,
            mime: None,
            signature,
            description: description.into(),
            confidence: Confidence::Unverified,
            matched_offset: 0,
        }
    }
}

/// Identify content from its bytes.
///
/// The extension is deliberately not consulted here; see
/// [`crate::assess_extension`] for the cross-check.
pub fn detect(bytes: &[u8]) -> FileTypeDetection {
    if bytes.is_empty() {
        return FileTypeDetection::empty();
    }

    if let Some(detection) = detect_pe(bytes) {
        return detection;
    }
    if let Some(detection) = detect_macho_or_java(bytes) {
        return detection;
    }
    if bytes.starts_with(b"RIFF") {
        if bytes.get(8..12) == Some(b"WEBP") {
            return FileTypeDetection {
                kind: FileKind::WebP,
                mime: Some("image/webp"),
                signature: Some("RIFF/WEBP"),
                description: "RIFF container with WEBP chunk".into(),
                confidence: Confidence::Confirmed,
                matched_offset: 0,
            };
        }
        return FileTypeDetection::unknown(
            "RIFF container without a recognized chunk type",
            Some("RIFF"),
        );
    }
    if let Some(signature) = match_signature(bytes) {
        return FileTypeDetection::from_signature(signature);
    }
    if let Some(detection) = detect_text(bytes) {
        return detection;
    }

    FileTypeDetection::unknown("no known signature matched; type is not assumed", None)
}

fn detect_pe(bytes: &[u8]) -> Option<FileTypeDetection> {
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let e_lfanew = bytes
        .get(0x3C..0x40)
        .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize);
    let has_pe_signature = e_lfanew
        .and_then(|offset| bytes.get(offset..offset.checked_add(4)?))
        .is_some_and(|window| window == b"PE\0\0");

    if has_pe_signature {
        Some(FileTypeDetection {
            kind: FileKind::Pe,
            mime: Some("application/vnd.microsoft.portable-executable"),
            signature: Some("MZ/PE"),
            description: "PE executable (MZ header with valid PE signature)".into(),
            confidence: Confidence::Confirmed,
            matched_offset: 0,
        })
    } else {
        Some(FileTypeDetection::unknown(
            "MZ header without a valid PE signature",
            Some("MZ"),
        ))
    }
}

fn detect_macho_or_java(bytes: &[u8]) -> Option<FileTypeDetection> {
    let magic = bytes.get(0..4)?;
    let thin = match magic {
        [0xFE, 0xED, 0xFA, 0xCE] => Some(("Mach-O 32-bit (big endian)", 28usize)),
        [0xCE, 0xFA, 0xED, 0xFE] => Some(("Mach-O 32-bit (little endian)", 28)),
        [0xFE, 0xED, 0xFA, 0xCF] => Some(("Mach-O 64-bit (big endian)", 32)),
        [0xCF, 0xFA, 0xED, 0xFE] => Some(("Mach-O 64-bit (little endian)", 32)),
        _ => None,
    };
    if let Some((name, header_len)) = thin {
        let complete = bytes.len() >= header_len;
        return Some(FileTypeDetection {
            kind: FileKind::MachO,
            mime: Some("application/x-mach-binary"),
            signature: Some(name),
            description: if complete {
                format!("{name} header")
            } else {
                format!("{name} magic in a truncated file")
            },
            confidence: if complete {
                Confidence::Confirmed
            } else {
                Confidence::Unverified
            },
            matched_offset: 0,
        });
    }

    if magic == [0xCA, 0xFE, 0xBA, 0xBE] {
        if is_plausible_fat_macho(bytes) {
            return Some(FileTypeDetection {
                kind: FileKind::MachO,
                mime: Some("application/x-mach-binary"),
                signature: Some("Mach-O universal (fat)"),
                description: "Mach-O universal binary with valid fat architecture table".into(),
                confidence: Confidence::Confirmed,
                matched_offset: 0,
            });
        }
        if is_plausible_java_class(bytes) {
            return Some(FileTypeDetection {
                kind: FileKind::JavaClass,
                mime: Some("application/java-vm"),
                signature: Some("CAFEBABE/Java class"),
                description: "Java class file with plausible version header".into(),
                confidence: Confidence::Probable,
                matched_offset: 0,
            });
        }
        return Some(FileTypeDetection::unknown(
            "CAFEBABE magic without a recognizable Mach-O fat or Java class header",
            Some("CAFEBABE"),
        ));
    }
    None
}

fn is_plausible_fat_macho(bytes: &[u8]) -> bool {
    let Some(raw_count) = bytes.get(4..8) else {
        return false;
    };
    let count =
        u32::from_be_bytes([raw_count[0], raw_count[1], raw_count[2], raw_count[3]]) as usize;
    if !(1..=20).contains(&count) {
        return false;
    }
    let table_end = 8 + count * 20;
    if table_end > bytes.len() {
        return false;
    }
    (0..count).all(|index| {
        let entry = 8 + index * 20;
        let offset = be_u32(bytes, entry + 8) as usize;
        let size = be_u32(bytes, entry + 12) as usize;
        offset >= table_end
            && offset
                .checked_add(size)
                .is_some_and(|end| end <= bytes.len())
    })
}

fn is_plausible_java_class(bytes: &[u8]) -> bool {
    if bytes.len() < 10 {
        return false;
    }
    let major = u16::from_be_bytes([bytes[6], bytes[7]]);
    let constant_pool_count = u16::from_be_bytes([bytes[8], bytes[9]]);
    (45..=100).contains(&major) && constant_pool_count >= 1
}

fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .map(|raw| u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
        .unwrap_or(0)
}

fn detect_text(bytes: &[u8]) -> Option<FileTypeDetection> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Some(FileTypeDetection {
            kind: FileKind::Utf16LeText,
            mime: Some("text/plain"),
            signature: Some("UTF-16LE BOM"),
            description: "UTF-16LE text (byte-order mark)".into(),
            confidence: Confidence::Confirmed,
            matched_offset: 0,
        });
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if is_textual(text) {
            return Some(FileTypeDetection {
                kind: FileKind::Utf8Text,
                mime: Some("text/plain"),
                signature: None,
                description: "valid UTF-8 with no significant control characters".into(),
                confidence: Confidence::Probable,
                matched_offset: 0,
            });
        }
    }
    if looks_like_utf16le(bytes) {
        return Some(FileTypeDetection {
            kind: FileKind::Utf16LeText,
            mime: Some("text/plain"),
            signature: None,
            description: "UTF-16LE text heuristic (printable pairs with zero high bytes)".into(),
            confidence: Confidence::Probable,
            matched_offset: 0,
        });
    }
    None
}

fn is_textual(text: &str) -> bool {
    let mut total = 0usize;
    let mut control = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\x0C') {
            control += 1;
        }
    }
    total == 0 || control * 100 <= total
}

fn looks_like_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || bytes.len() % 2 != 0 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let pairs = sample.len() / 2;
    let mut textish = 0usize;
    let mut zero_high = 0usize;
    for pair in sample.chunks_exact(2) {
        let (low, high) = (pair[0], pair[1]);
        if high == 0 {
            zero_high += 1;
            if low.is_ascii_graphic() || matches!(low, b' ' | b'\r' | b'\n' | b'\t') {
                textish += 1;
            }
        }
    }
    pairs >= 4 && textish * 100 >= pairs * 80 && zero_high * 100 >= pairs * 70
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x80];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
        bytes
    }

    #[test]
    fn detects_empty() {
        let detection = detect(&[]);
        assert_eq!(detection.kind, FileKind::Empty);
        assert_eq!(detection.confidence, Confidence::Confirmed);
    }

    #[test]
    fn detects_pe_structure_not_just_mz() {
        assert_eq!(detect(&pe_bytes()).kind, FileKind::Pe);

        let mut broken = pe_bytes();
        broken[0x40] = b'X';
        let detection = detect(&broken);
        assert_eq!(detection.kind, FileKind::Unknown);
        assert_eq!(detection.signature, Some("MZ"));
    }

    #[test]
    fn detects_elf_zip_gzip_png_pdf() {
        assert_eq!(detect(b"\x7FELF\x02\x01\x01").kind, FileKind::Elf);
        assert_eq!(detect(b"PK\x03\x04rest").kind, FileKind::Zip);
        assert_eq!(detect(b"\x1F\x8B\x08rest").kind, FileKind::Gzip);
        assert_eq!(detect(b"\x89PNG\r\n\x1A\nrest").kind, FileKind::Png);
        assert_eq!(detect(b"%PDF-1.7").kind, FileKind::Pdf);
    }

    #[test]
    fn detects_tar_at_offset_257() {
        let mut bytes = vec![0u8; 512];
        bytes[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect(&bytes).kind, FileKind::Tar);
    }

    #[test]
    fn detects_macho_thin_and_fat() {
        assert_eq!(
            detect(b"\xCF\xFA\xED\xFE\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").kind,
            FileKind::MachO
        );
        let mut fat = vec![0u8; 8 + 20];
        fat[0..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&7u32.to_be_bytes()); // cputype
        fat[16..20].copy_from_slice(&28u32.to_be_bytes()); // offset
        fat[20..24].copy_from_slice(&4u32.to_be_bytes()); // size
        fat.extend_from_slice(&[0u8; 4]);
        assert_eq!(detect(&fat).kind, FileKind::MachO);
    }

    #[test]
    fn distinguishes_java_class_from_fat_macho() {
        let mut java = vec![0u8; 16];
        java[0..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        java[4..6].copy_from_slice(&0u16.to_be_bytes());
        java[6..8].copy_from_slice(&61u16.to_be_bytes());
        java[8..10].copy_from_slice(&2u16.to_be_bytes());
        let detection = detect(&java);
        assert_eq!(detection.kind, FileKind::JavaClass);
        assert_eq!(detection.confidence, Confidence::Probable);
    }

    #[test]
    fn detects_text_and_utf16() {
        assert_eq!(detect(b"hello world\n").kind, FileKind::Utf8Text);
        assert_eq!(detect(b"\xFF\xFEh\x00i\x00").kind, FileKind::Utf16LeText);
        let utf16: Vec<u8> = "layertrace fixture"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(detect(&utf16).kind, FileKind::Utf16LeText);
    }

    #[test]
    fn unknown_binary_is_not_assumed() {
        let bytes = [0u8, 159, 146, 150, 0, 1, 2, 3, 255];
        let detection = detect(&bytes);
        assert_eq!(detection.kind, FileKind::Unknown);
        assert_eq!(detection.confidence, Confidence::Unverified);
    }

    #[test]
    fn short_inputs_do_not_panic() {
        for len in 0..64usize {
            let bytes: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let _ = detect(&bytes);
        }
        let _ = detect(b"MZ");
        let _ = detect(b"RIFF");
        let _ = detect(&[0xCA, 0xFE, 0xBA]);
        let _ = detect(&[0xCA, 0xFE, 0xBA, 0xBE]);
    }
}
