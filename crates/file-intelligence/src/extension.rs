use crate::detection::FileTypeDetection;
use crate::kind::FileKind;

/// Comparison of the filename extension with the detected content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionAssessment {
    pub extension: Option<String>,
    pub expected_kinds: Vec<FileKind>,
    pub mismatch: bool,
    pub reason: String,
}

/// Lowercased extension without the leading dot.
pub fn extension_of(name: &str) -> Option<String> {
    let trimmed = name.trim_end_matches([' ', '.']);
    let (_, ext) = trimmed.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 16 {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Cross-check the extension against the content-based detection.
///
/// A mismatch is only asserted when the content type is positively known:
/// unknown content is never used to accuse an extension.
pub fn assess_extension(name: &str, detected: &FileTypeDetection) -> ExtensionAssessment {
    let extension = extension_of(name);
    let Some(ext) = extension.clone() else {
        return ExtensionAssessment {
            extension: None,
            expected_kinds: Vec::new(),
            mismatch: false,
            reason: "filename has no usable extension".into(),
        };
    };
    let Some(expected) = expected_kinds_for(&ext) else {
        return ExtensionAssessment {
            extension: Some(ext),
            expected_kinds: Vec::new(),
            mismatch: false,
            reason: "extension is not mapped to an expected content type".into(),
        };
    };

    let expected_kinds: Vec<FileKind> = expected.to_vec();
    match detected.kind {
        FileKind::Unknown => ExtensionAssessment {
            extension: Some(ext),
            expected_kinds,
            mismatch: false,
            reason: "content type is unknown; extension not judged".into(),
        },
        FileKind::Empty => ExtensionAssessment {
            extension: Some(ext),
            expected_kinds,
            mismatch: false,
            reason: "file is empty; extension not judged".into(),
        },
        kind if expected_kinds.contains(&kind) => ExtensionAssessment {
            extension: Some(ext.clone()),
            expected_kinds,
            mismatch: false,
            reason: format!(
                "extension '.{ext}' matches detected content ({})",
                kind.label()
            ),
        },
        kind => ExtensionAssessment {
            extension: Some(ext.clone()),
            expected_kinds,
            mismatch: true,
            reason: format!(
                "extension '.{ext}' suggests a different type, but content is {}",
                kind.label()
            ),
        },
    }
}

/// Expected content types for a known extension family.
fn expected_kinds_for(extension: &str) -> Option<&'static [FileKind]> {
    use FileKind::*;
    const PE: &[FileKind] = &[Pe];
    const ELF: &[FileKind] = &[Elf];
    const MACHO: &[FileKind] = &[MachO];
    const ZIP: &[FileKind] = &[Zip];
    const TAR: &[FileKind] = &[Tar];
    const GZIP: &[FileKind] = &[Gzip];
    const TEXT: &[FileKind] = &[Utf8Text, Utf16LeText];

    Some(match extension {
        "exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "efi" | "fon" => PE,
        "elf" | "so" | "o" | "ko" => ELF,
        "dylib" | "macho" | "bundle" => MACHO,
        "zip" | "jar" | "apk" | "docx" | "xlsx" | "pptx" | "epub" | "odt" | "ods" | "odp" => ZIP,
        "tar" => TAR,
        "gz" | "tgz" => GZIP,
        "bz2" => &[Bzip2],
        "xz" => &[Xz],
        "zst" => &[Zstd],
        "7z" => &[SevenZip],
        "rar" => &[Rar],
        "pdf" => &[Pdf],
        "png" => &[Png],
        "jpg" | "jpeg" => &[Jpeg],
        "gif" => &[Gif],
        "bmp" => &[Bmp],
        "tif" | "tiff" => &[Tiff],
        "webp" => &[WebP],
        "sqlite" | "db" | "sqlite3" => &[Sqlite],
        "wasm" => &[Wasm],
        "class" => &[JavaClass],
        "txt" | "md" | "json" | "xml" | "csv" | "log" | "rs" | "py" | "js" | "html" | "htm"
        | "css" | "toml" | "yaml" | "yml" | "ini" | "cfg" | "sh" | "bat" | "cmd" | "ps1" | "c"
        | "h" | "cpp" | "hpp" | "ts" | "tsx" | "jsx" | "jsonl" => TEXT,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::detect;

    #[test]
    fn extension_parsing() {
        assert_eq!(extension_of("a.PNG"), Some("png".into()));
        assert_eq!(extension_of("archive.tar.gz"), Some("gz".into()));
        assert_eq!(extension_of("noext"), None);
        assert_eq!(extension_of("trailing."), None);
    }

    #[test]
    fn matching_extension_is_not_flagged() {
        let assessment = assess_extension("image.png", &detect(b"\x89PNG\r\n\x1A\nrest"));
        assert!(!assessment.mismatch);
        assert_eq!(assessment.extension.as_deref(), Some("png"));
    }

    #[test]
    fn disguised_extension_is_flagged() {
        let assessment = assess_extension("totally.txt.exe", &detect(b"PK\x03\x04rest"));
        assert!(assessment.mismatch);
        assert!(assessment.reason.contains("ZIP"));
    }

    #[test]
    fn unknown_content_is_not_judged() {
        let assessment = assess_extension("file.exe", &detect(&[0u8, 1, 2, 3, 255]));
        assert!(!assessment.mismatch);
        assert!(assessment.reason.contains("unknown"));
    }

    #[test]
    fn unmapped_extension_is_not_judged() {
        let assessment = assess_extension("file.weird", &detect(b"PK\x03\x04rest"));
        assert!(!assessment.mismatch);
        assert_eq!(assessment.extension.as_deref(), Some("weird"));
    }
}
