//! Static signature table.
//!
//! Each entry is a fixed byte pattern at a fixed offset. Formats that need
//! structural validation (PE, Mach-O, Java class, WebP) are handled in
//! [`crate::detection`] instead of being trusted from a magic number alone.

use crate::kind::FileKind;

#[derive(Debug, Clone, Copy)]
pub struct Signature {
    pub name: &'static str,
    pub offset: usize,
    pub magic: &'static [u8],
    pub kind: FileKind,
    pub mime: &'static str,
}

pub const SIGNATURES: &[Signature] = &[
    Signature {
        name: "ELF",
        offset: 0,
        magic: b"\x7FELF",
        kind: FileKind::Elf,
        mime: "application/x-elf",
    },
    Signature {
        name: "ZIP local header",
        offset: 0,
        magic: b"PK\x03\x04",
        kind: FileKind::Zip,
        mime: "application/zip",
    },
    Signature {
        name: "ZIP end of central directory (empty archive)",
        offset: 0,
        magic: b"PK\x05\x06",
        kind: FileKind::Zip,
        mime: "application/zip",
    },
    Signature {
        name: "ZIP spanned marker",
        offset: 0,
        magic: b"PK\x06\x06",
        kind: FileKind::Zip,
        mime: "application/zip",
    },
    Signature {
        name: "GZIP",
        offset: 0,
        magic: b"\x1F\x8B",
        kind: FileKind::Gzip,
        mime: "application/gzip",
    },
    Signature {
        name: "BZIP2",
        offset: 0,
        magic: b"BZh",
        kind: FileKind::Bzip2,
        mime: "application/x-bzip2",
    },
    Signature {
        name: "XZ",
        offset: 0,
        magic: b"\xFD7zXZ\x00",
        kind: FileKind::Xz,
        mime: "application/x-xz",
    },
    Signature {
        name: "Zstandard",
        offset: 0,
        magic: b"\x28\xB5\x2F\xFD",
        kind: FileKind::Zstd,
        mime: "application/zstd",
    },
    Signature {
        name: "7-Zip",
        offset: 0,
        magic: b"7z\xBC\xAF\x27\x1C",
        kind: FileKind::SevenZip,
        mime: "application/x-7z-compressed",
    },
    Signature {
        name: "RAR",
        offset: 0,
        magic: b"Rar!\x1A\x07",
        kind: FileKind::Rar,
        mime: "application/vnd.rar",
    },
    Signature {
        name: "PDF",
        offset: 0,
        magic: b"%PDF-",
        kind: FileKind::Pdf,
        mime: "application/pdf",
    },
    Signature {
        name: "PNG",
        offset: 0,
        magic: b"\x89PNG\r\n\x1A\n",
        kind: FileKind::Png,
        mime: "image/png",
    },
    Signature {
        name: "JPEG",
        offset: 0,
        magic: b"\xFF\xD8\xFF",
        kind: FileKind::Jpeg,
        mime: "image/jpeg",
    },
    Signature {
        name: "GIF87a",
        offset: 0,
        magic: b"GIF87a",
        kind: FileKind::Gif,
        mime: "image/gif",
    },
    Signature {
        name: "GIF89a",
        offset: 0,
        magic: b"GIF89a",
        kind: FileKind::Gif,
        mime: "image/gif",
    },
    Signature {
        name: "BMP",
        offset: 0,
        magic: b"BM",
        kind: FileKind::Bmp,
        mime: "image/bmp",
    },
    Signature {
        name: "TIFF (little endian)",
        offset: 0,
        magic: b"II*\x00",
        kind: FileKind::Tiff,
        mime: "image/tiff",
    },
    Signature {
        name: "TIFF (big endian)",
        offset: 0,
        magic: b"MM\x00*",
        kind: FileKind::Tiff,
        mime: "image/tiff",
    },
    Signature {
        name: "SQLite database",
        offset: 0,
        magic: b"SQLite format 3\x00",
        kind: FileKind::Sqlite,
        mime: "application/vnd.sqlite3",
    },
    Signature {
        name: "WebAssembly",
        offset: 0,
        magic: b"\x00asm",
        kind: FileKind::Wasm,
        mime: "application/wasm",
    },
    Signature {
        name: "TAR (ustar)",
        offset: 257,
        magic: b"ustar",
        kind: FileKind::Tar,
        mime: "application/x-tar",
    },
];

/// Return the first table signature matching `bytes`.
pub fn match_signature(bytes: &[u8]) -> Option<&'static Signature> {
    SIGNATURES.iter().find(|signature| {
        bytes
            .get(signature.offset..signature.offset + signature.magic.len())
            .is_some_and(|window| window == signature.magic)
    })
}
