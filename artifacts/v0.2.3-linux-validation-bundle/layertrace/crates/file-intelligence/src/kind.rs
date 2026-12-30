use serde::{Deserialize, Serialize};

/// Content type as determined from bytes, never from the filename alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileKind {
    /// Zero-byte input.
    Empty,
    /// No known signature matched and the content is not text. Never assumed.
    Unknown,

    // Executables
    Pe,
    Elf,
    MachO,

    // Containers
    Zip,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    SevenZip,
    Rar,

    // Documents and media
    Pdf,
    Png,
    Jpeg,
    Gif,
    Bmp,
    Tiff,
    WebP,
    Sqlite,
    Wasm,
    JavaClass,

    // Text
    Utf8Text,
    Utf16LeText,
}

impl FileKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Unknown => "unknown",
            Self::Pe => "PE",
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Zip => "ZIP",
            Self::Tar => "TAR",
            Self::Gzip => "GZIP",
            Self::Bzip2 => "BZIP2",
            Self::Xz => "XZ",
            Self::Zstd => "Zstandard",
            Self::SevenZip => "7-Zip",
            Self::Rar => "RAR",
            Self::Pdf => "PDF",
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
            Self::Gif => "GIF",
            Self::Bmp => "BMP",
            Self::Tiff => "TIFF",
            Self::WebP => "WebP",
            Self::Sqlite => "SQLite",
            Self::Wasm => "WebAssembly",
            Self::JavaClass => "Java class",
            Self::Utf8Text => "UTF-8 text",
            Self::Utf16LeText => "UTF-16LE text",
        }
    }

    /// Containers the layer engine can open.
    pub fn is_archive(self) -> bool {
        matches!(self, Self::Zip | Self::Tar | Self::Gzip)
    }

    /// Native executable formats analyzed by the binary module.
    pub fn is_executable(self) -> bool {
        matches!(self, Self::Pe | Self::Elf | Self::MachO)
    }

    pub fn is_text(self) -> bool {
        matches!(self, Self::Utf8Text | Self::Utf16LeText)
    }

    /// A binary format with a recognized structure (as opposed to unknown
    /// bytes, an empty file or plain text).
    pub fn is_structured_binary(self) -> bool {
        !matches!(
            self,
            Self::Unknown | Self::Empty | Self::Utf8Text | Self::Utf16LeText
        )
    }
}
