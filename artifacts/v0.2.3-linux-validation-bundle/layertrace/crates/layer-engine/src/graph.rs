use layertrace_core::Confidence;
use layertrace_file_intelligence::FileKind;
use serde::{Deserialize, Serialize};

/// Kind of transformation that produced a child layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransformKind {
    /// Entry extracted from a ZIP archive.
    ZipEntry,
    /// Entry extracted from a TAR archive.
    TarEntry,
    /// GZIP member decompressed.
    GzipDecompress,
    /// Base64 payload decoded.
    Base64Decode,
    /// Hex payload decoded.
    HexDecode,
    /// Container found embedded at a non-zero offset.
    EmbeddedContainer,
}

impl TransformKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ZipEntry => "zip-entry",
            Self::TarEntry => "tar-entry",
            Self::GzipDecompress => "gzip-decompress",
            Self::Base64Decode => "base64-decode",
            Self::HexDecode => "hex-decode",
            Self::EmbeddedContainer => "embedded-container",
        }
    }
}

/// The auditable edge between two layers.
///
/// This is the operation log required for every extraction or decoding:
/// original digest, output digest, transformation, sizes, confidence and the
/// parent/child layer identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerOperation {
    pub transform: TransformKind,
    pub input_sha256: String,
    pub output_sha256: String,
    pub input_size: u64,
    pub output_size: u64,
    pub confidence: Confidence,
    pub parent_layer_id: String,
    pub layer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_name: Option<String>,
}

/// A node in the layer tree: one artifact plus (except for roots) the operation
/// that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerNode {
    pub layer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_layer_id: Option<String>,
    pub depth: u32,
    pub artifact_sha256: String,
    pub size: u64,
    pub display_name: String,
    pub virtual_path: String,
    pub kind: FileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<LayerOperation>,
}

/// A signature found embedded inside an artifact but not (yet) extracted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedSignature {
    pub artifact_sha256: String,
    pub layer_id: String,
    pub source_offset: u64,
    pub kind: FileKind,
    pub signature: String,
    pub description: String,
    /// True when the header was structurally validated (e.g. a real PE),
    /// false when only the magic bytes matched.
    pub validated: bool,
}

/// Counters collected while walking layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerStats {
    pub archives_opened: u64,
    pub entries_seen: u64,
    pub entries_extracted: u64,
    pub decodes_attempted: u64,
    pub decodes_accepted: u64,
    pub embedded_candidates: u64,
    pub max_depth_reached: u32,
}

/// Peak live-memory usage recorded by the engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryReport {
    pub limit_bytes: u64,
    pub peak_live_bytes: u64,
}

/// Result of a layer analysis: the layer tree, embedded leads, bounded
/// diagnostics and statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LayerGraph {
    pub layers: Vec<LayerNode>,
    pub embedded_signatures: Vec<EmbeddedSignature>,
    pub diagnostics: Vec<layertrace_core::Diagnostic>,
    pub stats: LayerStats,
    pub memory: MemoryReport,
}
