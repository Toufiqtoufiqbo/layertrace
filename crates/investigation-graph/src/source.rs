//! Neutral input facts for graph construction.
//!
//! The analyzer maps a `CaseReport` into these structures; the graph crate
//! never depends on the analyzer, report or binary-parser models. Every fact
//! carries only data that already exists in the investigation record.

use std::collections::BTreeMap;

use layertrace_core::{Confidence, ToolInfo};
use serde::{Deserialize, Serialize};

/// Everything needed to build one investigation graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationSource {
    pub case_id: String,
    pub report_schema_version: String,
    pub tool: ToolInfo,
    #[serde(default)]
    pub roots: Vec<RootArtifactFact>,
    #[serde(default)]
    pub files: Vec<FileFact>,
    #[serde(default)]
    pub layers: Vec<LayerFact>,
    #[serde(default)]
    pub evidence: Vec<EvidenceFact>,
    #[serde(default)]
    pub binaries: Vec<BinaryFact>,
}

impl Default for InvestigationSource {
    fn default() -> Self {
        Self {
            case_id: String::new(),
            report_schema_version: String::new(),
            tool: ToolInfo {
                name: String::new(),
                version: String::new(),
            },
            roots: Vec::new(),
            files: Vec::new(),
            layers: Vec::new(),
            evidence: Vec::new(),
            binaries: Vec::new(),
        }
    }
}

/// One root input artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootArtifactFact {
    pub ordinal: u64,
    pub layer_id: String,
    pub artifact_sha256: String,
    pub size: u64,
    /// Serialized file kind (e.g. `ZIP`).
    pub file_kind: String,
    pub evidence_id: String,
}

/// One file record (used for artifact origin and root-layer confidence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFact {
    pub artifact_sha256: String,
    pub layer_id: String,
    pub size: u64,
    pub file_kind: String,
    pub detection_confidence: Confidence,
}

/// One layer occurrence with its optional operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerFact {
    pub layer_id: String,
    #[serde(default)]
    pub parent_layer_id: Option<String>,
    pub depth: u32,
    pub artifact_sha256: String,
    pub size: u64,
    /// Serialized file kind.
    pub file_kind: String,
    #[serde(default)]
    pub operation: Option<OperationFact>,
    #[serde(default)]
    pub detection_confidence: Option<Confidence>,
    /// Evidence records that directly support this layer's operation.
    #[serde(default)]
    pub supporting_evidence_ids: Vec<String>,
}

/// One extraction or decoding operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationFact {
    /// Transformation label (`zip-entry`, `base64-decode`, ...).
    pub transform: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub input_size: u64,
    pub output_size: u64,
    pub confidence: Confidence,
    pub parent_layer_id: String,
    pub layer_id: String,
    #[serde(default)]
    pub source_offset: Option<u64>,
    #[serde(default)]
    pub entry_name: Option<String>,
}

/// One evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceFact {
    pub evidence_id: String,
    pub artifact_sha256: String,
    /// Serialized evidence type (e.g. `LAYER_EXTRACTED`).
    pub evidence_type: String,
    #[serde(default)]
    pub source_offset: Option<u64>,
    pub description: String,
    pub detection_method: String,
    pub confidence: Confidence,
    #[serde(default)]
    pub parent_evidence_id: Option<String>,
}

/// One binary analysis and its structured findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryFact {
    pub artifact_sha256: String,
    /// Serialized format (`PE`, `ELF`, `MACH_O`, `NONE`).
    pub format: String,
    pub summary: String,
    /// Evidence record for the parsed format, when one exists.
    #[serde(default)]
    pub format_evidence_id: Option<String>,
    #[serde(default)]
    pub sections: Vec<SectionFact>,
    #[serde(default)]
    pub imports: Vec<ImportFact>,
    #[serde(default)]
    pub exports: Vec<ExportFact>,
    #[serde(default)]
    pub indicators: Vec<IndicatorFact>,
    #[serde(default)]
    pub strings: Option<StringsFact>,
}

/// One parsed binary section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionFact {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    /// Entropy scaled by 10,000 (an exact integer keeps facts `Eq` and
    /// platform-independent); rendered as `{:.4}` in metadata.
    pub entropy_scaled: u64,
    pub executable: bool,
    pub writable: bool,
    pub readable: bool,
    /// Matching section evidence record, when one exists.
    #[serde(default)]
    pub evidence_id: Option<String>,
}

/// One imported library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFact {
    pub library: String,
    pub function_count: u64,
    pub truncated: bool,
    #[serde(default)]
    pub evidence_id: Option<String>,
}

/// One exported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFact {
    pub name: String,
    pub ordinal: u32,
    pub address: u64,
    #[serde(default)]
    pub evidence_id: Option<String>,
}

/// One heuristic indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorFact {
    pub code: String,
    pub description: String,
    pub confidence: Confidence,
    #[serde(default)]
    pub evidence_id: Option<String>,
}

/// String-extraction summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsFact {
    pub ascii_count: u64,
    pub utf16le_count: u64,
    pub stored: u64,
    pub truncated: bool,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub categories: BTreeMap<String, StringCategoryFact>,
}

/// One structured binary-finding fact produced by the similarity engine.
///
/// Similarity facts are materialized as existing `BINARY_FINDING` nodes (with
/// the existing `INDICATOR` finding type) plus existing `ANALYZED_BY`,
/// `LOCATED_IN` and optional `SUPPORTED_BY` edges. This preserves the graph
/// schema and every validation invariant without adding a new node type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarityFindingFact {
    /// Artifact this finding is anchored to (must already be collected).
    pub artifact_sha256: String,
    /// Deterministic subtype, e.g. `similarity_fingerprint`.
    pub subtype: String,
    pub confidence: Confidence,
    /// Bounded structured metadata (the builder inserts `finding_subtype`).
    pub metadata: BTreeMap<String, String>,
    /// Optional comparison evidence node that supports this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}

/// One classified string category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringCategoryFact {
    pub count: u64,
    #[serde(default)]
    pub evidence_id: Option<String>,
}
