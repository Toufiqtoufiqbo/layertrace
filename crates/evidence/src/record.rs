use layertrace_core::Confidence;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Category of a recorded finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceType {
    /// A file type was identified from content.
    FileTypeDetected,
    /// No known signature matched; the type is explicitly not assumed.
    FileTypeUnknown,
    /// The filename extension contradicts the detected content.
    ExtensionMismatch,
    /// A container entry was extracted into a new artifact.
    LayerExtracted,
    /// An encoding (Base64, hex) was decoded into a new artifact.
    LayerDecoded,
    /// A container or executable signature was found embedded at an offset.
    EmbeddedSignature,
    /// An executable format was parsed.
    BinaryFormat,
    /// A section was measured (size, entropy, flags).
    BinarySection,
    /// An indicator suggesting packing, compression or obfuscation.
    PackingIndicator,
    /// An import table or needed-library list was parsed.
    ImportTable,
    /// An export table was parsed.
    ExportTable,
    /// Strings were extracted and summarized.
    StringsExtracted,
    /// A category of interesting strings was observed (meaning unverified).
    StringIndicator,
}

impl EvidenceType {
    /// Stable textual form used in evidence identifiers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FileTypeDetected => "FILE_TYPE_DETECTED",
            Self::FileTypeUnknown => "FILE_TYPE_UNKNOWN",
            Self::ExtensionMismatch => "EXTENSION_MISMATCH",
            Self::LayerExtracted => "LAYER_EXTRACTED",
            Self::LayerDecoded => "LAYER_DECODED",
            Self::EmbeddedSignature => "EMBEDDED_SIGNATURE",
            Self::BinaryFormat => "BINARY_FORMAT",
            Self::BinarySection => "BINARY_SECTION",
            Self::PackingIndicator => "PACKING_INDICATOR",
            Self::ImportTable => "IMPORT_TABLE",
            Self::ExportTable => "EXPORT_TABLE",
            Self::StringsExtracted => "STRINGS_EXTRACTED",
            Self::StringIndicator => "STRING_INDICATOR",
        }
    }
}

/// A fully identified evidence record.
///
/// Field order is part of the report schema. `evidence_id` is derived from all
/// other fields, so any modification is detectable during verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub evidence_id: String,
    pub artifact_sha256: String,
    pub evidence_type: EvidenceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    pub description: String,
    pub detection_method: String,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_evidence_id: Option<String>,
    pub tool_version: String,
}

impl EvidenceRecord {
    /// Recompute the deterministic identifier from the record content.
    pub fn computed_id(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"layertrace.evidence.v1");
        push_field(&mut hasher, self.artifact_sha256.as_bytes());
        push_field(&mut hasher, self.evidence_type.as_str().as_bytes());
        match self.source_offset {
            Some(offset) => {
                hasher.update([1u8]);
                hasher.update(offset.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        push_field(&mut hasher, self.description.as_bytes());
        push_field(&mut hasher, self.detection_method.as_bytes());
        push_field(&mut hasher, self.confidence.as_str().as_bytes());
        match &self.parent_evidence_id {
            Some(parent) => {
                hasher.update([1u8]);
                push_field(&mut hasher, parent.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        push_field(&mut hasher, self.tool_version.as_bytes());
        format!("ev-{:016x}", truncate_digest(&hasher.finalize()))
    }

    /// Whether the stored identifier matches the content.
    pub fn id_is_reproducible(&self) -> bool {
        self.evidence_id == self.computed_id()
    }
}

/// First 8 bytes of a digest as a big-endian integer.
fn truncate_digest(digest: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    for (dst, src) in bytes.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    u64::from_be_bytes(bytes)
}

/// Length-prefixed field encoding: unambiguous even when fields contain
/// separators or newlines.
fn push_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

/// An evidence record before its identifier is assigned.
#[derive(Debug, Clone)]
pub struct EvidenceDraft {
    pub artifact_sha256: String,
    pub evidence_type: EvidenceType,
    pub source_offset: Option<u64>,
    pub description: String,
    pub detection_method: String,
    pub confidence: Confidence,
    pub parent_evidence_id: Option<String>,
}

impl EvidenceDraft {
    pub fn new(
        artifact_sha256: impl Into<String>,
        evidence_type: EvidenceType,
        description: impl Into<String>,
        detection_method: impl Into<String>,
        confidence: Confidence,
    ) -> Self {
        Self {
            artifact_sha256: artifact_sha256.into(),
            evidence_type,
            source_offset: None,
            description: description.into(),
            detection_method: detection_method.into(),
            confidence,
            parent_evidence_id: None,
        }
    }

    pub fn with_offset(mut self, offset: u64) -> Self {
        self.source_offset = Some(offset);
        self
    }

    pub fn with_parent(mut self, parent: impl Into<String>) -> Self {
        self.parent_evidence_id = Some(parent.into());
        self
    }

    /// Materialize the record, computing its deterministic identifier.
    pub fn into_record(self, tool_version: &str) -> EvidenceRecord {
        let mut record = EvidenceRecord {
            evidence_id: String::new(),
            artifact_sha256: self.artifact_sha256,
            evidence_type: self.evidence_type,
            source_offset: self.source_offset,
            description: self.description,
            detection_method: self.detection_method,
            confidence: self.confidence,
            parent_evidence_id: self.parent_evidence_id,
            tool_version: tool_version.to_string(),
        };
        record.evidence_id = record.computed_id();
        record
    }
}

/// Errors raised while recording evidence.
#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("evidence ledger capacity exceeded (capacity: {capacity})")]
    CapacityExceeded { capacity: usize },
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn draft(description: &str) -> EvidenceDraft {
        EvidenceDraft::new(
            SHA,
            EvidenceType::FileTypeDetected,
            description,
            "magic-signature",
            Confidence::Confirmed,
        )
    }

    #[test]
    fn type_strings_match_serialization() {
        for ty in [
            EvidenceType::FileTypeDetected,
            EvidenceType::FileTypeUnknown,
            EvidenceType::ExtensionMismatch,
            EvidenceType::LayerExtracted,
            EvidenceType::LayerDecoded,
            EvidenceType::EmbeddedSignature,
            EvidenceType::BinaryFormat,
            EvidenceType::BinarySection,
            EvidenceType::PackingIndicator,
            EvidenceType::ImportTable,
            EvidenceType::ExportTable,
            EvidenceType::StringsExtracted,
            EvidenceType::StringIndicator,
        ] {
            let json = serde_json::to_string(&ty).unwrap();
            assert_eq!(json, format!("\"{}\"", ty.as_str()));
        }
    }

    #[test]
    fn id_is_deterministic_and_content_bound() {
        let a = draft("PE executable").into_record("0.1.0");
        let b = draft("PE executable").into_record("0.1.0");
        assert_eq!(a.evidence_id, b.evidence_id);
        assert!(a.id_is_reproducible());

        let mut tampered = a.clone();
        tampered.description = "something else".into();
        assert!(!tampered.id_is_reproducible());
        assert_ne!(tampered.computed_id(), a.evidence_id);
    }

    #[test]
    fn id_changes_with_parent_and_offset() {
        let base = draft("x").into_record("0.1.0");
        let with_parent = draft("x").with_parent("ev-1234").into_record("0.1.0");
        let with_offset = draft("x").with_offset(64).into_record("0.1.0");
        assert_ne!(base.evidence_id, with_parent.evidence_id);
        assert_ne!(base.evidence_id, with_offset.evidence_id);
        assert_ne!(with_parent.evidence_id, with_offset.evidence_id);
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        let ab = draft("ab").into_record("0.1.0");
        let a_b = EvidenceRecord {
            description: "a".into(),
            detection_method: "b".into(),
            ..ab.clone()
        };
        // Different field split, same concatenation: ids must differ.
        assert_ne!(ab.evidence_id, a_b.computed_id());
    }
}
