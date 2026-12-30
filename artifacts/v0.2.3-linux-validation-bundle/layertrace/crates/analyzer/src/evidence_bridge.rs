//! Translation of analysis findings into evidence records.
//!
//! This is the single place where "what was observed" becomes "what is
//! claimed". The rules are deliberately conservative:
//! - structural facts (a parsed header, an extracted entry) are CONFIRMED;
//! - multi-indicator inferences (packing) keep the parser's PROBABLE rating;
//! - string categories and unvalidated embedded magic are UNVERIFIED.

use std::collections::BTreeMap;

use layertrace_binary_analysis::{BinaryAnalysis, BinaryFormat};
use layertrace_core::{Confidence, Diagnostic};
use layertrace_evidence::{EvidenceDraft, EvidenceError, EvidenceLedger, EvidenceType};
use layertrace_file_intelligence::{ExtensionAssessment, FileKind, FileTypeDetection};
use layertrace_layer_engine::{EmbeddedSignature, LayerNode, StoredArtifact, TransformKind};

/// Records evidence while enforcing the case-wide record cap.
pub struct EvidenceRecorder<'a> {
    ledger: &'a mut EvidenceLedger,
    diagnostics: &'a mut Vec<Diagnostic>,
    capacity_noted: bool,
}

impl<'a> EvidenceRecorder<'a> {
    pub fn new(ledger: &'a mut EvidenceLedger, diagnostics: &'a mut Vec<Diagnostic>) -> Self {
        Self {
            ledger,
            diagnostics,
            capacity_noted: false,
        }
    }

    pub fn add(&mut self, draft: EvidenceDraft) -> Option<String> {
        match self.ledger.add(draft) {
            Ok(id) => Some(id),
            Err(EvidenceError::CapacityExceeded { capacity }) => {
                if !self.capacity_noted {
                    self.capacity_noted = true;
                    self.diagnostics.push(Diagnostic::warning(
                        "LIMIT_EVIDENCE_RECORDS",
                        format!(
                            "evidence record limit ({capacity}) reached; further findings were not recorded"
                        ),
                    ));
                }
                None
            }
        }
    }

    pub fn push_diagnostic(&mut self, diagnostic: Diagnostic) {
        self.diagnostics.push(diagnostic);
    }

    pub fn into_parts(self) -> (&'a mut EvidenceLedger, &'a mut Vec<Diagnostic>) {
        (self.ledger, self.diagnostics)
    }
}

/// Record the content-based type of a root artifact.
pub fn record_file_type(
    recorder: &mut EvidenceRecorder<'_>,
    stored: &StoredArtifact,
    detection: &FileTypeDetection,
) -> Option<String> {
    let method = if detection.signature.is_some() {
        "magic-signature"
    } else {
        "content-heuristic"
    };
    let (evidence_type, description, confidence) = match detection.kind {
        FileKind::Unknown => (
            EvidenceType::FileTypeUnknown,
            format!(
                "No known signature matched ({}); the type is not assumed",
                detection.description
            ),
            Confidence::Unverified,
        ),
        kind => (
            EvidenceType::FileTypeDetected,
            format!("Detected {}: {}", kind.label(), detection.description),
            detection.confidence,
        ),
    };
    let mut draft = EvidenceDraft::new(
        stored.sha256.clone(),
        evidence_type,
        description,
        method,
        confidence,
    );
    if detection.matched_offset > 0 {
        draft = draft.with_offset(detection.matched_offset);
    }
    recorder.add(draft)
}

/// Record an extension/content mismatch, linked to the type evidence.
pub fn record_extension_mismatch(
    recorder: &mut EvidenceRecorder<'_>,
    stored: &StoredArtifact,
    assessment: &ExtensionAssessment,
    parent_evidence_id: Option<&str>,
) -> Option<String> {
    if !assessment.mismatch {
        return None;
    }
    let mut draft = EvidenceDraft::new(
        stored.sha256.clone(),
        EvidenceType::ExtensionMismatch,
        format!("Extension mismatch: {}", assessment.reason),
        "extension-cross-check",
        Confidence::Confirmed,
    );
    if let Some(parent) = parent_evidence_id {
        draft = draft.with_parent(parent);
    }
    recorder.add(draft)
}

/// Record one evidence entry per layer edge, chaining parents to children.
pub fn record_layers(
    recorder: &mut EvidenceRecorder<'_>,
    layers: &[LayerNode],
    layer_evidence: &mut BTreeMap<String, String>,
) {
    for layer in layers {
        let Some(operation) = &layer.operation else {
            continue;
        };
        let parent = layer_evidence.get(&operation.parent_layer_id).cloned();
        if let Some(draft) = layer_evidence_draft(layer, parent.as_deref()) {
            if let Some(id) = recorder.add(draft) {
                layer_evidence.insert(layer.layer_id.clone(), id);
            }
        }
    }
}

/// Draft recorded for one layer edge; shared with the graph bridge so layer
/// provenance links to the exact evidence record identifier.
pub(crate) fn layer_evidence_draft(
    layer: &LayerNode,
    parent_evidence_id: Option<&str>,
) -> Option<EvidenceDraft> {
    let operation = layer.operation.as_ref()?;
    let (evidence_type, method) = match operation.transform {
        TransformKind::ZipEntry | TransformKind::TarEntry => {
            (EvidenceType::LayerExtracted, "archive-entry-extract")
        }
        TransformKind::GzipDecompress => (EvidenceType::LayerExtracted, "gzip-inflate"),
        TransformKind::EmbeddedContainer => {
            (EvidenceType::LayerExtracted, "embedded-container-extract")
        }
        TransformKind::Base64Decode => (EvidenceType::LayerDecoded, "base64-strict-decode"),
        TransformKind::HexDecode => (EvidenceType::LayerDecoded, "hex-decode"),
    };
    let description = format!(
        "{} via {} from {} ({} -> {} bytes, confidence {})",
        layer.display_name,
        operation.transform.label(),
        operation.parent_layer_id,
        operation.input_size,
        operation.output_size,
        operation.confidence.as_str()
    );
    let mut draft = EvidenceDraft::new(
        layer.artifact_sha256.clone(),
        evidence_type,
        description,
        method,
        operation.confidence,
    );
    if let Some(offset) = operation.source_offset {
        draft = draft.with_offset(offset);
    }
    if let Some(parent) = parent_evidence_id {
        draft = draft.with_parent(parent);
    }
    Some(draft)
}

/// Record embedded signatures that were found but not extracted.
pub fn record_embedded(
    recorder: &mut EvidenceRecorder<'_>,
    embedded: &[EmbeddedSignature],
    layer_evidence: &BTreeMap<String, String>,
) {
    for candidate in embedded {
        let confidence = if candidate.validated {
            Confidence::Probable
        } else {
            Confidence::Unverified
        };
        let description = format!(
            "{} at offset {} ({}): {}",
            candidate.signature,
            candidate.source_offset,
            candidate.kind.label(),
            if candidate.validated {
                "header structurally validated, not extracted"
            } else {
                "magic bytes only, not validated"
            }
        );
        let mut draft = EvidenceDraft::new(
            candidate.artifact_sha256.clone(),
            EvidenceType::EmbeddedSignature,
            description,
            "embedded-signature-scan",
            confidence,
        )
        .with_offset(candidate.source_offset);
        if let Some(parent) = layer_evidence.get(&candidate.layer_id) {
            draft = draft.with_parent(parent.clone());
        }
        recorder.add(draft);
    }
}

/// Which structured binary finding an evidence draft belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BinaryEvidenceSlot {
    Format,
    Section(usize),
    Import,
    Export,
    Indicator(usize),
    Strings,
    Category(String),
}

/// Record the structured results of a binary analysis.
pub fn record_binary(
    recorder: &mut EvidenceRecorder<'_>,
    binary: &BinaryAnalysis,
    parent_evidence_id: Option<&str>,
) {
    for (_slot, draft) in binary_evidence_drafts(binary, parent_evidence_id) {
        recorder.add(draft);
    }
}

/// Deterministic evidence drafts for one binary analysis, in recording order.
///
/// Shared by `record_binary` and the graph bridge: the bridge recomputes the
/// content-derived evidence identifiers from the same drafts, so graph
/// findings link to the exact ledger records (or to none when recording was
/// limited).
pub(crate) fn binary_evidence_drafts(
    binary: &BinaryAnalysis,
    parent_evidence_id: Option<&str>,
) -> Vec<(BinaryEvidenceSlot, EvidenceDraft)> {
    let mut drafts: Vec<(BinaryEvidenceSlot, EvidenceDraft)> = Vec::new();
    let mut push = |slot: BinaryEvidenceSlot, mut draft: EvidenceDraft| {
        if let Some(parent) = parent_evidence_id {
            draft = draft.with_parent(parent);
        }
        drafts.push((slot, draft));
    };

    if binary.format != BinaryFormat::None {
        let method = match binary.format {
            BinaryFormat::Pe => "pe-header-parse",
            BinaryFormat::Elf => "elf-header-parse",
            BinaryFormat::MachO => "macho-header-parse",
            BinaryFormat::None => "header-parse",
        };
        push(
            BinaryEvidenceSlot::Format,
            EvidenceDraft::new(
                binary.artifact_sha256.clone(),
                EvidenceType::BinaryFormat,
                binary.summary.clone(),
                method,
                Confidence::Confirmed,
            ),
        );
    }

    for (index, section) in binary.sections.iter().enumerate() {
        if section.entropy >= 7.0 && section.file_size > 0 {
            push(
                BinaryEvidenceSlot::Section(index),
                EvidenceDraft::new(
                    binary.artifact_sha256.clone(),
                    EvidenceType::BinarySection,
                    format!(
                        "Section '{}': {} bytes at file offset 0x{:x}, virtual address 0x{:x}, entropy {:.4}, permissions {}",
                        section.name,
                        section.file_size,
                        section.file_offset,
                        section.virtual_address,
                        section.entropy,
                        permission_triplet(section.readable, section.writable, section.executable)
                    ),
                    "shannon-entropy",
                    Confidence::Confirmed,
                ),
            );
        }
    }

    if !binary.imports.is_empty() {
        let libraries: Vec<String> = binary
            .imports
            .iter()
            .take(8)
            .map(|library| {
                if library.functions.is_empty() {
                    library.library.clone()
                } else {
                    format!(
                        "{} ({} functions)",
                        library.library,
                        library.functions.len()
                    )
                }
            })
            .collect();
        let more = binary.imports.len().saturating_sub(8);
        let suffix = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        push(
            BinaryEvidenceSlot::Import,
            EvidenceDraft::new(
                binary.artifact_sha256.clone(),
                EvidenceType::ImportTable,
                format!(
                    "Imported libraries ({}): {}{}",
                    binary.imports.len(),
                    libraries.join(", "),
                    suffix
                ),
                "import-table-parse",
                Confidence::Confirmed,
            ),
        );
    }

    if !binary.exports.is_empty() {
        let names: Vec<&str> = binary
            .exports
            .iter()
            .take(6)
            .map(|symbol| symbol.name.as_str())
            .collect();
        let more = binary.exports.len().saturating_sub(names.len());
        push(
            BinaryEvidenceSlot::Export,
            EvidenceDraft::new(
                binary.artifact_sha256.clone(),
                EvidenceType::ExportTable,
                format!(
                    "Exported symbols: {}{}",
                    names.join(", "),
                    if more > 0 {
                        format!(" (+{more} more)")
                    } else {
                        String::new()
                    }
                ),
                "export-table-parse",
                Confidence::Confirmed,
            ),
        );
    }

    for (index, indicator) in binary.indicators.iter().enumerate() {
        push(
            BinaryEvidenceSlot::Indicator(index),
            EvidenceDraft::new(
                binary.artifact_sha256.clone(),
                EvidenceType::PackingIndicator,
                indicator.description.clone(),
                "packing-heuristic",
                indicator.confidence,
            ),
        );
    }

    let total_strings = binary.strings.ascii_count + binary.strings.utf16le_count;
    if total_strings > 0 {
        push(
            BinaryEvidenceSlot::Strings,
            EvidenceDraft::new(
                binary.artifact_sha256.clone(),
                EvidenceType::StringsExtracted,
                format!(
                    "Strings: {} ASCII and {} UTF-16LE extracted, {} stored{}",
                    binary.strings.ascii_count,
                    binary.strings.utf16le_count,
                    binary.strings.stored.len(),
                    if binary.strings.truncated {
                        " (storage truncated)"
                    } else {
                        ""
                    }
                ),
                "string-scan",
                Confidence::Confirmed,
            ),
        );
    }
    for (category, count) in &binary.strings.categories {
        push(
            BinaryEvidenceSlot::Category(category.clone()),
            EvidenceDraft::new(
                binary.artifact_sha256.clone(),
                EvidenceType::StringIndicator,
                format!(
                    "{count} strings matched category '{category}'; the meaning is not verified"
                ),
                "string-classifier",
                Confidence::Unverified,
            ),
        );
    }

    drafts
}

fn permission_triplet(readable: bool, writable: bool, executable: bool) -> String {
    format!(
        "{}{}{}",
        if readable { 'r' } else { '-' },
        if writable { 'w' } else { '-' },
        if executable { 'x' } else { '-' }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use layertrace_core::TOOL_VERSION;

    #[test]
    fn permission_triplets() {
        assert_eq!(permission_triplet(true, false, true), "r-x");
        assert_eq!(permission_triplet(false, true, false), "-w-");
        assert_eq!(permission_triplet(true, true, true), "rwx");
    }

    #[test]
    fn file_type_evidence_for_unknown_is_unverified() {
        let stored = StoredArtifact {
            sha256: "a".repeat(64),
            size: 3,
        };
        let detection = layertrace_file_intelligence::detect(&[0u8, 1, 2]);
        let mut ledger = EvidenceLedger::new(TOOL_VERSION);
        let mut diagnostics = Vec::new();
        let mut recorder = EvidenceRecorder::new(&mut ledger, &mut diagnostics);
        let id = record_file_type(&mut recorder, &stored, &detection).unwrap();
        let assessment = layertrace_file_intelligence::assess_extension("a.exe", &detection);
        assert!(
            record_extension_mismatch(&mut recorder, &stored, &assessment, Some(&id)).is_none()
        );
        let (ledger, _diagnostics) = recorder.into_parts();
        let record = ledger.get(&id).unwrap();
        assert_eq!(record.evidence_type, EvidenceType::FileTypeUnknown);
        assert_eq!(record.confidence, Confidence::Unverified);
    }

    #[test]
    fn extension_mismatch_is_confirmed_and_linked() {
        let stored = StoredArtifact {
            sha256: "a".repeat(64),
            size: 4,
        };
        let detection = layertrace_file_intelligence::detect(b"PK\x03\x04data");
        let assessment = layertrace_file_intelligence::assess_extension("payload.exe", &detection);
        assert!(assessment.mismatch);
        let mut ledger = EvidenceLedger::new(TOOL_VERSION);
        let mut diagnostics = Vec::new();
        let mut recorder = EvidenceRecorder::new(&mut ledger, &mut diagnostics);
        let parent = record_file_type(&mut recorder, &stored, &detection).unwrap();
        let id =
            record_extension_mismatch(&mut recorder, &stored, &assessment, Some(&parent)).unwrap();
        let (ledger, _diagnostics) = recorder.into_parts();
        let record = ledger.get(&id).unwrap();
        assert_eq!(record.evidence_type, EvidenceType::ExtensionMismatch);
        assert_eq!(record.confidence, Confidence::Confirmed);
        assert_eq!(record.parent_evidence_id.as_deref(), Some(parent.as_str()));
        assert!(ledger.verify().is_valid());
    }
}
