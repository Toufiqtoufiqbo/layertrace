use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use layertrace_binary_analysis::{BinaryAnalysis, analyze as analyze_binary};
use layertrace_core::{AnalysisLimits, Diagnostic, TOOL_VERSION};
use layertrace_evidence::EvidenceLedger;
use layertrace_file_intelligence::{assess_extension, detect};
use layertrace_layer_engine::{EmbeddedSignature, LayerAnalyzer, LayerNode};

use crate::error::AnalyzerError;
use crate::evidence_bridge::{
    EvidenceRecorder, record_binary, record_embedded, record_extension_mismatch, record_file_type,
    record_layers,
};
use crate::model::FileRecord;
use crate::store::DiskArtifactSink;

/// Single-file analysis result. Nothing is persisted: the temporary artifact
/// store is deleted before returning.
#[derive(Debug, serde::Serialize)]
pub struct Inspection {
    pub path: String,
    pub file: FileRecord,
    pub layers: Vec<LayerNode>,
    pub embedded_signatures: Vec<EmbeddedSignature>,
    pub binary: Option<BinaryAnalysis>,
    pub evidence: EvidenceLedger,
    pub diagnostics: Vec<Diagnostic>,
    pub limits: AnalysisLimits,
    pub memory: layertrace_layer_engine::MemoryReport,
}

/// Analyze one file without creating a case.
pub fn inspect(path: &Path, limits: &AnalysisLimits) -> Result<Inspection, AnalyzerError> {
    let limits = limits.clone().sanitized();
    let metadata = fs::metadata(path).map_err(|source| AnalyzerError::InputUnreadable {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(AnalyzerError::UnsupportedInput(path.display().to_string()));
    }
    if metadata.len() > limits.max_input_file_size {
        return Err(AnalyzerError::InputTooLarge {
            path: path.to_path_buf(),
            size: metadata.len(),
            limit: limits.max_input_file_size,
        });
    }
    if metadata.len() > limits.memory_budget_bytes {
        return Err(AnalyzerError::InputTooLarge {
            path: path.to_path_buf(),
            size: metadata.len(),
            limit: limits.memory_budget_bytes,
        });
    }
    let bytes = fs::read(path).map_err(|source| AnalyzerError::InputUnreadable {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.len() as u64 > limits.max_input_file_size {
        return Err(AnalyzerError::InputTooLarge {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            limit: limits.max_input_file_size,
        });
    }
    if bytes.len() as u64 > limits.memory_budget_bytes {
        return Err(AnalyzerError::InputTooLarge {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            limit: limits.memory_budget_bytes,
        });
    }

    let workspace = tempfile::Builder::new()
        .prefix("layertrace-inspect-")
        .tempdir()?;
    let mut sink = DiskArtifactSink::new(
        workspace.path().join("artifacts"),
        limits.max_total_extracted,
        limits.max_input_file_size,
    )?;
    let mut ledger =
        EvidenceLedger::new(TOOL_VERSION).with_capacity(limits.max_evidence_records as usize);
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let display_path = path.to_string_lossy().into_owned();
    let detection = detect(&bytes);
    let extension_assessment = assess_extension(&display_path, &detection);

    let mut engine = LayerAnalyzer::new(&mut sink, limits.clone());
    let root = engine.add_root_bytes(&bytes, &display_path, detection.kind);
    let graph = engine.finish();
    let Some((layer_id, stored)) = root else {
        return Err(AnalyzerError::AnalysisFailed(
            "root artifact could not be stored within the configured limits".into(),
        ));
    };

    let mut recorder = EvidenceRecorder::new(&mut ledger, &mut diagnostics);
    for diagnostic in &graph.diagnostics {
        recorder.push_diagnostic(diagnostic.clone());
    }
    let mut layer_evidence: BTreeMap<String, String> = BTreeMap::new();
    let evidence_id = record_file_type(&mut recorder, &stored, &detection).unwrap_or_default();
    if !evidence_id.is_empty() {
        record_extension_mismatch(
            &mut recorder,
            &stored,
            &extension_assessment,
            Some(&evidence_id),
        );
        layer_evidence.insert(layer_id.clone(), evidence_id.clone());
    }

    let binary = if detection.kind.is_executable() {
        let binary = analyze_binary(&bytes, &stored.sha256, &limits);
        for diagnostic in &binary.diagnostics {
            recorder.push_diagnostic(diagnostic.clone());
        }
        record_binary(
            &mut recorder,
            &binary,
            if evidence_id.is_empty() {
                None
            } else {
                Some(&evidence_id)
            },
        );
        Some(binary)
    } else {
        None
    };

    record_layers(&mut recorder, &graph.layers, &mut layer_evidence);
    record_embedded(&mut recorder, &graph.embedded_signatures, &layer_evidence);

    let (ledger, diagnostics) = recorder.into_parts();
    let ledger = std::mem::take(ledger);
    let diagnostics = std::mem::take(diagnostics);

    let file = FileRecord {
        artifact_sha256: stored.sha256.clone(),
        layer_id,
        path: display_path.clone(),
        size: stored.size,
        kind: detection.kind,
        mime: detection.mime.map(str::to_string),
        signature: detection.signature.map(str::to_string),
        detection_description: detection.description.clone(),
        detection_confidence: detection.confidence,
        extension: extension_assessment.extension.clone(),
        extension_mismatch: extension_assessment.mismatch,
        extension_note: Some(extension_assessment.reason.clone()),
        modified_unix: metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs()),
        readonly: Some(metadata.permissions().readonly()),
    };

    Ok(Inspection {
        path: display_path,
        file,
        layers: graph.layers,
        embedded_signatures: graph.embedded_signatures,
        binary,
        evidence: ledger,
        diagnostics,
        limits,
        memory: graph.memory,
    })
}
