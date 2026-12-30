use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use layertrace_binary_analysis::analyze as analyze_binary;
use layertrace_core::{
    AnalysisLimits, Confidence, Diagnostic, REPORT_SCHEMA_VERSION, TOOL_VERSION, UtcTimestamp,
    tool_info,
};
use layertrace_evidence::EvidenceLedger;
use layertrace_file_intelligence::{assess_extension, detect};
use layertrace_layer_engine::{ArtifactSink, LayerAnalyzer};
use layertrace_reporting::Integrity;
use serde::{Deserialize, Serialize};

use crate::case::{create_case_dir, generate_case_id, validate_case_id};
use crate::error::AnalyzerError;
use crate::evidence_bridge::{
    EvidenceRecorder, record_binary, record_embedded, record_extension_mismatch, record_file_type,
    record_layers,
};
use crate::model::{
    ARTIFACTS_DIR, CaseReport, FileRecord, InputDescriptor, InputKind, MemoryBudgetRecord,
    REPORT_FILE, RootArtifact, Summary,
};
use crate::store::DiskArtifactSink;
use crate::walk::{CollectedInput, collect_input};

/// Options for a full case scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub input: PathBuf,
    pub cases_dir: PathBuf,
    pub case_id: Option<String>,
    pub limits: AnalysisLimits,
}

/// Result of a completed scan: the case identity plus the sealed report.
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub case_id: String,
    pub case_dir: PathBuf,
    pub report: CaseReport,
}

/// A scan that has been validated and whose case directory already exists.
///
/// This is the unit of work handed to the supervised worker process: it is
/// serializable so the worker does not need to re-walk the input or re-create
/// the case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedScan {
    pub case_id: String,
    pub case_dir: PathBuf,
    pub input: PathBuf,
    pub input_kind: InputKind,
    pub files: Vec<PathBuf>,
    pub files_seen: u64,
    pub initial_diagnostics: Vec<Diagnostic>,
    pub limits: AnalysisLimits,
    /// Runtime-only limit that is not serialized in `limits`.
    pub memory_budget_bytes: u64,
}

/// Validate the input, collect files and create the case directory.
pub fn prepare_scan(options: &ScanOptions) -> Result<PreparedScan, AnalyzerError> {
    let limits = options.limits.clone().sanitized();
    let metadata =
        fs::metadata(&options.input).map_err(|source| AnalyzerError::InputUnreadable {
            path: options.input.clone(),
            source,
        })?;
    let input_kind = if metadata.is_dir() {
        InputKind::Directory
    } else if metadata.is_file() {
        InputKind::File
    } else {
        return Err(AnalyzerError::UnsupportedInput(
            options.input.display().to_string(),
        ));
    };

    let collected = collect_input(&options.input, input_kind, &limits);
    let explicit = options.case_id.is_some();
    let base_id = match &options.case_id {
        Some(id) => {
            validate_case_id(id)?;
            id.clone()
        }
        None => generate_case_id(&options.input),
    };
    let (case_id, case_dir) = create_case_dir(&options.cases_dir, &base_id, explicit)?;

    Ok(PreparedScan {
        case_id,
        case_dir,
        input: options.input.clone(),
        input_kind,
        files: collected.files,
        files_seen: collected.seen,
        initial_diagnostics: collected.diagnostics,
        memory_budget_bytes: limits.memory_budget_bytes,
        limits,
    })
}

/// Run a prepared scan and write the sealed report into its case directory.
pub fn run_prepared_scan(prepared: PreparedScan) -> Result<ScanOutcome, AnalyzerError> {
    let mut limits = prepared.limits;
    limits.memory_budget_bytes = prepared.memory_budget_bytes;
    let collected = CollectedInput {
        files: prepared.files,
        seen: prepared.files_seen,
        skipped: 0,
        diagnostics: prepared.initial_diagnostics,
    };
    analyze_case(
        &prepared.case_id,
        &prepared.case_dir,
        &prepared.input,
        prepared.input_kind,
        collected,
        &limits,
    )
}

/// Analyze a file or directory and persist a verifiable case.
pub fn scan(options: &ScanOptions) -> Result<ScanOutcome, AnalyzerError> {
    let prepared = prepare_scan(options)?;
    let case_dir = prepared.case_dir.clone();
    match run_prepared_scan(prepared) {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            // Do not leave a half-written case behind on fatal errors.
            let _ = fs::remove_dir_all(&case_dir);
            Err(error)
        }
    }
}

fn analyze_case(
    case_id: &str,
    case_dir: &Path,
    input: &Path,
    input_kind: InputKind,
    collected: CollectedInput,
    limits: &AnalysisLimits,
) -> Result<ScanOutcome, AnalyzerError> {
    let mut sink = DiskArtifactSink::new(
        case_dir.join(ARTIFACTS_DIR),
        limits.max_total_extracted,
        limits.max_input_file_size,
    )?;
    let mut ledger =
        EvidenceLedger::new(TOOL_VERSION).with_capacity(limits.max_evidence_records as usize);
    let mut diagnostics = collected.diagnostics.clone();
    let mut recorder = EvidenceRecorder::new(&mut ledger, &mut diagnostics);
    let mut layer_evidence: BTreeMap<String, String> = BTreeMap::new();
    let mut roots: Vec<RootArtifact> = Vec::new();
    let mut files: Vec<FileRecord> = Vec::new();
    let mut binaries = Vec::new();
    let mut input_bytes = 0u64;
    let mut files_analyzed = 0u64;
    let mut analyzed_binary_shas: HashSet<String> = HashSet::new();

    let mut engine = LayerAnalyzer::new(&mut sink, limits.clone());

    for path in &collected.files {
        let display_path = path.to_string_lossy().into_owned();
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                recorder.push_diagnostic(Diagnostic::warning(
                    "INPUT_METADATA_ERROR",
                    format!("cannot stat '{display_path}': {error}"),
                ));
                continue;
            }
        };
        if metadata.len() > limits.memory_budget_bytes {
            recorder.push_diagnostic(Diagnostic::warning(
                "LIMIT_MEMORY_BUDGET",
                format!(
                    "'{display_path}' is {} bytes, over the {} byte live memory budget; skipped",
                    metadata.len(),
                    limits.memory_budget_bytes
                ),
            ));
            continue;
        }
        if metadata.len() > limits.max_input_file_size {
            recorder.push_diagnostic(Diagnostic::warning(
                "LIMIT_INPUT_FILE_SIZE",
                format!(
                    "'{display_path}' is {} bytes, over the {} byte input limit; skipped",
                    metadata.len(),
                    limits.max_input_file_size
                ),
            ));
            continue;
        }
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                recorder.push_diagnostic(Diagnostic::warning(
                    "INPUT_READ_ERROR",
                    format!("cannot read '{display_path}': {error}"),
                ));
                continue;
            }
        };
        // Re-check after reading: the file may have grown since metadata.
        if bytes.len() as u64 > limits.max_input_file_size {
            recorder.push_diagnostic(Diagnostic::warning(
                "LIMIT_INPUT_FILE_SIZE",
                format!(
                    "'{display_path}' grew to {} bytes, over the {} byte input limit; skipped",
                    bytes.len(),
                    limits.max_input_file_size
                ),
            ));
            continue;
        }
        if bytes.len() as u64 > limits.memory_budget_bytes {
            recorder.push_diagnostic(Diagnostic::warning(
                "LIMIT_MEMORY_BUDGET",
                format!(
                    "'{display_path}' grew to {} bytes, over the {} byte live memory budget; skipped",
                    bytes.len(),
                    limits.memory_budget_bytes
                ),
            ));
            continue;
        }

        let detection = detect(&bytes);
        let extension_assessment = assess_extension(&display_path, &detection);
        let Some((layer_id, stored)) = engine.add_root_bytes(&bytes, &display_path, detection.kind)
        else {
            continue;
        };
        input_bytes += bytes.len() as u64;
        files_analyzed += 1;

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

        files.push(FileRecord {
            artifact_sha256: stored.sha256.clone(),
            layer_id: layer_id.clone(),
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
        });

        // Identical artifacts are analyzed once: the `binaries` array is keyed
        // by artifact digest, and repeating the analysis only burns CPU/memory.
        if detection.kind.is_executable() && analyzed_binary_shas.insert(stored.sha256.clone()) {
            let binary = analyze_binary(&bytes, &stored.sha256, limits);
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
            binaries.push(binary);
        }

        roots.push(RootArtifact {
            ordinal: roots.len() as u64 + 1,
            path: display_path,
            layer_id,
            artifact_sha256: stored.sha256,
            size: stored.size,
            kind: detection.kind,
            evidence_id,
        });
    }

    let graph = engine.finish();
    let store_stats = sink.stats();
    for diagnostic in &graph.diagnostics {
        recorder.push_diagnostic(diagnostic.clone());
    }
    record_layers(&mut recorder, &graph.layers, &mut layer_evidence);
    record_embedded(&mut recorder, &graph.embedded_signatures, &layer_evidence);

    let (ledger, diagnostics) = recorder.into_parts();
    let ledger = std::mem::take(ledger);
    let diagnostics = std::mem::take(diagnostics);

    let count = |confidence: Confidence| {
        ledger
            .records
            .iter()
            .filter(|record| record.confidence == confidence)
            .count() as u64
    };
    let truncated_or_limited = diagnostics.iter().any(|diagnostic| {
        diagnostic.code.starts_with("LIMIT_")
            || diagnostic.code.contains("BOMB")
            || diagnostic.code.contains("TRUNCATED")
    }) || collected.seen > files_analyzed;

    let summary = Summary {
        files_analyzed,
        layers: graph.layers.len() as u64,
        extracted_artifacts: graph
            .layers
            .iter()
            .filter(|layer| layer.operation.is_some())
            .count() as u64,
        evidence_records: ledger.len() as u64,
        confirmed: count(Confidence::Confirmed),
        probable: count(Confidence::Probable),
        unverified: count(Confidence::Unverified),
        diagnostics: diagnostics.len() as u64,
        input_bytes,
        stored_bytes: store_stats.total_bytes,
        truncated_or_limited,
    };

    let operations = graph
        .layers
        .iter()
        .filter_map(|layer| layer.operation.clone())
        .collect();

    let mut report = CaseReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        tool: tool_info(),
        case_id: case_id.to_string(),
        generated_at: UtcTimestamp::now().rfc3339(),
        input: InputDescriptor {
            path: input.to_string_lossy().into_owned(),
            kind: input_kind,
            files_seen: collected.seen,
            files_analyzed,
            files_skipped: collected.seen.saturating_sub(files_analyzed),
        },
        limits: limits.clone(),
        roots,
        files,
        layers: graph.layers,
        embedded_signatures: graph.embedded_signatures,
        binaries,
        evidence: ledger,
        operations,
        diagnostics,
        summary,
        memory: Some(MemoryBudgetRecord {
            limit_bytes: graph.memory.limit_bytes,
            peak_live_bytes: graph.memory.peak_live_bytes,
            enforcement: "checked before each extraction/decoding allocation; simultaneous parent and child buffers are counted"
                .into(),
        }),
        graph: None,
        integrity: Integrity::empty(),
    };
    // Build and validate the derived evidence graph before sealing, so the
    // graph is covered by the report seal (and any detached signature).
    let evidence_graph = crate::graph_bridge::build_case_graph(&report).map_err(|error| {
        AnalyzerError::AnalysisFailed(format!("evidence graph construction failed: {error}"))
    })?;
    report.graph = Some(evidence_graph);
    report.seal()?;
    layertrace_reporting::write_json_file(&case_dir.join(REPORT_FILE), &report)?;

    Ok(ScanOutcome {
        case_id: case_id.to_string(),
        case_dir: case_dir.to_path_buf(),
        report,
    })
}
