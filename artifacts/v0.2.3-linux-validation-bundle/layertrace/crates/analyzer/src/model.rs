//! The persisted case report schema (JSON, `layertrace.report.v1`).

use std::collections::BTreeSet;

use layertrace_binary_analysis::BinaryAnalysis;
use layertrace_core::{AnalysisLimits, Confidence, Diagnostic, ToolInfo};
use layertrace_evidence::EvidenceLedger;
use layertrace_file_intelligence::FileKind;
use layertrace_investigation_graph::InvestigationGraph;
use layertrace_layer_engine::{EmbeddedSignature, LayerNode, LayerOperation};
use layertrace_reporting::{Integrity, ReportError, compute_integrity, verify_integrity};
use serde::{Deserialize, Serialize};

/// Case directory layout.
pub const REPORT_FILE: &str = "report.json";
pub const ARTIFACTS_DIR: &str = "artifacts";
/// Optional detached Ed25519 signature over the report.
pub const SIGNATURE_FILE: &str = "report.sig.json";
/// Written instead of a report when the supervised analysis times out.
pub const TIMEOUT_FILE: &str = "timeout.json";
/// Written instead of a report when the worker is terminated by an OS limit.
pub const FAILURE_FILE: &str = "failure.json";

/// Whether the scanned input was a single file or a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InputKind {
    File,
    Directory,
}

/// Description of what was scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputDescriptor {
    pub path: String,
    pub kind: InputKind,
    pub files_seen: u64,
    pub files_analyzed: u64,
    pub files_skipped: u64,
}

/// One root artifact (an input file) and the layer/evidence identifiers it
/// anchors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RootArtifact {
    pub ordinal: u64,
    pub path: String,
    pub layer_id: String,
    pub artifact_sha256: String,
    pub size: u64,
    pub kind: FileKind,
    pub evidence_id: String,
}

/// File intelligence for one root artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileRecord {
    pub artifact_sha256: String,
    pub layer_id: String,
    pub path: String,
    pub size: u64,
    pub kind: FileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub detection_description: String,
    pub detection_confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    pub extension_mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readonly: Option<bool>,
}

/// Aggregate counters for quick triage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub files_analyzed: u64,
    pub layers: u64,
    pub extracted_artifacts: u64,
    pub evidence_records: u64,
    pub confirmed: u64,
    pub probable: u64,
    pub unverified: u64,
    pub diagnostics: u64,
    pub input_bytes: u64,
    pub stored_bytes: u64,
    pub truncated_or_limited: bool,
}

/// Record of the live-memory budget applied to a case (0.1.2+ reports only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBudgetRecord {
    pub limit_bytes: u64,
    pub peak_live_bytes: u64,
    pub enforcement: String,
}

/// Record written into a case directory when the watchdog terminates the
/// analysis. No `report.json` is produced, so a timed-out case can never look
/// like a complete one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutRecord {
    pub code: String,
    pub message: String,
    pub case_id: String,
    pub timeout_ms: u64,
    pub elapsed_ms: u64,
    pub worker_pid: u32,
    pub artifacts_preserved: u64,
    pub worker_stderr_tail: String,
    pub tool_version: String,
    pub recorded_at: String,
    /// OS-level limits in force (0.1.3+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_memory_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_active_process_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_cpu_time_limit_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_peak_process_memory: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_peak_job_memory: Option<u64>,
    /// Machine-readable reason (`WALL_CLOCK_TIMEOUT` in 0.1.3+).
    #[serde(default)]
    pub termination_reason: String,
}

/// Record written when the worker is terminated by an OS resource limit
/// (memory or CPU time). Also replaces a report that raced with termination.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureRecord {
    pub code: String,
    /// `MEMORY_LIMIT` or `CPU_TIME_LIMIT`.
    pub reason: String,
    pub message: String,
    pub case_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub worker_pid: u32,
    pub os_memory_limit_bytes: u64,
    pub os_active_process_limit: u32,
    pub os_cpu_time_limit_ms: u64,
    pub job_peak_process_memory: u64,
    pub job_peak_job_memory: u64,
    pub job_total_user_time_100ns: u64,
    pub artifacts_preserved: u64,
    pub tool_version: String,
    pub recorded_at: String,
}

/// Complete, self-describing case report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub case_id: String,
    pub generated_at: String,
    pub input: InputDescriptor,
    pub limits: AnalysisLimits,
    pub roots: Vec<RootArtifact>,
    pub files: Vec<FileRecord>,
    pub layers: Vec<LayerNode>,
    pub embedded_signatures: Vec<EmbeddedSignature>,
    pub binaries: Vec<BinaryAnalysis>,
    pub evidence: EvidenceLedger,
    pub operations: Vec<LayerOperation>,
    pub diagnostics: Vec<Diagnostic>,
    pub summary: Summary,
    /// Live-memory budget and peak (absent in reports before 0.1.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryBudgetRecord>,
    /// Deterministic evidence graph derived from this report (absent in
    /// reports before 0.2.0). When present it is covered by the report seal
    /// and any detached signature, and verification cross-checks it against
    /// the report content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph: Option<InvestigationGraph>,
    pub integrity: Integrity,
}

impl CaseReport {
    /// Compute and store the integrity digest.
    ///
    /// The digest covers the JSON serialization of this report with
    /// `integrity.value` cleared, so it commits to every other field.
    pub fn seal(&mut self) -> Result<(), ReportError> {
        self.integrity.value.clear();
        self.integrity.value = compute_integrity(&self)?;
        Ok(())
    }

    /// Recompute the integrity digest and compare it with the stored one.
    pub fn integrity_valid(&self) -> Result<bool, ReportError> {
        let mut copy = self.clone();
        copy.integrity.value.clear();
        verify_integrity(&copy, &self.integrity)
    }

    /// Flatten layer edges into the explicit operation log.
    pub fn rebuild_operations(&mut self) {
        self.operations = self
            .layers
            .iter()
            .filter_map(|layer| layer.operation.clone())
            .collect();
    }

    /// Every artifact digest referenced by a layer or an evidence record.
    pub fn referenced_artifact_sha256(&self) -> BTreeSet<&str> {
        let mut referenced: BTreeSet<&str> = self
            .layers
            .iter()
            .map(|layer| layer.artifact_sha256.as_str())
            .collect();
        referenced.extend(self.evidence.artifact_sha256s());
        referenced
    }
}
