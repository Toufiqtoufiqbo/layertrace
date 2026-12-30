//! Versioned deterministic JSON export of an investigation graph.
//!
//! The export is an adapter over the format-neutral graph model. A future
//! STIX 2.1 adapter can consume [`InvestigationGraph`] without changing the
//! node or edge model; it would live beside this module, not inside it.

use serde::{Deserialize, Serialize};

use crate::error::{GraphError, GraphResult};
use crate::limits::GraphLimits;
use crate::model::InvestigationGraph;
use crate::validate::{ValidationIssue, ValidationReport};

/// Version of the export document schema.
pub const GRAPH_EXPORT_SCHEMA_VERSION: &str = "layertrace.graph.export.v1";

/// Description of the investigation an export came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSourceRecord {
    /// Case identifier (also recorded inside the graph).
    pub case_id: String,
    /// Report schema version.
    pub report_schema_version: String,
    /// Integrity seal of the source report, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_integrity_sha256: Option<String>,
    /// Whether the source report's seal was verified when the export was made.
    pub report_sealed: bool,
    /// Always false: this export document is not signed. Authenticity can only
    /// come from the sealed (and optionally signed) source report.
    pub authenticated: bool,
    /// Human-readable statement of the authenticity boundary.
    pub note: String,
}

impl GraphSourceRecord {
    /// Statement used for exports derived from a case report.
    pub const UNSIGNED_NOTE: &'static str =
        "the export document is unsigned; authenticity derives only from the sealed source report";

    pub fn from_case(
        case_id: impl Into<String>,
        report_schema_version: impl Into<String>,
        report_integrity_sha256: Option<String>,
        report_sealed: bool,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            report_schema_version: report_schema_version.into(),
            report_integrity_sha256,
            report_sealed,
            authenticated: false,
            note: Self::UNSIGNED_NOTE.to_string(),
        }
    }
}

/// Self-describing export document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphExport {
    pub schema_version: String,
    pub source: GraphSourceRecord,
    pub graph: InvestigationGraph,
    /// Validation snapshot taken when the export was produced. Never trusted
    /// on import: [`GraphExport::revalidate`] recomputes it.
    pub validation: ValidationReport,
}

impl GraphExport {
    /// Assemble an export and validate the graph.
    pub fn new(
        graph: InvestigationGraph,
        source: GraphSourceRecord,
        limits: &GraphLimits,
    ) -> GraphResult<Self> {
        let validation = validate_graph_and_source(&graph, &source, limits);
        let export = Self {
            schema_version: GRAPH_EXPORT_SCHEMA_VERSION.to_string(),
            source,
            graph,
            validation,
        };
        if !export.validation.valid {
            return Err(GraphError::InvalidSource(format!(
                "graph export failed validation: {}",
                export.validation.summary()
            )));
        }
        Ok(export)
    }

    /// Recompute validation for an imported export.
    pub fn revalidate(&self, limits: &GraphLimits) -> ValidationReport {
        let mut report = validate_graph_and_source(&self.graph, &self.source, limits);
        if self.schema_version != GRAPH_EXPORT_SCHEMA_VERSION {
            report.errors.push(ValidationIssue {
                code: "UNSUPPORTED_EXPORT_SCHEMA".to_string(),
                message: format!(
                    "export schema '{}' is not '{GRAPH_EXPORT_SCHEMA_VERSION}'",
                    self.schema_version
                ),
                element_id: None,
            });
            report.valid = false;
        }
        report
    }

    /// Deterministic pretty JSON.
    pub fn to_json_pretty(&self) -> GraphResult<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Parse an export document.
    pub fn from_json(text: &str) -> GraphResult<Self> {
        Ok(serde_json::from_str(text)?)
    }
}

fn validate_graph_and_source(
    graph: &InvestigationGraph,
    source: &GraphSourceRecord,
    limits: &GraphLimits,
) -> ValidationReport {
    let mut report = graph.validate(limits);
    if source.case_id != graph.case_id {
        report.errors.push(ValidationIssue {
            code: "SOURCE_CASE_MISMATCH".to_string(),
            message: format!(
                "source case id '{}' does not match graph case id '{}'",
                source.case_id, graph.case_id
            ),
            element_id: None,
        });
        report.valid = false;
    }
    if source.report_schema_version != graph.report_schema_version {
        report.errors.push(ValidationIssue {
            code: "SOURCE_SCHEMA_MISMATCH".to_string(),
            message: format!(
                "source report schema '{}' does not match graph report schema '{}'",
                source.report_schema_version, graph.report_schema_version
            ),
            element_id: None,
        });
        report.valid = false;
    }
    if source.authenticated {
        report.errors.push(ValidationIssue {
            code: "UNAUTHENTICATED_EXPORT".to_string(),
            message: "an unsigned export cannot claim authenticity".to_string(),
            element_id: None,
        });
        report.valid = false;
    }
    match &source.report_integrity_sha256 {
        Some(integrity) if !layertrace_core::is_sha256_hex(integrity) => {
            report.errors.push(ValidationIssue {
                code: "INVALID_SOURCE_INTEGRITY".to_string(),
                message: "source report integrity is not a SHA-256 hex digest".to_string(),
                element_id: None,
            });
            report.valid = false;
        }
        None if source.report_sealed => {
            report.errors.push(ValidationIssue {
                code: "MISSING_SOURCE_INTEGRITY".to_string(),
                message: "source report is marked sealed but has no integrity digest".to_string(),
                element_id: None,
            });
            report.valid = false;
        }
        _ => {}
    }
    report
}
