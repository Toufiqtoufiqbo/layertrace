//! `layertrace graph` subcommands: deterministic, bounded views over a
//! sealed case report. None of these commands modifies a case directory,
//! accesses the network or executes analyzed content.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use clap::Subcommand;
use layertrace_analyzer::{
    CaseReport, build_case_graph, graph_limits_for_report, load_case, source_from_report,
};
use layertrace_core::is_sha256_hex;
use layertrace_investigation_graph::{
    ArtifactNode, BinaryFindingNode, EvidenceNode, GraphBuilder, GraphExport, GraphLimits,
    GraphSourceRecord, InvestigationGraph, NodeType, OperationNode, PathStep, QueryResult,
    RelationshipType, ValidationIssue, ValidationReport, to_json_pretty,
};
use serde::Serialize;

use crate::{CliError, EXIT_OK, EXIT_VERIFICATION_FAILED};

const VALIDATION_SCHEMA: &str = "layertrace.graph.validation.v1";
const SUMMARY_SCHEMA: &str = "layertrace.graph.summary.v1";
const TRACE_SCHEMA: &str = "layertrace.graph.trace.v1";

/// Subcommands of `layertrace graph`.
#[derive(Debug, Subcommand)]
pub enum GraphAction {
    /// Derive the deterministic graph from a stored case and print JSON.
    Build {
        /// Case id.
        case_id: String,
    },

    /// Validate the graph derived from and embedded in a stored case.
    Validate {
        /// Case id.
        case_id: String,
    },

    /// Show a summary of a case's investigation graph.
    Show {
        /// Case id.
        case_id: String,

        /// Print the summary as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Trace one artifact through the graph with bounded queries.
    Trace {
        /// Case id.
        case_id: String,

        /// Artifact SHA-256 digest (64 lowercase hex characters).
        #[arg(value_parser = parse_digest)]
        artifact_sha256: String,

        /// Maximum traversal depth (clamped to the graph hard limit).
        #[arg(long, value_name = "DEPTH")]
        max_depth: Option<u32>,

        /// Maximum results per query (clamped to the graph hard limit).
        #[arg(long, value_name = "N")]
        max_results: Option<usize>,

        /// Print the trace as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Export a versioned deterministic graph document as JSON.
    Export {
        /// Case id.
        case_id: String,

        /// Write the export document to this file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<std::path::PathBuf>,
    },
}

fn parse_digest(value: &str) -> Result<String, String> {
    if is_sha256_hex(value) {
        Ok(value.to_string())
    } else {
        Err("expected 64 lowercase hexadecimal characters (a SHA-256 digest)".to_string())
    }
}

/// Run one graph subcommand.
pub fn run(cases_dir: &Path, action: GraphAction) -> Result<u8, CliError> {
    match action {
        GraphAction::Build { case_id } => {
            let report = load_sealed(cases_dir, &case_id)?;
            let graph = derive_matching_graph(&report)?;
            println!("{}", to_json_pretty(&graph)?);
            Ok(EXIT_OK)
        }

        GraphAction::Validate { case_id } => {
            let report = load_sealed(cases_dir, &case_id)?;
            let limits = graph_limits_for_report(&report);
            let source = source_from_report(&report);
            let (graph_id, mut validation) = match GraphBuilder::new(limits.clone()).build(&source)
            {
                Ok(graph) => {
                    let mut validation = graph.validate(&limits);
                    if let Some(embedded) = &report.graph {
                        let embedded_validation = embedded.validate(&limits);
                        for issue in embedded_validation.errors.iter().take(64) {
                            push_error(
                                &mut validation,
                                &format!("EMBEDDED_{}", issue.code),
                                format!("embedded graph: {}", issue.message),
                                issue.element_id.clone(),
                            );
                        }
                        if embedded != &graph {
                            push_error(
                                    &mut validation,
                                    "EMBEDDED_GRAPH_MISMATCH",
                                    "embedded graph does not match the graph derived from the report content"
                                        .to_string(),
                                    None,
                                );
                        }
                    }
                    (graph.graph_id, validation)
                }
                Err(error) => (
                    String::new(),
                    ValidationReport {
                        valid: false,
                        nodes_checked: 0,
                        edges_checked: 0,
                        errors: vec![ValidationIssue {
                            code: "GRAPH_BUILD_FAILED".to_string(),
                            message: error.to_string(),
                            element_id: None,
                        }],
                        warnings: Vec::new(),
                        issues_truncated: false,
                    },
                ),
            };
            validation.valid = validation.errors.is_empty();
            let output = ValidationOutput {
                schema_version: VALIDATION_SCHEMA,
                case_id: report.case_id.clone(),
                graph_id,
                embedded_in_report: report.graph.is_some(),
                validation,
            };
            let valid = output.validation.valid;
            println!("{}", serde_json::to_string_pretty(&output)?);
            Ok(if valid {
                EXIT_OK
            } else {
                EXIT_VERIFICATION_FAILED
            })
        }

        GraphAction::Show { case_id, json } => {
            let report = load_sealed(cases_dir, &case_id)?;
            let graph = derive_matching_graph(&report)?;
            let summary = GraphSummary {
                schema_version: SUMMARY_SCHEMA,
                case_id: report.case_id.clone(),
                graph_schema_version: graph.schema_version.clone(),
                graph_id: graph.graph_id.clone(),
                embedded_in_report: report.graph.is_some(),
                nodes: graph.nodes.len(),
                edges: graph.edges.len(),
                node_counts: graph.node_counts(),
                relationship_counts: graph.relationship_counts(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                print_summary(&summary);
            }
            Ok(EXIT_OK)
        }

        GraphAction::Trace {
            case_id,
            artifact_sha256,
            max_depth,
            max_results,
            json,
        } => {
            let report = load_sealed(cases_dir, &case_id)?;
            let graph = derive_matching_graph(&report)?;
            let mut query_limits = graph_limits_for_report(&report);
            if let Some(depth) = max_depth {
                query_limits.max_traversal_depth = depth;
            }
            if let Some(results) = max_results {
                query_limits.max_query_results = results;
            }
            let query_limits = query_limits.sanitized();
            let artifact_node = graph
                .nodes
                .iter()
                .find_map(|node| match &node.payload {
                    layertrace_investigation_graph::NodePayload::Artifact(artifact)
                        if artifact.artifact_sha256 == artifact_sha256 =>
                    {
                        Some(node.node_id.clone())
                    }
                    _ => None,
                })
                .ok_or_else(|| CliError::ArtifactNotFound {
                    case_id: case_id.clone(),
                    artifact_sha256: artifact_sha256.clone(),
                })?;
            let query = graph.query(&query_limits);
            let origin_paths = query.trace_artifact_origin(&artifact_sha256);
            let derived_artifacts = query.derived_artifacts(&artifact_sha256);
            let evidence = query.evidence_for_artifact(&artifact_sha256);
            let operations = query.operations_for_artifact(&artifact_sha256);
            let binary_findings = query.binary_findings_for_artifact(&artifact_sha256);
            let ancestors = query.ancestors(&artifact_node, query_limits.max_traversal_depth);
            let descendants = query.descendants(&artifact_node, query_limits.max_traversal_depth);
            let trace = TraceOutput {
                schema_version: TRACE_SCHEMA,
                case_id: report.case_id.clone(),
                graph_id: graph.graph_id.clone(),
                artifact_sha256: artifact_sha256.clone(),
                artifact_node_id: artifact_node.clone(),
                limits: query_limits,
                origin_paths,
                derived_artifacts,
                evidence,
                operations,
                binary_findings,
                ancestors,
                descendants,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&trace)?);
            } else {
                print_trace(&trace);
            }
            Ok(EXIT_OK)
        }

        GraphAction::Export { case_id, out } => {
            let report = load_sealed(cases_dir, &case_id)?;
            let graph = derive_matching_graph(&report)?;
            let limits = graph_limits_for_report(&report);
            let source = GraphSourceRecord::from_case(
                report.case_id.clone(),
                report.schema_version.clone(),
                Some(report.integrity.value.clone()),
                true,
            );
            let export = GraphExport::new(graph, source, &limits)?;
            let text = export.to_json_pretty()?;
            if let Some(path) = out {
                fs::write(&path, text.as_bytes())?;
                println!("graph export written to {}", path.display());
            } else {
                println!("{text}");
            }
            Ok(EXIT_OK)
        }
    }
}

fn load_sealed(cases_dir: &Path, case_id: &str) -> Result<CaseReport, CliError> {
    let report = load_case(cases_dir, case_id)?;
    match report.integrity_valid() {
        Ok(true) => Ok(report),
        _ => Err(CliError::ReportSealInvalid(case_id.to_string())),
    }
}

/// Derive the graph from the report and require it to equal any embedded
/// graph. Legacy reports have no embedded graph and are derived on demand.
fn derive_matching_graph(report: &CaseReport) -> Result<InvestigationGraph, CliError> {
    let derived = build_case_graph(report)?;
    if let Some(embedded) = &report.graph {
        if embedded != &derived {
            return Err(CliError::GraphMismatch(report.case_id.clone()));
        }
    }
    Ok(derived)
}

fn push_error(
    report: &mut ValidationReport,
    code: &str,
    message: String,
    element_id: Option<String>,
) {
    if report.errors.len() >= 1_000 {
        report.issues_truncated = true;
        return;
    }
    report.errors.push(ValidationIssue {
        code: code.to_string(),
        message,
        element_id,
    });
    report.valid = false;
}

#[derive(Debug, Serialize)]
struct ValidationOutput {
    schema_version: &'static str,
    case_id: String,
    graph_id: String,
    embedded_in_report: bool,
    #[serde(flatten)]
    validation: ValidationReport,
}

#[derive(Debug, Serialize)]
struct GraphSummary {
    schema_version: &'static str,
    case_id: String,
    graph_schema_version: String,
    graph_id: String,
    embedded_in_report: bool,
    nodes: usize,
    edges: usize,
    node_counts: BTreeMap<NodeType, usize>,
    relationship_counts: BTreeMap<RelationshipType, usize>,
}

#[derive(Debug, Serialize)]
struct TraceOutput {
    schema_version: &'static str,
    case_id: String,
    graph_id: String,
    artifact_sha256: String,
    artifact_node_id: String,
    limits: GraphLimits,
    origin_paths: QueryResult<Vec<String>>,
    derived_artifacts: QueryResult<ArtifactNode>,
    evidence: QueryResult<EvidenceNode>,
    operations: QueryResult<OperationNode>,
    binary_findings: QueryResult<BinaryFindingNode>,
    ancestors: QueryResult<PathStep>,
    descendants: QueryResult<PathStep>,
}

fn print_summary(summary: &GraphSummary) {
    println!("case: {}", summary.case_id);
    println!("graph: {}", summary.graph_id);
    println!(
        "schema: {} (embedded in report: {})",
        summary.graph_schema_version,
        if summary.embedded_in_report {
            "yes"
        } else {
            "no"
        }
    );
    println!("nodes: {}", summary.nodes);
    for (node_type, count) in &summary.node_counts {
        println!("  {}: {count}", node_type.as_str());
    }
    println!("edges: {}", summary.edges);
    for (relationship, count) in &summary.relationship_counts {
        println!("  {}: {count}", relationship.as_str());
    }
}

fn print_trace(trace: &TraceOutput) {
    println!("case: {}", trace.case_id);
    println!("graph: {}", trace.graph_id);
    println!("artifact: {}", trace.artifact_sha256);
    println!("node: {}", trace.artifact_node_id);
    println!(
        "limits: depth {} / results {}",
        trace.limits.max_traversal_depth, trace.limits.max_query_results
    );
    println!(
        "origin paths: {} (truncated: {})",
        trace.origin_paths.items.len(),
        trace.origin_paths.truncated
    );
    for path in &trace.origin_paths.items {
        println!("  {}", path.join(" <- "));
    }
    println!(
        "derived artifacts: {} (truncated: {})",
        trace.derived_artifacts.items.len(),
        trace.derived_artifacts.truncated
    );
    for artifact in &trace.derived_artifacts.items {
        println!("  {} [{}]", artifact.artifact_sha256, artifact.file_kind);
    }
    println!(
        "evidence records: {} (truncated: {})",
        trace.evidence.items.len(),
        trace.evidence.truncated
    );
    for evidence in &trace.evidence.items {
        println!(
            "  {} [{}] {}",
            evidence.evidence_id, evidence.evidence_type, evidence.description
        );
    }
    println!(
        "operations: {} (truncated: {})",
        trace.operations.items.len(),
        trace.operations.truncated
    );
    for operation in &trace.operations.items {
        println!(
            "  {} {} ({} -> {} bytes)",
            operation.operation_id,
            operation.operation_type,
            operation.input_size,
            operation.output_size
        );
    }
    println!(
        "binary findings: {} (truncated: {})",
        trace.binary_findings.items.len(),
        trace.binary_findings.truncated
    );
    println!(
        "ancestors: {} / descendants: {} (truncated: {} / {})",
        trace.ancestors.items.len(),
        trace.descendants.items.len(),
        trace.ancestors.truncated,
        trace.descendants.truncated
    );
}
