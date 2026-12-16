#![no_main]
//! Fuzz graph document parsing, validation, bounded queries and export
//! assembly. Graphs are derived data over an investigation record, so every
//! entry point must reject or contain hostile documents without panicking.

use layertrace_investigation_graph::{
    GraphExport, GraphLimits, GraphSourceRecord, InvestigationGraph, NodePayload,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Bound the work for very large fuzzer inputs.
    if data.len() > 1024 * 1024 {
        return;
    }
    let limits = GraphLimits::default();

    if let Ok(graph) = serde_json::from_slice::<InvestigationGraph>(data) {
        let _ = graph.validate(&limits);
        let _ = graph.compute_id();
        let query = graph.query(&limits);
        let _ = query.disconnected_components();
        let _ = query.invalid_or_unreferenced_nodes();

        if let Some(node) = graph.nodes.first() {
            let _ = query.ancestors(&node.node_id, u32::MAX);
            let _ = query.descendants(&node.node_id, u32::MAX);
        }
        let findings: Vec<String> = graph
            .nodes
            .iter()
            .filter(|node| matches!(node.payload, NodePayload::BinaryFinding(_)))
            .take(4)
            .map(|node| node.node_id.clone())
            .collect();
        for finding in findings {
            let _ = query.evidence_for_finding(&finding);
        }
        if let Some(artifact) = graph.nodes.iter().find_map(|node| match &node.payload {
            NodePayload::Artifact(artifact) => Some(artifact.artifact_sha256.clone()),
            _ => None,
        }) {
            let _ = query.evidence_for_artifact(&artifact);
            let _ = query.derived_artifacts(&artifact);
            let _ = query.operations_for_artifact(&artifact);
            let _ = query.trace_artifact_origin(&artifact);
            let _ = query.binary_findings_for_artifact(&artifact);
        }

        let source = GraphSourceRecord::from_case(
            graph.case_id.clone(),
            graph.report_schema_version.clone(),
            None,
            false,
        );
        if let Ok(export) = GraphExport::new(graph, source, &limits) {
            let _ = export.to_json_pretty();
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(export) = GraphExport::from_json(text) {
            let _ = export.revalidate(&limits);
            let _ = export.to_json_pretty();
        }
    }
});
