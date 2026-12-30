//! Deterministic resource-scaling probe for the investigation graph.
//!
//! Builds a synthetic wide lineage graph with a requested number of nodes and
//! measures exactly one operation per process, so memory and time can be
//! attributed without cross-test interference:
//!
//! `cargo run --release -p layertrace-investigation-graph --example resource_probe -- --nodes 10000 --op build`
//!
//! Operations: `build`, `validate`, `traverse`, `trace`, `serialize`,
//! `deserialize`, `export`. Optional: `--serialized-limit <bytes>`,
//! `--max-results <n>`, `--depth <n>`. A single JSON line is printed.
//!
//! Every artifact, layer, operation and evidence record is synthetic; no file
//! content, network or analyzed data is touched.

use std::time::Instant;

use layertrace_core::{Confidence, ToolInfo};
use layertrace_investigation_graph::{
    EvidenceFact, GraphBuilder, GraphExport, GraphLimits, GraphSourceRecord, InvestigationSource,
    LayerFact, NodePayload, OperationFact, from_json, to_json_pretty, validate_graph,
};

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|value| value == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}

fn arg_usize(name: &str, default: usize) -> usize {
    arg(name)
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn digest(index: usize) -> String {
    format!("{index:064x}")
}

/// Wide lineage: one root artifact plus, per group, one artifact, one layer,
/// one operation and two evidence records. Every group derives from the root,
/// so the provenance chain stays shallow while node and edge counts grow.
fn source_for(target_nodes: usize) -> InvestigationSource {
    let mut source = InvestigationSource {
        case_id: "case-resource-probe".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: ToolInfo {
            name: "LayerTrace".to_string(),
            version: "0.2.1-probe".to_string(),
        },
        ..Default::default()
    };
    let root_artifact = digest(0);
    source.evidence.push(EvidenceFact {
        evidence_id: "ev-root".to_string(),
        artifact_sha256: root_artifact.clone(),
        evidence_type: "FILE_TYPE_DETECTED".to_string(),
        source_offset: Some(0),
        description: "synthetic root evidence".to_string(),
        detection_method: "synthetic".to_string(),
        confidence: Confidence::Confirmed,
        parent_evidence_id: None,
    });
    source.layers.push(LayerFact {
        layer_id: "layer-000000".to_string(),
        parent_layer_id: None,
        depth: 0,
        artifact_sha256: root_artifact.clone(),
        size: 10,
        file_kind: "ZIP".to_string(),
        operation: None,
        detection_confidence: Some(Confidence::Confirmed),
        supporting_evidence_ids: Vec::new(),
    });

    // 5 nodes and 8 edges per group; never exceed the requested node count.
    let groups = target_nodes.saturating_sub(2) / 5;
    for group in 1..=groups {
        let artifact = digest(group);
        let layer_id = format!("layer-{group:06}");
        source.layers.push(LayerFact {
            layer_id: layer_id.clone(),
            parent_layer_id: Some("layer-000000".to_string()),
            depth: 1,
            artifact_sha256: artifact.clone(),
            size: 10,
            file_kind: "ZIP".to_string(),
            operation: Some(OperationFact {
                transform: "zip-entry".to_string(),
                input_sha256: root_artifact.clone(),
                output_sha256: artifact.clone(),
                input_size: 10,
                output_size: 10,
                confidence: Confidence::Confirmed,
                parent_layer_id: "layer-000000".to_string(),
                layer_id: layer_id.clone(),
                source_offset: None,
                entry_name: None,
            }),
            detection_confidence: Some(Confidence::Confirmed),
            supporting_evidence_ids: Vec::new(),
        });
        for extra in 0..2 {
            source.evidence.push(EvidenceFact {
                evidence_id: format!("ev-{group:06}-{extra}"),
                artifact_sha256: artifact.clone(),
                evidence_type: "LAYER_EXTRACTED".to_string(),
                source_offset: None,
                description: "synthetic probe evidence".to_string(),
                detection_method: "synthetic".to_string(),
                confidence: Confidence::Confirmed,
                parent_evidence_id: Some("ev-root".to_string()),
            });
        }
    }
    source
}

fn main() {
    let op = arg("--op").unwrap_or_else(|| "build".to_string());
    let target = arg_usize("--nodes", 1_000);
    let mut limits = GraphLimits {
        max_query_results: arg_usize("--max-results", GraphLimits::default().max_query_results),
        max_traversal_depth: arg_usize(
            "--depth",
            GraphLimits::default().max_traversal_depth as usize,
        ) as u32,
        ..GraphLimits::default()
    };
    if let Some(limit) = arg("--serialized-limit").and_then(|value| value.parse().ok()) {
        limits.max_serialized_bytes = limit;
    }
    let limits = limits.sanitized();
    let source = source_for(target);

    let build_start = Instant::now();
    let graph = match GraphBuilder::new(limits.clone()).build(&source) {
        Ok(graph) => graph,
        Err(error) => {
            let message = error.to_string().replace('"', "'");
            println!(
                "{{\"op\":\"{}\",\"requested_nodes\":{},\"build_ok\":false,\"build_error\":\"{}\"}}",
                op, target, message
            );
            std::process::exit(2);
        }
    };
    let build_ms = build_start.elapsed().as_secs_f64() * 1000.0;

    let mut valid = true;
    let op_ms;
    let mut serialized_bytes = 0usize;
    let mut query_items = 0usize;
    let mut query_visited = 0usize;
    let mut truncated = false;

    match op.as_str() {
        "build" => {
            let start = Instant::now();
            let rebuilt = GraphBuilder::new(limits.clone())
                .build(&source)
                .expect("probe source rebuilds");
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            valid = rebuilt == graph;
        }
        "validate" => {
            let start = Instant::now();
            let report = validate_graph(&graph, &limits);
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            valid = report.valid;
        }
        "traverse" => {
            let query = graph.query(&limits);
            let root_artifact = graph
                .nodes
                .iter()
                .find_map(|node| match &node.payload {
                    NodePayload::Artifact(artifact)
                        if artifact.artifact_sha256 == format!("{:064x}", 0) =>
                    {
                        Some(node.node_id.clone())
                    }
                    _ => None,
                })
                .expect("probe has a root artifact");
            let start = Instant::now();
            // The root has one incoming lineage edge per group, so this walks a
            // wide fan-in and must stop at the result cap.
            let ancestors = query.ancestors(&root_artifact, u32::MAX);
            let components = query.disconnected_components();
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            query_items = ancestors.items.len() + components.items.len();
            query_visited = ancestors.visited;
            truncated = ancestors.truncated || components.truncated;
        }
        "trace" => {
            let query = graph.query(&limits);
            let artifact = graph
                .nodes
                .iter()
                .rev()
                .find_map(|node| match &node.payload {
                    NodePayload::Artifact(artifact) => Some(artifact.artifact_sha256.clone()),
                    _ => None,
                })
                .expect("probe has artifacts");
            let start = Instant::now();
            let result = query.trace_artifact_origin(&artifact);
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            query_items = result.items.len();
            query_visited = result.visited;
            truncated = result.truncated;
        }
        "serialize" => {
            let start = Instant::now();
            let text = to_json_pretty(&graph).expect("probe graph serializes");
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            serialized_bytes = text.len();
        }
        "deserialize" => {
            let text = to_json_pretty(&graph).expect("probe graph serializes");
            serialized_bytes = text.len();
            let start = Instant::now();
            let parsed = from_json(&text).expect("probe graph parses");
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            valid = parsed == graph;
        }
        "export" => {
            let record = GraphSourceRecord::from_case(
                graph.case_id.clone(),
                graph.report_schema_version.clone(),
                Some("ab".repeat(32)),
                true,
            );
            let start = Instant::now();
            let export =
                GraphExport::new(graph.clone(), record, &limits).expect("probe export validates");
            let text = export.to_json_pretty().expect("probe export serializes");
            op_ms = start.elapsed().as_secs_f64() * 1000.0;
            serialized_bytes = text.len();
            valid = export.revalidate(&limits).valid;
        }
        other => panic!("unknown --op '{other}'"),
    }

    println!(
        "{{\"op\":\"{}\",\"requested_nodes\":{},\"nodes\":{},\"edges\":{},\"build_ms\":{:.3},\"op_ms\":{:.3},\"serialized_bytes\":{},\"valid\":{},\"query_items\":{},\"query_visited\":{},\"truncated\":{},\"graph_id\":\"{}\"}}",
        op,
        target,
        graph.nodes.len(),
        graph.edges.len(),
        build_ms,
        op_ms,
        serialized_bytes,
        valid,
        query_items,
        query_visited,
        truncated,
        graph.graph_id
    );
}
