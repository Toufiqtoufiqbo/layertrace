//! Independent V0.2.2 re-proof of the eleven V0.2.1 graph defects.
//!
//! Each test asserts the *secure* behavior, so on the unmodified V0.2.0 tree
//! (`fc97d1e`) every test fails, and on the fixed tree every test passes. The
//! file is intentionally written against the public API and does not reuse the
//! V0.2.1 regression assertions; it was replayed on an isolated archive of
//! V0.2.0 to prove the old behavior independently.
//!
//! The isolated replay command is:
//! `cargo test --offline --locked -p layertrace-investigation-graph --test independent_reproof_v022`

mod common;

use common::{chain_source, digest, sample_source, tool};
use layertrace_core::Confidence;
use layertrace_investigation_graph::{
    ArtifactNode, ArtifactOrigin, GRAPH_SCHEMA_VERSION, GraphBuilder, GraphEdge, GraphError,
    GraphExport, GraphLimits, GraphNode, GraphSourceRecord, InvestigationGraph,
    InvestigationSource, LayerFact, NodePayload, OperationFact, Provenance, ProvenanceOrigin,
    RelationshipType, ValidationReport,
};

fn codes(report: &ValidationReport) -> Vec<&str> {
    report
        .errors
        .iter()
        .map(|issue| issue.code.as_str())
        .collect()
}

fn build_sample() -> InvestigationGraph {
    GraphBuilder::new(GraphLimits::default())
        .build(&sample_source())
        .expect("synthetic sample source builds")
}

/// Sort canonical order and recompute the graph ID so only the attacked
/// invariant can make validation fail.
fn rehash(graph: &mut InvestigationGraph) {
    graph
        .nodes
        .sort_by(|left, right| left.node_id.cmp(&right.node_id));
    graph
        .edges
        .sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
    graph.graph_id = graph.compute_id().expect("graph id computes");
}

fn artifact_node(byte: u8, size: u64) -> GraphNode {
    let artifact_sha256 = digest(byte);
    GraphNode::new(NodePayload::Artifact(ArtifactNode {
        artifact_id: format!("sha256:{artifact_sha256}"),
        artifact_sha256,
        file_kind: "ZIP".to_string(),
        size,
        origin: ArtifactOrigin::Original,
    }))
}

/// Defect 1: the builder returned graphs with provenance cycles.
#[test]
fn repro_provenance_cycle_is_rejected() {
    let artifact = digest(1);
    let mut source = InvestigationSource {
        case_id: "case-repro-cycle".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        ..Default::default()
    };
    source.layers.push(LayerFact {
        layer_id: "layer-0001".to_string(),
        parent_layer_id: None,
        depth: 0,
        artifact_sha256: artifact.clone(),
        size: 10,
        file_kind: "ZIP".to_string(),
        operation: None,
        detection_confidence: Some(Confidence::Confirmed),
        supporting_evidence_ids: Vec::new(),
    });
    for (id, parent) in [("ev-cycle-a", "ev-cycle-b"), ("ev-cycle-b", "ev-cycle-a")] {
        source
            .evidence
            .push(layertrace_investigation_graph::EvidenceFact {
                evidence_id: id.to_string(),
                artifact_sha256: artifact.clone(),
                evidence_type: "FILE_TYPE_DETECTED".to_string(),
                source_offset: None,
                description: "synthetic cyclic evidence".to_string(),
                detection_method: "synthetic".to_string(),
                confidence: Confidence::Confirmed,
                parent_evidence_id: Some(parent.to_string()),
            });
    }
    let result = GraphBuilder::new(GraphLimits::default()).build(&source);
    assert!(
        result.is_err(),
        "a source whose evidence parents form a cycle must not produce a graph"
    );
}

/// Defect 2: the builder did not enforce the limits it was configured with.
#[test]
fn repro_build_enforces_declared_limits() {
    let mut source = sample_source();
    source.evidence[0].description = "d".repeat(512);
    let string_limits = GraphLimits {
        max_string_length: 32,
        ..GraphLimits::default()
    }
    .sanitized();
    assert!(
        matches!(
            GraphBuilder::new(string_limits).build(&source),
            Err(GraphError::LimitExceeded { .. })
        ),
        "an oversized string must be rejected by the builder"
    );

    let size_limits = GraphLimits {
        max_serialized_bytes: 512,
        ..GraphLimits::default()
    }
    .sanitized();
    assert!(
        matches!(
            GraphBuilder::new(size_limits).build(&sample_source()),
            Err(GraphError::LimitExceeded { .. })
        ),
        "a graph over the serialized-size limit must be rejected by the builder"
    );

    let chain_limits = GraphLimits {
        max_provenance_chain: 4,
        ..GraphLimits::default()
    }
    .sanitized();
    assert!(
        matches!(
            GraphBuilder::new(chain_limits).build(&chain_source(10)),
            Err(GraphError::LimitExceeded { .. })
        ),
        "a provenance chain over the limit must be rejected by the builder"
    );
}

/// Defect 3: validation accepted non-canonical element order.
#[test]
fn repro_non_canonical_order_is_rejected() {
    let mut graph = build_sample();
    assert!(graph.nodes.len() >= 2 && graph.edges.len() >= 2);
    graph.nodes.swap(0, 1);
    graph.edges.swap(0, 1);
    graph.graph_id = graph.compute_id().expect("graph id computes");
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "reordered nodes and edges must be rejected");
    assert!(
        codes(&report).iter().any(|code| code.contains("ORDER")),
        "expected an ordering diagnostic, got {:?}",
        codes(&report)
    );
}

/// Defect 4: two nodes could claim one semantic identifier.
#[test]
fn repro_duplicate_semantic_ids_are_rejected() {
    let mut graph = build_sample();
    let artifact = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Artifact(artifact) => Some(artifact.clone()),
            _ => None,
        })
        .expect("artifact node");
    let mut conflicting = artifact;
    conflicting.size += 7;
    graph
        .nodes
        .push(GraphNode::new(NodePayload::Artifact(conflicting)));
    rehash(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "two artifact nodes with the same digest must be rejected"
    );
}

/// Defect 5: forged reference/lineage edges survived validation.
#[test]
fn repro_forged_reference_edge_is_rejected() {
    let mut graph = build_sample();
    let (evidence_id, evidence_artifact) = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Evidence(evidence) => Some((
                node.node_id.clone(),
                evidence.source_artifact_sha256.clone(),
            )),
            _ => None,
        })
        .expect("evidence node");
    let unrelated_artifact = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Artifact(artifact) if artifact.artifact_sha256 != evidence_artifact => {
                Some(node.node_id.clone())
            }
            _ => None,
        })
        .expect("unrelated artifact node");
    let mut edge = GraphEdge {
        edge_id: String::new(),
        source_node_id: evidence_id,
        destination_node_id: unrelated_artifact,
        relationship: RelationshipType::References,
        provenance: Provenance {
            origin: ProvenanceOrigin::EvidenceRecord,
            record_id: "ev-forged".to_string(),
            source_offset: None,
            detail: "forged evidence reference".to_string(),
        },
        supporting_evidence_ids: Vec::new(),
        confidence: Confidence::Unverified,
        creation_method: "forged".to_string(),
    };
    edge.edge_id = edge.compute_id();
    graph.edges.push(edge);
    rehash(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "a REFERENCES edge to an unrelated artifact must be rejected"
    );
}

/// Defect 6: tampering with recomputed IDs was accepted.
#[test]
fn repro_recomputed_id_tampering_is_rejected() {
    let mut graph = build_sample();
    let position = graph
        .nodes
        .iter()
        .position(|node| matches!(node.payload, NodePayload::Operation(_)))
        .expect("operation node");
    let old_id = graph.nodes[position].node_id.clone();
    let mut payload = graph.nodes[position].payload.clone();
    if let NodePayload::Operation(operation) = &mut payload {
        operation.input_size += 1;
        operation.operation_id = operation.compute_operation_id();
    }
    let new_node = GraphNode::new(payload);
    let new_id = new_node.node_id.clone();
    graph.nodes[position] = new_node;
    for edge in &mut graph.edges {
        if edge.source_node_id == old_id {
            edge.source_node_id = new_id.clone();
        }
        if edge.destination_node_id == old_id {
            edge.destination_node_id = new_id.clone();
        }
        edge.edge_id = edge.compute_id();
    }
    rehash(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "an operation whose input size contradicts its artifact must be rejected"
    );
}

/// Defect 7: missing or oversized graph metadata was accepted.
#[test]
fn repro_invalid_metadata_is_rejected() {
    let mut graph = build_sample();
    graph.report_schema_version = String::new();
    rehash(&mut graph);
    assert!(
        !graph.validate(&GraphLimits::default()).valid,
        "an empty report schema version must be rejected"
    );

    let mut graph = build_sample();
    graph.tool.name = "t".repeat(8192);
    rehash(&mut graph);
    let limits = GraphLimits {
        max_string_length: 64,
        ..GraphLimits::default()
    };
    assert!(
        !graph.validate(&limits).valid,
        "an oversized tool name must be rejected"
    );
}

/// Defect 8: diagnostics amplified hostile identifiers.
#[test]
fn repro_diagnostics_are_bounded() {
    let mut graph = build_sample();
    graph.nodes.push(GraphNode {
        node_id: format!("nd-{}", "z".repeat(200_000)),
        payload: NodePayload::Artifact(ArtifactNode {
            artifact_sha256: digest(9),
            file_kind: "ZIP".to_string(),
            size: 1,
            origin: ArtifactOrigin::Original,
            artifact_id: format!("sha256:{}", digest(9)),
        }),
    });
    rehash(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid);
    let total: usize = report
        .errors
        .iter()
        .map(|issue| {
            issue.code.len()
                + issue.message.len()
                + issue.element_id.as_ref().map_or(0, String::len)
        })
        .sum();
    assert!(
        total < 65_536,
        "diagnostics amplified a hostile id to {total} bytes"
    );
}

/// Exponential diamond lineage: 2^levels distinct origin paths.
fn diamond(levels: usize) -> InvestigationSource {
    let mut source = InvestigationSource {
        case_id: "case-repro-diamond".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        ..Default::default()
    };
    let mut previous: Vec<String> = Vec::new();
    for branch in 0..2u8 {
        let layer_id = format!("layer-r{branch}");
        source.layers.push(LayerFact {
            layer_id: layer_id.clone(),
            parent_layer_id: None,
            depth: 0,
            artifact_sha256: digest(branch),
            size: 10,
            file_kind: "ZIP".to_string(),
            operation: None,
            detection_confidence: Some(Confidence::Confirmed),
            supporting_evidence_ids: Vec::new(),
        });
        previous.push(layer_id);
    }
    for level in 1..=levels {
        let mut next: Vec<String> = Vec::new();
        for child in 0..2usize {
            let artifact = digest((2 * level + child) as u8);
            for (parent, parent_layer) in previous.iter().enumerate() {
                let parent_artifact = digest((2 * (level - 1) + parent) as u8);
                let layer_id = format!("layer-l{level}-c{child}-p{parent}");
                source.layers.push(LayerFact {
                    layer_id: layer_id.clone(),
                    parent_layer_id: Some(parent_layer.clone()),
                    depth: level as u32,
                    artifact_sha256: artifact.clone(),
                    size: 10,
                    file_kind: "ZIP".to_string(),
                    operation: Some(OperationFact {
                        transform: "zip-entry".to_string(),
                        input_sha256: parent_artifact,
                        output_sha256: artifact.clone(),
                        input_size: 10,
                        output_size: 10,
                        confidence: Confidence::Confirmed,
                        parent_layer_id: parent_layer.clone(),
                        layer_id: layer_id.clone(),
                        source_offset: None,
                        entry_name: None,
                    }),
                    detection_confidence: Some(Confidence::Confirmed),
                    supporting_evidence_ids: Vec::new(),
                });
                if parent == 0 {
                    next.push(layer_id);
                }
            }
        }
        previous = next;
    }
    source
}

/// Defect 9: the origin trace enumerated exponentially many paths.
#[test]
fn repro_trace_work_is_bounded() {
    let levels = 14;
    let graph = GraphBuilder::new(GraphLimits::default())
        .build(&diamond(levels))
        .expect("diamond source builds");
    let limits = GraphLimits {
        max_query_results: 8,
        max_traversal_depth: 64,
        ..GraphLimits::default()
    }
    .sanitized();
    let result = graph
        .query(&limits)
        .trace_artifact_origin(&digest((2 * levels) as u8));
    assert!(result.truncated, "the exponential result must be truncated");
    assert!(
        result.visited <= limits.max_query_results * (limits.max_traversal_depth as usize + 1),
        "origin trace visited {} states over the bounded work budget",
        result.visited
    );
}

/// Defect 10: parallel edges were undercounted by component summaries.
#[test]
fn repro_parallel_edges_are_counted() {
    let left = artifact_node(0xa1, 1);
    let right = artifact_node(0xb2, 1);
    let (left_id, right_id) = (left.node_id.clone(), right.node_id.clone());
    let make_edge = |method: &str| {
        let mut edge = GraphEdge {
            edge_id: String::new(),
            source_node_id: left_id.clone(),
            destination_node_id: right_id.clone(),
            relationship: RelationshipType::Produced,
            provenance: Provenance {
                origin: ProvenanceOrigin::RootRecord,
                record_id: "root".to_string(),
                source_offset: None,
                detail: format!("parallel edge {method}"),
            },
            supporting_evidence_ids: Vec::new(),
            confidence: Confidence::Unverified,
            creation_method: method.to_string(),
        };
        edge.edge_id = edge.compute_id();
        edge
    };
    let mut graph = InvestigationGraph {
        schema_version: GRAPH_SCHEMA_VERSION.to_string(),
        case_id: "case-repro-parallel".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        graph_id: String::new(),
        nodes: vec![left, right],
        edges: vec![make_edge("parallel-1"), make_edge("parallel-2")],
    };
    graph.graph_id = graph.compute_id().expect("graph id computes");
    let components = graph
        .query(&GraphLimits::default())
        .disconnected_components();
    assert_eq!(components.items.len(), 1);
    assert_eq!(components.items[0].node_count, 2);
    assert_eq!(
        components.items[0].edge_count, 2,
        "both parallel edges must be counted"
    );
}

/// Defect 11: exports overstated the authenticity of their source.
#[test]
fn repro_export_authenticity_claims_are_rejected() {
    let graph = build_sample();
    let limits = GraphLimits::default();

    let sealed_without_integrity = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        None,
        true,
    );
    assert!(
        GraphExport::new(graph.clone(), sealed_without_integrity, &limits).is_err(),
        "a sealed source without an integrity digest must be rejected"
    );

    let schema_mismatch = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        "layertrace.report.other",
        Some("ab".repeat(32)),
        true,
    );
    assert!(
        GraphExport::new(graph.clone(), schema_mismatch, &limits).is_err(),
        "a source schema mismatch must be rejected"
    );

    let mut unauthenticated = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        Some("ab".repeat(32)),
        true,
    );
    unauthenticated.authenticated = true;
    assert!(
        GraphExport::new(graph, unauthenticated, &limits).is_err(),
        "an unsigned export cannot claim authenticity"
    );
}
