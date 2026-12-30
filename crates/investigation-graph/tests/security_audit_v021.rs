//! Independent adversarial validation tests for the V0.2.1 graph audit.
//!
//! All fixtures are synthetic. These tests intentionally attack construction,
//! validation, bounded queries, export claims and diagnostic limits. They were
//! written before the V0.2.1 fixes and are kept as regression tests.

mod common;

use common::{
    ARTIFACT_A, ARTIFACT_B, ARTIFACT_C, chain_source, digest, digest as _digest, sample_source,
    tool,
};
use layertrace_core::Confidence;
use layertrace_investigation_graph::validate::MAX_VALIDATION_ISSUES;
use layertrace_investigation_graph::{
    ArtifactNode, ArtifactOrigin, EvidenceFact, GraphBuilder, GraphEdge, GraphError, GraphExport,
    GraphLimits, GraphNode, GraphSourceRecord, InvestigationGraph, InvestigationSource, LayerFact,
    NodePayload, OperationFact, Provenance, ProvenanceOrigin, RelationshipType,
};

fn error_codes(report: &layertrace_investigation_graph::ValidationReport) -> Vec<&str> {
    report
        .errors
        .iter()
        .map(|issue| issue.code.as_str())
        .collect()
}

fn build_sample() -> InvestigationGraph {
    GraphBuilder::new(GraphLimits::default())
        .build(&sample_source())
        .expect("sample source builds")
}

fn artifact_node_id(graph: &InvestigationGraph, digest: &str) -> String {
    graph
        .nodes
        .iter()
        .find(|node| {
            matches!(&node.payload, NodePayload::Artifact(artifact) if artifact.artifact_sha256 == digest)
        })
        .expect("artifact node")
        .node_id
        .clone()
}

fn evidence_node_id(graph: &InvestigationGraph, evidence_id: &str) -> String {
    graph
        .nodes
        .iter()
        .find(|node| {
            matches!(&node.payload, NodePayload::Evidence(evidence) if evidence.evidence_id == evidence_id)
        })
        .expect("evidence node")
        .node_id
        .clone()
}

fn finding_node_id(graph: &InvestigationGraph, finding_type: &str) -> String {
    graph
        .nodes
        .iter()
        .find(|node| match &node.payload {
            NodePayload::BinaryFinding(finding) => {
                finding.finding_type.as_str() == finding_type
                    && finding.artifact_sha256 == digest(ARTIFACT_B)
            }
            _ => false,
        })
        .expect("finding node")
        .node_id
        .clone()
}

fn forge_edge(
    graph: &mut InvestigationGraph,
    relationship: RelationshipType,
    source_node_id: &str,
    destination_node_id: &str,
    detail: &str,
) {
    let mut edge = GraphEdge {
        edge_id: String::new(),
        source_node_id: source_node_id.to_string(),
        destination_node_id: destination_node_id.to_string(),
        relationship,
        provenance: Provenance {
            origin: ProvenanceOrigin::EvidenceRecord,
            record_id: "forged-record".to_string(),
            source_offset: None,
            detail: detail.to_string(),
        },
        supporting_evidence_ids: Vec::new(),
        confidence: Confidence::Unverified,
        creation_method: "forged-edge".to_string(),
    };
    edge.edge_id = edge.compute_id();
    graph.edges.push(edge);
    graph
        .edges
        .sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
}

fn rehash_graph(graph: &mut InvestigationGraph) {
    graph
        .nodes
        .sort_by(|left, right| left.node_id.cmp(&right.node_id));
    graph
        .edges
        .sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
    graph.graph_id = graph.compute_id().expect("graph id computes");
}

/// Replace one node payload, recompute its ID and every edge that references it.
fn replace_node_payload(graph: &mut InvestigationGraph, old_id: &str, payload: NodePayload) {
    let new_node = GraphNode::new(payload);
    let new_id = new_node.node_id.clone();
    for node in &mut graph.nodes {
        if node.node_id == old_id {
            *node = new_node.clone();
        }
    }
    for edge in &mut graph.edges {
        if edge.source_node_id == old_id {
            edge.source_node_id = new_id.clone();
        }
        if edge.destination_node_id == old_id {
            edge.destination_node_id = new_id.clone();
        }
        edge.edge_id = edge.compute_id();
    }
    rehash_graph(graph);
}

/// Synthetic diamond lineage DAG with 2^levels distinct origin paths from the
/// top artifact to the two root artifacts.
fn diamond_source(levels: usize) -> InvestigationSource {
    let mut source = InvestigationSource {
        case_id: "case-diamond".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        ..Default::default()
    };
    let artifact_at = |level: usize, branch: usize| digest((2 * level + branch) as u8);
    let mut previous_layers: [String; 2] = [String::new(), String::new()];
    for (branch, slot) in previous_layers.iter_mut().enumerate() {
        let digest = artifact_at(0, branch);
        let layer_id = format!("layer-l0-{branch}");
        source.layers.push(LayerFact {
            layer_id: layer_id.clone(),
            parent_layer_id: None,
            depth: 0,
            artifact_sha256: digest,
            size: 10,
            file_kind: "ZIP".to_string(),
            operation: None,
            detection_confidence: Some(Confidence::Confirmed),
            supporting_evidence_ids: Vec::new(),
        });
        *slot = layer_id;
    }
    for level in 1..=levels {
        let previous_artifact = [artifact_at(level - 1, 0), artifact_at(level - 1, 1)];
        let current_artifacts = [artifact_at(level, 0), artifact_at(level, 1)];
        let mut next_layers: [String; 2] = [String::new(), String::new()];
        for child in 0..2 {
            for parent in 0..2 {
                let layer_id = format!("layer-l{level}-c{child}-p{parent}");
                let parent_layer_id = previous_layers[parent].clone();
                source.layers.push(LayerFact {
                    layer_id: layer_id.clone(),
                    parent_layer_id: Some(parent_layer_id.clone()),
                    depth: level as u32,
                    artifact_sha256: current_artifacts[child].clone(),
                    size: 10,
                    file_kind: "ZIP".to_string(),
                    operation: Some(OperationFact {
                        transform: "zip-entry".to_string(),
                        input_sha256: previous_artifact[parent].clone(),
                        output_sha256: current_artifacts[child].clone(),
                        input_size: 10,
                        output_size: 10,
                        confidence: Confidence::Confirmed,
                        parent_layer_id,
                        layer_id: layer_id.clone(),
                        source_offset: None,
                        entry_name: None,
                    }),
                    detection_confidence: Some(Confidence::Confirmed),
                    supporting_evidence_ids: Vec::new(),
                });
                if parent == 0 {
                    next_layers[child] = layer_id;
                }
            }
        }
        previous_layers = next_layers;
    }
    source
}

fn minimal_source() -> InvestigationSource {
    let artifact = digest(ARTIFACT_A);
    let mut source = InvestigationSource {
        case_id: "case-minimal".to_string(),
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
    source
}

#[test]
fn builder_rejects_provenance_cycles_in_source_facts() {
    // Evidence parent cycle: build must not emit a graph that fails validation.
    let mut source = minimal_source();
    let artifact = digest(ARTIFACT_A);
    for (id, parent) in [("ev-a", "ev-b"), ("ev-b", "ev-a")] {
        source.evidence.push(EvidenceFact {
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
        "evidence parent cycle must be rejected during construction, got graph with {} nodes",
        result.map(|graph| graph.nodes.len()).unwrap_or(0)
    );

    // Layer parent cycle.
    let mut source = minimal_source();
    source.layers.clear();
    let a = digest(ARTIFACT_A);
    let b = digest(ARTIFACT_B);
    for (layer_id, parent, artifact, input) in [
        ("layer-a", "layer-b", &a, &b),
        ("layer-b", "layer-a", &b, &a),
    ] {
        source.layers.push(LayerFact {
            layer_id: layer_id.to_string(),
            parent_layer_id: Some(parent.to_string()),
            depth: 1,
            artifact_sha256: artifact.clone(),
            size: 10,
            file_kind: "ZIP".to_string(),
            operation: Some(OperationFact {
                transform: "zip-entry".to_string(),
                input_sha256: input.clone(),
                output_sha256: artifact.clone(),
                input_size: 10,
                output_size: 10,
                confidence: Confidence::Confirmed,
                parent_layer_id: parent.to_string(),
                layer_id: layer_id.to_string(),
                source_offset: None,
                entry_name: None,
            }),
            detection_confidence: Some(Confidence::Confirmed),
            supporting_evidence_ids: Vec::new(),
        });
    }
    let result = GraphBuilder::new(GraphLimits::default()).build(&source);
    assert!(
        result.is_err(),
        "layer parent cycle must be rejected during construction"
    );
}

#[test]
fn builder_enforces_strings_serialized_size_and_provenance_chain_limits() {
    // String length limit must fail the build, not only later validation.
    let mut source = sample_source();
    source.evidence[0].description = "x".repeat(300);
    let limits = GraphLimits {
        max_string_length: 64,
        ..GraphLimits::default()
    };
    let result = GraphBuilder::new(limits.clone()).build(&source);
    assert!(
        matches!(result, Err(GraphError::LimitExceeded { .. })),
        "oversized node string should fail with LimitExceeded, got {result:?}"
    );

    // Serialized graph size limit must fail the build.
    let limits = GraphLimits {
        max_serialized_bytes: 64,
        ..GraphLimits::default()
    };
    let result = GraphBuilder::new(limits).build(&sample_source());
    assert!(
        matches!(result, Err(GraphError::LimitExceeded { .. })),
        "serialized size over limit should fail with LimitExceeded, got {result:?}"
    );

    // Provenance chain length limit must fail the build.
    let limits = GraphLimits {
        max_provenance_chain: 4,
        ..GraphLimits::default()
    };
    let result = GraphBuilder::new(limits).build(&chain_source(12));
    assert!(
        matches!(result, Err(GraphError::LimitExceeded { .. })),
        "over-long provenance chain should fail with LimitExceeded, got {result:?}"
    );
}

#[test]
fn validation_rejects_noncanonical_node_and_edge_order() {
    let mut graph = build_sample();
    graph.nodes.swap(0, 1);
    graph.graph_id = graph.compute_id().unwrap();
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "reordered nodes must be rejected");
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("ORDER")),
        "expected ordering diagnostic, got {:?}",
        error_codes(&report)
    );

    let mut graph = build_sample();
    graph.edges.swap(0, 1);
    graph.graph_id = graph.compute_id().unwrap();
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "reordered edges must be rejected");
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("ORDER")),
        "expected ordering diagnostic, got {:?}",
        error_codes(&report)
    );
}

#[test]
fn validation_rejects_conflicting_duplicate_semantic_identifiers() {
    // Two artifact nodes claiming the same digest with different sizes.
    let mut graph = build_sample();
    let artifact = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Artifact(artifact) => Some(artifact.clone()),
            _ => None,
        })
        .unwrap();
    let mut conflicting = artifact;
    conflicting.size += 1;
    graph
        .nodes
        .push(GraphNode::new(NodePayload::Artifact(conflicting)));
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "duplicate artifact digest must be rejected");
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("DUPLICATE")),
        "expected duplicate semantic diagnostic, got {:?}",
        error_codes(&report)
    );

    // Two evidence nodes claiming the same evidence_id with different content.
    let mut graph = build_sample();
    let evidence = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Evidence(evidence) => Some(evidence.clone()),
            _ => None,
        })
        .unwrap();
    let mut conflicting = evidence;
    conflicting.description.push_str(" (conflict)");
    graph
        .nodes
        .push(GraphNode::new(NodePayload::Evidence(conflicting)));
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "duplicate evidence id must be rejected");
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("DUPLICATE")),
        "expected duplicate semantic diagnostic, got {:?}",
        error_codes(&report)
    );

    // Two layer nodes claiming the same layer_id with different depth.
    let mut graph = build_sample();
    let layer = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Layer(layer) => Some(layer.clone()),
            _ => None,
        })
        .unwrap();
    let mut conflicting = layer;
    conflicting.depth += 5;
    graph
        .nodes
        .push(GraphNode::new(NodePayload::Layer(conflicting)));
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "duplicate layer id must be rejected");
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("DUPLICATE")),
        "expected duplicate semantic diagnostic, got {:?}",
        error_codes(&report)
    );

    // Two operation nodes claiming the same operation_id with different tool
    // versions (tool_version is not part of the operation id hash).
    let mut graph = build_sample();
    let operation = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Operation(operation) => Some(operation.clone()),
            _ => None,
        })
        .unwrap();
    let mut conflicting = operation;
    conflicting.tool_version.push_str("-conflict");
    graph
        .nodes
        .push(GraphNode::new(NodePayload::Operation(conflicting)));
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "duplicate operation id must be rejected");
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("DUPLICATE")),
        "expected duplicate semantic diagnostic, got {:?}",
        error_codes(&report)
    );
}

#[test]
fn validation_rejects_digest_mismatched_and_unbacked_semantic_edges() {
    let artifact_a = digest(ARTIFACT_A);
    let artifact_b = digest(ARTIFACT_B);
    let artifact_c = digest(ARTIFACT_C);

    // REFERENCES evidence -> unrelated artifact.
    let mut graph = build_sample();
    let evidence = evidence_node_id(&graph, "ev-root");
    let wrong_artifact = artifact_node_id(&graph, &artifact_c);
    forge_edge(
        &mut graph,
        RelationshipType::References,
        &evidence,
        &wrong_artifact,
        "forged references edge",
    );
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "mismatched REFERENCES edge must be rejected");
    assert!(
        error_codes(&report).contains(&"INVALID_PROVENANCE_REFERENCE"),
        "codes: {:?}",
        error_codes(&report)
    );

    // LOCATED_IN evidence -> unrelated artifact (ev-root already has valid one).
    let mut graph = build_sample();
    let evidence = evidence_node_id(&graph, "ev-root");
    let wrong_artifact = artifact_node_id(&graph, &artifact_c);
    forge_edge(
        &mut graph,
        RelationshipType::LocatedIn,
        &evidence,
        &wrong_artifact,
        "forged evidence located-in edge",
    );
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "mismatched evidence LOCATED_IN must be rejected"
    );

    // LOCATED_IN binary finding -> unrelated artifact.
    let mut graph = build_sample();
    let finding = finding_node_id(&graph, "FORMAT");
    let wrong_artifact = artifact_node_id(&graph, &artifact_c);
    forge_edge(
        &mut graph,
        RelationshipType::LocatedIn,
        &finding,
        &wrong_artifact,
        "forged finding located-in edge",
    );
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "mismatched finding LOCATED_IN must be rejected"
    );

    // ANALYZED_BY unrelated artifact -> finding.
    let mut graph = build_sample();
    let wrong_artifact = artifact_node_id(&graph, &artifact_c);
    let finding = finding_node_id(&graph, "FORMAT");
    forge_edge(
        &mut graph,
        RelationshipType::AnalyzedBy,
        &wrong_artifact,
        &finding,
        "forged analyzed-by edge",
    );
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "mismatched ANALYZED_BY must be rejected");

    // Artifact lineage edge with no backing operation: C DECODED_FROM A while
    // only C DECODED_FROM B and B EXTRACTED_FROM A are recorded.
    let mut graph = build_sample();
    let source_artifact = artifact_node_id(&graph, &artifact_c);
    let dest_artifact = artifact_node_id(&graph, &artifact_a);
    forge_edge(
        &mut graph,
        RelationshipType::DecodedFrom,
        &source_artifact,
        &dest_artifact,
        "forged lineage edge without operation",
    );
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "artifact lineage edge without a matching operation must be rejected (A={artifact_a}, B={artifact_b})"
    );
}

#[test]
fn validation_rejects_operation_and_layer_tampering_with_recomputed_ids() {
    // Tamper operation input_size and recompute every derived id.
    let mut graph = build_sample();
    let old_id = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Operation(_) => Some(node.node_id.clone()),
            _ => None,
        })
        .unwrap();
    let mut payload = graph
        .nodes
        .iter()
        .find(|node| node.node_id == old_id)
        .unwrap()
        .payload
        .clone();
    if let NodePayload::Operation(operation) = &mut payload {
        operation.input_size += 1;
        operation.operation_id = operation.compute_operation_id();
    }
    replace_node_payload(&mut graph, &old_id, payload);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "operation input size inconsistent with its artifact must be rejected"
    );

    // Tamper a layer depth and recompute every derived id.
    let mut graph = build_sample();
    let old_id = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Layer(layer) if layer.layer_id == "layer-0002" => {
                Some(node.node_id.clone())
            }
            _ => None,
        })
        .unwrap();
    let mut payload = graph
        .nodes
        .iter()
        .find(|node| node.node_id == old_id)
        .unwrap()
        .payload
        .clone();
    if let NodePayload::Layer(layer) = &mut payload {
        layer.depth += 3;
    }
    replace_node_payload(&mut graph, &old_id, payload);
    let report = graph.validate(&GraphLimits::default());
    assert!(
        !report.valid,
        "layer depth inconsistent with its parent must be rejected"
    );
}

#[test]
fn validation_rejects_missing_or_oversized_graph_metadata() {
    let mut graph = build_sample();
    graph.report_schema_version.clear();
    graph.graph_id = graph.compute_id().unwrap();
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid, "empty graph report schema must be rejected");

    let mut graph = build_sample();
    graph.tool.version = "v".repeat(300);
    graph.graph_id = graph.compute_id().unwrap();
    let limits = GraphLimits {
        max_string_length: 64,
        ..GraphLimits::default()
    };
    let report = graph.validate(&limits);
    assert!(!report.valid, "oversized graph tool field must be rejected");
}

#[test]
fn query_trace_artifact_origin_is_bounded_on_exponential_lineage_dag() {
    let levels = 14;
    let source = diamond_source(levels);
    let graph = GraphBuilder::new(GraphLimits::default())
        .build(&source)
        .expect("diamond source builds");
    let limits = GraphLimits {
        max_query_results: 8,
        max_traversal_depth: 64,
        ..GraphLimits::default()
    }
    .sanitized();
    let query = graph.query(&limits);
    let top = digest((2 * levels) as u8);
    let result = query.trace_artifact_origin(&top);
    assert!(
        result.truncated,
        "exponential lineage must be reported truncated"
    );
    assert!(result.items.len() <= limits.max_query_results);
    assert!(
        result.visited <= limits.max_query_results * (limits.max_traversal_depth as usize + 1),
        "origin trace visited {} candidates, over the bounded work budget",
        result.visited
    );
}

#[test]
fn disconnected_components_counts_parallel_edges() {
    let a = GraphNode::new(NodePayload::Artifact(ArtifactNode {
        artifact_sha256: digest(ARTIFACT_A),
        file_kind: "ZIP".to_string(),
        size: 1,
        origin: ArtifactOrigin::Original,
        artifact_id: format!("sha256:{}", digest(ARTIFACT_A)),
    }));
    let b = GraphNode::new(NodePayload::Artifact(ArtifactNode {
        artifact_sha256: digest(ARTIFACT_B),
        file_kind: "ZIP".to_string(),
        size: 1,
        origin: ArtifactOrigin::Original,
        artifact_id: format!("sha256:{}", digest(ARTIFACT_B)),
    }));
    let a_id = a.node_id.clone();
    let b_id = b.node_id.clone();
    let make_edge = |creation_method: &str| {
        let mut edge = GraphEdge {
            edge_id: String::new(),
            source_node_id: a_id.clone(),
            destination_node_id: b_id.clone(),
            relationship: RelationshipType::DerivedFrom,
            provenance: Provenance {
                origin: ProvenanceOrigin::RootRecord,
                record_id: "r".to_string(),
                source_offset: None,
                detail: format!("synthetic edge {creation_method}"),
            },
            supporting_evidence_ids: Vec::new(),
            confidence: Confidence::Unverified,
            creation_method: creation_method.to_string(),
        };
        edge.edge_id = edge.compute_id();
        edge
    };
    let mut graph = InvestigationGraph {
        schema_version: layertrace_investigation_graph::GRAPH_SCHEMA_VERSION.to_string(),
        case_id: "case-parallel".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        graph_id: String::new(),
        nodes: vec![a, b],
        edges: vec![make_edge("parallel-1"), make_edge("parallel-2")],
    };
    graph.graph_id = graph.compute_id().unwrap();
    let query = graph.query(&GraphLimits::default());
    let components = query.disconnected_components();
    assert_eq!(components.items.len(), 1);
    assert_eq!(components.items[0].node_count, 2);
    assert_eq!(
        components.items[0].edge_count, 2,
        "parallel edges must both be counted"
    );
}

#[test]
fn export_rejects_unsealed_integrity_claims_and_schema_mismatch() {
    let graph = build_sample();
    let limits = GraphLimits::default();

    let source = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        None,
        true,
    );
    assert!(
        GraphExport::new(graph.clone(), source, &limits).is_err(),
        "report_sealed=true without an integrity digest must be rejected"
    );

    let valid_source = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        Some("ab".repeat(32)),
        true,
    );
    let mut export = GraphExport::new(graph.clone(), valid_source.clone(), &limits).unwrap();
    export.source.report_integrity_sha256 = None;
    let report = export.revalidate(&limits);
    assert!(
        !report.valid,
        "revalidation must reject a missing integrity digest"
    );
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code.contains("SEALED") || code.contains("INTEGRITY")),
        "codes: {:?}",
        error_codes(&report)
    );

    let mut mismatch = valid_source.clone();
    mismatch.report_schema_version = "layertrace.report.other".to_string();
    assert!(
        GraphExport::new(graph.clone(), mismatch.clone(), &limits).is_err(),
        "source report schema mismatch must be rejected"
    );
    let mut export = GraphExport::new(graph, valid_source, &limits).unwrap();
    export.source.report_schema_version = "layertrace.report.other".to_string();
    let report = export.revalidate(&limits);
    assert!(!report.valid, "schema mismatch must fail revalidation");
}

#[test]
fn validation_diagnostics_are_bounded_for_hostile_ids_and_many_errors() {
    // Long non-canonical ids must not be copied wholesale into diagnostics.
    let mut graph = build_sample();
    let bad_id = format!("bad-{}", "x".repeat(100_000));
    graph.nodes.push(GraphNode {
        node_id: bad_id.clone(),
        payload: NodePayload::Artifact(ArtifactNode {
            artifact_sha256: digest(ARTIFACT_A),
            file_kind: "ZIP".to_string(),
            size: 1,
            origin: ArtifactOrigin::Original,
            artifact_id: format!("sha256:{}", digest(ARTIFACT_A)),
        }),
    });
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid);
    let total_diagnostic_bytes: usize = report
        .errors
        .iter()
        .map(|issue| {
            issue.code.len()
                + issue.message.len()
                + issue.element_id.as_ref().map_or(0, String::len)
        })
        .sum();
    assert!(
        total_diagnostic_bytes < 16_384,
        "diagnostics amplified hostile input to {total_diagnostic_bytes} bytes"
    );

    // More errors than the cap must truncate bounded diagnostics.
    let mut graph = build_sample();
    for index in 0..(MAX_VALIDATION_ISSUES + 20) {
        graph.nodes.push(GraphNode {
            node_id: format!("bad-{index:05}"),
            payload: NodePayload::Artifact(ArtifactNode {
                artifact_sha256: digest(ARTIFACT_A),
                file_kind: "ZIP".to_string(),
                size: index as u64,
                origin: ArtifactOrigin::Original,
                artifact_id: format!("sha256:{}", digest(ARTIFACT_A)),
            }),
        });
    }
    rehash_graph(&mut graph);
    let report = graph.validate(&GraphLimits::default());
    assert!(!report.valid);
    assert!(report.issues_truncated);
    assert!(report.errors.len() + report.warnings.len() <= MAX_VALIDATION_ISSUES);
}

#[test]
fn failed_build_leaves_no_partial_usable_graph_state() {
    let mut invalid = sample_source();
    let mut duplicate = invalid.evidence[0].clone();
    duplicate.description = "conflicting content".to_string();
    invalid.evidence.push(duplicate);
    let builder = GraphBuilder::new(GraphLimits::default());
    assert!(builder.build(&invalid).is_err());
    let valid = builder
        .build(&sample_source())
        .expect("builder remains usable");
    assert_eq!(valid, build_sample());
}

// Keep the unused import explicit for readability of fixtures.
#[allow(dead_code)]
fn _unused_digest_alias() -> String {
    _digest(0)
}
