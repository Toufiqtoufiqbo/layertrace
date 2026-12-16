//! Integration tests for the investigation graph.
//!
//! The fixture is a synthetic multi-layer investigation with a PE binary
//! analysis; nothing is executed and no real evidence is touched.

mod common;

use common::{ARTIFACT_A, ARTIFACT_B, ARTIFACT_C, chain_source, digest, permuted, sample_source};
use layertrace_core::Confidence;
use layertrace_investigation_graph::{
    GraphBuilder, GraphEdge, GraphExport, GraphLimits, GraphSourceRecord, InvestigationGraph,
    InvestigationSource, NodePayload, RelationshipType,
};

fn build(source: &InvestigationSource) -> InvestigationGraph {
    GraphBuilder::new(GraphLimits::default())
        .build(source)
        .expect("graph builds")
}

fn validate(graph: &InvestigationGraph) -> layertrace_investigation_graph::ValidationReport {
    graph.validate(&GraphLimits::default())
}

fn error_codes(report: &layertrace_investigation_graph::ValidationReport) -> Vec<String> {
    report
        .errors
        .iter()
        .map(|issue| issue.code.clone())
        .collect()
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

#[test]
fn builds_a_fully_typed_graph_from_investigation_facts() {
    let graph = build(&sample_source());
    let counts = graph.node_counts();
    use layertrace_investigation_graph::NodeType;
    assert_eq!(counts.get(&NodeType::Artifact), Some(&3));
    assert_eq!(counts.get(&NodeType::Layer), Some(&3));
    assert_eq!(counts.get(&NodeType::Operation), Some(&2));
    assert_eq!(counts.get(&NodeType::Evidence), Some(&10));
    assert_eq!(counts.get(&NodeType::BinaryFinding), Some(&7));
    assert_eq!(graph.nodes.len(), 25);

    let relationships = graph.relationship_counts();
    assert_eq!(
        relationships.get(&RelationshipType::ExtractedFrom),
        Some(&1)
    );
    assert_eq!(relationships.get(&RelationshipType::DecodedFrom), Some(&1));
    assert_eq!(relationships.get(&RelationshipType::Produced), Some(&5));
    assert!(relationships.get(&RelationshipType::References).unwrap() >= &10);
    assert_eq!(graph.edges.len(), 45);

    // Every edge has real endpoints and traceable provenance.
    for edge in &graph.edges {
        assert!(graph.node(&edge.source_node_id).is_some());
        assert!(graph.node(&edge.destination_node_id).is_some());
        assert!(!edge.provenance.record_id.is_empty());
        assert!(!edge.creation_method.is_empty());
        assert_eq!(edge.edge_id, edge.compute_id());
    }
    for node in &graph.nodes {
        assert_eq!(node.node_id, node.payload.compute_id());
    }
    assert_eq!(graph.graph_id, graph.compute_id().unwrap());
    assert_eq!(graph.case_id, "case-graph");
}

#[test]
fn construction_is_deterministic_and_permutation_independent() {
    let source = sample_source();
    let first = build(&source);
    let second = build(&source);
    let shuffled = build(&permuted(source));
    assert_eq!(first, second);
    assert_eq!(first, shuffled);
    assert_eq!(first.graph_id, shuffled.graph_id);
}

#[test]
fn validation_accepts_the_sample_graph() {
    let graph = build(&sample_source());
    let report = validate(&graph);
    assert!(report.valid, "{:#?}", report.errors);
    assert_eq!(report.nodes_checked, 25);
    assert_eq!(report.edges_checked, 45);
    assert!(report.warnings.is_empty(), "{:#?}", report.warnings);
}

#[test]
fn graph_roundtrips_through_json() {
    let graph = build(&sample_source());
    let json = layertrace_investigation_graph::to_json_pretty(&graph).unwrap();
    let restored = layertrace_investigation_graph::from_json(&json).unwrap();
    assert_eq!(restored, graph);
    assert_eq!(restored.graph_id, graph.graph_id);
    assert!(validate(&restored).valid);
}

#[test]
fn queries_return_real_bounded_answers() {
    let graph = build(&sample_source());
    let query = graph.query(&GraphLimits::default());
    let b = digest(ARTIFACT_B);
    let c = digest(ARTIFACT_C);
    let a = digest(ARTIFACT_A);

    let evidence = query.evidence_for_artifact(&b);
    assert_eq!(evidence.items.len(), 8);
    assert!(!evidence.truncated);

    let origin = query.trace_artifact_origin(&c);
    assert_eq!(origin.items.len(), 1);
    assert_eq!(origin.items[0], vec![c.clone(), b.clone(), a.clone()]);

    let derived = query.derived_artifacts(&a);
    assert_eq!(derived.items.len(), 1);
    assert_eq!(derived.items[0].artifact_sha256, b);

    let operations = query.operations_for_artifact(&b);
    assert_eq!(operations.items.len(), 2);

    let finding = graph
        .nodes
        .iter()
        .find(|node| {
            matches!(&node.payload, NodePayload::BinaryFinding(finding)
                if finding.metadata.get("library").is_some_and(|library| library == "kernel32.dll"))
        })
        .unwrap();
    let supporting = query.evidence_for_finding(&finding.node_id);
    assert_eq!(supporting.items.len(), 1);
    assert_eq!(supporting.items[0].evidence_id, "ev-import");

    let components = query.disconnected_components();
    assert_eq!(components.items.len(), 1);
    assert_eq!(components.items[0].node_count, 25);

    let invalid = query.invalid_or_unreferenced_nodes();
    assert!(invalid.items.is_empty(), "{:#?}", invalid.items);

    let descendants = query.descendants(&artifact_node_id(&graph, &c), 8);
    let ids: Vec<&str> = descendants
        .items
        .iter()
        .map(|step| step.node_id.as_str())
        .collect();
    assert!(ids.contains(&artifact_node_id(&graph, &b).as_str()));
    assert!(ids.contains(&artifact_node_id(&graph, &a).as_str()));
}

#[test]
fn queries_are_capped_by_limits() {
    let source = chain_source(20);
    let graph = build(&source);
    let query = graph.query(&GraphLimits::tiny());

    let deepest = graph
        .nodes
        .iter()
        .filter(|node| matches!(node.payload, NodePayload::Artifact(_)))
        .max_by_key(|node| node.node_id.clone())
        .unwrap();
    let ancestors = query.ancestors(&deepest.node_id, u32::MAX);
    assert!(ancestors.items.len() <= GraphLimits::tiny().max_query_results);
    assert!(ancestors.truncated);

    let trace = query.trace_artifact_origin(&digest(19));
    assert!(trace.truncated);
    for path in &trace.items {
        assert!(path.len() <= GraphLimits::tiny().max_traversal_depth as usize + 1);
    }
}

#[test]
fn export_roundtrip_preserves_semantics() {
    let graph = build(&sample_source());
    let source = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        Some("0".repeat(64)),
        true,
    );
    let export = GraphExport::new(graph, source, &GraphLimits::default()).unwrap();
    let json = export.to_json_pretty().unwrap();
    let imported = GraphExport::from_json(&json).unwrap();
    assert_eq!(imported, export);
    assert_eq!(imported.graph.graph_id, export.graph.graph_id);
    assert!(imported.revalidate(&GraphLimits::default()).valid);
    // Byte-identical re-export: deterministic serialization.
    assert_eq!(imported.to_json_pretty().unwrap(), json);

    let mut unauthentic = imported;
    unauthentic.source.authenticated = true;
    let report = unauthentic.revalidate(&GraphLimits::default());
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "UNAUTHENTICATED_EXPORT")
    );
}

#[test]
fn builder_enforces_limits() {
    let limits = GraphLimits {
        max_nodes: 5,
        ..GraphLimits::default()
    };
    let error = GraphBuilder::new(limits)
        .build(&sample_source())
        .unwrap_err();
    assert!(matches!(
        error,
        layertrace_investigation_graph::GraphError::LimitExceeded { .. }
    ));
}

#[test]
fn conflicting_duplicate_records_are_rejected() {
    let mut source = sample_source();
    let mut duplicate = source.evidence[0].clone();
    duplicate.description = "different content for the same id".to_string();
    source.evidence.push(duplicate);
    let error = GraphBuilder::new(GraphLimits::default())
        .build(&source)
        .unwrap_err();
    assert!(matches!(
        error,
        layertrace_investigation_graph::GraphError::ConflictingDuplicate { .. }
    ));
}

#[test]
fn identical_duplicate_records_are_deduplicated() {
    let mut source = sample_source();
    source.evidence.push(source.evidence[0].clone());
    source.layers.push(source.layers[0].clone());
    let graph = build(&source);
    assert_eq!(graph.nodes.len(), 25);
    assert_eq!(graph.edges.len(), 45);
}

#[test]
fn validation_rejects_duplicate_node_ids() {
    let mut graph = build(&sample_source());
    graph.nodes.push(graph.nodes[0].clone());
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "DUPLICATE_NODE_ID")
    );
}

#[test]
fn validation_rejects_missing_edge_endpoints() {
    let mut graph = build(&sample_source());
    let victim = graph.edges[0].destination_node_id.clone();
    graph.nodes.retain(|node| node.node_id != victim);
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "MISSING_ENDPOINT")
    );
}

#[test]
fn validation_rejects_invalid_artifact_digest() {
    let mut graph = build(&sample_source());
    let node = graph
        .nodes
        .iter_mut()
        .find(|node| matches!(node.payload, NodePayload::Artifact(_)))
        .unwrap();
    if let NodePayload::Artifact(artifact) = &mut node.payload {
        artifact.artifact_sha256 = "not-a-digest".to_string();
    }
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "INVALID_ARTIFACT_DIGEST")
    );
}

#[test]
fn validation_rejects_missing_evidence_reference() {
    let mut graph = build(&sample_source());
    let edge = graph
        .edges
        .iter_mut()
        .find(|edge| !edge.supporting_evidence_ids.is_empty())
        .unwrap();
    edge.supporting_evidence_ids = vec!["ev-does-not-exist".to_string()];
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "MISSING_EVIDENCE_REFERENCE")
    );
}

#[test]
fn validation_rejects_provenance_cycles_but_allows_reference_cycles() {
    let mut graph = build(&sample_source());
    let lineage = graph
        .edges
        .iter()
        .find(|edge| edge.relationship == RelationshipType::ExtractedFrom)
        .unwrap()
        .clone();
    let mut reverse: GraphEdge = lineage;
    std::mem::swap(
        &mut reverse.source_node_id,
        &mut reverse.destination_node_id,
    );
    reverse.provenance.detail = "synthetic reversed lineage".to_string();
    reverse.creation_method = "synthetic-cycle".to_string();
    reverse.edge_id = reverse.compute_id();
    graph.edges.push(reverse);
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "PROVENANCE_CYCLE")
    );

    // A REFERENCES cycle is semantically odd but not a provenance cycle.
    let mut graph = build(&sample_source());
    let reference = graph
        .edges
        .iter()
        .find(|edge| edge.relationship == RelationshipType::References)
        .unwrap()
        .clone();
    let mut reverse = reference;
    std::mem::swap(
        &mut reverse.source_node_id,
        &mut reverse.destination_node_id,
    );
    reverse.provenance.detail = "synthetic reversed reference".to_string();
    reverse.creation_method = "synthetic-reference-cycle".to_string();
    reverse.edge_id = reverse.compute_id();
    graph.edges.push(reverse);
    let report = validate(&graph);
    assert!(
        !error_codes(&report)
            .iter()
            .any(|code| code == "PROVENANCE_CYCLE"),
        "{:#?}",
        report.errors
    );
}

#[test]
fn validation_rejects_confidence_inconsistency() {
    let mut graph = build(&sample_source());
    let edge = graph
        .edges
        .iter_mut()
        .find(|edge| {
            edge.relationship == RelationshipType::SupportedBy
                && edge
                    .supporting_evidence_ids
                    .iter()
                    .any(|id| id == "ev-category")
        })
        .unwrap();
    edge.confidence = Confidence::Confirmed;
    edge.edge_id = edge.compute_id();
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "CONFIDENCE_INCONSISTENT")
    );
}

#[test]
fn validation_rejects_a_wrong_graph_id() {
    let mut graph = build(&sample_source());
    graph.case_id = "case-other".to_string();
    let report = validate(&graph);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "GRAPH_ID_MISMATCH")
    );
}

#[test]
fn validation_rejects_an_over_long_provenance_chain() {
    let graph = build(&chain_source(12));
    let limits = GraphLimits {
        max_provenance_chain: 4,
        ..GraphLimits::default()
    };
    let report = graph.validate(&limits);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "PROVENANCE_CHAIN_TOO_LONG")
    );
}

#[test]
fn validation_rejects_graph_over_node_limit() {
    let graph = build(&sample_source());
    let limits = GraphLimits {
        max_nodes: 5,
        ..GraphLimits::default()
    };
    let report = graph.validate(&limits);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "LIMIT_NODES")
    );
}

#[test]
fn validation_rejects_metadata_over_limit() {
    let graph = build(&sample_source());
    let limits = GraphLimits {
        max_metadata_entries: 1,
        ..GraphLimits::default()
    };
    let report = graph.validate(&limits);
    assert!(!report.valid);
    assert!(
        error_codes(&report)
            .iter()
            .any(|code| code == "METADATA_LIMIT_EXCEEDED")
    );
}

#[test]
fn export_rejects_an_invalid_graph() {
    let mut graph = build(&sample_source());
    let victim = graph.edges[0].destination_node_id.clone();
    graph.nodes.retain(|node| node.node_id != victim);
    let source = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        None,
        true,
    );
    assert!(GraphExport::new(graph, source, &GraphLimits::default()).is_err());
}
