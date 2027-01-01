mod support;

use std::fs;

use layertrace_core::Confidence;
use layertrace_investigation_graph::{
    GRAPH_SCHEMA_VERSION, GraphBuilder, GraphExport, GraphLimits, GraphSourceRecord,
    InvestigationSource, NodePayload, NodeType, RelationshipType, to_json_pretty,
};
use layertrace_similarity::synthetic::elf_baseline;
use layertrace_similarity::{
    build_comparison_graph, build_corpus_graph, compare_fingerprints, fingerprint_bytes,
    search_corpus, validate_comparison,
};
use support::*;

fn comparison_for(left: &[u8], right: &[u8]) -> layertrace_similarity::PairwiseComparison {
    let limits = limits();
    let left_fp = fingerprint_bytes(left, "left.bin", &limits).expect("left fp");
    let right_fp = fingerprint_bytes(right, "right.bin", &limits).expect("right fp");
    compare_fingerprints(&left_fp, &right_fp, &limits)
}

#[test]
fn comparison_graph_uses_existing_types_relationships_and_validates() {
    let limits = GraphLimits::default();
    let (left, right) = metadata_only_pe();
    let comparison = comparison_for(&left, &right);
    validate_comparison(&comparison).expect("comparison valid");
    let graph = build_comparison_graph(&comparison, &limits).expect("graph builds");
    let validation = graph.validate(&limits);
    assert!(validation.valid, "{:?}", validation.errors);
    assert_eq!(graph.schema_version, GRAPH_SCHEMA_VERSION);
    assert_eq!(
        graph.report_schema_version,
        "layertrace.similarity.comparison.v1"
    );

    let counts = graph.node_counts();
    assert_eq!(counts.get(&NodeType::Artifact).copied(), Some(2));
    assert_eq!(counts.get(&NodeType::Evidence).copied(), Some(1));
    assert_eq!(counts.get(&NodeType::BinaryFinding).copied(), Some(4));
    assert_eq!(counts.get(&NodeType::Layer).copied(), None);
    assert_eq!(counts.get(&NodeType::Operation).copied(), None);

    // Every payload is an existing variant; similarity findings carry the
    // existing INDICATOR finding type plus explicit subtype metadata.
    let mut fingerprint_findings = 0usize;
    let mut comparison_findings = 0usize;
    let mut evidence_nodes = 0usize;
    for node in &graph.nodes {
        match &node.payload {
            NodePayload::BinaryFinding(finding) => {
                assert_eq!(
                    finding.finding_type,
                    layertrace_investigation_graph::BinaryFindingType::Indicator
                );
                match finding.metadata.get("finding_subtype").map(String::as_str) {
                    Some("similarity_fingerprint") => {
                        fingerprint_findings += 1;
                        assert_eq!(
                            finding
                                .metadata
                                .get("fingerprint_version")
                                .map(String::as_str),
                            Some(layertrace_similarity::FINGERPRINT_VERSION)
                        );
                        assert!(
                            finding
                                .metadata
                                .contains_key("normalized_fingerprint_sha256")
                        );
                        assert!(finding.metadata.contains_key("exact_sha256"));
                    }
                    Some("similarity_comparison") => {
                        comparison_findings += 1;
                        assert_eq!(
                            finding.metadata.get("comparison_id"),
                            Some(&comparison.comparison_id)
                        );
                        assert_eq!(
                            finding
                                .metadata
                                .get("algorithm_version")
                                .map(String::as_str),
                            Some(layertrace_similarity::SIMILARITY_ALGORITHM_VERSION)
                        );
                        assert_eq!(
                            finding.metadata.get("overall_score").map(String::as_str),
                            Some("1.000000")
                        );
                        assert_eq!(
                            finding
                                .metadata
                                .get("fingerprint_version")
                                .map(String::as_str),
                            Some(layertrace_similarity::FINGERPRINT_VERSION)
                        );
                        assert!(finding.evidence_id.is_some());
                        assert_eq!(finding.confidence, Confidence::Unverified);
                        let role = finding.metadata.get("role").map(String::as_str);
                        assert!(role == Some("primary") || role == Some("peer"));
                    }
                    other => panic!("unexpected finding subtype {other:?}"),
                }
            }
            NodePayload::Evidence(evidence) => {
                evidence_nodes += 1;
                assert_eq!(evidence.evidence_type, "SIMILARITY_COMPARISON");
                assert_eq!(evidence.confidence, Confidence::Unverified);
                assert!(evidence.description.contains(&comparison.comparison_id));
                assert!(
                    evidence
                        .description
                        .contains("algorithm=layertrace.similarity")
                );
                assert!(
                    evidence
                        .description
                        .contains("fingerprint=layertrace.fingerprint.v1")
                );
                assert!(evidence.detection_method.contains("weighted-jaccard"));
                assert!(evidence.evidence_id.starts_with("sim-evidence-"));
            }
            NodePayload::Artifact(_) => {}
            other => panic!("unexpected node payload {other:?}"),
        }
    }
    assert_eq!(fingerprint_findings, 2);
    assert_eq!(comparison_findings, 2);
    assert_eq!(evidence_nodes, 1);

    // Existing relationships only, with the required support/provenance edges.
    let relationships = graph.relationship_counts();
    assert_eq!(
        relationships.get(&RelationshipType::AnalyzedBy).copied(),
        Some(4)
    );
    assert_eq!(
        relationships.get(&RelationshipType::LocatedIn).copied(),
        Some(4)
    );
    assert_eq!(
        relationships.get(&RelationshipType::SupportedBy).copied(),
        Some(2)
    );
    assert_eq!(
        relationships.get(&RelationshipType::References).copied(),
        Some(1)
    );

    let query = graph.query(&limits);
    for sha in [&comparison.artifact_a.sha256, &comparison.artifact_b.sha256] {
        let findings = query.binary_findings_for_artifact(sha);
        assert!(!findings.truncated);
        let subtypes: Vec<&str> = findings
            .items
            .iter()
            .filter_map(|finding| finding.metadata.get("finding_subtype").map(String::as_str))
            .collect();
        assert!(subtypes.contains(&"similarity_fingerprint"));
        assert!(subtypes.contains(&"similarity_comparison"));
        let comparison_finding_node = graph
            .nodes
            .iter()
            .find(|node| {
                matches!(&node.payload, NodePayload::BinaryFinding(finding)
                    if finding.artifact_sha256 == *sha
                        && finding.metadata.get("finding_subtype").map(String::as_str)
                            == Some("similarity_comparison"))
            })
            .expect("comparison finding node");
        let evidence = query.evidence_for_finding(&comparison_finding_node.node_id);
        assert_eq!(evidence.items.len(), 1);
        assert_eq!(evidence.items[0].evidence_type, "SIMILARITY_COMPARISON");
        let origin = query.trace_artifact_origin(sha);
        assert!(!origin.items.is_empty());
    }

    // Export round-trip and revalidation with existing export machinery.
    let export = GraphExport::new(
        graph.clone(),
        GraphSourceRecord::from_case(
            graph.case_id.clone(),
            graph.report_schema_version.clone(),
            None,
            false,
        ),
        &limits,
    )
    .expect("export");
    let text = to_json_pretty(&graph).expect("pretty graph");
    let parsed: layertrace_investigation_graph::InvestigationGraph =
        serde_json::from_str(&text).expect("parse graph");
    assert_eq!(parsed, graph);
    assert!(parsed.validate(&limits).valid);
    let export_text = export.to_json_pretty().expect("pretty export");
    let parsed_export = GraphExport::from_json(&export_text).expect("parse export");
    assert!(parsed_export.revalidate(&limits).valid);
}

#[test]
fn exact_identity_is_confirmed_but_similarity_is_unverified() {
    let limits = GraphLimits::default();
    let (left, right) = identical_pair();
    let identical = comparison_for(&left, &right);
    let graph = build_comparison_graph(&identical, &limits).expect("identical graph");
    assert!(graph.validate(&limits).valid);
    let evidence: Vec<_> = graph
        .nodes
        .iter()
        .filter_map(|node| match &node.payload {
            NodePayload::Evidence(evidence) => Some(evidence),
            _ => None,
        })
        .collect();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].confidence, Confidence::Confirmed);
    let counts = graph.node_counts();
    assert_eq!(counts.get(&NodeType::Artifact).copied(), Some(1));
    assert_eq!(counts.get(&NodeType::BinaryFinding).copied(), Some(3));
}

#[test]
fn comparison_graph_is_deterministic_and_argument_order_invariant() {
    let limits = GraphLimits::default();
    for (label, (left, right)) in [
        ("metadata", metadata_only_pe()),
        ("sections", similar_sections_pe()),
        ("format-mismatch", pe_vs_elf()),
    ] {
        let forward = comparison_for(&left, &right);
        let backward = comparison_for(&right, &left);
        assert_eq!(forward.comparison_id, backward.comparison_id, "{label}");
        let forward_graph = build_comparison_graph(&forward, &limits).expect("forward graph");
        let repeat_graph = build_comparison_graph(&forward, &limits).expect("repeat graph");
        let backward_graph = build_comparison_graph(&backward, &limits).expect("backward graph");
        assert_eq!(forward_graph, repeat_graph, "{label}");
        assert_eq!(forward_graph.graph_id, repeat_graph.graph_id, "{label}");
        assert_eq!(forward_graph, backward_graph, "{label}");
        assert!(forward_graph.validate(&limits).valid, "{label}");
    }
}

#[test]
fn format_mismatch_graph_still_documents_explicit_non_comparison() {
    let limits = GraphLimits::default();
    let (left, right) = pe_vs_elf();
    let comparison = comparison_for(&left, &right);
    assert!(!comparison.comparable);
    let graph = build_comparison_graph(&comparison, &limits).expect("mismatch graph");
    assert!(graph.validate(&limits).valid);
    let comparison_finding = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::BinaryFinding(finding)
                if finding.metadata.get("finding_subtype").map(String::as_str)
                    == Some("similarity_comparison") =>
            {
                Some(finding)
            }
            _ => None,
        })
        .expect("comparison finding");
    assert_eq!(
        comparison_finding
            .metadata
            .get("comparable")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        comparison_finding
            .metadata
            .get("overall_score")
            .map(String::as_str),
        Some("not_comparable")
    );
    assert_eq!(
        comparison_finding
            .metadata
            .get("status")
            .map(String::as_str),
        Some("FORMAT_MISMATCH")
    );
    assert_eq!(comparison_finding.confidence, Confidence::Unverified);
}

#[test]
fn corpus_graph_documents_artifacts_matches_and_validates() {
    let graph_limits = GraphLimits::default();
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    fs::create_dir_all(&corpus).expect("corpus dir");
    let (baseline, metadata) = metadata_only_pe();
    fs::write(corpus.join("a.exe"), &baseline).expect("write");
    fs::write(corpus.join("b.exe"), &metadata).expect("write");
    fs::write(corpus.join("c.exe"), similar_sections_pe().1).expect("write");
    fs::write(corpus.join("d.elf"), elf_baseline(2)).expect("write");
    fs::write(corpus.join("note.txt"), b"not a binary").expect("write");

    let result = search_corpus(&corpus, &support::limits(), 0.5, Some(10)).expect("search");
    let graph = build_corpus_graph(&result, &graph_limits).expect("corpus graph");
    assert!(
        graph.validate(&graph_limits).valid,
        "{:?}",
        graph.validate(&graph_limits).errors
    );
    assert_eq!(
        graph.report_schema_version,
        "layertrace.similarity.corpus.v1"
    );
    let counts = graph.node_counts();
    assert_eq!(
        counts.get(&NodeType::Artifact).copied(),
        Some(result.entries.len())
    );
    assert_eq!(counts.get(&NodeType::Layer).copied(), None);
    assert_eq!(counts.get(&NodeType::Operation).copied(), None);
    let comparison_findings = graph
        .nodes
        .iter()
        .filter(|node| {
            matches!(&node.payload, NodePayload::BinaryFinding(finding)
                if finding.metadata.get("finding_subtype").map(String::as_str)
                    == Some("similarity_comparison"))
        })
        .count();
    assert_eq!(comparison_findings, result.matches.len() * 2);
    let evidence_count = graph
        .nodes
        .iter()
        .filter(|node| matches!(node.payload, NodePayload::Evidence(_)))
        .count();
    assert_eq!(evidence_count, result.matches.len());
    let repeat = build_corpus_graph(&result, &graph_limits).expect("repeat graph");
    assert_eq!(graph, repeat);
}

#[test]
fn empty_findings_match_the_existing_graph_builder_output() {
    let limits = GraphLimits::default();
    let source = InvestigationSource {
        case_id: "legacy-case".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: layertrace_core::tool_info(),
        ..Default::default()
    };
    let legacy = GraphBuilder::new(limits.clone())
        .build(&source)
        .expect("legacy build");
    let with_empty = GraphBuilder::new(limits.clone())
        .build_with_similarity_facts(&source, &[])
        .expect("empty similarity build");
    assert_eq!(legacy, with_empty);
    assert_eq!(legacy.graph_id, with_empty.graph_id);
}
