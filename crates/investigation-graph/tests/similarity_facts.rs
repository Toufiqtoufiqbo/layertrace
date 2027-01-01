//! Focused tests for the additive similarity-finding path in GraphBuilder.

use std::collections::BTreeMap;

use layertrace_core::{Confidence, ToolInfo};
use layertrace_investigation_graph::{
    EvidenceFact, FileFact, GraphBuilder, GraphError, GraphLimits, InvestigationSource,
    NodePayload, RelationshipType, SimilarityFindingFact,
};

fn base_source() -> InvestigationSource {
    let mut source = InvestigationSource {
        case_id: "similarity-builder-test".to_string(),
        report_schema_version: "layertrace.similarity.comparison.v1".to_string(),
        tool: ToolInfo {
            name: "LayerTrace".to_string(),
            version: "test".to_string(),
        },
        ..Default::default()
    };
    let digest = "a".repeat(64);
    source.files.push(FileFact {
        artifact_sha256: digest.clone(),
        layer_id: "similarity-input".to_string(),
        size: 12,
        file_kind: "PE".to_string(),
        detection_confidence: Confidence::Unverified,
    });
    source.evidence.push(EvidenceFact {
        evidence_id: "sim-evidence-test".to_string(),
        artifact_sha256: digest,
        evidence_type: "SIMILARITY_COMPARISON".to_string(),
        source_offset: None,
        description: "synthetic similarity evidence".to_string(),
        detection_method: "test".to_string(),
        confidence: Confidence::Unverified,
        parent_evidence_id: None,
    });
    source
}

fn fact(metadata_entries: usize) -> SimilarityFindingFact {
    let mut metadata = BTreeMap::new();
    for index in 0..metadata_entries {
        metadata.insert(format!("key_{index}"), format!("value_{index}"));
    }
    SimilarityFindingFact {
        artifact_sha256: "a".repeat(64),
        subtype: "similarity_comparison".to_string(),
        confidence: Confidence::Unverified,
        metadata,
        evidence_id: Some("sim-evidence-test".to_string()),
    }
}

#[test]
fn valid_similarity_finding_builds_existing_types_and_edges() {
    let limits = GraphLimits::default();
    let graph = GraphBuilder::new(limits.clone())
        .build_with_similarity_facts(&base_source(), &[fact(2)])
        .expect("builds");
    let validation = graph.validate(&limits);
    assert!(validation.valid, "{:?}", validation.errors);
    let finding = graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::BinaryFinding(finding) => Some(finding),
            _ => None,
        })
        .expect("binary finding");
    assert_eq!(
        finding.finding_type,
        layertrace_investigation_graph::BinaryFindingType::Indicator
    );
    assert_eq!(
        finding.metadata.get("finding_subtype").map(String::as_str),
        Some("similarity_comparison")
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.relationship == RelationshipType::AnalyzedBy)
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.relationship == RelationshipType::SupportedBy)
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|edge| edge.relationship == RelationshipType::LocatedIn)
    );
}

#[test]
fn unknown_artifact_empty_subtype_and_limit_violations_are_rejected() {
    let limits = GraphLimits::default();
    let mut unknown = fact(1);
    unknown.artifact_sha256 = "b".repeat(64);
    let error = GraphBuilder::new(limits.clone())
        .build_with_similarity_facts(&base_source(), &[unknown])
        .expect_err("unknown artifact rejected");
    assert!(matches!(error, GraphError::InvalidSource(_)));

    let mut empty_subtype = fact(1);
    empty_subtype.subtype.clear();
    let error = GraphBuilder::new(limits.clone())
        .build_with_similarity_facts(&base_source(), &[empty_subtype])
        .expect_err("empty subtype rejected");
    assert!(matches!(error, GraphError::InvalidSource(_)));

    let mut conflicting = fact(1);
    conflicting
        .metadata
        .insert("finding_subtype".to_string(), "other".to_string());
    let error = GraphBuilder::new(limits.clone())
        .build_with_similarity_facts(&base_source(), &[conflicting])
        .expect_err("conflicting subtype rejected");
    assert!(matches!(error, GraphError::InvalidSource(_)));

    let mut tiny = GraphLimits::tiny();
    tiny.max_metadata_entries = 2;
    let error = GraphBuilder::new(tiny)
        .build_with_similarity_facts(&base_source(), &[fact(4)])
        .expect_err("metadata limit enforced");
    assert!(matches!(error, GraphError::LimitExceeded { .. }));
}
