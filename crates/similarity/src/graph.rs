//! Evidence Graph integration using existing node types and relationships.
//!
//! No new node type, relationship type, enum variant or schema version is
//! introduced. Fingerprints and comparisons become existing `BINARY_FINDING`
//! nodes (existing `INDICATOR` finding type plus `finding_subtype` metadata),
//! comparison observations become existing `EVIDENCE` nodes, and existing
//! `ANALYZED_BY`, `LOCATED_IN`, `SUPPORTED_BY` and `REFERENCES` edges connect
//! them to the compared artifacts.

use std::collections::BTreeMap;

use layertrace_core::{Confidence, tool_info};
use layertrace_investigation_graph::{
    EvidenceFact, FileFact, GraphBuilder, GraphLimits, InvestigationGraph, InvestigationSource,
    SimilarityFindingFact,
};

use crate::compare::{
    ArtifactIdentity, COMPARISON_SCHEMA_VERSION, ComparisonStatus, PairwiseComparison,
    availability_signature, format_score, validate_comparison,
};
use crate::corpus::{
    CORPUS_SCHEMA_VERSION, CorpusSearchEnvelope, CorpusSearchResult, validate_corpus_result,
};
use crate::error::SimilarityError;
use crate::fingerprint::{ContentCoverage, FINGERPRINT_VERSION, LEGACY_FINGERPRINT_VERSION};
use crate::normalize::bound_string;
use crate::similarity::SIMILARITY_ALGORITHM_VERSION;

fn sha16(digest: &str) -> &str {
    digest.get(..16).unwrap_or(digest)
}

fn bounded(value: &str, max: usize) -> String {
    bound_string(value, max).0
}

fn canonical_order<'a>(
    comparison: &'a PairwiseComparison,
) -> (&'a ArtifactIdentity, &'a ArtifactIdentity) {
    let a = &comparison.artifact_a;
    let b = &comparison.artifact_b;
    if (a.sha256.as_str(), a.path.as_str()) <= (b.sha256.as_str(), b.path.as_str()) {
        (a, b)
    } else {
        (b, a)
    }
}

fn comparison_evidence_id(comparison: &PairwiseComparison) -> String {
    let suffix = comparison
        .comparison_id
        .strip_prefix("sim-")
        .unwrap_or(comparison.comparison_id.as_str());
    format!("sim-evidence-{suffix}")
}

fn comparison_confidence(comparison: &PairwiseComparison) -> Confidence {
    if comparison.exact_identity.identical {
        Confidence::Confirmed
    } else {
        Confidence::Unverified
    }
}

fn component_score_text(comparison: &PairwiseComparison, name: &str) -> String {
    comparison
        .components
        .iter()
        .find(|component| component.name == name)
        .map(|component| format_score(component.score))
        .unwrap_or_else(|| "not_comparable".to_string())
}

fn evidence_description(
    comparison: &PairwiseComparison,
    corpus: Option<&CorpusSearchEnvelope>,
) -> String {
    let (primary, peer) = canonical_order(comparison);
    let coverage = comparison.content_coverage.as_ref();
    let coverage_status = coverage
        .map(|value| value.status.as_str())
        .unwrap_or("LEGACY_V1_UNSPECIFIED");
    let fully_examined = coverage
        .map(|value| value.fully_examined_content)
        .unwrap_or(false);
    let coverage_scope = coverage
        .map(|value| value.content_similarity_scope.as_str())
        .unwrap_or("LEGACY_V1_UNSPECIFIED_COVERAGE");
    let corpus_note = match corpus {
        Some(search) => format!(
            " corpus_snapshot={} search_mode={} search_status={} complete_search={} unexamined_pairs={} continuation_available={} candidate_filter={}",
            search.snapshot_id,
            search.mode.as_str(),
            search.search_status,
            search.complete_search,
            search.pairs_unexamined,
            search.continuation_available,
            search.candidate_filter_version,
        ),
        None => String::new(),
    };
    let description = format!(
        "similarity comparison {}: primary={} peer={} status={} exact_identity={} score={} fingerprint={} legacy_fingerprint={} content_coverage={} fully_examined_content={} content_scope={} components=[metadata={} sections={} imports_exports={} content={}] algorithm={} shared_features={} different_features={} unavailable_features={}{}",
        comparison.comparison_id,
        primary.sha256,
        peer.sha256,
        comparison.status.as_str(),
        comparison.exact_identity.identical,
        format_score(comparison.overall_score),
        comparison.fingerprint_version,
        LEGACY_FINGERPRINT_VERSION,
        coverage_status,
        fully_examined,
        coverage_scope,
        component_score_text(comparison, "metadata"),
        component_score_text(comparison, "sections"),
        component_score_text(comparison, "imports_exports"),
        component_score_text(comparison, "content"),
        comparison.algorithm_version,
        comparison.shared_features.len(),
        comparison.different_features.len(),
        comparison.unavailable_features.len(),
        corpus_note,
    );
    bounded(&description, 1024)
}

fn file_fact(identity: &ArtifactIdentity) -> FileFact {
    FileFact {
        artifact_sha256: identity.sha256.clone(),
        layer_id: format!("similarity-input-{}", sha16(&identity.sha256)),
        size: identity.size_bytes,
        file_kind: bounded(&identity.format, 64),
        detection_confidence: Confidence::Unverified,
    }
}

fn evidence_fact(
    comparison: &PairwiseComparison,
    corpus: Option<&CorpusSearchEnvelope>,
) -> EvidenceFact {
    let (primary, _) = canonical_order(comparison);
    EvidenceFact {
        evidence_id: comparison_evidence_id(comparison),
        artifact_sha256: primary.sha256.clone(),
        evidence_type: "SIMILARITY_COMPARISON".to_string(),
        source_offset: None,
        description: evidence_description(comparison, corpus),
        detection_method: bounded(&comparison.algorithm_version, 128),
        confidence: comparison_confidence(comparison),
        parent_evidence_id: None,
    }
}

fn fingerprint_finding_fact(
    identity: &ArtifactIdentity,
    fingerprint_version: &str,
    coverage: Option<&ContentCoverage>,
) -> SimilarityFindingFact {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "fingerprint_version".to_string(),
        fingerprint_version.to_string(),
    );
    metadata.insert(
        "normalized_fingerprint_sha256".to_string(),
        identity.normalized_fingerprint_sha256.clone(),
    );
    metadata.insert(
        "raw_fingerprint_sha256".to_string(),
        identity.raw_fingerprint_sha256.clone(),
    );
    metadata.insert("exact_sha256".to_string(), identity.sha256.clone());
    metadata.insert("format".to_string(), bounded(&identity.format, 64));
    metadata.insert(
        "architecture".to_string(),
        bounded(&identity.architecture, 128),
    );
    metadata.insert(
        "machine_type".to_string(),
        identity.machine_type.to_string(),
    );
    metadata.insert("endianness".to_string(), bounded(&identity.endianness, 32));
    metadata.insert("bits".to_string(), identity.bits.to_string());
    metadata.insert("size_bytes".to_string(), identity.size_bytes.to_string());
    metadata.insert(
        "section_count".to_string(),
        identity.section_count.to_string(),
    );
    metadata.insert(
        "import_library_count".to_string(),
        identity.import_library_count.to_string(),
    );
    metadata.insert(
        "imported_function_count".to_string(),
        identity.imported_function_count.to_string(),
    );
    metadata.insert(
        "export_count".to_string(),
        identity.export_count.to_string(),
    );
    metadata.insert(
        "content_chunk_count".to_string(),
        identity.content_chunk_count.to_string(),
    );
    metadata.insert(
        "content_coverage_status".to_string(),
        coverage
            .map(|value| value.status.clone())
            .unwrap_or_else(|| "LEGACY_V1_UNSPECIFIED".to_string()),
    );
    if let Some(coverage) = coverage {
        metadata.insert("content_coverage_scope".to_string(), coverage.scope.clone());
        metadata.insert(
            "content_bytes_available".to_string(),
            coverage.bytes_available.to_string(),
        );
        metadata.insert(
            "content_bytes_examined".to_string(),
            coverage.bytes_examined.to_string(),
        );
        metadata.insert(
            "content_bytes_unexamined".to_string(),
            coverage.bytes_unexamined.to_string(),
        );
        metadata.insert(
            "content_chunk_retention_status".to_string(),
            coverage.chunk_retention_status.clone(),
        );
        metadata.insert(
            "content_fully_examined".to_string(),
            coverage.fully_examined().to_string(),
        );
    } else {
        metadata.insert(
            "content_fully_examined".to_string(),
            "legacy_v1_unspecified".to_string(),
        );
    }
    SimilarityFindingFact {
        artifact_sha256: identity.sha256.clone(),
        subtype: "similarity_fingerprint".to_string(),
        confidence: Confidence::Confirmed,
        metadata,
        evidence_id: None,
    }
}

fn comparison_finding_fact(
    comparison: &PairwiseComparison,
    identity: &ArtifactIdentity,
    role: &str,
    primary: &ArtifactIdentity,
    peer: &ArtifactIdentity,
    evidence_id: &str,
    corpus: Option<&CorpusSearchEnvelope>,
) -> SimilarityFindingFact {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "comparison_id".to_string(),
        comparison.comparison_id.clone(),
    );
    metadata.insert("role".to_string(), role.to_string());
    metadata.insert(
        "artifact_primary_sha256".to_string(),
        primary.sha256.clone(),
    );
    metadata.insert("artifact_peer_sha256".to_string(), peer.sha256.clone());
    metadata.insert("status".to_string(), comparison.status.as_str().to_string());
    metadata.insert("comparable".to_string(), comparison.comparable.to_string());
    metadata.insert(
        "exact_identity".to_string(),
        comparison.exact_identity.identical.to_string(),
    );
    metadata.insert(
        "overall_score".to_string(),
        format_score(comparison.overall_score),
    );
    for component in &comparison.components {
        metadata.insert(
            format!("component_{}", component.name),
            format_score(component.score),
        );
    }
    metadata.insert(
        "algorithm_version".to_string(),
        comparison.algorithm_version.clone(),
    );
    metadata.insert(
        "fingerprint_version".to_string(),
        comparison.fingerprint_version.clone(),
    );
    metadata.insert(
        "fingerprint_primary_sha256".to_string(),
        primary.normalized_fingerprint_sha256.clone(),
    );
    metadata.insert(
        "fingerprint_peer_sha256".to_string(),
        peer.normalized_fingerprint_sha256.clone(),
    );
    metadata.insert(
        "shared_feature_count".to_string(),
        comparison.shared_features.len().to_string(),
    );
    metadata.insert(
        "different_feature_count".to_string(),
        comparison.different_features.len().to_string(),
    );
    metadata.insert(
        "unavailable_feature_count".to_string(),
        comparison.unavailable_features.len().to_string(),
    );
    metadata.insert(
        "availability_signature".to_string(),
        bounded(&availability_signature(comparison), 1024),
    );
    metadata.insert(
        "content_coverage_status".to_string(),
        comparison
            .content_coverage
            .as_ref()
            .map(|value| value.status.clone())
            .unwrap_or_else(|| "LEGACY_V1_UNSPECIFIED".to_string()),
    );
    metadata.insert(
        "content_fully_examined".to_string(),
        comparison
            .content_coverage
            .as_ref()
            .map(|value| value.fully_examined_content.to_string())
            .unwrap_or_else(|| "legacy_v1_unspecified".to_string()),
    );
    metadata.insert(
        "content_similarity_scope".to_string(),
        comparison
            .content_coverage
            .as_ref()
            .map(|value| value.content_similarity_scope.clone())
            .unwrap_or_else(|| "LEGACY_V1_UNSPECIFIED_COVERAGE".to_string()),
    );
    if let Some(coverage) = &comparison.content_coverage {
        metadata.insert(
            "sampled_score_hides_byte_difference".to_string(),
            coverage.sampled_score_hides_byte_difference.to_string(),
        );
        metadata.insert(
            "content_coverage_disclosure".to_string(),
            bounded(&coverage.disclosure, 1024),
        );
    }
    if let Some(search) = corpus {
        metadata.insert("corpus_snapshot_id".to_string(), search.snapshot_id.clone());
        metadata.insert("corpus_query_id".to_string(), search.query_id.clone());
        metadata.insert(
            "corpus_search_mode".to_string(),
            search.mode.as_str().to_string(),
        );
        metadata.insert(
            "corpus_search_status".to_string(),
            search.search_status.clone(),
        );
        metadata.insert(
            "corpus_complete_search".to_string(),
            search.complete_search.to_string(),
        );
        metadata.insert(
            "corpus_candidate_basis".to_string(),
            search.candidate_basis.clone(),
        );
        metadata.insert(
            "corpus_candidate_filter_version".to_string(),
            search.candidate_filter_version.clone(),
        );
        metadata.insert(
            "corpus_pairs_unexamined".to_string(),
            search.pairs_unexamined.to_string(),
        );
        metadata.insert(
            "corpus_continuation_available".to_string(),
            search.continuation_available.to_string(),
        );
        metadata.insert(
            "corpus_page_number".to_string(),
            search.pagination.page_number.to_string(),
        );
    }
    metadata.insert("summary".to_string(), bounded(&comparison.summary, 1024));
    SimilarityFindingFact {
        artifact_sha256: identity.sha256.clone(),
        subtype: "similarity_comparison".to_string(),
        confidence: comparison_confidence(comparison),
        metadata,
        evidence_id: Some(evidence_id.to_string()),
    }
}

fn coverage_for_identity<'a>(
    comparison: &'a PairwiseComparison,
    identity: &ArtifactIdentity,
) -> Option<&'a ContentCoverage> {
    let coverage = comparison.content_coverage.as_ref()?;
    if comparison.artifact_a.sha256 == identity.sha256
        && comparison.artifact_a.path == identity.path
        && comparison.artifact_a.normalized_fingerprint_sha256
            == identity.normalized_fingerprint_sha256
    {
        coverage.a.as_ref()
    } else if comparison.artifact_b.sha256 == identity.sha256
        && comparison.artifact_b.path == identity.path
        && comparison.artifact_b.normalized_fingerprint_sha256
            == identity.normalized_fingerprint_sha256
    {
        coverage.b.as_ref()
    } else {
        None
    }
}

fn push_comparison_facts(
    comparison: &PairwiseComparison,
    source: &mut InvestigationSource,
    facts: &mut Vec<SimilarityFindingFact>,
    seen_fingerprints: &mut std::collections::BTreeSet<String>,
    corpus: Option<&CorpusSearchEnvelope>,
) {
    let (primary, peer) = canonical_order(comparison);
    source.files.push(file_fact(primary));
    source.files.push(file_fact(peer));
    for identity in [primary, peer] {
        if seen_fingerprints.insert(identity.sha256.clone()) {
            facts.push(fingerprint_finding_fact(
                identity,
                &comparison.fingerprint_version,
                coverage_for_identity(comparison, identity),
            ));
        }
    }
    let evidence = evidence_fact(comparison, corpus);
    let evidence_id = evidence.evidence_id.clone();
    source.evidence.push(evidence);
    facts.push(comparison_finding_fact(
        comparison,
        primary,
        "primary",
        primary,
        peer,
        &evidence_id,
        corpus,
    ));
    facts.push(comparison_finding_fact(
        comparison,
        peer,
        "peer",
        primary,
        peer,
        &evidence_id,
        corpus,
    ));
}

/// Build a deterministic, validated Evidence Graph for one comparison.
pub fn build_comparison_graph(
    comparison: &PairwiseComparison,
    limits: &GraphLimits,
) -> Result<InvestigationGraph, SimilarityError> {
    validate_comparison(comparison)?;
    let limits = limits.clone().sanitized();
    let case_id = format!(
        "similarity-case-{}",
        sha16(
            comparison
                .comparison_id
                .strip_prefix("sim-")
                .unwrap_or(comparison.comparison_id.as_str())
        )
    );
    let mut source = InvestigationSource {
        case_id,
        report_schema_version: COMPARISON_SCHEMA_VERSION.to_string(),
        tool: tool_info(),
        ..Default::default()
    };
    let mut facts = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    push_comparison_facts(comparison, &mut source, &mut facts, &mut seen, None);
    let graph = GraphBuilder::new(limits.clone()).build_with_similarity_facts(&source, &facts)?;
    let validation = graph.validate(&limits);
    if !validation.valid {
        return Err(SimilarityError::Graph(
            layertrace_investigation_graph::GraphError::InvalidSource(format!(
                "similarity graph failed validation: {}",
                validation.summary()
            )),
        ));
    }
    Ok(graph)
}

/// Build a deterministic, validated Evidence Graph for a corpus search result.
///
/// All indexed corpus entries become `ARTIFACT` nodes; each returned match
/// adds fingerprint findings, a comparison evidence node and comparison
/// findings exactly as in [`build_comparison_graph`].
pub fn build_corpus_graph(
    result: &CorpusSearchResult,
    limits: &GraphLimits,
) -> Result<InvestigationGraph, SimilarityError> {
    validate_corpus_result(result)?;
    let limits = limits.clone().sanitized();
    let corpus_context = result.search.as_ref();
    let mut case_material = if corpus_context.is_some() {
        String::from("layertrace.similarity.corpus.case.v2\n")
    } else {
        String::from("layertrace.similarity.corpus.case.v1\n")
    };
    for entry in &result.entries {
        case_material.push_str(&entry.sha256);
        case_material.push(':');
        case_material.push_str(&entry.normalized_fingerprint_sha256);
        case_material.push('\n');
    }
    for matched in &result.matches {
        case_material.push_str(&matched.comparison.comparison_id);
        case_material.push('\n');
    }
    if let Some(search) = corpus_context {
        case_material.push_str(&format!(
            "search|{}|{}|{}|{}|{}|{}|{}\n",
            search.snapshot_id,
            search.query_id,
            search.mode.as_str(),
            search.search_status,
            search.pagination.page_number,
            search.pagination.match_offset_in_batch,
            search.complete_search
        ));
    }
    let case_digest = crate::normalize::domain_digest(
        if corpus_context.is_some() {
            "layertrace.similarity.corpus.case.v2"
        } else {
            "layertrace.similarity.corpus.case.v1"
        },
        case_material.as_bytes(),
    );
    let case_id = format!("similarity-corpus-{}", &case_digest[..16]);

    let mut source = InvestigationSource {
        case_id,
        report_schema_version: CORPUS_SCHEMA_VERSION.to_string(),
        tool: tool_info(),
        ..Default::default()
    };
    for (index, entry) in result.entries.iter().enumerate() {
        source.files.push(FileFact {
            artifact_sha256: entry.sha256.clone(),
            layer_id: format!("similarity-corpus-entry-{index:05}"),
            size: entry.size_bytes,
            file_kind: bounded(&entry.format, 64),
            detection_confidence: Confidence::Unverified,
        });
    }
    let mut facts = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for matched in &result.matches {
        push_comparison_facts(
            &matched.comparison,
            &mut source,
            &mut facts,
            &mut seen,
            corpus_context,
        );
    }
    let graph = GraphBuilder::new(limits.clone()).build_with_similarity_facts(&source, &facts)?;
    let validation = graph.validate(&limits);
    if !validation.valid {
        return Err(SimilarityError::Graph(
            layertrace_investigation_graph::GraphError::InvalidSource(format!(
                "similarity corpus graph failed validation: {}",
                validation.summary()
            )),
        ));
    }
    Ok(graph)
}

/// Human-readable one-line classification used by CLI report rendering.
pub fn comparison_status_label(status: ComparisonStatus) -> &'static str {
    match status {
        ComparisonStatus::IdenticalBytes => "identical bytes",
        ComparisonStatus::StructurallyCompared => "structurally compared",
        ComparisonStatus::FormatMismatch => "format mismatch (not comparable)",
    }
}

/// Engine metadata shared by reports and CLI.
pub fn engine_versions() -> (&'static str, &'static str) {
    (SIMILARITY_ALGORITHM_VERSION, FINGERPRINT_VERSION)
}
