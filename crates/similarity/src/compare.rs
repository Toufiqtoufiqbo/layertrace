//! Pairwise comparison result model, serialization and validation.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::SimilarityError;
use crate::fingerprint::{
    ContentCoverage, FINGERPRINT_VERSION, Fingerprint, fingerprint_file,
    is_supported_fingerprint_version, validate_fingerprint,
};
use crate::limits::SimilarityLimits;
use crate::normalize::{bound_string, domain_digest};
use crate::similarity::{
    COMPONENT_NAMES, COMPONENT_WEIGHTS_MICROS, ComponentScore, SIMILARITY_ALGORITHM_VERSION,
    SimilarityEvaluation, evaluate, round6, score_micros,
};

pub const COMPARISON_SCHEMA_VERSION: &str = "layertrace.similarity.comparison.v1";

/// How a pair was classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ComparisonStatus {
    IdenticalBytes,
    StructurallyCompared,
    FormatMismatch,
}

impl ComparisonStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdenticalBytes => "IDENTICAL_BYTES",
            Self::StructurallyCompared => "STRUCTURALLY_COMPARED",
            Self::FormatMismatch => "FORMAT_MISMATCH",
        }
    }
}

/// Bounded identity summary of one compared artifact (path is a label only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIdentity {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub format: String,
    pub architecture: String,
    pub machine_type: u64,
    pub endianness: String,
    pub bits: u8,
    pub section_count: usize,
    pub import_library_count: usize,
    pub imported_function_count: usize,
    pub export_count: usize,
    pub content_chunk_count: usize,
    pub raw_fingerprint_sha256: String,
    pub normalized_fingerprint_sha256: String,
}

impl ArtifactIdentity {
    pub fn from_fingerprint(fingerprint: &Fingerprint) -> Self {
        Self {
            path: fingerprint.input.path.clone(),
            sha256: fingerprint.exact_identity.sha256.clone(),
            size_bytes: fingerprint.exact_identity.size_bytes,
            format: fingerprint.parser.format.clone(),
            architecture: fingerprint.normalized.metadata.architecture.clone(),
            machine_type: fingerprint.normalized.metadata.machine_type,
            endianness: fingerprint.normalized.metadata.endianness.clone(),
            bits: fingerprint.normalized.metadata.bits,
            section_count: fingerprint.raw.file_metadata.section_count,
            import_library_count: fingerprint.raw.import_libraries.len(),
            imported_function_count: fingerprint.raw.imported_functions.len(),
            export_count: fingerprint.raw.exports.len(),
            content_chunk_count: fingerprint.normalized.content_chunks.len(),
            raw_fingerprint_sha256: fingerprint.raw_fingerprint_sha256.clone(),
            normalized_fingerprint_sha256: fingerprint.normalized_fingerprint_sha256.clone(),
        }
    }
}

/// Separate exact-identity finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactIdentityResult {
    pub identical: bool,
    pub sha256_a: String,
    pub sha256_b: String,
    pub size_a: u64,
    pub size_b: u64,
    pub explanation: String,
}

/// Explicit content coverage and scope disclosure for a comparison (V0.3.2).
///
/// The content component score remains the Weighted-Jaccard score over the
/// retained chunk hashes, but this structure states whether those hashes cover
/// all examined section bytes or only a deterministic sample, and whether any
/// bytes were left unexamined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonContentCoverage {
    /// `FULL`, `SAMPLED`, `PARTIAL`, `NONE`, `NOT_EVALUATED`,
    /// `LEGACY_V1_COMPLETE_AS_REPORTED`, or `LEGACY_V1_PARTIAL_OR_SAMPLED`.
    pub status: String,
    pub byte_coverage_complete: bool,
    pub chunk_set_complete: bool,
    /// True only when every valid section byte and the complete chunk set were
    /// examined for both files and the content component is available.
    pub fully_examined_content: bool,
    pub content_similarity_scope: String,
    /// True when the chunk-hash content component is 1.0 while the explicit
    /// full examined-byte digests differ (or coverage is partial and 1.0 is
    /// therefore not a full-content identity claim).
    pub sampled_score_hides_byte_difference: bool,
    pub a: Option<ContentCoverage>,
    pub b: Option<ContentCoverage>,
    pub disclosure: String,
}

/// Complete explainable result of comparing two artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairwiseComparison {
    pub schema_version: String,
    pub comparison_id: String,
    pub algorithm_version: String,
    pub fingerprint_version: String,
    pub artifact_a: ArtifactIdentity,
    pub artifact_b: ArtifactIdentity,
    pub status: ComparisonStatus,
    pub comparable: bool,
    pub exact_identity: ExactIdentityResult,
    pub overall_score: Option<f64>,
    pub components: Vec<ComponentScore>,
    pub shared_features: Vec<String>,
    pub different_features: Vec<String>,
    pub unavailable_features: Vec<String>,
    pub feature_lists_truncated: bool,
    /// Raw fingerprint fields that differ even when normalization maps them to
    /// identical structural tokens (e.g. `raw.file_metadata.pe_timestamp`).
    pub raw_field_differences: Vec<String>,
    pub raw_differences_truncated: bool,
    pub summary: String,
    pub limitations: Vec<String>,
    /// Additive V0.3.2 field; absent on legacy documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_coverage: Option<ComparisonContentCoverage>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct CanonicalArtifactCore {
    sha256: String,
    size_bytes: u64,
    format: String,
    architecture: String,
    machine_type: u64,
    endianness: String,
    bits: u8,
    section_count: usize,
    import_library_count: usize,
    imported_function_count: usize,
    export_count: usize,
    content_chunk_count: usize,
    raw_fingerprint_sha256: String,
    normalized_fingerprint_sha256: String,
}

impl CanonicalArtifactCore {
    fn from_identity(identity: &ArtifactIdentity) -> Self {
        Self {
            sha256: identity.sha256.clone(),
            size_bytes: identity.size_bytes,
            format: identity.format.clone(),
            architecture: identity.architecture.clone(),
            machine_type: identity.machine_type,
            endianness: identity.endianness.clone(),
            bits: identity.bits,
            section_count: identity.section_count,
            import_library_count: identity.import_library_count,
            imported_function_count: identity.imported_function_count,
            export_count: identity.export_count,
            content_chunk_count: identity.content_chunk_count,
            raw_fingerprint_sha256: identity.raw_fingerprint_sha256.clone(),
            normalized_fingerprint_sha256: identity.normalized_fingerprint_sha256.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ComponentCore {
    name: String,
    available: bool,
    score_micros: Option<u32>,
    shared_count: usize,
    different_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ComparisonCore {
    schema_version: String,
    algorithm_version: String,
    fingerprint_version: String,
    artifacts: Vec<CanonicalArtifactCore>,
    status: String,
    comparable: bool,
    exact_identical: bool,
    overall_score_micros: Option<u32>,
    components: Vec<ComponentCore>,
    raw_field_differences: Vec<String>,
    raw_differences_truncated: bool,
}

#[allow(clippy::too_many_arguments)]
fn comparison_core(
    schema_version: &str,
    algorithm_version: &str,
    fingerprint_version: &str,
    artifact_a: &ArtifactIdentity,
    artifact_b: &ArtifactIdentity,
    status: ComparisonStatus,
    comparable: bool,
    exact_identical: bool,
    overall_score: Option<f64>,
    components: &[ComponentScore],
    raw_field_differences: &[String],
    raw_differences_truncated: bool,
) -> ComparisonCore {
    let mut artifacts = vec![
        CanonicalArtifactCore::from_identity(artifact_a),
        CanonicalArtifactCore::from_identity(artifact_b),
    ];
    artifacts.sort();
    let components = components
        .iter()
        .map(|component| ComponentCore {
            name: component.name.clone(),
            available: component.available,
            score_micros: component.score.map(score_micros),
            shared_count: component.shared_count,
            different_count: component.different_count,
        })
        .collect();
    ComparisonCore {
        schema_version: schema_version.to_string(),
        algorithm_version: algorithm_version.to_string(),
        fingerprint_version: fingerprint_version.to_string(),
        artifacts,
        status: status.as_str().to_string(),
        comparable,
        exact_identical,
        overall_score_micros: overall_score.map(score_micros),
        components,
        raw_field_differences: raw_field_differences.to_vec(),
        raw_differences_truncated,
    }
}

fn compute_raw_differences(
    a: &Fingerprint,
    b: &Fingerprint,
    max_features: usize,
) -> (Vec<String>, bool) {
    let mut all: Vec<String> = Vec::new();
    let ma = &a.raw.file_metadata;
    let mb = &b.raw.file_metadata;
    let mut metadata_diff = |name: &str, differs: bool| {
        if differs {
            all.push(format!("raw.file_metadata.{name}"));
        }
    };
    metadata_diff("format", ma.format != mb.format);
    metadata_diff("architecture", ma.architecture != mb.architecture);
    metadata_diff("machine_type", ma.machine_type != mb.machine_type);
    metadata_diff("endianness", ma.endianness != mb.endianness);
    metadata_diff("bits", ma.bits != mb.bits);
    metadata_diff("entry_point", ma.entry_point != mb.entry_point);
    metadata_diff(
        "entry_point_kind",
        ma.entry_point_kind != mb.entry_point_kind,
    );
    metadata_diff("file_size", ma.file_size != mb.file_size);
    metadata_diff("image_base", ma.image_base != mb.image_base);
    metadata_diff("pe_timestamp", ma.pe_timestamp != mb.pe_timestamp);
    metadata_diff(
        "section_alignment",
        ma.section_alignment != mb.section_alignment,
    );
    metadata_diff("file_alignment", ma.file_alignment != mb.file_alignment);
    metadata_diff("overlay_size", ma.overlay_size != mb.overlay_size);
    metadata_diff("section_count", ma.section_count != mb.section_count);

    let sa = &a.raw.sections;
    let sb = &b.raw.sections;
    if sa.len() != sb.len() {
        all.push("raw.sections.count".to_string());
    }
    for (index, (left, right)) in sa.iter().zip(sb.iter()).enumerate() {
        let mut differ = |field: &str, differs: bool| {
            if differs {
                all.push(format!("raw.sections[{index}].{field}"));
            }
        };
        differ("name", left.name != right.name);
        differ(
            "virtual_address",
            left.virtual_address != right.virtual_address,
        );
        differ("virtual_size", left.virtual_size != right.virtual_size);
        differ("file_offset", left.file_offset != right.file_offset);
        differ("file_size", left.file_size != right.file_size);
        differ(
            "entropy_scaled",
            left.entropy_scaled != right.entropy_scaled,
        );
        differ(
            "permissions",
            left.readable != right.readable
                || left.writable != right.writable
                || left.executable != right.executable,
        );
    }
    if a.raw.import_libraries != b.raw.import_libraries {
        all.push("raw.import_libraries".to_string());
    }
    if a.raw.imported_functions != b.raw.imported_functions {
        all.push("raw.imported_functions".to_string());
    }
    if a.raw.exports != b.raw.exports {
        all.push("raw.exports".to_string());
    }
    if a.raw.content_chunks != b.raw.content_chunks {
        all.push("raw.content_chunks".to_string());
    }
    if a.raw.content_bytes_sampled != b.raw.content_bytes_sampled {
        all.push("raw.content_bytes_sampled".to_string());
    }
    if a.raw.content_chunks_total != b.raw.content_chunks_total {
        all.push("raw.content_chunks_total".to_string());
    }
    if a.raw.content_truncated != b.raw.content_truncated {
        all.push("raw.content_truncated".to_string());
    }
    if a.raw.content_coverage != b.raw.content_coverage {
        all.push("raw.content_coverage".to_string());
    }

    let truncated = all.len() > max_features;
    all.truncate(max_features);
    (all, truncated)
}

fn compute_comparison_id(core: &ComparisonCore) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(core)?;
    Ok(format!(
        "sim-{}",
        domain_digest("layertrace.similarity.comparison.v1", &bytes)
    ))
}

fn limitations() -> Vec<String> {
    vec![
        "similarity score is an analytical lead backed by listed features, not proof or probability"
            .to_string(),
        "evaluation is structural only; it is not malware family detection or attribution"
            .to_string(),
        "relocation-sensitive section bytes are not masked; see normalization records".to_string(),
    ]
}

/// Deterministic availability signature for score-comparability checks.
///
/// Consumers must not compare two `overall_score` values without knowing which
/// evidence components contributed. This derives the signature from the
/// existing per-component fields; no new score-comparability schema field is
/// required beyond the additive `content_coverage` disclosure.
pub fn availability_signature(comparison: &PairwiseComparison) -> String {
    comparison
        .components
        .iter()
        .map(|component| {
            if component.available {
                format!(
                    "{}:available:eff={:.6}",
                    component.name, component.effective_weight
                )
            } else {
                format!(
                    "{}:unavailable:reason={}",
                    component.name,
                    component
                        .unavailable_reason
                        .as_deref()
                        .unwrap_or("unspecified")
                )
            }
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn coverage_rank(status: &str) -> u8 {
    match status {
        "FULL" => 5,
        "SAMPLED" => 4,
        "PARTIAL" => 3,
        "NONE" => 2,
        "LEGACY_V1_COMPLETE_AS_REPORTED" => 1,
        "LEGACY_V1_PARTIAL_OR_SAMPLED" => 0,
        _ => 0,
    }
}

fn build_content_coverage_summary(
    a: &Fingerprint,
    b: &Fingerprint,
    same_format: bool,
    evaluation: Option<&SimilarityEvaluation>,
) -> ComparisonContentCoverage {
    let a_cov = a.normalized.content_coverage.clone();
    let b_cov = b.normalized.content_coverage.clone();
    let content_component = evaluation.and_then(|value| {
        value
            .components
            .iter()
            .find(|component| component.name == "content")
    });
    let content_available = content_component.is_some_and(|component| component.available);
    let content_score = content_component.and_then(|component| component.score);

    let mut status = if !same_format {
        "NOT_EVALUATED".to_string()
    } else if !content_available {
        "NONE".to_string()
    } else {
        match (&a_cov, &b_cov) {
            (Some(left), Some(right)) => {
                if left.status == "PARTIAL" || right.status == "PARTIAL" {
                    "PARTIAL".to_string()
                } else if left.status == "SAMPLED" || right.status == "SAMPLED" {
                    "SAMPLED".to_string()
                } else if left.status == "NONE" || right.status == "NONE" {
                    "NONE".to_string()
                } else {
                    "FULL".to_string()
                }
            }
            _ => {
                if a.normalized.content_truncated || b.normalized.content_truncated {
                    "LEGACY_V1_PARTIAL_OR_SAMPLED".to_string()
                } else {
                    "LEGACY_V1_COMPLETE_AS_REPORTED".to_string()
                }
            }
        }
    };
    if same_format && !content_available && a_cov.is_none() && b_cov.is_none() {
        status = "NONE".to_string();
    }

    let (byte_coverage_complete, chunk_set_complete) = match (&a_cov, &b_cov) {
        (Some(left), Some(right)) => (
            left.bytes_unexamined == 0 && right.bytes_unexamined == 0,
            left.chunk_retention_status == "FULL" && right.chunk_retention_status == "FULL",
        ),
        _ => (
            !a.normalized.content_truncated && !b.normalized.content_truncated,
            !a.normalized.content_truncated && !b.normalized.content_truncated,
        ),
    };
    let fully_examined_content = same_format
        && content_available
        && matches!(status.as_str(), "FULL" | "LEGACY_V1_COMPLETE_AS_REPORTED");

    let examined_digest_differs = match (&a_cov, &b_cov) {
        (Some(left), Some(right)) => {
            left.examined_sections_sha256 != right.examined_sections_sha256
        }
        _ => false,
    };
    let sampled_score_hides_byte_difference =
        same_format && content_score == Some(1.0) && examined_digest_differs;

    let content_similarity_scope = match status.as_str() {
        "NOT_EVALUATED" => "NOT_EVALUATED",
        "NONE" => "UNAVAILABLE_NO_CONTENT_CHUNKS",
        "FULL" => "FULLY_EXAMINED_SECTION_CONTENT",
        "SAMPLED" => "BOTTOM_K_SAMPLED_CHUNKS_ALL_BYTES_EXAMINED",
        "PARTIAL" => "PARTIAL_BYTES_EXAMINED_BOUNDED_CHUNKS",
        "LEGACY_V1_COMPLETE_AS_REPORTED" => "LEGACY_V1_COMPLETE_AS_REPORTED",
        _ => "LEGACY_V1_PARTIAL_OR_SAMPLED",
    }
    .to_string();

    let disclosure = match status.as_str() {
        "FULL" => {
            "content score uses all valid declared section bytes and the complete deduplicated chunk-hash set for both inputs; no content sampling or truncation occurred.".to_string()
        }
        "SAMPLED" => {
            "all valid declared section bytes were examined, but at least one input retained only a deterministic bottom-k sample of its chunk hashes; content score is a sampled-chunk similarity, not a complete chunk-set identity.".to_string()
        }
        "PARTIAL" => {
            "only part of the valid declared section bytes was examined because a content byte budget was exhausted; unexamined byte ranges are listed and the content score describes only the examined prefix with bounded chunk retention, not the full file.".to_string()
        }
        "NONE" => {
            "no section content chunks were available; the content component is excluded and renormalized rather than treated as 0.0.".to_string()
        }
        "NOT_EVALUATED" => {
            "formats differ, so no content similarity or coverage comparison was evaluated; overall score is null.".to_string()
        }
        "LEGACY_V1_COMPLETE_AS_REPORTED" => {
            "legacy fingerprint v1 reports no truncation; coverage metadata was not recorded in v1, so scope is reported as legacy-complete only.".to_string()
        }
        _ => {
            "legacy fingerprint v1 reports truncation or sampling without explicit coverage metadata; content score is not a complete-content claim.".to_string()
        }
    };
    let disclosure = if sampled_score_hides_byte_difference {
        format!(
            "{disclosure} WARNING: chunk-based content score is 1.0 while examined section-byte digests differ; 1.0 is not evidence of full section byte identity."
        )
    } else if content_score == Some(1.0) && !fully_examined_content {
        format!(
            "{disclosure} NOTE: content score 1.0 is limited to the reported coverage scope and is not a full-content identity claim."
        )
    } else {
        disclosure
    };
    let (disclosure, _) = bound_string(&disclosure, 1024);
    let _ = coverage_rank;
    ComparisonContentCoverage {
        status,
        byte_coverage_complete,
        chunk_set_complete,
        fully_examined_content,
        content_similarity_scope,
        sampled_score_hides_byte_difference,
        a: a_cov,
        b: b_cov,
        disclosure,
    }
}

fn format_mismatch_components(pair_label: &str) -> Vec<ComponentScore> {
    let reason = format!("not evaluated: format mismatch ({pair_label})");
    COMPONENT_WEIGHTS_MICROS
        .iter()
        .map(|(name, micros)| ComponentScore {
            name: (*name).to_string(),
            available: false,
            score: None,
            weight: *micros as f64 / 1_000_000.0,
            effective_weight: 0.0,
            shared_count: 0,
            different_count: 0,
            shared_features: Vec::new(),
            different_features: Vec::new(),
            unavailable_reason: Some(reason.clone()),
            feature_lists_truncated: false,
        })
        .collect()
}

/// Compare two fingerprints (both already valid, supported formats).
pub fn compare_fingerprints(
    a: &Fingerprint,
    b: &Fingerprint,
    limits: &SimilarityLimits,
) -> PairwiseComparison {
    let limits = limits.clone().sanitized();
    let identity_a = ArtifactIdentity::from_fingerprint(a);
    let identity_b = ArtifactIdentity::from_fingerprint(b);
    let exact_identical = a.exact_identity.sha256 == b.exact_identity.sha256
        && a.exact_identity.size_bytes == b.exact_identity.size_bytes;
    let exact_identity = ExactIdentityResult {
        identical: exact_identical,
        sha256_a: a.exact_identity.sha256.clone(),
        sha256_b: b.exact_identity.sha256.clone(),
        size_a: a.exact_identity.size_bytes,
        size_b: b.exact_identity.size_bytes,
        explanation: if exact_identical {
            "complete SHA-256 digest and byte length match".to_string()
        } else {
            "SHA-256 digest differs; files are not byte-identical".to_string()
        },
    };
    let (raw_field_differences, raw_differences_truncated) =
        compute_raw_differences(a, b, limits.max_explanation_features);

    let same_format = a.parser.format == b.parser.format;
    if !same_format {
        let mut formats = [a.parser.format.as_str(), b.parser.format.as_str()];
        formats.sort_unstable();
        let pair_label = format!("{} vs {}", formats[0], formats[1]);
        let components = format_mismatch_components(&pair_label);
        let summary = format!(
            "not comparable: format mismatch ({pair_label}); no structural score was produced"
        );
        let unavailable_features = vec![format!(
            "all components: not evaluated due to format mismatch ({pair_label})"
        )];
        let core = comparison_core(
            COMPARISON_SCHEMA_VERSION,
            SIMILARITY_ALGORITHM_VERSION,
            FINGERPRINT_VERSION,
            &identity_a,
            &identity_b,
            ComparisonStatus::FormatMismatch,
            false,
            exact_identical,
            None,
            &components,
            &raw_field_differences,
            raw_differences_truncated,
        );
        let coverage_summary = build_content_coverage_summary(a, b, false, None);
        let comparison_id = compute_comparison_id(&core).unwrap_or_else(|_| "sim-invalid".into());
        return PairwiseComparison {
            schema_version: COMPARISON_SCHEMA_VERSION.to_string(),
            comparison_id,
            algorithm_version: SIMILARITY_ALGORITHM_VERSION.to_string(),
            fingerprint_version: FINGERPRINT_VERSION.to_string(),
            artifact_a: identity_a,
            artifact_b: identity_b,
            status: ComparisonStatus::FormatMismatch,
            comparable: false,
            exact_identity,
            overall_score: None,
            components,
            shared_features: Vec::new(),
            different_features: Vec::new(),
            unavailable_features,
            feature_lists_truncated: false,
            raw_field_differences,
            raw_differences_truncated,
            summary,
            limitations: limitations(),
            content_coverage: Some(coverage_summary),
        };
    }

    let evaluation = evaluate(a, b, &limits);
    let coverage_summary = build_content_coverage_summary(a, b, true, Some(&evaluation));
    let status = if exact_identical {
        ComparisonStatus::IdenticalBytes
    } else {
        ComparisonStatus::StructurallyCompared
    };
    let available_components = evaluation
        .components
        .iter()
        .filter(|component| component.available)
        .count();
    let raw_suffix = if raw_field_differences.is_empty() {
        String::new()
    } else {
        format!(
            "; {} raw field difference(s) listed{}",
            raw_field_differences.len(),
            if raw_differences_truncated {
                " (truncated)"
            } else {
                ""
            }
        )
    };
    let summary = match evaluation.overall_score {
        Some(score) => {
            if exact_identical {
                format!(
                    "exact byte identity confirmed (SHA-256 and size match); structural similarity = {:.6} across {} available component(s); {} shared, {} different, {} unavailable feature group(s){}",
                    score,
                    available_components,
                    evaluation.shared_features.len(),
                    evaluation.different_features.len(),
                    evaluation.unavailable_features.len(),
                    raw_suffix
                )
            } else {
                format!(
                    "exact identity: false (SHA-256 differs); structural similarity = {:.6} across {} available component(s); {} shared, {} different, {} unavailable feature group(s){}",
                    score,
                    available_components,
                    evaluation.shared_features.len(),
                    evaluation.different_features.len(),
                    evaluation.unavailable_features.len(),
                    raw_suffix
                )
            }
        }
        None => "no structural component was available; no overall score was produced".to_string(),
    };
    let coverage_suffix = if coverage_summary.fully_examined_content {
        format!(
            "; content_coverage={} (fully_examined_content=true)",
            coverage_summary.status
        )
    } else {
        format!(
            "; content_coverage={} (fully_examined_content=false; content score is scoped to {}): {}",
            coverage_summary.status,
            coverage_summary.content_similarity_scope,
            coverage_summary.disclosure
        )
    };
    let mut summary = format!("{summary}{coverage_suffix}");
    if summary.len() > 2048 {
        let mut end = 2048;
        while !summary.is_char_boundary(end) {
            end -= 1;
        }
        summary.truncate(end);
    }
    let mut dynamic_limitations = limitations();
    if !coverage_summary.fully_examined_content {
        dynamic_limitations.push(format!(
            "content coverage is {} (not fully examined): {}",
            coverage_summary.status, coverage_summary.disclosure
        ));
    }
    if coverage_summary.sampled_score_hides_byte_difference {
        dynamic_limitations.push(
            "sampled chunk content score 1.0 does not mean section bytes are identical; examined section-byte digests differ"
                .to_string(),
        );
    }
    let core = comparison_core(
        COMPARISON_SCHEMA_VERSION,
        SIMILARITY_ALGORITHM_VERSION,
        FINGERPRINT_VERSION,
        &identity_a,
        &identity_b,
        status,
        true,
        exact_identical,
        evaluation.overall_score,
        &evaluation.components,
        &raw_field_differences,
        raw_differences_truncated,
    );
    let comparison_id = compute_comparison_id(&core).unwrap_or_else(|_| "sim-invalid".into());
    PairwiseComparison {
        schema_version: COMPARISON_SCHEMA_VERSION.to_string(),
        comparison_id,
        algorithm_version: SIMILARITY_ALGORITHM_VERSION.to_string(),
        fingerprint_version: FINGERPRINT_VERSION.to_string(),
        artifact_a: identity_a,
        artifact_b: identity_b,
        status,
        comparable: true,
        exact_identity,
        overall_score: evaluation.overall_score,
        components: evaluation.components,
        shared_features: evaluation.shared_features,
        different_features: evaluation.different_features,
        unavailable_features: evaluation.unavailable_features,
        feature_lists_truncated: evaluation.feature_lists_truncated,
        raw_field_differences,
        raw_differences_truncated,
        summary,
        limitations: dynamic_limitations,
        content_coverage: Some(coverage_summary),
    }
}

/// Fingerprint and compare two files on disk.
pub fn compare_files(
    path_a: &Path,
    path_b: &Path,
    limits: &SimilarityLimits,
) -> Result<PairwiseComparison, SimilarityError> {
    let limits = limits.clone().sanitized();
    let size_a = std::fs::metadata(path_a)
        .map_err(|source| SimilarityError::Io {
            path: path_a.display().to_string(),
            source,
        })?
        .len();
    let size_b = std::fs::metadata(path_b)
        .map_err(|source| SimilarityError::Io {
            path: path_b.display().to_string(),
            source,
        })?
        .len();
    let total = size_a.saturating_add(size_b);
    if total > limits.max_total_bytes {
        return Err(SimilarityError::LimitExceeded {
            what: "max_total_bytes".to_string(),
            actual: total,
            limit: limits.max_total_bytes,
        });
    }
    let fingerprint_a = fingerprint_file(path_a, &limits)?;
    let fingerprint_b = fingerprint_file(path_b, &limits)?;
    Ok(compare_fingerprints(
        &fingerprint_a,
        &fingerprint_b,
        &limits,
    ))
}

/// Validate a comparison document including its deterministic comparison id.
pub fn validate_comparison(comparison: &PairwiseComparison) -> Result<(), SimilarityError> {
    if comparison.schema_version != COMPARISON_SCHEMA_VERSION {
        return Err(SimilarityError::InvalidResult(format!(
            "unsupported comparison schema '{}'",
            comparison.schema_version
        )));
    }
    if comparison.algorithm_version != SIMILARITY_ALGORITHM_VERSION {
        return Err(SimilarityError::InvalidResult(format!(
            "unsupported algorithm version '{}'",
            comparison.algorithm_version
        )));
    }
    if !is_supported_fingerprint_version(&comparison.fingerprint_version) {
        return Err(SimilarityError::InvalidResult(format!(
            "unsupported fingerprint version '{}'",
            comparison.fingerprint_version
        )));
    }
    if !layertrace_core::is_sha256_hex(&comparison.artifact_a.sha256)
        || !layertrace_core::is_sha256_hex(&comparison.artifact_b.sha256)
    {
        return Err(SimilarityError::InvalidResult(
            "artifact digest is not canonical SHA-256".to_string(),
        ));
    }
    if comparison.artifact_a.format != comparison.artifact_b.format {
        if comparison.status != ComparisonStatus::FormatMismatch
            || comparison.comparable
            || comparison.overall_score.is_some()
        {
            return Err(SimilarityError::InvalidResult(
                "format mismatch result has inconsistent comparability or score".to_string(),
            ));
        }
    } else if !comparison.comparable {
        return Err(SimilarityError::InvalidResult(
            "same-format comparison must be comparable".to_string(),
        ));
    }
    if comparison.status == ComparisonStatus::FormatMismatch {
        if comparison.comparable || comparison.overall_score.is_some() {
            return Err(SimilarityError::InvalidResult(
                "format mismatch must not carry an overall score".to_string(),
            ));
        }
        if comparison
            .components
            .iter()
            .any(|component| component.available)
            || comparison
                .components
                .iter()
                .any(|component| component.score.is_some())
        {
            return Err(SimilarityError::InvalidResult(
                "format mismatch must not expose component scores".to_string(),
            ));
        }
    }
    if let Some(score) = comparison.overall_score {
        if !score.is_finite() || !(0.0..=1.0).contains(&score) {
            return Err(SimilarityError::InvalidResult(
                "overall score is outside [0, 1]".to_string(),
            ));
        }
    }
    let expected_identical = comparison.artifact_a.sha256 == comparison.artifact_b.sha256
        && comparison.artifact_a.size_bytes == comparison.artifact_b.size_bytes;
    if comparison.exact_identity.identical != expected_identical {
        return Err(SimilarityError::InvalidResult(
            "exact identity flag is inconsistent with artifact digests/sizes".to_string(),
        ));
    }
    if comparison.exact_identity.sha256_a != comparison.artifact_a.sha256
        || comparison.exact_identity.sha256_b != comparison.artifact_b.sha256
        || comparison.exact_identity.size_a != comparison.artifact_a.size_bytes
        || comparison.exact_identity.size_b != comparison.artifact_b.size_bytes
    {
        return Err(SimilarityError::InvalidResult(
            "exact identity fields do not match artifact descriptors".to_string(),
        ));
    }
    if comparison.status == ComparisonStatus::IdenticalBytes && !expected_identical {
        return Err(SimilarityError::InvalidResult(
            "IDENTICAL_BYTES status without identical digests".to_string(),
        ));
    }
    if comparison.status == ComparisonStatus::StructurallyCompared && expected_identical {
        return Err(SimilarityError::InvalidResult(
            "STRUCTURALLY_COMPARED status with identical digests".to_string(),
        ));
    }
    if comparison.components.len() != COMPONENT_NAMES.len() {
        return Err(SimilarityError::InvalidResult(format!(
            "expected {} components, found {}",
            COMPONENT_NAMES.len(),
            comparison.components.len()
        )));
    }
    for (component, expected_name) in comparison.components.iter().zip(COMPONENT_NAMES) {
        if component.name != expected_name {
            return Err(SimilarityError::InvalidResult(format!(
                "component order/name mismatch: expected '{expected_name}', found '{}'",
                component.name
            )));
        }
        if !component.weight.is_finite() || component.weight <= 0.0 || component.weight > 1.0 {
            return Err(SimilarityError::InvalidResult(
                "component weight is outside (0, 1]".to_string(),
            ));
        }
        if !component.effective_weight.is_finite()
            || component.effective_weight < 0.0
            || component.effective_weight > 1.0
        {
            return Err(SimilarityError::InvalidResult(
                "component effective weight is outside [0, 1]".to_string(),
            ));
        }
        match (component.available, component.score) {
            (true, Some(score)) => {
                if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                    return Err(SimilarityError::InvalidResult(
                        "component score is outside [0, 1]".to_string(),
                    ));
                }
            }
            (false, None) => {}
            _ => {
                return Err(SimilarityError::InvalidResult(
                    "component availability and score disagree".to_string(),
                ));
            }
        }
        let hard_cap = SimilarityLimits::HARD_MAX_EXPLANATION_FEATURES;
        if component.shared_features.len() > hard_cap
            || component.different_features.len() > hard_cap
            || component.shared_features.len() > component.shared_count
            || component.different_features.len() > component.different_count
        {
            return Err(SimilarityError::InvalidResult(
                "component feature lists exceed hard bounds or counts".to_string(),
            ));
        }
    }
    if comparison.shared_features.len() > SimilarityLimits::HARD_MAX_EXPLANATION_FEATURES
        || comparison.different_features.len() > SimilarityLimits::HARD_MAX_EXPLANATION_FEATURES
        || comparison.raw_field_differences.len() > SimilarityLimits::HARD_MAX_EXPLANATION_FEATURES
    {
        return Err(SimilarityError::InvalidResult(
            "aggregate feature or raw-difference lists exceed hard bounds".to_string(),
        ));
    }
    if comparison.summary.is_empty() || comparison.summary.len() > 2048 {
        return Err(SimilarityError::InvalidResult(
            "summary is empty or over 2048 bytes".to_string(),
        ));
    }
    if let Some(cov) = &comparison.content_coverage {
        let allowed_status = [
            "FULL",
            "SAMPLED",
            "PARTIAL",
            "NONE",
            "NOT_EVALUATED",
            "LEGACY_V1_COMPLETE_AS_REPORTED",
            "LEGACY_V1_PARTIAL_OR_SAMPLED",
        ];
        if !allowed_status.contains(&cov.status.as_str()) {
            return Err(SimilarityError::InvalidResult(
                "comparison content_coverage status is invalid".to_string(),
            ));
        }
        if cov.disclosure.is_empty() || cov.disclosure.len() > 1024 {
            return Err(SimilarityError::InvalidResult(
                "comparison content_coverage disclosure is empty or over 1024 bytes".to_string(),
            ));
        }
        if comparison.status == ComparisonStatus::FormatMismatch
            && (cov.status != "NOT_EVALUATED" || cov.fully_examined_content)
        {
            return Err(SimilarityError::InvalidResult(
                "format mismatch must carry NOT_EVALUATED content coverage".to_string(),
            ));
        }
        if comparison.comparable && cov.status == "NOT_EVALUATED" {
            return Err(SimilarityError::InvalidResult(
                "comparable result cannot have NOT_EVALUATED content coverage".to_string(),
            ));
        }
        if cov.fully_examined_content
            && (!cov.byte_coverage_complete
                || !cov.chunk_set_complete
                || !matches!(
                    cov.status.as_str(),
                    "FULL" | "LEGACY_V1_COMPLETE_AS_REPORTED"
                ))
        {
            return Err(SimilarityError::InvalidResult(
                "fully_examined_content flag is inconsistent with coverage fields".to_string(),
            ));
        }
        if cov.sampled_score_hides_byte_difference
            && (comparison.status == ComparisonStatus::FormatMismatch
                || comparison
                    .components
                    .iter()
                    .find(|component| component.name == "content")
                    .and_then(|component| component.score)
                    != Some(1.0))
        {
            return Err(SimilarityError::InvalidResult(
                "sampled_score_hides_byte_difference requires content score 1.0 on a comparable pair"
                    .to_string(),
            ));
        }
        for entry in [&cov.a, &cov.b] {
            if let Some(coverage) = entry {
                if coverage.bytes_examined > coverage.bytes_available
                    || coverage.unexamined_ranges.len()
                        > crate::fingerprint::MAX_UNEXAMINED_RANGES_RETAINED
                {
                    return Err(SimilarityError::InvalidResult(
                        "comparison content_coverage entry exceeds bounds".to_string(),
                    ));
                }
            }
        }
    }
    let core = comparison_core(
        &comparison.schema_version,
        &comparison.algorithm_version,
        &comparison.fingerprint_version,
        &comparison.artifact_a,
        &comparison.artifact_b,
        comparison.status,
        comparison.comparable,
        comparison.exact_identity.identical,
        comparison.overall_score,
        &comparison.components,
        &comparison.raw_field_differences,
        comparison.raw_differences_truncated,
    );
    let expected_id = compute_comparison_id(&core)?;
    if expected_id != comparison.comparison_id {
        return Err(SimilarityError::InvalidResult(
            "comparison_id does not match the comparison content".to_string(),
        ));
    }
    Ok(())
}

/// Validate both fingerprints and compare them.
pub fn compare_validated_fingerprints(
    a: &Fingerprint,
    b: &Fingerprint,
    limits: &SimilarityLimits,
) -> Result<PairwiseComparison, SimilarityError> {
    validate_fingerprint(a)?;
    validate_fingerprint(b)?;
    let comparison = compare_fingerprints(a, b, limits);
    validate_comparison(&comparison)?;
    Ok(comparison)
}

/// Format a score for deterministic human-readable and metadata output.
pub fn format_score(score: Option<f64>) -> String {
    match score {
        Some(value) => format!("{:.6}", round6(value)),
        None => "not_comparable".to_string(),
    }
}
