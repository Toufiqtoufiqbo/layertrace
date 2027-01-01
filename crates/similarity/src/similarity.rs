//! Explainable Weighted-Jaccard similarity over normalized feature tokens.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::fingerprint::{Fingerprint, NormalizedFingerprint};
use crate::limits::SimilarityLimits;
use crate::normalize::{domain_digest, normalize_name};

pub const SIMILARITY_ALGORITHM_VERSION: &str = "layertrace.similarity.weighted-jaccard.v1";

/// Component names in declared order.
pub const COMPONENT_NAMES: [&str; 4] = ["metadata", "sections", "imports_exports", "content"];

/// Declared component weights in millionths (sum = 1,000,000).
pub const COMPONENT_WEIGHTS_MICROS: [(&str, u32); 4] = [
    ("metadata", 200_000),
    ("sections", 350_000),
    ("imports_exports", 200_000),
    ("content", 250_000),
];

/// Score of one independent similarity component.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentScore {
    pub name: String,
    pub available: bool,
    pub score: Option<f64>,
    pub weight: f64,
    /// Weight normalized across available components (0 when unavailable).
    pub effective_weight: f64,
    pub shared_count: usize,
    pub different_count: usize,
    pub shared_features: Vec<String>,
    pub different_features: Vec<String>,
    pub unavailable_reason: Option<String>,
    pub feature_lists_truncated: bool,
}

/// Normalized token sets for the four components (deterministic BTree order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureTokens {
    pub metadata: BTreeSet<String>,
    pub sections: BTreeSet<String>,
    pub imports_exports: BTreeSet<String>,
    pub content: BTreeSet<String>,
}

impl FeatureTokens {
    pub fn all(&self) -> BTreeSet<String> {
        let mut all = BTreeSet::new();
        all.extend(self.metadata.iter().cloned());
        all.extend(self.sections.iter().cloned());
        all.extend(self.imports_exports.iter().cloned());
        all.extend(self.content.iter().cloned());
        all
    }

    /// Raw candidate tokens used by the V0.3.1 legacy filter (kept for
    /// historical tests/fuzz and the pure `select_candidate_pairs` helper).
    pub fn candidate_tokens(&self) -> BTreeSet<String> {
        let mut tokens = BTreeSet::new();
        for token in &self.sections {
            if token.starts_with("name:") || token.starts_with("desc:") {
                tokens.insert(token.clone());
            }
        }
        tokens.extend(
            self.imports_exports
                .iter()
                .filter(|token| {
                    token.starts_with("lib:")
                        || token.starts_with("api:")
                        || token.starts_with("exp:")
                })
                .cloned(),
        );
        tokens.extend(
            self.content
                .iter()
                .filter(|token| token.starts_with("chunk:"))
                .cloned(),
        );
        if tokens.is_empty() {
            tokens.extend(Self::empty_surface_fallback_tokens(&self.metadata));
        }
        tokens
    }

    fn empty_surface_fallback_tokens(metadata: &BTreeSet<String>) -> BTreeSet<String> {
        let mut tokens = BTreeSet::new();
        tokens.insert("empty_surface=1".to_string());
        for token in metadata {
            if token.starts_with("format=")
                || token.starts_with("arch=")
                || token.starts_with("bits=")
                || token.starts_with("endian=")
                || token.starts_with("entry_present=")
            {
                tokens.insert(format!("empty_surface:{token}"));
            }
        }
        tokens
    }

    /// V0.3.2 candidate evidence tokens (before dataset rarity filtering).
    ///
    /// Section names are intentionally excluded: a standard section name such
    /// as `.text` is not sufficient evidence of similarity. Descriptors,
    /// imported/exported symbols and content chunk hashes remain. Files with
    /// no section/symbol/content tokens use the bounded empty-surface fallback.
    pub fn candidate_tokens_v2(&self) -> BTreeSet<String> {
        let mut tokens = BTreeSet::new();
        for token in &self.sections {
            if token.starts_with("desc:") {
                tokens.insert(token.clone());
            }
        }
        tokens.extend(
            self.imports_exports
                .iter()
                .filter(|token| {
                    token.starts_with("lib:")
                        || token.starts_with("api:")
                        || token.starts_with("exp:")
                })
                .cloned(),
        );
        tokens.extend(
            self.content
                .iter()
                .filter(|token| token.starts_with("chunk:"))
                .cloned(),
        );
        if tokens.is_empty() {
            tokens.extend(Self::empty_surface_fallback_tokens(&self.metadata));
        }
        tokens
    }

    /// Deterministic structural profile bucket for candidate grouping.
    ///
    /// Built from normalized section descriptors plus architecture/bitness/
    /// endianness (or the empty-surface fallback when there are no sections).
    pub fn candidate_profile_key(&self) -> String {
        let mut material = String::new();
        for token in &self.metadata {
            if token.starts_with("arch=")
                || token.starts_with("bits=")
                || token.starts_with("endian=")
            {
                material.push_str(token);
                material.push('\u{1e}');
            }
        }
        let mut descriptors: Vec<&String> = self
            .sections
            .iter()
            .filter(|token| token.starts_with("desc:"))
            .collect();
        descriptors.sort();
        if descriptors.is_empty() {
            let fallback = Self::empty_surface_fallback_tokens(&self.metadata);
            material.push_str("empty:");
            for token in fallback {
                material.push_str(&token);
                material.push('\u{1e}');
            }
        } else {
            material.push_str("sections:");
            for descriptor in descriptors {
                material.push_str(descriptor);
                material.push('\u{1e}');
            }
        }
        domain_digest(
            "layertrace.similarity.candidate_profile.v2",
            material.as_bytes(),
        )
    }
}

/// Derive deterministic component token sets from a normalized fingerprint.
pub fn feature_tokens(normalized: &NormalizedFingerprint) -> FeatureTokens {
    let mut metadata = BTreeSet::new();
    let meta = &normalized.metadata;
    metadata.insert(format!("format={}", meta.format));
    metadata.insert(format!("arch={}", normalize_name(&meta.architecture, 64)));
    metadata.insert(format!("machine={}", meta.machine_type));
    metadata.insert(format!("bits={}", meta.bits));
    metadata.insert(format!("endian={}", normalize_name(&meta.endianness, 16)));
    metadata.insert(format!("entry_present={}", meta.entry_point_present));
    metadata.insert(format!(
        "entry_section={}",
        meta.entry_point_section.as_deref().unwrap_or("none")
    ));
    metadata.insert(format!("size_bucket={}", meta.size_bucket));
    metadata.insert(format!(
        "section_count_bucket={}",
        meta.section_count_bucket
    ));
    metadata.insert(format!(
        "section_align={}",
        meta.section_alignment
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".to_string())
    ));
    metadata.insert(format!(
        "file_align={}",
        meta.file_alignment
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".to_string())
    ));

    let mut sections = BTreeSet::new();
    for section in &normalized.sections {
        sections.insert(format!("name:{}", section.name));
        sections.insert(format!("perm:{}", section.permissions));
        sections.insert(format!(
            "desc:{}|{}|sz={}|rel={}|v2r={}|ent={}",
            section.name,
            section.permissions,
            section.size_bucket,
            section.relative_size_bucket,
            section.virtual_to_raw,
            section.entropy_band
        ));
    }
    sections.insert(format!("count_bucket={}", meta.section_count_bucket));
    let order_bytes = normalized.section_order.join("\u{1f}");
    let order_digest = domain_digest(
        "layertrace.similarity.section_order.v1",
        order_bytes.as_bytes(),
    );
    sections.insert(format!("order={}", &order_digest[..32]));

    let mut imports_exports = BTreeSet::new();
    for library in &normalized.import_libraries {
        imports_exports.insert(format!("lib:{library}"));
    }
    for function in &normalized.imported_functions {
        imports_exports.insert(format!("api:{function}"));
    }
    for export in &normalized.exports {
        imports_exports.insert(format!("exp:{export}"));
    }

    let mut content = BTreeSet::new();
    for chunk in &normalized.content_chunks {
        content.insert(format!("chunk:{chunk}"));
    }

    FeatureTokens {
        metadata,
        sections,
        imports_exports,
        content,
    }
}

fn score_available(
    name: &str,
    weight_micros: u32,
    a: &BTreeSet<String>,
    b: &BTreeSet<String>,
    max_features: usize,
) -> ComponentScore {
    let shared: Vec<String> = a.intersection(b).cloned().collect();
    let different_set: BTreeSet<String> = a.symmetric_difference(b).cloned().collect();
    let different: Vec<String> = different_set.into_iter().collect();
    let union = a.len() + b.len() - shared.len();
    let score = if union == 0 {
        1.0
    } else {
        round6(shared.len() as f64 / union as f64)
    };
    let shared_truncated = shared.len() > max_features;
    let different_truncated = different.len() > max_features;
    ComponentScore {
        name: name.to_string(),
        available: true,
        score: Some(score.clamp(0.0, 1.0)),
        weight: weight_micros as f64 / 1_000_000.0,
        effective_weight: 0.0,
        shared_count: shared.len(),
        different_count: different.len(),
        shared_features: shared.into_iter().take(max_features).collect(),
        different_features: different.into_iter().take(max_features).collect(),
        unavailable_reason: None,
        feature_lists_truncated: shared_truncated || different_truncated,
    }
}

fn score_unavailable(name: &str, weight_micros: u32, reason: String) -> ComponentScore {
    ComponentScore {
        name: name.to_string(),
        available: false,
        score: None,
        weight: weight_micros as f64 / 1_000_000.0,
        effective_weight: 0.0,
        shared_count: 0,
        different_count: 0,
        shared_features: Vec::new(),
        different_features: Vec::new(),
        unavailable_reason: Some(reason),
        feature_lists_truncated: false,
    }
}

/// Round a score to six decimal places, clamped to [0, 1].
pub fn round6(value: f64) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    ((value.clamp(0.0, 1.0) * 1_000_000.0).round() / 1_000_000.0).clamp(0.0, 1.0)
}

/// Convert a score to fixed-point millionths for integer graph metadata.
pub fn score_micros(value: f64) -> u32 {
    (round6(value) * 1_000_000.0)
        .round()
        .clamp(0.0, 1_000_000.0) as u32
}

/// Aggregate explanation over all components.
#[derive(Debug, Clone, PartialEq)]
pub struct SimilarityEvaluation {
    pub overall_score: Option<f64>,
    pub components: Vec<ComponentScore>,
    pub shared_features: Vec<String>,
    pub different_features: Vec<String>,
    pub unavailable_features: Vec<String>,
    pub feature_lists_truncated: bool,
}

/// Evaluate structural similarity for two fingerprints.
///
/// Precondition: both fingerprints have the same supported format. Use the
/// comparison API for non-comparable inputs.
pub fn evaluate(
    a: &Fingerprint,
    b: &Fingerprint,
    limits: &SimilarityLimits,
) -> SimilarityEvaluation {
    let limits = limits.clone().sanitized();
    let max_features = limits.max_explanation_features;
    let tokens_a = feature_tokens(&a.normalized);
    let tokens_b = feature_tokens(&b.normalized);

    let mut components = Vec::with_capacity(4);
    let mut unavailable = Vec::new();

    // metadata / sections / imports_exports are available for parsed formats.
    let metadata = score_available(
        "metadata",
        COMPONENT_WEIGHTS_MICROS[0].1,
        &tokens_a.metadata,
        &tokens_b.metadata,
        max_features,
    );
    let sections = score_available(
        "sections",
        COMPONENT_WEIGHTS_MICROS[1].1,
        &tokens_a.sections,
        &tokens_b.sections,
        max_features,
    );
    let imports_exports = score_available(
        "imports_exports",
        COMPONENT_WEIGHTS_MICROS[2].1,
        &tokens_a.imports_exports,
        &tokens_b.imports_exports,
        max_features,
    );
    let content = if tokens_a.content.is_empty() && tokens_b.content.is_empty() {
        let reason = "no section content chunks on either input".to_string();
        unavailable.push(format!("content: {reason}"));
        score_unavailable("content", COMPONENT_WEIGHTS_MICROS[3].1, reason)
    } else if tokens_a.content.is_empty() || tokens_b.content.is_empty() {
        let reason = "content chunks absent on at least one input".to_string();
        unavailable.push(format!("content: {reason}"));
        score_unavailable("content", COMPONENT_WEIGHTS_MICROS[3].1, reason)
    } else {
        score_available(
            "content",
            COMPONENT_WEIGHTS_MICROS[3].1,
            &tokens_a.content,
            &tokens_b.content,
            max_features,
        )
    };

    for note in a.feature_notes() {
        unavailable.push(format!("parser: {note}"));
    }
    for note in b.feature_notes() {
        unavailable.push(format!("parser: {note}"));
    }
    unavailable.sort();
    unavailable.dedup();

    components.push(metadata);
    components.push(sections);
    components.push(imports_exports);
    components.push(content);

    let available_weight: f64 = components
        .iter()
        .filter(|component| component.available)
        .map(|component| component.weight)
        .sum();
    let mut weighted_sum = 0.0;
    for component in &mut components {
        if component.available {
            if available_weight > 0.0 {
                component.effective_weight = round6(component.weight / available_weight);
            }
            weighted_sum += component.weight * component.score.unwrap_or(0.0);
        } else {
            component.effective_weight = 0.0;
        }
    }
    let overall = if available_weight > 0.0 {
        Some(round6(weighted_sum / available_weight))
    } else {
        None
    };

    let mut shared_all: BTreeSet<String> = BTreeSet::new();
    let mut different_all: BTreeSet<String> = BTreeSet::new();
    let mut truncated = false;
    for component in &components {
        truncated |= component.feature_lists_truncated;
        for feature in &component.shared_features {
            shared_all.insert(format!("{}:{}", component.name, feature));
        }
        for feature in &component.different_features {
            different_all.insert(format!("{}:{}", component.name, feature));
        }
    }
    let shared_truncated = shared_all.len() > max_features;
    let different_truncated = different_all.len() > max_features;
    truncated |= shared_truncated || different_truncated;

    SimilarityEvaluation {
        overall_score: overall,
        components,
        shared_features: shared_all.into_iter().take(max_features).collect(),
        different_features: different_all.into_iter().take(max_features).collect(),
        unavailable_features: unavailable,
        feature_lists_truncated: truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_sum_to_one() {
        let total: u32 = COMPONENT_WEIGHTS_MICROS.iter().map(|(_, w)| *w).sum();
        assert_eq!(total, 1_000_000);
    }

    #[test]
    fn round6_clamps_and_rounds() {
        assert_eq!(round6(0.123456789), 0.123457);
        assert_eq!(round6(-1.0), 0.0);
        assert_eq!(round6(2.0), 1.0);
        assert_eq!(round6(f64::NAN), 0.0);
    }

    #[test]
    fn score_micros_matches_round6() {
        assert_eq!(score_micros(0.5), 500_000);
        assert_eq!(score_micros(1.0), 1_000_000);
        assert_eq!(score_micros(0.1234567), 123_457);
    }

    #[test]
    fn available_component_score_is_symmetric() {
        let a: BTreeSet<String> = ["a", "b", "c"].into_iter().map(str::to_string).collect();
        let b: BTreeSet<String> = ["b", "c", "d"].into_iter().map(str::to_string).collect();
        let left = score_available("x", 100_000, &a, &b, 8);
        let right = score_available("x", 100_000, &b, &a, 8);
        assert_eq!(left, right);
        assert_eq!(left.score, Some(0.5));
        assert_eq!(left.shared_features, vec!["b", "c"]);
        assert_eq!(left.different_features, vec!["a", "d"]);
    }

    #[test]
    fn empty_available_sets_score_one() {
        let empty = BTreeSet::new();
        let score = score_available("x", 100_000, &empty, &empty, 8);
        assert!(score.available);
        assert_eq!(score.score, Some(1.0));
    }

    #[test]
    fn feature_lists_are_bounded_and_flagged() {
        let a: BTreeSet<String> = (0..20).map(|i| format!("a{i}")).collect();
        let b: BTreeSet<String> = (10..30).map(|i| format!("a{i}")).collect();
        let score = score_available("x", 100_000, &a, &b, 4);
        assert_eq!(score.shared_features.len(), 4);
        assert_eq!(score.different_features.len(), 4);
        assert!(score.feature_lists_truncated);
        assert!(score.shared_count > 4);
    }
}
