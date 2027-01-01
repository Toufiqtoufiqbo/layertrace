//! Static declarative rule model, validation, registry and the approved
//! initial five rule definitions (non-active pending Phase 2 gates).

use std::fmt;

use layertrace_binary_analysis::BinaryFormat;
use layertrace_core::sha256_hex;
use serde::{Deserialize, Deserializer, Serialize};

use crate::condition::{Condition, ExpectedValue, Predicate, PredicateOperator};
use crate::dto::{
    BoundedString, BoundedVec, MAX_DTO_COLLECTION_ITEMS, MAX_DTO_RULE_ID_BYTES,
    MAX_DTO_STRING_BYTES, deserialize_bounded_string,
};
use crate::error::{DetectionError, RuleValidationCode, RuleValidationIssue, RuleValidationReport};
use crate::feature::{
    FeatureCatalog, FeatureKey, FeatureSpec, FeatureValue, FeatureValueType,
    is_supported_feature_model_version,
};
use crate::limits::DetectionLimits;
use crate::{
    DETECTION_ENGINE_VERSION, DETECTION_FEATURE_MODEL_VERSION, DETECTION_RULE_SET_VERSION,
};

/// Frozen digest of the exact built-in five-rule catalog (including metadata,
/// conditions and pending statuses). Updated only via reviewed code change.
pub const OFFICIAL_RULESET_SHA256: &str =
    "26f4d9b12fc1cb0475eafc0988922d932261e1ca4ea87ba8bddf74837ed51973";
/// Canonical prefix for custom registry identities. Custom registries can
/// never carry the official ruleset version or provenance.
pub const CUSTOM_RULESET_VERSION_PREFIX: &str = "layertrace.custom.ruleset.";

/// Stable rule identifier in the form `LT-<CATEGORY>-<4 DIGITS>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RuleId(String);

impl<'de> Deserialize<'de> for RuleId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self(
            deserialize_bounded_string::<D, MAX_DTO_RULE_ID_BYTES>(deserializer)?,
        ))
    }
}

impl RuleId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for RuleId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

/// Rule categories from the MVP specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleCategory {
    FormatIntegrity,
    StructuralAnomaly,
    ImportExport,
    EntropyContent,
    CrossEvidence,
    SimilarityContext,
}

impl RuleCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FormatIntegrity => "FORMAT_INTEGRITY",
            Self::StructuralAnomaly => "STRUCTURAL_ANOMALY",
            Self::ImportExport => "IMPORT_EXPORT",
            Self::EntropyContent => "ENTROPY_CONTENT",
            Self::CrossEvidence => "CROSS_EVIDENCE",
            Self::SimilarityContext => "SIMILARITY_CONTEXT",
        }
    }

    /// Frozen ID category token for this category.
    pub fn token(self) -> &'static str {
        match self {
            Self::FormatIntegrity => "INTEGRITY",
            Self::StructuralAnomaly => "STRUCT",
            Self::ImportExport => "IMPORT",
            Self::EntropyContent => "CONTENT",
            Self::CrossEvidence => "CROSS",
            Self::SimilarityContext => "SIM",
        }
    }

    /// Map an ID category token to its typed category. Unknown tokens are
    /// rejected by validation.
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "INTEGRITY" => Some(Self::FormatIntegrity),
            "STRUCT" => Some(Self::StructuralAnomaly),
            "IMPORT" => Some(Self::ImportExport),
            "CONTENT" => Some(Self::EntropyContent),
            "CROSS" => Some(Self::CrossEvidence),
            "SIM" => Some(Self::SimilarityContext),
            _ => None,
        }
    }
}

/// Finding class (separate from severity and evaluation status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingClass {
    StructuralObservation,
    SecurityObservation,
    SuspiciousIndicator,
}

impl FindingClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StructuralObservation => "STRUCTURAL_OBSERVATION",
            Self::SecurityObservation => "SECURITY_OBSERVATION",
            Self::SuspiciousIndicator => "SUSPICIOUS_INDICATOR",
        }
    }
}

/// Triage priority; never a probability of maliciousness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// Rule lifecycle/approval status. Only `Active` rules are evaluated by the
/// production evaluator registry path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RuleStatus {
    #[serde(rename = "PROPOSED")]
    Proposed,
    #[serde(rename = "APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW")]
    ApprovedPendingTestsAndBenignReview,
    #[serde(rename = "ACTIVE")]
    Active,
    #[serde(rename = "DISABLED")]
    Disabled,
    #[serde(rename = "DEPRECATED")]
    Deprecated,
}

impl RuleStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "PROPOSED",
            Self::ApprovedPendingTestsAndBenignReview => {
                "APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW"
            }
            Self::Active => "ACTIVE",
            Self::Disabled => "DISABLED",
            Self::Deprecated => "DEPRECATED",
        }
    }

    pub fn is_active(self) -> bool {
        self == Self::Active
    }
}

/// Evidence requirement policy (Phase 1 placeholder for future evidence
/// integration; no evidence ledger is touched here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceRequirement {
    AllEvaluatedConditions,
}

/// Availability policy: UNKNOWN is never converted to FALSE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AvailabilityPolicy {
    ThreeValuedNoUnknownAsFalse,
}

/// Rule provenance/rationale required for validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleProvenance {
    origin: String,
    rationale: String,
    review_basis: String,
}

#[derive(Deserialize)]
struct RuleProvenanceRepr {
    origin: BoundedString<MAX_DTO_STRING_BYTES>,
    rationale: BoundedString<MAX_DTO_STRING_BYTES>,
    review_basis: BoundedString<MAX_DTO_STRING_BYTES>,
}

impl<'de> Deserialize<'de> for RuleProvenance {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = RuleProvenanceRepr::deserialize(deserializer)?;
        Ok(Self {
            origin: repr.origin.0,
            rationale: repr.rationale.0,
            review_basis: repr.review_basis.0,
        })
    }
}

impl RuleProvenance {
    pub fn new(
        origin: impl Into<String>,
        rationale: impl Into<String>,
        review_basis: impl Into<String>,
    ) -> Self {
        Self {
            origin: origin.into(),
            rationale: rationale.into(),
            review_basis: review_basis.into(),
        }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    pub fn review_basis(&self) -> &str {
        &self.review_basis
    }
}

/// Compatibility metadata for a rule definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleCompatibility {
    min_engine_version: String,
    min_feature_model_version: String,
}

#[derive(Deserialize)]
struct RuleCompatibilityRepr {
    min_engine_version: BoundedString<MAX_DTO_STRING_BYTES>,
    min_feature_model_version: BoundedString<MAX_DTO_STRING_BYTES>,
}

impl<'de> Deserialize<'de> for RuleCompatibility {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = RuleCompatibilityRepr::deserialize(deserializer)?;
        Ok(Self {
            min_engine_version: repr.min_engine_version.0,
            min_feature_model_version: repr.min_feature_model_version.0,
        })
    }
}

impl RuleCompatibility {
    pub fn new(
        min_engine_version: impl Into<String>,
        min_feature_model_version: impl Into<String>,
    ) -> Self {
        Self {
            min_engine_version: min_engine_version.into(),
            min_feature_model_version: min_feature_model_version.into(),
        }
    }

    pub fn current() -> Self {
        Self::new(DETECTION_ENGINE_VERSION, DETECTION_FEATURE_MODEL_VERSION)
    }

    pub fn min_engine_version(&self) -> &str {
        &self.min_engine_version
    }

    pub fn min_feature_model_version(&self) -> &str {
        &self.min_feature_model_version
    }
}

/// Rule version number (starts at 1 and increments on semantic change).
pub type RuleVersion = u32;

/// Static declarative rule definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleSpec {
    rule_id: RuleId,
    rule_version: u32,
    name: String,
    description: String,
    category: RuleCategory,
    supported_formats: Vec<BinaryFormat>,
    required_features: Vec<FeatureKey>,
    condition: Condition,
    severity: Severity,
    finding_class: FindingClass,
    evidence_requirements: EvidenceRequirement,
    availability_policy: AvailabilityPolicy,
    provenance: RuleProvenance,
    compatibility: RuleCompatibility,
    status: RuleStatus,
}

#[derive(Deserialize)]
struct RuleSpecRepr {
    rule_id: RuleId,
    rule_version: u32,
    name: BoundedString<MAX_DTO_STRING_BYTES>,
    description: BoundedString<MAX_DTO_STRING_BYTES>,
    category: RuleCategory,
    supported_formats: BoundedVec<BinaryFormat, MAX_DTO_COLLECTION_ITEMS>,
    required_features: BoundedVec<FeatureKey, MAX_DTO_COLLECTION_ITEMS>,
    condition: Condition,
    severity: Severity,
    finding_class: FindingClass,
    evidence_requirements: EvidenceRequirement,
    availability_policy: AvailabilityPolicy,
    provenance: RuleProvenance,
    compatibility: RuleCompatibility,
    status: RuleStatus,
}

impl<'de> Deserialize<'de> for RuleSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = RuleSpecRepr::deserialize(deserializer)?;
        Ok(Self {
            rule_id: repr.rule_id,
            rule_version: repr.rule_version,
            name: repr.name.0,
            description: repr.description.0,
            category: repr.category,
            supported_formats: repr.supported_formats.0,
            required_features: repr.required_features.0,
            condition: repr.condition,
            severity: repr.severity,
            finding_class: repr.finding_class,
            evidence_requirements: repr.evidence_requirements,
            availability_policy: repr.availability_policy,
            provenance: repr.provenance,
            compatibility: repr.compatibility,
            status: repr.status,
        })
    }
}

impl RuleSpec {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rule_id: RuleId,
        rule_version: u32,
        name: impl Into<String>,
        description: impl Into<String>,
        category: RuleCategory,
        supported_formats: Vec<BinaryFormat>,
        required_features: Vec<FeatureKey>,
        condition: Condition,
        severity: Severity,
        finding_class: FindingClass,
        status: RuleStatus,
        provenance: RuleProvenance,
        compatibility: RuleCompatibility,
    ) -> Self {
        Self {
            rule_id,
            rule_version,
            name: name.into(),
            description: description.into(),
            category,
            supported_formats,
            required_features,
            condition,
            severity,
            finding_class,
            evidence_requirements: EvidenceRequirement::AllEvaluatedConditions,
            availability_policy: AvailabilityPolicy::ThreeValuedNoUnknownAsFalse,
            provenance,
            compatibility,
            status,
        }
    }

    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    pub fn rule_version(&self) -> u32 {
        self.rule_version
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn category(&self) -> RuleCategory {
        self.category
    }

    pub fn supported_formats(&self) -> &[BinaryFormat] {
        &self.supported_formats
    }

    pub fn required_features(&self) -> &[FeatureKey] {
        &self.required_features
    }

    pub fn condition(&self) -> &Condition {
        &self.condition
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn finding_class(&self) -> FindingClass {
        self.finding_class
    }

    pub fn evidence_requirements(&self) -> EvidenceRequirement {
        self.evidence_requirements
    }

    pub fn availability_policy(&self) -> AvailabilityPolicy {
        self.availability_policy
    }

    pub fn provenance(&self) -> &RuleProvenance {
        &self.provenance
    }

    pub fn compatibility(&self) -> &RuleCompatibility {
        &self.compatibility
    }

    pub fn status(&self) -> RuleStatus {
        self.status
    }
}

/// Registry authenticity/provenance. Only the internal built-in constructor can
/// produce `OfficialBuiltIn`; custom registries always carry `Custom` and a
/// content-derived custom rule-set version. The enum is informational on
/// outcomes/findings; callers cannot construct a registry with this field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleSetProvenance {
    OfficialBuiltIn,
    Custom,
}

impl RuleSetProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OfficialBuiltIn => "OFFICIAL_BUILT_IN",
            Self::Custom => "CUSTOM",
        }
    }

    pub fn is_official(self) -> bool {
        self == Self::OfficialBuiltIn
    }
}

/// Validated, immutable rule set sorted by `(rule_id, rule_version)`.
///
/// There are two explicit constructors:
/// - [`RuleRegistry::approved`] builds the trusted built-in five-rule catalog
///   from internal frozen definitions, verifies its frozen digest, and keeps all
///   five rules pending/non-active. No caller-supplied rule can enter it.
/// - [`RuleRegistry::custom`] builds a caller-supplied custom registry with
///   `RuleSetProvenance::Custom` and a content-derived custom version. It rejects
///   official rule IDs so modified/arbitrary rules cannot impersonate the
///   official ruleset.
///
/// `RuleRegistry` is not deserializable and exposes no mutating/status-change
/// APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRegistry {
    provenance: RuleSetProvenance,
    rule_set_version: String,
    ruleset_digest: String,
    rules: Vec<RuleSpec>,
}

impl RuleRegistry {
    /// Construct the official built-in ruleset from the internal trusted
    /// catalog only. Caller cannot supply rules or a catalog. All five rules
    /// must validate and remain pending; the frozen definition digest is
    /// verified.
    pub fn approved(limits: &DetectionLimits) -> Result<Self, DetectionError> {
        let effective_limits = limits.clone().clamped();
        let catalog = FeatureCatalog::mvp();
        let rules = approved_rule_specs();
        let mut collector = ValidationCollector::new(
            effective_limits.max_diagnostics(),
            effective_limits.max_diagnostic_bytes(),
        );
        validate_rule_set_internal(&rules, &catalog, &effective_limits, &mut collector, false);
        let report = collector.finish();
        if !report.is_valid() {
            return Err(DetectionError::RuleValidation(report));
        }
        if rules.iter().any(|rule| {
            rule.status() != RuleStatus::ApprovedPendingTestsAndBenignReview
                || rule.status().is_active()
        }) {
            return Err(DetectionError::OfficialRuleSetIntegrity(
                "built-in rules must remain APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW and non-active"
                    .to_string(),
            ));
        }
        if rules
            .iter()
            .map(|rule| rule.rule_id().as_str())
            .ne(APPROVED_RULE_IDS)
        {
            return Err(DetectionError::OfficialRuleSetIntegrity(
                "built-in rule IDs do not match frozen APPROVED_RULE_IDS".to_string(),
            ));
        }
        let mut sorted = rules;
        sort_rules(&mut sorted);
        let digest = compute_ruleset_digest(&sorted, RuleSetProvenance::OfficialBuiltIn);
        if digest != OFFICIAL_RULESET_SHA256 {
            return Err(DetectionError::OfficialRuleSetIntegrity(format!(
                "built-in ruleset digest {digest} does not match frozen digest {OFFICIAL_RULESET_SHA256}"
            )));
        }
        Ok(Self {
            provenance: RuleSetProvenance::OfficialBuiltIn,
            rule_set_version: DETECTION_RULE_SET_VERSION.to_string(),
            ruleset_digest: digest,
            rules: sorted,
        })
    }

    /// Construct a custom, non-official rule registry. Rules are validated
    /// against the supplied catalog and bounded limits; official rule IDs are
    /// reserved and rejected. Provenance is always `Custom` and the rule-set
    /// version is derived from the registry contents, so custom registries
    /// cannot claim the official ruleset identity.
    pub fn custom(
        rules: Vec<RuleSpec>,
        catalog: &FeatureCatalog,
        limits: &DetectionLimits,
    ) -> Result<Self, DetectionError> {
        let effective_limits = limits.clone().clamped();
        let mut collector = ValidationCollector::new(
            effective_limits.max_diagnostics(),
            effective_limits.max_diagnostic_bytes(),
        );
        validate_rule_set_internal(&rules, catalog, &effective_limits, &mut collector, true);
        let report = collector.finish();
        if !report.is_valid() {
            return Err(DetectionError::RuleValidation(report));
        }
        let mut sorted = rules;
        sort_rules(&mut sorted);
        let digest = compute_ruleset_digest(&sorted, RuleSetProvenance::Custom);
        let short = &digest[..16.min(digest.len())];
        let rule_set_version = format!("{CUSTOM_RULESET_VERSION_PREFIX}{short}");
        Ok(Self {
            provenance: RuleSetProvenance::Custom,
            rule_set_version,
            ruleset_digest: digest,
            rules: sorted,
        })
    }

    pub fn rules(&self) -> &[RuleSpec] {
        &self.rules
    }

    pub fn active_rules(&self) -> impl Iterator<Item = &RuleSpec> {
        self.rules.iter().filter(|rule| rule.status().is_active())
    }

    pub fn active_rule_count(&self) -> usize {
        self.active_rules().count()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn provenance(&self) -> RuleSetProvenance {
        self.provenance
    }

    pub fn is_official(&self) -> bool {
        self.provenance == RuleSetProvenance::OfficialBuiltIn
    }

    pub fn rule_set_version(&self) -> &str {
        &self.rule_set_version
    }

    pub fn ruleset_digest(&self) -> &str {
        &self.ruleset_digest
    }

    pub fn official_ruleset_sha256() -> &'static str {
        OFFICIAL_RULESET_SHA256
    }
}

fn sort_rules(rules: &mut [RuleSpec]) {
    rules.sort_by(|left, right| {
        (left.rule_id().as_str(), left.rule_version())
            .cmp(&(right.rule_id().as_str(), right.rule_version()))
    });
}

/// True when `rule_id` has valid `LT-<CATEGORY>-<4 DIGITS>` syntax with a
/// frozen category token (independent of a declared RuleCategory).
pub(crate) fn rule_id_has_valid_syntax(rule_id: &str) -> bool {
    parse_rule_id(rule_id).is_some_and(|(token, _)| RuleCategory::from_token(token).is_some())
}

/// True when `rule_id` has valid syntax and its category token matches
/// `category`.
pub(crate) fn rule_id_matches_category(rule_id: &str, category: RuleCategory) -> bool {
    parse_rule_id(rule_id)
        .is_some_and(|(token, _)| RuleCategory::from_token(token) == Some(category))
}

/// True when provenance/version pair identifies a valid rule-set identity:
/// official identity requires the frozen official version; custom identity
/// requires the canonical custom prefix plus 16 lowercase hex digest chars.
pub(crate) fn is_valid_ruleset_identity(provenance: RuleSetProvenance, version: &str) -> bool {
    match provenance {
        RuleSetProvenance::OfficialBuiltIn => version == DETECTION_RULE_SET_VERSION,
        RuleSetProvenance::Custom => version
            .strip_prefix(CUSTOM_RULESET_VERSION_PREFIX)
            .is_some_and(|suffix| {
                suffix.len() == 16
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }),
    }
}

/// Validate one rule definition independently of evaluation. Returns a bounded
/// deterministic report; `is_truncated()` indicates diagnostic count/payload
/// limits stopped further issue collection.
pub fn validate_rule_spec(
    rule: &RuleSpec,
    catalog: &FeatureCatalog,
    limits: &DetectionLimits,
) -> RuleValidationReport {
    let effective_limits = limits.clone().clamped();
    let mut collector = ValidationCollector::new(
        effective_limits.max_diagnostics(),
        effective_limits.max_diagnostic_bytes(),
    );
    validate_rule_spec_internal(rule, catalog, &effective_limits, &mut collector, false);
    collector.finish()
}

struct ValidationCollector {
    issues: Vec<RuleValidationIssue>,
    bytes: usize,
    truncated: bool,
    max_issues: usize,
    max_bytes: usize,
}

const MAX_DIAGNOSTIC_FIELD_BYTES: usize = 256;
const MAX_DIAGNOSTIC_MESSAGE_BYTES: usize = 512;

impl ValidationCollector {
    fn new(max_issues: usize, max_bytes: usize) -> Self {
        Self {
            issues: Vec::new(),
            bytes: 0,
            truncated: false,
            max_issues,
            max_bytes,
        }
    }

    fn add(
        &mut self,
        rule_id: Option<&str>,
        rule_version: Option<u32>,
        code: RuleValidationCode,
        field_path: &str,
        message: String,
    ) {
        if self.truncated {
            return;
        }
        if self.max_issues == 0 || self.issues.len() >= self.max_issues {
            self.truncated = true;
            return;
        }
        let field_truncated = field_path.len() > MAX_DIAGNOSTIC_FIELD_BYTES;
        let message_truncated = message.len() > MAX_DIAGNOSTIC_MESSAGE_BYTES;
        let rule_id_truncated = rule_id.is_some_and(|id| id.len() > MAX_DIAGNOSTIC_FIELD_BYTES);
        let field_path = truncate_utf8(field_path, MAX_DIAGNOSTIC_FIELD_BYTES);
        let message = truncate_utf8(&message, MAX_DIAGNOSTIC_MESSAGE_BYTES);
        let rule_id = rule_id.map(|id| truncate_utf8(id, MAX_DIAGNOSTIC_FIELD_BYTES));
        let cost = rule_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(field_path.len())
            .saturating_add(message.len())
            .saturating_add(32);
        if self.max_bytes == 0 || self.bytes.saturating_add(cost) > self.max_bytes {
            self.truncated = true;
            return;
        }
        self.bytes = self.bytes.saturating_add(cost);
        self.issues.push(RuleValidationIssue::new(
            rule_id,
            rule_version,
            code,
            field_path,
            message,
        ));
        if field_truncated || message_truncated || rule_id_truncated {
            self.truncated = true;
        }
    }

    fn add_rule(
        &mut self,
        rule: &RuleSpec,
        code: RuleValidationCode,
        field_path: &str,
        message: String,
    ) {
        self.add(
            Some(rule.rule_id().as_str()),
            Some(rule.rule_version()),
            code,
            field_path,
            message,
        );
    }

    /// Mark that validation stopped/truncated before exhaustive traversal
    /// (rule-count, structural, payload or diagnostic bounds).
    fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    fn finish(mut self) -> RuleValidationReport {
        // Preserve deterministic ordering/dedup even when truncated.
        self.issues.sort();
        self.issues.dedup();
        RuleValidationReport::new_truncated(self.issues, self.truncated)
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &value[..end])
}

fn validate_rule_set_internal(
    rules: &[RuleSpec],
    catalog: &FeatureCatalog,
    limits: &DetectionLimits,
    collector: &mut ValidationCollector,
    custom_context: bool,
) {
    if rules.len() > limits.max_rules() {
        collector.add(
            None,
            None,
            RuleValidationCode::RuleCountLimitExceeded,
            "rules",
            format!(
                "{} rules exceed the configured maximum of {}",
                rules.len(),
                limits.max_rules()
            ),
        );
        // Stop immediately on rule-count limit; do not scan/validate further.
        collector.mark_truncated();
        return;
    }
    for index in 0..rules.len() {
        if collector.truncated {
            return;
        }
        for previous in 0..index {
            if rules[index].rule_id() == rules[previous].rule_id()
                && rules[index].rule_version() == rules[previous].rule_version()
            {
                collector.add_rule(
                    &rules[index],
                    RuleValidationCode::DuplicateRuleId,
                    &format!("rules[{index}].rule_id"),
                    format!(
                        "rule id '{}' version {} is duplicated (also at rules[{previous}])",
                        rules[index].rule_id().as_str(),
                        rules[index].rule_version()
                    ),
                );
            }
        }
        if rules[index].status().is_active() {
            for previous in 0..index {
                if rules[previous].status().is_active()
                    && rules[index].rule_id() == rules[previous].rule_id()
                {
                    collector.add_rule(
                        &rules[index],
                        RuleValidationCode::MultipleActiveRuleVersions,
                        &format!("rules[{index}].status"),
                        format!(
                            "rule id '{}' has multiple ACTIVE versions (versions {} and {})",
                            rules[index].rule_id().as_str(),
                            rules[previous].rule_version(),
                            rules[index].rule_version()
                        ),
                    );
                }
            }
        }
        validate_rule_spec_internal(&rules[index], catalog, limits, collector, custom_context);
        if collector.truncated {
            return;
        }
    }
}

fn validate_rule_spec_internal(
    rule: &RuleSpec,
    catalog: &FeatureCatalog,
    limits: &DetectionLimits,
    collector: &mut ValidationCollector,
    custom_context: bool,
) {
    if collector.truncated {
        return;
    }
    let rule_id_text = rule.rule_id().as_str();
    if rule_id_text.len() > 64 {
        collector.add_rule(
            rule,
            RuleValidationCode::InvalidRuleId,
            "rule_id",
            "rule id exceeds maximum supported length 64 bytes".to_string(),
        );
    } else {
        match parse_rule_id(rule_id_text) {
            None => collector.add_rule(
                rule,
                RuleValidationCode::InvalidRuleId,
                "rule_id",
                format!(
                    "rule id '{}' must match LT-<CATEGORY>-<4 DIGITS> with a supported category token",
                    rule_id_text
                ),
            ),
            Some((token, _digits)) => match RuleCategory::from_token(token) {
                None => collector.add_rule(
                    rule,
                    RuleValidationCode::InvalidCategory,
                    "rule_id",
                    format!(
                        "rule id category token '{token}' is not one of INTEGRITY, STRUCT, IMPORT, CONTENT, CROSS, SIM"
                    ),
                ),
                Some(parsed_category) if parsed_category != rule.category() => {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::CategoryMismatch,
                        "rule_id",
                        format!(
                            "rule id category token '{}' does not match declared category '{}'",
                            parsed_category.as_str(),
                            rule.category().as_str()
                        ),
                    );
                }
                _ => {}
            },
        }
    }
    if is_official_rule_id(rule.rule_id()) {
        if custom_context {
            collector.add_rule(
                rule,
                RuleValidationCode::OfficialRuleIdReserved,
                "rule_id",
                format!(
                    "rule id '{}' is reserved for the official built-in ruleset and cannot be used by a custom rule",
                    rule_id_text
                ),
            );
        } else if rule.status().is_active() {
            collector.add_rule(
                rule,
                RuleValidationCode::OfficialRuleIdReserved,
                "status",
                format!(
                    "official rule id '{}' cannot be ACTIVE in the current pending-only official ruleset",
                    rule_id_text
                ),
            );
        }
    }
    if rule.rule_version() == 0 {
        collector.add_rule(
            rule,
            RuleValidationCode::InvalidRuleVersion,
            "rule_version",
            "rule version must be greater than zero".to_string(),
        );
    }

    validate_text_field(
        rule,
        collector,
        rule.name(),
        "name",
        RuleValidationCode::EmptyName,
        "rule name must not be empty",
        limits.max_string_bytes(),
    );
    validate_text_field(
        rule,
        collector,
        rule.description(),
        "description",
        RuleValidationCode::EmptyDescription,
        "rule description must not be empty",
        limits.max_string_bytes(),
    );
    if collector.truncated {
        return;
    }

    if rule.supported_formats().is_empty() {
        collector.add_rule(
            rule,
            RuleValidationCode::EmptySupportedFormats,
            "supported_formats",
            "at least one supported format is required".to_string(),
        );
    }
    if rule.supported_formats().len() > limits.max_collection_items() {
        collector.add_rule(
            rule,
            RuleValidationCode::CollectionSizeLimitExceeded,
            "supported_formats",
            format!(
                "supported_formats cardinality {} exceeds configured maximum {} items; validation stopped",
                rule.supported_formats().len(),
                limits.max_collection_items()
            ),
        );
        collector.mark_truncated();
        return;
    }
    for (index, format) in rule.supported_formats().iter().enumerate() {
        if *format == BinaryFormat::None {
            collector.add_rule(
                rule,
                RuleValidationCode::UnsupportedFormat,
                &format!("supported_formats[{index}]"),
                "BinaryFormat::None is not a supported rule format".to_string(),
            );
        }
        if rule.supported_formats()[..index].contains(format) {
            collector.add_rule(
                rule,
                RuleValidationCode::DuplicateSupportedFormat,
                &format!("supported_formats[{index}]"),
                format!("format {format:?} is duplicated"),
            );
        }
    }

    if rule.required_features().is_empty() {
        collector.add_rule(
            rule,
            RuleValidationCode::EmptyRequiredFeatures,
            "required_features",
            "at least one required feature is required".to_string(),
        );
    }
    if rule.required_features().len() > limits.max_collection_items() {
        collector.add_rule(
            rule,
            RuleValidationCode::CollectionSizeLimitExceeded,
            "required_features",
            format!(
                "required_features cardinality {} exceeds configured maximum {} items; validation stopped",
                rule.required_features().len(),
                limits.max_collection_items()
            ),
        );
        collector.mark_truncated();
        return;
    }
    for (index, key) in rule.required_features().iter().enumerate() {
        if rule.required_features()[..index].contains(key) {
            collector.add_rule(
                rule,
                RuleValidationCode::DuplicateRequiredFeature,
                &format!("required_features[{index}]"),
                format!("required feature '{}' is duplicated", key.as_str()),
            );
        }
        if key.as_str().len() > limits.max_string_bytes() {
            collector.add_rule(
                rule,
                RuleValidationCode::StringLengthLimitExceeded,
                &format!("required_features[{index}]"),
                format!(
                    "feature key length {} exceeds configured maximum {} bytes",
                    key.as_str().len(),
                    limits.max_string_bytes()
                ),
            );
        }
        match catalog.spec(key) {
            None => collector.add_rule(
                rule,
                RuleValidationCode::UnknownFeature,
                &format!("required_features[{index}]"),
                format!(
                    "feature '{}' is not in the frozen MVP catalog",
                    key.as_str()
                ),
            ),
            Some(spec) => {
                for (format_index, format) in rule.supported_formats().iter().enumerate() {
                    if *format != BinaryFormat::None && !spec.supports_format(*format) {
                        collector.add_rule(
                            rule,
                            RuleValidationCode::FormatFeatureMismatch,
                            &format!("required_features[{index}]"),
                            format!(
                                "feature '{}' does not support rule format {:?} (supported_formats[{format_index}])",
                                key.as_str(),
                                format
                            ),
                        );
                    }
                }
            }
        }
        if collector.truncated {
            return;
        }
    }

    let condition_within_limits = check_condition_limits(rule.condition(), rule, limits, collector);
    if condition_within_limits && !collector.truncated {
        if validate_condition_structure_bounded(rule, catalog, limits, collector) {
            detect_direct_contradictions(rule, collector);
        }
    }
    if collector.truncated {
        return;
    }

    validate_text_field(
        rule,
        collector,
        rule.provenance().origin(),
        "provenance.origin",
        RuleValidationCode::EmptyProvenance,
        "rule provenance origin must not be empty",
        limits.max_string_bytes(),
    );
    validate_text_field(
        rule,
        collector,
        rule.provenance().rationale(),
        "provenance.rationale",
        RuleValidationCode::EmptyProvenance,
        "rule provenance rationale must not be empty",
        limits.max_string_bytes(),
    );
    validate_text_field(
        rule,
        collector,
        rule.provenance().review_basis(),
        "provenance.review_basis",
        RuleValidationCode::EmptyProvenance,
        "rule provenance review basis must not be empty",
        limits.max_string_bytes(),
    );
    if collector.truncated {
        return;
    }
    if rule.compatibility().min_engine_version() != DETECTION_ENGINE_VERSION {
        collector.add_rule(
            rule,
            RuleValidationCode::InvalidCompatibility,
            "compatibility.min_engine_version",
            format!(
                "rule requires engine '{}', current engine is '{}'",
                rule.compatibility().min_engine_version(),
                DETECTION_ENGINE_VERSION
            ),
        );
    }
    if rule.compatibility().min_feature_model_version() != DETECTION_FEATURE_MODEL_VERSION
        || !is_supported_feature_model_version(rule.compatibility().min_feature_model_version())
    {
        collector.add_rule(
            rule,
            RuleValidationCode::InvalidCompatibility,
            "compatibility.min_feature_model_version",
            format!(
                "rule requires feature model '{}', supported/current feature model is '{}'",
                rule.compatibility().min_feature_model_version(),
                DETECTION_FEATURE_MODEL_VERSION
            ),
        );
    }
    if rule.compatibility().min_engine_version().len() > limits.max_string_bytes()
        || rule.compatibility().min_feature_model_version().len() > limits.max_string_bytes()
    {
        collector.add_rule(
            rule,
            RuleValidationCode::StringLengthLimitExceeded,
            "compatibility",
            format!(
                "compatibility metadata exceeds configured string maximum {} bytes",
                limits.max_string_bytes()
            ),
        );
    }
}

fn validate_text_field(
    rule: &RuleSpec,
    collector: &mut ValidationCollector,
    value: &str,
    field: &str,
    empty_code: RuleValidationCode,
    empty_message: &str,
    max_bytes: usize,
) {
    if value.trim().is_empty() {
        collector.add_rule(rule, empty_code, field, empty_message.to_string());
    } else if value.len() > max_bytes {
        collector.add_rule(
            rule,
            RuleValidationCode::StringLengthLimitExceeded,
            field,
            format!(
                "{field} length {} exceeds configured maximum {} bytes",
                value.len(),
                max_bytes
            ),
        );
    }
}

fn check_condition_limits(
    condition: &Condition,
    rule: &RuleSpec,
    limits: &DetectionLimits,
    collector: &mut ValidationCollector,
) -> bool {
    let mut stack: Vec<(&Condition, usize)> = vec![(condition, 1)];
    let mut count = 0usize;
    while let Some((node, depth)) = stack.pop() {
        count = count.saturating_add(1);
        if depth > limits.max_evaluation_depth() {
            collector.add_rule(
                rule,
                RuleValidationCode::EvaluationDepthLimitExceeded,
                "condition",
                format!(
                    "condition evaluation depth exceeds configured maximum {}; traversal stopped",
                    limits.max_evaluation_depth()
                ),
            );
            collector.mark_truncated();
            return false;
        }
        if count > limits.max_conditions_per_rule() {
            collector.add_rule(
                rule,
                RuleValidationCode::ConditionCountLimitExceeded,
                "condition",
                format!(
                    "condition AST node count exceeds configured maximum {}; traversal stopped",
                    limits.max_conditions_per_rule()
                ),
            );
            collector.mark_truncated();
            return false;
        }
        match node {
            Condition::All(children) | Condition::Any(children) => {
                // Avoid pushing an arbitrarily wide child list before checking
                // the node limit; the total pending node count must stay bounded.
                let pending = stack.len().saturating_add(children.len());
                if count.saturating_add(pending) > limits.max_conditions_per_rule() {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::ConditionCountLimitExceeded,
                        "condition",
                        format!(
                            "condition AST node count exceeds configured maximum {}; traversal stopped",
                            limits.max_conditions_per_rule()
                        ),
                    );
                    collector.mark_truncated();
                    return false;
                }
                for child in children.iter().rev() {
                    stack.push((child, depth.saturating_add(1)));
                }
            }
            Condition::Not(child) => stack.push((child, depth.saturating_add(1))),
            Condition::Predicate(_) => {}
        }
        if collector.truncated {
            return false;
        }
    }
    true
}

fn parse_rule_id(value: &str) -> Option<(&str, &str)> {
    let mut parts = value.split('-');
    let Some("LT") = parts.next() else {
        return None;
    };
    let Some(category) = parts.next() else {
        return None;
    };
    let Some(digits) = parts.next() else {
        return None;
    };
    if parts.next().is_some() {
        return None;
    }
    if category.is_empty() {
        return None;
    }
    if !category.as_bytes()[0].is_ascii_uppercase()
        || !category
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        || digits.len() != 4
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((category, digits))
}

fn is_official_rule_id(rule_id: &RuleId) -> bool {
    APPROVED_RULE_IDS.contains(&rule_id.as_str())
}

fn validate_condition_structure_bounded(
    rule: &RuleSpec,
    catalog: &FeatureCatalog,
    limits: &DetectionLimits,
    collector: &mut ValidationCollector,
) -> bool {
    let required: Vec<&FeatureKey> = rule.required_features().iter().collect();
    let mut stack: Vec<(&Condition, String)> = vec![(rule.condition(), "condition".to_string())];
    let mut total_payload_bytes = 0usize;
    while let Some((condition, path)) = stack.pop() {
        if collector.truncated {
            return false;
        }
        match condition {
            Condition::All(children) | Condition::Any(children) => {
                if children.is_empty() {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::EmptyCondition,
                        &path,
                        "All/Any condition must contain at least one child".to_string(),
                    );
                }
                for (index, child) in children.iter().enumerate().rev() {
                    stack.push((child, format!("{path}.{index}")));
                }
            }
            Condition::Not(child) => stack.push((child, format!("{path}.not"))),
            Condition::Predicate(predicate) => {
                let feature_path = format!("{path}.feature");
                let feature_key = predicate.feature();
                if !required.iter().any(|candidate| *candidate == feature_key) {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::UnknownFeature,
                        &feature_path,
                        format!(
                            "condition feature '{}' is not listed in required_features",
                            feature_key.as_str()
                        ),
                    );
                }
                match catalog.spec(feature_key) {
                    None => collector.add_rule(
                        rule,
                        RuleValidationCode::UnknownFeature,
                        &feature_path,
                        format!(
                            "condition feature '{}' is not in the frozen MVP catalog",
                            feature_key.as_str()
                        ),
                    ),
                    Some(spec) => {
                        if !spec.role().is_predicate_eligible() {
                            collector.add_rule(
                                rule,
                                RuleValidationCode::FeatureNotPredicateEligible,
                                &feature_path,
                                format!(
                                    "feature '{}' has role {:?} and is not predicate-eligible",
                                    feature_key.as_str(),
                                    spec.role()
                                ),
                            );
                        }
                        for format in rule.supported_formats() {
                            if *format != BinaryFormat::None && !spec.supports_format(*format) {
                                collector.add_rule(
                                    rule,
                                    RuleValidationCode::FormatFeatureMismatch,
                                    &feature_path,
                                    format!(
                                        "condition feature '{}' does not support rule format {:?}",
                                        feature_key.as_str(),
                                        format
                                    ),
                                );
                            }
                        }
                        let Some(operand_bytes) = checked_operand_payload(
                            rule,
                            predicate.expected(),
                            limits,
                            &path,
                            collector,
                        ) else {
                            // Hard payload/string/collection limit exceeded: stop traversal.
                            collector.mark_truncated();
                            return false;
                        };
                        total_payload_bytes = total_payload_bytes.saturating_add(operand_bytes);
                        if total_payload_bytes > limits.max_payload_bytes() {
                            collector.add_rule(
                                rule,
                                RuleValidationCode::PayloadSizeLimitExceeded,
                                &path,
                                format!(
                                    "total condition operand payload {} exceeds configured maximum {} bytes; traversal stopped",
                                    total_payload_bytes,
                                    limits.max_payload_bytes()
                                ),
                            );
                            collector.mark_truncated();
                            return false;
                        }
                        validate_predicate_typed(predicate, spec, &path, rule, collector);
                    }
                }
            }
        }
    }
    true
}

fn check_expected_value_bounds(
    value: &FeatureValue,
    rule: &RuleSpec,
    limits: &DetectionLimits,
    path: &str,
    collector: &mut ValidationCollector,
) -> bool {
    match value {
        FeatureValue::Enum(text) | FeatureValue::String(text) => {
            if text.len() > limits.max_string_bytes() {
                collector.add_rule(
                    rule,
                    RuleValidationCode::StringLengthLimitExceeded,
                    &format!("{path}.expected"),
                    format!(
                        "expected string length {} exceeds configured maximum {} bytes",
                        text.len(),
                        limits.max_string_bytes()
                    ),
                );
                return false;
            }
        }
        FeatureValue::StringSet(values) => {
            if values.len() > limits.max_collection_items() {
                collector.add_rule(
                    rule,
                    RuleValidationCode::CollectionSizeLimitExceeded,
                    &format!("{path}.expected"),
                    format!(
                        "expected set cardinality {} exceeds configured maximum {} items",
                        values.len(),
                        limits.max_collection_items()
                    ),
                );
                return false;
            }
            for item in values {
                if item.len() > limits.max_string_bytes() {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::StringLengthLimitExceeded,
                        &format!("{path}.expected"),
                        format!(
                            "expected set item length {} exceeds configured maximum {} bytes",
                            item.len(),
                            limits.max_string_bytes()
                        ),
                    );
                    return false;
                }
            }
        }
        FeatureValue::Bool(_) | FeatureValue::UInt(_) | FeatureValue::Int(_) => {}
    }
    true
}

fn checked_operand_payload(
    rule: &RuleSpec,
    expected: &ExpectedValue,
    limits: &DetectionLimits,
    path: &str,
    collector: &mut ValidationCollector,
) -> Option<usize> {
    let mut bytes = 0usize;
    match expected {
        ExpectedValue::None | ExpectedValue::Count(_) => {}
        ExpectedValue::Scalar(value) => {
            if !check_expected_value_bounds(value, rule, limits, path, collector) {
                return None;
            }
            bytes = bytes.saturating_add(value.payload_bytes());
        }
        ExpectedValue::Range { min, max } => {
            if !check_expected_value_bounds(min, rule, limits, path, collector)
                || !check_expected_value_bounds(max, rule, limits, path, collector)
            {
                return None;
            }
            bytes = bytes
                .saturating_add(min.payload_bytes())
                .saturating_add(max.payload_bytes());
        }
        ExpectedValue::Values(values) => {
            if values.len() > limits.max_collection_items() {
                collector.add_rule(
                    rule,
                    RuleValidationCode::CollectionSizeLimitExceeded,
                    &format!("{path}.expected"),
                    format!(
                        "expected value collection cardinality {} exceeds configured maximum {} items",
                        values.len(),
                        limits.max_collection_items()
                    ),
                );
                return None;
            }
            for value in values {
                if !check_expected_value_bounds(value, rule, limits, path, collector) {
                    return None;
                }
                bytes = bytes.saturating_add(value.payload_bytes());
                if bytes > limits.max_payload_bytes() {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::PayloadSizeLimitExceeded,
                        &format!("{path}.expected"),
                        format!(
                            "expected operand payload exceeds configured maximum {} bytes",
                            limits.max_payload_bytes()
                        ),
                    );
                    return None;
                }
            }
        }
        ExpectedValue::Strings(values) => {
            if values.len() > limits.max_collection_items() {
                collector.add_rule(
                    rule,
                    RuleValidationCode::CollectionSizeLimitExceeded,
                    &format!("{path}.expected"),
                    format!(
                        "expected string list cardinality {} exceeds configured maximum {} items",
                        values.len(),
                        limits.max_collection_items()
                    ),
                );
                return None;
            }
            for value in values {
                if value.len() > limits.max_string_bytes() {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::StringLengthLimitExceeded,
                        &format!("{path}.expected"),
                        format!(
                            "expected string length {} exceeds configured maximum {} bytes",
                            value.len(),
                            limits.max_string_bytes()
                        ),
                    );
                    return None;
                }
                bytes = bytes.saturating_add(value.len());
                if bytes > limits.max_payload_bytes() {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::PayloadSizeLimitExceeded,
                        &format!("{path}.expected"),
                        format!(
                            "expected operand payload exceeds configured maximum {} bytes",
                            limits.max_payload_bytes()
                        ),
                    );
                    return None;
                }
            }
        }
    }
    if bytes > limits.max_payload_bytes() {
        collector.add_rule(
            rule,
            RuleValidationCode::PayloadSizeLimitExceeded,
            &format!("{path}.expected"),
            format!(
                "expected operand payload {} exceeds configured maximum {} bytes",
                bytes,
                limits.max_payload_bytes()
            ),
        );
        return None;
    }
    Some(bytes)
}

fn validate_predicate_typed(
    predicate: &Predicate,
    spec: &FeatureSpec,
    path: &str,
    rule: &RuleSpec,
    collector: &mut ValidationCollector,
) {
    let mut issue = |code: RuleValidationCode, field: &str, message: String| {
        collector.add_rule(rule, code, field, message);
    };
    validate_predicate(predicate, spec, path, &mut issue);
}

fn validate_predicate<F>(predicate: &Predicate, spec: &FeatureSpec, path: &str, issue: &mut F)
where
    F: FnMut(RuleValidationCode, &str, String),
{
    let operator = predicate.operator();
    let expected = predicate.expected();
    let type_mismatch = |issue: &mut F, detail: String| {
        issue(
            RuleValidationCode::TypeMismatch,
            &format!("{path}.expected"),
            detail,
        );
    };

    match operator {
        PredicateOperator::FeaturePresent | PredicateOperator::FeatureAbsent => {
            if *expected != ExpectedValue::None {
                issue(
                    RuleValidationCode::InvalidExpectedValue,
                    &format!("{path}.expected"),
                    format!("{operator:?} does not accept an expected value"),
                );
            }
        }
        PredicateOperator::Eq => match expected {
            ExpectedValue::Scalar(value) => {
                if value.value_type() != spec.value_type()
                    || spec.value_type() == FeatureValueType::StringSet
                {
                    type_mismatch(
                        issue,
                        format!(
                            "Eq expected {:?} but feature '{}' has type {:?}",
                            value.value_type(),
                            spec.key().as_str(),
                            spec.value_type()
                        ),
                    );
                } else if !enum_value_allowed(value, spec) {
                    issue(
                        RuleValidationCode::InvalidExpectedValue,
                        &format!("{path}.expected"),
                        format!(
                            "enum value is not allowed for feature '{}'",
                            spec.key().as_str()
                        ),
                    );
                }
            }
            _ => issue(
                RuleValidationCode::InvalidExpectedValue,
                &format!("{path}.expected"),
                "Eq requires a scalar expected value".to_string(),
            ),
        },
        PredicateOperator::Lt
        | PredicateOperator::Le
        | PredicateOperator::Gt
        | PredicateOperator::Ge => match expected {
            ExpectedValue::Scalar(value)
                if matches!(
                    spec.value_type(),
                    FeatureValueType::UInt | FeatureValueType::Int
                ) =>
            {
                if value.value_type() != spec.value_type() {
                    type_mismatch(
                        issue,
                        format!(
                            "numeric comparison value type {:?} does not match feature type {:?}",
                            value.value_type(),
                            spec.value_type()
                        ),
                    );
                }
            }
            _ => type_mismatch(
                issue,
                format!(
                    "{operator:?} requires a numeric scalar for a numeric feature, got feature type {:?}",
                    spec.value_type()
                ),
            ),
        },
        PredicateOperator::BetweenInclusive => match expected {
            ExpectedValue::Range { min, max }
                if matches!(
                    spec.value_type(),
                    FeatureValueType::UInt | FeatureValueType::Int
                ) =>
            {
                if min.value_type() != spec.value_type() || max.value_type() != spec.value_type() {
                    type_mismatch(
                        issue,
                        format!(
                            "BetweenInclusive bounds must match feature type {:?}",
                            spec.value_type()
                        ),
                    );
                } else if !numeric_range_valid(min, max) {
                    issue(
                        RuleValidationCode::InvalidRange,
                        &format!("{path}.expected"),
                        "BetweenInclusive requires min <= max".to_string(),
                    );
                }
            }
            _ => type_mismatch(
                issue,
                format!(
                    "BetweenInclusive requires a numeric range for a numeric feature, got feature type {:?}",
                    spec.value_type()
                ),
            ),
        },
        PredicateOperator::InSet => match expected {
            ExpectedValue::Values(values) => {
                if values.is_empty() {
                    issue(
                        RuleValidationCode::EmptyValueSet,
                        &format!("{path}.expected"),
                        "InSet requires at least one value".to_string(),
                    );
                }
                if spec.value_type() == FeatureValueType::StringSet {
                    type_mismatch(
                        issue,
                        "InSet requires a scalar feature type, not StringSet".to_string(),
                    );
                }
                for (index, value) in values.iter().enumerate() {
                    if value.value_type() != spec.value_type() {
                        type_mismatch(
                            issue,
                            format!(
                                "InSet value[{index}] type {:?} does not match feature type {:?}",
                                value.value_type(),
                                spec.value_type()
                            ),
                        );
                    } else if !enum_value_allowed(value, spec) {
                        issue(
                            RuleValidationCode::InvalidExpectedValue,
                            &format!("{path}.expected"),
                            format!(
                                "enum value is not allowed for feature '{}'",
                                spec.key().as_str()
                            ),
                        );
                    }
                    if values[..index].contains(value) {
                        issue(
                            RuleValidationCode::DuplicateValue,
                            &format!("{path}.expected"),
                            format!("InSet value {value:?} is duplicated"),
                        );
                    }
                }
            }
            _ => issue(
                RuleValidationCode::InvalidExpectedValue,
                &format!("{path}.expected"),
                "InSet requires a Values expected operand".to_string(),
            ),
        },
        PredicateOperator::SetContains => {
            if spec.value_type() != FeatureValueType::StringSet {
                type_mismatch(
                    issue,
                    format!(
                        "SetContains requires a StringSet feature, got {:?}",
                        spec.value_type()
                    ),
                );
            }
            match expected {
                ExpectedValue::Scalar(FeatureValue::String(value)) => {
                    if value.is_empty() {
                        issue(
                            RuleValidationCode::InvalidExpectedValue,
                            &format!("{path}.expected"),
                            "SetContains string must not be empty".to_string(),
                        );
                    }
                }
                _ => issue(
                    RuleValidationCode::InvalidExpectedValue,
                    &format!("{path}.expected"),
                    "SetContains requires a string scalar operand".to_string(),
                ),
            }
        }
        PredicateOperator::SetContainsAny => {
            if spec.value_type() != FeatureValueType::StringSet {
                type_mismatch(
                    issue,
                    format!(
                        "SetContainsAny requires a StringSet feature, got {:?}",
                        spec.value_type()
                    ),
                );
            }
            match expected {
                ExpectedValue::Strings(values) => {
                    if values.is_empty() {
                        issue(
                            RuleValidationCode::EmptyStringList,
                            &format!("{path}.expected"),
                            "SetContainsAny requires at least one string".to_string(),
                        );
                    }
                    for (index, value) in values.iter().enumerate() {
                        if value.is_empty() {
                            issue(
                                RuleValidationCode::InvalidExpectedValue,
                                &format!("{path}.expected"),
                                "SetContainsAny string must not be empty".to_string(),
                            );
                        }
                        if values[..index].contains(value) {
                            issue(
                                RuleValidationCode::DuplicateString,
                                &format!("{path}.expected"),
                                format!("SetContainsAny string '{value}' is duplicated"),
                            );
                        }
                    }
                }
                _ => issue(
                    RuleValidationCode::InvalidExpectedValue,
                    &format!("{path}.expected"),
                    "SetContainsAny requires a Strings operand".to_string(),
                ),
            }
        }
        PredicateOperator::CountAtLeast
        | PredicateOperator::CountAtMost
        | PredicateOperator::CountEquals => {
            if spec.value_type() != FeatureValueType::StringSet {
                type_mismatch(
                    issue,
                    format!(
                        "{operator:?} requires a StringSet feature, got {:?}",
                        spec.value_type()
                    ),
                );
            }
            if !matches!(expected, ExpectedValue::Count(_)) {
                issue(
                    RuleValidationCode::InvalidExpectedValue,
                    &format!("{path}.expected"),
                    format!("{operator:?} requires a Count operand"),
                );
            }
        }
    }
}

fn enum_value_allowed(value: &FeatureValue, spec: &FeatureSpec) -> bool {
    match value {
        FeatureValue::Enum(value) => spec.allows_enum_value(value),
        _ => true,
    }
}

fn numeric_range_valid(min: &FeatureValue, max: &FeatureValue) -> bool {
    match (min, max) {
        (FeatureValue::UInt(left), FeatureValue::UInt(right)) => left <= right,
        (FeatureValue::Int(left), FeatureValue::Int(right)) => left <= right,
        _ => false,
    }
}

fn detect_direct_contradictions(rule: &RuleSpec, collector: &mut ValidationCollector) {
    let mut stack: Vec<(&Condition, String)> = vec![(rule.condition(), "condition".to_string())];
    while let Some((condition, path)) = stack.pop() {
        if collector.truncated {
            return;
        }
        match condition {
            Condition::All(children) => {
                let mut positive: Vec<&Predicate> = Vec::new();
                let mut negative: Vec<&Predicate> = Vec::new();
                for child in children {
                    match child {
                        Condition::Predicate(predicate) => positive.push(predicate),
                        Condition::Not(inner) => {
                            if let Condition::Predicate(predicate) = inner.as_ref() {
                                negative.push(predicate);
                            }
                        }
                        _ => {}
                    }
                }
                let mut contradicted = false;
                for (index, left) in positive.iter().enumerate() {
                    for right in positive.iter().skip(index + 1) {
                        if left.feature() == right.feature() {
                            match (
                                left.operator(),
                                left.expected(),
                                right.operator(),
                                right.expected(),
                            ) {
                                (
                                    PredicateOperator::Eq,
                                    ExpectedValue::Scalar(left_value),
                                    PredicateOperator::Eq,
                                    ExpectedValue::Scalar(right_value),
                                ) if left_value != right_value => contradicted = true,
                                (
                                    PredicateOperator::FeaturePresent,
                                    ExpectedValue::None,
                                    PredicateOperator::FeatureAbsent,
                                    ExpectedValue::None,
                                )
                                | (
                                    PredicateOperator::FeatureAbsent,
                                    ExpectedValue::None,
                                    PredicateOperator::FeaturePresent,
                                    ExpectedValue::None,
                                ) => contradicted = true,
                                _ => {}
                            }
                        }
                    }
                    for right in &negative {
                        // Direct syntactic negation P AND NOT(P) on the same
                        // feature is unsatisfiable for every predicate type.
                        if left.feature() == right.feature() && left == right {
                            contradicted = true;
                        }
                    }
                }
                if contradicted {
                    collector.add_rule(
                        rule,
                        RuleValidationCode::ContradictoryDefinition,
                        &path,
                        "All contains directly contradictory predicates (limited direct check; not a general SAT solver)".to_string(),
                    );
                }
                for (index, child) in children.iter().enumerate().rev() {
                    stack.push((child, format!("{path}.{index}")));
                }
            }
            Condition::Any(children) => {
                for (index, child) in children.iter().enumerate().rev() {
                    stack.push((child, format!("{path}.{index}")));
                }
            }
            Condition::Not(child) => stack.push((child, format!("{path}.not"))),
            Condition::Predicate(_) => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Approved initial five rules (non-active; Phase 1 validation/tests only)
// ---------------------------------------------------------------------------

/// Rule IDs approved provisionally by the frozen MVP specification.
pub const APPROVED_RULE_IDS: [&str; 5] = [
    "LT-INTEGRITY-0001",
    "LT-INTEGRITY-0002",
    "LT-STRUCT-0001",
    "LT-STRUCT-0002",
    "LT-STRUCT-0003",
];

/// Return the five approved initial rules at version 1 with status
/// `ApprovedPendingTestsAndBenignReview`. They are intentionally not active.
pub fn approved_rule_specs() -> Vec<RuleSpec> {
    vec![
        rule_integrity_0001(),
        rule_integrity_0002(),
        rule_struct_0001(),
        rule_struct_0002(),
        rule_struct_0003(),
    ]
}

fn key(value: &str) -> FeatureKey {
    FeatureKey::new(value)
}

fn predicate(feature: &str, operator: PredicateOperator, expected: ExpectedValue) -> Predicate {
    Predicate::new(key(feature), operator, expected)
}

fn standardized_provenance(rationale: &str, review_basis: &str) -> RuleProvenance {
    RuleProvenance::new(
        "LayerTrace V0.4.0 MVP frozen specification (decision-closure-r2)",
        rationale,
        review_basis,
    )
}

fn rule_integrity_0001() -> RuleSpec {
    let condition = Condition::any(vec![
        Condition::all(vec![
            Condition::predicate(predicate(
                "artifact.format",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
            )),
            Condition::predicate(predicate(
                "binary.parser_diagnostic_codes",
                PredicateOperator::SetContains,
                ExpectedValue::scalar(FeatureValue::String("PE_SECTION_OUT_OF_BOUNDS".to_string())),
            )),
        ]),
        Condition::all(vec![
            Condition::predicate(predicate(
                "artifact.format",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::Enum("ELF".to_string())),
            )),
            Condition::predicate(predicate(
                "binary.parser_diagnostic_codes",
                PredicateOperator::SetContains,
                ExpectedValue::scalar(FeatureValue::String(
                    "ELF_SECTION_OUT_OF_BOUNDS".to_string(),
                )),
            )),
        ]),
    ]);
    RuleSpec::new(
        RuleId::new("LT-INTEGRITY-0001"),
        1,
        "PE/ELF Section Raw-Range Out-of-Bounds Diagnostic",
        "Existing PE/ELF parser emitted a stable out-of-bounds diagnostic for a declared section raw range. This is a structural observation of malformed/truncated/inconsistent declared range; it is not a malware verdict.",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe, BinaryFormat::Elf],
        vec![
            key("artifact.format"),
            key("binary.parser_diagnostic_codes"),
        ],
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        standardized_provenance(
            "Pins only stable existing parser diagnostics; no new diagnostic or inference is invented and absence is not proof of in-bounds.",
            "Phase 2 requires positive, negative, unknown-data, boundary, unsupported-format, evidence-mapping, and benign FP review tests.",
        ),
        RuleCompatibility::current(),
    )
}

fn rule_integrity_0002() -> RuleSpec {
    let condition = Condition::all(vec![
        Condition::predicate(predicate(
            "artifact.format",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
        )),
        Condition::predicate(predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        )),
    ]);
    RuleSpec::new(
        RuleId::new("LT-INTEGRITY-0002"),
        1,
        "PE Alignment Relationship Inconsistency",
        "PE header alignment relationship is inconsistent per PE semantics: FileAlignment > SectionAlignment, or SectionAlignment < 0x1000 and FileAlignment != SectionAlignment. Structural observation only; not malware.",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![
            key("artifact.format"),
            key("pe.alignment_relation_inconsistent"),
            key("pe.section_alignment"),
            key("pe.file_alignment"),
        ],
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        standardized_provenance(
            "Uses exact PE alignment semantics and treats zero/default or unavailable alignments as UNKNOWN; equal small alignments are explicitly not flagged. 0x1000 is the PE page-size specification constant, not a guessed statistical threshold.",
            "Phase 2 requires boundary tests (small equal, file>section, low-alignment mismatch, zero->UNKNOWN) and benign FP review; rule may be downgraded or deferred if legitimate layouts remain unexplained.",
        ),
        RuleCompatibility::current(),
    )
}

fn rule_struct_0001() -> RuleSpec {
    let condition = Condition::all(vec![
        Condition::predicate(predicate(
            "artifact.format",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
        )),
        Condition::predicate(predicate(
            "pe.entry_point_in_parsed_sections",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("OUTSIDE".to_string())),
        )),
    ]);
    RuleSpec::new(
        RuleId::new("LT-STRUCT-0001"),
        1,
        "Non-zero PE Entry RVA Outside Fully Parsed Sections",
        "Non-zero PE entry RVA lies outside all parsed declared sections when section headers were parsed completely. Structural observation only; legitimate unusual/protected binaries can match.",
        RuleCategory::StructuralAnomaly,
        vec![BinaryFormat::Pe],
        vec![
            key("artifact.format"),
            key("pe.entry_point_in_parsed_sections"),
            key("pe.entry_point_rva"),
            key("pe.sections.parsed_complete"),
        ],
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        standardized_provenance(
            "Derived tri-state entry-point section status requires complete PE section parsing and uses the exact existing parser virtual-span rule; incomplete sections remain UNKNOWN instead of false/no-match/match.",
            "Phase 2 requires boundary tests for zero entry, inclusive/exclusive spans, complete outside, truncated/limit/zero sections -> UNKNOWN, evidence mapping, and benign FP review.",
        ),
        RuleCompatibility::current(),
    )
}

fn rule_struct_0002() -> RuleSpec {
    let condition = Condition::all(vec![
        Condition::predicate(predicate(
            "artifact.format",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![
                FeatureValue::Enum("PE".to_string()),
                FeatureValue::Enum("ELF".to_string()),
            ]),
        )),
        Condition::predicate(predicate(
            "binary.sections.rwx_descriptors",
            PredicateOperator::CountAtLeast,
            ExpectedValue::count(1),
        )),
    ]);
    RuleSpec::new(
        RuleId::new("LT-STRUCT-0002"),
        1,
        "PE/ELF Section with Writable + Executable Permissions",
        "At least one parsed PE/ELF section has both writable and executable permissions. Security observation only; JIT, packed, older/legitimate binaries may have this property.",
        RuleCategory::StructuralAnomaly,
        vec![BinaryFormat::Pe, BinaryFormat::Elf],
        vec![
            key("artifact.format"),
            key("binary.sections.rwx_descriptors"),
            key("binary.sections.parse_complete"),
        ],
        condition,
        Severity::Low,
        FindingClass::SecurityObservation,
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        standardized_provenance(
            "Complete PE/ELF parsed section permissions are described by canonical bounded descriptors; Mach-O is excluded because current parser protection semantics mix segment and section flags. This is explicitly not SuspiciousIndicator.",
            "Phase 2 requires complete RWX descriptors visible, empty complete set -> NO_MATCH, incomplete sections -> UNKNOWN, Mach-O -> NOT_APPLICABLE, permission boundary tests, evidence mapping, and benign FP review.",
        ),
        RuleCompatibility::current(),
    )
}

fn rule_struct_0003() -> RuleSpec {
    let condition = Condition::all(vec![
        Condition::predicate(predicate(
            "artifact.format",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("MACH_O".to_string())),
        )),
        Condition::predicate(predicate(
            "macho.encrypted",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        )),
    ]);
    RuleSpec::new(
        RuleId::new("LT-STRUCT-0003"),
        1,
        "Mach-O Encryption Metadata Present",
        "Mach-O encryption load command metadata declares encrypted contents (cryptid != 0) in the parsed Mach-O image. Structural observation; encrypted/DRM/protected software is not automatically malware or packed.",
        RuleCategory::StructuralAnomaly,
        vec![BinaryFormat::MachO],
        vec![
            key("artifact.format"),
            key("macho.encrypted"),
            key("macho.load_commands_complete"),
        ],
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        standardized_provenance(
            "Uses only existing MachOInfo.encrypted cryptid != 0 observation; false/unobserved absence requires complete load-command scan and single-slice scope; incomplete/multi-slice cases remain UNKNOWN; no packing or malware inference.",
            "Phase 2 requires encrypted true, complete thin false, load-command truncated/limit -> UNKNOWN, multi-slice fat absence -> UNKNOWN, non-Mach-O -> NOT_APPLICABLE, evidence mapping, and benign FP review.",
        ),
        RuleCompatibility::current(),
    )
}

// ---------------------------------------------------------------------------
// Deterministic registry digest (definition/metadata/condition/status binding)
// ---------------------------------------------------------------------------

struct RegistryDigestEncoder {
    bytes: Vec<u8>,
}

impl RegistryDigestEncoder {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn write_str(&mut self, value: &str) {
        let len = value.len() as u64;
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(value.as_bytes());
    }

    fn write_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn write_bool(&mut self, value: bool) {
        self.bytes.push(u8::from(value));
    }

    fn write_binary_format(&mut self, format: BinaryFormat) {
        self.write_str(match format {
            BinaryFormat::Pe => "PE",
            BinaryFormat::Elf => "ELF",
            BinaryFormat::MachO => "MACH_O",
            BinaryFormat::None => "NONE",
        });
    }

    fn write_feature_value(&mut self, value: &FeatureValue) {
        match value {
            FeatureValue::Bool(v) => {
                self.write_str("BOOL");
                self.write_bool(*v);
            }
            FeatureValue::UInt(v) => {
                self.write_str("UINT");
                self.bytes.extend_from_slice(&v.to_be_bytes());
            }
            FeatureValue::Int(v) => {
                self.write_str("INT");
                self.bytes.extend_from_slice(&v.to_be_bytes());
            }
            FeatureValue::Enum(v) => {
                self.write_str("ENUM");
                self.write_str(v);
            }
            FeatureValue::String(v) => {
                self.write_str("STRING");
                self.write_str(v);
            }
            FeatureValue::StringSet(values) => {
                self.write_str("STRING_SET");
                self.write_u32(values.len() as u32);
                for value in values {
                    self.write_str(value);
                }
            }
        }
    }

    fn write_expected_value(&mut self, expected: &ExpectedValue) {
        match expected {
            ExpectedValue::None => self.write_str("NONE"),
            ExpectedValue::Scalar(value) => {
                self.write_str("SCALAR");
                self.write_feature_value(value);
            }
            ExpectedValue::Range { min, max } => {
                self.write_str("RANGE");
                self.write_feature_value(min);
                self.write_feature_value(max);
            }
            ExpectedValue::Values(values) => {
                self.write_str("VALUES");
                self.write_u32(values.len() as u32);
                for value in values {
                    self.write_feature_value(value);
                }
            }
            ExpectedValue::Strings(values) => {
                self.write_str("STRINGS");
                self.write_u32(values.len() as u32);
                for value in values {
                    self.write_str(value);
                }
            }
            ExpectedValue::Count(v) => {
                self.write_str("COUNT");
                self.bytes.extend_from_slice(&v.to_be_bytes());
            }
        }
    }

    fn write_condition(&mut self, condition: &Condition) {
        match condition {
            Condition::All(children) => {
                self.write_str("ALL");
                self.write_u32(children.len() as u32);
                for child in children {
                    self.write_condition(child);
                }
            }
            Condition::Any(children) => {
                self.write_str("ANY");
                self.write_u32(children.len() as u32);
                for child in children {
                    self.write_condition(child);
                }
            }
            Condition::Not(child) => {
                self.write_str("NOT");
                self.write_condition(child);
            }
            Condition::Predicate(predicate) => {
                self.write_str("PREDICATE");
                self.write_str(predicate.feature().as_str());
                self.write_str(predicate.operator().as_str());
                self.write_expected_value(predicate.expected());
            }
        }
    }

    fn write_rule(&mut self, rule: &RuleSpec) {
        self.write_str(rule.rule_id().as_str());
        self.write_u32(rule.rule_version());
        self.write_str(rule.name());
        self.write_str(rule.description());
        self.write_str(rule.category().as_str());
        self.write_u32(rule.supported_formats().len() as u32);
        for format in rule.supported_formats() {
            self.write_binary_format(*format);
        }
        self.write_u32(rule.required_features().len() as u32);
        for key in rule.required_features() {
            self.write_str(key.as_str());
        }
        self.write_condition(rule.condition());
        self.write_str(rule.severity().as_str());
        self.write_str(rule.finding_class().as_str());
        self.write_str(match rule.evidence_requirements() {
            EvidenceRequirement::AllEvaluatedConditions => "ALL_EVALUATED_CONDITIONS",
        });
        self.write_str(match rule.availability_policy() {
            AvailabilityPolicy::ThreeValuedNoUnknownAsFalse => "THREE_VALUED_NO_UNKNOWN_AS_FALSE",
        });
        self.write_str(rule.provenance().origin());
        self.write_str(rule.provenance().rationale());
        self.write_str(rule.provenance().review_basis());
        self.write_str(rule.compatibility().min_engine_version());
        self.write_str(rule.compatibility().min_feature_model_version());
        self.write_str(rule.status().as_str());
    }
}

fn compute_ruleset_digest(rules: &[RuleSpec], provenance: RuleSetProvenance) -> String {
    let mut encoder = RegistryDigestEncoder::new();
    encoder.write_str("layertrace.ruleset.definition.v1");
    encoder.write_str(provenance.as_str());
    encoder.write_u32(rules.len() as u32);
    for rule in rules {
        encoder.write_rule(rule);
    }
    sha256_hex(&encoder.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_ruleset_digest_matches_frozen_constant() {
        let registry = RuleRegistry::approved(&DetectionLimits::provisional_default())
            .expect("official built-in ruleset must validate and match frozen digest");
        assert_eq!(registry.ruleset_digest(), OFFICIAL_RULESET_SHA256);
        assert_eq!(registry.active_rule_count(), 0);
        assert!(registry.is_official());
        assert_eq!(registry.rule_set_version(), DETECTION_RULE_SET_VERSION);
    }
}
