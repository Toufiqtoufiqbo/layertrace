//! Structured, deterministic errors for the LayerTrace detection core.

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::dto::{
    BoundedString, BoundedVec, MAX_DTO_STRING_BYTES, MAX_DTO_VALIDATION_ISSUES,
};

/// Stable validation issue codes produced by rule validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleValidationCode {
    InvalidRuleId,
    InvalidRuleVersion,
    EmptyName,
    EmptyDescription,
    EmptySupportedFormats,
    DuplicateSupportedFormat,
    UnsupportedFormat,
    EmptyRequiredFeatures,
    DuplicateRequiredFeature,
    UnknownFeature,
    FeatureNotPredicateEligible,
    FormatFeatureMismatch,
    EmptyCondition,
    ConditionCountLimitExceeded,
    EvaluationDepthLimitExceeded,
    TypeMismatch,
    InvalidExpectedValue,
    EmptyValueSet,
    DuplicateValue,
    InvalidRange,
    EmptyStringList,
    DuplicateString,
    StringLengthLimitExceeded,
    CollectionSizeLimitExceeded,
    PayloadSizeLimitExceeded,
    ContradictoryDefinition,
    DuplicateRuleId,
    MultipleActiveRuleVersions,
    RuleCountLimitExceeded,
    OfficialRuleIdReserved,
    EmptyProvenance,
    InvalidCompatibility,
    UnsupportedFeatureType,
    InvalidRuleConditionLimit,
    InvalidCategory,
    CategoryMismatch,
}

impl RuleValidationCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRuleId => "INVALID_RULE_ID",
            Self::InvalidRuleVersion => "INVALID_RULE_VERSION",
            Self::EmptyName => "EMPTY_NAME",
            Self::EmptyDescription => "EMPTY_DESCRIPTION",
            Self::EmptySupportedFormats => "EMPTY_SUPPORTED_FORMATS",
            Self::DuplicateSupportedFormat => "DUPLICATE_SUPPORTED_FORMAT",
            Self::UnsupportedFormat => "UNSUPPORTED_FORMAT",
            Self::EmptyRequiredFeatures => "EMPTY_REQUIRED_FEATURES",
            Self::DuplicateRequiredFeature => "DUPLICATE_REQUIRED_FEATURE",
            Self::UnknownFeature => "UNKNOWN_FEATURE",
            Self::FeatureNotPredicateEligible => "FEATURE_NOT_PREDICATE_ELIGIBLE",
            Self::FormatFeatureMismatch => "FORMAT_FEATURE_MISMATCH",
            Self::EmptyCondition => "EMPTY_CONDITION",
            Self::ConditionCountLimitExceeded => "CONDITION_COUNT_LIMIT_EXCEEDED",
            Self::EvaluationDepthLimitExceeded => "EVALUATION_DEPTH_LIMIT_EXCEEDED",
            Self::TypeMismatch => "TYPE_MISMATCH",
            Self::InvalidExpectedValue => "INVALID_EXPECTED_VALUE",
            Self::EmptyValueSet => "EMPTY_VALUE_SET",
            Self::DuplicateValue => "DUPLICATE_VALUE",
            Self::InvalidRange => "INVALID_RANGE",
            Self::EmptyStringList => "EMPTY_STRING_LIST",
            Self::DuplicateString => "DUPLICATE_STRING",
            Self::StringLengthLimitExceeded => "STRING_LENGTH_LIMIT_EXCEEDED",
            Self::CollectionSizeLimitExceeded => "COLLECTION_SIZE_LIMIT_EXCEEDED",
            Self::PayloadSizeLimitExceeded => "PAYLOAD_SIZE_LIMIT_EXCEEDED",
            Self::ContradictoryDefinition => "CONTRADICTORY_DEFINITION",
            Self::DuplicateRuleId => "DUPLICATE_RULE_ID",
            Self::MultipleActiveRuleVersions => "MULTIPLE_ACTIVE_RULE_VERSIONS",
            Self::RuleCountLimitExceeded => "RULE_COUNT_LIMIT_EXCEEDED",
            Self::OfficialRuleIdReserved => "OFFICIAL_RULE_ID_RESERVED",
            Self::EmptyProvenance => "EMPTY_PROVENANCE",
            Self::InvalidCompatibility => "INVALID_COMPATIBILITY",
            Self::UnsupportedFeatureType => "UNSUPPORTED_FEATURE_TYPE",
            Self::InvalidRuleConditionLimit => "INVALID_RULE_CONDITION_LIMIT",
            Self::InvalidCategory => "INVALID_CATEGORY",
            Self::CategoryMismatch => "CATEGORY_MISMATCH",
        }
    }
}

/// One deterministic rule-definition or rule-set validation issue.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RuleValidationIssue {
    rule_id: Option<String>,
    rule_version: Option<u32>,
    code: RuleValidationCode,
    field_path: String,
    message: String,
}

#[derive(Deserialize)]
struct RuleValidationIssueRepr {
    rule_id: Option<BoundedString<MAX_DTO_STRING_BYTES>>,
    rule_version: Option<u32>,
    code: RuleValidationCode,
    field_path: BoundedString<MAX_DTO_STRING_BYTES>,
    message: BoundedString<MAX_DTO_STRING_BYTES>,
}

impl<'de> Deserialize<'de> for RuleValidationIssue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = RuleValidationIssueRepr::deserialize(deserializer)?;
        Ok(Self {
            rule_id: repr.rule_id.map(|value| value.0),
            rule_version: repr.rule_version,
            code: repr.code,
            field_path: repr.field_path.0,
            message: repr.message.0,
        })
    }
}

impl RuleValidationIssue {
    pub fn new(
        rule_id: Option<String>,
        rule_version: Option<u32>,
        code: RuleValidationCode,
        field_path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            rule_id,
            rule_version,
            code,
            field_path: field_path.into(),
            message: message.into(),
        }
    }

    pub fn rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }

    pub fn rule_version(&self) -> Option<u32> {
        self.rule_version
    }

    pub fn code(&self) -> RuleValidationCode {
        self.code
    }

    pub fn field_path(&self) -> &str {
        &self.field_path
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Deterministic validation report for one spec or a rule set. `truncated`
/// explicitly indicates that diagnostic count/payload limits stopped collection
/// before every possible issue could be reported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleValidationReport {
    issues: Vec<RuleValidationIssue>,
    truncated: bool,
}

#[derive(Deserialize)]
struct RuleValidationReportRepr {
    issues: BoundedVec<RuleValidationIssue, MAX_DTO_VALIDATION_ISSUES>,
    #[serde(default)]
    truncated: bool,
}

impl<'de> Deserialize<'de> for RuleValidationReport {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = RuleValidationReportRepr::deserialize(deserializer)?;
        Ok(Self {
            issues: repr.issues.0,
            truncated: repr.truncated,
        })
    }
}

impl RuleValidationReport {
    pub fn new(mut issues: Vec<RuleValidationIssue>) -> Self {
        issues.sort();
        issues.dedup();
        Self {
            issues,
            truncated: false,
        }
    }

    pub fn new_truncated(mut issues: Vec<RuleValidationIssue>, truncated: bool) -> Self {
        issues.sort();
        issues.dedup();
        Self { issues, truncated }
    }

    pub fn issues(&self) -> &[RuleValidationIssue] {
        &self.issues
    }

    pub fn is_valid(&self) -> bool {
        self.issues.is_empty() && !self.truncated
    }

    /// Convenience mirror of `is_valid` for callers that treat the report like
    /// an empty issue list.
    pub fn is_empty(&self) -> bool {
        self.is_valid()
    }

    pub fn len(&self) -> usize {
        self.issues.len()
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn into_issues(self) -> Vec<RuleValidationIssue> {
        self.issues
    }
}

impl std::ops::Deref for RuleValidationReport {
    type Target = [RuleValidationIssue];

    fn deref(&self) -> &Self::Target {
        &self.issues
    }
}

impl std::fmt::Display for RuleValidationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} validation issue(s)", self.issues.len())?;
        if self.truncated {
            write!(f, " (diagnostics truncated)")?;
        }
        for issue in &self.issues {
            write!(
                f,
                "; {} {} at {}: {}",
                issue.code.as_str(),
                issue.rule_id.as_deref().unwrap_or("<rule-set>"),
                issue.field_path,
                issue.message
            )?;
        }
        Ok(())
    }
}

/// Explicit rejection of a detection memory-budget charge.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize)]
#[error(
    "detection memory budget exceeded while accounting '{what}': used {used_bytes} + requested {requested_bytes} > limit {limit_bytes}"
)]
pub struct MemoryBudgetExceeded {
    what: String,
    used_bytes: u64,
    requested_bytes: u64,
    limit_bytes: u64,
}

#[derive(Deserialize)]
struct MemoryBudgetExceededRepr {
    what: BoundedString<MAX_DTO_STRING_BYTES>,
    used_bytes: u64,
    requested_bytes: u64,
    limit_bytes: u64,
}

impl<'de> Deserialize<'de> for MemoryBudgetExceeded {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = MemoryBudgetExceededRepr::deserialize(deserializer)?;
        Ok(Self {
            what: repr.what.0,
            used_bytes: repr.used_bytes,
            requested_bytes: repr.requested_bytes,
            limit_bytes: repr.limit_bytes,
        })
    }
}

impl MemoryBudgetExceeded {
    pub fn new(
        what: impl Into<String>,
        used_bytes: u64,
        requested_bytes: u64,
        limit_bytes: u64,
    ) -> Self {
        Self {
            what: what.into(),
            used_bytes,
            requested_bytes,
            limit_bytes,
        }
    }

    pub fn what(&self) -> &str {
        &self.what
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn requested_bytes(&self) -> u64 {
        self.requested_bytes
    }

    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }
}

/// Errors returned by detection-core APIs.
#[derive(Debug, Error)]
pub enum DetectionError {
    #[error("rule validation failed: {0}")]
    RuleValidation(RuleValidationReport),

    #[error("duplicate feature observation for feature '{0}'")]
    DuplicateFeatureObservation(String),

    #[error("feature observation key must not be empty")]
    EmptyFeatureKey,

    #[error("invalid artifact SHA-256 (must be 64 lowercase hex characters): '{0}'")]
    InvalidArtifactSha256(String),

    #[error("unsupported detection feature model version: '{0}'")]
    InvalidFeatureModelVersion(String),

    #[error("invalid feature provenance: {0}")]
    InvalidProvenance(String),

    #[error("feature payload limit exceeded: {0}")]
    PayloadLimitExceeded(String),

    #[error("official rule set integrity check failed: {0}")]
    OfficialRuleSetIntegrity(String),

    #[error(transparent)]
    MemoryBudgetExceeded(#[from] MemoryBudgetExceeded),
}
