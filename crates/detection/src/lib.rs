//! LayerTrace V0.4.0 Phase 1 — Deterministic Detection Rule Model &
//! Validation Core.
//!
//! This crate is intentionally independent of the analyzer, CLI, investigation
//! graph, similarity engine and evidence storage. It owns:
//!
//! - static declarative [`RuleSpec`] definitions and validation;
//! - bounded [`Condition`] AST and typed values (no floating point);
//! - [`FeatureAvailability`] / [`FeatureContext`] missing-data model;
//! - Strong Kleene three-valued [`logic::TruthValue`] semantics;
//! - deterministic, bounded, single-threaded rule evaluation and finding
//!   models with deterministic `df-<sha256>` identifiers;
//! - independent provisional resource controls.
//!
//! Phase 1/1.2 does not parse files, read wall-clock time, paths or hostnames,
//! perform evidence ledger/report/graph integration, or emit malware/safe
//! verdicts. The five approved MVP rules are defined but intentionally
//! non-active. `MonotonicDeadline` may read monotonic `Instant` only for
//! cooperative deadline checks; evaluation remains deterministic.

mod condition;
mod dto;
mod error;
mod evaluate;
mod extract;
mod feature;
mod limits;
mod logic;
mod model;
mod rule;

pub use condition::{Condition, ExpectedValue, Predicate, PredicateOperator};
pub use error::{
    DetectionError, MemoryBudgetExceeded, RuleValidationCode, RuleValidationIssue,
    RuleValidationReport,
};
pub use evaluate::evaluate;
pub use extract::extract_feature_context;
pub use feature::{
    AvailabilityReason, FeatureAvailability, FeatureCatalog, FeatureContext, FeatureKey,
    FeatureObservation, FeatureProvenance, FeatureRole, FeatureSourceLayer, FeatureSpec,
    FeatureValue, FeatureValueType, MAX_FEATURE_COLLECTION_ITEMS, MAX_FEATURE_PAYLOAD_BYTES,
    MAX_FEATURE_STRING_BYTES, MVP_SOURCE_COMPONENT, ObservationCompleteness, ObservationKind,
    ParserProvenanceStatus, SUPPORTED_FEATURE_MODEL_VERSIONS, is_supported_feature_model_version,
    is_valid_sha256_hex,
};
pub use limits::{
    DeadlineCheck, DetectionLimits, MAX_DTO_COLLECTION_ITEMS, MAX_DTO_CONDITION_DEPTH,
    MAX_DTO_CONDITION_NODES, MAX_DTO_PAYLOAD_BYTES, MAX_DTO_STRING_BYTES,
    MAX_FEATURE_CONTEXT_OBSERVATIONS, MemoryAccount, MonotonicDeadline, NeverDeadline,
    WORK_UNIT_CANONICAL_BYTES, WORK_UNIT_STRING_BYTES, WorkAccount,
};
pub use logic::TruthValue;
pub use model::{
    AnalysisCompleteness, ConditionResult, ConditionResultValue, DetectionFinding,
    EvaluationErrorInfo, EvaluationOutcome, EvaluationStatus, FindingStatus, NotEvaluatedReason,
    RuleEvaluationResult, RuleNotEvaluated, StopReason,
};
pub use rule::{
    APPROVED_RULE_IDS, AvailabilityPolicy, CUSTOM_RULESET_VERSION_PREFIX, EvidenceRequirement,
    FindingClass, OFFICIAL_RULESET_SHA256, RuleCategory, RuleCompatibility, RuleId, RuleProvenance,
    RuleRegistry, RuleSetProvenance, RuleSpec, RuleStatus, RuleVersion, Severity,
    approved_rule_specs, validate_rule_spec,
};

/// Frozen V0.4.0 detection result/report schema version.
pub const DETECTION_RESULT_SCHEMA_VERSION: &str = "layertrace.detection.report.v1";
/// Frozen V0.4.0 detection engine version.
pub const DETECTION_ENGINE_VERSION: &str = "layertrace.detection.engine.v1";
/// Frozen V0.4.0 initial rule set version.
pub const DETECTION_RULE_SET_VERSION: &str = "layertrace.ruleset.v040.1";
/// Frozen V0.4.0 detection feature model version.
pub const DETECTION_FEATURE_MODEL_VERSION: &str = "layertrace.detection.features.v1";
/// Canonical finding-identifier domain.
pub const DETECTION_FINDING_ID_DOMAIN: &str = "layertrace.detection.finding.v1";
