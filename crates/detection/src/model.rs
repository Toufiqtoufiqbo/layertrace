//! Initial deterministic evaluation result and finding models for Phase 1.
//!
//! No evidence IDs, report sealing, signing, graph or CLI integration is
//! implemented here.

use std::collections::BTreeSet;

use layertrace_binary_analysis::BinaryFormat;
use layertrace_core::{Confidence, sha256_hex};
use serde::{Deserialize, Deserializer, Serialize};

use crate::condition::{ExpectedValue, PredicateOperator};
use crate::dto::{
    BoundedString, BoundedVec, MAX_DTO_AVAILABILITY_REASONS, MAX_DTO_CONDITION_PATH_BYTES,
    MAX_DTO_CONDITION_RESULTS, MAX_DTO_NOT_EVALUATED_RECORDS, MAX_DTO_OUTCOME_EVALUATIONS,
    MAX_DTO_STRING_BYTES,
};
use crate::feature::{
    is_supported_feature_model_version, is_valid_sha256_hex, AvailabilityReason,
    FeatureAvailability, FeatureKey, FeatureProvenance, FeatureValue, ObservationKind,
    ParserProvenanceStatus,
};
use crate::rule::{
    is_valid_ruleset_identity, rule_id_has_valid_syntax, rule_id_matches_category,
    FindingClass, RuleCategory, RuleId, RuleSetProvenance, RuleSpec, Severity,
};
use crate::{DETECTION_ENGINE_VERSION, DETECTION_RESULT_SCHEMA_VERSION};

/// Rule/finding outcome status frozen by the MVP specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingStatus {
    Match,
    Indeterminate,
    NoMatch,
    NotApplicable,
    EvaluationFailed,
    Partial,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "MATCH",
            Self::Indeterminate => "INDETERMINATE",
            Self::NoMatch => "NO_MATCH",
            Self::NotApplicable => "NOT_APPLICABLE",
            Self::EvaluationFailed => "EVALUATION_FAILED",
            Self::Partial => "PARTIAL",
        }
    }
}

/// Per-finding analysis completeness (separate from status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AnalysisCompleteness {
    Complete,
    Partial,
}

impl AnalysisCompleteness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Partial => "PARTIAL",
        }
    }
}

/// Global evaluation status. `Completed` does not mean "safe"; `Failed`
/// represents an evaluation that could not run (e.g., NO_VALID_RULES), and
/// `Partial` requires an explicit stop reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvaluationStatus {
    Completed,
    Partial,
    Failed,
}

impl EvaluationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "COMPLETED",
            Self::Partial => "PARTIAL",
            Self::Failed => "FAILED",
        }
    }
}

/// Stop/failure reason. `NoValidRules` is used with `EvaluationStatus::Failed`
/// when no ACTIVE evaluable rule exists; `EvaluationError` accompanies
/// EVALUATION_FAILED rule outcomes when no earlier resource stop occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StopReason {
    WorkBudget,
    MemoryBudget,
    Deadline,
    MaxFindings,
    NoValidRules,
    EvaluationError,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkBudget => "WORK_BUDGET",
            Self::MemoryBudget => "MEMORY_BUDGET",
            Self::Deadline => "DEADLINE",
            Self::MaxFindings => "MAX_FINDINGS",
            Self::NoValidRules => "NO_VALID_RULES",
            Self::EvaluationError => "EVALUATION_ERROR",
        }
    }
}

/// Why a rule/artifact pair was not evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotEvaluatedReason {
    RuleNotActive,
    WorkBudget,
    MemoryBudget,
    Deadline,
    MaxFindings,
}

impl NotEvaluatedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RuleNotActive => "RULE_NOT_ACTIVE",
            Self::WorkBudget => "WORK_BUDGET",
            Self::MemoryBudget => "MEMORY_BUDGET",
            Self::Deadline => "DEADLINE",
            Self::MaxFindings => "MAX_FINDINGS",
        }
    }

    pub(crate) fn from_stop(reason: StopReason) -> Self {
        match reason {
            StopReason::WorkBudget => Self::WorkBudget,
            StopReason::MemoryBudget => Self::MemoryBudget,
            StopReason::Deadline => Self::Deadline,
            StopReason::MaxFindings => Self::MaxFindings,
            // Active-rule applicability handles NoValidRules/EvaluationError at
            // outcome level; resource-not-evaluated records only use the four
            // resource reasons above.
            StopReason::NoValidRules => Self::RuleNotActive,
            StopReason::EvaluationError => Self::RuleNotActive,
        }
    }
}

/// Condition-level result value (truth/logic plus evaluation-state markers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConditionResultValue {
    True,
    False,
    Unknown,
    NotEvaluated,
    EvaluationFailed,
}

impl ConditionResultValue {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::True => "TRUE",
            Self::False => "FALSE",
            Self::Unknown => "UNKNOWN",
            Self::NotEvaluated => "NOT_EVALUATED",
            Self::EvaluationFailed => "EVALUATION_FAILED",
        }
    }

    pub fn truth_value(self) -> Option<crate::logic::TruthValue> {
        match self {
            Self::True => Some(crate::logic::TruthValue::True),
            Self::False => Some(crate::logic::TruthValue::False),
            Self::Unknown => Some(crate::logic::TruthValue::Unknown),
            Self::NotEvaluated | Self::EvaluationFailed => None,
        }
    }
}

/// Deterministic result for one leaf condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConditionResult {
    #[serde(rename = "condition_path")]
    path: String,
    feature: FeatureKey,
    operator: PredicateOperator,
    expected: ExpectedValue,
    availability: Option<FeatureAvailability>,
    result: ConditionResultValue,
    availability_reason: Option<AvailabilityReason>,
    stop_reason: Option<StopReason>,
    provenance: Option<FeatureProvenance>,
}

#[derive(Deserialize)]
struct ConditionResultRepr {
    #[serde(rename = "condition_path")]
    path: BoundedString<MAX_DTO_CONDITION_PATH_BYTES>,
    feature: FeatureKey,
    operator: PredicateOperator,
    expected: ExpectedValue,
    availability: Option<FeatureAvailability>,
    result: ConditionResultValue,
    availability_reason: Option<AvailabilityReason>,
    stop_reason: Option<StopReason>,
    provenance: Option<FeatureProvenance>,
}

impl<'de> Deserialize<'de> for ConditionResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = ConditionResultRepr::deserialize(deserializer)?;
        let result = Self {
            path: repr.path.0,
            feature: repr.feature,
            operator: repr.operator,
            expected: repr.expected,
            availability: repr.availability,
            result: repr.result,
            availability_reason: repr.availability_reason,
            stop_reason: repr.stop_reason,
            provenance: repr.provenance,
        };
        // Condition result state consistency (Phase 1.3 review P13-03, and
        // re-review hardening RT-01/RT-02): the evaluator only produces a
        // definite/unknown/failed result with an observed availability and no
        // stop reason, and only a not-evaluated condition carries no
        // availability plus a resource stop reason. The availability/result
        // alignment below mirrors the evaluator truth table in
        // `evaluate_predicate`: a Present value resolves to True/False/
        // EvaluationFailed, only AbsentConfirmed/Unknown availability can
        // yield Unknown, and EvaluationFailed requires a Present value.
        match result.result {
            ConditionResultValue::NotEvaluated => {
                if result.availability.is_some() {
                    return Err(serde::de::Error::custom(
                        "NOT_EVALUATED condition result cannot carry an availability",
                    ));
                }
                match result.stop_reason {
                    None => {
                        return Err(serde::de::Error::custom(
                            "NOT_EVALUATED condition result requires a stop_reason",
                        ));
                    }
                    // Outcome-level stops never reach a condition result;
                    // `push_not_evaluated_condition` only records resource
                    // stops (WORK_BUDGET/MEMORY_BUDGET/DEADLINE/MAX_FINDINGS).
                    Some(StopReason::NoValidRules) | Some(StopReason::EvaluationError) => {
                        return Err(serde::de::Error::custom(
                            "NOT_EVALUATED condition result cannot carry an outcome-level stop_reason",
                        ));
                    }
                    Some(_) => {}
                }
            }
            ConditionResultValue::True
            | ConditionResultValue::False
            | ConditionResultValue::Unknown
            | ConditionResultValue::EvaluationFailed => {
                if result.availability.is_none() {
                    return Err(serde::de::Error::custom(
                        "evaluated condition result requires an availability",
                    ));
                }
                if result.stop_reason.is_some() {
                    return Err(serde::de::Error::custom(
                        "evaluated condition result cannot carry a stop_reason",
                    ));
                }
                let availability = result.availability.as_ref().expect("checked above");
                match (result.result, availability) {
                    (
                        ConditionResultValue::Unknown,
                        FeatureAvailability::Present(_),
                    ) => {
                        return Err(serde::de::Error::custom(
                            "UNKNOWN condition result cannot carry a PRESENT availability",
                        ));
                    }
                    (ConditionResultValue::EvaluationFailed, availability)
                        if !matches!(availability, FeatureAvailability::Present(_)) =>
                    {
                        return Err(serde::de::Error::custom(
                            "EVALUATION_FAILED condition result requires a PRESENT availability",
                        ));
                    }
                    (
                        ConditionResultValue::True | ConditionResultValue::False,
                        FeatureAvailability::Unknown(_),
                    ) => {
                        return Err(serde::de::Error::custom(
                            "TRUE/FALSE condition result cannot carry an UNKNOWN availability",
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok(result)
    }
}

impl ConditionResult {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: impl Into<String>,
        feature: FeatureKey,
        operator: PredicateOperator,
        expected: ExpectedValue,
        availability: Option<FeatureAvailability>,
        result: ConditionResultValue,
        availability_reason: Option<AvailabilityReason>,
        stop_reason: Option<StopReason>,
        provenance: Option<FeatureProvenance>,
    ) -> Self {
        Self {
            path: path.into(),
            feature,
            operator,
            expected,
            availability,
            result,
            availability_reason,
            stop_reason,
            provenance,
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn feature(&self) -> &FeatureKey {
        &self.feature
    }

    pub fn operator(&self) -> PredicateOperator {
        self.operator
    }

    pub fn expected(&self) -> &ExpectedValue {
        &self.expected
    }

    pub fn availability(&self) -> Option<&FeatureAvailability> {
        self.availability.as_ref()
    }

    /// Canonical typed actual value, present only when availability is
    /// `Present(value)`; `None` for absent-confirmed, unknown, or not evaluated.
    pub fn actual_value(&self) -> Option<&FeatureValue> {
        self.availability.as_ref().and_then(FeatureAvailability::value)
    }

    pub fn result(&self) -> ConditionResultValue {
        self.result
    }

    pub fn availability_reason(&self) -> Option<AvailabilityReason> {
        self.availability_reason
    }

    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop_reason
    }

    pub fn provenance(&self) -> Option<&FeatureProvenance> {
        self.provenance.as_ref()
    }

    pub fn is_not_evaluated(&self) -> bool {
        self.result == ConditionResultValue::NotEvaluated
    }
}

/// Structured internal evaluation failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluationErrorInfo {
    code: String,
    message: String,
}

#[derive(Deserialize)]
struct EvaluationErrorInfoRepr {
    code: BoundedString<MAX_DTO_STRING_BYTES>,
    message: BoundedString<MAX_DTO_STRING_BYTES>,
}

impl<'de> Deserialize<'de> for EvaluationErrorInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = EvaluationErrorInfoRepr::deserialize(deserializer)?;
        Ok(Self {
            code: repr.code.0,
            message: repr.message.0,
        })
    }
}

impl EvaluationErrorInfo {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Pure result of evaluating one rule against one feature context.
///
/// Constructed by the evaluator only; external callers read results from
/// [`EvaluationOutcome`]. Deserialization validates identity, counts and
/// provenance binding (and outcome-level cross-identity consistency).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleEvaluationResult {
    rule_id: RuleId,
    rule_version: u32,
    rule_set_version: String,
    rule_set_provenance: RuleSetProvenance,
    artifact_sha256: String,
    artifact_format: BinaryFormat,
    status: FindingStatus,
    status_reason: Option<String>,
    analysis_completeness: AnalysisCompleteness,
    condition_results: Vec<ConditionResult>,
    matched_condition_count: u32,
    unmatched_condition_count: u32,
    unknown_condition_count: u32,
    not_evaluated_condition_count: u32,
    stop_reason: Option<StopReason>,
    evaluation_error: Option<EvaluationErrorInfo>,
}

impl RuleEvaluationResult {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        rule_id: RuleId,
        rule_version: u32,
        rule_set_version: impl Into<String>,
        rule_set_provenance: RuleSetProvenance,
        artifact_sha256: impl Into<String>,
        artifact_format: BinaryFormat,
        status: FindingStatus,
        status_reason: Option<String>,
        analysis_completeness: AnalysisCompleteness,
        condition_results: Vec<ConditionResult>,
        stop_reason: Option<StopReason>,
        evaluation_error: Option<EvaluationErrorInfo>,
    ) -> Self {
        let count = |value: ConditionResultValue| -> u32 {
            u32::try_from(
                condition_results
                    .iter()
                    .filter(|result| result.result() == value)
                    .count(),
            )
            .unwrap_or(u32::MAX)
        };
        let matched_condition_count = count(ConditionResultValue::True);
        let unmatched_condition_count = count(ConditionResultValue::False);
        let unknown_condition_count = count(ConditionResultValue::Unknown);
        let not_evaluated_condition_count = count(ConditionResultValue::NotEvaluated);
        Self {
            rule_id,
            rule_version,
            rule_set_version: rule_set_version.into(),
            rule_set_provenance,
            artifact_sha256: artifact_sha256.into(),
            artifact_format,
            status,
            status_reason,
            analysis_completeness,
            condition_results,
            matched_condition_count,
            unmatched_condition_count,
            unknown_condition_count,
            not_evaluated_condition_count,
            stop_reason,
            evaluation_error,
        }
    }

    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    pub fn rule_version(&self) -> u32 {
        self.rule_version
    }

    pub fn rule_set_version(&self) -> &str {
        &self.rule_set_version
    }

    pub fn rule_set_provenance(&self) -> RuleSetProvenance {
        self.rule_set_provenance
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn artifact_format(&self) -> BinaryFormat {
        self.artifact_format
    }

    pub fn status(&self) -> FindingStatus {
        self.status
    }

    pub fn status_reason(&self) -> Option<&str> {
        self.status_reason.as_deref()
    }

    pub fn analysis_completeness(&self) -> AnalysisCompleteness {
        self.analysis_completeness
    }

    pub fn condition_results(&self) -> &[ConditionResult] {
        &self.condition_results
    }

    pub fn matched_condition_count(&self) -> u32 {
        self.matched_condition_count
    }

    pub fn unmatched_condition_count(&self) -> u32 {
        self.unmatched_condition_count
    }

    pub fn unknown_condition_count(&self) -> u32 {
        self.unknown_condition_count
    }

    pub fn not_evaluated_condition_count(&self) -> u32 {
        self.not_evaluated_condition_count
    }

    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop_reason
    }

    pub fn evaluation_error(&self) -> Option<&EvaluationErrorInfo> {
        self.evaluation_error.as_ref()
    }
}

#[derive(Deserialize)]
struct RuleEvaluationResultRepr {
    rule_id: RuleId,
    rule_version: u32,
    rule_set_version: BoundedString<MAX_DTO_STRING_BYTES>,
    rule_set_provenance: RuleSetProvenance,
    artifact_sha256: BoundedString<MAX_DTO_STRING_BYTES>,
    artifact_format: BinaryFormat,
    status: FindingStatus,
    status_reason: Option<BoundedString<MAX_DTO_STRING_BYTES>>,
    analysis_completeness: AnalysisCompleteness,
    condition_results: BoundedVec<ConditionResult, MAX_DTO_CONDITION_RESULTS>,
    matched_condition_count: u32,
    unmatched_condition_count: u32,
    unknown_condition_count: u32,
    not_evaluated_condition_count: u32,
    stop_reason: Option<StopReason>,
    evaluation_error: Option<EvaluationErrorInfo>,
}

impl<'de> Deserialize<'de> for RuleEvaluationResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = RuleEvaluationResultRepr::deserialize(deserializer)?;
        let result = Self {
            rule_id: repr.rule_id,
            rule_version: repr.rule_version,
            rule_set_version: repr.rule_set_version.0,
            rule_set_provenance: repr.rule_set_provenance,
            artifact_sha256: repr.artifact_sha256.0,
            artifact_format: repr.artifact_format,
            status: repr.status,
            status_reason: repr.status_reason.map(|value| value.0),
            analysis_completeness: repr.analysis_completeness,
            condition_results: repr.condition_results.0,
            matched_condition_count: repr.matched_condition_count,
            unmatched_condition_count: repr.unmatched_condition_count,
            unknown_condition_count: repr.unknown_condition_count,
            not_evaluated_condition_count: repr.not_evaluated_condition_count,
            stop_reason: repr.stop_reason,
            evaluation_error: repr.evaluation_error,
        };
        if !is_valid_ruleset_identity(result.rule_set_provenance, &result.rule_set_version) {
            return Err(serde::de::Error::custom(
                "result rule_set_version does not match rule_set_provenance",
            ));
        }
        if !is_valid_sha256_hex(&result.artifact_sha256) {
            return Err(serde::de::Error::custom(
                "invalid artifact_sha256 in rule evaluation result",
            ));
        }
        if !rule_id_has_valid_syntax(result.rule_id.as_str()) || result.rule_version == 0 {
            return Err(serde::de::Error::custom(
                "rule evaluation result has invalid rule identity",
            ));
        }
        let counts = condition_counts(&result.condition_results);
        if counts
            != (
                result.matched_condition_count,
                result.unmatched_condition_count,
                result.unknown_condition_count,
                result.not_evaluated_condition_count,
            )
        {
            return Err(serde::de::Error::custom(
                "rule evaluation result condition counts do not match condition_results",
            ));
        }
        validate_condition_provenance_bindings(
            &result.condition_results,
            &result.artifact_sha256,
        )
        .map_err(serde::de::Error::custom)?;
        let has_error = result.evaluation_error.is_some();
        if has_error != (result.status == FindingStatus::EvaluationFailed) {
            return Err(serde::de::Error::custom(
                "rule evaluation result evaluation_error does not match status",
            ));
        }
        // Official provenance is impossible while the frozen official ruleset
        // has zero active rules (Phase 1.3 review P13-02).
        reject_impossible_official_dto(result.rule_set_provenance, "rule evaluation result")
            .map_err(serde::de::Error::custom)?;
        // Status / completeness / stop consistency (Phase 1.3 review P13-03):
        // the evaluator only produces Partial completeness for
        // Partial/EvaluationFailed statuses, and terminal statuses never carry
        // a stop reason.
        match result.status {
            FindingStatus::Partial | FindingStatus::EvaluationFailed => {
                if result.analysis_completeness != AnalysisCompleteness::Partial {
                    return Err(serde::de::Error::custom(
                        "PARTIAL/EVALUATION_FAILED result requires PARTIAL analysis_completeness",
                    ));
                }
            }
            FindingStatus::Match
            | FindingStatus::NoMatch
            | FindingStatus::Indeterminate
            | FindingStatus::NotApplicable => {
                if result.analysis_completeness != AnalysisCompleteness::Complete {
                    return Err(serde::de::Error::custom(
                        "terminal result status requires COMPLETE analysis_completeness",
                    ));
                }
                if result.stop_reason.is_some() {
                    return Err(serde::de::Error::custom(
                        "terminal result status cannot carry a stop_reason",
                    ));
                }
            }
        }
        Ok(result)
    }
}

fn condition_counts(conditions: &[ConditionResult]) -> (u32, u32, u32, u32) {
    let count = |value: ConditionResultValue| -> u32 {
        u32::try_from(
            conditions
                .iter()
                .filter(|result| result.result() == value)
                .count(),
        )
        .unwrap_or(u32::MAX)
    };
    (
        count(ConditionResultValue::True),
        count(ConditionResultValue::False),
        count(ConditionResultValue::Unknown),
        count(ConditionResultValue::NotEvaluated),
    )
}

fn derived_availability_reasons(conditions: &[ConditionResult]) -> Vec<AvailabilityReason> {
    let mut reasons: Vec<AvailabilityReason> = conditions
        .iter()
        .filter_map(|item| item.availability_reason())
        .collect();
    reasons.sort();
    reasons.dedup();
    reasons
}

fn validate_condition_provenance_bindings(
    conditions: &[ConditionResult],
    artifact_sha256: &str,
) -> Result<(), String> {
    for condition in conditions {
        if let Some(provenance) = condition.provenance() {
            provenance
                .validate_for_artifact(artifact_sha256)
                .map_err(|error| {
                    format!(
                        "condition result provenance is invalid for artifact identity: {error}"
                    )
                })?;
        }
    }
    Ok(())
}

fn evidence_strength_for_conditions(
    status: FindingStatus,
    conditions: &[ConditionResult],
) -> Confidence {
    if status == FindingStatus::Match || status == FindingStatus::NoMatch {
        // Confirmed requires at least one evaluated condition with a complete
        // observation. An empty condition list is vacuously "all" complete and
        // must never be reported as Confirmed (Phase 1.3 review P13-03).
        let complete_observations = !conditions.is_empty()
            && conditions.iter().all(|condition| {
                matches!(
                    condition.result(),
                    ConditionResultValue::True | ConditionResultValue::False
                ) && matches!(
                    condition.availability(),
                    Some(FeatureAvailability::Present(_) | FeatureAvailability::AbsentConfirmed)
                )
            });
        if complete_observations {
            Confidence::Confirmed
        } else {
            Confidence::Unverified
        }
    } else {
        Confidence::Unverified
    }
}

/// The frozen official ruleset contains exactly five non-active rules and zero
/// ACTIVE rules (enforced by `RuleRegistry::approved` plus the frozen ruleset
/// digest), so the official evaluator can never emit a rule result or finding.
/// A standalone `OFFICIAL_BUILT_IN` result/finding DTO is therefore
/// semantically impossible and is rejected (Phase 1.3 review P13-02). This is
/// revisited only if official activation is approved in a later gated phase.
fn reject_impossible_official_dto(
    provenance: RuleSetProvenance,
    kind: &str,
) -> Result<(), String> {
    if provenance == RuleSetProvenance::OfficialBuiltIn {
        Err(format!(
            "OFFICIAL_BUILT_IN {kind} is impossible: the frozen official ruleset is pending-only with zero active rules"
        ))
    } else {
        Ok(())
    }
}

/// True when `(rule_id, rule_version)` matches one of the trusted built-in
/// official rules. Used to validate official `not_evaluated` disclosure.
fn is_official_builtin_rule(rule_id: &str, rule_version: u32) -> bool {
    crate::rule::approved_rule_specs()
        .iter()
        .any(|rule| rule.rule_id().as_str() == rule_id && rule.rule_version() == rule_version)
}

/// One deterministic detection finding. Serialization is derived; deserialization
/// verifies the stored `finding_id` against the canonical recomputation and
/// checks provenance/identity/count invariants, so a tampered/arbitrary ID or
/// internally inconsistent finding cannot silently deserialize as accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectionFinding {
    finding_id: String,
    result_schema_version: String,
    engine_version: String,
    rule_set_version: String,
    rule_set_provenance: RuleSetProvenance,
    feature_model_version: String,
    artifact_sha256: String,
    artifact_format: BinaryFormat,
    rule_id: RuleId,
    rule_version: u32,
    rule_name: String,
    category: RuleCategory,
    finding_class: FindingClass,
    severity: Severity,
    status: FindingStatus,
    status_reason: Option<String>,
    evidence_strength: Confidence,
    analysis_completeness: AnalysisCompleteness,
    condition_results: Vec<ConditionResult>,
    matched_condition_count: u32,
    unmatched_condition_count: u32,
    unknown_condition_count: u32,
    not_evaluated_condition_count: u32,
    availability_reasons: Vec<AvailabilityReason>,
    stop_reason: Option<StopReason>,
    evaluation_error: Option<EvaluationErrorInfo>,
}

impl DetectionFinding {
    /// Construct a finding from a validated rule and one rule-evaluation
    /// result, computing the deterministic `df-<sha256>` identifier.
    ///
    /// Evaluator-only: external callers obtain findings from
    /// [`evaluate`](crate::evaluate) so provenance/rule-set identity cannot be
    /// fabricated through a public constructor.
    pub(crate) fn from_evaluation(
        rule: &RuleSpec,
        result: &RuleEvaluationResult,
        feature_model_version: impl Into<String>,
    ) -> Self {
        let feature_model_version = feature_model_version.into();
        let mut availability_reasons: Vec<AvailabilityReason> = result
            .condition_results()
            .iter()
            .filter_map(|item| item.availability_reason())
            .collect();
        availability_reasons.sort();
        availability_reasons.dedup();

        let evidence_strength = evidence_strength_for(result);

        let mut finding = Self {
            finding_id: String::new(),
            result_schema_version: DETECTION_RESULT_SCHEMA_VERSION.to_string(),
            engine_version: DETECTION_ENGINE_VERSION.to_string(),
            rule_set_version: result.rule_set_version().to_string(),
            rule_set_provenance: result.rule_set_provenance(),
            feature_model_version,
            artifact_sha256: result.artifact_sha256().to_string(),
            artifact_format: result.artifact_format(),
            rule_id: rule.rule_id().clone(),
            rule_version: rule.rule_version(),
            rule_name: rule.name().to_string(),
            category: rule.category(),
            finding_class: rule.finding_class(),
            severity: rule.severity(),
            status: result.status(),
            status_reason: result.status_reason().map(str::to_string),
            evidence_strength,
            analysis_completeness: result.analysis_completeness(),
            condition_results: result.condition_results().to_vec(),
            matched_condition_count: result.matched_condition_count(),
            unmatched_condition_count: result.unmatched_condition_count(),
            unknown_condition_count: result.unknown_condition_count(),
            not_evaluated_condition_count: result.not_evaluated_condition_count(),
            availability_reasons,
            stop_reason: result.stop_reason(),
            evaluation_error: result.evaluation_error().cloned(),
        };
        finding.finding_id = finding.computed_id();
        finding
    }

    /// Recompute the deterministic finding identifier from stable fields.
    pub fn computed_id(&self) -> String {
        let mut canonical = CanonicalEncoder::new(crate::DETECTION_FINDING_ID_DOMAIN);
        canonical.field_str("result_schema_version", &self.result_schema_version);
        canonical.field_str("engine_version", &self.engine_version);
        canonical.field_str("rule_set_version", &self.rule_set_version);
        canonical.field_str("rule_set_provenance", self.rule_set_provenance.as_str());
        canonical.field_str("feature_model_version", &self.feature_model_version);
        canonical.field_str("artifact_sha256", &self.artifact_sha256);
        canonical.field_str("artifact_format", binary_format_label(self.artifact_format));
        canonical.field_str("rule_id", self.rule_id.as_str());
        canonical.field_u32("rule_version", self.rule_version);
        canonical.field_str("rule_name", &self.rule_name);
        canonical.field_str("category", self.category.as_str());
        canonical.field_str("finding_class", self.finding_class.as_str());
        canonical.field_str("severity", self.severity.as_str());
        canonical.field_str("status", self.status.as_str());
        canonical.field_opt_str("status_reason", self.status_reason.as_deref());
        canonical.field_str("evidence_strength", self.evidence_strength.as_str());
        canonical.field_str("analysis_completeness", self.analysis_completeness.as_str());
        canonical.field_usize("condition_result_count", self.condition_results.len());
        for condition in &self.condition_results {
            canonical.encode_condition_result(condition);
        }
        canonical.field_u32("matched_condition_count", self.matched_condition_count);
        canonical.field_u32("unmatched_condition_count", self.unmatched_condition_count);
        canonical.field_u32("unknown_condition_count", self.unknown_condition_count);
        canonical.field_u32(
            "not_evaluated_condition_count",
            self.not_evaluated_condition_count,
        );
        canonical.field_usize("availability_reason_count", self.availability_reasons.len());
        for reason in &self.availability_reasons {
            canonical.field_str("availability_reason", reason.as_str());
        }
        canonical.field_opt_str("stop_reason", self.stop_reason.map(StopReason::as_str));
        match &self.evaluation_error {
            Some(error) => {
                canonical.field_str("evaluation_error", "SOME");
                canonical.field_str("evaluation_error_code", &error.code);
                canonical.field_str("evaluation_error_message", &error.message);
            }
            None => canonical.field_str("evaluation_error", "NONE"),
        }
        format!("df-{}", sha256_hex(&canonical.finish()))
    }

    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }

    pub fn result_schema_version(&self) -> &str {
        &self.result_schema_version
    }

    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    pub fn rule_set_version(&self) -> &str {
        &self.rule_set_version
    }

    pub fn rule_set_provenance(&self) -> RuleSetProvenance {
        self.rule_set_provenance
    }

    pub fn feature_model_version(&self) -> &str {
        &self.feature_model_version
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn artifact_format(&self) -> BinaryFormat {
        self.artifact_format
    }

    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    pub fn rule_version(&self) -> u32 {
        self.rule_version
    }

    pub fn rule_name(&self) -> &str {
        &self.rule_name
    }

    pub fn category(&self) -> RuleCategory {
        self.category
    }

    pub fn finding_class(&self) -> FindingClass {
        self.finding_class
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn status(&self) -> FindingStatus {
        self.status
    }

    pub fn status_reason(&self) -> Option<&str> {
        self.status_reason.as_deref()
    }

    pub fn evidence_strength(&self) -> Confidence {
        self.evidence_strength
    }

    pub fn analysis_completeness(&self) -> AnalysisCompleteness {
        self.analysis_completeness
    }

    pub fn condition_results(&self) -> &[ConditionResult] {
        &self.condition_results
    }

    pub fn matched_condition_count(&self) -> u32 {
        self.matched_condition_count
    }

    pub fn unmatched_condition_count(&self) -> u32 {
        self.unmatched_condition_count
    }

    pub fn unknown_condition_count(&self) -> u32 {
        self.unknown_condition_count
    }

    pub fn not_evaluated_condition_count(&self) -> u32 {
        self.not_evaluated_condition_count
    }

    pub fn availability_reasons(&self) -> &[AvailabilityReason] {
        &self.availability_reasons
    }

    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop_reason
    }

    pub fn evaluation_error(&self) -> Option<&EvaluationErrorInfo> {
        self.evaluation_error.as_ref()
    }
}

#[derive(Deserialize)]
struct DetectionFindingRepr {
    finding_id: BoundedString<MAX_DTO_STRING_BYTES>,
    result_schema_version: BoundedString<MAX_DTO_STRING_BYTES>,
    engine_version: BoundedString<MAX_DTO_STRING_BYTES>,
    rule_set_version: BoundedString<MAX_DTO_STRING_BYTES>,
    rule_set_provenance: RuleSetProvenance,
    feature_model_version: BoundedString<MAX_DTO_STRING_BYTES>,
    artifact_sha256: BoundedString<MAX_DTO_STRING_BYTES>,
    artifact_format: BinaryFormat,
    rule_id: RuleId,
    rule_version: u32,
    rule_name: BoundedString<MAX_DTO_STRING_BYTES>,
    category: RuleCategory,
    finding_class: FindingClass,
    severity: Severity,
    status: FindingStatus,
    status_reason: Option<BoundedString<MAX_DTO_STRING_BYTES>>,
    evidence_strength: Confidence,
    analysis_completeness: AnalysisCompleteness,
    condition_results: BoundedVec<ConditionResult, MAX_DTO_CONDITION_RESULTS>,
    matched_condition_count: u32,
    unmatched_condition_count: u32,
    unknown_condition_count: u32,
    not_evaluated_condition_count: u32,
    availability_reasons: BoundedVec<AvailabilityReason, MAX_DTO_AVAILABILITY_REASONS>,
    stop_reason: Option<StopReason>,
    evaluation_error: Option<EvaluationErrorInfo>,
}

impl<'de> Deserialize<'de> for DetectionFinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = DetectionFindingRepr::deserialize(deserializer)?;
        let finding = Self {
            finding_id: repr.finding_id.0,
            result_schema_version: repr.result_schema_version.0,
            engine_version: repr.engine_version.0,
            rule_set_version: repr.rule_set_version.0,
            rule_set_provenance: repr.rule_set_provenance,
            feature_model_version: repr.feature_model_version.0,
            artifact_sha256: repr.artifact_sha256.0,
            artifact_format: repr.artifact_format,
            rule_id: repr.rule_id,
            rule_version: repr.rule_version,
            rule_name: repr.rule_name.0,
            category: repr.category,
            finding_class: repr.finding_class,
            severity: repr.severity,
            status: repr.status,
            status_reason: repr.status_reason.map(|value| value.0),
            evidence_strength: repr.evidence_strength,
            analysis_completeness: repr.analysis_completeness,
            condition_results: repr.condition_results.0,
            matched_condition_count: repr.matched_condition_count,
            unmatched_condition_count: repr.unmatched_condition_count,
            unknown_condition_count: repr.unknown_condition_count,
            not_evaluated_condition_count: repr.not_evaluated_condition_count,
            availability_reasons: repr.availability_reasons.0,
            stop_reason: repr.stop_reason,
            evaluation_error: repr.evaluation_error,
        };
        if finding.result_schema_version != DETECTION_RESULT_SCHEMA_VERSION {
            return Err(serde::de::Error::custom(
                "unsupported detection result schema version",
            ));
        }
        if finding.engine_version != DETECTION_ENGINE_VERSION {
            return Err(serde::de::Error::custom(
                "unsupported detection engine version",
            ));
        }
        if !is_valid_sha256_hex(&finding.artifact_sha256) {
            return Err(serde::de::Error::custom(
                "invalid artifact_sha256 in finding",
            ));
        }
        if !is_supported_feature_model_version(&finding.feature_model_version) {
            return Err(serde::de::Error::custom(
                "unsupported feature_model_version in finding",
            ));
        }
        if !is_valid_ruleset_identity(
            finding.rule_set_provenance,
            &finding.rule_set_version,
        ) {
            return Err(serde::de::Error::custom(
                "finding rule_set_version does not match rule_set_provenance",
            ));
        }
        // Official provenance is impossible while the frozen official ruleset
        // has zero active rules (Phase 1.3 review P13-02): the official
        // evaluator cannot emit a finding, so a standalone OFFICIAL_BUILT_IN
        // finding is rejected regardless of its self-consistent finding id.
        reject_impossible_official_dto(finding.rule_set_provenance, "detection finding")
            .map_err(serde::de::Error::custom)?;
        if finding.rule_version == 0
            || !rule_id_matches_category(finding.rule_id.as_str(), finding.category)
        {
            return Err(serde::de::Error::custom(
                "finding rule identity/category is invalid",
            ));
        }
        let counts = condition_counts(&finding.condition_results);
        if counts
            != (
                finding.matched_condition_count,
                finding.unmatched_condition_count,
                finding.unknown_condition_count,
                finding.not_evaluated_condition_count,
            )
        {
            return Err(serde::de::Error::custom(
                "finding condition counts do not match condition_results",
            ));
        }
        if derived_availability_reasons(&finding.condition_results)
            != finding.availability_reasons
        {
            return Err(serde::de::Error::custom(
                "finding availability_reasons do not match condition_results",
            ));
        }
        if finding.evidence_strength
            != evidence_strength_for_conditions(finding.status, &finding.condition_results)
        {
            return Err(serde::de::Error::custom(
                "finding evidence_strength does not match status/observations",
            ));
        }
        // Finding evaluation_error must match EVALUATION_FAILED status,
        // mirroring RuleEvaluationResult (Phase 1.3 review P13-03).
        let has_error = finding.evaluation_error.is_some();
        if has_error != (finding.status == FindingStatus::EvaluationFailed) {
            return Err(serde::de::Error::custom(
                "finding evaluation_error does not match status",
            ));
        }
        // Status / completeness / stop consistency (Phase 1.3 review P13-03).
        match finding.status {
            FindingStatus::Partial | FindingStatus::EvaluationFailed => {
                if finding.analysis_completeness != AnalysisCompleteness::Partial {
                    return Err(serde::de::Error::custom(
                        "PARTIAL/EVALUATION_FAILED finding requires PARTIAL analysis_completeness",
                    ));
                }
            }
            FindingStatus::Match
            | FindingStatus::NoMatch
            | FindingStatus::Indeterminate
            | FindingStatus::NotApplicable => {
                if finding.analysis_completeness != AnalysisCompleteness::Complete {
                    return Err(serde::de::Error::custom(
                        "terminal finding status requires COMPLETE analysis_completeness",
                    ));
                }
                if finding.stop_reason.is_some() {
                    return Err(serde::de::Error::custom(
                        "terminal finding status cannot carry a stop_reason",
                    ));
                }
            }
        }
        validate_condition_provenance_bindings(
            &finding.condition_results,
            &finding.artifact_sha256,
        )
        .map_err(serde::de::Error::custom)?;
        let expected_id = finding.computed_id();
        if finding.finding_id != expected_id {
            return Err(serde::de::Error::custom(format!(
                "finding_id verification failed: stored '{}' does not match computed '{}'",
                finding.finding_id, expected_id
            )));
        }
        Ok(finding)
    }
}

fn evidence_strength_for(result: &RuleEvaluationResult) -> Confidence {
    evidence_strength_for_conditions(result.status(), result.condition_results())
}

/// A rule/artifact pair that was not evaluated (inactive or resource-stopped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleNotEvaluated {
    rule_id: RuleId,
    rule_version: u32,
    reason: NotEvaluatedReason,
}

impl RuleNotEvaluated {
    pub fn new(rule_id: RuleId, rule_version: u32, reason: NotEvaluatedReason) -> Self {
        Self {
            rule_id,
            rule_version,
            reason,
        }
    }

    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    pub fn rule_version(&self) -> u32 {
        self.rule_version
    }

    pub fn reason(&self) -> NotEvaluatedReason {
        self.reason
    }
}

/// Result of one deterministic evaluation pass over a feature context.
///
/// Constructed by the evaluator only; deserialization validates versions,
/// identity, rule-count invariants, outcome-state/stop consistency, nested
/// result/finding consistency and all finding IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluationOutcome {
    result_schema_version: String,
    engine_version: String,
    rule_set_version: String,
    rule_set_provenance: RuleSetProvenance,
    feature_model_version: String,
    artifact_sha256: String,
    status: EvaluationStatus,
    stop_reason: Option<StopReason>,
    rules_total: usize,
    rules_active: usize,
    rules_evaluated: usize,
    results: Vec<RuleEvaluationResult>,
    findings: Vec<DetectionFinding>,
    not_evaluated: Vec<RuleNotEvaluated>,
    not_evaluated_total: usize,
    not_evaluated_truncated: bool,
    work_units_used: u64,
    work_units_unaccounted: u64,
    work_budget_units: u64,
    memory_peak_accounted_bytes: u64,
    memory_budget_bytes: u64,
}

impl EvaluationOutcome {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        rule_set_version: impl Into<String>,
        rule_set_provenance: RuleSetProvenance,
        feature_model_version: impl Into<String>,
        artifact_sha256: impl Into<String>,
        status: EvaluationStatus,
        stop_reason: Option<StopReason>,
        rules_total: usize,
        rules_active: usize,
        rules_evaluated: usize,
        results: Vec<RuleEvaluationResult>,
        findings: Vec<DetectionFinding>,
        not_evaluated: Vec<RuleNotEvaluated>,
        not_evaluated_total: usize,
        not_evaluated_truncated: bool,
        work_units_used: u64,
        work_units_unaccounted: u64,
        work_budget_units: u64,
        memory_peak_accounted_bytes: u64,
        memory_budget_bytes: u64,
    ) -> Self {
        Self {
            result_schema_version: DETECTION_RESULT_SCHEMA_VERSION.to_string(),
            engine_version: DETECTION_ENGINE_VERSION.to_string(),
            rule_set_version: rule_set_version.into(),
            rule_set_provenance,
            feature_model_version: feature_model_version.into(),
            artifact_sha256: artifact_sha256.into(),
            status,
            stop_reason,
            rules_total,
            rules_active,
            rules_evaluated,
            results,
            findings,
            not_evaluated,
            not_evaluated_total,
            not_evaluated_truncated,
            work_units_used,
            work_units_unaccounted,
            work_budget_units,
            memory_peak_accounted_bytes,
            memory_budget_bytes,
        }
    }

    pub fn result_schema_version(&self) -> &str {
        &self.result_schema_version
    }

    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    pub fn rule_set_version(&self) -> &str {
        &self.rule_set_version
    }

    pub fn rule_set_provenance(&self) -> RuleSetProvenance {
        self.rule_set_provenance
    }

    pub fn feature_model_version(&self) -> &str {
        &self.feature_model_version
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn status(&self) -> EvaluationStatus {
        self.status
    }

    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop_reason
    }

    pub fn rules_total(&self) -> usize {
        self.rules_total
    }

    pub fn rules_active(&self) -> usize {
        self.rules_active
    }

    pub fn rules_evaluated(&self) -> usize {
        self.rules_evaluated
    }

    pub fn results(&self) -> &[RuleEvaluationResult] {
        &self.results
    }

    pub fn findings(&self) -> &[DetectionFinding] {
        &self.findings
    }

    pub fn not_evaluated(&self) -> &[RuleNotEvaluated] {
        &self.not_evaluated
    }

    pub fn not_evaluated_total(&self) -> usize {
        self.not_evaluated_total
    }

    pub fn not_evaluated_truncated(&self) -> bool {
        self.not_evaluated_truncated
    }

    pub fn work_units_used(&self) -> u64 {
        self.work_units_used
    }

    /// Work units attempted for operations that were performed (e.g., emitting
    /// a bounded PARTIAL finding after the work budget was already exhausted)
    /// but could not be charged without exceeding the configured budget. Zero
    /// in normal charged operation.
    pub fn work_units_unaccounted(&self) -> u64 {
        self.work_units_unaccounted
    }

    pub fn work_budget_units(&self) -> u64 {
        self.work_budget_units
    }

    pub fn memory_peak_accounted_bytes(&self) -> u64 {
        self.memory_peak_accounted_bytes
    }

    pub fn memory_budget_bytes(&self) -> u64 {
        self.memory_budget_bytes
    }
}

#[derive(Deserialize)]
struct EvaluationOutcomeRepr {
    result_schema_version: BoundedString<MAX_DTO_STRING_BYTES>,
    engine_version: BoundedString<MAX_DTO_STRING_BYTES>,
    rule_set_version: BoundedString<MAX_DTO_STRING_BYTES>,
    rule_set_provenance: RuleSetProvenance,
    feature_model_version: BoundedString<MAX_DTO_STRING_BYTES>,
    artifact_sha256: BoundedString<MAX_DTO_STRING_BYTES>,
    status: EvaluationStatus,
    stop_reason: Option<StopReason>,
    rules_total: usize,
    rules_active: usize,
    rules_evaluated: usize,
    results: BoundedVec<RuleEvaluationResult, MAX_DTO_OUTCOME_EVALUATIONS>,
    findings: BoundedVec<DetectionFinding, MAX_DTO_OUTCOME_EVALUATIONS>,
    not_evaluated: BoundedVec<RuleNotEvaluated, MAX_DTO_NOT_EVALUATED_RECORDS>,
    not_evaluated_total: usize,
    not_evaluated_truncated: bool,
    work_units_used: u64,
    work_units_unaccounted: u64,
    work_budget_units: u64,
    memory_peak_accounted_bytes: u64,
    memory_budget_bytes: u64,
}

impl<'de> Deserialize<'de> for EvaluationOutcome {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = EvaluationOutcomeRepr::deserialize(deserializer)?;
        let outcome = Self {
            result_schema_version: repr.result_schema_version.0,
            engine_version: repr.engine_version.0,
            rule_set_version: repr.rule_set_version.0,
            rule_set_provenance: repr.rule_set_provenance,
            feature_model_version: repr.feature_model_version.0,
            artifact_sha256: repr.artifact_sha256.0,
            status: repr.status,
            stop_reason: repr.stop_reason,
            rules_total: repr.rules_total,
            rules_active: repr.rules_active,
            rules_evaluated: repr.rules_evaluated,
            results: repr.results.0,
            findings: repr.findings.0,
            not_evaluated: repr.not_evaluated.0,
            not_evaluated_total: repr.not_evaluated_total,
            not_evaluated_truncated: repr.not_evaluated_truncated,
            work_units_used: repr.work_units_used,
            work_units_unaccounted: repr.work_units_unaccounted,
            work_budget_units: repr.work_budget_units,
            memory_peak_accounted_bytes: repr.memory_peak_accounted_bytes,
            memory_budget_bytes: repr.memory_budget_bytes,
        };
        if outcome.result_schema_version != DETECTION_RESULT_SCHEMA_VERSION {
            return Err(serde::de::Error::custom(
                "unsupported detection result schema version in outcome",
            ));
        }
        if outcome.engine_version != DETECTION_ENGINE_VERSION {
            return Err(serde::de::Error::custom(
                "unsupported detection engine version in outcome",
            ));
        }
        if !is_valid_sha256_hex(&outcome.artifact_sha256) {
            return Err(serde::de::Error::custom(
                "invalid artifact_sha256 in evaluation outcome",
            ));
        }
        if !is_supported_feature_model_version(&outcome.feature_model_version) {
            return Err(serde::de::Error::custom(
                "unsupported feature_model_version in evaluation outcome",
            ));
        }
        if !is_valid_ruleset_identity(outcome.rule_set_provenance, &outcome.rule_set_version) {
            return Err(serde::de::Error::custom(
                "evaluation outcome rule_set_version does not match rule_set_provenance",
            ));
        }
        if outcome.rules_evaluated != outcome.results.len()
            || outcome.rules_evaluated != outcome.findings.len()
        {
            return Err(serde::de::Error::custom(
                "evaluation outcome rules_evaluated does not match results/findings length",
            ));
        }
        let Some(expected_total) = outcome
            .rules_evaluated
            .checked_add(outcome.not_evaluated_total)
        else {
            return Err(serde::de::Error::custom(
                "evaluation outcome rule count overflow",
            ));
        };
        if outcome.rules_total != expected_total
            || outcome.rules_active > outcome.rules_total
            || outcome.rules_evaluated > outcome.rules_active
        {
            return Err(serde::de::Error::custom(
                "evaluation outcome rule counts violate invariants",
            ));
        }
        if outcome.not_evaluated.len() > outcome.not_evaluated_total {
            return Err(serde::de::Error::custom(
                "evaluation outcome not_evaluated sample exceeds total",
            ));
        }
        if outcome.not_evaluated_truncated
            != (outcome.not_evaluated_total > outcome.not_evaluated.len())
        {
            return Err(serde::de::Error::custom(
                "evaluation outcome not_evaluated_truncated does not match sample/total",
            ));
        }
        if outcome.work_units_used > outcome.work_budget_units
            || outcome.memory_peak_accounted_bytes > outcome.memory_budget_bytes
        {
            return Err(serde::de::Error::custom(
                "evaluation outcome resource usage exceeds budget",
            ));
        }
        for record in &outcome.not_evaluated {
            if record.rule_version == 0 || !rule_id_has_valid_syntax(record.rule_id.as_str()) {
                return Err(serde::de::Error::custom(
                    "evaluation outcome not_evaluated record has invalid rule identity",
                ));
            }
        }
        // Rule identity uniqueness, canonical order and disclosure consistency
        // (Phase 1.3 review P13-05): each rule is evaluated at most once and
        // appears in at most one not_evaluated record; evaluated and
        // not_evaluated identities are disjoint; results and not_evaluated
        // samples preserve the canonical ascending (rule_id, rule_version)
        // registry order; official disclosure binds to the trusted built-in
        // catalog with RULE_NOT_ACTIVE for a NO_VALID_RULES outcome; and
        // not_evaluated reasons cannot contradict the outcome state/stop.
        let mut evaluated_ids: BTreeSet<(&str, u32)> = BTreeSet::new();
        let mut previous_evaluated: Option<(&str, u32)> = None;
        for result in &outcome.results {
            let identity = (result.rule_id.as_str(), result.rule_version);
            if !evaluated_ids.insert(identity) {
                return Err(serde::de::Error::custom(
                    "evaluation outcome contains duplicate evaluated rule identity",
                ));
            }
            if previous_evaluated.is_some_and(|previous| previous >= identity) {
                return Err(serde::de::Error::custom(
                    "evaluation outcome results are not in sorted rule identity order",
                ));
            }
            previous_evaluated = Some(identity);
        }
        let mut not_evaluated_ids: BTreeSet<(&str, u32)> = BTreeSet::new();
        let mut previous_not_evaluated: Option<(&str, u32)> = None;
        for record in &outcome.not_evaluated {
            let identity = (record.rule_id.as_str(), record.rule_version);
            if !not_evaluated_ids.insert(identity) {
                return Err(serde::de::Error::custom(
                    "evaluation outcome contains duplicate not_evaluated rule identity",
                ));
            }
            if previous_not_evaluated.is_some_and(|previous| previous >= identity) {
                return Err(serde::de::Error::custom(
                    "evaluation outcome not_evaluated records are not in sorted rule identity order",
                ));
            }
            previous_not_evaluated = Some(identity);
            if evaluated_ids.contains(&identity) {
                return Err(serde::de::Error::custom(
                    "evaluation outcome rule identity is both evaluated and not evaluated",
                ));
            }
            if outcome.rule_set_provenance == RuleSetProvenance::OfficialBuiltIn
                && !is_official_builtin_rule(record.rule_id.as_str(), record.rule_version)
            {
                return Err(serde::de::Error::custom(
                    "OFFICIAL_BUILT_IN outcome not_evaluated record is not a built-in rule",
                ));
            }
            if outcome.status == EvaluationStatus::Failed
                && record.reason != NotEvaluatedReason::RuleNotActive
            {
                return Err(serde::de::Error::custom(
                    "FAILED/NO_VALID_RULES outcome requires RULE_NOT_ACTIVE not_evaluated records",
                ));
            }
            if outcome.status == EvaluationStatus::Completed
                && record.reason != NotEvaluatedReason::RuleNotActive
            {
                return Err(serde::de::Error::custom(
                    "COMPLETED outcome requires RULE_NOT_ACTIVE not_evaluated records",
                ));
            }
            if outcome.status == EvaluationStatus::Partial {
                let stop = outcome.stop_reason.unwrap_or(StopReason::NoValidRules);
                let stop_reason_matches =
                    NotEvaluatedReason::from_stop(stop) == record.reason;
                let sequential_memory_after_stop = record.reason
                    == NotEvaluatedReason::MemoryBudget
                    && matches!(stop, StopReason::WorkBudget | StopReason::Deadline);
                if record.reason != NotEvaluatedReason::RuleNotActive
                    && !stop_reason_matches
                    && !sequential_memory_after_stop
                {
                    return Err(serde::de::Error::custom(
                        "PARTIAL outcome not_evaluated reason contradicts outcome stop_reason",
                    ));
                }
            }
        }
        match outcome.status {
            EvaluationStatus::Completed => {
                if outcome.stop_reason.is_some()
                    || outcome.rules_active == 0
                    || outcome.rules_evaluated != outcome.rules_active
                    || outcome.results.is_empty()
                    || outcome
                        .results
                        .iter()
                        .any(|result| result.status == FindingStatus::EvaluationFailed)
                {
                    return Err(serde::de::Error::custom(
                        "COMPLETED outcome has invalid stop/rule/failure state",
                    ));
                }
                // A COMPLETED outcome cannot contain unfinished nested work
                // (Phase 1.3 review P13-01): every evaluated rule must be
                // complete and unstopped, otherwise an incomplete evaluation
                // would be reported as a false successful COMPLETED state.
                if outcome.results.iter().any(|result| {
                    result.status == FindingStatus::Partial
                        || result.analysis_completeness != AnalysisCompleteness::Complete
                        || result.stop_reason.is_some()
                }) {
                    return Err(serde::de::Error::custom(
                        "COMPLETED outcome cannot contain PARTIAL/stopped nested results",
                    ));
                }
            }
            EvaluationStatus::Partial => {
                if outcome.stop_reason.is_none()
                    || outcome.stop_reason == Some(StopReason::NoValidRules)
                    || outcome.rules_active == 0
                {
                    return Err(serde::de::Error::custom(
                        "PARTIAL outcome requires an active rule and explicit non-NO_VALID_RULES stop",
                    ));
                }
            }
            EvaluationStatus::Failed => {
                if outcome.stop_reason != Some(StopReason::NoValidRules)
                    || outcome.rules_active != 0
                    || outcome.rules_evaluated != 0
                    || !outcome.results.is_empty()
                    || !outcome.findings.is_empty()
                {
                    return Err(serde::de::Error::custom(
                        "FAILED outcome requires NO_VALID_RULES and zero active/evaluated rules",
                    ));
                }
            }
        }
        if outcome.rule_set_provenance == RuleSetProvenance::OfficialBuiltIn {
            // Current frozen official ruleset has exactly five non-active rules
            // and therefore can only yield FAILED/NO_VALID_RULES outcomes.
            if outcome.status != EvaluationStatus::Failed
                || outcome.rules_total != crate::rule::APPROVED_RULE_IDS.len()
                || outcome.rules_active != 0
                || outcome.rules_evaluated != 0
                || !outcome.results.is_empty()
                || !outcome.findings.is_empty()
            {
                return Err(serde::de::Error::custom(
                    "OFFICIAL_BUILT_IN outcome cannot claim active/evaluated official rules",
                ));
            }
        }
        for (result, finding) in outcome.results.iter().zip(outcome.findings.iter()) {
            if result.rule_id != finding.rule_id
                || result.rule_version != finding.rule_version
                || result.artifact_format != finding.artifact_format
                || result.status != finding.status
                || result.status_reason != finding.status_reason
                || result.analysis_completeness != finding.analysis_completeness
                || result.condition_results != finding.condition_results
                || result.matched_condition_count != finding.matched_condition_count
                || result.unmatched_condition_count != finding.unmatched_condition_count
                || result.unknown_condition_count != finding.unknown_condition_count
                || result.not_evaluated_condition_count
                    != finding.not_evaluated_condition_count
                || result.stop_reason != finding.stop_reason
                || result.evaluation_error != finding.evaluation_error
            {
                return Err(serde::de::Error::custom(
                    "outcome result and finding disagree",
                ));
            }
            if result.rule_set_provenance != outcome.rule_set_provenance
                || result.rule_set_version != outcome.rule_set_version
                || result.artifact_sha256 != outcome.artifact_sha256
                || finding.rule_set_provenance != outcome.rule_set_provenance
                || finding.rule_set_version != outcome.rule_set_version
                || finding.artifact_sha256 != outcome.artifact_sha256
                || finding.feature_model_version != outcome.feature_model_version
            {
                return Err(serde::de::Error::custom(
                    "outcome result/finding identity does not match outcome identity",
                ));
            }
        }
        Ok(outcome)
    }
}

/// Deterministic length-prefixed canonical encoder (no floats, no paths, no
/// timestamps). Used for finding identifiers.
struct CanonicalEncoder {
    bytes: Vec<u8>,
}

impl CanonicalEncoder {
    fn new(domain: &str) -> Self {
        let mut encoder = Self { bytes: Vec::new() };
        encoder.write_str(domain);
        encoder
    }

    fn write_str(&mut self, value: &str) {
        let len = value.len() as u64;
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(value.as_bytes());
    }

    fn field_str(&mut self, name: &str, value: &str) {
        self.write_str(name);
        self.write_str(value);
    }

    fn field_opt_str(&mut self, name: &str, value: Option<&str>) {
        self.write_str(name);
        match value {
            Some(value) => {
                self.bytes.push(1);
                self.write_str(value);
            }
            None => self.bytes.push(0),
        }
    }

    fn field_u64(&mut self, name: &str, value: u64) {
        self.write_str(name);
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn field_u32(&mut self, name: &str, value: u32) {
        self.write_str(name);
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn field_usize(&mut self, name: &str, value: usize) {
        self.field_u64(name, value as u64);
    }

    fn field_bool(&mut self, name: &str, value: bool) {
        self.write_str(name);
        self.bytes.push(u8::from(value));
    }

    fn encode_feature_value(&mut self, value: &FeatureValue) {
        match value {
            FeatureValue::Bool(v) => {
                self.write_str("BOOL");
                self.bytes.push(u8::from(*v));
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
                self.field_usize("len", values.len());
                for value in values {
                    self.write_str(value);
                }
            }
        }
    }

    fn encode_expected_value(&mut self, expected: &ExpectedValue) {
        match expected {
            ExpectedValue::None => self.write_str("NONE"),
            ExpectedValue::Scalar(value) => {
                self.write_str("SCALAR");
                self.encode_feature_value(value);
            }
            ExpectedValue::Range { min, max } => {
                self.write_str("RANGE");
                self.encode_feature_value(min);
                self.encode_feature_value(max);
            }
            ExpectedValue::Values(values) => {
                self.write_str("VALUES");
                self.field_usize("len", values.len());
                for value in values {
                    self.encode_feature_value(value);
                }
            }
            ExpectedValue::Strings(values) => {
                self.write_str("STRINGS");
                self.field_usize("len", values.len());
                for value in values {
                    self.write_str(value);
                }
            }
            ExpectedValue::Count(count) => {
                self.write_str("COUNT");
                self.bytes.extend_from_slice(&count.to_be_bytes());
            }
        }
    }

    fn encode_availability(&mut self, availability: &FeatureAvailability) {
        match availability {
            FeatureAvailability::Present(value) => {
                self.write_str("PRESENT");
                self.encode_feature_value(value);
            }
            FeatureAvailability::AbsentConfirmed => self.write_str("ABSENT_CONFIRMED"),
            FeatureAvailability::Unknown(reason) => {
                self.write_str("UNKNOWN");
                self.write_str(reason.as_str());
            }
        }
    }

    fn encode_provenance(&mut self, provenance: &FeatureProvenance) {
        self.field_str("artifact_sha256", provenance.artifact_sha256());
        self.field_str("source_component", provenance.source_component());
        self.field_opt_str(
            "source_format",
            provenance.source_format().map(binary_format_label),
        );
        self.field_opt_str("parser", provenance.parser());
        self.field_str("tool_version", provenance.tool_version());
        self.field_opt_str("parser_version", provenance.parser_version());
        self.field_str(
            "parser_provenance_status",
            match provenance.parser_provenance_status() {
                ParserProvenanceStatus::NotIndependentlyVersioned => "NOT_INDEPENDENTLY_VERSIONED",
            },
        );
        self.field_str("feature_model_version", provenance.feature_model_version());
        self.field_str(
            "source_layer",
            match provenance.source_layer() {
                crate::feature::FeatureSourceLayer::RootBinaryAnalysis => "ROOT_BINARY_ANALYSIS",
            },
        );
        self.field_str(
            "raw_or_derived",
            match provenance.raw_or_derived() {
                ObservationKind::Parsed => "PARSED",
                ObservationKind::Derived => "DERIVED",
            },
        );
        self.field_opt_str("transformation", provenance.transformation());
        self.field_bool("reproducible", provenance.reproducible());
    }

    fn encode_condition_result(&mut self, condition: &ConditionResult) {
        self.write_str("CONDITION_RESULT");
        self.field_str("path", condition.path());
        self.field_str("feature", condition.feature().as_str());
        self.field_str("operator", condition.operator().as_str());
        self.write_str("expected");
        self.encode_expected_value(condition.expected());
        match condition.availability() {
            Some(availability) => {
                self.write_str("availability");
                self.write_str("SOME");
                self.encode_availability(availability);
            }
            None => {
                self.write_str("availability");
                self.write_str("NONE");
            }
        }
        self.field_str("result", condition.result().as_str());
        self.field_opt_str(
            "availability_reason",
            condition.availability_reason().map(AvailabilityReason::as_str),
        );
        self.field_opt_str("stop_reason", condition.stop_reason().map(StopReason::as_str));
        match condition.provenance() {
            Some(provenance) => {
                self.write_str("provenance");
                self.write_str("SOME");
                self.encode_provenance(provenance);
            }
            None => {
                self.write_str("provenance");
                self.write_str("NONE");
            }
        }
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

fn binary_format_label(format: BinaryFormat) -> &'static str {
    match format {
        BinaryFormat::Pe => "PE",
        BinaryFormat::Elf => "ELF",
        BinaryFormat::MachO => "MACH_O",
        BinaryFormat::None => "NONE",
    }
}
