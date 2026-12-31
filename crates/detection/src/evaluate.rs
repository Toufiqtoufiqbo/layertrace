//! Deterministic bounded rule evaluator with Strong Kleene logic.
//!
//! Phase 1/1.2 evaluates pre-materialized [`FeatureContext`] data only. It
//! performs no file I/O, binary parsing, evidence recording, graph/report
//! integration or direct wall-clock reads; cooperative deadlines are obtained
//! through injected [`DeadlineCheck`] implementations (including
//! `MonotonicDeadline` for production callers and deterministic fake clocks for
//! tests).
//!
//! Work-unit accounting is deterministic and payload-proportional:
//! - 1 unit per active-rule applicability check;
//! - 1 unit on the first materialization of each feature key per artifact plus
//!   payload/provenance inspection units;
//! - 1 base unit per evaluated leaf predicate plus expected/actual payload
//!   inspection units (never charged for not-evaluated leaves);
//! - 1 base unit per finalized rule result/finding construction plus canonical
//!   payload/hash units; construction attempted after work exhaustion is
//!   disclosed in `work_units_unaccounted` without exceeding the budget.
//!
//! All charges use checked addition and the work account never exceeds the
//! configured budget. A budget/deadline/memory stop never produces `MATCH` or
//! `NO_MATCH` for unfinished evaluation.

use std::collections::BTreeSet;

use layertrace_binary_analysis::BinaryFormat;

use crate::condition::{Condition, ExpectedValue, Predicate, PredicateOperator};
use crate::feature::{
    AvailabilityReason, FeatureAvailability, FeatureContext, FeatureKey, FeatureProvenance,
    FeatureValue, ObservationCompleteness,
};
use crate::limits::{
    DeadlineCheck, DetectionLimits, MemoryAccount, WorkAccount, WORK_UNIT_CANONICAL_BYTES,
    WORK_UNIT_STRING_BYTES,
};
use crate::logic::TruthValue;
use crate::model::{
    AnalysisCompleteness, ConditionResult, ConditionResultValue, DetectionFinding,
    EvaluationErrorInfo, EvaluationOutcome, EvaluationStatus, FindingStatus, NotEvaluatedReason,
    RuleEvaluationResult, RuleNotEvaluated, StopReason,
};
use crate::rule::{RuleRegistry, RuleSetProvenance, RuleSpec};
use crate::{DETECTION_ENGINE_VERSION, DETECTION_RESULT_SCHEMA_VERSION};

fn string_payload_work_units(bytes: usize) -> u64 {
    (bytes as u64) / WORK_UNIT_STRING_BYTES
}

fn feature_value_work_units(value: &FeatureValue) -> u64 {
    match value {
        FeatureValue::Bool(_) | FeatureValue::UInt(_) | FeatureValue::Int(_) => 0,
        FeatureValue::Enum(text) | FeatureValue::String(text) => {
            string_payload_work_units(text.len())
        }
        FeatureValue::StringSet(values) => {
            let item_units = values.len() as u64;
            values.iter().fold(item_units, |acc, item| {
                acc.saturating_add(string_payload_work_units(item.len()))
            })
        }
    }
}

fn expected_operand_work_units(expected: &ExpectedValue) -> u64 {
    match expected {
        ExpectedValue::None | ExpectedValue::Count(_) => 0,
        ExpectedValue::Scalar(value) => feature_value_work_units(value),
        ExpectedValue::Range { min, max } => feature_value_work_units(min)
            .saturating_add(feature_value_work_units(max)),
        ExpectedValue::Values(values) => {
            let item_units = values.len() as u64;
            values.iter().fold(item_units, |acc, value| {
                acc.saturating_add(feature_value_work_units(value))
            })
        }
        ExpectedValue::Strings(values) => {
            let item_units = values.len() as u64;
            values.iter().fold(item_units, |acc, value| {
                acc.saturating_add(string_payload_work_units(value.len()))
            })
        }
    }
}

fn provenance_work_units(provenance: Option<&FeatureProvenance>) -> u64 {
    let Some(provenance) = provenance else {
        return 0;
    };
    let mut units = string_payload_work_units(provenance.artifact_sha256().len());
    units = units.saturating_add(string_payload_work_units(
        provenance.source_component().len(),
    ));
    if let Some(parser) = provenance.parser() {
        units = units.saturating_add(string_payload_work_units(parser.len()));
    }
    units = units.saturating_add(string_payload_work_units(provenance.tool_version().len()));
    if let Some(parser_version) = provenance.parser_version() {
        units = units.saturating_add(string_payload_work_units(parser_version.len()));
    }
    units = units.saturating_add(string_payload_work_units(
        provenance.feature_model_version().len(),
    ));
    if let Some(transformation) = provenance.transformation() {
        units = units.saturating_add(string_payload_work_units(transformation.len()));
    }
    units
}

fn resolved_value_work_units(context: &FeatureContext, key: &FeatureKey) -> u64 {
    let Some(observation) = context.get(key.as_str()) else {
        return 0;
    };
    if observation.completeness() == ObservationCompleteness::Partial {
        return 0;
    }
    match observation.availability() {
        FeatureAvailability::Present(value) => feature_value_work_units(value),
        FeatureAvailability::AbsentConfirmed | FeatureAvailability::Unknown(_) => 0,
    }
}

fn canonical_payload_work_units(bytes: u64) -> u64 {
    bytes / WORK_UNIT_CANONICAL_BYTES
}

fn estimate_rule_not_evaluated_bytes(rule: &RuleSpec) -> u64 {
    96u64.saturating_add(rule.rule_id().as_str().len() as u64)
}

fn record_rule_not_evaluated(
    state: &mut EvalState<'_>,
    rule: &RuleSpec,
    reason: NotEvaluatedReason,
    records: &mut Vec<RuleNotEvaluated>,
    total: &mut usize,
    max_sample: usize,
) {
    *total = total.saturating_add(1);
    if records.len() >= max_sample {
        return;
    }
    let bytes = estimate_rule_not_evaluated_bytes(rule);
    if state.try_charge_disclosure_memory("not_evaluated_record", bytes) {
        records.push(RuleNotEvaluated::new(
            rule.rule_id().clone(),
            rule.rule_version(),
            reason,
        ));
    }
}

/// Evaluate all active rules in `registry` against one deterministic
/// `FeatureContext`. Non-active rules are never executed and are reported as
/// not evaluated with `RuleNotActive`. A registry with zero active rules yields
/// `EvaluationStatus::Failed` with `StopReason::NoValidRules`, never a
/// completed-clean result.
pub fn evaluate(
    registry: &RuleRegistry,
    context: &FeatureContext,
    limits: &DetectionLimits,
    deadline: &mut dyn DeadlineCheck,
) -> EvaluationOutcome {
    let limits = limits.clone().clamped();
    let has_active_rules = registry.active_rule_count() > 0;
    let mut state = EvalState {
        context,
        interval: limits.check_interval_units().max(1),
        work: WorkAccount::new(limits.work_budget_units()),
        memory: MemoryAccount::new(limits.memory_budget_bytes()),
        deadline,
        since_check: 0,
        stop: None,
        seen_features: BTreeSet::new(),
        rule_memory_charged: 0,
        memory_rejected: false,
        rule_set_version: registry.rule_set_version(),
        rule_set_provenance: registry.provenance(),
        unaccounted_work_units: 0,
    };

    let mut results: Vec<RuleEvaluationResult> = Vec::new();
    let mut findings: Vec<DetectionFinding> = Vec::new();
    let mut not_evaluated_records: Vec<RuleNotEvaluated> = Vec::new();
    let mut not_evaluated_total: usize = 0;
    let max_not_evaluated_sample = limits.max_not_evaluated_records();

    // No ACTIVE evaluable rules is an explicit failure (FAILED/NO_VALID_RULES),
    // never COMPLETED/empty-clean. Inactive rules are still disclosed as
    // RULE_NOT_ACTIVE below.
    if !has_active_rules {
        state.set_stop(StopReason::NoValidRules);
    } else {
        // Cooperative deadline check at evaluation start.
        state.check_deadline();
    }

    for rule in registry.rules() {
        // Inactive rules are never evaluated regardless of resource state.
        if !rule.status().is_active() {
            record_rule_not_evaluated(
                &mut state,
                rule,
                NotEvaluatedReason::RuleNotActive,
                &mut not_evaluated_records,
                &mut not_evaluated_total,
                max_not_evaluated_sample,
            );
            continue;
        }
        if let Some(stop) = state.stop {
            record_rule_not_evaluated(
                &mut state,
                rule,
                NotEvaluatedReason::from_stop(stop),
                &mut not_evaluated_records,
                &mut not_evaluated_total,
                max_not_evaluated_sample,
            );
            continue;
        }
        // Cooperative deadline check before each active rule.
        state.check_deadline();
        if let Some(stop) = state.stop {
            record_rule_not_evaluated(
                &mut state,
                rule,
                NotEvaluatedReason::from_stop(stop),
                &mut not_evaluated_records,
                &mut not_evaluated_total,
                max_not_evaluated_sample,
            );
            continue;
        }
        if findings.len() >= limits.max_findings() {
            state.set_stop(StopReason::MaxFindings);
            record_rule_not_evaluated(
                &mut state,
                rule,
                NotEvaluatedReason::MaxFindings,
                &mut not_evaluated_records,
                &mut not_evaluated_total,
                max_not_evaluated_sample,
            );
            continue;
        }

        match evaluate_active_rule(rule, &mut state, &mut results, &mut findings) {
            ActiveRuleOutcome::Finalized => {}
            ActiveRuleOutcome::NotEvaluated(reason) => {
                record_rule_not_evaluated(
                    &mut state,
                    rule,
                    reason,
                    &mut not_evaluated_records,
                    &mut not_evaluated_total,
                    max_not_evaluated_sample,
                );
            }
        }
    }

    let not_evaluated_truncated = not_evaluated_total > not_evaluated_records.len();
    let any_failed = results
        .iter()
        .any(|result| result.status() == FindingStatus::EvaluationFailed);
    if has_active_rules && any_failed && state.stop.is_none() {
        state.set_stop(StopReason::EvaluationError);
    }
    let status = if !has_active_rules {
        EvaluationStatus::Failed
    } else if state.stop.is_some() || any_failed {
        EvaluationStatus::Partial
    } else {
        EvaluationStatus::Completed
    };

    EvaluationOutcome::new(
        registry.rule_set_version(),
        registry.provenance(),
        context.feature_model_version(),
        context.artifact_sha256(),
        status,
        state.stop,
        registry.len(),
        registry.active_rule_count(),
        results.len(),
        results,
        findings,
        not_evaluated_records,
        not_evaluated_total,
        not_evaluated_truncated,
        state.work.used(),
        state.unaccounted_work_units,
        limits.work_budget_units(),
        state.memory.peak_bytes(),
        limits.memory_budget_bytes(),
    )
}

enum ActiveRuleOutcome {
    Finalized,
    NotEvaluated(NotEvaluatedReason),
}

struct EvalState<'a> {
    context: &'a FeatureContext,
    interval: u64,
    work: WorkAccount,
    memory: MemoryAccount,
    deadline: &'a mut dyn DeadlineCheck,
    since_check: u64,
    stop: Option<StopReason>,
    seen_features: BTreeSet<FeatureKey>,
    rule_memory_charged: u64,
    memory_rejected: bool,
    rule_set_version: &'a str,
    rule_set_provenance: RuleSetProvenance,
    unaccounted_work_units: u64,
}

impl EvalState<'_> {
    /// Record the first stop reason; later stops do not overwrite it, so the
    /// outcome reports the earliest interruption. A started rule that later
    /// hits a memory rejection is still disclosed per-rule as `MEMORY_BUDGET`
    /// in `not_evaluated` even when the outcome-level `stop_reason` keeps the
    /// earlier reason (e.g. `WORK_BUDGET`/`DEADLINE`). This mixed sequential
    /// -stop disclosure is intentional and bounded (Phase 1.3 review P13-07).
    fn set_stop(&mut self, reason: StopReason) {
        if self.stop.is_none() {
            self.stop = Some(reason);
        }
    }

    /// Charge units for work actually performed. Returns false (and sets the
    /// first stop reason) when the checked work budget rejects the charge.
    fn record_work(&mut self, units: u64) -> bool {
        if !self.work.charge(units) {
            self.set_stop(StopReason::WorkBudget);
            return false;
        }
        self.since_check = self.since_check.saturating_add(units);
        true
    }

    /// Cooperative deadline check at a mandatory evaluation boundary.
    fn check_deadline(&mut self) {
        if self.stop.is_none() && self.deadline.is_expired() {
            self.stop = Some(StopReason::Deadline);
        }
    }

    /// Cooperative deadline check every `check_interval_units` work units.
    fn check_interval_deadline(&mut self) {
        if self.since_check >= self.interval {
            self.since_check = 0;
            self.check_deadline();
        }
    }

    /// Charge work and memory for first materialization of `key` in this
    /// evaluation pass. Work cost is 1 base + payload/provenance inspection
    /// units; repeated lookups of the same feature are not recharged.
    fn materialize_feature(&mut self, key: &FeatureKey) -> bool {
        if self.seen_features.contains(key) {
            return true;
        }
        let (payload_work, cache_bytes) = match self.context.get(key.as_str()) {
            Some(observation) => {
                let value_work = if observation.completeness()
                    == ObservationCompleteness::Partial
                {
                    0
                } else {
                    match observation.availability() {
                        FeatureAvailability::Present(value) => feature_value_work_units(value),
                        FeatureAvailability::AbsentConfirmed
                        | FeatureAvailability::Unknown(_) => 0,
                    }
                };
                let provenance_work = provenance_work_units(observation.provenance());
                let mut bytes = 64u64.saturating_add(key.as_str().len() as u64);
                if let Some(value) = observation.availability().value() {
                    bytes = bytes.saturating_add(feature_value_memory_estimate(value));
                }
                if let Some(provenance) = observation.provenance() {
                    bytes = bytes.saturating_add(estimate_provenance_bytes(provenance));
                }
                (value_work.saturating_add(provenance_work), bytes)
            }
            None => (0, 64u64.saturating_add(key.as_str().len() as u64)),
        };
        let units = 1u64.saturating_add(payload_work);
        if !self.record_work(units) {
            return false;
        }
        if !self.charge_retained_memory("feature_observation_cache", cache_bytes) {
            return false;
        }
        self.seen_features.insert(key.clone());
        self.check_interval_deadline();
        true
    }

    fn charge_memory(&mut self, what: &str, bytes: u64) -> bool {
        if self.memory_rejected {
            return false;
        }
        match self.memory.charge(what, bytes) {
            Ok(()) => {
                self.rule_memory_charged = self.rule_memory_charged.saturating_add(bytes);
                true
            }
            Err(_) => {
                self.set_stop(StopReason::MemoryBudget);
                self.memory_rejected = true;
                false
            }
        }
    }

    /// Charge memory for retained evaluation-wide outputs (not released with a
    /// single rule's provisional result).
    fn charge_retained_memory(&mut self, what: &str, bytes: u64) -> bool {
        if self.memory_rejected {
            return false;
        }
        match self.memory.charge(what, bytes) {
            Ok(()) => true,
            Err(_) => {
                self.set_stop(StopReason::MemoryBudget);
                self.memory_rejected = true;
                false
            }
        }
    }

    /// Try to account a bounded disclosure sample entry even after a memory
    /// rejection (the rejected rule's provisional memory has been released).
    /// Failure leaves the account unchanged; total count/truncation still
    /// disclose the omission. Never changes stop reason.
    fn try_charge_disclosure_memory(&mut self, what: &str, bytes: u64) -> bool {
        self.memory.charge(what, bytes).is_ok()
    }

    fn release_rule_memory(&mut self) {
        let charged = self.rule_memory_charged;
        self.rule_memory_charged = 0;
        self.memory.release(charged);
    }

    fn retain_rule_memory(&mut self) {
        self.rule_memory_charged = 0;
    }
}

/// Charge work for finalization. `extra_units` accounts for canonical
/// payload/hash work proportional to large result content. If the checked work
/// charge is rejected, the attempted units are disclosed as unaccounted (the
/// bounded PARTIAL result is still constructed for stop disclosure, without
/// exceeding the configured work budget).
fn record_finalization_work(state: &mut EvalState<'_>, extra_units: u64) -> bool {
    let units = 1u64.saturating_add(extra_units);
    let recorded = state.record_work(units);
    if recorded {
        state.check_interval_deadline();
    } else {
        state.unaccounted_work_units =
            state.unaccounted_work_units.saturating_add(units);
    }
    recorded
}

fn evaluate_active_rule(
    rule: &RuleSpec,
    state: &mut EvalState<'_>,
    results: &mut Vec<RuleEvaluationResult>,
    findings: &mut Vec<DetectionFinding>,
) -> ActiveRuleOutcome {
    // 1 work unit for the applicability check itself.
    if !state.record_work(1) {
        let reason = state.stop.unwrap_or(StopReason::WorkBudget);
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::from_stop(reason));
    }
    state.check_interval_deadline();

    // Applicability depends on artifact.format; charge first materialization.
    let format_key = FeatureKey::new("artifact.format");
    if !state.materialize_feature(&format_key) {
        if state.memory_rejected {
            state.release_rule_memory();
            return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
        }
        let reason = state.stop.unwrap_or(StopReason::WorkBudget);
        return finalize_partial_unresolved_format(rule, state, results, findings, reason);
    }
    state.check_deadline();

    let applicability = format_applicability(state.context, rule);
    let artifact_format = observed_artifact_format(state.context);

    if state.stop.is_some() {
        // Applicability was started and now stopped: rule is PARTIAL, with all
        // leaves marked NOT_EVALUATED (no condition work charged).
        return finish_rule_with_conditions(
            rule,
            state,
            artifact_format,
            applicability,
            results,
            findings,
        );
    }

    match applicability {
        FormatApplicability::Unsupported => {
            let base_status = FindingStatus::NotApplicable;
            let base_reason = Some("FORMAT_NOT_SUPPORTED".to_string());
            finalize_terminal_rule(
                rule,
                state,
                artifact_format,
                base_status,
                base_reason,
                None,
                results,
                findings,
            )
        }
        FormatApplicability::Invalid(message) => {
            let base_status = FindingStatus::EvaluationFailed;
            let base_reason = Some("EVALUATION_FAILED".to_string());
            let error = EvaluationErrorInfo::new("INVALID_ARTIFACT_FORMAT", message);
            finalize_terminal_rule(
                rule,
                state,
                artifact_format,
                base_status,
                base_reason,
                Some(error),
                results,
                findings,
            )
        }
        FormatApplicability::Supported | FormatApplicability::Unavailable(_) => {
            finish_rule_with_conditions(
                rule,
                state,
                artifact_format,
                applicability,
                results,
                findings,
            )
        }
    }
}

/// Emit a PARTIAL finding when the feature materialization needed by the
/// applicability gate cannot be charged. The rule's applicability check was
/// charged/performed, so it is a started evaluation; its leaves are marked
/// not-evaluated without evaluating predicates or charging leaf work.
fn finalize_partial_unresolved_format(
    rule: &RuleSpec,
    state: &mut EvalState<'_>,
    results: &mut Vec<RuleEvaluationResult>,
    findings: &mut Vec<DetectionFinding>,
    stop: StopReason,
) -> ActiveRuleOutcome {
    let artifact_format = observed_artifact_format(state.context);
    state.set_stop(stop);
    let mut condition_results = Vec::new();
    let leaves = rule.condition().leaf_predicates();
    for (path, predicate) in leaves {
        push_not_evaluated_condition(state, predicate, &path, stop, &mut condition_results);
        if state.memory_rejected {
            state.release_rule_memory();
            return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
        }
    }
    let _ = record_finalization_work(state, 0);
    let status = FindingStatus::Partial;
    let status_reason = Some(stop.as_str().to_string());
    let result_bytes = estimate_rule_result_bytes(
        rule,
        state.rule_set_version,
        state.context.artifact_sha256(),
        status_reason.as_deref(),
        None,
    );
    if !state.charge_memory("rule_result", result_bytes) {
        state.release_rule_memory();
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
    }
    let result = RuleEvaluationResult::new(
        rule.rule_id().clone(),
        rule.rule_version(),
        state.rule_set_version,
        state.rule_set_provenance,
        state.context.artifact_sha256(),
        artifact_format,
        status,
        status_reason,
        AnalysisCompleteness::Partial,
        condition_results,
        Some(stop),
        None,
    );
    finalize_rule(rule, state, result, results, findings)
}

/// Finalize NOT_APPLICABLE / EVALUATION_FAILED rules that have no condition
/// leaf evaluations.
#[allow(clippy::too_many_arguments)]
fn finalize_terminal_rule(
    rule: &RuleSpec,
    state: &mut EvalState<'_>,
    artifact_format: BinaryFormat,
    base_status: FindingStatus,
    base_reason: Option<String>,
    evaluation_error: Option<EvaluationErrorInfo>,
    results: &mut Vec<RuleEvaluationResult>,
    findings: &mut Vec<DetectionFinding>,
) -> ActiveRuleOutcome {
    // Deadline check before finalization.
    state.check_deadline();
    // 1 unit (+ canonical payload units) for result/finding construction.
    let _ = record_finalization_work(state, 0);

    let (status, status_reason) = if state.stop.is_some() && base_status != FindingStatus::EvaluationFailed
    {
        (
            FindingStatus::Partial,
            Some(
                state
                    .stop
                    .map(|stop| stop.as_str().to_string())
                    .unwrap_or_else(|| "PARTIAL".to_string()),
            ),
        )
    } else {
        (base_status, base_reason)
    };
    let analysis_completeness = if status == FindingStatus::Partial
        || status == FindingStatus::EvaluationFailed
        || state.stop.is_some()
    {
        AnalysisCompleteness::Partial
    } else {
        AnalysisCompleteness::Complete
    };
    let result_bytes = estimate_rule_result_bytes(
        rule,
        state.rule_set_version,
        state.context.artifact_sha256(),
        status_reason.as_deref(),
        evaluation_error.as_ref(),
    );
    if !state.charge_memory("rule_result", result_bytes) {
        state.release_rule_memory();
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
    }
    let result = RuleEvaluationResult::new(
        rule.rule_id().clone(),
        rule.rule_version(),
        state.rule_set_version,
        state.rule_set_provenance,
        state.context.artifact_sha256(),
        artifact_format,
        status,
        status_reason,
        analysis_completeness,
        Vec::new(),
        state.stop,
        evaluation_error,
    );
    finalize_rule(rule, state, result, results, findings)
}

fn finish_rule_with_conditions(
    rule: &RuleSpec,
    state: &mut EvalState<'_>,
    artifact_format: BinaryFormat,
    applicability: FormatApplicability,
    results: &mut Vec<RuleEvaluationResult>,
    findings: &mut Vec<DetectionFinding>,
) -> ActiveRuleOutcome {
    let format_unavailable = match applicability {
        FormatApplicability::Unavailable(reason) => Some(reason),
        FormatApplicability::Supported
        | FormatApplicability::Unsupported
        | FormatApplicability::Invalid(_) => None,
    };

    let mut condition_results = Vec::new();
    let mut errors = Vec::new();
    let node_outcome = eval_condition_node(
        state,
        rule.condition(),
        "root",
        &mut condition_results,
        &mut errors,
    );

    if state.memory_rejected {
        state.release_rule_memory();
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
    }

    // Cooperative deadline check before result/finding finalization.
    state.check_deadline();

    let first_error = errors.into_iter().next();
    let is_failed = first_error.is_some() || node_outcome == NodeOutcome::EvaluationFailed;

    let mut status = if is_failed {
        FindingStatus::EvaluationFailed
    } else if state.stop.is_some() || node_outcome == NodeOutcome::NotEvaluated {
        FindingStatus::Partial
    } else if format_unavailable.is_some() {
        FindingStatus::Indeterminate
    } else {
        match node_outcome {
            NodeOutcome::Truth(TruthValue::True) => FindingStatus::Match,
            NodeOutcome::Truth(TruthValue::False) => FindingStatus::NoMatch,
            NodeOutcome::Truth(TruthValue::Unknown) => FindingStatus::Indeterminate,
            NodeOutcome::NotEvaluated => FindingStatus::Partial,
            NodeOutcome::EvaluationFailed => FindingStatus::EvaluationFailed,
        }
    };

    // Finding/result construction: 1 base unit + canonical payload/hash work
    // proportional to the condition-result payload bytes (1 unit per 4096 B).
    let canonical_bytes = condition_results
        .iter()
        .fold(0u64, |acc, result| {
            acc.saturating_add(estimate_condition_result_bytes(result))
        })
        .saturating_add(rule.name().len() as u64)
        .saturating_add(rule.description().len() as u64);
    let canonical_extra_units = canonical_payload_work_units(canonical_bytes);
    let _ = record_finalization_work(state, canonical_extra_units);
    if state.stop.is_some() && !is_failed {
        status = FindingStatus::Partial;
    }

    let analysis_completeness = if matches!(
        status,
        FindingStatus::Partial | FindingStatus::EvaluationFailed
    ) || state.stop.is_some()
    {
        AnalysisCompleteness::Partial
    } else {
        AnalysisCompleteness::Complete
    };
    let status_reason = if status == FindingStatus::Partial {
        state
            .stop
            .map(|stop| stop.as_str().to_string())
            .or_else(|| Some("PARTIAL".to_string()))
    } else if status == FindingStatus::EvaluationFailed {
        Some("EVALUATION_FAILED".to_string())
    } else if let Some(reason) = format_unavailable {
        let suffix = reason.map(AvailabilityReason::as_str);
        Some(match suffix {
            Some(suffix) => format!("FORMAT_UNAVAILABLE:{suffix}"),
            None => "FORMAT_UNAVAILABLE".to_string(),
        })
    } else {
        None
    };
    let evaluation_error = first_error.or_else(|| {
        if status == FindingStatus::EvaluationFailed {
            Some(EvaluationErrorInfo::new(
                "EVALUATION_FAILED",
                "rule evaluation failed",
            ))
        } else {
            None
        }
    });

    let result_bytes = estimate_rule_result_bytes(
        rule,
        state.rule_set_version,
        state.context.artifact_sha256(),
        status_reason.as_deref(),
        evaluation_error.as_ref(),
    );
    if !state.charge_memory("rule_result", result_bytes) {
        state.release_rule_memory();
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
    }
    let result = RuleEvaluationResult::new(
        rule.rule_id().clone(),
        rule.rule_version(),
        state.rule_set_version,
        state.rule_set_provenance,
        state.context.artifact_sha256(),
        artifact_format,
        status,
        status_reason,
        analysis_completeness,
        condition_results,
        state.stop,
        evaluation_error,
    );
    finalize_rule(rule, state, result, results, findings)
}

fn finalize_rule(
    rule: &RuleSpec,
    state: &mut EvalState<'_>,
    result: RuleEvaluationResult,
    results: &mut Vec<RuleEvaluationResult>,
    findings: &mut Vec<DetectionFinding>,
) -> ActiveRuleOutcome {
    // Canonical pointer hashing/encoding scratch memory is charged before
    // construction and released immediately after (peak still observed).
    let scratch_bytes = estimate_finding_scratch_bytes(
        rule,
        &result,
        state.context.feature_model_version(),
    );
    if !state.charge_retained_memory("canonical_scratch", scratch_bytes) {
        state.release_rule_memory();
        state.set_stop(StopReason::MemoryBudget);
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
    }
    // Charge finding-retained bytes before allocating the finding so the
    // scratch + final finding overlap is represented in the peak account.
    let finding_bytes = estimate_finding_bytes_from_parts(
        rule,
        &result,
        state.context.feature_model_version(),
    );
    if !state.charge_memory("finding", finding_bytes) {
        state.memory.release(scratch_bytes);
        state.release_rule_memory();
        state.set_stop(StopReason::MemoryBudget);
        return ActiveRuleOutcome::NotEvaluated(NotEvaluatedReason::MemoryBudget);
    }
    let finding = DetectionFinding::from_evaluation(
        rule,
        &result,
        state.context.feature_model_version(),
    );
    state.memory.release(scratch_bytes);
    state.retain_rule_memory();
    results.push(result);
    findings.push(finding);
    ActiveRuleOutcome::Finalized
}

enum FormatApplicability {
    Supported,
    Unsupported,
    Unavailable(Option<AvailabilityReason>),
    Invalid(String),
}

fn format_applicability(context: &FeatureContext, rule: &RuleSpec) -> FormatApplicability {
    let key = FeatureKey::new("artifact.format");
    let (availability, _provenance) = resolve_effective_observation(context, &key);
    match availability {
        FeatureAvailability::Present(FeatureValue::Enum(label)) => match format_from_label(&label) {
            Some(format) => {
                if rule.supported_formats().contains(&format) {
                    FormatApplicability::Supported
                } else {
                    FormatApplicability::Unsupported
                }
            }
            None => FormatApplicability::Invalid(
                "artifact.format enum value is not in the frozen MVP catalog".to_string(),
            ),
        },
        FeatureAvailability::Present(_) => FormatApplicability::Invalid(
            "artifact.format must be a stable Enum value".to_string(),
        ),
        // Confirmed absence of a recognized binary format or explicit
        // unsupported-format reason is scope incompatibility, not NO_MATCH.
        FeatureAvailability::AbsentConfirmed => FormatApplicability::Unsupported,
        FeatureAvailability::Unknown(AvailabilityReason::UnsupportedFormat) => {
            FormatApplicability::Unsupported
        }
        FeatureAvailability::Unknown(reason) => FormatApplicability::Unavailable(Some(reason)),
    }
}

fn observed_artifact_format(context: &FeatureContext) -> BinaryFormat {
    let key = FeatureKey::new("artifact.format");
    let (availability, _provenance) = resolve_effective_observation(context, &key);
    match availability {
        FeatureAvailability::Present(FeatureValue::Enum(label)) => {
            format_from_label(&label).unwrap_or(BinaryFormat::None)
        }
        _ => BinaryFormat::None,
    }
}

fn format_from_label(label: &str) -> Option<BinaryFormat> {
    match label {
        "PE" => Some(BinaryFormat::Pe),
        "ELF" => Some(BinaryFormat::Elf),
        "MACH_O" => Some(BinaryFormat::MachO),
        _ => None,
    }
}

fn resolve_effective_observation(
    context: &FeatureContext,
    key: &FeatureKey,
) -> (FeatureAvailability, Option<FeatureProvenance>) {
    match context.get(key.as_str()) {
        None => (
            FeatureAvailability::Unknown(AvailabilityReason::FeatureNotImplemented),
            None,
        ),
        Some(observation) => {
            let provenance = observation.provenance().cloned();
            let availability = if observation.completeness() == ObservationCompleteness::Partial {
                FeatureAvailability::Unknown(AvailabilityReason::SilentPartialCap)
            } else {
                match observation.availability() {
                    FeatureAvailability::Present(value) => {
                        FeatureAvailability::Present(value.clone())
                    }
                    FeatureAvailability::AbsentConfirmed => FeatureAvailability::AbsentConfirmed,
                    FeatureAvailability::Unknown(reason) => FeatureAvailability::Unknown(*reason),
                }
            };
            (availability, provenance)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeOutcome {
    Truth(TruthValue),
    NotEvaluated,
    EvaluationFailed,
}

fn eval_condition_node(
    state: &mut EvalState<'_>,
    condition: &Condition,
    path: &str,
    results: &mut Vec<ConditionResult>,
    errors: &mut Vec<EvaluationErrorInfo>,
) -> NodeOutcome {
    if state.memory_rejected {
        return NodeOutcome::NotEvaluated;
    }
    match condition {
        Condition::Predicate(predicate) => eval_leaf(state, predicate, path, results, errors),
        Condition::Not(child) => {
            let child_path = format!("{path}.not");
            match eval_condition_node(state, child, &child_path, results, errors) {
                NodeOutcome::Truth(value) => NodeOutcome::Truth(value.not()),
                NodeOutcome::NotEvaluated => NodeOutcome::NotEvaluated,
                NodeOutcome::EvaluationFailed => NodeOutcome::EvaluationFailed,
            }
        }
        Condition::All(children) | Condition::Any(children) => {
            let is_all = matches!(condition, Condition::All(_));
            let mut truth = if is_all {
                TruthValue::True
            } else {
                TruthValue::False
            };
            let mut saw_not_evaluated = false;
            let mut saw_failure = false;
            for (index, child) in children.iter().enumerate() {
                if state.memory_rejected {
                    return NodeOutcome::NotEvaluated;
                }
                let child_path = format!("{path}.{index}");
                match eval_condition_node(state, child, &child_path, results, errors) {
                    NodeOutcome::Truth(value) => {
                        truth = if is_all {
                            truth.and(value)
                        } else {
                            truth.or(value)
                        };
                    }
                    NodeOutcome::NotEvaluated => saw_not_evaluated = true,
                    NodeOutcome::EvaluationFailed => saw_failure = true,
                }
            }
            if saw_failure {
                NodeOutcome::EvaluationFailed
            } else if saw_not_evaluated {
                NodeOutcome::NotEvaluated
            } else {
                NodeOutcome::Truth(truth)
            }
        }
    }
}

fn eval_leaf(
    state: &mut EvalState<'_>,
    predicate: &Predicate,
    path: &str,
    results: &mut Vec<ConditionResult>,
    errors: &mut Vec<EvaluationErrorInfo>,
) -> NodeOutcome {
    if state.memory_rejected {
        return NodeOutcome::NotEvaluated;
    }
    if let Some(stop_reason) = state.stop {
        push_not_evaluated_condition(state, predicate, path, stop_reason, results);
        return NodeOutcome::NotEvaluated;
    }
    // First materialization of this feature key per artifact costs 1 unit +
    // payload/provenance inspection units; subsequent lookups are free.
    if !state.materialize_feature(predicate.feature()) {
        let stop_reason = state.stop.unwrap_or(StopReason::WorkBudget);
        push_not_evaluated_condition(state, predicate, path, stop_reason, results);
        return NodeOutcome::NotEvaluated;
    }
    if let Some(stop_reason) = state.stop {
        push_not_evaluated_condition(state, predicate, path, stop_reason, results);
        return NodeOutcome::NotEvaluated;
    }
    // 1 base unit per leaf + work proportional to expected operand and actual
    // present-value payload inspection (sets, long strings).
    let leaf_work = 1u64
        .saturating_add(expected_operand_work_units(predicate.expected()))
        .saturating_add(resolved_value_work_units(state.context, predicate.feature()));
    if !state.record_work(leaf_work) {
        let stop_reason = state.stop.unwrap_or(StopReason::WorkBudget);
        push_not_evaluated_condition(state, predicate, path, stop_reason, results);
        return NodeOutcome::NotEvaluated;
    }

    let evaluated = evaluate_predicate(state.context, predicate);
    if let Some(error) = evaluated.error.clone() {
        errors.push(error);
    }
    let bytes = estimate_condition_result_from_parts(
        path,
        predicate.feature(),
        predicate.operator(),
        predicate.expected(),
        Some(&evaluated.availability),
        evaluated.provenance.as_ref(),
    );
    if !state.charge_memory("condition_result", bytes) {
        return NodeOutcome::NotEvaluated;
    }
    let result = ConditionResult::new(
        path,
        predicate.feature().clone(),
        predicate.operator(),
        predicate.expected().clone(),
        Some(evaluated.availability),
        evaluated.result,
        evaluated.availability_reason,
        None,
        evaluated.provenance,
    );
    results.push(result);
    state.check_interval_deadline();
    match evaluated.result {
        ConditionResultValue::True => NodeOutcome::Truth(TruthValue::True),
        ConditionResultValue::False => NodeOutcome::Truth(TruthValue::False),
        ConditionResultValue::Unknown => NodeOutcome::Truth(TruthValue::Unknown),
        ConditionResultValue::NotEvaluated => NodeOutcome::NotEvaluated,
        ConditionResultValue::EvaluationFailed => NodeOutcome::EvaluationFailed,
    }
}

fn push_not_evaluated_condition(
    state: &mut EvalState<'_>,
    predicate: &Predicate,
    path: &str,
    stop_reason: StopReason,
    results: &mut Vec<ConditionResult>,
) {
    let bytes = estimate_condition_result_from_parts(
        path,
        predicate.feature(),
        predicate.operator(),
        predicate.expected(),
        None,
        None,
    );
    if state.charge_memory("condition_result", bytes) {
        let result = ConditionResult::new(
            path,
            predicate.feature().clone(),
            predicate.operator(),
            predicate.expected().clone(),
            None,
            ConditionResultValue::NotEvaluated,
            None,
            Some(stop_reason),
            None,
        );
        results.push(result);
    }
}

struct PredicateEvaluation {
    result: ConditionResultValue,
    availability: FeatureAvailability,
    availability_reason: Option<AvailabilityReason>,
    error: Option<EvaluationErrorInfo>,
    provenance: Option<FeatureProvenance>,
}

fn evaluate_predicate(context: &FeatureContext, predicate: &Predicate) -> PredicateEvaluation {
    let (availability, provenance) = resolve_effective_observation(context, predicate.feature());
    let reason = availability.reason();

    match predicate.operator() {
        PredicateOperator::FeaturePresent => {
            let result = match availability {
                FeatureAvailability::Present(_) => ConditionResultValue::True,
                FeatureAvailability::AbsentConfirmed => ConditionResultValue::False,
                FeatureAvailability::Unknown(_) => ConditionResultValue::Unknown,
            };
            PredicateEvaluation {
                result,
                availability,
                availability_reason: reason,
                error: None,
                provenance,
            }
        }
        PredicateOperator::FeatureAbsent => {
            let result = match availability {
                FeatureAvailability::AbsentConfirmed => ConditionResultValue::True,
                FeatureAvailability::Present(_) => ConditionResultValue::False,
                FeatureAvailability::Unknown(_) => ConditionResultValue::Unknown,
            };
            PredicateEvaluation {
                result,
                availability,
                availability_reason: reason,
                error: None,
                provenance,
            }
        }
        operator => {
            let FeatureAvailability::Present(actual) = availability.clone() else {
                return PredicateEvaluation {
                    result: ConditionResultValue::Unknown,
                    availability,
                    availability_reason: reason,
                    error: None,
                    provenance,
                };
            };
            let expected = predicate.expected();
            let evaluated = evaluate_present_value(operator, &actual, expected);
            match evaluated {
                Ok(result) => PredicateEvaluation {
                    result: if result {
                        ConditionResultValue::True
                    } else {
                        ConditionResultValue::False
                    },
                    availability,
                    availability_reason: None,
                    error: None,
                    provenance,
                },
                Err(error) => PredicateEvaluation {
                    result: ConditionResultValue::EvaluationFailed,
                    availability,
                    availability_reason: None,
                    error: Some(error),
                    provenance,
                },
            }
        }
    }
}

fn evaluate_present_value(
    operator: PredicateOperator,
    actual: &FeatureValue,
    expected: &ExpectedValue,
) -> Result<bool, EvaluationErrorInfo> {
    let error = |code: &str, message: String| EvaluationErrorInfo::new(code, message);
    match operator {
        PredicateOperator::FeaturePresent | PredicateOperator::FeatureAbsent => {
            Err(error(
                "INVALID_PREDICATE_EXECUTION",
                "presence predicate reached value comparison".to_string(),
            ))
        }
        PredicateOperator::Eq => {
            let ExpectedValue::Scalar(expected_value) = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "Eq requires Scalar operand".to_string(),
                ));
            };
            if actual.value_type() != expected_value.value_type() {
                return Err(error(
                    "FEATURE_VALUE_TYPE_MISMATCH",
                    "Eq operand type does not match feature value type".to_string(),
                ));
            }
            Ok(actual == expected_value)
        }
        PredicateOperator::Lt
        | PredicateOperator::Le
        | PredicateOperator::Gt
        | PredicateOperator::Ge => {
            let ExpectedValue::Scalar(expected_value) = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "numeric comparison requires Scalar operand".to_string(),
                ));
            };
            let ordering = compare_numeric(actual, expected_value)?;
            Ok(match operator {
                PredicateOperator::Lt => ordering.is_lt(),
                PredicateOperator::Le => ordering.is_le(),
                PredicateOperator::Gt => ordering.is_gt(),
                PredicateOperator::Ge => ordering.is_ge(),
                _ => false,
            })
        }
        PredicateOperator::BetweenInclusive => {
            let ExpectedValue::Range { min, max } = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "BetweenInclusive requires Range operand".to_string(),
                ));
            };
            if compare_numeric(min, max)?.is_gt() {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "BetweenInclusive range requires min <= max".to_string(),
                ));
            }
            let lower = compare_numeric(actual, min)?;
            let upper = compare_numeric(actual, max)?;
            Ok(lower.is_ge() && upper.is_le())
        }
        PredicateOperator::InSet => {
            let ExpectedValue::Values(values) = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "InSet requires Values operand".to_string(),
                ));
            };
            if values.is_empty() {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "InSet value list is empty".to_string(),
                ));
            }
            if actual.value_type() != values[0].value_type() {
                return Err(error(
                    "FEATURE_VALUE_TYPE_MISMATCH",
                    "InSet operand type does not match feature value type".to_string(),
                ));
            }
            Ok(values.iter().any(|candidate| candidate == actual))
        }
        PredicateOperator::SetContains => {
            let FeatureValue::StringSet(set) = actual else {
                return Err(error(
                    "FEATURE_VALUE_TYPE_MISMATCH",
                    "SetContains requires a StringSet feature value".to_string(),
                ));
            };
            let ExpectedValue::Scalar(FeatureValue::String(expected_value)) = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "SetContains requires a string scalar operand".to_string(),
                ));
            };
            Ok(set.contains(expected_value))
        }
        PredicateOperator::SetContainsAny => {
            let FeatureValue::StringSet(set) = actual else {
                return Err(error(
                    "FEATURE_VALUE_TYPE_MISMATCH",
                    "SetContainsAny requires a StringSet feature value".to_string(),
                ));
            };
            let ExpectedValue::Strings(values) = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "SetContainsAny requires Strings operand".to_string(),
                ));
            };
            if values.is_empty() {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "SetContainsAny requires at least one string".to_string(),
                ));
            }
            Ok(values.iter().any(|value| set.contains(value)))
        }
        PredicateOperator::CountAtLeast
        | PredicateOperator::CountAtMost
        | PredicateOperator::CountEquals => {
            let FeatureValue::StringSet(set) = actual else {
                return Err(error(
                    "FEATURE_VALUE_TYPE_MISMATCH",
                    "count predicate requires a StringSet feature value".to_string(),
                ));
            };
            let ExpectedValue::Count(expected_count) = expected else {
                return Err(error(
                    "INVALID_PREDICATE_OPERAND",
                    "count predicate requires Count operand".to_string(),
                ));
            };
            let actual_count = set.len() as u64;
            Ok(match operator {
                PredicateOperator::CountAtLeast => actual_count >= *expected_count,
                PredicateOperator::CountAtMost => actual_count <= *expected_count,
                PredicateOperator::CountEquals => actual_count == *expected_count,
                _ => false,
            })
        }
    }
}

fn compare_numeric(
    actual: &FeatureValue,
    expected: &FeatureValue,
) -> Result<std::cmp::Ordering, EvaluationErrorInfo> {
    match (actual, expected) {
        (FeatureValue::UInt(left), FeatureValue::UInt(right)) => Ok(left.cmp(right)),
        (FeatureValue::Int(left), FeatureValue::Int(right)) => Ok(left.cmp(right)),
        _ => Err(EvaluationErrorInfo::new(
            "FEATURE_VALUE_TYPE_MISMATCH",
            "numeric predicate value type does not match feature value type".to_string(),
        )),
    }
}

fn feature_value_memory_estimate(value: &FeatureValue) -> u64 {
    match value {
        FeatureValue::Bool(_) | FeatureValue::UInt(_) | FeatureValue::Int(_) => 16,
        FeatureValue::Enum(text) | FeatureValue::String(text) => {
            16u64.saturating_add(text.len() as u64)
        }
        FeatureValue::StringSet(set) => 16u64.saturating_add(
            set.iter()
                .map(|item| 16u64.saturating_add(item.len() as u64))
                .fold(0u64, u64::saturating_add),
        ),
    }
}

fn estimate_condition_result_from_parts(
    path: &str,
    feature: &FeatureKey,
    operator: PredicateOperator,
    expected: &ExpectedValue,
    availability: Option<&FeatureAvailability>,
    provenance: Option<&FeatureProvenance>,
) -> u64 {
    let mut bytes = 160u64;
    bytes = bytes.saturating_add(path.len() as u64);
    bytes = bytes.saturating_add(feature.as_str().len() as u64);
    bytes = bytes.saturating_add(operator.as_str().len() as u64);
    bytes = bytes.saturating_add(estimate_expected_bytes(expected));
    if let Some(availability) = availability {
        bytes = bytes.saturating_add(estimate_availability_bytes(availability));
    }
    if let Some(provenance) = provenance {
        bytes = bytes.saturating_add(estimate_provenance_bytes(provenance));
    }
    bytes
}

fn estimate_condition_result_bytes(result: &ConditionResult) -> u64 {
    estimate_condition_result_from_parts(
        result.path(),
        result.feature(),
        result.operator(),
        result.expected(),
        result.availability(),
        result.provenance(),
    )
}

fn estimate_rule_result_bytes(
    rule: &RuleSpec,
    rule_set_version: &str,
    artifact_sha256: &str,
    status_reason: Option<&str>,
    evaluation_error: Option<&EvaluationErrorInfo>,
) -> u64 {
    let mut bytes = 160u64;
    bytes = bytes.saturating_add(rule.rule_id().as_str().len() as u64);
    bytes = bytes.saturating_add(rule_set_version.len() as u64);
    bytes = bytes.saturating_add(artifact_sha256.len() as u64);
    if let Some(reason) = status_reason {
        bytes = bytes.saturating_add(reason.len() as u64);
    }
    if let Some(error) = evaluation_error {
        bytes = bytes
            .saturating_add(error.code().len() as u64)
            .saturating_add(error.message().len() as u64);
    }
    bytes
}

fn estimate_expected_bytes(expected: &ExpectedValue) -> u64 {
    let base = 24u64;
    let value_bytes = |value: &FeatureValue| -> u64 {
        match value {
            FeatureValue::Bool(_) | FeatureValue::UInt(_) | FeatureValue::Int(_) => 16,
            FeatureValue::Enum(text) | FeatureValue::String(text) => 16 + text.len() as u64,
            FeatureValue::StringSet(set) => {
                16 + set
                    .iter()
                    .map(|item| 16u64.saturating_add(item.len() as u64))
                    .fold(0u64, u64::saturating_add)
            }
        }
    };
    base.saturating_add(match expected {
        ExpectedValue::None => 0,
        ExpectedValue::Scalar(value) => value_bytes(value),
        ExpectedValue::Range { min, max } => value_bytes(min).saturating_add(value_bytes(max)),
        ExpectedValue::Values(values) => values
            .iter()
            .map(value_bytes)
            .fold(0u64, u64::saturating_add),
        ExpectedValue::Strings(values) => values
            .iter()
            .map(|item| 16u64.saturating_add(item.len() as u64))
            .fold(0u64, u64::saturating_add),
        ExpectedValue::Count(_) => 16,
    })
}

fn estimate_availability_bytes(availability: &FeatureAvailability) -> u64 {
    match availability {
        FeatureAvailability::Present(FeatureValue::StringSet(set)) => 32u64.saturating_add(
            set.iter()
                .map(|item| 16u64.saturating_add(item.len() as u64))
                .fold(0u64, u64::saturating_add),
        ),
        FeatureAvailability::Present(FeatureValue::Enum(text))
        | FeatureAvailability::Present(FeatureValue::String(text)) => {
            32u64.saturating_add(text.len() as u64)
        }
        FeatureAvailability::Present(_) => 40,
        FeatureAvailability::AbsentConfirmed => 24,
        FeatureAvailability::Unknown(_) => 32,
    }
}

fn estimate_provenance_bytes(provenance: &FeatureProvenance) -> u64 {
    let mut bytes = 96u64;
    bytes = bytes.saturating_add(provenance.artifact_sha256().len() as u64);
    bytes = bytes.saturating_add(provenance.source_component().len() as u64);
    bytes = bytes.saturating_add(provenance.tool_version().len() as u64);
    bytes = bytes.saturating_add(provenance.feature_model_version().len() as u64);
    if let Some(parser) = provenance.parser() {
        bytes = bytes.saturating_add(parser.len() as u64);
    }
    if let Some(parser_version) = provenance.parser_version() {
        bytes = bytes.saturating_add(parser_version.len() as u64);
    }
    if let Some(transformation) = provenance.transformation() {
        bytes = bytes.saturating_add(transformation.len() as u64);
    }
    bytes
}

fn estimate_finding_bytes_from_parts(
    rule: &RuleSpec,
    result: &RuleEvaluationResult,
    feature_model_version: &str,
) -> u64 {
    let mut bytes = 256u64;
    // `df-` plus 64 lowercase hex characters.
    bytes = bytes.saturating_add(67);
    bytes = bytes.saturating_add(rule.name().len() as u64);
    bytes = bytes.saturating_add(result.artifact_sha256().len() as u64);
    bytes = bytes.saturating_add(DETECTION_ENGINE_VERSION.len() as u64);
    bytes = bytes.saturating_add(result.rule_set_version().len() as u64);
    bytes = bytes.saturating_add(feature_model_version.len() as u64);
    bytes = bytes.saturating_add(DETECTION_RESULT_SCHEMA_VERSION.len() as u64);
    if let Some(reason) = result.status_reason() {
        bytes = bytes.saturating_add(reason.len() as u64);
    }
    for condition in result.condition_results() {
        bytes = bytes.saturating_add(estimate_condition_result_bytes(condition));
    }
    // Conservative upper bound: each condition availability reason may be
    // retained in the finding's sorted unique list.
    let availability_reason_count = result
        .condition_results()
        .iter()
        .filter_map(|condition| condition.availability_reason())
        .count() as u64;
    bytes = bytes.saturating_add(availability_reason_count.saturating_mul(8));
    bytes
}

/// Conservative deterministic estimate of canonical-encoder scratch/heap
/// bytes needed before building a finding from a rule/result. Used for
/// charge-before-work memory accounting of canonicalization scratch.
fn estimate_finding_scratch_bytes(
    rule: &RuleSpec,
    result: &RuleEvaluationResult,
    feature_model_version: &str,
) -> u64 {
    let mut bytes = 512u64;
    bytes = bytes.saturating_add(160); // finding_id hex + df-
    bytes = bytes.saturating_add(rule.rule_id().as_str().len() as u64);
    bytes = bytes.saturating_add(rule.name().len() as u64);
    bytes = bytes.saturating_add(rule.description().len() as u64);
    bytes = bytes.saturating_add(result.artifact_sha256().len() as u64);
    bytes = bytes.saturating_add(result.rule_set_version().len() as u64);
    bytes = bytes.saturating_add(feature_model_version.len() as u64);
    bytes = bytes.saturating_add(DETECTION_ENGINE_VERSION.len() as u64);
    bytes = bytes.saturating_add(DETECTION_RESULT_SCHEMA_VERSION.len() as u64);
    if let Some(reason) = result.status_reason() {
        bytes = bytes.saturating_add(reason.len() as u64);
    }
    for condition in result.condition_results() {
        bytes = bytes.saturating_add(estimate_condition_result_bytes(condition));
    }
    let availability_reason_count = result
        .condition_results()
        .iter()
        .filter_map(|condition| condition.availability_reason())
        .count() as u64;
    bytes = bytes.saturating_add(availability_reason_count.saturating_mul(8));
    bytes
}
