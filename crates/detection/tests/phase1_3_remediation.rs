//! Phase 1.3 independent-review remediation regression tests.
//!
//! Each test pins one repaired defect from
//! `artifacts/v0.4.0-stage2-phase1.3-independent-review/` so the adversarial
//! cases cannot silently regress. Negative cases use only the public API and
//! `serde_json`; positive cases confirm valid evaluator-produced DTOs still
//! round-trip and the official registry stays pending/zero-active.

mod common;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    ConditionResult, DETECTION_ENGINE_VERSION, DETECTION_FEATURE_MODEL_VERSION,
    DETECTION_RESULT_SCHEMA_VERSION, DETECTION_RULE_SET_VERSION, DetectionFinding, DetectionLimits,
    EvaluationOutcome, FeatureCatalog, FindingStatus, MonotonicDeadline, NeverDeadline,
    NotEvaluatedReason, RuleEvaluationResult, RuleRegistry, RuleSpec, evaluate,
};
use serde_json::{Value, json};

const SHA: &str = ARTIFACT_SHA;

fn custom_format_rule() -> RuleSpec {
    active_rule(
        "LT-INTEGRITY-9902",
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    )
}

fn custom_registry(limits: &DetectionLimits) -> RuleRegistry {
    RuleRegistry::custom(vec![custom_format_rule()], &FeatureCatalog::mvp(), limits)
        .expect("valid custom registry")
}

fn custom_completed_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let registry = custom_registry(&limits);
    let outcome = evaluate(&registry, &context("PE"), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "COMPLETED");
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
    outcome
}

fn two_rule_completed_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(
        vec![
            active_rule(
                "LT-INTEGRITY-9902",
                vec![BinaryFormat::Pe],
                vec!["artifact.format"],
                eq_enum("artifact.format", "PE"),
            ),
            active_rule(
                "LT-INTEGRITY-9901",
                vec![BinaryFormat::Pe],
                vec!["artifact.format"],
                eq_enum("artifact.format", "PE"),
            ),
        ],
        &FeatureCatalog::mvp(),
        &limits,
    )
    .expect("valid two-rule custom registry");
    let outcome = evaluate(&registry, &context("PE"), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "COMPLETED");
    assert_eq!(outcome.results().len(), 2);
    assert_eq!(outcome.results()[0].rule_id().as_str(), "LT-INTEGRITY-9901");
    assert_eq!(outcome.results()[1].rule_id().as_str(), "LT-INTEGRITY-9902");
    outcome
}

fn custom_partial_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default().with_work_budget_units(2);
    let registry = custom_registry(&limits);
    let outcome = evaluate(&registry, &context("PE"), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "PARTIAL");
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Partial);
    outcome
}

fn official_failed_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::approved(&limits).expect("approved registry");
    let outcome = evaluate(&registry, &context("PE"), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "FAILED");
    assert_eq!(outcome.not_evaluated().len(), 5);
    outcome
}

/// P13-01: a COMPLETED outcome cannot contain PARTIAL/stopped nested work.
#[test]
fn p13_01_completed_outcome_rejects_partial_nested_result() {
    let partial = custom_partial_outcome();
    let mut value = serde_json::to_value(&partial).expect("serialize partial outcome");
    value["status"] = json!("COMPLETED");
    value["stop_reason"] = Value::Null;
    let error = serde_json::from_value::<EvaluationOutcome>(value)
        .expect_err("COMPLETED with nested PARTIAL result must be rejected");
    assert!(
        error.to_string().contains("PARTIAL/stopped nested"),
        "unexpected error: {error}"
    );

    // Control: keeping the PARTIAL stop reason still deserializes.
    let mut control = serde_json::to_value(&partial).expect("serialize partial outcome");
    control["status"] = json!("PARTIAL");
    assert!(serde_json::from_value::<EvaluationOutcome>(control).is_ok());
}

/// P13-02: standalone OFFICIAL_BUILT_IN result/finding DTOs are impossible
/// while the frozen official ruleset has zero active rules.
#[test]
fn p13_02_official_result_and_finding_dtos_are_rejected() {
    let official_result = json!({
        "rule_id": "LT-INTEGRITY-0001",
        "rule_version": 1,
        "rule_set_version": DETECTION_RULE_SET_VERSION,
        "rule_set_provenance": "OFFICIAL_BUILT_IN",
        "artifact_sha256": SHA,
        "artifact_format": "PE",
        "status": "MATCH",
        "status_reason": null,
        "analysis_completeness": "COMPLETE",
        "condition_results": [],
        "matched_condition_count": 0,
        "unmatched_condition_count": 0,
        "unknown_condition_count": 0,
        "not_evaluated_condition_count": 0,
        "stop_reason": null,
        "evaluation_error": null
    });
    let error = serde_json::from_value::<RuleEvaluationResult>(official_result.clone())
        .expect_err("official result must be rejected");
    assert!(
        error.to_string().contains("OFFICIAL_BUILT_IN"),
        "unexpected error: {error}"
    );

    // A non-existent official rule identity is also rejected.
    let mut nonexistent = official_result;
    nonexistent["rule_id"] = json!("LT-INTEGRITY-9999");
    nonexistent["rule_version"] = json!(42);
    let error = serde_json::from_value::<RuleEvaluationResult>(nonexistent)
        .expect_err("official result with arbitrary identity must be rejected");
    assert!(
        error.to_string().contains("OFFICIAL_BUILT_IN"),
        "unexpected error: {error}"
    );

    let official_finding = json!({
        "finding_id": format!("df-{}", "0".repeat(64)),
        "result_schema_version": DETECTION_RESULT_SCHEMA_VERSION,
        "engine_version": DETECTION_ENGINE_VERSION,
        "rule_set_version": DETECTION_RULE_SET_VERSION,
        "rule_set_provenance": "OFFICIAL_BUILT_IN",
        "feature_model_version": DETECTION_FEATURE_MODEL_VERSION,
        "artifact_sha256": SHA,
        "artifact_format": "PE",
        "rule_id": "LT-INTEGRITY-0001",
        "rule_version": 1,
        "rule_name": "PE/ELF Section Raw-Range Out-of-Bounds Diagnostic",
        "category": "FORMAT_INTEGRITY",
        "finding_class": "STRUCTURAL_OBSERVATION",
        "severity": "INFO",
        "status": "MATCH",
        "status_reason": null,
        "evidence_strength": "CONFIRMED",
        "analysis_completeness": "COMPLETE",
        "condition_results": [],
        "matched_condition_count": 0,
        "unmatched_condition_count": 0,
        "unknown_condition_count": 0,
        "not_evaluated_condition_count": 0,
        "availability_reasons": [],
        "stop_reason": null,
        "evaluation_error": null
    });
    let error = serde_json::from_value::<DetectionFinding>(official_finding)
        .expect_err("official finding must be rejected");
    assert!(
        error.to_string().contains("OFFICIAL_BUILT_IN"),
        "unexpected error: {error}"
    );
}

/// P13-03: contradictory result/finding/condition states are rejected, and a
/// definite truth value requires an observed availability.
#[test]
fn p13_03_contradictory_result_and_finding_states_are_rejected() {
    let completed = custom_completed_outcome();

    // Terminal result status cannot carry a stop reason.
    let mut result_value = serde_json::to_value(&completed.results()[0]).expect("result");
    result_value["stop_reason"] = json!("WORK_BUDGET");
    let error = serde_json::from_value::<RuleEvaluationResult>(result_value)
        .expect_err("MATCH with stop_reason must be rejected");
    assert!(
        error.to_string().contains("stop_reason"),
        "unexpected error: {error}"
    );

    // PARTIAL status requires PARTIAL completeness.
    let partial = custom_partial_outcome();
    let mut partial_result = serde_json::to_value(&partial.results()[0]).expect("result");
    partial_result["analysis_completeness"] = json!("COMPLETE");
    let error = serde_json::from_value::<RuleEvaluationResult>(partial_result)
        .expect_err("PARTIAL with COMPLETE must be rejected");
    assert!(
        error.to_string().contains("analysis_completeness"),
        "unexpected error: {error}"
    );

    // A definite condition result requires an availability; only a
    // not-evaluated condition has none.
    let mut condition_value = serde_json::to_value(&completed.results()[0]).expect("result");
    condition_value["condition_results"][0]["availability"] = Value::Null;
    let error = serde_json::from_value::<RuleEvaluationResult>(condition_value)
        .expect_err("TRUE condition with null availability must be rejected");
    assert!(
        error.to_string().contains("availability"),
        "unexpected error: {error}"
    );

    // Finding evaluation_error must match EVALUATION_FAILED status.
    let mut finding_value = serde_json::to_value(&completed.findings()[0]).expect("finding");
    finding_value["evaluation_error"] = json!({"code": "X", "message": "y"});
    let error = serde_json::from_value::<DetectionFinding>(finding_value)
        .expect_err("finding evaluation_error mismatch must be rejected");
    assert!(
        error.to_string().contains("evaluation_error"),
        "unexpected error: {error}"
    );
}

/// P13-04: outcome result/finding artifact_format must agree.
#[test]
fn p13_04_outcome_result_finding_artifact_format_must_agree() {
    let completed = custom_completed_outcome();
    let mut value = serde_json::to_value(&completed).expect("outcome");
    value["results"][0]["artifact_format"] = json!("ELF");
    let error = serde_json::from_value::<EvaluationOutcome>(value)
        .expect_err("artifact_format mismatch must be rejected");
    assert!(
        error.to_string().contains("disagree"),
        "unexpected error: {error}"
    );
}

/// P13-05: rule identity uniqueness and not_evaluated disclosure integrity.
#[test]
fn p13_05_duplicate_and_forged_rule_identities_are_rejected() {
    // Duplicate evaluated rule identity.
    let completed = custom_completed_outcome();
    let mut duplicate = serde_json::to_value(&completed).expect("outcome");
    let result_clone = duplicate["results"][0].clone();
    let finding_clone = duplicate["findings"][0].clone();
    duplicate["results"]
        .as_array_mut()
        .expect("results")
        .push(result_clone);
    duplicate["findings"]
        .as_array_mut()
        .expect("findings")
        .push(finding_clone);
    duplicate["rules_active"] = json!(2);
    duplicate["rules_evaluated"] = json!(2);
    duplicate["rules_total"] = json!(2);
    let error = serde_json::from_value::<EvaluationOutcome>(duplicate)
        .expect_err("duplicate evaluated rule identity must be rejected");
    assert!(
        error
            .to_string()
            .contains("duplicate evaluated rule identity"),
        "unexpected error: {error}"
    );

    let official = official_failed_outcome();

    // Forged official not_evaluated identity.
    let mut forged = serde_json::to_value(&official).expect("outcome");
    forged["not_evaluated"][0]["rule_id"] = json!("LT-CONTENT-9999");
    forged["not_evaluated"][0]["rule_version"] = json!(42);
    let error = serde_json::from_value::<EvaluationOutcome>(forged)
        .expect_err("forged official not_evaluated must be rejected");
    assert!(
        error.to_string().contains("not a built-in rule"),
        "unexpected error: {error}"
    );

    // FAILED/NO_VALID_RULES outcome requires RULE_NOT_ACTIVE reasons.
    let mut wrong_reason = serde_json::to_value(&official).expect("outcome");
    wrong_reason["not_evaluated"][0]["reason"] = json!("WORK_BUDGET");
    let error = serde_json::from_value::<EvaluationOutcome>(wrong_reason)
        .expect_err("FAILED with WORK_BUDGET reason must be rejected");
    assert!(
        error.to_string().contains("RULE_NOT_ACTIVE"),
        "unexpected error: {error}"
    );

    // Duplicate not_evaluated records.
    let mut duplicate_records = serde_json::to_value(&official).expect("outcome");
    let first_record = duplicate_records["not_evaluated"][0].clone();
    duplicate_records["not_evaluated"][1] = first_record;
    let error = serde_json::from_value::<EvaluationOutcome>(duplicate_records)
        .expect_err("duplicate not_evaluated must be rejected");
    assert!(
        error
            .to_string()
            .contains("duplicate not_evaluated rule identity"),
        "unexpected error: {error}"
    );

    // Results must preserve canonical ascending rule identity order.
    let two_rule = two_rule_completed_outcome();
    let mut unsorted_results = serde_json::to_value(&two_rule).expect("outcome");
    unsorted_results["results"]
        .as_array_mut()
        .expect("results")
        .swap(0, 1);
    unsorted_results["findings"]
        .as_array_mut()
        .expect("findings")
        .swap(0, 1);
    let error = serde_json::from_value::<EvaluationOutcome>(unsorted_results)
        .expect_err("unsorted evaluated results must be rejected");
    assert!(
        error.to_string().contains("sorted rule identity order"),
        "unexpected error: {error}"
    );

    // not_evaluated records must preserve canonical ascending rule order.
    let mut unsorted_records = serde_json::to_value(&official).expect("outcome");
    unsorted_records["not_evaluated"]
        .as_array_mut()
        .expect("not_evaluated")
        .swap(0, 1);
    let error = serde_json::from_value::<EvaluationOutcome>(unsorted_records)
        .expect_err("unsorted not_evaluated records must be rejected");
    assert!(
        error.to_string().contains("sorted rule identity order"),
        "unexpected error: {error}"
    );

    // A COMPLETED outcome cannot disclose a resource stop reason.
    let mut resource_reason_on_completed = serde_json::to_value(&two_rule).expect("outcome");
    resource_reason_on_completed["not_evaluated"] = json!([{
        "rule_id": "LT-INTEGRITY-9903",
        "rule_version": 1,
        "reason": "DEADLINE"
    }]);
    resource_reason_on_completed["not_evaluated_total"] = json!(1);
    resource_reason_on_completed["rules_total"] = json!(3);
    let error = serde_json::from_value::<EvaluationOutcome>(resource_reason_on_completed)
        .expect_err("COMPLETED outcome with resource stop disclosure must be rejected");
    assert!(
        error
            .to_string()
            .contains("COMPLETED outcome requires RULE_NOT_ACTIVE"),
        "unexpected error: {error}"
    );
}

/// P13-06: MonotonicDeadline::from_limits applies the hard deadline ceiling.
#[test]
fn p13_06_monotonic_deadline_from_limits_is_clamped() {
    let limits = DetectionLimits::provisional_default().with_deadline_ms(u64::MAX);
    let deadline = MonotonicDeadline::from_limits(&limits);
    assert_eq!(
        deadline.deadline_ms(),
        DetectionLimits::HARD_MAX_DEADLINE_MS
    );
    assert_eq!(deadline.deadline_ms(), 600_000);

    // A normal deadline below the ceiling is preserved.
    let normal = DetectionLimits::provisional_default().with_deadline_ms(1_000);
    assert_eq!(MonotonicDeadline::from_limits(&normal).deadline_ms(), 1_000);
}

/// Phase 1.3 re-review hardening (RT-01/RT-02): a `ConditionResult` must not
/// pair a not-evaluated marker with an outcome-level stop, and the
/// availability/result alignment must mirror the evaluator truth table.
#[test]
fn p13_rereview_condition_result_semantic_consistency() {
    let completed = custom_completed_outcome();
    let result_value = serde_json::to_value(&completed.results()[0]).expect("result");
    let base = result_value["condition_results"][0].clone();
    assert!(
        base["availability"].get("state").is_some(),
        "baseline condition should carry an availability"
    );

    let decode = |value: Value| serde_json::from_value::<ConditionResult>(value);

    // RT-01: a NOT_EVALUATED condition cannot carry an outcome-level stop.
    let mut not_eval_no_valid = base.clone();
    not_eval_no_valid["result"] = json!("NOT_EVALUATED");
    not_eval_no_valid["availability"] = Value::Null;
    not_eval_no_valid["stop_reason"] = json!("NO_VALID_RULES");
    let error = decode(not_eval_no_valid).expect_err("NOT_EVALUATED + NO_VALID_RULES");
    assert!(
        error.to_string().contains("outcome-level stop_reason"),
        "unexpected error: {error}"
    );

    let mut not_eval_eval_error = base.clone();
    not_eval_eval_error["result"] = json!("NOT_EVALUATED");
    not_eval_eval_error["availability"] = Value::Null;
    not_eval_eval_error["stop_reason"] = json!("EVALUATION_ERROR");
    let error = decode(not_eval_eval_error).expect_err("NOT_EVALUATED + EVALUATION_ERROR");
    assert!(
        error.to_string().contains("outcome-level stop_reason"),
        "unexpected error: {error}"
    );

    // RT-02: an UNKNOWN result cannot carry a PRESENT availability.
    let mut unknown_present = base.clone();
    unknown_present["result"] = json!("UNKNOWN");
    let error = decode(unknown_present).expect_err("UNKNOWN + PRESENT availability");
    assert!(
        error.to_string().contains("PRESENT availability"),
        "unexpected error: {error}"
    );

    // EVALUATION_FAILED requires a PRESENT availability.
    let mut failed_absent = base.clone();
    failed_absent["result"] = json!("EVALUATION_FAILED");
    failed_absent["availability"] = json!({"state": "ABSENT_CONFIRMED"});
    let error = decode(failed_absent).expect_err("EVALUATION_FAILED + ABSENT_CONFIRMED");
    assert!(
        error.to_string().contains("PRESENT availability"),
        "unexpected error: {error}"
    );

    // A definite TRUE/FALSE result cannot carry an UNKNOWN availability.
    let mut true_unknown = base.clone();
    true_unknown["result"] = json!("TRUE");
    true_unknown["availability"] = json!({"state": "UNKNOWN", "data": "HEADER_UNPARSED"});
    let error = decode(true_unknown).expect_err("TRUE + UNKNOWN availability");
    assert!(
        error.to_string().contains("UNKNOWN availability"),
        "unexpected error: {error}"
    );

    // Positive controls: valid evaluator combinations still deserialize.
    let mut ok_not_eval = base.clone();
    ok_not_eval["result"] = json!("NOT_EVALUATED");
    ok_not_eval["availability"] = Value::Null;
    ok_not_eval["stop_reason"] = json!("WORK_BUDGET");
    assert!(decode(ok_not_eval).is_ok(), "NOT_EVALUATED + WORK_BUDGET");

    let mut ok_unknown = base.clone();
    ok_unknown["result"] = json!("UNKNOWN");
    ok_unknown["availability"] = json!({"state": "UNKNOWN", "data": "HEADER_UNPARSED"});
    assert!(decode(ok_unknown).is_ok(), "UNKNOWN + Unknown availability");

    let mut ok_failed = base.clone();
    ok_failed["result"] = json!("EVALUATION_FAILED");
    assert!(decode(ok_failed).is_ok(), "EVALUATION_FAILED + PRESENT");

    let mut ok_false_absent = base.clone();
    ok_false_absent["result"] = json!("FALSE");
    ok_false_absent["availability"] = json!({"state": "ABSENT_CONFIRMED"});
    assert!(decode(ok_false_absent).is_ok(), "FALSE + ABSENT_CONFIRMED");

    // The original baseline condition (TRUE + PRESENT) still decodes.
    assert!(decode(base).is_ok(), "baseline TRUE + PRESENT");
}

/// Positive controls: valid evaluator-produced DTOs still round-trip and the
/// official registry remains pending/zero-active.
#[test]
fn valid_outcomes_findings_and_official_registry_are_intact() {
    let completed = custom_completed_outcome();
    let outcome_value = serde_json::to_value(&completed).expect("serialize outcome");
    let decoded: EvaluationOutcome =
        serde_json::from_value(outcome_value).expect("outcome roundtrip");
    assert_eq!(decoded, completed);

    let finding_value = serde_json::to_value(&completed.findings()[0]).expect("serialize finding");
    let decoded_finding: DetectionFinding =
        serde_json::from_value(finding_value).expect("finding roundtrip");
    assert_eq!(decoded_finding, completed.findings()[0]);

    let official = official_failed_outcome();
    let official_value = serde_json::to_value(&official).expect("serialize official outcome");
    let decoded_official: EvaluationOutcome =
        serde_json::from_value(official_value).expect("official outcome roundtrip");
    assert_eq!(decoded_official, official);

    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::approved(&limits).expect("approved registry");
    assert_eq!(registry.active_rule_count(), 0);
    assert_eq!(registry.len(), 5);
    let outcome = evaluate(&registry, &context("PE"), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "FAILED");
    assert_eq!(outcome.not_evaluated().len(), 5);
    assert!(
        outcome
            .not_evaluated()
            .iter()
            .all(|record| record.reason() == NotEvaluatedReason::RuleNotActive)
    );
}
