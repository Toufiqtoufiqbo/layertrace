//! Independent public-API adversarial probe for Phase 1.3.
//! No repository source is modified. Each case prints ACCEPTED or REJECTED
//! together with a short description of the expected/observed behavior.

use layertrace_binary_analysis::BinaryFormat;
use layertrace_core::sha256_hex;
use layertrace_detection::{
    evaluate, Condition, DetectionFinding, DetectionLimits, EvaluationOutcome, ExpectedValue,
    FeatureCatalog, FeatureContext, FeatureKey, FeatureValue, FindingClass, FindingStatus,
    MonotonicDeadline, NeverDeadline, PredicateOperator, RuleCategory, RuleCompatibility, RuleId,
    RuleProvenance, RuleRegistry, RuleSpec, RuleStatus, Severity, DETECTION_ENGINE_VERSION,
    DETECTION_FEATURE_MODEL_VERSION, DETECTION_FINDING_ID_DOMAIN, DETECTION_RESULT_SCHEMA_VERSION,
    DETECTION_RULE_SET_VERSION,
};
use serde_json::{json, Value};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn custom_format_rule() -> RuleSpec {
    RuleSpec::new(
        RuleId::new("LT-INTEGRITY-9902"),
        1,
        "Probe custom format rule",
        "Probe custom format rule used to obtain a real completed outcome.",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![FeatureKey::new("artifact.format")],
        Condition::predicate(layertrace_detection::Predicate::new(
            FeatureKey::new("artifact.format"),
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
        )),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        RuleProvenance::new("probe", "probe", "probe"),
        RuleCompatibility::current(),
    )
}

fn custom_context() -> FeatureContext {
    let mut context = FeatureContext::new(SHA).expect("context");
    context
        .insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .expect("insert format");
    context
}

fn custom_completed_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let registry =
        RuleRegistry::custom(vec![custom_format_rule()], &FeatureCatalog::mvp(), &limits)
            .expect("valid custom registry");
    let outcome = evaluate(&registry, &custom_context(), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "COMPLETED");
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
    outcome
}

fn custom_partial_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default().with_work_budget_units(2);
    let registry =
        RuleRegistry::custom(vec![custom_format_rule()], &FeatureCatalog::mvp(), &limits)
            .expect("valid custom registry");
    let outcome = evaluate(&registry, &custom_context(), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "PARTIAL");
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Partial);
    outcome
}

fn official_failed_outcome() -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::approved(&limits).expect("approved registry");
    let outcome = evaluate(&registry, &custom_context(), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "FAILED");
    assert_eq!(outcome.not_evaluated().len(), 5);
    outcome
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn field_str(out: &mut Vec<u8>, name: &str, value: &str) {
    encode_str(out, name);
    encode_str(out, value);
}

fn field_opt_str(out: &mut Vec<u8>, name: &str, value: Option<&str>) {
    encode_str(out, name);
    match value {
        Some(value) => {
            out.push(1);
            encode_str(out, value);
        }
        None => out.push(0),
    }
}

fn field_u32(out: &mut Vec<u8>, name: &str, value: u32) {
    encode_str(out, name);
    out.extend_from_slice(&value.to_be_bytes());
}

fn field_usize(out: &mut Vec<u8>, name: &str, value: usize) {
    encode_str(out, name);
    out.extend_from_slice(&(value as u64).to_be_bytes());
}

fn official_finding_json(computed_finding_id: &str) -> Value {
    json!({
        "finding_id": computed_finding_id,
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
    })
}

fn compute_official_finding_id() -> String {
    let mut out = Vec::new();
    encode_str(&mut out, DETECTION_FINDING_ID_DOMAIN);
    field_str(&mut out, "result_schema_version", DETECTION_RESULT_SCHEMA_VERSION);
    field_str(&mut out, "engine_version", DETECTION_ENGINE_VERSION);
    field_str(&mut out, "rule_set_version", DETECTION_RULE_SET_VERSION);
    field_str(&mut out, "rule_set_provenance", "OFFICIAL_BUILT_IN");
    field_str(&mut out, "feature_model_version", DETECTION_FEATURE_MODEL_VERSION);
    field_str(&mut out, "artifact_sha256", SHA);
    field_str(&mut out, "artifact_format", "PE");
    field_str(&mut out, "rule_id", "LT-INTEGRITY-0001");
    field_u32(&mut out, "rule_version", 1);
    field_str(
        &mut out,
        "rule_name",
        "PE/ELF Section Raw-Range Out-of-Bounds Diagnostic",
    );
    field_str(&mut out, "category", "FORMAT_INTEGRITY");
    field_str(&mut out, "finding_class", "STRUCTURAL_OBSERVATION");
    field_str(&mut out, "severity", "INFO");
    field_str(&mut out, "status", "MATCH");
    field_opt_str(&mut out, "status_reason", None);
    field_str(&mut out, "evidence_strength", "CONFIRMED");
    field_str(&mut out, "analysis_completeness", "COMPLETE");
    field_usize(&mut out, "condition_result_count", 0);
    field_u32(&mut out, "matched_condition_count", 0);
    field_u32(&mut out, "unmatched_condition_count", 0);
    field_u32(&mut out, "unknown_condition_count", 0);
    field_u32(&mut out, "not_evaluated_condition_count", 0);
    field_usize(&mut out, "availability_reason_count", 0);
    field_opt_str(&mut out, "stop_reason", None);
    field_str(&mut out, "evaluation_error", "NONE");
    format!("df-{}", sha256_hex(&out))
}

fn official_result_json() -> Value {
    json!({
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
    })
}

fn main() {
    // Case 1: mutate a genuine PARTIAL outcome's top-level status to COMPLETED
    // and remove stop_reason. Nested result/finding remain PARTIAL with
    // stop_reason=WORK_BUDGET and a valid finding_id (no hash recomputation).
    let partial = custom_partial_outcome();
    let partial_value = serde_json::to_value(&partial).expect("serialize partial outcome");
    let mut control = partial_value.clone();
    control["status"] = json!("COMPLETED");
    let control_result = serde_json::from_value::<EvaluationOutcome>(control);
    println!(
        "CASE 1 CONTROL (status=COMPLETED, stop_reason kept): {}",
        if control_result.is_ok() { "ACCEPTED" } else { "REJECTED" }
    );

    let mut tampered = partial_value.clone();
    tampered["status"] = json!("COMPLETED");
    tampered["stop_reason"] = Value::Null;
    match serde_json::from_value::<EvaluationOutcome>(tampered) {
        Ok(accepted) => println!(
            "CASE 1 (PARTIAL outcome -> COMPLETED, stop_reason=null): ACCEPTED status={} nested_status={} nested_stop={:?} unaccounted={}",
            accepted.status().as_str(),
            accepted.findings()[0].status().as_str(),
            accepted.findings()[0].stop_reason().map(|r| r.as_str()),
            accepted.work_units_unaccounted()
        ),
        Err(error) => println!("CASE 1: REJECTED ({error})"),
    }

    // Case 2: standalone official finding claiming MATCH with zero conditions
    // and a self-consistent recomputed finding_id.
    let finding_id = compute_official_finding_id();
    let official_finding = official_finding_json(&finding_id);
    match serde_json::from_value::<DetectionFinding>(official_finding) {
        Ok(finding) => println!(
            "CASE 2 (OFFICIAL_BUILT_IN finding MATCH zero conditions): ACCEPTED id={} status={} strength={:?}",
            finding.finding_id(),
            finding.status().as_str(),
            finding.evidence_strength()
        ),
        Err(error) => println!("CASE 2: REJECTED ({error})"),
    }

    // Case 3: standalone offical RuleEvaluationResult claiming MATCH, plus
    // arbitrary non-existent official rule identity, plus contradictory stop.
    let official_result = official_result_json();
    println!(
        "CASE 3a (OFFICIAL_BUILT_IN result MATCH): {}",
        if serde_json::from_value::<layertrace_detection::RuleEvaluationResult>(
            official_result.clone()
        )
        .is_ok()
        {
            "ACCEPTED"
        } else {
            "REJECTED"
        }
    );
    let mut contradictory = official_result.clone();
    contradictory["stop_reason"] = json!("WORK_BUDGET");
    println!(
        "CASE 3b (OFFICIAL_BUILT_IN result MATCH with stop_reason=WORK_BUDGET): {}",
        if serde_json::from_value::<layertrace_detection::RuleEvaluationResult>(contradictory)
            .is_ok()
        {
            "ACCEPTED"
        } else {
            "REJECTED"
        }
    );
    let mut nonexistent_identity = official_result.clone();
    nonexistent_identity["rule_id"] = json!("LT-INTEGRITY-9999");
    nonexistent_identity["rule_version"] = json!(42);
    match serde_json::from_value::<layertrace_detection::RuleEvaluationResult>(
        nonexistent_identity,
    ) {
        Ok(result) => println!(
            "CASE 3d (OFFICIAL_BUILT_IN result non-existent identity LT-INTEGRITY-9999 v42): ACCEPTED rule_id={} version={}",
            result.rule_id().as_str(),
            result.rule_version()
        ),
        Err(error) => println!("CASE 3d: REJECTED ({error})"),
    }

    // Case 3c: custom result with status=MATCH but stop_reason=WORK_BUDGET and
    // condition_results/result flags from the partial outcome.
    let mut custom_partial_result =
        serde_json::to_value(&partial.results()[0]).expect("result json");
    custom_partial_result["status"] = json!("MATCH");
    custom_partial_result["status_reason"] = Value::Null;
    custom_partial_result["stop_reason"] = json!("WORK_BUDGET");
    println!(
        "CASE 3c (CUSTOM result MATCH with stop_reason=WORK_BUDGET): {}",
        if serde_json::from_value::<layertrace_detection::RuleEvaluationResult>(
            custom_partial_result
        )
        .is_ok()
        {
            "ACCEPTED"
        } else {
            "REJECTED"
        }
    );

    // Case 4: result artifact_format disagrees with finding artifact_format.
    let completed = custom_completed_outcome();
    let completed_value = serde_json::to_value(&completed).expect("serialize completed");
    let mut format_mismatch = completed_value.clone();
    format_mismatch["results"][0]["artifact_format"] = json!("ELF");
    match serde_json::from_value::<EvaluationOutcome>(format_mismatch) {
        Ok(accepted) => println!(
            "CASE 4 (result artifact_format=ELF vs finding PE): ACCEPTED result_format={:?} finding_format={:?}",
            accepted.results()[0].artifact_format(),
            accepted.findings()[0].artifact_format()
        ),
        Err(error) => println!("CASE 4: REJECTED ({error})"),
    }

    // Case 5: duplicate (rule_id, rule_version) result/finding pairs accepted.
    let mut duplicate = completed_value.clone();
    let result_clone = duplicate["results"][0].clone();
    let finding_clone = duplicate["findings"][0].clone();
    duplicate["results"]
        .as_array_mut()
        .expect("results array")
        .push(result_clone);
    duplicate["findings"]
        .as_array_mut()
        .expect("findings array")
        .push(finding_clone);
    duplicate["rules_active"] = json!(2);
    duplicate["rules_evaluated"] = json!(2);
    duplicate["rules_total"] = json!(2);
    match serde_json::from_value::<EvaluationOutcome>(duplicate) {
        Ok(accepted) => println!(
            "CASE 5 (duplicate rule identity counted twice): ACCEPTED results={} findings={} rules_active={}",
            accepted.results().len(),
            accepted.findings().len(),
            accepted.rules_active()
        ),
        Err(error) => println!("CASE 5: REJECTED ({error})"),
    }

    // Case 6: official failed outcome with tampered not_evaluated records.
    let official = official_failed_outcome();
    let official_value = serde_json::to_value(&official).expect("serialize official outcome");

    let mut unofficial_record = official_value.clone();
    unofficial_record["not_evaluated"][0]["rule_id"] = json!("LT-CONTENT-9999");
    unofficial_record["not_evaluated"][0]["rule_version"] = json!(42);
    match serde_json::from_value::<EvaluationOutcome>(unofficial_record) {
        Ok(accepted) => println!(
            "CASE 6a (OFFICIAL_BUILT_IN not_evaluated forged identity): ACCEPTED record={} v{}",
            accepted.not_evaluated()[0].rule_id().as_str(),
            accepted.not_evaluated()[0].rule_version()
        ),
        Err(error) => println!("CASE 6a: REJECTED ({error})"),
    }

    let mut wrong_reason = official_value.clone();
    wrong_reason["not_evaluated"][0]["reason"] = json!("WORK_BUDGET");
    match serde_json::from_value::<EvaluationOutcome>(wrong_reason) {
        Ok(accepted) => println!(
            "CASE 6b (FAILED/NO_VALID_RULES outcome with not_evaluated reason WORK_BUDGET): ACCEPTED reason={}",
            accepted.not_evaluated()[0].reason().as_str()
        ),
        Err(error) => println!("CASE 6b: REJECTED ({error})"),
    }

    let mut duplicate_record = official_value.clone();
    let first_record = duplicate_record["not_evaluated"][0].clone();
    duplicate_record["not_evaluated"][1] = first_record;
    match serde_json::from_value::<EvaluationOutcome>(duplicate_record) {
        Ok(accepted) => println!(
            "CASE 6c (duplicate not_evaluated records): ACCEPTED first={} second={}",
            accepted.not_evaluated()[0].rule_id().as_str(),
            accepted.not_evaluated()[1].rule_id().as_str()
        ),
        Err(error) => println!("CASE 6c: REJECTED ({error})"),
    }

    // Case 7: custom result semantic contradictions accepted standalone.
    let mut partial_complete = serde_json::to_value(&completed.results()[0]).expect("result");
    partial_complete["status"] = json!("PARTIAL");
    partial_complete["analysis_completeness"] = json!("COMPLETE");
    partial_complete["stop_reason"] = Value::Null;
    partial_complete["status_reason"] = Value::Null;
    match serde_json::from_value::<layertrace_detection::RuleEvaluationResult>(partial_complete) {
        Ok(result) => println!(
            "CASE 7a (result PARTIAL + COMPLETE + stop_reason=null): ACCEPTED status={} completeness={:?} stop={:?}",
            result.status().as_str(),
            result.analysis_completeness(),
            result.stop_reason()
        ),
        Err(error) => println!("CASE 7a: REJECTED ({error})"),
    }

    let mut condition_contradiction = serde_json::to_value(&completed.results()[0]).expect("result");
    condition_contradiction["condition_results"][0]["availability"] = Value::Null;
    match serde_json::from_value::<layertrace_detection::RuleEvaluationResult>(
        condition_contradiction,
    ) {
        Ok(result) => println!(
            "CASE 7b (result MATCH with TRUE condition result but availability=null): ACCEPTED condition_result={} availability={:?}",
            result.condition_results()[0].result().as_str(),
            result.condition_results()[0].availability()
        ),
        Err(error) => println!("CASE 7b: REJECTED ({error})"),
    }

    // Case 8: MonotonicDeadline::from_limits does not clamp deadline_ms.
    let unclamped_limits = DetectionLimits::provisional_default().with_deadline_ms(u64::MAX);
    let deadline = MonotonicDeadline::from_limits(&unclamped_limits);
    println!(
        "CASE 8 (MonotonicDeadline::from_limits with deadline_ms=u64::MAX): observed_deadline_ms={} clamped_limits_deadline_ms={} hard_max={}",
        deadline.deadline_ms(),
        unclamped_limits.clamped().deadline_ms(),
        DetectionLimits::HARD_MAX_DEADLINE_MS
    );

    // Case 9: baseline official authorization state remains unchanged.
    let baseline_limits = DetectionLimits::provisional_default();
    let official_registry = RuleRegistry::approved(&baseline_limits).expect("approved registry");
    let statuses: Vec<&str> = official_registry
        .rules()
        .iter()
        .map(|rule| rule.status().as_str())
        .collect();
    println!(
        "CASE 9 (official registry baseline): active_rule_count={} rule_count={} provenance={:?} version={} statuses={:?} outcome_status={} outcome_stop={:?}",
        official_registry.active_rule_count(),
        official_registry.len(),
        official_registry.provenance(),
        official_registry.rule_set_version(),
        statuses,
        official.status().as_str(),
        official.stop_reason().map(|reason| reason.as_str())
    );
}
