use std::collections::BTreeSet;
use std::time::Instant;

use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    approved_rule_specs, evaluate, validate_rule_spec, AvailabilityReason, Condition,
    DeadlineCheck, DetectionError, DetectionLimits, EvaluationOutcome,
    ExpectedValue, FeatureAvailability, FeatureCatalog, FeatureContext, FeatureKey,
    FeatureObservation, FeatureProvenance, FeatureSourceLayer, FeatureValue,
    FindingClass, NeverDeadline, ObservationCompleteness,
    ObservationKind, ParserProvenanceStatus, Predicate, PredicateOperator, RuleCategory,
    RuleCompatibility, RuleId, RuleProvenance, RuleRegistry, RuleSpec, RuleStatus,
    RuleValidationIssue, Severity, DETECTION_FEATURE_MODEL_VERSION,
};
use serde_json::{json, Value};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn key(name: &str) -> FeatureKey {
    FeatureKey::new(name)
}

fn predicate(feature: &str, operator: PredicateOperator, expected: ExpectedValue) -> Condition {
    Condition::predicate(Predicate::new(key(feature), operator, expected))
}

fn eq_bool(feature: &str, value: bool) -> Condition {
    predicate(
        feature,
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Bool(value)),
    )
}

fn eq_enum(feature: &str, value: &str) -> Condition {
    predicate(
        feature,
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Enum(value.to_string())),
    )
}

fn context(format: &str) -> FeatureContext {
    let mut ctx = FeatureContext::new(SHA);
    ctx.insert_present("artifact.format", FeatureValue::Enum(format.to_string()))
        .expect("insert artifact.format");
    ctx
}

fn provenance() -> RuleProvenance {
    RuleProvenance::new("review probe", "review probe rationale", "review probe basis")
}

fn active_rule(
    id: &str,
    category: RuleCategory,
    formats: Vec<BinaryFormat>,
    required: Vec<&str>,
    condition: Condition,
) -> RuleSpec {
    RuleSpec::new(
        RuleId::new(id),
        1,
        format!("Probe rule {id}"),
        "Probe rule; not a production rule",
        category,
        formats,
        required.into_iter().map(key).collect(),
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        provenance(),
        RuleCompatibility::current(),
    )
}

fn simple_pe_active(id: &str, required: Vec<&str>, condition: Condition) -> RuleSpec {
    active_rule(
        id,
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        required,
        condition,
    )
}

fn catalog() -> FeatureCatalog {
    FeatureCatalog::mvp()
}

fn default_limits() -> DetectionLimits {
    DetectionLimits::provisional_default()
}

fn registry(rules: Vec<RuleSpec>) -> Result<RuleRegistry, DetectionError> {
    RuleRegistry::new(rules, &catalog(), &default_limits())
}

fn run_registry(
    registry: &RuleRegistry,
    ctx: &FeatureContext,
    limits: &DetectionLimits,
) -> EvaluationOutcome {
    let mut deadline = NeverDeadline;
    evaluate(registry, ctx, limits, &mut deadline)
}

fn run_rule(rule: RuleSpec, ctx: &FeatureContext) -> EvaluationOutcome {
    let reg = registry(vec![rule]).expect("probe rule must register");
    run_registry(&reg, ctx, &default_limits())
}

fn issue_codes(issues: &[RuleValidationIssue]) -> Vec<String> {
    issues
        .iter()
        .map(|issue| issue.code().as_str().to_string())
        .collect()
}

fn findings_summary(outcome: &EvaluationOutcome) -> Value {
    Value::Array(
        outcome
            .findings()
            .iter()
            .map(|finding| {
                json!({
                    "finding_id": finding.finding_id(),
                    "rule_id": finding.rule_id().as_str(),
                    "rule_version": finding.rule_version(),
                    "rule_set_version": finding.rule_set_version(),
                    "feature_model_version": finding.feature_model_version(),
                    "artifact_sha256": finding.artifact_sha256(),
                    "artifact_format": format!("{:?}", finding.artifact_format()),
                    "status": finding.status().as_str(),
                    "status_reason": finding.status_reason(),
                    "analysis_completeness": finding.analysis_completeness().as_str(),
                    "evidence_strength": finding.evidence_strength().as_str(),
                    "matched_condition_count": finding.matched_condition_count(),
                    "unmatched_condition_count": finding.unmatched_condition_count(),
                    "unknown_condition_count": finding.unknown_condition_count(),
                    "not_evaluated_condition_count": finding.not_evaluated_condition_count(),
                    "availability_reasons": finding.availability_reasons().iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    "stop_reason": finding.stop_reason().map(|r| r.as_str()),
                    "evaluation_error": finding.evaluation_error().map(|e| json!({"code": e.code(), "message": e.message()})),
                })
            })
            .collect(),
    )
}

fn outcome_summary(outcome: &EvaluationOutcome) -> Value {
    json!({
        "status": outcome.status().as_str(),
        "stop_reason": outcome.stop_reason().map(|r| r.as_str()),
        "rule_set_version": outcome.rule_set_version(),
        "engine_version": outcome.engine_version(),
        "feature_model_version": outcome.feature_model_version(),
        "artifact_sha256": outcome.artifact_sha256(),
        "results_len": outcome.results().len(),
        "findings_len": outcome.findings().len(),
        "not_evaluated_total": outcome.not_evaluated_total(),
        "not_evaluated_len": outcome.not_evaluated().len(),
        "not_evaluated_truncated": outcome.not_evaluated_truncated(),
        "not_evaluated": outcome.not_evaluated().iter().map(|r| json!({
            "rule_id": r.rule_id().as_str(),
            "rule_version": r.rule_version(),
            "reason": r.reason().as_str(),
        })).collect::<Vec<_>>(),
        "work_units_used": outcome.work_units_used(),
        "work_budget_units": outcome.work_budget_units(),
        "memory_peak_accounted_bytes": outcome.memory_peak_accounted_bytes(),
        "memory_budget_bytes": outcome.memory_budget_bytes(),
        "findings": findings_summary(outcome),
    })
}

fn condition_result_summary(outcome: &EvaluationOutcome) -> Value {
    Value::Array(
        outcome
            .findings()
            .first()
            .map(|finding| {
                finding
                    .condition_results()
                    .iter()
                    .map(|result| {
                        json!({
                            "path": result.path(),
                            "feature": result.feature().as_str(),
                            "operator": result.operator().as_str(),
                            "result": result.result().as_str(),
                            "availability": result.availability().map(|a| format!("{:?}", a)),
                            "availability_reason": result.availability_reason().map(|r| r.as_str()),
                            "actual_value_present": result.actual_value().is_some(),
                            "stop_reason": result.stop_reason().map(|r| r.as_str()),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
            .clone(),
    )
}

fn registry_activation_probe() -> Value {
    let rules = approved_rule_specs();
    let approved_summary: Vec<Value> = rules
        .iter()
        .map(|rule| {
            json!({
                "rule_id": rule.rule_id().as_str(),
                "rule_version": rule.rule_version(),
                "name": rule.name(),
                "category": rule.category().as_str(),
                "finding_class": rule.finding_class().as_str(),
                "severity": rule.severity().as_str(),
                "status": rule.status().as_str(),
                "supported_formats": rule.supported_formats().iter().map(|f| format!("{:?}", f)).collect::<Vec<_>>(),
                "required_features": rule.required_features().iter().map(|k| k.as_str()).collect::<Vec<_>>(),
                "validation_issues": issue_codes(&validate_rule_spec(rule, &catalog(), &default_limits())),
            })
        })
        .collect();

    let approved_registry = RuleRegistry::approved(&catalog(), &default_limits()).expect("approved registry");
    let mut all_match_ctx = context("PE");
    all_match_ctx
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(["PE_SECTION_OUT_OF_BOUNDS".to_string()].into_iter().collect()),
        )
        .unwrap();
    all_match_ctx
        .insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true))
        .unwrap();
    all_match_ctx
        .insert_present("pe.entry_point_in_parsed_sections", FeatureValue::Enum("OUTSIDE".into()))
        .unwrap();
    all_match_ctx
        .insert_present(
            "binary.sections.rwx_descriptors",
            FeatureValue::StringSet(["desc".to_string()].into_iter().collect()),
        )
        .unwrap();
    let approved_outcome = run_registry(&approved_registry, &all_match_ctx, &default_limits());

    // Public API activation path: clone approved pending spec and flip status.
    let pending = &rules[0];
    let activated = pending.clone().with_status(RuleStatus::Active);
    let activated_status = activated.status().as_str();
    let activated_registry = registry(vec![activated]).expect("activated rule registers");
    let activated_outcome = run_registry(&activated_registry, &all_match_ctx, &default_limits());

    // Empty registry and inactive-only registry behavior.
    let empty_registry = registry(vec![]).expect("empty registry accepted");
    let empty_outcome = run_registry(&empty_registry, &all_match_ctx, &default_limits());
    let inactive_only_registry = registry(vec![rules[1].clone(), rules[2].clone()]).expect("inactive registry");
    let inactive_only_outcome = run_registry(&inactive_only_registry, &all_match_ctx, &default_limits());

    // Arbitrary active rule with bogus category token and mismatched category.
    let bogus_id_rule = simple_pe_active(
        "LT-BOGUS-0001",
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let bogus_issues = validate_rule_spec(&bogus_id_rule, &catalog(), &default_limits());
    let bogus_outcome = run_rule(bogus_id_rule.clone(), &context("PE"));

    let mismatch_id_rule = active_rule(
        "LT-STRUCT-0002",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let mismatch_issues = validate_rule_spec(&mismatch_id_rule, &catalog(), &default_limits());

    // Historical versions and activation concurrency.
    let v1_disabled = simple_pe_active(
        "LT-REVIEW-0001",
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    )
    .with_status(RuleStatus::Disabled);
    let v2_active = simple_pe_active(
        "LT-REVIEW-0001",
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    )
    .with_rule_version(2);
    let historical = registry(vec![v2_active.clone(), v1_disabled.clone()]);
    let both_active = registry(vec![v1_disabled.clone().with_status(RuleStatus::Active), v2_active]);
    let duplicate_same_version = registry(vec![v1_disabled.clone(), v1_disabled.clone()]);

    // Invalid rule must not partially enter registry; valid rule still registers alone.
    let invalid_rule = RuleSpec::new(
        RuleId::new("BAD-ID"),
        0,
        "",
        "",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        Condition::all(vec![]),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        RuleProvenance::new("", "", ""),
        RuleCompatibility::new("wrong", "wrong"),
    );
    let mixed_registry = registry(vec![invalid_rule, v1_disabled.clone()]);
    let valid_after_invalid = registry(vec![v1_disabled]);

    let pending_json = serde_json::to_string(pending).unwrap();
    let pending_roundtrip: RuleSpec = serde_json::from_str(&pending_json).unwrap();
    let pending_roundtrip_issues = validate_rule_spec(&pending_roundtrip, &catalog(), &default_limits());

    json!({
        "approved_rules": approved_summary,
        "approved_registry": {
            "len": approved_registry.len(),
            "active_rule_count": approved_registry.active_rule_count(),
            "active_rule_ids": approved_registry.active_rules().map(|r| r.rule_id().as_str()).collect::<Vec<_>>(),
            "all_match_context_outcome": outcome_summary(&approved_outcome),
            "pending_spec_roundtrip_valid_issues": issue_codes(&pending_roundtrip_issues),
        },
        "public_activation_path": {
            "original_status": pending.status().as_str(),
            "activated_status": activated_status,
            "activation_allowed_via_public_with_status": true,
            "outcome": outcome_summary(&activated_outcome),
        },
        "empty_registry": {
            "constructed_ok": true,
            "outcome": outcome_summary(&empty_outcome),
        },
        "inactive_only_registry": {
            "outcome": outcome_summary(&inactive_only_outcome),
        },
        "bogus_rule_id_category": {
            "rule_id": bogus_id_rule.rule_id().as_str(),
            "validation_issues": issue_codes(&bogus_issues),
            "registered_and_evaluated": true,
            "outcome": outcome_summary(&bogus_outcome),
        },
        "mismatched_rule_id_category_enum": {
            "rule_id": mismatch_id_rule.rule_id().as_str(),
            "category": mismatch_id_rule.category().as_str(),
            "validation_issues": issue_codes(&mismatch_issues),
        },
        "historical_versions": {
            "disabled_v1_plus_active_v2_ok": historical.as_ref().map(|r| r.rules().iter().map(|x| (x.rule_id().as_str().to_string(), x.rule_version(), x.status().as_str())).collect::<Vec<_>>()).ok(),
            "two_active_versions_rejected": both_active.err().map(|e| e.to_string()),
            "duplicate_id_version_rejected": duplicate_same_version.err().map(|e| e.to_string()),
        },
        "invalid_rule_partial_entry": {
            "mixed_registry_result": mixed_registry.err().map(|e| e.to_string()),
            "valid_rule_alone_registry_len": valid_after_invalid.as_ref().map(|r| r.len()).ok(),
        },
    })
}

fn condition_ast_probe() -> Value {
    let operators = [
        PredicateOperator::FeaturePresent,
        PredicateOperator::FeatureAbsent,
        PredicateOperator::Eq,
        PredicateOperator::Lt,
        PredicateOperator::Le,
        PredicateOperator::Gt,
        PredicateOperator::Ge,
        PredicateOperator::BetweenInclusive,
        PredicateOperator::InSet,
        PredicateOperator::SetContains,
        PredicateOperator::SetContainsAny,
        PredicateOperator::CountAtLeast,
        PredicateOperator::CountAtMost,
        PredicateOperator::CountEquals,
    ];
    let operator_json: Vec<Value> = operators
        .iter()
        .map(|op| json!({"variant": format!("{:?}", op), "as_str": op.as_str()}))
        .collect();

    let empty_all = simple_pe_active(
        "LT-TEST-1001",
        vec!["artifact.format"],
        Condition::all(vec![]),
    );
    let empty_any = simple_pe_active(
        "LT-TEST-1002",
        vec!["artifact.format"],
        Condition::any(vec![]),
    );
    let duplicate_in_set = simple_pe_active(
        "LT-TEST-1003",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![FeatureValue::Bool(true), FeatureValue::Bool(true)]),
        ),
    );
    let empty_in_set = simple_pe_active(
        "LT-TEST-1004",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![]),
        ),
    );
    let empty_set_any = simple_pe_active(
        "LT-TEST-1005",
        vec!["artifact.format", "binary.parser_diagnostic_codes"],
        predicate(
            "binary.parser_diagnostic_codes",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec![]),
        ),
    );
    let duplicate_set_any = simple_pe_active(
        "LT-TEST-1006",
        vec!["artifact.format", "binary.parser_diagnostic_codes"],
        predicate(
            "binary.parser_diagnostic_codes",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["A".into(), "A".into()]),
        ),
    );
    let wrong_type = simple_pe_active(
        "LT-TEST-1007",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::Lt,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
    );
    let bad_range = simple_pe_active(
        "LT-TEST-1008",
        vec!["artifact.format", "pe.entry_point_rva"],
        predicate(
            "pe.entry_point_rva",
            PredicateOperator::BetweenInclusive,
            ExpectedValue::range(FeatureValue::UInt(10), FeatureValue::UInt(1)),
        ),
    );
    let mixed_numeric = simple_pe_active(
        "LT-TEST-1009",
        vec!["artifact.format", "pe.entry_point_rva"],
        predicate(
            "pe.entry_point_rva",
            PredicateOperator::Lt,
            ExpectedValue::scalar(FeatureValue::Int(-1)),
        ),
    );

    let validation_cases = json!({
        "empty_all": issue_codes(&validate_rule_spec(&empty_all, &catalog(), &default_limits())),
        "empty_any": issue_codes(&validate_rule_spec(&empty_any, &catalog(), &default_limits())),
        "duplicate_in_set": issue_codes(&validate_rule_spec(&duplicate_in_set, &catalog(), &default_limits())),
        "empty_in_set": issue_codes(&validate_rule_spec(&empty_in_set, &catalog(), &default_limits())),
        "empty_set_contains_any": issue_codes(&validate_rule_spec(&empty_set_any, &catalog(), &default_limits())),
        "duplicate_set_contains_any": issue_codes(&validate_rule_spec(&duplicate_set_any, &catalog(), &default_limits())),
        "bool_lt_uint": issue_codes(&validate_rule_spec(&wrong_type, &catalog(), &default_limits())),
        "between_min_gt_max": issue_codes(&validate_rule_spec(&bad_range, &catalog(), &default_limits())),
        "uint_vs_int_expected": issue_codes(&validate_rule_spec(&mixed_numeric, &catalog(), &default_limits())),
    });

    // Contradiction handling.
    let eq_contradiction = simple_pe_active(
        "LT-TEST-1010",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.alignment_relation_inconsistent", false),
        ]),
    );
    let presence_contradiction = simple_pe_active(
        "LT-TEST-1011",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeaturePresent, ExpectedValue::none()),
            predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeatureAbsent, ExpectedValue::none()),
        ]),
    );
    let negated_eq_contradiction = simple_pe_active(
        "LT-TEST-1012",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            Condition::not(eq_bool("pe.alignment_relation_inconsistent", true)),
        ]),
    );
    let negated_present_contradiction = simple_pe_active(
        "LT-TEST-1013",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeaturePresent, ExpectedValue::none()),
            Condition::not(predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeaturePresent, ExpectedValue::none())),
        ]),
    );
    let negated_absent_contradiction = simple_pe_active(
        "LT-TEST-1014",
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeatureAbsent, ExpectedValue::none()),
            Condition::not(predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeatureAbsent, ExpectedValue::none())),
        ]),
    );
    let contradictions = json!({
        "eq_true_and_eq_false": issue_codes(&validate_rule_spec(&eq_contradiction, &catalog(), &default_limits())),
        "present_and_absent": issue_codes(&validate_rule_spec(&presence_contradiction, &catalog(), &default_limits())),
        "eq_and_not_eq": issue_codes(&validate_rule_spec(&negated_eq_contradiction, &catalog(), &default_limits())),
        "present_and_not_present": issue_codes(&validate_rule_spec(&negated_present_contradiction, &catalog(), &default_limits())),
        "absent_and_not_absent": issue_codes(&validate_rule_spec(&negated_absent_contradiction, &catalog(), &default_limits())),
    });

    // Unbounded expected literal payload.
    let mut big_values = Vec::new();
    for value in 0..2000u64 {
        big_values.push(FeatureValue::UInt(value));
    }
    let big_in_set = simple_pe_active(
        "LT-TEST-1015",
        vec!["artifact.format", "pe.entry_point_rva"],
        predicate(
            "pe.entry_point_rva",
            PredicateOperator::InSet,
            ExpectedValue::values(big_values),
        ),
    );
    let big_issues = validate_rule_spec(&big_in_set, &catalog(), &default_limits());
    let big_registry = registry(vec![big_in_set]);
    let mut big_ctx = context("PE");
    big_ctx.insert_present("pe.entry_point_rva", FeatureValue::UInt(1999)).unwrap();
    let big_outcome = big_registry.as_ref().map(|reg| run_registry(reg, &big_ctx, &default_limits())).ok();
    let big_literal = json!({
        "in_set_values": 2000,
        "validation_issues": issue_codes(&big_issues),
        "registered": big_registry.is_ok(),
        "outcome": big_outcome.as_ref().map(outcome_summary),
    });

    // Deeply nested AST validation timing (measures post-limit traversal cost).
    let mut deep_timings = Vec::new();
    for depth in [100usize, 1000, 4000] {
        let mut condition = eq_bool("pe.alignment_relation_inconsistent", true);
        for _ in 0..depth {
            condition = Condition::not(condition);
        }
        let rule = simple_pe_active(
            "LT-TEST-1016",
            vec!["artifact.format", "pe.alignment_relation_inconsistent"],
            condition,
        );
        let started = Instant::now();
        let issues = validate_rule_spec(&rule, &catalog(), &default_limits());
        let elapsed_micros = started.elapsed().as_micros();
        deep_timings.push(json!({
            "not_depth": depth,
            "ast_depth": depth + 1,
            "issues": issue_codes(&issues),
            "elapsed_micros": elapsed_micros,
        }));
    }

    // Depth boundary exactly at default max depth 8.
    let mut depth_edges = Vec::new();
    for not_depth in [6usize, 7, 8] {
        let mut condition = eq_bool("pe.alignment_relation_inconsistent", true);
        for _ in 0..not_depth {
            condition = Condition::not(condition);
        }
        let rule = simple_pe_active(
            "LT-TEST-1017",
            vec!["artifact.format", "pe.alignment_relation_inconsistent"],
            condition,
        );
        depth_edges.push(json!({
            "not_depth": not_depth,
            "ast_depth": not_depth + 1,
            "issues": issue_codes(&validate_rule_spec(&rule, &catalog(), &default_limits())),
        }));
    }

    // Rule count early-rejection probe: over-limit rules all still validated.
    let many_bad_rules: Vec<RuleSpec> = (0..200)
        .map(|i| {
            RuleSpec::new(
                RuleId::new(format!("LT-TEST-{:04}", 2000 + i)),
                1,
                "",
                "desc",
                RuleCategory::FormatIntegrity,
                vec![BinaryFormat::Pe],
                vec![key("artifact.format")],
                eq_enum("artifact.format", "PE"),
                Severity::Info,
                FindingClass::StructuralObservation,
                RuleStatus::Active,
                provenance(),
                RuleCompatibility::current(),
            )
        })
        .collect();
    let rule_count_report = RuleRegistry::new(
        many_bad_rules,
        &catalog(),
        &default_limits().with_max_rules(1),
    )
    .err()
    .map(|err| match err {
        DetectionError::RuleValidation(report) => json!({
            "issue_count": report.issues().len(),
            "rule_count_limit_present": report.issues().iter().any(|i| i.code().as_str() == "RULE_COUNT_LIMIT_EXCEEDED"),
            "empty_name_issues": report.issues().iter().filter(|i| i.code().as_str() == "EMPTY_NAME").count(),
        }),
        other => json!({"unexpected_error": other.to_string()}),
    });

    // Deterministic diagnostics serialization.
    let bad_rule = RuleSpec::new(
        RuleId::new("BAD-ID"),
        0,
        "",
        "",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::None],
        vec![key("artifact.format")],
        Condition::all(vec![]),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        RuleProvenance::new("", "", ""),
        RuleCompatibility::new("wrong", "wrong"),
    );
    let report_a = validate_rule_spec(&bad_rule, &catalog(), &default_limits());
    let report_b = validate_rule_spec(&bad_rule, &catalog(), &default_limits());
    let report_json_a = serde_json::to_string(&report_a).unwrap();
    let report_json_b = serde_json::to_string(&report_b).unwrap();
    let mut sorted_report = report_a.clone();
    sorted_report.sort();
    let report_sorted = sorted_report == report_a;
    let rule_count_report = rule_count_report;

    json!({
        "operator_count": operators.len(),
        "operators": operator_json,
        "validation_cases": validation_cases,
        "contradictions": contradictions,
        "unbounded_literal": big_literal,
        "deep_nesting_timing": deep_timings,
        "depth_boundary": depth_edges,
        "rule_count_over_limit_validation": rule_count_report,
        "diagnostic_determinism": {
            "repeat_equal": report_a == report_b,
            "serialized_equal": report_json_a == report_json_b,
            "sorted": report_sorted,
            "serialized": report_json_a,
        },
    })
}

fn eval_kleene(condition: Condition, left: Input, right: Input) -> EvaluationOutcome {
    let rule = simple_pe_active(
        "LT-TEST-1100",
        vec!["artifact.format", "pe.alignment_relation_inconsistent", "pe.sections.parsed_complete"],
        condition,
    );
    let mut ctx = context("PE");
    insert_input(&mut ctx, "pe.alignment_relation_inconsistent", left);
    insert_input(&mut ctx, "pe.sections.parsed_complete", right);
    run_rule(rule, &ctx)
}

#[derive(Clone, Copy, Debug)]
enum Input {
    T,
    F,
    U,
}

fn insert_input(ctx: &mut FeatureContext, key: &str, input: Input) {
    match input {
        Input::T => ctx.insert_present(key, FeatureValue::Bool(true)).unwrap(),
        Input::F => ctx.insert_present(key, FeatureValue::Bool(false)).unwrap(),
        Input::U => ctx
            .insert_unknown(key, AvailabilityReason::ParserTruncated)
            .unwrap(),
    }
}

fn expected_status(truth: &str) -> &'static str {
    match truth {
        "T" => "MATCH",
        "F" => "NO_MATCH",
        _ => "INDETERMINATE",
    }
}

fn strong_kleene_probe() -> Value {
    use Input::{F, T, U};
    let rows = [
        (T, T, "T"), (T, F, "F"), (T, U, "U"),
        (F, T, "F"), (F, F, "F"), (F, U, "F"),
        (U, T, "U"), (U, F, "F"), (U, U, "U"),
    ];
    let mut all_cases = Vec::new();
    let mut all_mismatches = 0;
    for (left, right, truth) in rows {
        let condition = Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
        ]);
        let outcome = eval_kleene(condition, left, right);
        let actual = outcome.findings()[0].status().as_str();
        let expected = expected_status(truth);
        if actual != expected {
            all_mismatches += 1;
        }
        all_cases.push(json!({
            "left": format!("{:?}", left),
            "right": format!("{:?}", right),
            "expected": expected,
            "actual": actual,
            "condition_results": outcome.findings()[0].condition_results().len(),
            "paths": outcome.findings()[0].condition_results().iter().map(|r| r.path()).collect::<Vec<_>>(),
        }));
    }

    let or_truths = [
        (T, T, "T"), (T, F, "T"), (T, U, "T"),
        (F, T, "T"), (F, F, "F"), (F, U, "U"),
        (U, T, "T"), (U, F, "U"), (U, U, "U"),
    ];
    let mut any_cases = Vec::new();
    let mut any_mismatches = 0;
    for (left, right, truth) in or_truths {
        let condition = Condition::any(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
        ]);
        let outcome = eval_kleene(condition, left, right);
        let actual = outcome.findings()[0].status().as_str();
        let expected = expected_status(truth);
        if actual != expected {
            any_mismatches += 1;
        }
        any_cases.push(json!({
            "left": format!("{:?}", left),
            "right": format!("{:?}", right),
            "expected": expected,
            "actual": actual,
            "condition_results": outcome.findings()[0].condition_results().len(),
        }));
    }

    let mut not_cases = Vec::new();
    let mut not_mismatches = 0;
    for (input, expected_truth) in [(T, "F"), (F, "T"), (U, "U")] {
        let condition = Condition::not(eq_bool("pe.alignment_relation_inconsistent", true));
        let outcome = eval_kleene(condition, input, T);
        let actual = outcome.findings()[0].status().as_str();
        let expected = expected_status(expected_truth);
        if actual != expected {
            not_mismatches += 1;
        }
        not_cases.push(json!({
            "input": format!("{:?}", input),
            "expected": expected,
            "actual": actual,
            "path": outcome.findings()[0].condition_results()[0].path(),
            "availability_reason": outcome.findings()[0].condition_results()[0].availability_reason().map(|r| r.as_str()),
            "finding_availability_reasons": outcome.findings()[0].availability_reasons().iter().map(|r| r.as_str()).collect::<Vec<_>>(),
        }));
    }

    // Nested unknown combinations.
    let nested = Condition::any(vec![
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
        ]),
        Condition::not(eq_bool("pe.alignment_relation_inconsistent", true)),
    ]);
    let nested_outcome = eval_kleene(nested, U, F);

    json!({
        "all_cases": all_cases,
        "all_mismatches": all_mismatches,
        "any_cases": any_cases,
        "any_mismatches": any_mismatches,
        "not_cases": not_cases,
        "not_mismatches": not_mismatches,
        "nested_unknown_status": nested_outcome.findings()[0].status().as_str(),
        "nested_unknown_paths": nested_outcome.findings()[0].condition_results().iter().map(|r| r.path()).collect::<Vec<_>>(),
        "nested_unknown_availability_reasons": nested_outcome.findings()[0].availability_reasons().iter().map(|r| r.as_str()).collect::<Vec<_>>(),
    })
}

fn availability_for_operator(op: PredicateOperator) -> (String, FeatureValue, ExpectedValue) {
    match op {
        PredicateOperator::FeaturePresent | PredicateOperator::FeatureAbsent => (
            "pe.alignment_relation_inconsistent".into(),
            FeatureValue::Bool(true),
            ExpectedValue::none(),
        ),
        PredicateOperator::Eq => (
            "pe.alignment_relation_inconsistent".into(),
            FeatureValue::Bool(true),
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        ),
        PredicateOperator::Lt
        | PredicateOperator::Le
        | PredicateOperator::Gt
        | PredicateOperator::Ge => (
            "pe.entry_point_rva".into(),
            FeatureValue::UInt(5),
            ExpectedValue::scalar(FeatureValue::UInt(10)),
        ),
        PredicateOperator::BetweenInclusive => (
            "pe.entry_point_rva".into(),
            FeatureValue::UInt(5),
            ExpectedValue::range(FeatureValue::UInt(1), FeatureValue::UInt(10)),
        ),
        PredicateOperator::InSet => (
            "pe.entry_point_rva".into(),
            FeatureValue::UInt(5),
            ExpectedValue::values(vec![FeatureValue::UInt(5), FeatureValue::UInt(6)]),
        ),
        PredicateOperator::SetContains => (
            "binary.sections.rwx_descriptors".into(),
            FeatureValue::StringSet(["a".to_string()].into_iter().collect()),
            ExpectedValue::scalar(FeatureValue::String("a".into())),
        ),
        PredicateOperator::SetContainsAny => (
            "binary.sections.rwx_descriptors".into(),
            FeatureValue::StringSet(["a".to_string()].into_iter().collect()),
            ExpectedValue::strings(vec!["a".into(), "b".into()]),
        ),
        PredicateOperator::CountAtLeast
        | PredicateOperator::CountAtMost
        | PredicateOperator::CountEquals => (
            "binary.sections.rwx_descriptors".into(),
            FeatureValue::StringSet(["a".to_string()].into_iter().collect()),
            ExpectedValue::count(1),
        ),
    }
}

fn availability_matrix_probe() -> Value {
    let operators = [
        PredicateOperator::FeaturePresent,
        PredicateOperator::FeatureAbsent,
        PredicateOperator::Eq,
        PredicateOperator::Lt,
        PredicateOperator::Le,
        PredicateOperator::Gt,
        PredicateOperator::Ge,
        PredicateOperator::BetweenInclusive,
        PredicateOperator::InSet,
        PredicateOperator::SetContains,
        PredicateOperator::SetContainsAny,
        PredicateOperator::CountAtLeast,
        PredicateOperator::CountAtMost,
        PredicateOperator::CountEquals,
    ];
    let mut rows = Vec::new();
    let mut unexpected_definitive = Vec::new();

    for op in operators {
        let (feature, present_value, expected) = availability_for_operator(op);
        let rule = simple_pe_active(
            "LT-TEST-1200",
            vec![feature.as_str()],
            predicate(&feature, op, expected),
        );
        let states = [
            ("Present", FeatureObservation::present(key(&feature), present_value.clone())),
            ("AbsentConfirmed", FeatureObservation::absent_confirmed(key(&feature))),
            (
                "Unknown",
                FeatureObservation::unknown(key(&feature), AvailabilityReason::ParserTruncated),
            ),
            ("PartialPresent", FeatureObservation::present(key(&feature), present_value).partial()),
            ("Missing", FeatureObservation::new(
                key("__not_inserted__"),
                FeatureAvailability::AbsentConfirmed,
                ObservationCompleteness::Complete,
                None,
            )),
        ];
        for (state_name, observation) in states {
            let mut ctx = context("PE");
            if state_name != "Missing" {
                ctx.insert_observation(observation).unwrap();
            }
            let outcome = run_rule(rule.clone(), &ctx);
            let finding = &outcome.findings()[0];
            let cond = &finding.condition_results()[0];
            let status = finding.status().as_str();
            let result = cond.result().as_str();
            let reason = cond.availability_reason().map(|r| r.as_str());

            let unexpected = match (op, state_name) {
                (PredicateOperator::FeaturePresent, "Present") => status != "MATCH",
                (PredicateOperator::FeaturePresent, "AbsentConfirmed") => status != "NO_MATCH",
                (PredicateOperator::FeatureAbsent, "AbsentConfirmed") => status != "MATCH",
                (PredicateOperator::FeatureAbsent, "Present") => status != "NO_MATCH",
                (_, "Present") => !(status == "MATCH" || status == "NO_MATCH"),
                (_, "AbsentConfirmed")
                | (_, "Unknown")
                | (_, "PartialPresent")
                | (_, "Missing") => status != "INDETERMINATE",
                _ => false,
            };
            if unexpected {
                unexpected_definitive.push(json!({
                    "operator": op.as_str(),
                    "state": state_name,
                    "status": status,
                    "result": result,
                }));
            }
            rows.push(json!({
                "operator": op.as_str(),
                "state": state_name,
                "status": status,
                "condition_result": result,
                "availability_reason": reason,
                "actual_value_present": cond.actual_value().is_some(),
            }));
        }
    }

    // Partial collection must never be treated as complete empty or complete observed.
    let partial_collection_ops = [
        (PredicateOperator::CountAtLeast, ExpectedValue::count(1)),
        (PredicateOperator::CountAtMost, ExpectedValue::count(0)),
        (PredicateOperator::CountEquals, ExpectedValue::count(3)),
        (
            PredicateOperator::SetContains,
            ExpectedValue::scalar(FeatureValue::String("a".into())),
        ),
        (
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["a".into()]),
        ),
    ];
    let mut partial_collection = Vec::new();
    for (op, expected) in partial_collection_ops {
        let rule = simple_pe_active(
            "LT-TEST-1201",
            vec!["binary.sections.rwx_descriptors"],
            predicate("binary.sections.rwx_descriptors", op, expected),
        );
        let mut ctx = context("PE");
        ctx.insert_observation(
            FeatureObservation::present(
                key("binary.sections.rwx_descriptors"),
                FeatureValue::StringSet(
                    ["a".to_string(), "b".to_string(), "c".to_string()]
                        .into_iter()
                        .collect(),
                ),
            )
            .partial(),
        )
        .unwrap();
        let outcome = run_rule(rule, &ctx);
        let finding = &outcome.findings()[0];
        let cond = &finding.condition_results()[0];
        partial_collection.push(json!({
            "operator": op.as_str(),
            "status": finding.status().as_str(),
            "condition_result": cond.result().as_str(),
            "availability": format!("{:?}", cond.availability()),
            "availability_reason": cond.availability_reason().map(|r| r.as_str()),
            "actual_value_present": cond.actual_value().is_some(),
        }));
    }

    // Complete empty collection behavior.
    let mut empty_set_results = Vec::new();
    for (op, expected) in [
        (PredicateOperator::SetContains, ExpectedValue::scalar(FeatureValue::String("a".into()))),
        (PredicateOperator::SetContainsAny, ExpectedValue::strings(vec!["a".into()])),
        (PredicateOperator::CountAtLeast, ExpectedValue::count(1)),
        (PredicateOperator::CountAtMost, ExpectedValue::count(0)),
        (PredicateOperator::CountEquals, ExpectedValue::count(0)),
    ] {
        let rule = simple_pe_active(
            "LT-TEST-1202",
            vec!["binary.sections.rwx_descriptors"],
            predicate("binary.sections.rwx_descriptors", op, expected),
        );
        let mut ctx = context("PE");
        ctx.insert_present(
            "binary.sections.rwx_descriptors",
            FeatureValue::StringSet(BTreeSet::new()),
        )
        .unwrap();
        let outcome = run_rule(rule, &ctx);
        empty_set_results.push(json!({
            "operator": op.as_str(),
            "status": outcome.findings()[0].status().as_str(),
        }));
    }

    // All nine reasons preserved.
    let mut reasons_preserved = Vec::new();
    for reason in [
        AvailabilityReason::UnsupportedFormat,
        AvailabilityReason::HeaderUnparsed,
        AvailabilityReason::FeatureNotImplemented,
        AvailabilityReason::ParserTruncated,
        AvailabilityReason::ParserLimitReached,
        AvailabilityReason::SilentPartialCap,
        AvailabilityReason::BudgetOrDeadline,
        AvailabilityReason::EvidenceCapacity,
        AvailabilityReason::InternalError,
    ] {
        let rule = simple_pe_active(
            "LT-TEST-1203",
            vec!["pe.alignment_relation_inconsistent"],
            predicate(
                "pe.alignment_relation_inconsistent",
                PredicateOperator::FeaturePresent,
                ExpectedValue::none(),
            ),
        );
        let mut ctx = context("PE");
        ctx.insert_unknown("pe.alignment_relation_inconsistent", reason).unwrap();
        let outcome = run_rule(rule, &ctx);
        let finding = &outcome.findings()[0];
        reasons_preserved.push(json!({
            "input_reason": reason.as_str(),
            "finding_status": finding.status().as_str(),
            "condition_reason": finding.condition_results()[0].availability_reason().map(|r| r.as_str()),
            "finding_availability_reasons": finding.availability_reasons().iter().map(|r| r.as_str()).collect::<Vec<_>>(),
        }));
    }

    // Format gate cases.
    let format_rule = simple_pe_active(
        "LT-TEST-1204",
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let mut format_cases = Vec::new();
    let format_states: Vec<(&str, FeatureContext)> = vec![
        ("ELF_supported_list_excludes", context("ELF")),
        ("MACH_O_supported_list_excludes", context("MACH_O")),
        ("missing_format", FeatureContext::new(SHA)),
        (
            "absent_confirmed_format",
            {
                let mut c = FeatureContext::new(SHA);
                c.insert_absent_confirmed("artifact.format").unwrap();
                c
            },
        ),
        (
            "unknown_unsupported_format",
            {
                let mut c = FeatureContext::new(SHA);
                c.insert_unknown("artifact.format", AvailabilityReason::UnsupportedFormat).unwrap();
                c
            },
        ),
        (
            "unknown_header_unparsed",
            {
                let mut c = FeatureContext::new(SHA);
                c.insert_unknown("artifact.format", AvailabilityReason::HeaderUnparsed).unwrap();
                c.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
                c
            },
        ),
        (
            "unknown_other_reason",
            {
                let mut c = FeatureContext::new(SHA);
                c.insert_unknown("artifact.format", AvailabilityReason::EvidenceCapacity).unwrap();
                c.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
                c
            },
        ),
        (
            "invalid_format_enum_value",
            {
                let mut c = FeatureContext::new(SHA);
                c.insert_present("artifact.format", FeatureValue::Enum("NOT_A_FORMAT".into())).unwrap();
                c
            },
        ),
        (
            "wrong_type_format",
            {
                let mut c = FeatureContext::new(SHA);
                c.insert_present("artifact.format", FeatureValue::UInt(1)).unwrap();
                c
            },
        ),
    ];
    for (name, ctx) in format_states {
        let outcome = run_rule(format_rule.clone(), &ctx);
        let finding = &outcome.findings()[0];
        format_cases.push(json!({
            "case": name,
            "status": finding.status().as_str(),
            "status_reason": finding.status_reason(),
            "condition_results_len": finding.condition_results().len(),
            "evaluation_error": finding.evaluation_error().map(|e| e.code()),
        }));
    }

    // Context wrong type for valid rule.
    let type_rule = simple_pe_active(
        "LT-TEST-1205",
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let mut wrong_type_ctx = context("PE");
    wrong_type_ctx
        .insert_present("pe.alignment_relation_inconsistent", FeatureValue::UInt(7))
        .unwrap();
    let type_outcome = run_rule(type_rule, &wrong_type_ctx);

    // Unregistered key and extra context key behavior.
    let mut arbitrary_key_ctx = FeatureContext::new(SHA);
    arbitrary_key_ctx.insert_present("artifact.format", FeatureValue::Enum("PE".into())).unwrap();
    arbitrary_key_ctx.insert_present("not.in.catalog", FeatureValue::Bool(true)).unwrap();
    let arbitrary_key_insert_ok = arbitrary_key_ctx.len() == 2;
    let arbitrary_key_rule = simple_pe_active(
        "LT-TEST-1206",
        vec!["not.in.catalog"],
        predicate(
            "not.in.catalog",
            PredicateOperator::FeaturePresent,
            ExpectedValue::none(),
        ),
    );
    let arbitrary_key_validation = validate_rule_spec(&arbitrary_key_rule, &catalog(), &default_limits());

    let base_rule = simple_pe_active(
        "LT-TEST-1207",
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let mut base_ctx = context("PE");
    base_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    let base_outcome = run_rule(base_rule.clone(), &base_ctx);
    let mut extra_ctx = base_ctx.clone();
    extra_ctx.insert_present("not.in.catalog", FeatureValue::Bool(true)).unwrap();
    let extra_outcome = run_rule(base_rule, &extra_ctx);

    json!({
        "matrix_rows": rows,
        "unexpected_definitive": unexpected_definitive,
        "partial_collection": partial_collection,
        "complete_empty_set": empty_set_results,
        "availability_reasons_preserved": reasons_preserved,
        "format_gate_cases": format_cases,
        "wrong_type_context_value": outcome_summary(&type_outcome),
        "context_accepts_unregistered_key": arbitrary_key_insert_ok,
        "rule_validator_rejects_unregistered_key_condition": issue_codes(&arbitrary_key_validation),
        "extra_context_key_changes_outcome": serde_json::to_string(&base_outcome).unwrap() != serde_json::to_string(&extra_outcome).unwrap(),
        "extra_context_key_finding_id_same": base_outcome.findings()[0].finding_id() == extra_outcome.findings()[0].finding_id(),
    })
}

fn provenance_probe() -> Value {
    let valid_provenance = FeatureProvenance::new(
        "layertrace-binary-analysis",
        Some(BinaryFormat::Pe),
        Some("pe".into()),
        "0.2.0",
        None,
        ParserProvenanceStatus::NotIndependentlyVersioned,
        DETECTION_FEATURE_MODEL_VERSION,
        FeatureSourceLayer::RootBinaryAnalysis,
        ObservationKind::Derived,
        Some("pe_alignment_relation_v1".into()),
        true,
    );
    let rule = simple_pe_active(
        "LT-TEST-1300",
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let build_outcome = |prov: FeatureProvenance, model_version: Option<&str>| {
        let mut ctx = context("PE");
        if let Some(version) = model_version {
            ctx = ctx.with_feature_model_version(version);
        }
        ctx.insert_observation(
            FeatureObservation::new(
                key("pe.alignment_relation_inconsistent"),
                FeatureAvailability::Present(FeatureValue::Bool(true)),
                ObservationCompleteness::Complete,
                Some(prov),
            ),
        )
        .unwrap();
        run_rule(rule.clone(), &ctx)
    };

    let valid_outcome = build_outcome(valid_provenance.clone(), None);
    let valid_json = serde_json::to_value(&valid_outcome).unwrap();
    let condition_prov = valid_json["findings"][0]["condition_results"][0]["provenance"].clone();

    let inconsistent_prov = FeatureProvenance::new(
        "layertrace-binary-analysis",
        Some(BinaryFormat::Pe),
        Some("pe".into()),
        "0.2.0",
        Some("fabricated-parser-9.9".into()),
        ParserProvenanceStatus::NotIndependentlyVersioned,
        DETECTION_FEATURE_MODEL_VERSION,
        FeatureSourceLayer::RootBinaryAnalysis,
        ObservationKind::Parsed,
        None,
        true,
    );
    let inconsistent_outcome = build_outcome(inconsistent_prov.clone(), None);

    let non_reproducible_prov = FeatureProvenance::new(
        "layertrace-binary-analysis",
        Some(BinaryFormat::Pe),
        Some("pe".into()),
        "0.2.0",
        None,
        ParserProvenanceStatus::NotIndependentlyVersioned,
        DETECTION_FEATURE_MODEL_VERSION,
        FeatureSourceLayer::RootBinaryAnalysis,
        ObservationKind::Parsed,
        None,
        false,
    );
    let non_reproducible_outcome = build_outcome(non_reproducible_prov, None);

    let overridden_version_outcome = build_outcome(valid_provenance.clone(), Some("layertrace.detection.features.v99"));

    let mut bad_sha_ctx = FeatureContext::new("");
    bad_sha_ctx.insert_present("artifact.format", FeatureValue::Enum("PE".into())).unwrap();
    bad_sha_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    let bad_sha_outcome = run_rule(rule.clone(), &bad_sha_ctx);

    // Context duplicate and empty key handling.
    let mut duplicate_ctx = context("PE");
    let duplicate_password = duplicate_ctx.insert_present("artifact.format", FeatureValue::Enum("ELF".into())).is_err();
    let mut empty_key_ctx = FeatureContext::new(SHA);
    let empty_key_result = empty_key_ctx.insert_present("", FeatureValue::Bool(true)).is_err();

    json!({
        "valid_provenance_condition_serialization": condition_prov,
        "parser_version_present_when_none_invalid_constructor_accepted": {
            "finding_status": inconsistent_outcome.findings()[0].status().as_str(),
            "condition_provenance": serde_json::to_value(&inconsistent_outcome).unwrap()["findings"][0]["condition_results"][0]["provenance"].clone(),
        },
        "non_reproducible_provenance": {
            "finding_status": non_reproducible_outcome.findings()[0].status().as_str(),
            "evidence_strength": non_reproducible_outcome.findings()[0].evidence_strength().as_str(),
            "reproducible_in_serialized_result": serde_json::to_value(&non_reproducible_outcome).unwrap()["findings"][0]["condition_results"][0]["provenance"]["reproducible"].clone(),
        },
        "feature_model_version_override": {
            "context_version": overridden_version_outcome.feature_model_version(),
            "outcome_feature_model_version": overridden_version_outcome.feature_model_version(),
            "finding_feature_model_version": overridden_version_outcome.findings()[0].feature_model_version(),
            "outcome_status": overridden_version_outcome.status().as_str(),
            "finding_status": overridden_version_outcome.findings()[0].status().as_str(),
        },
        "invalid_artifact_sha": {
            "context_sha": bad_sha_outcome.artifact_sha256(),
            "finding_artifact_sha": bad_sha_outcome.findings()[0].artifact_sha256(),
            "finding_status": bad_sha_outcome.findings()[0].status().as_str(),
        },
        "duplicate_context_observation_rejected": duplicate_password,
        "empty_context_key_rejected": empty_key_result,
    })
}

fn evaluator_probe() -> Value {
    // Six statuses.
    let bool_rule = |id: &str| {
        simple_pe_active(
            id,
            vec!["pe.alignment_relation_inconsistent"],
            eq_bool("pe.alignment_relation_inconsistent", true),
        )
    };
    let mut ctx_match = context("PE");
    ctx_match.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    let mut ctx_no_match = context("PE");
    ctx_no_match.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(false)).unwrap();
    let mut ctx_indeterminate = context("PE");
    ctx_indeterminate.insert_unknown("pe.alignment_relation_inconsistent", AvailabilityReason::HeaderUnparsed).unwrap();
    let invalid_ctx = context("ELF");
    let partial_rule = simple_pe_active(
        "LT-TEST-1405",
        vec!["pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            predicate("pe.alignment_relation_inconsistent", PredicateOperator::FeaturePresent, ExpectedValue::none()),
        ]),
    );
    let mut partial_ctx = context("PE");
    partial_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    let partial_reg = registry(vec![partial_rule]).unwrap();
    let mut never = NeverDeadline;
    let partial_outcome = evaluate(
        &partial_reg,
        &partial_ctx,
        &default_limits().with_work_budget_units(3),
        &mut never,
    );
    let mut bad_type = context("PE");
    bad_type
        .insert_present("pe.alignment_relation_inconsistent", FeatureValue::UInt(1))
        .unwrap();
    let evaluation_failed_outcome = run_rule(bool_rule("LT-TEST-1406"), &bad_type);

    let statuses = json!({
        "MATCH": outcome_summary(&run_rule(bool_rule("LT-TEST-1401"), &ctx_match)),
        "NO_MATCH": outcome_summary(&run_rule(bool_rule("LT-TEST-1402"), &ctx_no_match)),
        "INDETERMINATE": outcome_summary(&run_rule(bool_rule("LT-TEST-1403"), &ctx_indeterminate)),
        "NOT_APPLICABLE": outcome_summary(&run_rule(bool_rule("LT-TEST-1404"), &invalid_ctx)),
        "EVALUATION_FAILED": outcome_summary(&evaluation_failed_outcome),
        "PARTIAL": outcome_summary(&partial_outcome),
    });

    // No short-circuit and error propagation.
    let no_short_all = simple_pe_active(
        "LT-TEST-1410",
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "pe.sections.parsed_complete",
        ],
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
            eq_enum("artifact.format", "PE"),
        ]),
    );
    let mut ctx_a = context("PE");
    ctx_a.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(false)).unwrap();
    ctx_a.insert_unknown("pe.sections.parsed_complete", AvailabilityReason::ParserTruncated).unwrap();
    let no_short_outcome = run_rule(no_short_all, &ctx_a);

    let no_short_any = simple_pe_active(
        "LT-TEST-1411",
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "pe.sections.parsed_complete",
        ],
        Condition::any(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
            eq_enum("artifact.format", "PE"),
        ]),
    );
    let mut ctx_b = context("PE");
    ctx_b.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    ctx_b.insert_unknown("pe.sections.parsed_complete", AvailabilityReason::ParserTruncated).unwrap();
    let no_short_any_outcome = run_rule(no_short_any, &ctx_b);

    let failure_and_true = simple_pe_active(
        "LT-TEST-1412",
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "pe.sections.parsed_complete",
        ],
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
        ]),
    );
    let mut ctx_fail = context("PE");
    ctx_fail.insert_present("pe.alignment_relation_inconsistent", FeatureValue::UInt(1)).unwrap();
    ctx_fail.insert_present("pe.sections.parsed_complete", FeatureValue::Bool(true)).unwrap();
    let failure_outcome = run_rule(failure_and_true, &ctx_fail);

    // Rule-level partial stop leaves condition list and summary consistent.
    let partial_mid_rule = simple_pe_active(
        "LT-TEST-1413",
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "pe.sections.parsed_complete",
        ],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
        ]),
    );
    let partial_mid_reg = registry(vec![partial_mid_rule]).unwrap();
    let mut partial_mid_ctx = context("PE");
    partial_mid_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    partial_mid_ctx.insert_present("pe.sections.parsed_complete", FeatureValue::Bool(true)).unwrap();
    let mut never2 = NeverDeadline;
    let partial_mid_outcome = evaluate(
        &partial_mid_reg,
        &partial_mid_ctx,
        &default_limits().with_work_budget_units(4),
        &mut never2,
    );

    // Prefix rule completion + later rule not evaluated.
    let two_rule_reg = registry(vec![
        simple_pe_active(
            "LT-TEST-1420",
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        ),
        simple_pe_active(
            "LT-TEST-1421",
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        ),
    ])
    .unwrap();
    let mut never3 = NeverDeadline;
    let two_rule_partial = evaluate(
        &two_rule_reg,
        &context("PE"),
        &default_limits().with_work_budget_units(4),
        &mut never3,
    );

    // Post-finalization deadline check edge (fake deadline expires on 5th call).
    struct CountingDeadline {
        calls: usize,
        expire_at: usize,
    }
    impl DeadlineCheck for CountingDeadline {
        fn is_expired(&mut self) -> bool {
            self.calls += 1;
            self.calls >= self.expire_at
        }
    }
    let post_final_reg = registry(vec![simple_pe_active(
        "LT-TEST-1430",
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    )])
    .unwrap();
    let mut post_deadline = CountingDeadline { calls: 0, expire_at: 5 };
    let post_final_outcome = evaluate(&post_final_reg, &context("PE"), &default_limits(), &mut post_deadline);

    json!({
        "six_statuses": statuses,
        "no_short_circuit_all_false_unknown_true": {
            "outcome": outcome_summary(&no_short_outcome),
            "condition_results": condition_result_summary(&no_short_outcome),
        },
        "no_short_circuit_any_true_unknown_true": {
            "outcome": outcome_summary(&no_short_any_outcome),
            "condition_results": condition_result_summary(&no_short_any_outcome),
        },
        "evaluation_failure_not_false": {
            "outcome": outcome_summary(&failure_outcome),
            "condition_results": condition_result_summary(&failure_outcome),
        },
        "partial_mid_rule": {
            "outcome": outcome_summary(&partial_mid_outcome),
            "condition_results": condition_result_summary(&partial_mid_outcome),
        },
        "prefix_completed_plus_not_evaluated": outcome_summary(&two_rule_partial),
        "post_finalization_deadline_edge": {
            "deadline_calls": post_deadline.calls,
            "outcome": outcome_summary(&post_final_outcome),
        },
    })
}

fn deterministic_probe() -> Value {
    let rule = simple_pe_active(
        "LT-TEST-1500",
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "pe.sections.parsed_complete",
            "binary.parser_diagnostic_codes",
        ],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.sections.parsed_complete", true),
            predicate(
                "binary.parser_diagnostic_codes",
                PredicateOperator::SetContainsAny,
                ExpectedValue::strings(vec!["A".into(), "B".into()]),
            ),
        ]),
    );
    let reg = registry(vec![rule.clone()]).unwrap();
    let mut ctx = context("PE");
    ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    ctx.insert_present("pe.sections.parsed_complete", FeatureValue::Bool(true)).unwrap();
    ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(["A".to_string()].into_iter().collect()),
    )
    .unwrap();

    let run1 = run_registry(&reg, &ctx, &default_limits());
    let run2 = run_registry(&reg, &ctx, &default_limits());
    let json1 = serde_json::to_string(&run1).unwrap();
    let json2 = serde_json::to_string(&run2).unwrap();
    let finding1 = &run1.findings()[0];
    let recomputed = finding1.computed_id();

    // Reverse insertion order.
    let mut reverse_ctx = FeatureContext::new(SHA);
    reverse_ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(["A".to_string()].into_iter().collect()),
    ).unwrap();
    reverse_ctx.insert_present("pe.sections.parsed_complete", FeatureValue::Bool(true)).unwrap();
    reverse_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    reverse_ctx.insert_present("artifact.format", FeatureValue::Enum("PE".into())).unwrap();
    let reverse = run_registry(&reg, &reverse_ctx, &default_limits());

    // Reverse rule registration order.
    let rule_a = simple_pe_active(
        "LT-TEST-1510",
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let rule_b = simple_pe_active(
        "LT-TEST-1511",
        vec!["pe.sections.parsed_complete"],
        eq_bool("pe.sections.parsed_complete", true),
    );
    let reg_ab = registry(vec![rule_a.clone(), rule_b.clone()]).unwrap();
    let reg_ba = registry(vec![rule_b, rule_a]).unwrap();
    let mut two_ctx = context("PE");
    two_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    two_ctx.insert_present("pe.sections.parsed_complete", FeatureValue::Bool(true)).unwrap();
    let out_ab = run_registry(&reg_ab, &two_ctx, &default_limits());
    let out_ba = run_registry(&reg_ba, &two_ctx, &default_limits());

    // Working directory change must not influence output.
    let original_dir = std::env::current_dir().unwrap();
    let before_cwd = serde_json::to_string(&run1).unwrap();
    let temp = std::env::temp_dir();
    std::env::set_current_dir(&temp).unwrap();
    let after_cwd_outcome = run_registry(&reg, &ctx, &default_limits());
    let after_cwd = serde_json::to_string(&after_cwd_outcome).unwrap();
    std::env::set_current_dir(&original_dir).unwrap();

    // Serialization roundtrip and tampered finding ID acceptance.
    let roundtrip: EvaluationOutcome = serde_json::from_str(&json1).unwrap();
    let roundtrip_equal = roundtrip == run1;
    let mut serialized_value = serde_json::to_value(finding1).unwrap();
    let original_id = finding1.finding_id().to_string();
    serialized_value["finding_id"] = Value::String(format!("df-{}", "0".repeat(64)));
    let tampered_result: Result<layertrace_detection::DetectionFinding, _> = serde_json::from_value(serialized_value);
    let tampered = tampered_result
        .as_ref()
        .ok()
        .map(|f| json!({
            "deserialized_finding_id": f.finding_id(),
            "computed_id": f.computed_id(),
            "finding_id_matches_computed": f.finding_id() == f.computed_id(),
        }));

    // Same evaluated result, changed rule version/artifact -> ID changes.
    let version_two = rule.clone().with_rule_version(2);
    let reg_v2 = registry(vec![version_two]).unwrap();
    let out_v2 = run_registry(&reg_v2, &ctx, &default_limits());
    let mut other_ctx = FeatureContext::new("b".repeat(64))
        .with_feature_model_version(DETECTION_FEATURE_MODEL_VERSION);
    other_ctx.insert_present("artifact.format", FeatureValue::Enum("PE".into())).unwrap();
    other_ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::Bool(true)).unwrap();
    other_ctx.insert_present("pe.sections.parsed_complete", FeatureValue::Bool(true)).unwrap();
    other_ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(["A".to_string()].into_iter().collect()),
    ).unwrap();
    let out_other_sha = run_registry(&reg, &other_ctx, &default_limits());

    let prohibited_key_check = {
        fn check(value: &Value, hits: &mut Vec<String>) {
            match value {
                Value::Number(n) => {
                    if !(n.is_i64() || n.is_u64()) {
                        hits.push(format!("float:{n}"));
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| check(item, hits)),
                Value::Object(map) => {
                    for (key, item) in map {
                        if [
                            "timestamp",
                            "elapsed",
                            "hostname",
                            "cwd",
                            "malware_verdict",
                            "is_malware",
                            "safe",
                        ]
                        .contains(&key.as_str())
                        {
                            hits.push(key.clone());
                        }
                        check(item, hits);
                    }
                }
                _ => {}
            }
        }
        let mut hits = Vec::new();
        let value: Value = serde_json::from_str(&json1).unwrap();
        check(&value, &mut hits);
        hits
    };

    let finding_value = serde_json::to_value(finding1).unwrap();
    let serialized_condition_fields = finding_value["condition_results"][0].clone();
    json!({
        "repeat_equal": run1 == run2,
        "serialized_bytes_equal": json1 == json2,
        "finding_id": original_id,
        "finding_id_recomputed_equal": original_id == recomputed,
        "finding_id_length_67_prefix_df": original_id.starts_with("df-") && original_id.len() == 67,
        "finding_id_hex_lowercase": original_id[3..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "condition_paths": finding1.condition_results().iter().map(|r| r.path()).collect::<Vec<_>>(),
        "reverse_context_insertion_equal": run1 == reverse,
        "reverse_rule_registration_equal": out_ab == out_ba,
        "cwd_change_equal": before_cwd == after_cwd,
        "roundtrip_equal": roundtrip_equal,
        "tampered_finding_deserialization": tampered,
        "rule_version_change_changes_id": finding1.finding_id() != out_v2.findings()[0].finding_id(),
        "artifact_sha_change_changes_id": finding1.finding_id() != out_other_sha.findings()[0].finding_id(),
        "prohibited_key_or_float_hits": prohibited_key_check,
        "serialized_condition_fields": serialized_condition_fields,
    })
}

fn resource_probe() -> Value {
    let simple_rule = simple_pe_active(
        "LT-TEST-1600",
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let reg = registry(vec![simple_rule]).unwrap();
    let ctx = context("PE");
    let normal = run_registry(&reg, &ctx, &default_limits());

    let mut work_sweep = Vec::new();
    for budget in 0..=5u64 {
        let outcome = run_registry(&reg, &ctx, &default_limits().with_work_budget_units(budget));
        work_sweep.push(json!({
            "budget": budget,
            "work_used": outcome.work_units_used(),
            "outcome_status": outcome.status().as_str(),
            "stop_reason": outcome.stop_reason().map(|r| r.as_str()),
            "findings": findings_summary(&outcome),
            "not_evaluated_total": outcome.not_evaluated_total(),
        }));
    }

    let memory_zero = run_registry(&reg, &ctx, &default_limits().with_memory_budget_bytes(0));
    let memory_small = run_registry(&reg, &ctx, &default_limits().with_memory_budget_bytes(500));
    let memory_large = run_registry(&reg, &ctx, &default_limits().with_memory_budget_bytes(1024));
    let memory_normal = normal.memory_peak_accounted_bytes();

    // Inactive rules with memory budget zero still allocate 5 not_evaluated records.
    let approved = RuleRegistry::approved(&catalog(), &default_limits()).unwrap();
    let inactive_mem_zero = run_registry(&approved, &ctx, &default_limits().with_memory_budget_bytes(0));

    // Max findings.
    let two_reg = registry(vec![
        simple_pe_active("LT-TEST-1610", vec!["artifact.format"], eq_enum("artifact.format", "PE")),
        simple_pe_active("LT-TEST-1611", vec!["artifact.format"], eq_enum("artifact.format", "PE")),
    ])
    .unwrap();
    let max0 = run_registry(&two_reg, &ctx, &default_limits().with_max_findings(0));
    let max1 = run_registry(&two_reg, &ctx, &default_limits().with_max_findings(1));

    // Not-evaluated sampling.
    let sample2_outcome = run_registry(&approved, &ctx, &default_limits().with_max_not_evaluated_records(2));
    let sample0_outcome = run_registry(&approved, &ctx, &default_limits().with_max_not_evaluated_records(0));

    // Deadline cases.
    struct StepDeadline {
        calls: usize,
        expire_at: usize,
    }
    impl DeadlineCheck for StepDeadline {
        fn is_expired(&mut self) -> bool {
            self.calls += 1;
            self.calls >= self.expire_at
        }
    }
    let mut deadline_cases = Vec::new();
    for expire_at in [1usize, 2, 3, 4, 5, 6] {
        let mut d = StepDeadline { calls: 0, expire_at };
        let outcome = evaluate(&two_reg, &ctx, &default_limits(), &mut d);
        deadline_cases.push(json!({
            "expire_at_call": expire_at,
            "calls": d.calls,
            "outcome": outcome_summary(&outcome),
        }));
    }

    // Hard ceiling clamp and exact work reuse.
    let clamped = run_registry(&reg, &ctx, &default_limits().with_work_budget_units(u64::MAX).with_memory_budget_bytes(u64::MAX));
    let two_same_feature = registry(vec![
        simple_pe_active("LT-TEST-1620", vec!["artifact.format"], eq_enum("artifact.format", "PE")),
        simple_pe_active("LT-TEST-1621", vec!["artifact.format"], eq_enum("artifact.format", "PE")),
    ]).unwrap();
    let reuse = run_registry(&two_same_feature, &ctx, &default_limits());

    json!({
        "normal": outcome_summary(&normal),
        "work_sweep": work_sweep,
        "memory_zero": outcome_summary(&memory_zero),
        "memory_500": outcome_summary(&memory_small),
        "memory_1024": outcome_summary(&memory_large),
        "memory_normal_peak": memory_normal,
        "inactive_rules_memory_budget_zero": outcome_summary(&inactive_mem_zero),
        "max_findings_0": outcome_summary(&max0),
        "max_findings_1": outcome_summary(&max1),
        "sample_limit_2": outcome_summary(&sample2_outcome),
        "sample_limit_0": outcome_summary(&sample0_outcome),
        "deadline_cases": deadline_cases,
        "clamped_budget": {
            "work_budget_units": clamped.work_budget_units(),
            "memory_budget_bytes": clamped.memory_budget_bytes(),
            "outcome_status": clamped.status().as_str(),
        },
        "two_rule_same_feature_work_used": reuse.work_units_used(),
    })
}

fn approved_and_catalog_probe() -> Value {
    let expected = [
        ("artifact.format", "Enum", vec!["Pe", "Elf", "MachO"], vec!["PE", "ELF", "MACH_O"]),
        ("artifact.sha256", "String", vec!["Pe", "Elf", "MachO"], vec![]),
        ("binary.parser_diagnostic_codes", "StringSet", vec!["Pe", "Elf", "MachO"], vec![]),
        ("pe.section_alignment", "UInt", vec!["Pe"], vec![]),
        ("pe.file_alignment", "UInt", vec!["Pe"], vec![]),
        ("pe.alignment_relation_inconsistent", "Bool", vec!["Pe"], vec![]),
        ("pe.entry_point_rva", "UInt", vec!["Pe"], vec![]),
        ("pe.sections.parsed_complete", "Bool", vec!["Pe"], vec![]),
        ("pe.entry_point_in_parsed_sections", "Enum", vec!["Pe"], vec!["NO_ENTRY_POINT", "INSIDE", "OUTSIDE"]),
        ("binary.sections.parse_complete", "Bool", vec!["Pe", "Elf"], vec![]),
        ("binary.sections.rwx_descriptors", "StringSet", vec!["Pe", "Elf"], vec![]),
        ("macho.load_commands_complete", "Bool", vec!["MachO"], vec![]),
        ("macho.encrypted", "Bool", vec!["MachO"], vec![]),
    ];
    let catalog = catalog();
    let mut catalog_rows = Vec::new();
    let mut catalog_mismatches = Vec::new();
    for (key_name, type_name, formats, enum_values) in expected {
        match catalog.spec_by_key(key_name) {
            None => catalog_mismatches.push(format!("missing:{key_name}")),
            Some(spec) => {
                let actual_type = format!("{:?}", spec.value_type());
                let actual_formats: Vec<&str> = spec.supported_formats().iter().map(|f| match f {
                    BinaryFormat::Pe => "Pe",
                    BinaryFormat::Elf => "Elf",
                    BinaryFormat::MachO => "MachO",
                    BinaryFormat::None => "None",
                }).collect();
                if actual_type != type_name {
                    catalog_mismatches.push(format!("type:{key_name}:{actual_type}!={type_name}"));
                }
                if actual_formats != formats {
                    catalog_mismatches.push(format!("formats:{key_name}:{actual_formats:?}!={formats:?}"));
                }
                let mut enum_checks = Vec::new();
                for value in enum_values {
                    enum_checks.push((value, spec.allows_enum_value(value)));
                    if !spec.allows_enum_value(value) {
                        catalog_mismatches.push(format!("enum_missing:{key_name}:{value}"));
                    }
                }
                catalog_rows.push(json!({
                    "key": key_name,
                    "value_type": actual_type,
                    "formats": actual_formats,
                    "enum_checks": enum_checks,
                }));
            }
        }
    }
    if catalog.len() != 13 {
        catalog_mismatches.push(format!("catalog_len:{}!=13", catalog.len()));
    }

    // Context-only feature artifact.sha256 accepted as predicate by validator.
    let sha_rule = simple_pe_active(
        "LT-TEST-1700",
        vec!["artifact.format", "artifact.sha256"],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            predicate(
                "artifact.sha256",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::String(SHA.into())),
            ),
        ]),
    );
    let sha_issues = validate_rule_spec(&sha_rule, &catalog, &default_limits());
    let mut sha_ctx = context("PE");
    sha_ctx.insert_present("artifact.sha256", FeatureValue::String(SHA.into())).unwrap();
    let sha_outcome = run_rule(sha_rule, &sha_ctx);

    // Approved rule static dump.
    let rules = approved_rule_specs();
    let rules_dump: Vec<Value> = rules
        .iter()
        .map(|rule| serde_json::to_value(rule).unwrap())
        .collect();

    json!({
        "catalog_len": catalog.len(),
        "catalog_rows": catalog_rows,
        "catalog_mismatches": catalog_mismatches,
        "context_only_artifact_sha256_rule": {
            "validation_issues": issue_codes(&sha_issues),
            "registered_and_evaluated": true,
            "outcome_status": sha_outcome.status().as_str(),
            "finding_status": sha_outcome.findings()[0].status().as_str(),
        },
        "approved_rules_count": rules.len(),
        "approved_rules": rules_dump,
    })
}

fn main() {
    let report = json!({
        "schema_version": "layertrace.v040.phase1.independent-review.probe.v1",
        "note": "Review-only probe using only public layertrace-detection APIs; not part of production or test source.",
        "registry_activation": registry_activation_probe(),
        "condition_ast": condition_ast_probe(),
        "strong_kleene": strong_kleene_probe(),
        "feature_availability": availability_matrix_probe(),
        "provenance": provenance_probe(),
        "evaluator": evaluator_probe(),
        "deterministic_identity": deterministic_probe(),
        "resource_controls": resource_probe(),
        "approved_and_catalog": approved_and_catalog_probe(),
    });
    let text = serde_json::to_string_pretty(&report).expect("serialize probe report");
    let out_path = std::env::args().nth(1).unwrap_or_else(|| "probe-results.json".to_string());
    std::fs::write(&out_path, text).expect("write probe report");
    println!("probe report written to {out_path}");
}
