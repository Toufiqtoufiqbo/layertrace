mod common;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AvailabilityReason, Condition, ConditionResultValue, DETECTION_ENGINE_VERSION,
    DETECTION_FEATURE_MODEL_VERSION, DETECTION_RESULT_SCHEMA_VERSION, DetectionLimits,
    EvaluationOutcome, FeatureAvailability, FeatureContext, FeatureObservation, FeatureProvenance,
    FeatureSourceLayer, FeatureValue, FindingStatus, NeverDeadline, ObservationKind,
    ParserProvenanceStatus, RuleRegistry, RuleStatus, evaluate,
};
use serde_json::Value;

fn make_registry(rules: Vec<layertrace_detection::RuleSpec>) -> RuleRegistry {
    RuleRegistry::custom(
        rules,
        &test_catalog(),
        &DetectionLimits::provisional_default(),
    )
    .expect("valid registry")
}

fn run(registry: &RuleRegistry, ctx: &FeatureContext) -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let mut deadline = NeverDeadline;
    evaluate(registry, ctx, &limits, &mut deadline)
}

fn assert_no_floats_or_forbidden_keys(value: &Value) {
    match value {
        Value::Number(number) => assert!(number.is_i64() || number.is_u64(), "float found"),
        Value::Array(values) => {
            for item in values {
                assert_no_floats_or_forbidden_keys(item);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                for forbidden in [
                    "timestamp",
                    "elapsed",
                    "hostname",
                    "cwd",
                    "malware_verdict",
                    "is_malware",
                    "safe",
                    "confidence_percentage",
                ] {
                    assert_ne!(key, forbidden, "forbidden serialized key {key}");
                }
                assert_no_floats_or_forbidden_keys(item);
            }
        }
        _ => {}
    }
}

#[test]
fn repeated_runs_are_structurally_and_byte_identical() {
    let rule = active_rule(
        "LT-INTEGRITY-0901",
        vec![BinaryFormat::Pe],
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "binary.parser_diagnostic_codes",
        ],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
            predicate(
                "binary.parser_diagnostic_codes",
                layertrace_detection::PredicateOperator::SetContains,
                layertrace_detection::ExpectedValue::scalar(FeatureValue::String(
                    "PE_SECTION_OUT_OF_BOUNDS".to_string(),
                )),
            ),
        ]),
    );
    let registry = make_registry(vec![rule]);
    let mut ctx = context("PE");
    ctx.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .expect("bool");
    ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(
            ["PE_SECTION_OUT_OF_BOUNDS".to_string()]
                .into_iter()
                .collect(),
        ),
    )
    .expect("codes");

    let first = run(&registry, &ctx);
    let second = run(&registry, &ctx);
    assert_eq!(first, second);
    assert_eq!(
        first.status(),
        layertrace_detection::EvaluationStatus::Completed
    );
    assert_eq!(first.findings()[0].status(), FindingStatus::Match);
    assert_eq!(first.work_units_used(), second.work_units_used());
    let first_json = serde_json::to_string(&first).expect("serialize first");
    let second_json = serde_json::to_string(&second).expect("serialize second");
    assert_eq!(first_json, second_json);
}

#[test]
fn context_insertion_order_does_not_change_result() {
    let rule = active_rule(
        "LT-INTEGRITY-0902",
        vec![BinaryFormat::Pe],
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "test.bool_b",
            "binary.parser_diagnostic_codes",
        ],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("test.bool_b", true),
            predicate(
                "binary.parser_diagnostic_codes",
                layertrace_detection::PredicateOperator::SetContainsAny,
                layertrace_detection::ExpectedValue::strings(vec![
                    "A".to_string(),
                    "B".to_string(),
                ]),
            ),
        ]),
    );
    let registry = make_registry(vec![rule]);
    let mut forward = context("PE");
    forward
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("a");
    forward
        .insert_present("test.bool_b", FeatureValue::Bool(true))
        .expect("b");
    forward
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(["A".to_string()].into_iter().collect()),
        )
        .expect("c");

    let mut backward = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    backward
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(["A".to_string()].into_iter().collect()),
        )
        .expect("c");
    backward
        .insert_present("test.bool_b", FeatureValue::Bool(true))
        .expect("b");
    backward
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("a");
    backward
        .insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .expect("format");

    let first = run(&registry, &forward);
    let second = run(&registry, &backward);
    assert_eq!(first, second);
    assert_eq!(
        serde_json::to_string(&first).expect("json"),
        serde_json::to_string(&second).expect("json")
    );
    assert_eq!(first.findings()[0].status(), FindingStatus::Match);
}

#[test]
fn registry_sorts_rules_and_outputs_deterministically_regardless_of_input_order() {
    let rule_b = active_rule(
        "LT-INTEGRITY-0910",
        vec![BinaryFormat::Pe],
        vec!["test.bool_b"],
        eq_bool("test.bool_b", true),
    );
    let rule_a = active_rule(
        "LT-INTEGRITY-0909",
        vec![BinaryFormat::Pe],
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let forward_registry = make_registry(vec![rule_a.clone(), rule_b.clone()]);
    let reverse_registry = make_registry(vec![rule_b, rule_a]);
    assert_eq!(
        forward_registry
            .rules()
            .iter()
            .map(|rule| rule.rule_id().as_str())
            .collect::<Vec<_>>(),
        vec!["LT-INTEGRITY-0909", "LT-INTEGRITY-0910"]
    );
    assert_eq!(
        forward_registry
            .rules()
            .iter()
            .map(|rule| rule.rule_id().as_str())
            .collect::<Vec<_>>(),
        reverse_registry
            .rules()
            .iter()
            .map(|rule| rule.rule_id().as_str())
            .collect::<Vec<_>>()
    );

    let mut ctx = context("PE");
    ctx.insert_present("test.bool_b", FeatureValue::Bool(true))
        .expect("b");
    ctx.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .expect("a");
    let first = run(&forward_registry, &ctx);
    let second = run(&reverse_registry, &ctx);
    assert_eq!(first, second);
    assert_eq!(
        first
            .findings()
            .iter()
            .map(|finding| finding.rule_id().as_str())
            .collect::<Vec<_>>(),
        vec!["LT-INTEGRITY-0909", "LT-INTEGRITY-0910"]
    );
    assert_eq!(
        first
            .results()
            .iter()
            .map(|result| result.rule_id().as_str())
            .collect::<Vec<_>>(),
        vec!["LT-INTEGRITY-0909", "LT-INTEGRITY-0910"]
    );
}

#[test]
fn finding_id_is_deterministic_sha256_and_changes_with_version_or_artifact() {
    let rule = active_rule(
        "LT-INTEGRITY-0920",
        vec![BinaryFormat::Pe],
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let registry = make_registry(vec![rule.clone()]);
    let mut ctx = context("PE");
    ctx.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .expect("insert");
    let outcome = run(&registry, &ctx);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.finding_id(), finding.computed_id());
    assert!(finding.finding_id().starts_with("df-"));
    assert_eq!(finding.finding_id().len(), 3 + 64);
    assert!(
        finding.finding_id()[3..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    assert_eq!(
        finding.result_schema_version(),
        DETECTION_RESULT_SCHEMA_VERSION
    );
    assert_eq!(finding.engine_version(), DETECTION_ENGINE_VERSION);
    assert!(
        finding
            .rule_set_version()
            .starts_with(layertrace_detection::CUSTOM_RULESET_VERSION_PREFIX)
    );
    assert_eq!(
        finding.rule_set_provenance(),
        layertrace_detection::RuleSetProvenance::Custom
    );
    assert_eq!(
        finding.feature_model_version(),
        DETECTION_FEATURE_MODEL_VERSION
    );
    assert_eq!(finding.artifact_format(), BinaryFormat::Pe);

    let second = run(&registry, &ctx);
    assert_eq!(finding.finding_id(), second.findings()[0].finding_id());

    let version_two_registry = make_registry(vec![rule_with_version(&rule, 2)]);
    let version_two = run(&version_two_registry, &ctx);
    assert_ne!(finding.finding_id(), version_two.findings()[0].finding_id());
    assert_eq!(version_two.findings()[0].rule_version(), 2);

    let mut other_ctx = FeatureContext::new("b".repeat(64)).expect("valid test sha");
    other_ctx
        .insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .expect("format");
    other_ctx
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("feature");
    let other_artifact = run(&registry, &other_ctx);
    assert_ne!(
        finding.finding_id(),
        other_artifact.findings()[0].finding_id()
    );

    let mut value_ctx = context("PE");
    value_ctx
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(false),
        )
        .expect("feature");
    let no_match = run(&registry, &value_ctx);
    assert_eq!(no_match.findings()[0].status(), FindingStatus::NoMatch);
    assert_ne!(finding.finding_id(), no_match.findings()[0].finding_id());
}

#[test]
fn outcome_and_findings_roundtrip_and_contain_no_floats_or_forbidden_fields() {
    let provenance = FeatureProvenance::new(
        ARTIFACT_SHA,
        "layertrace-binary-analysis",
        Some(BinaryFormat::Pe),
        Some("pe".to_string()),
        "0.2.0",
        ParserProvenanceStatus::NotIndependentlyVersioned,
        DETECTION_FEATURE_MODEL_VERSION,
        FeatureSourceLayer::RootBinaryAnalysis,
        ObservationKind::Derived,
        Some("pe_alignment_relation_v1".to_string()),
        true,
    )
    .expect("valid provenance");
    let mut ctx = context("PE");
    ctx.insert_observation(FeatureObservation::new(
        key("pe.alignment_relation_inconsistent"),
        FeatureAvailability::Present(FeatureValue::Bool(true)),
        layertrace_detection::ObservationCompleteness::Complete,
        Some(provenance),
    ))
    .expect("insert provenance");
    let rule = active_rule(
        "LT-INTEGRITY-0930",
        vec![BinaryFormat::Pe],
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
        ]),
    );
    let registry = make_registry(vec![rule]);
    let outcome = run(&registry, &ctx);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Match);
    assert_eq!(
        finding.evidence_strength(),
        layertrace_core::Confidence::Confirmed
    );
    assert_eq!(finding.matched_condition_count(), 2);
    assert_eq!(finding.unmatched_condition_count(), 0);
    assert_eq!(finding.unknown_condition_count(), 0);
    assert_eq!(finding.not_evaluated_condition_count(), 0);

    let json = serde_json::to_string(&outcome).expect("serialize outcome");
    let parsed: Value = serde_json::from_str(&json).expect("parse json");
    assert_no_floats_or_forbidden_keys(&parsed);
    assert!(json.contains("\"rule_set_provenance\":\"CUSTOM\""));
    assert!(json.contains("\"rule_set_version\":\"layertrace.custom.ruleset."));
    assert!(json.contains("\"engine_version\":\"layertrace.detection.engine.v1\""));
    assert!(json.contains("\"feature_model_version\":\"layertrace.detection.features.v1\""));
    assert!(json.contains("\"result_schema_version\":\"layertrace.detection.report.v1\""));
    assert!(json.contains("\"parser_version\":null"));
    assert!(json.contains("\"parser_provenance_status\":\"NOT_INDEPENDENTLY_VERSIONED\""));
    assert!(json.contains("\"condition_path\":\"root.0\""));
    assert!(!json.contains("\"evidence_id\""));
    assert!(!json.contains("\"status\":\"SAFE\""));

    let roundtrip: EvaluationOutcome = serde_json::from_str(&json).expect("deserialize outcome");
    assert_eq!(roundtrip, outcome);
    let finding_roundtrip: layertrace_detection::DetectionFinding =
        serde_json::from_str(&serde_json::to_string(finding).expect("finding json"))
            .expect("deserialize finding");
    assert_eq!(&finding_roundtrip, finding);
    assert_eq!(finding_roundtrip.finding_id(), finding.computed_id());
}

#[test]
fn serialized_unknown_reason_and_not_applicable_are_explicit() {
    let rule = active_rule(
        "LT-INTEGRITY-0940",
        vec![BinaryFormat::Pe],
        vec!["pe.alignment_relation_inconsistent"],
        eq_bool("pe.alignment_relation_inconsistent", true),
    );
    let registry = make_registry(vec![rule]);
    let mut unknown_ctx = context("PE");
    unknown_ctx
        .insert_unknown(
            "pe.alignment_relation_inconsistent",
            AvailabilityReason::ParserTruncated,
        )
        .expect("unknown");
    let unknown = run(&registry, &unknown_ctx);
    let json = serde_json::to_string(&unknown).expect("json");
    assert!(json.contains("\"status\":\"INDETERMINATE\""));
    assert!(json.contains("\"availability_reason\":\"PARSER_TRUNCATED\""));
    assert!(json.contains("\"state\":\"UNKNOWN\""));
    assert_eq!(
        unknown.findings()[0].condition_results()[0].result(),
        ConditionResultValue::Unknown
    );

    let elf = context("ELF");
    let not_applicable = run(&registry, &elf);
    let json = serde_json::to_string(&not_applicable).expect("json");
    assert!(json.contains("\"status\":\"NOT_APPLICABLE\""));
    assert!(json.contains("\"status_reason\":\"FORMAT_NOT_SUPPORTED\""));
    assert!(not_applicable.findings()[0].condition_results().is_empty());
}

#[test]
fn not_evaluated_sample_is_bounded_sorted_and_deterministic() {
    let limits = DetectionLimits::provisional_default().with_max_not_evaluated_records(2);
    let registry = RuleRegistry::approved(&limits).expect("approved registry");
    let ctx = context("PE");
    let mut deadline = NeverDeadline;
    let first = evaluate(&registry, &ctx, &limits, &mut deadline);
    let second = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(first, second);
    assert!(first.findings().is_empty());
    assert_eq!(first.not_evaluated_total(), 5);
    assert_eq!(first.not_evaluated().len(), 2);
    assert!(first.not_evaluated_truncated());
    assert_eq!(
        first
            .not_evaluated()
            .iter()
            .map(|record| record.rule_id().as_str())
            .collect::<Vec<_>>(),
        vec!["LT-INTEGRITY-0001", "LT-INTEGRITY-0002"]
    );
    assert!(
        first.not_evaluated().iter().all(
            |record| record.reason() == layertrace_detection::NotEvaluatedReason::RuleNotActive
        )
    );

    let no_sample_limits = limits.with_max_not_evaluated_records(0);
    let mut deadline = NeverDeadline;
    let no_sample = evaluate(&registry, &ctx, &no_sample_limits, &mut deadline);
    assert_eq!(no_sample.not_evaluated_total(), 5);
    assert!(no_sample.not_evaluated().is_empty());
    assert!(no_sample.not_evaluated_truncated());
    assert_eq!(
        no_sample.status(),
        layertrace_detection::EvaluationStatus::Failed
    );
    assert_eq!(
        no_sample.stop_reason(),
        Some(layertrace_detection::StopReason::NoValidRules)
    );
}

#[test]
fn status_ranks_are_stable_when_serialized() {
    // Frozen status order for report sorting: MATCH, INDETERMINATE, NO_MATCH,
    // NOT_APPLICABLE, EVALUATION_FAILED, PARTIAL.
    let statuses = [
        FindingStatus::Match,
        FindingStatus::Indeterminate,
        FindingStatus::NoMatch,
        FindingStatus::NotApplicable,
        FindingStatus::EvaluationFailed,
        FindingStatus::Partial,
    ];
    let mut sorted = statuses;
    sorted.sort();
    assert_eq!(sorted, statuses);
    assert_eq!(
        statuses.map(FindingStatus::as_str),
        [
            "MATCH",
            "INDETERMINATE",
            "NO_MATCH",
            "NOT_APPLICABLE",
            "EVALUATION_FAILED",
            "PARTIAL"
        ]
    );
    assert_eq!(
        RuleStatus::ApprovedPendingTestsAndBenignReview.as_str(),
        "APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW"
    );
}
