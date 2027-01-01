mod common;

use std::collections::BTreeSet;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AvailabilityReason, Condition, ConditionResultValue, DETECTION_FEATURE_MODEL_VERSION,
    DETECTION_RULE_SET_VERSION, DeadlineCheck, DetectionError, DetectionFinding, DetectionLimits,
    EvaluationOutcome, EvaluationStatus, ExpectedValue, FeatureAvailability, FeatureCatalog,
    FeatureContext, FeatureObservation, FeatureProvenance, FeatureRole, FeatureSourceLayer,
    FeatureValue, FindingClass, FindingStatus, MAX_FEATURE_COLLECTION_ITEMS,
    MAX_FEATURE_PAYLOAD_BYTES, MAX_FEATURE_STRING_BYTES, MonotonicDeadline, NeverDeadline,
    OFFICIAL_RULESET_SHA256, ObservationCompleteness, ObservationKind, ParserProvenanceStatus,
    PredicateOperator, RuleCategory, RuleCompatibility, RuleId, RuleProvenance, RuleRegistry,
    RuleSetProvenance, RuleSpec, RuleStatus, RuleValidationCode, Severity, StopReason,
    approved_rule_specs, evaluate, is_supported_feature_model_version, is_valid_sha256_hex,
    validate_rule_spec,
};
use serde_json::{Value, json};

fn run_with_custom_catalog(
    rule: RuleSpec,
    ctx: &FeatureContext,
    catalog: &FeatureCatalog,
    limits: &DetectionLimits,
) -> EvaluationOutcome {
    let registry =
        RuleRegistry::custom(vec![rule], catalog, limits).expect("valid custom registry");
    let mut deadline = NeverDeadline;
    evaluate(&registry, ctx, limits, &mut deadline)
}

fn run_default(rule: RuleSpec, ctx: &FeatureContext) -> EvaluationOutcome {
    run_with_custom_catalog(
        rule,
        ctx,
        &test_catalog(),
        &DetectionLimits::provisional_default(),
    )
}

fn custom_active(
    id: &str,
    formats: Vec<BinaryFormat>,
    required: Vec<&str>,
    condition: Condition,
) -> RuleSpec {
    active_rule(id, formats, required, condition)
}

fn assert_outcome_invariants(outcome: &EvaluationOutcome) {
    assert_eq!(outcome.results().len(), outcome.findings().len());
    assert_eq!(outcome.rules_evaluated(), outcome.results().len());
    assert_eq!(
        outcome.rules_total(),
        outcome.rules_evaluated() + outcome.not_evaluated_total()
    );
    assert!(outcome.rules_active() <= outcome.rules_total());
    assert!(outcome.work_units_used() <= outcome.work_budget_units());
    assert!(outcome.memory_peak_accounted_bytes() <= outcome.memory_budget_bytes());
    match outcome.status() {
        EvaluationStatus::Completed => {
            assert!(outcome.stop_reason().is_none());
            assert!(outcome.rules_active() > 0);
            assert!(!outcome.findings().is_empty());
        }
        EvaluationStatus::Partial => {
            assert!(outcome.stop_reason().is_some());
            assert!(outcome.rules_active() > 0);
        }
        EvaluationStatus::Failed => {
            assert_eq!(outcome.stop_reason(), Some(StopReason::NoValidRules));
            assert_eq!(outcome.rules_active(), 0);
            assert!(outcome.results().is_empty());
            assert!(outcome.findings().is_empty());
        }
    }
}

fn empty_context() -> FeatureContext {
    context("PE")
}

#[test]
fn official_registry_is_authoritative_pending_and_fails_no_valid_rules() {
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::approved(&limits).expect("official ruleset");
    assert!(registry.is_official());
    assert_eq!(registry.provenance(), RuleSetProvenance::OfficialBuiltIn);
    assert_eq!(registry.rule_set_version(), DETECTION_RULE_SET_VERSION);
    assert_eq!(registry.ruleset_digest(), OFFICIAL_RULESET_SHA256);
    assert_eq!(
        RuleRegistry::official_ruleset_sha256(),
        OFFICIAL_RULESET_SHA256
    );
    assert_eq!(registry.len(), 5);
    assert_eq!(registry.active_rule_count(), 0);
    assert!(registry.rules().iter().all(|rule| rule.status()
        == RuleStatus::ApprovedPendingTestsAndBenignReview
        && !rule.status().is_active()));
    assert!(
        approved_rule_specs()
            .iter()
            .all(|rule| rule.status() == RuleStatus::ApprovedPendingTestsAndBenignReview)
    );

    let mut ctx = context("PE");
    ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(
            ["PE_SECTION_OUT_OF_BOUNDS".to_string()]
                .into_iter()
                .collect(),
        ),
    )
    .unwrap();
    ctx.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .unwrap();
    ctx.insert_present(
        "pe.entry_point_in_parsed_sections",
        FeatureValue::Enum("OUTSIDE".to_string()),
    )
    .unwrap();
    ctx.insert_present(
        "binary.sections.rwx_descriptors",
        FeatureValue::StringSet(["desc".to_string()].into_iter().collect()),
    )
    .unwrap();

    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Failed);
    assert_eq!(outcome.stop_reason(), Some(StopReason::NoValidRules));
    assert_eq!(outcome.rules_total(), 5);
    assert_eq!(outcome.rules_active(), 0);
    assert_eq!(outcome.rules_evaluated(), 0);
    assert_eq!(outcome.not_evaluated_total(), 5);
    assert_eq!(outcome.not_evaluated().len(), 5);
    assert!(
        outcome.not_evaluated().iter().all(
            |record| record.reason() == layertrace_detection::NotEvaluatedReason::RuleNotActive
        )
    );
    assert_eq!(outcome.findings().len(), 0);
    assert_eq!(outcome.results().len(), 0);
    assert_eq!(outcome.work_units_used(), 0);
    assert_eq!(
        outcome.rule_set_provenance(),
        RuleSetProvenance::OfficialBuiltIn
    );
    assert_eq!(outcome.rule_set_version(), DETECTION_RULE_SET_VERSION);
    let roundtrip: EvaluationOutcome =
        serde_json::from_value(serde_json::to_value(&outcome).expect("serialize official outcome"))
            .expect("valid official outcome roundtrip");
    assert_eq!(roundtrip, outcome);
}

#[test]
fn custom_registry_cannot_impersonate_official_ruleset_or_activate_official_id() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let official_rules = approved_rule_specs();
    let official = &official_rules[0];

    // Building a custom RuleSpec with an official ID and ACTIVE status is
    // rejected by the custom registry (official IDs reserved).
    let impersonating_active = RuleSpec::new(
        official.rule_id().clone(),
        official.rule_version(),
        official.name(),
        official.description(),
        official.category(),
        official.supported_formats().to_vec(),
        official.required_features().to_vec(),
        official.condition().clone(),
        official.severity(),
        official.finding_class(),
        RuleStatus::Active,
        official.provenance().clone(),
        official.compatibility().clone(),
    );
    let error = RuleRegistry::custom(vec![impersonating_active.clone()], &catalog, &limits)
        .expect_err("official ID must be rejected in custom registry");
    match error {
        DetectionError::RuleValidation(report) => {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::OfficialRuleIdReserved)
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    // Standalone validation also rejects an official ID marked ACTIVE; the
    // current official ruleset is pending-only.
    let direct_report = validate_rule_spec(&impersonating_active, &FeatureCatalog::mvp(), &limits);
    assert!(
        direct_report
            .issues()
            .iter()
            .any(|issue| issue.code() == RuleValidationCode::OfficialRuleIdReserved)
    );

    // Deserialization cannot bypass the boundary: modified official JSON with
    // status ACTIVE and changed content is still rejected by custom registry.
    let mut official_value: Value = serde_json::to_value(official).expect("serialize official");
    official_value["status"] = json!("ACTIVE");
    official_value["name"] = json!("Tampered official rule");
    let deserialized: RuleSpec =
        serde_json::from_value(official_value).expect("deserialize RuleSpec DTO");
    assert_eq!(deserialized.status(), RuleStatus::Active);
    let error = RuleRegistry::custom(vec![deserialized], &catalog, &limits)
        .expect_err("deserialized official ID must be rejected");
    assert!(matches!(error, DetectionError::RuleValidation(_)));

    // Official constructor never accepts caller rules/catalog; remains pending.
    let official_registry = RuleRegistry::approved(&limits).expect("official registry");
    assert_eq!(official_registry.active_rule_count(), 0);
    assert!(
        official_registry
            .rules()
            .iter()
            .all(|rule| rule.status() == RuleStatus::ApprovedPendingTestsAndBenignReview)
    );

    // A custom non-official rule with the same condition gets custom identity
    // and can never be stamped with the official version/provenance.
    let custom_rule = custom_active(
        "LT-INTEGRITY-9001",
        vec![BinaryFormat::Pe],
        vec!["binary.parser_diagnostic_codes"],
        Condition::any(vec![
            Condition::all(vec![
                eq_enum("artifact.format", "PE"),
                predicate(
                    "binary.parser_diagnostic_codes",
                    PredicateOperator::SetContains,
                    ExpectedValue::scalar(FeatureValue::String(
                        "PE_SECTION_OUT_OF_BOUNDS".to_string(),
                    )),
                ),
            ]),
            Condition::all(vec![
                eq_enum("artifact.format", "ELF"),
                predicate(
                    "binary.parser_diagnostic_codes",
                    PredicateOperator::SetContains,
                    ExpectedValue::scalar(FeatureValue::String(
                        "ELF_SECTION_OUT_OF_BOUNDS".to_string(),
                    )),
                ),
            ]),
        ]),
    );
    // Ensure required feature list includes condition features (artifact.format
    // is required by condition; add it).
    let custom_rule = RuleSpec::new(
        custom_rule.rule_id().clone(),
        custom_rule.rule_version(),
        custom_rule.name(),
        custom_rule.description(),
        custom_rule.category(),
        custom_rule.supported_formats().to_vec(),
        vec![
            key("artifact.format"),
            key("binary.parser_diagnostic_codes"),
        ],
        custom_rule.condition().clone(),
        custom_rule.severity(),
        custom_rule.finding_class(),
        custom_rule.status(),
        custom_rule.provenance().clone(),
        custom_rule.compatibility().clone(),
    );
    let custom_registry =
        RuleRegistry::custom(vec![custom_rule], &catalog, &limits).expect("custom registry");
    assert_eq!(custom_registry.provenance(), RuleSetProvenance::Custom);
    assert!(!custom_registry.is_official());
    assert!(
        custom_registry
            .rule_set_version()
            .starts_with(layertrace_detection::CUSTOM_RULESET_VERSION_PREFIX)
    );
    assert_ne!(
        custom_registry.rule_set_version(),
        DETECTION_RULE_SET_VERSION
    );
    let mut ctx = context("PE");
    ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(
            ["PE_SECTION_OUT_OF_BOUNDS".to_string()]
                .into_iter()
                .collect(),
        ),
    )
    .unwrap();
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&custom_registry, &ctx, &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    assert_eq!(outcome.rule_set_provenance(), RuleSetProvenance::Custom);
    assert_eq!(
        outcome.rule_set_version(),
        custom_registry.rule_set_version()
    );
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Match);
    assert_eq!(finding.rule_id().as_str(), "LT-INTEGRITY-9001");
    assert_eq!(finding.rule_set_provenance(), RuleSetProvenance::Custom);
    assert_eq!(
        finding.rule_set_version(),
        custom_registry.rule_set_version()
    );
    assert!(
        serde_json::to_string(finding)
            .expect("json")
            .contains("\"rule_set_provenance\":\"CUSTOM\"")
    );
}

#[test]
fn empty_inactive_and_all_evaluation_states_obey_invariants() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let ctx = empty_context();

    // Empty custom registry -> Failed/NO_VALID_RULES.
    let empty = RuleRegistry::custom(vec![], &catalog, &limits).expect("empty custom registry");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&empty, &ctx, &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Failed);
    assert_eq!(outcome.stop_reason(), Some(StopReason::NoValidRules));
    assert_eq!(outcome.rules_total(), 0);
    assert_eq!(outcome.rules_active(), 0);
    assert_eq!(outcome.rules_evaluated(), 0);
    assert_eq!(outcome.not_evaluated_total(), 0);

    // Pending/inactive-only custom registry -> Failed/NO_VALID_RULES with
    // disclosure of every inactive rule.
    let inactive_registry = RuleRegistry::custom(
        vec![
            condition_rule(
                "LT-INTEGRITY-7001",
                RuleStatus::Disabled,
                vec![BinaryFormat::Pe],
                vec!["artifact.format"],
                eq_enum("artifact.format", "PE"),
            ),
            condition_rule(
                "LT-INTEGRITY-7002",
                RuleStatus::Proposed,
                vec![BinaryFormat::Pe],
                vec!["artifact.format"],
                eq_enum("artifact.format", "PE"),
            ),
        ],
        &catalog,
        &limits,
    )
    .expect("inactive custom registry");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&inactive_registry, &ctx, &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Failed);
    assert_eq!(outcome.stop_reason(), Some(StopReason::NoValidRules));
    assert_eq!(outcome.rules_total(), 2);
    assert_eq!(outcome.rules_active(), 0);
    assert_eq!(outcome.not_evaluated_total(), 2);
    assert_eq!(outcome.not_evaluated().len(), 2);
    assert!(
        outcome.not_evaluated().iter().all(
            |record| record.reason() == layertrace_detection::NotEvaluatedReason::RuleNotActive
        )
    );

    let active_rule = custom_active(
        "LT-INTEGRITY-7010",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        eq_bool("test.bool_a", true),
    );
    let active_registry =
        RuleRegistry::custom(vec![active_rule], &catalog, &limits).expect("active");

    // NO_MATCH -> Completed (valid active rule evaluated; no findings is NOT clean).
    let mut false_ctx = context("PE");
    false_ctx
        .insert_present("test.bool_a", FeatureValue::Bool(false))
        .unwrap();
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&active_registry, &false_ctx, &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    assert_eq!(outcome.stop_reason(), None);
    assert_eq!(outcome.rules_evaluated(), 1);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::NoMatch);

    // NOT_APPLICABLE -> Completed with NOT_APPLICABLE finding.
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&active_registry, &context("ELF"), &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::NotApplicable);

    // EVALUATION_FAILED -> Partial with explicit EvaluationError stop reason.
    let mut bad_type = context("PE");
    bad_type
        .insert_present("test.bool_a", FeatureValue::UInt(7))
        .unwrap();
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&active_registry, &bad_type, &limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::EvaluationError));
    assert_eq!(
        outcome.findings()[0].status(),
        FindingStatus::EvaluationFailed
    );

    // WORK_BUDGET stop -> Partial.
    let mut deadline = NeverDeadline;
    let budget_limits = limits.clone().with_work_budget_units(0);
    let outcome = evaluate(&active_registry, &ctx, &budget_limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(outcome.not_evaluated_total(), 1);

    // MAX_FINDINGS stop -> Partial.
    let mut deadline = NeverDeadline;
    let max_limits = limits.clone().with_max_findings(0);
    let outcome = evaluate(&active_registry, &ctx, &max_limits, &mut deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::MaxFindings));

    // Immediate-deadline stop -> Partial.
    struct Expired;
    impl DeadlineCheck for Expired {
        fn is_expired(&mut self) -> bool {
            true
        }
    }
    let mut expired = Expired;
    let outcome = evaluate(&active_registry, &ctx, &limits, &mut expired);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
}

#[test]
fn rule_id_category_tokens_and_mismatches_are_validated() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let cases = [
        (RuleCategory::FormatIntegrity, "INTEGRITY"),
        (RuleCategory::StructuralAnomaly, "STRUCT"),
        (RuleCategory::ImportExport, "IMPORT"),
        (RuleCategory::EntropyContent, "CONTENT"),
        (RuleCategory::CrossEvidence, "CROSS"),
        (RuleCategory::SimilarityContext, "SIM"),
    ];
    for (index, (category, token)) in cases.into_iter().enumerate() {
        assert_eq!(category.token(), token);
        assert_eq!(RuleCategory::from_token(token), Some(category));
        let rule = RuleSpec::new(
            RuleId::new(format!("LT-{token}-{:04}", 7100 + index)),
            1,
            "category rule",
            "category validation rule",
            category,
            vec![BinaryFormat::Pe],
            vec![key("artifact.format")],
            eq_enum("artifact.format", "PE"),
            Severity::Info,
            FindingClass::StructuralObservation,
            RuleStatus::Disabled,
            RuleProvenance::new("test", "test", "test"),
            RuleCompatibility::current(),
        );
        let report = validate_rule_spec(&rule, &catalog, &limits);
        assert!(report.is_valid(), "{token}: {report:?}");
    }
    assert_eq!(RuleCategory::from_token("BOGUS"), None);

    let wrong_token = RuleSpec::new(
        RuleId::new("LT-BOGUS-7200"),
        1,
        "bad category",
        "bad category rule",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Disabled,
        RuleProvenance::new("test", "test", "test"),
        RuleCompatibility::current(),
    );
    let report = validate_rule_spec(&wrong_token, &catalog, &limits);
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code() == RuleValidationCode::InvalidCategory)
    );

    let mismatch = RuleSpec::new(
        RuleId::new("LT-STRUCT-7201"),
        1,
        "mismatch",
        "mismatch category rule",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Disabled,
        RuleProvenance::new("test", "test", "test"),
        RuleCompatibility::current(),
    );
    let report = validate_rule_spec(&mismatch, &catalog, &limits);
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code() == RuleValidationCode::CategoryMismatch)
    );
}

#[test]
fn operand_literals_and_feature_context_payloads_are_bounded_and_work_scales() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    assert_eq!(limits.max_string_bytes(), MAX_FEATURE_STRING_BYTES);
    assert_eq!(limits.max_collection_items(), MAX_FEATURE_COLLECTION_ITEMS);
    assert_eq!(limits.max_payload_bytes(), MAX_FEATURE_PAYLOAD_BYTES);

    // Collection cardinality boundaries: below/equal/above 256.
    for (count, valid) in [(255usize, true), (256, true), (257, false)] {
        let values: Vec<FeatureValue> = (0..count as u64).map(FeatureValue::UInt).collect();
        let rule = custom_active(
            &format!("LT-INTEGRITY-{:04}", 7300 + count.min(3)),
            vec![BinaryFormat::Pe],
            vec!["test.uint"],
            predicate(
                "test.uint",
                PredicateOperator::InSet,
                ExpectedValue::values(values),
            ),
        );
        let report = validate_rule_spec(&rule, &catalog, &limits);
        assert_eq!(report.is_valid(), valid, "count={count}: {report:?}");
        if !valid {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::CollectionSizeLimitExceeded)
            );
            assert!(report.is_truncated());
        }
    }

    // String length boundaries: below/equal/above 4096.
    for (index, (length, valid)) in [(4095usize, true), (4096, true), (4097, false)]
        .into_iter()
        .enumerate()
    {
        let rule = custom_active(
            &format!("LT-INTEGRITY-{:04}", 7310 + index),
            vec![BinaryFormat::Pe],
            vec!["test.string"],
            predicate(
                "test.string",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::String("x".repeat(length))),
            ),
        );
        let report = validate_rule_spec(&rule, &catalog, &limits);
        assert_eq!(report.is_valid(), valid, "len={length}: {report:?}");
        if !valid {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::StringLengthLimitExceeded)
            );
        }
    }

    // Total condition payload boundary: 20 exact valid, 21 invalid.
    for (index, (len_a, len_b, valid)) in [(10usize, 10usize, true), (11usize, 10usize, false)]
        .into_iter()
        .enumerate()
    {
        let rule = custom_active(
            &format!("LT-INTEGRITY-{:04}", 7320 + index),
            vec![BinaryFormat::Pe],
            vec!["test.string"],
            predicate(
                "test.string",
                PredicateOperator::InSet,
                ExpectedValue::values(vec![
                    FeatureValue::String("a".repeat(len_a)),
                    FeatureValue::String("b".repeat(len_b)),
                ]),
            ),
        );
        let payload_limits = limits.clone().with_max_payload_bytes(20);
        let report = validate_rule_spec(&rule, &catalog, &payload_limits);
        assert_eq!(report.is_valid(), valid, "payload case {index}: {report:?}");
        if !valid {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::PayloadSizeLimitExceeded)
            );
        }
    }

    // Work scales with InSet cardinality (100 vs 200 values) and exhaustion
    // produces an explicit PARTIAL stop rather than MATCH/NO_MATCH.
    let mut ctx = context("PE");
    ctx.insert_present("test.uint", FeatureValue::UInt(99))
        .unwrap();
    let rule_100 = custom_active(
        "LT-INTEGRITY-7330",
        vec![BinaryFormat::Pe],
        vec!["test.uint"],
        predicate(
            "test.uint",
            PredicateOperator::InSet,
            ExpectedValue::values((0..100).map(FeatureValue::UInt).collect()),
        ),
    );
    let rule_200 = custom_active(
        "LT-INTEGRITY-7331",
        vec![BinaryFormat::Pe],
        vec!["test.uint"],
        predicate(
            "test.uint",
            PredicateOperator::InSet,
            ExpectedValue::values((0..200).map(FeatureValue::UInt).collect()),
        ),
    );
    let outcome_100 = run_with_custom_catalog(rule_100, &ctx, &catalog, &limits);
    let outcome_200 = run_with_custom_catalog(rule_200.clone(), &ctx, &catalog, &limits);
    assert_eq!(outcome_100.findings()[0].status(), FindingStatus::Match);
    assert_eq!(outcome_200.findings()[0].status(), FindingStatus::Match);
    assert_eq!(outcome_100.work_units_used(), 105);
    assert_eq!(outcome_200.work_units_used(), 205);
    assert_eq!(
        outcome_200.work_units_used() - outcome_100.work_units_used(),
        100
    );

    let tight_limits = limits.clone().with_work_budget_units(100);
    let stopped = run_with_custom_catalog(rule_200, &ctx, &catalog, &tight_limits);
    assert_outcome_invariants(&stopped);
    assert_eq!(stopped.status(), EvaluationStatus::Partial);
    assert_eq!(stopped.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(stopped.findings()[0].status(), FindingStatus::Partial);
    assert_ne!(stopped.findings()[0].status(), FindingStatus::Match);
    assert_ne!(stopped.findings()[0].status(), FindingStatus::NoMatch);
    assert_eq!(stopped.work_units_used(), 4);
    assert_eq!(stopped.work_units_unaccounted(), 0);
    assert_eq!(stopped.work_units_used(), 4);

    // Long string work is proportional to length and budget-limited.
    let mut string_ctx = context("PE");
    string_ctx
        .insert_present("test.string", FeatureValue::String("x".repeat(4096)))
        .unwrap();
    let short_rule = custom_active(
        "LT-INTEGRITY-7340",
        vec![BinaryFormat::Pe],
        vec!["test.string"],
        predicate(
            "test.string",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::String("x".to_string())),
        ),
    );
    let long_rule = custom_active(
        "LT-INTEGRITY-7341",
        vec![BinaryFormat::Pe],
        vec!["test.string"],
        predicate(
            "test.string",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::String("x".repeat(4096))),
        ),
    );
    let short_outcome = run_with_custom_catalog(short_rule, &string_ctx, &catalog, &limits);
    let long_outcome = run_with_custom_catalog(long_rule, &string_ctx, &catalog, &limits);
    assert_eq!(long_outcome.findings()[0].status(), FindingStatus::Match);
    assert!(long_outcome.work_units_used() > short_outcome.work_units_used() + 16);
    let tight_string = limits.clone().with_work_budget_units(5);
    let long_rule_stop = custom_active(
        "LT-INTEGRITY-7342",
        vec![BinaryFormat::Pe],
        vec!["test.string"],
        predicate(
            "test.string",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::String("x".repeat(4096))),
        ),
    );
    let stopped_string =
        run_with_custom_catalog(long_rule_stop, &string_ctx, &catalog, &tight_string);
    assert_eq!(stopped_string.status(), EvaluationStatus::Partial);
    assert_eq!(stopped_string.stop_reason(), Some(StopReason::WorkBudget));
    assert_ne!(stopped_string.findings()[0].status(), FindingStatus::Match);

    // FeatureContext value/collection/total payload bounds.
    let mut bounded_ctx = FeatureContext::new(ARTIFACT_SHA).expect("valid sha");
    assert!(
        bounded_ctx
            .insert_present(
                "test.string",
                FeatureValue::String("x".repeat(MAX_FEATURE_STRING_BYTES))
            )
            .is_ok()
    );
    let mut too_many = BTreeSet::new();
    for index in 0..=MAX_FEATURE_COLLECTION_ITEMS {
        too_many.insert(format!("s{index}"));
    }
    assert!(
        bounded_ctx
            .insert_present("test.set", FeatureValue::StringSet(too_many))
            .is_err()
    );
    let mut too_long_ctx = FeatureContext::new(ARTIFACT_SHA).expect("valid sha");
    assert!(
        too_long_ctx
            .insert_present(
                "test.string",
                FeatureValue::String("x".repeat(MAX_FEATURE_STRING_BYTES + 1))
            )
            .is_err()
    );

    let mut total_ctx = FeatureContext::new(ARTIFACT_SHA).expect("valid sha");
    let big = "x".repeat(4_000);
    let mut hit_total_limit = false;
    for index in 0..20 {
        match total_ctx.insert_present(
            format!("extra.key.{index}"),
            FeatureValue::String(big.clone()),
        ) {
            Ok(()) => {}
            Err(DetectionError::PayloadLimitExceeded(_)) => {
                hit_total_limit = true;
                break;
            }
            Err(other) => panic!("unexpected insert error: {other:?}"),
        }
    }
    assert!(hit_total_limit);
    assert!(total_ctx.total_payload_bytes() <= MAX_FEATURE_PAYLOAD_BYTES);
}

#[test]
fn artifact_sha_and_feature_model_version_are_strictly_validated() {
    let valid_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(is_valid_sha256_hex(valid_sha));
    assert!(is_supported_feature_model_version(
        DETECTION_FEATURE_MODEL_VERSION
    ));
    assert!(!is_supported_feature_model_version(
        "layertrace.detection.features.v99"
    ));
    for bad in [
        String::new(),
        "abc".to_string(),
        valid_sha.to_uppercase(),
        valid_sha[..63].to_string(),
        format!("{valid_sha}0"),
        format!("0x{}", &valid_sha[..62]),
        format!(" {valid_sha}"),
        "g".repeat(64),
    ] {
        assert!(
            is_valid_sha256_hex(&bad) == false,
            "bad sha accepted: {bad}"
        );
        assert!(matches!(
            FeatureContext::new(bad),
            Err(DetectionError::InvalidArtifactSha256(_))
        ));
    }
    let mut ctx = FeatureContext::new(valid_sha).expect("valid context");
    ctx.insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .unwrap();
    let serialized = serde_json::to_value(&ctx).expect("serialize");
    let roundtrip: FeatureContext = serde_json::from_value(serialized.clone()).expect("roundtrip");
    assert_eq!(roundtrip, ctx);

    let mut bad_sha = serialized.clone();
    bad_sha["artifact_sha256"] = json!("NOT-A-SHA");
    assert!(serde_json::from_value::<FeatureContext>(bad_sha).is_err());
    let mut bad_model = serialized.clone();
    bad_model["feature_model_version"] = json!("layertrace.detection.features.v99");
    assert!(serde_json::from_value::<FeatureContext>(bad_model).is_err());

    // Rule compatibility must reference the supported/current model version.
    let bad_compat = RuleSpec::new(
        RuleId::new("LT-INTEGRITY-7400"),
        1,
        "bad compat",
        "bad compatibility rule",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Disabled,
        RuleProvenance::new("test", "test", "test"),
        RuleCompatibility::new(
            layertrace_detection::DETECTION_ENGINE_VERSION,
            "layertrace.detection.features.v99",
        ),
    );
    let report = validate_rule_spec(
        &bad_compat,
        &FeatureCatalog::mvp(),
        &DetectionLimits::provisional_default(),
    );
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code() == RuleValidationCode::InvalidCompatibility)
    );
}

#[test]
fn direct_presence_contradictions_are_rejected_and_scope_is_explicit() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let cases = [
        Condition::all(vec![
            predicate(
                "test.bool_a",
                PredicateOperator::FeaturePresent,
                ExpectedValue::none(),
            ),
            Condition::not(predicate(
                "test.bool_a",
                PredicateOperator::FeaturePresent,
                ExpectedValue::none(),
            )),
        ]),
        Condition::all(vec![
            predicate(
                "test.bool_a",
                PredicateOperator::FeatureAbsent,
                ExpectedValue::none(),
            ),
            Condition::not(predicate(
                "test.bool_a",
                PredicateOperator::FeatureAbsent,
                ExpectedValue::none(),
            )),
        ]),
        Condition::all(vec![
            eq_bool("test.bool_a", true),
            Condition::not(eq_bool("test.bool_a", true)),
        ]),
        Condition::all(vec![
            predicate(
                "test.bool_a",
                PredicateOperator::FeaturePresent,
                ExpectedValue::none(),
            ),
            predicate(
                "test.bool_a",
                PredicateOperator::FeatureAbsent,
                ExpectedValue::none(),
            ),
        ]),
    ];
    for (index, condition) in cases.into_iter().enumerate() {
        let rule = custom_active(
            &format!("LT-INTEGRITY-{:04}", 7420 + index),
            vec![BinaryFormat::Pe],
            vec!["test.bool_a"],
            condition,
        );
        let report = validate_rule_spec(&rule, &catalog, &limits);
        assert!(
            report
                .issues()
                .iter()
                .any(|issue| issue.code() == RuleValidationCode::ContradictoryDefinition),
            "case {index}: {report:?}"
        );
    }

    // NOT Present AND NOT Absent is consistent ("unknown/missing") and not a
    // direct contradiction.
    let consistent = custom_active(
        "LT-INTEGRITY-7430",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        Condition::all(vec![
            Condition::not(predicate(
                "test.bool_a",
                PredicateOperator::FeaturePresent,
                ExpectedValue::none(),
            )),
            Condition::not(predicate(
                "test.bool_a",
                PredicateOperator::FeatureAbsent,
                ExpectedValue::none(),
            )),
        ]),
    );
    let report = validate_rule_spec(&consistent, &catalog, &limits);
    assert!(report.is_valid(), "{report:?}");
}

#[test]
fn feature_roles_reject_identity_and_metadata_only_predicates() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let role = |key_name: &str| catalog.spec_by_key(key_name).expect("spec").role();
    assert_eq!(role("artifact.format"), FeatureRole::PredicateEligible);
    assert_eq!(role("artifact.sha256"), FeatureRole::IdentityOnly);
    assert_eq!(role("pe.section_alignment"), FeatureRole::MetadataOnly);
    assert_eq!(role("pe.file_alignment"), FeatureRole::MetadataOnly);
    assert_eq!(role("pe.entry_point_rva"), FeatureRole::MetadataOnly);
    assert_eq!(
        role("pe.sections.parsed_complete"),
        FeatureRole::MetadataOnly
    );
    assert_eq!(
        role("binary.sections.parse_complete"),
        FeatureRole::MetadataOnly
    );
    assert_eq!(
        role("macho.load_commands_complete"),
        FeatureRole::MetadataOnly
    );
    assert_eq!(
        role("pe.alignment_relation_inconsistent"),
        FeatureRole::PredicateEligible
    );
    assert_eq!(
        role("pe.entry_point_in_parsed_sections"),
        FeatureRole::PredicateEligible
    );
    assert_eq!(
        role("binary.sections.rwx_descriptors"),
        FeatureRole::PredicateEligible
    );
    assert_eq!(role("macho.encrypted"), FeatureRole::PredicateEligible);

    let disallowed = [
        (
            "LT-INTEGRITY-7501",
            BinaryFormat::Pe,
            "artifact.sha256",
            ExpectedValue::scalar(FeatureValue::String(ARTIFACT_SHA.to_string())),
        ),
        (
            "LT-INTEGRITY-7502",
            BinaryFormat::Pe,
            "pe.section_alignment",
            ExpectedValue::scalar(FeatureValue::UInt(0x1000)),
        ),
        (
            "LT-INTEGRITY-7503",
            BinaryFormat::Pe,
            "pe.sections.parsed_complete",
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        ),
        (
            "LT-INTEGRITY-7504",
            BinaryFormat::Pe,
            "binary.sections.parse_complete",
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        ),
        (
            "LT-INTEGRITY-7505",
            BinaryFormat::MachO,
            "macho.load_commands_complete",
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        ),
    ];
    for (id, format, feature, expected) in disallowed {
        let rule = active_rule(
            id,
            vec![format],
            vec![feature],
            predicate(feature, PredicateOperator::Eq, expected),
        );
        let report = validate_rule_spec(&rule, &catalog, &limits);
        assert!(
            report
                .issues()
                .iter()
                .any(|issue| issue.code() == RuleValidationCode::FeatureNotPredicateEligible)
        );
    }

    // Metadata-only features may still be declared required inputs while the
    // predicate uses a predicate-eligible feature.
    let allowed = active_rule(
        "LT-INTEGRITY-7506",
        vec![BinaryFormat::Pe],
        vec!["artifact.format", "pe.section_alignment"],
        eq_enum("artifact.format", "PE"),
    );
    assert!(validate_rule_spec(&allowed, &catalog, &limits).is_valid());

    // All five official rules remain valid under role enforcement.
    for rule in approved_rule_specs() {
        assert!(
            validate_rule_spec(&rule, &catalog, &limits).is_valid(),
            "official rule failed: {}",
            rule.rule_id()
        );
    }
}

#[test]
fn provenance_invariants_are_enforced_and_parser_version_stays_null() {
    let valid = FeatureProvenance::new(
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
    assert_eq!(valid.parser_version(), None);
    assert_eq!(valid.reproducible(), true);
    let encoded = serde_json::to_value(&valid).expect("serialize provenance");
    assert!(encoded["parser_version"].is_null());
    assert_eq!(encoded["artifact_sha256"], json!(ARTIFACT_SHA));
    let decoded: FeatureProvenance = serde_json::from_value(encoded.clone()).expect("roundtrip");
    assert_eq!(decoded, valid);

    let invalid_calls: Vec<Result<FeatureProvenance, DetectionError>> = vec![
        FeatureProvenance::new(
            "bad-sha",
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "other-component",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            None,
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("elf".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            "layertrace.detection.features.v99",
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            Some("should_not_be_present".to_string()),
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Derived,
            None,
            true,
        ),
        FeatureProvenance::new(
            ARTIFACT_SHA,
            "layertrace-binary-analysis",
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Parsed,
            None,
            false,
        ),
    ];
    for (index, result) in invalid_calls.into_iter().enumerate() {
        assert!(
            matches!(result, Err(DetectionError::InvalidProvenance(_))),
            "invalid provenance case {index} unexpectedly accepted: {result:?}"
        );
    }

    let mut tampered = encoded.clone();
    tampered["parser_version"] = json!("fabricated-parser-9.9");
    assert!(serde_json::from_value::<FeatureProvenance>(tampered).is_err());

    // Context requires provenance artifact identity to match context identity.
    let other_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let other_prov = FeatureProvenance::new(
        other_sha,
        "layertrace-binary-analysis",
        Some(BinaryFormat::Pe),
        Some("pe".to_string()),
        "0.2.0",
        ParserProvenanceStatus::NotIndependentlyVersioned,
        DETECTION_FEATURE_MODEL_VERSION,
        FeatureSourceLayer::RootBinaryAnalysis,
        ObservationKind::Parsed,
        None,
        true,
    )
    .expect("provenance valid for other sha");
    let mut ctx = FeatureContext::new(ARTIFACT_SHA).expect("context");
    let observation = FeatureObservation::new(
        key("test.bool_a"),
        FeatureAvailability::Present(FeatureValue::Bool(true)),
        ObservationCompleteness::Complete,
        Some(other_prov),
    );
    assert!(matches!(
        ctx.insert_observation(observation),
        Err(DetectionError::InvalidProvenance(_))
    ));

    let mut matching_ctx = context("PE");
    let observation = FeatureObservation::new(
        key("test.bool_a"),
        FeatureAvailability::Present(FeatureValue::Bool(true)),
        ObservationCompleteness::Complete,
        Some(valid.clone()),
    );
    matching_ctx
        .insert_observation(observation)
        .expect("matching provenance");
    let rule = custom_active(
        "LT-INTEGRITY-7600",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        eq_bool("test.bool_a", true),
    );
    let outcome = run_default(rule, &matching_ctx);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
    let cond_prov = outcome.findings()[0].condition_results()[0]
        .provenance()
        .expect("provenance propagated");
    assert_eq!(cond_prov.artifact_sha256(), ARTIFACT_SHA);
    assert_eq!(cond_prov.parser_version(), None);
    assert_eq!(cond_prov.reproducible(), true);

    // Finding deserialization also rejects condition provenance that is bound
    // to a different artifact identity.
    let mut finding_value =
        serde_json::to_value(&outcome.findings()[0]).expect("serialize finding with provenance");
    finding_value["condition_results"][0]["provenance"]["artifact_sha256"] =
        json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert!(serde_json::from_value::<DetectionFinding>(finding_value).is_err());
}

#[test]
fn finding_deserialization_rejects_tampered_or_malformed_identity() {
    let rule = custom_active(
        "LT-INTEGRITY-7700",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        eq_bool("test.bool_a", true),
    );
    let mut ctx = context("PE");
    ctx.insert_present("test.bool_a", FeatureValue::Bool(true))
        .unwrap();
    let outcome = run_default(rule, &ctx);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.finding_id(), finding.computed_id());
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    let serialized = serde_json::to_value(finding).expect("serialize finding");
    let decoded: DetectionFinding =
        serde_json::from_value(serialized.clone()).expect("valid finding roundtrip");
    assert_eq!(&decoded, finding);
    let outcome_roundtrip: EvaluationOutcome =
        serde_json::from_value(serde_json::to_value(&outcome).expect("serialize outcome"))
            .expect("valid outcome roundtrip");
    assert_eq!(outcome_roundtrip, outcome);

    let mut mutations: Vec<(&str, Value)> = Vec::new();
    let mut m = serialized.clone();
    m["finding_id"] = json!(format!("df-{}", "0".repeat(64)));
    mutations.push(("tampered id", m));

    let mut m = serialized.clone();
    m["status"] = json!("NO_MATCH");
    mutations.push(("modified status", m));

    let mut m = serialized.clone();
    m["rule_name"] = json!("modified rule name");
    mutations.push(("modified content", m));

    let mut m = serialized.clone();
    m.as_object_mut().unwrap().remove("finding_id");
    mutations.push(("missing id", m));

    let mut m = serialized.clone();
    m["finding_id"] = json!("df-not-a-valid-hex-id");
    mutations.push(("malformed id", m));

    let mut m = serialized.clone();
    m["artifact_sha256"] = json!("not-a-sha");
    mutations.push(("malformed artifact sha", m));

    let mut m = serialized.clone();
    m["feature_model_version"] = json!("layertrace.detection.features.v99");
    mutations.push(("unsupported feature model", m));

    let mut m = serialized.clone();
    m["rule_set_provenance"] = json!("OFFICIAL_BUILT_IN");
    mutations.push(("custom finding claiming official provenance", m));

    let mut m = serialized.clone();
    m["rule_set_version"] = json!(DETECTION_RULE_SET_VERSION);
    mutations.push(("custom finding claiming official version", m));

    for (name, mutated) in mutations {
        assert!(
            serde_json::from_value::<DetectionFinding>(mutated.clone()).is_err(),
            "mutation '{name}' should be rejected"
        );
        let mut outcome_value = serde_json::to_value(&outcome).expect("outcome value");
        outcome_value["findings"][0] = mutated;
        assert!(
            serde_json::from_value::<EvaluationOutcome>(outcome_value).is_err(),
            "outcome with mutation '{name}' should be rejected"
        );
    }

    // Outcome-level tampering is also rejected: state/stop/count invariants,
    // identity binding and nested result/finding consistency are validated.
    let outcome_value = serde_json::to_value(&outcome).expect("outcome value");
    let outcome_mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "outcome claiming official provenance",
            Box::new(|value| value["rule_set_provenance"] = json!("OFFICIAL_BUILT_IN")),
        ),
        (
            "outcome claiming official version",
            Box::new(|value| {
                value["rule_set_version"] = json!(DETECTION_RULE_SET_VERSION);
            }),
        ),
        (
            "outcome status without stop reason",
            Box::new(|value| value["status"] = json!("PARTIAL")),
        ),
        (
            "outcome rules_evaluated mismatch",
            Box::new(|value| value["rules_evaluated"] = json!(0)),
        ),
        (
            "outcome rule count mismatch",
            Box::new(|value| value["rules_total"] = json!(2)),
        ),
        (
            "outcome work beyond budget",
            Box::new(|value| {
                let budget = value["work_budget_units"].as_u64().expect("budget");
                value["work_units_used"] = json!(budget + 1);
            }),
        ),
        (
            "outcome result identity tampering",
            Box::new(|value| {
                value["results"][0]["rule_set_version"] = json!(DETECTION_RULE_SET_VERSION);
            }),
        ),
        (
            "outcome finding identity mismatch",
            Box::new(|value| {
                value["findings"][0]["artifact_sha256"] =
                    json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
            }),
        ),
    ];
    for (name, mutate) in outcome_mutations {
        let mut tampered = outcome_value.clone();
        mutate(&mut tampered);
        assert!(
            serde_json::from_value::<EvaluationOutcome>(tampered).is_err(),
            "outcome mutation '{name}' should be rejected"
        );
    }
}

#[test]
fn work_memory_accounting_and_diagnostic_limits_are_complete_and_bounded() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();

    // Finalization work failure is disclosed as unaccounted instead of
    // overrunning the budget or hiding the performed PARTIAL construction.
    let rule = custom_active(
        "LT-INTEGRITY-7800",
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let registry = RuleRegistry::custom(vec![rule], &catalog, &limits).expect("registry");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(
        &registry,
        &empty_context(),
        &limits.clone().with_work_budget_units(3),
        &mut deadline,
    );
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(outcome.work_units_used(), 3);
    assert_eq!(outcome.work_units_unaccounted(), 1);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Partial);

    // Large canonical payload (256 x 200-byte strings) consumes additional
    // canonicalization work proportional to payload, not constant.
    let mut strings = BTreeSet::new();
    let mut expected_strings = Vec::new();
    for index in 0..256 {
        let item = format!("s{index:03}{}", "x".repeat(196));
        strings.insert(item.clone());
        expected_strings.push(item);
    }
    let mut set_ctx = context("PE");
    set_ctx
        .insert_present("test.set", FeatureValue::StringSet(strings))
        .unwrap();
    let large_set_rule = custom_active(
        "LT-INTEGRITY-7801",
        vec![BinaryFormat::Pe],
        vec!["test.set"],
        predicate(
            "test.set",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(expected_strings),
        ),
    );
    let small_set_rule = custom_active(
        "LT-INTEGRITY-7802",
        vec![BinaryFormat::Pe],
        vec!["test.set"],
        predicate(
            "test.set",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["a".to_string()]),
        ),
    );
    let large_outcome = run_with_custom_catalog(large_set_rule, &set_ctx, &catalog, &limits);
    let small_outcome = run_with_custom_catalog(small_set_rule, &set_ctx, &catalog, &limits);
    assert_eq!(large_outcome.findings()[0].status(), FindingStatus::Match);
    assert!(large_outcome.work_units_used() > small_outcome.work_units_used() + 250);

    // Memory accounting scales with inspected feature payload: the cached
    // observation bytes of a large set are substantially higher, and a tight
    // budget stops the large-set evaluation while the small one completes.
    let small_set_rule = custom_active(
        "LT-INTEGRITY-7803",
        vec![BinaryFormat::Pe],
        vec!["test.set"],
        predicate(
            "test.set",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["a".to_string()]),
        ),
    );
    let mut tiny_ctx = context("PE");
    tiny_ctx
        .insert_present(
            "test.set",
            FeatureValue::StringSet(["a".to_string()].into_iter().collect()),
        )
        .unwrap();
    let mut big_items = BTreeSet::new();
    big_items.insert("a".to_string());
    for index in 0..99 {
        big_items.insert(format!("item-{index:03}-{}", "y".repeat(100)));
    }
    let mut big_ctx = context("PE");
    big_ctx
        .insert_present("test.set", FeatureValue::StringSet(big_items))
        .unwrap();
    let small_mem = run_with_custom_catalog(small_set_rule.clone(), &tiny_ctx, &catalog, &limits);
    let big_mem = run_with_custom_catalog(small_set_rule.clone(), &big_ctx, &catalog, &limits);
    assert_eq!(small_mem.status(), EvaluationStatus::Completed);
    assert_eq!(big_mem.status(), EvaluationStatus::Completed);
    assert!(
        big_mem.memory_peak_accounted_bytes() > small_mem.memory_peak_accounted_bytes() + 10_000
    );
    let tight_mem_limits = limits.clone().with_memory_budget_bytes(5_000);
    let tiny_under_tight = run_with_custom_catalog(
        small_set_rule.clone(),
        &tiny_ctx,
        &catalog,
        &tight_mem_limits,
    );
    assert_eq!(tiny_under_tight.status(), EvaluationStatus::Completed);
    let big_under_tight =
        run_with_custom_catalog(small_set_rule, &big_ctx, &catalog, &tight_mem_limits);
    assert_eq!(big_under_tight.status(), EvaluationStatus::Partial);
    assert_eq!(
        big_under_tight.stop_reason(),
        Some(StopReason::MemoryBudget)
    );
    assert!(big_under_tight.memory_peak_accounted_bytes() <= 5_000);

    // Not-evaluated sample records are memory-accounted; budget 0 omits them
    // transparently with exact total + truncation flag.
    let inactive_rules = vec![
        condition_rule(
            "LT-INTEGRITY-7810",
            RuleStatus::Disabled,
            vec![BinaryFormat::Pe],
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        ),
        condition_rule(
            "LT-INTEGRITY-7811",
            RuleStatus::Disabled,
            vec![BinaryFormat::Pe],
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        ),
    ];
    let inactive_registry =
        RuleRegistry::custom(inactive_rules, &catalog, &limits).expect("inactive");
    let mut deadline = NeverDeadline;
    let charged_outcome = evaluate(
        &inactive_registry,
        &empty_context(),
        &limits.clone().with_memory_budget_bytes(500),
        &mut deadline,
    );
    assert_eq!(charged_outcome.status(), EvaluationStatus::Failed);
    assert_eq!(charged_outcome.not_evaluated_total(), 2);
    assert_eq!(charged_outcome.not_evaluated().len(), 2);
    assert!(charged_outcome.memory_peak_accounted_bytes() > 0);
    assert!(charged_outcome.memory_peak_accounted_bytes() <= 500);

    let mut deadline = NeverDeadline;
    let zero_memory_outcome = evaluate(
        &inactive_registry,
        &empty_context(),
        &limits.clone().with_memory_budget_bytes(0),
        &mut deadline,
    );
    assert_eq!(zero_memory_outcome.status(), EvaluationStatus::Failed);
    assert_eq!(zero_memory_outcome.not_evaluated_total(), 2);
    assert!(zero_memory_outcome.not_evaluated().is_empty());
    assert!(zero_memory_outcome.not_evaluated_truncated());
    assert_eq!(zero_memory_outcome.memory_peak_accounted_bytes(), 0);

    // Diagnostic count/payload limits truncate deterministically with flag.
    let bad = RuleSpec::new(
        RuleId::new("BAD-ID"),
        0,
        "",
        "",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::None],
        vec![key("test.bool_a")],
        Condition::all(vec![]),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        RuleProvenance::new("", "", ""),
        RuleCompatibility::new("wrong", "wrong"),
    );
    let tiny_diag = limits.clone().with_max_diagnostics(2);
    let report_a = validate_rule_spec(&bad, &catalog, &tiny_diag);
    let report_b = validate_rule_spec(&bad, &catalog, &tiny_diag);
    assert_eq!(report_a, report_b);
    assert!(!report_a.is_valid());
    assert!(report_a.is_truncated());
    assert!(report_a.issues().len() <= 2);
    let serialized = serde_json::to_value(&report_a).expect("serialize report");
    assert_eq!(serialized["truncated"], json!(true));

    let zero_diag = limits.clone().with_max_diagnostics(0);
    let report = validate_rule_spec(&bad, &catalog, &zero_diag);
    assert!(!report.is_valid());
    assert!(report.is_truncated());
    assert!(report.issues().is_empty());

    let tiny_bytes = limits.clone().with_max_diagnostic_bytes(1);
    let report = validate_rule_spec(&bad, &catalog, &tiny_bytes);
    assert!(!report.is_valid());
    assert!(report.is_truncated());

    // Deep/wide over-limit AST validation stops at the structural limit rather
    // than walking/path-building the entire invalid structure.
    let mut deep = eq_bool("test.bool_a", true);
    for _ in 0..2_000 {
        deep = Condition::not(deep);
    }
    let deep_rule = custom_active(
        "LT-INTEGRITY-7820",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        deep,
    );
    let report = validate_rule_spec(&deep_rule, &catalog, &limits);
    assert!(!report.is_valid());
    assert!(report.is_truncated());
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code() == RuleValidationCode::EvaluationDepthLimitExceeded)
    );
    assert!(report.issues().len() <= 2);
    assert!(serde_json::to_string(&report).expect("json").len() < 4_096);

    let wide = Condition::all((0..1_000).map(|_| eq_bool("test.bool_a", true)).collect());
    let wide_rule = custom_active(
        "LT-INTEGRITY-7821",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        wide,
    );
    let report = validate_rule_spec(&wide_rule, &catalog, &limits);
    assert!(report.is_truncated());
    assert!(
        report
            .issues()
            .iter()
            .any(|issue| issue.code() == RuleValidationCode::ConditionCountLimitExceeded)
    );

    // Extremely wide ASTs are rejected from pending-node count before pushing
    // the full child list onto the validation stack.
    let very_wide = Condition::all((0..20_000).map(|_| eq_bool("test.bool_a", true)).collect());
    let very_wide_rule = custom_active(
        "LT-INTEGRITY-7822",
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        very_wide,
    );
    let report = validate_rule_spec(&very_wide_rule, &catalog, &limits);
    assert!(!report.is_valid());
    assert!(report.is_truncated());
    assert_eq!(report.issues().len(), 1);
    assert_eq!(
        report.issues()[0].code(),
        RuleValidationCode::ConditionCountLimitExceeded
    );
    assert!(serde_json::to_string(&report).expect("json").len() < 4_096);

    // Rule-count over-limit stops before validating every member rule.
    let many_rules: Vec<RuleSpec> = (0..100)
        .map(|index| {
            RuleSpec::new(
                RuleId::new(format!("LT-INTEGRITY-{:04}", 7900 + index)),
                1,
                "",
                "desc",
                RuleCategory::FormatIntegrity,
                vec![BinaryFormat::Pe],
                vec![key("test.bool_a")],
                eq_bool("test.bool_a", true),
                Severity::Info,
                FindingClass::StructuralObservation,
                RuleStatus::Disabled,
                RuleProvenance::new("test", "test", "test"),
                RuleCompatibility::current(),
            )
        })
        .collect();
    let error = RuleRegistry::custom(many_rules, &catalog, &limits.with_max_rules(1))
        .expect_err("rule count limit");
    match error {
        DetectionError::RuleValidation(report) => {
            assert!(report.is_truncated());
            assert_eq!(report.issues().len(), 1);
            assert_eq!(
                report.issues()[0].code(),
                RuleValidationCode::RuleCountLimitExceeded
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn monotonic_deadline_and_strict_registry_semantics_are_explicit() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let mut expired = MonotonicDeadline::new(0);
    assert!(expired.is_expired());
    let mut future = MonotonicDeadline::from_limits(&limits);
    assert!(!future.is_expired());

    let rule = custom_active(
        "LT-INTEGRITY-7950",
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let registry = RuleRegistry::custom(vec![rule.clone()], &catalog, &limits).expect("registry");
    let ctx = empty_context();
    let mut zero_deadline = MonotonicDeadline::new(0);
    let outcome = evaluate(&registry, &ctx, &limits, &mut zero_deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        layertrace_detection::NotEvaluatedReason::Deadline
    );

    let mut production_like_deadline = MonotonicDeadline::new(60_000);
    let outcome = evaluate(&registry, &ctx, &limits, &mut production_like_deadline);
    assert_outcome_invariants(&outcome);
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);

    // Strict all-or-nothing custom registry: invalid member blocks set; no
    // partial registry is returned; valid set alone registers deterministically.
    let invalid = RuleSpec::new(
        RuleId::new("BAD-ID"),
        0,
        "",
        "",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("test.bool_a")],
        eq_bool("test.bool_a", true),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Disabled,
        RuleProvenance::new("", "", ""),
        RuleCompatibility::current(),
    );
    let error = RuleRegistry::custom(vec![invalid, rule.clone()], &catalog, &limits)
        .expect_err("strict registry must reject mixed valid/invalid set");
    match error {
        DetectionError::RuleValidation(report) => assert!(!report.is_valid()),
        other => panic!("unexpected error: {other:?}"),
    }
    let valid_registry = RuleRegistry::custom(vec![rule], &catalog, &limits).expect("valid");
    assert_eq!(valid_registry.len(), 1);
}

#[test]
fn partial_collections_remain_unknown_across_collection_operators() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let partial_set = FeatureValue::StringSet(
        ["a".to_string(), "b".to_string(), "c".to_string()]
            .into_iter()
            .collect(),
    );
    for (index, (operator, expected)) in [
        (PredicateOperator::CountAtLeast, ExpectedValue::count(1)),
        (PredicateOperator::CountAtMost, ExpectedValue::count(0)),
        (PredicateOperator::CountEquals, ExpectedValue::count(3)),
        (
            PredicateOperator::SetContains,
            ExpectedValue::scalar(FeatureValue::String("a".to_string())),
        ),
        (
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["a".to_string()]),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let rule = custom_active(
            &format!("LT-INTEGRITY-{:04}", 7980 + index),
            vec![BinaryFormat::Pe],
            vec!["binary.sections.rwx_descriptors"],
            predicate("binary.sections.rwx_descriptors", operator, expected),
        );
        let mut ctx = context("PE");
        ctx.insert_observation(
            FeatureObservation::present(
                key("binary.sections.rwx_descriptors"),
                partial_set.clone(),
            )
            .partial(),
        )
        .unwrap();
        let outcome = run_with_custom_catalog(rule, &ctx, &catalog, &limits);
        let finding = &outcome.findings()[0];
        assert_eq!(finding.status(), FindingStatus::Indeterminate);
        let condition = &finding.condition_results()[0];
        assert_eq!(condition.result(), ConditionResultValue::Unknown);
        assert_eq!(
            condition.availability_reason(),
            Some(AvailabilityReason::SilentPartialCap)
        );
        assert_eq!(condition.actual_value(), None);
    }
}
