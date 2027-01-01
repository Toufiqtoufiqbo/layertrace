mod common;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AvailabilityReason, Condition, DetectionError, DetectionLimits, ExpectedValue, FeatureCatalog,
    FeatureContext, FeatureValue, FindingClass, NeverDeadline, PredicateOperator, RuleCategory,
    RuleCompatibility, RuleId, RuleProvenance, RuleRegistry, RuleSpec, RuleStatus,
    RuleValidationCode, RuleValidationReport, Severity, approved_rule_specs, evaluate,
    validate_rule_spec,
};

fn provenance() -> RuleProvenance {
    RuleProvenance::new("test", "test rationale", "test review basis")
}

fn compatibility() -> RuleCompatibility {
    RuleCompatibility::current()
}

struct RuleArgs<'a> {
    id: &'a str,
    version: u32,
    name: &'a str,
    description: &'a str,
    formats: Vec<BinaryFormat>,
    required: Vec<&'a str>,
    condition: Option<Condition>,
    status: RuleStatus,
}

impl Default for RuleArgs<'_> {
    fn default() -> Self {
        Self {
            id: "LT-INTEGRITY-9001",
            version: 1,
            name: "name",
            description: "description",
            formats: vec![BinaryFormat::Pe],
            required: vec!["artifact.format"],
            condition: None,
            status: RuleStatus::Active,
        }
    }
}

fn rule(args: RuleArgs<'_>) -> RuleSpec {
    RuleSpec::new(
        RuleId::new(args.id),
        args.version,
        args.name,
        args.description,
        RuleCategory::FormatIntegrity,
        args.formats,
        args.required.into_iter().map(key).collect(),
        args.condition.expect("test rule condition"),
        Severity::Info,
        FindingClass::StructuralObservation,
        args.status,
        provenance(),
        compatibility(),
    )
}

#[test]
fn valid_rule_passes_validation_and_registry() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let spec = active_rule(
        "LT-INTEGRITY-9001",
        vec![BinaryFormat::Pe],
        vec!["artifact.format", "pe.encrypted"],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("macho.encrypted", true),
        ]),
    );
    // macho.encrypted is not supported for PE, so build a valid one instead.
    let valid = active_rule(
        "LT-INTEGRITY-9001",
        vec![BinaryFormat::Pe],
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
        ]),
    );
    assert!(!validate_rule_spec(&spec, &catalog, &limits).is_empty());
    assert!(validate_rule_spec(&valid, &catalog, &limits).is_empty());
    let registry = RuleRegistry::custom(vec![valid], &catalog, &limits).expect("valid registry");
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.active_rule_count(), 1);
}

#[test]
fn invalid_rule_ids_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    for bad in [
        "",
        "LT-INTEGRITY-1",
        "LT-INTEGRITY-00001",
        "BAD-TEST-0001",
        "lt-TEST-0001",
        "LT-123-0001",
    ] {
        let spec = rule(RuleArgs {
            id: bad,
            formats: vec![BinaryFormat::Pe],
            required: vec!["artifact.format"],
            condition: Some(eq_enum("artifact.format", "PE")),
            ..Default::default()
        });
        let issues = validate_rule_spec(&spec, &catalog, &limits);
        assert!(
            issues
                .iter()
                .any(|issue| issue.code() == RuleValidationCode::InvalidRuleId),
            "rule id '{bad}' should be invalid: {issues:?}"
        );
    }
}

#[test]
fn duplicate_rule_ids_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let make = || {
        active_rule(
            "LT-INTEGRITY-9001",
            vec![BinaryFormat::Pe],
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        )
    };
    let error = RuleRegistry::custom(vec![make(), make()], &catalog, &limits)
        .expect_err("duplicate id must fail");
    match error {
        DetectionError::RuleValidation(report) => {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::DuplicateRuleId)
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn invalid_version_missing_name_and_description_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let base = rule(RuleArgs {
        id: "LT-INTEGRITY-9002",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    let zero_version = RuleSpec::new(
        RuleId::new("LT-INTEGRITY-9002"),
        0,
        "name",
        "description",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        provenance(),
        compatibility(),
    );
    assert!(
        validate_rule_spec(&zero_version, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::InvalidRuleVersion)
    );

    let empty_name = rule(RuleArgs {
        id: "LT-INTEGRITY-9002",
        name: "   ",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&empty_name, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptyName)
    );
    let empty_desc = rule(RuleArgs {
        id: "LT-INTEGRITY-9002",
        description: "",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&empty_desc, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptyDescription)
    );
    assert!(
        !validate_rule_spec(&base, &catalog, &limits)
            .iter()
            .any(|i| matches!(
                i.code(),
                RuleValidationCode::InvalidRuleVersion
                    | RuleValidationCode::EmptyName
                    | RuleValidationCode::EmptyDescription
            ))
    );
}

#[test]
fn empty_conditions_and_empty_all_any_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    for condition in [Condition::All(vec![]), Condition::Any(vec![])] {
        let spec = rule(RuleArgs {
            id: "LT-INTEGRITY-0003",
            formats: vec![BinaryFormat::Pe],
            required: vec!["artifact.format"],
            condition: Some(condition),
            ..Default::default()
        });
        assert!(
            validate_rule_spec(&spec, &catalog, &limits)
                .iter()
                .any(|i| i.code() == RuleValidationCode::EmptyCondition)
        );
    }
}

#[test]
fn unsupported_and_missing_formats_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let empty_formats = rule(RuleArgs {
        id: "LT-INTEGRITY-0004",
        formats: vec![],
        required: vec!["artifact.format"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&empty_formats, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptySupportedFormats)
    );
    let none_format = rule(RuleArgs {
        id: "LT-INTEGRITY-0004",
        formats: vec![BinaryFormat::None],
        required: vec!["artifact.format"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&none_format, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::UnsupportedFormat)
    );
    let format_mismatch = rule(RuleArgs {
        id: "LT-INTEGRITY-0004",
        formats: vec![BinaryFormat::Elf],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(Condition::all(vec![
            eq_enum("artifact.format", "ELF"),
            eq_bool("pe.alignment_relation_inconsistent", true),
        ])),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&format_mismatch, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::FormatFeatureMismatch)
    );
}

#[test]
fn unknown_and_empty_required_features_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let unknown = rule(RuleArgs {
        id: "LT-INTEGRITY-0005",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "unknown.feature"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    let issues = validate_rule_spec(&unknown, &catalog, &limits);
    assert!(
        issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::UnknownFeature)
    );

    let condition_unknown = rule(RuleArgs {
        id: "LT-INTEGRITY-0005",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(eq_bool("not.in.catalog", true)),
        ..Default::default()
    });
    let issues = validate_rule_spec(&condition_unknown, &catalog, &limits);
    assert!(
        issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::UnknownFeature)
    );

    let required_missing = rule(RuleArgs {
        id: "LT-INTEGRITY-0005",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(eq_enum("artifact.format", "PE")),
        ..Default::default()
    });
    let issues = validate_rule_spec(&required_missing, &catalog, &limits);
    // pe.alignment_relation_inconsistent is simply unused; only empty/unknown is invalid.
    assert!(
        !issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::UnknownFeature)
    );

    let empty_features = rule(RuleArgs {
        id: "LT-INTEGRITY-0005",
        formats: vec![BinaryFormat::Pe],
        required: vec![],
        condition: Some(Condition::all(vec![])),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&empty_features, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptyRequiredFeatures)
    );
}

#[test]
fn invalid_operator_types_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let cases = vec![
        predicate(
            "artifact.format",
            PredicateOperator::Lt,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
        predicate(
            "artifact.format",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
        predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![FeatureValue::UInt(1)]),
        ),
        predicate(
            "pe.entry_point_rva",
            PredicateOperator::SetContains,
            ExpectedValue::scalar(FeatureValue::String("x".to_string())),
        ),
        predicate(
            "binary.sections.rwx_descriptors",
            PredicateOperator::CountAtLeast,
            ExpectedValue::scalar(FeatureValue::Bool(true)),
        ),
        predicate(
            "pe.entry_point_in_parsed_sections",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("NOT_ALLOWED".to_string())),
        ),
        predicate(
            "pe.entry_point_rva",
            PredicateOperator::BetweenInclusive,
            ExpectedValue::range(FeatureValue::UInt(10), FeatureValue::UInt(1)),
        ),
    ];
    let required_by_feature = |feature: &str| match feature {
        "artifact.format" => vec!["artifact.format"],
        "pe.alignment_relation_inconsistent" => {
            vec!["artifact.format", "pe.alignment_relation_inconsistent"]
        }
        "pe.entry_point_rva" => vec!["artifact.format", "pe.entry_point_rva"],
        "pe.entry_point_in_parsed_sections" => {
            vec!["artifact.format", "pe.entry_point_in_parsed_sections"]
        }
        "binary.sections.rwx_descriptors" => {
            vec!["artifact.format", "binary.sections.rwx_descriptors"]
        }
        _ => vec!["artifact.format"],
    };
    for (index, condition) in cases.into_iter().enumerate() {
        let feature = match &condition {
            Condition::Predicate(p) => p.feature().as_str().to_string(),
            _ => unreachable!(),
        };
        let format = if feature.starts_with("pe.") {
            BinaryFormat::Pe
        } else if feature.starts_with("macho.") {
            BinaryFormat::MachO
        } else {
            BinaryFormat::Pe
        };
        let spec = rule(RuleArgs {
            id: &format!("LT-INTEGRITY-{:04}", 100 + index),
            formats: vec![format],
            required: required_by_feature(&feature),
            condition: Some(condition),
            ..Default::default()
        });
        let issues = validate_rule_spec(&spec, &catalog, &limits);
        assert!(
            issues.iter().any(|i| matches!(
                i.code(),
                RuleValidationCode::TypeMismatch
                    | RuleValidationCode::InvalidExpectedValue
                    | RuleValidationCode::InvalidRange
            )),
            "case {index} should fail type/value validation: {issues:?}"
        );
    }
}

#[test]
fn condition_count_and_depth_limits_are_enforced() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let condition = Condition::all(vec![
        eq_enum("artifact.format", "PE"),
        eq_bool("pe.alignment_relation_inconsistent", true),
        eq_bool("macho.encrypted", false),
    ]);
    let spec = rule(RuleArgs {
        id: "LT-INTEGRITY-0006",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(condition.clone()),
        ..Default::default()
    });
    let issues = validate_rule_spec(
        &spec,
        &catalog,
        &DetectionLimits::provisional_default().with_max_conditions_per_rule(2),
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::ConditionCountLimitExceeded)
    );

    let nested = Condition::all(vec![Condition::all(vec![eq_enum("artifact.format", "PE")])]);
    let nested_spec = rule(RuleArgs {
        id: "LT-INTEGRITY-0006",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(nested),
        ..Default::default()
    });
    let issues = validate_rule_spec(
        &nested_spec,
        &catalog,
        &DetectionLimits::provisional_default().with_max_evaluation_depth(1),
    );
    assert!(
        issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::EvaluationDepthLimitExceeded)
    );

    // InSet on a bool feature with a Bool value is valid; wrong type is not.
    let bool_in_set = rule(RuleArgs {
        id: "LT-INTEGRITY-0020",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![FeatureValue::Bool(true), FeatureValue::Bool(false)]),
        )),
        ..Default::default()
    });
    assert!(validate_rule_spec(&bool_in_set, &catalog, &limits).is_empty());

    let duplicate_in_set = rule(RuleArgs {
        id: "LT-INTEGRITY-0021",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![FeatureValue::Bool(true), FeatureValue::Bool(true)]),
        )),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&duplicate_in_set, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::DuplicateValue)
    );

    let empty_in_set = rule(RuleArgs {
        id: "LT-INTEGRITY-0022",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(predicate(
            "pe.alignment_relation_inconsistent",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![]),
        )),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&empty_in_set, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptyValueSet)
    );

    let duplicate_string_set = rule(RuleArgs {
        id: "LT-INTEGRITY-0023",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "binary.parser_diagnostic_codes"],
        condition: Some(predicate(
            "binary.parser_diagnostic_codes",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["A".to_string(), "A".to_string()]),
        )),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&duplicate_string_set, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::DuplicateString)
    );

    let empty_string_list = rule(RuleArgs {
        id: "LT-INTEGRITY-0024",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "binary.parser_diagnostic_codes"],
        condition: Some(predicate(
            "binary.parser_diagnostic_codes",
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec![]),
        )),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&empty_string_list, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptyStringList)
    );

    let present_with_value = rule(RuleArgs {
        id: "LT-INTEGRITY-0025",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format"],
        condition: Some(predicate(
            "artifact.format",
            PredicateOperator::FeaturePresent,
            ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
        )),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&present_with_value, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::InvalidExpectedValue)
    );

    // Approved rule 1 has 7 AST nodes and depth 3; default limits 64/8 pass.
    let approved = approved_rule_specs();
    assert!(approved[0].condition().node_count() <= 64);
    assert!(approved[0].condition().depth() <= 8);
}

#[test]
fn contradictory_definitions_are_rejected() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let contradictory = rule(RuleArgs {
        id: "LT-INTEGRITY-0007",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("pe.alignment_relation_inconsistent", false),
        ])),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&contradictory, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::ContradictoryDefinition)
    );

    let negated = rule(RuleArgs {
        id: "LT-INTEGRITY-0008",
        formats: vec![BinaryFormat::Pe],
        required: vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        condition: Some(Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            Condition::negate(eq_bool("pe.alignment_relation_inconsistent", true)),
        ])),
        ..Default::default()
    });
    assert!(
        validate_rule_spec(&negated, &catalog, &limits)
            .iter()
            .any(|i| i.code() == RuleValidationCode::ContradictoryDefinition)
    );
}

#[test]
fn provenance_compatibility_and_rule_count_limits_are_validated() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let bad_provenance = RuleSpec::new(
        RuleId::new("LT-INTEGRITY-0009"),
        1,
        "name",
        "description",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        RuleProvenance::new("", "rationale", ""),
        RuleCompatibility::current(),
    );
    let issues = validate_rule_spec(&bad_provenance, &catalog, &limits);
    assert!(
        issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::EmptyProvenance)
    );

    let bad_compat = RuleSpec::new(
        RuleId::new("LT-INTEGRITY-0010"),
        1,
        "name",
        "description",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        provenance(),
        RuleCompatibility::new("wrong-engine", "wrong-feature-model"),
    );
    let issues = validate_rule_spec(&bad_compat, &catalog, &limits);
    assert!(
        issues
            .iter()
            .any(|i| i.code() == RuleValidationCode::InvalidCompatibility)
    );

    let spec = active_rule(
        "LT-INTEGRITY-0011",
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let error = RuleRegistry::custom(vec![spec], &catalog, &limits.with_max_rules(0))
        .expect_err("rule count limit must fail");
    match error {
        DetectionError::RuleValidation(report) => {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|i| i.code() == RuleValidationCode::RuleCountLimitExceeded)
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn approved_five_rules_are_defined_validated_and_not_active() {
    let rules = approved_rule_specs();
    assert_eq!(rules.len(), 5);
    assert_eq!(
        rules
            .iter()
            .map(|r| r.rule_id().as_str())
            .collect::<Vec<_>>(),
        vec![
            "LT-INTEGRITY-0001",
            "LT-INTEGRITY-0002",
            "LT-STRUCT-0001",
            "LT-STRUCT-0002",
            "LT-STRUCT-0003"
        ]
    );
    for rule in &rules {
        assert_eq!(rule.rule_version(), 1);
        assert_eq!(
            rule.status(),
            RuleStatus::ApprovedPendingTestsAndBenignReview
        );
        assert!(
            rule.name().contains("Diagnostic")
                || rule.name().contains("Alignment")
                || rule.name().contains("Entry")
                || rule.name().contains("Writable")
                || rule.name().contains("Encryption")
        );
    }
    let class_severity = [
        (FindingClass::StructuralObservation, Severity::Info),
        (FindingClass::StructuralObservation, Severity::Info),
        (FindingClass::StructuralObservation, Severity::Info),
        (FindingClass::SecurityObservation, Severity::Low),
        (FindingClass::StructuralObservation, Severity::Info),
    ];
    for (rule, (class, severity)) in rules.iter().zip(class_severity) {
        assert_eq!(rule.finding_class(), class);
        assert_eq!(rule.severity(), severity);
    }
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    for rule in &rules {
        let issues = validate_rule_spec(rule, &catalog, &limits);
        assert!(issues.is_empty(), "{} issues: {issues:?}", rule.rule_id());
    }
    let registry = RuleRegistry::approved(&limits).expect("approved registry valid");
    assert_eq!(registry.len(), 5);
    assert_eq!(registry.active_rule_count(), 0);

    // Evaluating the approved registry must not run any pending rule.
    let mut ctx = context("PE");
    ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(
            ["PE_SECTION_OUT_OF_BOUNDS".to_string()]
                .into_iter()
                .collect(),
        ),
    )
    .expect("diagnostics");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert!(outcome.results().is_empty());
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.not_evaluated_total(), 5);
    assert_eq!(outcome.not_evaluated().len(), 5);
    assert!(
        outcome
            .not_evaluated()
            .iter()
            .all(|entry| entry.reason() == layertrace_detection::NotEvaluatedReason::RuleNotActive)
    );
}

#[test]
fn inactive_rules_are_skipped_while_active_synthetic_rule_runs() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let pending = condition_rule(
        "LT-INTEGRITY-0012",
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let active = active_rule(
        "LT-INTEGRITY-0013",
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let registry =
        RuleRegistry::custom(vec![pending, active], &catalog, &limits).expect("registry");
    let ctx = context("PE");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(outcome.results().len(), 1);
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(
        outcome.findings()[0].rule_id().as_str(),
        "LT-INTEGRITY-0013"
    );
    assert_eq!(
        outcome.findings()[0].status(),
        layertrace_detection::FindingStatus::Match
    );
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        layertrace_detection::NotEvaluatedReason::RuleNotActive
    );
}

#[test]
fn historical_rule_versions_are_allowed_but_only_one_active_per_rule_id() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();

    let v1_disabled = condition_rule(
        "LT-INTEGRITY-0031",
        RuleStatus::Disabled,
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let v2_active = rule_with_version(
        &active_rule(
            "LT-INTEGRITY-0031",
            vec![BinaryFormat::Pe],
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        ),
        2,
    );
    let registry = RuleRegistry::custom(
        vec![v2_active.clone(), v1_disabled.clone()],
        &catalog,
        &limits,
    )
    .expect("historical disabled + active version allowed");
    assert_eq!(registry.len(), 2);
    assert_eq!(registry.active_rule_count(), 1);
    assert_eq!(
        registry
            .rules()
            .iter()
            .map(|rule| (rule.rule_id().as_str(), rule.rule_version(), rule.status()))
            .collect::<Vec<_>>(),
        vec![
            ("LT-INTEGRITY-0031", 1, RuleStatus::Disabled),
            ("LT-INTEGRITY-0031", 2, RuleStatus::Active),
        ]
    );

    let v1_active = rule_with_status(&v1_disabled, RuleStatus::Active);
    let error = RuleRegistry::custom(vec![v1_active, v2_active], &catalog, &limits)
        .expect_err("multiple active versions must fail");
    match error {
        DetectionError::RuleValidation(report) => {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::MultipleActiveRuleVersions)
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Same (id, version) with different content is always rejected.
    let conflict = RuleSpec::new(
        RuleId::new("LT-INTEGRITY-0032"),
        1,
        "first name",
        "first description",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        provenance(),
        compatibility(),
    );
    let conflict2 = RuleSpec::new(
        RuleId::new("LT-INTEGRITY-0032"),
        1,
        "second name",
        "second description",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        provenance(),
        compatibility(),
    );
    assert!(matches!(
        RuleRegistry::custom(vec![conflict, conflict2], &catalog, &limits),
        Err(DetectionError::RuleValidation(_))
    ));
}

#[test]
fn validation_diagnostics_are_sorted_unique_and_reproducible() {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let bad = RuleSpec::new(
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
    let first = validate_rule_spec(&bad, &catalog, &limits);
    let second = validate_rule_spec(&bad, &catalog, &limits);
    assert_eq!(first, second);
    assert!(!first.is_valid());
    assert!(!first.is_truncated());
    assert!(first.issues().len() >= 6);
    let mut sorted = first.issues().to_vec();
    sorted.sort();
    assert_eq!(first.issues(), sorted.as_slice());
    let mut deduped = first.issues().to_vec();
    deduped.dedup();
    assert_eq!(first.issues(), deduped.as_slice());
    for code in [
        RuleValidationCode::InvalidRuleId,
        RuleValidationCode::InvalidRuleVersion,
        RuleValidationCode::EmptyName,
        RuleValidationCode::EmptyDescription,
        RuleValidationCode::UnsupportedFormat,
        RuleValidationCode::EmptyCondition,
        RuleValidationCode::EmptyProvenance,
        RuleValidationCode::InvalidCompatibility,
    ] {
        assert!(
            first.issues().iter().any(|issue| issue.code() == code),
            "missing {code:?} in {first:?}"
        );
    }

    let report = RuleValidationReport::new(first.issues().to_vec());
    assert!(!report.is_valid());
    assert_eq!(report.issues(), sorted.as_slice());
    let rendered = report.to_string();
    assert!(rendered.contains("INVALID_RULE_ID"));
    assert_eq!(
        rendered,
        RuleValidationReport::new(second.issues().to_vec()).to_string()
    );
}

#[test]
fn rule_status_serialization_and_inactive_statuses_are_explicit() {
    for (status, expected) in [
        (RuleStatus::Proposed, "PROPOSED"),
        (
            RuleStatus::ApprovedPendingTestsAndBenignReview,
            "APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW",
        ),
        (RuleStatus::Active, "ACTIVE"),
        (RuleStatus::Disabled, "DISABLED"),
        (RuleStatus::Deprecated, "DEPRECATED"),
    ] {
        assert_eq!(status.as_str(), expected);
        let json = serde_json::to_string(&status).expect("serialize status");
        assert_eq!(json, format!("\"{expected}\""));
        let roundtrip: RuleStatus = serde_json::from_str(&json).expect("deserialize status");
        assert_eq!(roundtrip, status);
        assert_eq!(status.is_active(), status == RuleStatus::Active);
    }

    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let mut rules = Vec::new();
    for (index, status) in [
        RuleStatus::Proposed,
        RuleStatus::ApprovedPendingTestsAndBenignReview,
        RuleStatus::Disabled,
        RuleStatus::Deprecated,
    ]
    .into_iter()
    .enumerate()
    {
        rules.push(condition_rule(
            &format!("LT-INTEGRITY-{:04}", 70 + index),
            status,
            vec![BinaryFormat::Pe],
            vec!["artifact.format"],
            eq_enum("artifact.format", "PE"),
        ));
    }
    let registry = RuleRegistry::custom(rules, &catalog, &limits).expect("inactive registry");
    assert_eq!(registry.len(), 4);
    assert_eq!(registry.active_rule_count(), 0);
    let ctx = context("PE");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert!(outcome.results().is_empty());
    assert!(outcome.findings().is_empty());
    assert_eq!(
        outcome.status(),
        layertrace_detection::EvaluationStatus::Failed
    );
    assert_eq!(
        outcome.stop_reason(),
        Some(layertrace_detection::StopReason::NoValidRules)
    );
    assert_eq!(outcome.rules_active(), 0);
    assert_eq!(outcome.not_evaluated_total(), 4);
    assert!(
        outcome.not_evaluated().iter().all(
            |record| record.reason() == layertrace_detection::NotEvaluatedReason::RuleNotActive
        )
    );
}

#[test]
fn unknown_feature_value_does_not_crash_and_catalog_unknown_is_explicit() {
    let catalog = FeatureCatalog::mvp();
    assert!(catalog.spec_by_key("not.in.catalog").is_none());
    let mut ctx = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    ctx.insert_unknown(
        "pe.alignment_relation_inconsistent",
        AvailabilityReason::ParserTruncated,
    )
    .expect("insert");
    let spec = active_rule(
        "LT-INTEGRITY-0014",
        vec![BinaryFormat::Pe],
        vec!["artifact.format", "pe.alignment_relation_inconsistent"],
        Condition::all(vec![
            eq_enum("artifact.format", "PE"),
            eq_bool("pe.alignment_relation_inconsistent", true),
        ]),
    );
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(vec![spec], &catalog, &limits).expect("registry");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    // artifact.format is missing too, so status is INDETERMINATE; no panic.
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(
        outcome.findings()[0].status(),
        layertrace_detection::FindingStatus::Indeterminate
    );
}
