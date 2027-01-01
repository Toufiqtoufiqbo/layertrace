mod common;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AvailabilityReason, Condition, DETECTION_RULE_SET_VERSION, DetectionLimits, EvaluationStatus,
    ExpectedValue, FeatureCatalog, FeatureContext, FeatureValue, FindingClass, FindingStatus,
    NeverDeadline, PredicateOperator, RuleCategory, RuleId, RuleRegistry, RuleSetProvenance,
    RuleSpec, RuleStatus, Severity, StopReason, approved_rule_specs, evaluate, validate_rule_spec,
};

fn custom_active_copy(
    rule: &layertrace_detection::RuleSpec,
    custom_id: &str,
) -> layertrace_detection::RuleSpec {
    // Custom non-official copy used to exercise condition semantics while the
    // shipped official specs remain pending/non-active. Official rule IDs are
    // reserved and cannot be used in a custom registry.
    RuleSpec::new(
        RuleId::new(custom_id),
        rule.rule_version(),
        rule.name(),
        rule.description(),
        rule.category(),
        rule.supported_formats().to_vec(),
        rule.required_features().to_vec(),
        rule.condition().clone(),
        rule.severity(),
        rule.finding_class(),
        RuleStatus::Active,
        rule.provenance().clone(),
        rule.compatibility().clone(),
    )
}

fn run_active(
    rule: &layertrace_detection::RuleSpec,
    custom_id: &str,
    ctx: &FeatureContext,
) -> layertrace_detection::EvaluationOutcome {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let registry =
        RuleRegistry::custom(vec![custom_active_copy(rule, custom_id)], &catalog, &limits)
            .expect("custom registry");
    let mut deadline = NeverDeadline;
    evaluate(&registry, ctx, &limits, &mut deadline)
}

fn custom_id_for_rule(rule: &RuleSpec) -> &'static str {
    match rule.rule_id().as_str() {
        "LT-INTEGRITY-0001" => "LT-INTEGRITY-9001",
        "LT-INTEGRITY-0002" => "LT-INTEGRITY-9002",
        "LT-STRUCT-0001" => "LT-STRUCT-9001",
        "LT-STRUCT-0002" => "LT-STRUCT-9002",
        "LT-STRUCT-0003" => "LT-STRUCT-9003",
        _ => "LT-INTEGRITY-9999",
    }
}

fn string_set(values: &[&str]) -> std::collections::BTreeSet<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[test]
fn approved_rule_set_metadata_is_frozen_and_valid() {
    let rules = approved_rule_specs();
    assert_eq!(rules.len(), 5);
    assert_eq!(DETECTION_RULE_SET_VERSION, "layertrace.ruleset.v040.1");

    let expected_ids = [
        "LT-INTEGRITY-0001",
        "LT-INTEGRITY-0002",
        "LT-STRUCT-0001",
        "LT-STRUCT-0002",
        "LT-STRUCT-0003",
    ];
    let expected_names = [
        "PE/ELF Section Raw-Range Out-of-Bounds Diagnostic",
        "PE Alignment Relationship Inconsistency",
        "Non-zero PE Entry RVA Outside Fully Parsed Sections",
        "PE/ELF Section with Writable + Executable Permissions",
        "Mach-O Encryption Metadata Present",
    ];
    let expected_formats = [
        vec![BinaryFormat::Pe, BinaryFormat::Elf],
        vec![BinaryFormat::Pe],
        vec![BinaryFormat::Pe],
        vec![BinaryFormat::Pe, BinaryFormat::Elf],
        vec![BinaryFormat::MachO],
    ];
    let expected_classes = [
        FindingClass::StructuralObservation,
        FindingClass::StructuralObservation,
        FindingClass::StructuralObservation,
        FindingClass::SecurityObservation,
        FindingClass::StructuralObservation,
    ];
    let expected_severity = [
        Severity::Info,
        Severity::Info,
        Severity::Info,
        Severity::Low,
        Severity::Info,
    ];
    let expected_categories = [
        RuleCategory::FormatIntegrity,
        RuleCategory::FormatIntegrity,
        RuleCategory::StructuralAnomaly,
        RuleCategory::StructuralAnomaly,
        RuleCategory::StructuralAnomaly,
    ];
    let expected_required_features: [Vec<&str>; 5] = [
        vec!["artifact.format", "binary.parser_diagnostic_codes"],
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "pe.section_alignment",
            "pe.file_alignment",
        ],
        vec![
            "artifact.format",
            "pe.entry_point_in_parsed_sections",
            "pe.entry_point_rva",
            "pe.sections.parsed_complete",
        ],
        vec![
            "artifact.format",
            "binary.sections.rwx_descriptors",
            "binary.sections.parse_complete",
        ],
        vec![
            "artifact.format",
            "macho.encrypted",
            "macho.load_commands_complete",
        ],
    ];
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    for (index, rule) in rules.iter().enumerate() {
        assert_eq!(rule.rule_id().as_str(), expected_ids[index]);
        assert_eq!(rule.rule_version(), 1);
        assert_eq!(rule.name(), expected_names[index]);
        assert_eq!(
            rule.status(),
            RuleStatus::ApprovedPendingTestsAndBenignReview
        );
        assert_eq!(rule.supported_formats(), expected_formats[index].as_slice());
        assert_eq!(rule.finding_class(), expected_classes[index]);
        assert_eq!(rule.severity(), expected_severity[index]);
        assert_eq!(rule.category(), expected_categories[index]);
        assert_eq!(
            rule.required_features()
                .iter()
                .map(|key| key.as_str())
                .collect::<Vec<_>>(),
            expected_required_features[index]
        );
        assert!(!rule.status().is_active());
        assert!(!rule.description().trim().is_empty());
        assert_eq!(
            rule.provenance().origin(),
            "LayerTrace V0.4.0 MVP frozen specification (decision-closure-r2)"
        );
        assert!(!rule.provenance().rationale().trim().is_empty());
        assert!(!rule.provenance().review_basis().trim().is_empty());
        assert_eq!(
            rule.compatibility(),
            &layertrace_detection::RuleCompatibility::current()
        );
        let issues = validate_rule_spec(rule, &catalog, &limits);
        assert!(issues.is_valid(), "{} issues: {issues:?}", rule.rule_id());
    }

    // Condition structure assertions (operator set / constants).
    let rule1 = &rules[0];
    assert!(matches!(rule1.condition(), Condition::Any(children) if children.len() == 2));
    let rule2 = &rules[1];
    assert!(matches!(rule2.condition(), Condition::All(children) if children.len() == 2));
    let rule3 = &rules[2];
    assert!(matches!(rule3.condition(), Condition::All(children) if children.len() == 2));
    let rule4 = &rules[3];
    assert!(matches!(rule4.condition(), Condition::All(children) if children.len() == 2));
    let rule5 = &rules[4];
    assert!(matches!(rule5.condition(), Condition::All(children) if children.len() == 2));

    // Predicate expected values reflect the frozen rule definitions.
    let rule1_leaves = rule1.condition().leaf_predicates();
    assert_eq!(rule1_leaves.len(), 4);
    assert!(rule1_leaves.iter().any(|(_, p)| {
        p.operator() == PredicateOperator::SetContains
            && p.expected()
                == &ExpectedValue::scalar(FeatureValue::String("PE_SECTION_OUT_OF_BOUNDS".into()))
    }));
    assert!(rule1_leaves.iter().any(|(_, p)| {
        p.operator() == PredicateOperator::SetContains
            && p.expected()
                == &ExpectedValue::scalar(FeatureValue::String("ELF_SECTION_OUT_OF_BOUNDS".into()))
    }));
    let rule4_leaves = rule4.condition().leaf_predicates();
    assert!(rule4_leaves.iter().any(|(_, p)| {
        p.operator() == PredicateOperator::InSet
            && p.expected()
                == &ExpectedValue::values(vec![
                    FeatureValue::Enum("PE".into()),
                    FeatureValue::Enum("ELF".into()),
                ])
    }));
    assert!(rule4_leaves.iter().any(|(_, p)| {
        p.operator() == PredicateOperator::CountAtLeast && p.expected() == &ExpectedValue::count(1)
    }));
}

#[test]
fn approved_registry_has_zero_active_rules_and_emits_no_findings() {
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::approved(&limits).expect("approved registry");
    assert!(registry.is_official());
    assert_eq!(registry.provenance(), RuleSetProvenance::OfficialBuiltIn);
    assert_eq!(registry.rule_set_version(), DETECTION_RULE_SET_VERSION);
    assert_eq!(
        registry.ruleset_digest(),
        layertrace_detection::OFFICIAL_RULESET_SHA256
    );
    assert_eq!(registry.active_rule_count(), 0);
    assert_eq!(registry.len(), 5);
    assert_eq!(registry.active_rule_count(), 0);
    assert!(registry.active_rules().next().is_none());
    assert_eq!(
        registry
            .rules()
            .iter()
            .map(|rule| rule.rule_id().as_str())
            .collect::<Vec<_>>(),
        vec![
            "LT-INTEGRITY-0001",
            "LT-INTEGRITY-0002",
            "LT-STRUCT-0001",
            "LT-STRUCT-0002",
            "LT-STRUCT-0003"
        ]
    );

    // Even with data that would satisfy every approved rule if active, the
    // pending registry must emit no findings and list all five as not evaluated.
    let mut ctx = context("PE");
    ctx.insert_present(
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(string_set(&["PE_SECTION_OUT_OF_BOUNDS"])),
    )
    .expect("diag");
    ctx.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .expect("align");
    ctx.insert_present(
        "pe.entry_point_in_parsed_sections",
        FeatureValue::Enum("OUTSIDE".into()),
    )
    .expect("entry");
    ctx.insert_present(
        "binary.sections.rwx_descriptors",
        FeatureValue::StringSet(string_set(&["descriptor"])),
    )
    .expect("rwx");
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(outcome.findings().len(), 0);
    assert_eq!(outcome.results().len(), 0);
    assert_eq!(outcome.status(), EvaluationStatus::Failed);
    assert_eq!(outcome.stop_reason(), Some(StopReason::NoValidRules));
    assert_eq!(outcome.rules_total(), 5);
    assert_eq!(outcome.rules_active(), 0);
    assert_eq!(outcome.rules_evaluated(), 0);
    assert_eq!(outcome.not_evaluated_total(), 5);
    assert!(
        outcome.not_evaluated().iter().all(
            |record| record.reason() == layertrace_detection::NotEvaluatedReason::RuleNotActive
        )
    );
    assert_eq!(outcome.work_units_used(), 0);
}

#[test]
fn rule1_condition_semantics_when_active_for_test() {
    let rules = approved_rule_specs();
    let rule = &rules[0];

    let mut pe_match = context("PE");
    pe_match
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(string_set(&["PE_SECTION_OUT_OF_BOUNDS", "OTHER"])),
        )
        .expect("diag");
    assert_eq!(
        run_active(rule, "LT-INTEGRITY-9001", &pe_match).findings()[0].status(),
        FindingStatus::Match
    );

    let mut elf_match = context("ELF");
    elf_match
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(string_set(&["ELF_SECTION_OUT_OF_BOUNDS"])),
        )
        .expect("diag");
    assert_eq!(
        run_active(rule, "LT-INTEGRITY-9001", &elf_match).findings()[0].status(),
        FindingStatus::Match
    );

    let mut negative = context("PE");
    negative
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(string_set(&["PE_TRUNCATED"])),
        )
        .expect("diag");
    assert_eq!(
        run_active(rule, "LT-INTEGRITY-9001", &negative).findings()[0].status(),
        FindingStatus::NoMatch
    );

    let mut unknown = context("PE");
    unknown
        .insert_unknown(
            "binary.parser_diagnostic_codes",
            AvailabilityReason::HeaderUnparsed,
        )
        .expect("unknown");
    let outcome = run_active(rule, &custom_id_for_rule(rule), &unknown);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Indeterminate);
    assert_eq!(
        outcome.findings()[0].availability_reasons(),
        &[AvailabilityReason::HeaderUnparsed]
    );

    let macho = context("MACH_O");
    assert_eq!(
        run_active(rule, &custom_id_for_rule(rule), &macho).findings()[0].status(),
        FindingStatus::NotApplicable
    );
}

#[test]
fn rule2_condition_semantics_when_active_for_test() {
    let rules = approved_rule_specs();
    let rule = &rules[1];
    for (value, expected) in [
        (true, FindingStatus::Match),
        (false, FindingStatus::NoMatch),
    ] {
        let mut ctx = context("PE");
        ctx.insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(value),
        )
        .expect("align");
        let outcome = run_active(rule, &custom_id_for_rule(rule), &ctx);
        assert_eq!(outcome.findings()[0].status(), expected);
    }
    let mut unknown = context("PE");
    unknown
        .insert_unknown(
            "pe.alignment_relation_inconsistent",
            AvailabilityReason::ParserTruncated,
        )
        .expect("unknown");
    assert_eq!(
        run_active(rule, &custom_id_for_rule(rule), &unknown).findings()[0].status(),
        FindingStatus::Indeterminate
    );
    let elf = context("ELF");
    assert_eq!(
        run_active(rule, custom_id_for_rule(rule), &elf).findings()[0].status(),
        FindingStatus::NotApplicable
    );
}

#[test]
fn rule3_condition_semantics_when_active_for_test() {
    let rules = approved_rule_specs();
    let rule = &rules[2];
    let mut outside = context("PE");
    outside
        .insert_present(
            "pe.entry_point_in_parsed_sections",
            FeatureValue::Enum("OUTSIDE".into()),
        )
        .expect("status");
    assert_eq!(
        run_active(rule, "LT-STRUCT-9001", &outside).findings()[0].status(),
        FindingStatus::Match
    );

    for enum_value in ["INSIDE", "NO_ENTRY_POINT"] {
        let mut ctx = context("PE");
        ctx.insert_present(
            "pe.entry_point_in_parsed_sections",
            FeatureValue::Enum(enum_value.into()),
        )
        .expect("status");
        assert_eq!(
            run_active(rule, &custom_id_for_rule(rule), &ctx).findings()[0].status(),
            FindingStatus::NoMatch
        );
    }

    let mut unknown = context("PE");
    unknown
        .insert_unknown(
            "pe.entry_point_in_parsed_sections",
            AvailabilityReason::ParserTruncated,
        )
        .expect("unknown");
    assert_eq!(
        run_active(rule, &custom_id_for_rule(rule), &unknown).findings()[0].status(),
        FindingStatus::Indeterminate
    );
    let elf = context("ELF");
    assert_eq!(
        run_active(rule, custom_id_for_rule(rule), &elf).findings()[0].status(),
        FindingStatus::NotApplicable
    );
}

#[test]
fn rule4_condition_semantics_when_active_for_test() {
    let rules = approved_rule_specs();
    let rule = &rules[3];
    let mut rwx = context("PE");
    rwx.insert_present(
        "binary.sections.rwx_descriptors",
        FeatureValue::StringSet(string_set(&["descriptor-1"])),
    )
    .expect("rwx");
    assert_eq!(
        run_active(rule, "LT-STRUCT-9002", &rwx).findings()[0].status(),
        FindingStatus::Match
    );

    let mut empty_complete = context("ELF");
    empty_complete
        .insert_present(
            "binary.sections.rwx_descriptors",
            FeatureValue::StringSet(string_set(&[])),
        )
        .expect("empty");
    assert_eq!(
        run_active(rule, "LT-STRUCT-9002", &empty_complete).findings()[0].status(),
        FindingStatus::NoMatch
    );

    let mut unknown = context("PE");
    unknown
        .insert_unknown(
            "binary.sections.rwx_descriptors",
            AvailabilityReason::SilentPartialCap,
        )
        .expect("unknown");
    assert_eq!(
        run_active(rule, &custom_id_for_rule(rule), &unknown).findings()[0].status(),
        FindingStatus::Indeterminate
    );

    let macho = context("MACH_O");
    assert_eq!(
        run_active(rule, &custom_id_for_rule(rule), &macho).findings()[0].status(),
        FindingStatus::NotApplicable
    );
}

#[test]
fn rule5_condition_semantics_when_active_for_test() {
    let rules = approved_rule_specs();
    let rule = &rules[4];
    let mut encrypted = context("MACH_O");
    encrypted
        .insert_present("macho.encrypted", FeatureValue::Bool(true))
        .expect("encrypted");
    assert_eq!(
        run_active(rule, "LT-STRUCT-9003", &encrypted).findings()[0].status(),
        FindingStatus::Match
    );

    let mut clear = context("MACH_O");
    clear
        .insert_present("macho.encrypted", FeatureValue::Bool(false))
        .expect("clear");
    assert_eq!(
        run_active(rule, "LT-STRUCT-9003", &clear).findings()[0].status(),
        FindingStatus::NoMatch
    );

    let mut unknown = context("MACH_O");
    unknown
        .insert_unknown("macho.encrypted", AvailabilityReason::SilentPartialCap)
        .expect("unknown");
    assert_eq!(
        run_active(rule, &custom_id_for_rule(rule), &unknown).findings()[0].status(),
        FindingStatus::Indeterminate
    );

    let pe = context("PE");
    assert_eq!(
        run_active(rule, "LT-STRUCT-9003", &pe).findings()[0].status(),
        FindingStatus::NotApplicable
    );
}
