mod common;

use std::collections::BTreeSet;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AvailabilityReason, Condition, ConditionResultValue, DetectionLimits, EvaluationOutcome,
    ExpectedValue, FeatureAvailability, FeatureCatalog, FeatureContext, FeatureObservation,
    FeatureRole, FeatureSpec, FeatureValue, FeatureValueType, FindingStatus, NeverDeadline,
    ObservationCompleteness, PredicateOperator, RuleRegistry, RuleSpec, evaluate,
};

fn run(rule: RuleSpec, ctx: &FeatureContext) -> EvaluationOutcome {
    run_with_catalog(rule, ctx, &test_catalog())
}

fn run_with_catalog(
    rule: RuleSpec,
    ctx: &FeatureContext,
    catalog: &FeatureCatalog,
) -> EvaluationOutcome {
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(vec![rule], catalog, &limits).expect("valid rule");
    let mut deadline = NeverDeadline;
    evaluate(&registry, ctx, &limits, &mut deadline)
}

fn single_rule(
    id: &str,
    format: BinaryFormat,
    feature: &str,
    operator: PredicateOperator,
    expected: ExpectedValue,
) -> RuleSpec {
    active_rule(
        id,
        vec![format],
        vec![feature],
        predicate(feature, operator, expected),
    )
}

fn outcome_for_state(
    rule: RuleSpec,
    format: &str,
    feature: &str,
    availability: FeatureAvailability,
    completeness: ObservationCompleteness,
) -> EvaluationOutcome {
    let mut ctx = context(format);
    ctx.insert_observation(FeatureObservation::new(
        key(feature),
        availability,
        completeness,
        None,
    ))
    .expect("insert observation");
    run(rule, &ctx)
}

fn finding_status(
    rule: RuleSpec,
    format: &str,
    feature: &str,
    value: FeatureValue,
) -> FindingStatus {
    let mut ctx = context(format);
    ctx.insert_present(feature, value).expect("insert");
    run(rule, &ctx).findings()[0].status()
}

#[test]
fn feature_present_and_absent_availability_matrix() {
    let present_rule = single_rule(
        "LT-INTEGRITY-0201",
        BinaryFormat::Pe,
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeaturePresent,
        ExpectedValue::none(),
    );
    let absent_rule = single_rule(
        "LT-INTEGRITY-0202",
        BinaryFormat::Pe,
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeatureAbsent,
        ExpectedValue::none(),
    );
    let feature = "pe.alignment_relation_inconsistent";

    let cases = [
        (
            FeatureAvailability::Present(FeatureValue::Bool(true)),
            ObservationCompleteness::Complete,
            FindingStatus::Match,
            FindingStatus::NoMatch,
        ),
        (
            FeatureAvailability::AbsentConfirmed,
            ObservationCompleteness::Complete,
            FindingStatus::NoMatch,
            FindingStatus::Match,
        ),
        (
            FeatureAvailability::Unknown(AvailabilityReason::ParserTruncated),
            ObservationCompleteness::Complete,
            FindingStatus::Indeterminate,
            FindingStatus::Indeterminate,
        ),
        (
            FeatureAvailability::Present(FeatureValue::Bool(true)),
            ObservationCompleteness::Partial,
            FindingStatus::Indeterminate,
            FindingStatus::Indeterminate,
        ),
    ];
    for (availability, completeness, present_expected, absent_expected) in cases {
        let present = outcome_for_state(
            present_rule.clone(),
            "PE",
            feature,
            availability.clone(),
            completeness,
        );
        assert_eq!(present.findings()[0].status(), present_expected);
        assert_eq!(present.results()[0].condition_results().len(), 1);
        let absent = outcome_for_state(
            absent_rule.clone(),
            "PE",
            feature,
            availability,
            completeness,
        );
        assert_eq!(absent.findings()[0].status(), absent_expected);
    }
}

#[test]
fn eq_bool_and_not_eq_matrix() {
    let eq_rule = single_rule(
        "LT-INTEGRITY-0203",
        BinaryFormat::Pe,
        "pe.alignment_relation_inconsistent",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Bool(true)),
    );
    let neq_rule = active_rule(
        "LT-INTEGRITY-0204",
        vec![BinaryFormat::Pe],
        vec!["pe.alignment_relation_inconsistent"],
        Condition::negate(eq_bool("pe.alignment_relation_inconsistent", true)),
    );
    let feature = "pe.alignment_relation_inconsistent";

    assert_eq!(
        outcome_for_state(
            eq_rule.clone(),
            "PE",
            feature,
            FeatureAvailability::Present(FeatureValue::Bool(true)),
            ObservationCompleteness::Complete
        )
        .findings()[0]
            .status(),
        FindingStatus::Match
    );
    assert_eq!(
        outcome_for_state(
            eq_rule.clone(),
            "PE",
            feature,
            FeatureAvailability::Present(FeatureValue::Bool(false)),
            ObservationCompleteness::Complete
        )
        .findings()[0]
            .status(),
        FindingStatus::NoMatch
    );
    let unknown = outcome_for_state(
        eq_rule.clone(),
        "PE",
        feature,
        FeatureAvailability::Unknown(AvailabilityReason::HeaderUnparsed),
        ObservationCompleteness::Complete,
    );
    assert_eq!(unknown.findings()[0].status(), FindingStatus::Indeterminate);
    assert_eq!(
        unknown.findings()[0].condition_results()[0].availability_reason(),
        Some(AvailabilityReason::HeaderUnparsed)
    );
    assert_eq!(
        unknown.findings()[0].condition_results()[0].actual_value(),
        None
    );
    let absent = outcome_for_state(
        eq_rule,
        "PE",
        feature,
        FeatureAvailability::AbsentConfirmed,
        ObservationCompleteness::Complete,
    );
    assert_eq!(absent.findings()[0].status(), FindingStatus::Indeterminate);
    assert_eq!(
        absent.findings()[0].condition_results()[0].availability(),
        Some(&FeatureAvailability::AbsentConfirmed)
    );

    assert_eq!(
        outcome_for_state(
            neq_rule.clone(),
            "PE",
            feature,
            FeatureAvailability::Present(FeatureValue::Bool(true)),
            ObservationCompleteness::Complete
        )
        .findings()[0]
            .status(),
        FindingStatus::NoMatch
    );
    assert_eq!(
        outcome_for_state(
            neq_rule,
            "PE",
            feature,
            FeatureAvailability::Present(FeatureValue::Bool(false)),
            ObservationCompleteness::Complete
        )
        .findings()[0]
            .status(),
        FindingStatus::Match
    );
}

#[test]
fn eq_enum_string_and_in_set() {
    let all_formats = vec![BinaryFormat::Pe, BinaryFormat::Elf, BinaryFormat::MachO];
    let in_set_rule = RuleSpec::new(
        layertrace_detection::RuleId::new("LT-INTEGRITY-0205"),
        1,
        "format set",
        "test rule",
        layertrace_detection::RuleCategory::FormatIntegrity,
        all_formats.clone(),
        vec![key("artifact.format")],
        predicate(
            "artifact.format",
            PredicateOperator::InSet,
            ExpectedValue::values(vec![
                FeatureValue::Enum("PE".to_string()),
                FeatureValue::Enum("ELF".to_string()),
            ]),
        ),
        layertrace_detection::Severity::Info,
        layertrace_detection::FindingClass::StructuralObservation,
        layertrace_detection::RuleStatus::Active,
        layertrace_detection::RuleProvenance::new("test", "test", "test"),
        layertrace_detection::RuleCompatibility::current(),
    );
    for (format, expected) in [
        ("PE", FindingStatus::Match),
        ("ELF", FindingStatus::Match),
        ("MACH_O", FindingStatus::NoMatch),
    ] {
        let outcome = run(in_set_rule.clone(), &context(format));
        assert_eq!(outcome.findings()[0].status(), expected, "format {format}");
    }

    let string_eq_rule = single_rule(
        "LT-INTEGRITY-0206",
        BinaryFormat::Pe,
        "test.string",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::String(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        )),
    );
    assert_eq!(
        finding_status(
            string_eq_rule,
            "PE",
            "test.string",
            FeatureValue::String(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string()
            )
        ),
        FindingStatus::Match
    );
}

#[test]
fn numeric_operators_uint_boundaries() {
    let feature = "test.uint";
    let cases = [
        (PredicateOperator::Lt, 10u64, 0u64, true),
        (PredicateOperator::Lt, 10, 9, true),
        (PredicateOperator::Lt, 10, 10, false),
        (PredicateOperator::Lt, 10, 11, false),
        (PredicateOperator::Le, 10, 9, true),
        (PredicateOperator::Le, 10, 10, true),
        (PredicateOperator::Le, 10, 11, false),
        (PredicateOperator::Gt, 10, 9, false),
        (PredicateOperator::Gt, 10, 10, false),
        (PredicateOperator::Gt, 10, 11, true),
        (PredicateOperator::Ge, 10, 9, false),
        (PredicateOperator::Ge, 10, 10, true),
        (PredicateOperator::Ge, 10, 11, true),
    ];
    for (index, (operator, expected, actual, matched)) in cases.into_iter().enumerate() {
        let rule = single_rule(
            &format!("LT-INTEGRITY-{:04}", 300 + index),
            BinaryFormat::Pe,
            feature,
            operator,
            ExpectedValue::scalar(FeatureValue::UInt(expected)),
        );
        let status = finding_status(rule, "PE", feature, FeatureValue::UInt(actual));
        assert_eq!(
            status,
            if matched {
                FindingStatus::Match
            } else {
                FindingStatus::NoMatch
            },
            "{operator:?} actual={actual} expected={expected}"
        );
    }

    let unknown = outcome_for_state(
        single_rule(
            "LT-INTEGRITY-0320",
            BinaryFormat::Pe,
            feature,
            PredicateOperator::Gt,
            ExpectedValue::scalar(FeatureValue::UInt(10)),
        ),
        "PE",
        feature,
        FeatureAvailability::Unknown(AvailabilityReason::ParserLimitReached),
        ObservationCompleteness::Complete,
    );
    assert_eq!(unknown.findings()[0].status(), FindingStatus::Indeterminate);
    assert_eq!(
        unknown.findings()[0].condition_results()[0].availability_reason(),
        Some(AvailabilityReason::ParserLimitReached)
    );
    assert_eq!(
        unknown.findings()[0].condition_results()[0].actual_value(),
        None
    );
}

#[test]
fn numeric_operators_int_and_between_inclusive_boundaries() {
    let catalog = FeatureCatalog::new(vec![FeatureSpec::new(
        key("test.int"),
        FeatureValueType::Int,
        FeatureRole::PredicateEligible,
        vec![BinaryFormat::Pe],
        None,
    )]);
    let feature = "test.int";
    let compare_cases = [
        (PredicateOperator::Lt, -5i64, -6i64, true),
        (PredicateOperator::Lt, -5, -5, false),
        (PredicateOperator::Le, -5, -5, true),
        (PredicateOperator::Gt, -5, -5, false),
        (PredicateOperator::Gt, -5, -4, true),
        (PredicateOperator::Ge, -5, -5, true),
    ];
    for (index, (operator, expected, actual, matched)) in compare_cases.into_iter().enumerate() {
        let rule = single_rule(
            &format!("LT-INTEGRITY-{:04}", 400 + index),
            BinaryFormat::Pe,
            feature,
            operator,
            ExpectedValue::scalar(FeatureValue::Int(expected)),
        );
        let mut ctx = context("PE");
        ctx.insert_present(feature, FeatureValue::Int(actual))
            .expect("insert int");
        let outcome = run_with_catalog(rule, &ctx, &catalog);
        assert_eq!(
            outcome.findings()[0].status(),
            if matched {
                FindingStatus::Match
            } else {
                FindingStatus::NoMatch
            },
            "{operator:?} actual={actual} expected={expected}"
        );
    }

    for (index, (actual, matched)) in [
        (-10i64, false),
        (-5, true),
        (0, true),
        (5, true),
        (6, false),
    ]
    .into_iter()
    .enumerate()
    {
        let rule = single_rule(
            &format!("LT-INTEGRITY-{:04}", 420 + index),
            BinaryFormat::Pe,
            feature,
            PredicateOperator::BetweenInclusive,
            ExpectedValue::range(FeatureValue::Int(-5), FeatureValue::Int(5)),
        );
        let mut ctx = context("PE");
        ctx.insert_present(feature, FeatureValue::Int(actual))
            .expect("insert int");
        let outcome = run_with_catalog(rule, &ctx, &catalog);
        assert_eq!(
            outcome.findings()[0].status(),
            if matched {
                FindingStatus::Match
            } else {
                FindingStatus::NoMatch
            },
            "actual={actual}"
        );
    }

    let unknown_rule = single_rule(
        "LT-INTEGRITY-0430",
        BinaryFormat::Pe,
        feature,
        PredicateOperator::BetweenInclusive,
        ExpectedValue::range(FeatureValue::Int(-5), FeatureValue::Int(5)),
    );
    let mut ctx = context("PE");
    ctx.insert_unknown(feature, AvailabilityReason::HeaderUnparsed)
        .expect("insert unknown");
    let outcome = run_with_catalog(unknown_rule, &ctx, &catalog);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Indeterminate);
}

fn string_set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[test]
fn set_contains_and_set_contains_any_matrix() {
    let contains = single_rule(
        "LT-INTEGRITY-0501",
        BinaryFormat::Pe,
        "binary.parser_diagnostic_codes",
        PredicateOperator::SetContains,
        ExpectedValue::scalar(FeatureValue::String("PE_SECTION_OUT_OF_BOUNDS".to_string())),
    );
    let contains_any = single_rule(
        "LT-INTEGRITY-0502",
        BinaryFormat::Pe,
        "binary.parser_diagnostic_codes",
        PredicateOperator::SetContainsAny,
        ExpectedValue::strings(vec!["A".to_string(), "B".to_string()]),
    );
    let feature = "binary.parser_diagnostic_codes";

    let mut ctx = context("PE");
    ctx.insert_present(
        feature,
        FeatureValue::StringSet(string_set(&["PE_SECTION_OUT_OF_BOUNDS", "B", "OTHER"])),
    )
    .expect("insert set");
    assert_eq!(
        run(contains.clone(), &ctx).findings()[0].status(),
        FindingStatus::Match
    );
    assert_eq!(
        run(contains_any.clone(), &ctx).findings()[0].status(),
        FindingStatus::Match
    );
    assert_eq!(
        run(contains.clone(), &ctx).findings()[0].condition_results()[0]
            .actual_value()
            .and_then(FeatureValue::as_string_set)
            .map(|set| set.len()),
        Some(3)
    );

    let mut empty = context("PE");
    empty
        .insert_present(feature, FeatureValue::StringSet(BTreeSet::new()))
        .expect("insert empty");
    assert_eq!(
        run(contains.clone(), &empty).findings()[0].status(),
        FindingStatus::NoMatch
    );
    assert_eq!(
        run(contains_any.clone(), &empty).findings()[0].status(),
        FindingStatus::NoMatch
    );

    let mut missing = context("PE");
    missing
        .insert_present(feature, FeatureValue::StringSet(string_set(&["C"])))
        .expect("insert");
    assert_eq!(
        run(contains.clone(), &missing).findings()[0].status(),
        FindingStatus::NoMatch
    );
    assert_eq!(
        run(contains_any, &missing).findings()[0].status(),
        FindingStatus::NoMatch
    );

    for rule in [
        contains,
        single_rule(
            "LT-INTEGRITY-0503",
            BinaryFormat::Pe,
            feature,
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["A".to_string()]),
        ),
    ] {
        let unknown = outcome_for_state(
            rule.clone(),
            "PE",
            feature,
            FeatureAvailability::Unknown(AvailabilityReason::ParserTruncated),
            ObservationCompleteness::Complete,
        );
        assert_eq!(unknown.findings()[0].status(), FindingStatus::Indeterminate);
        let absent = outcome_for_state(
            rule,
            "PE",
            feature,
            FeatureAvailability::AbsentConfirmed,
            ObservationCompleteness::Complete,
        );
        assert_eq!(absent.findings()[0].status(), FindingStatus::Indeterminate);
    }
}

#[test]
fn count_operators_boundaries_and_unknown_matrix() {
    let feature = "binary.sections.rwx_descriptors";
    let cases = [
        (PredicateOperator::CountAtLeast, 2u64, 0usize, false),
        (PredicateOperator::CountAtLeast, 2, 1, false),
        (PredicateOperator::CountAtLeast, 2, 2, true),
        (PredicateOperator::CountAtLeast, 2, 3, true),
        (PredicateOperator::CountAtMost, 2, 1, true),
        (PredicateOperator::CountAtMost, 2, 2, true),
        (PredicateOperator::CountAtMost, 2, 3, false),
        (PredicateOperator::CountEquals, 2, 1, false),
        (PredicateOperator::CountEquals, 2, 2, true),
        (PredicateOperator::CountEquals, 2, 3, false),
    ];
    for (index, (operator, expected, actual_count, matched)) in cases.into_iter().enumerate() {
        let rule = single_rule(
            &format!("LT-INTEGRITY-{:04}", 600 + index),
            BinaryFormat::Pe,
            feature,
            operator,
            ExpectedValue::count(expected),
        );
        let mut ctx = context("PE");
        let values: Vec<String> = (0..actual_count).map(|i| format!("s{i}")).collect();
        let set: BTreeSet<String> = values.into_iter().collect();
        ctx.insert_present(feature, FeatureValue::StringSet(set))
            .expect("insert");
        let status = run(rule, &ctx).findings()[0].status();
        assert_eq!(
            status,
            if matched {
                FindingStatus::Match
            } else {
                FindingStatus::NoMatch
            },
            "{operator:?} actual_count={actual_count}"
        );
    }

    let rule = single_rule(
        "LT-INTEGRITY-0620",
        BinaryFormat::Pe,
        feature,
        PredicateOperator::CountAtLeast,
        ExpectedValue::count(1),
    );
    for (availability, expected_reason, completeness) in [
        (
            FeatureAvailability::Unknown(AvailabilityReason::ParserTruncated),
            AvailabilityReason::ParserTruncated,
            ObservationCompleteness::Complete,
        ),
        (
            FeatureAvailability::Present(FeatureValue::StringSet(string_set(&["x"]))),
            AvailabilityReason::SilentPartialCap,
            ObservationCompleteness::Partial,
        ),
        (
            FeatureAvailability::AbsentConfirmed,
            AvailabilityReason::SilentPartialCap,
            ObservationCompleteness::Complete,
        ),
    ] {
        // AbsentConfirmed has no availability_reason; only check reason for
        // unknown/partial observations.
        let outcome = outcome_for_state(
            rule.clone(),
            "PE",
            feature,
            availability.clone(),
            completeness,
        );
        assert_eq!(outcome.findings()[0].status(), FindingStatus::Indeterminate);
        if !matches!(availability, FeatureAvailability::AbsentConfirmed) {
            assert_eq!(
                outcome.findings()[0].condition_results()[0].availability_reason(),
                Some(expected_reason)
            );
        } else {
            assert_eq!(
                outcome.findings()[0].condition_results()[0].availability_reason(),
                None
            );
        }
        assert_eq!(
            outcome.findings()[0].condition_results()[0].actual_value(),
            None
        );
    }
}

#[test]
fn every_operator_returns_unknown_for_unknown_absent_and_partial_inputs() {
    let feature_bool = "pe.alignment_relation_inconsistent";
    let feature_uint = "test.uint";
    let feature_set = "binary.sections.rwx_descriptors";
    let cases: Vec<(&str, BinaryFormat, PredicateOperator, ExpectedValue)> = vec![
        (
            feature_bool,
            BinaryFormat::Pe,
            PredicateOperator::InSet,
            ExpectedValue::values(vec![FeatureValue::Bool(true)]),
        ),
        (
            feature_set,
            BinaryFormat::Pe,
            PredicateOperator::SetContains,
            ExpectedValue::scalar(FeatureValue::String("x".into())),
        ),
        (
            feature_set,
            BinaryFormat::Pe,
            PredicateOperator::SetContainsAny,
            ExpectedValue::strings(vec!["x".into()]),
        ),
        (
            feature_set,
            BinaryFormat::Pe,
            PredicateOperator::CountAtLeast,
            ExpectedValue::count(1),
        ),
        (
            feature_set,
            BinaryFormat::Pe,
            PredicateOperator::CountAtMost,
            ExpectedValue::count(1),
        ),
        (
            feature_set,
            BinaryFormat::Pe,
            PredicateOperator::CountEquals,
            ExpectedValue::count(1),
        ),
        (
            feature_uint,
            BinaryFormat::Pe,
            PredicateOperator::Lt,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
        (
            feature_uint,
            BinaryFormat::Pe,
            PredicateOperator::Le,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
        (
            feature_uint,
            BinaryFormat::Pe,
            PredicateOperator::Gt,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
        (
            feature_uint,
            BinaryFormat::Pe,
            PredicateOperator::Ge,
            ExpectedValue::scalar(FeatureValue::UInt(1)),
        ),
        (
            feature_uint,
            BinaryFormat::Pe,
            PredicateOperator::BetweenInclusive,
            ExpectedValue::range(FeatureValue::UInt(1), FeatureValue::UInt(2)),
        ),
    ];
    for (index, (feature, format, operator, expected)) in cases.into_iter().enumerate() {
        let rule = single_rule(
            &format!("LT-INTEGRITY-{:04}", 800 + index),
            format,
            feature,
            operator,
            expected,
        );
        let present_value = if feature == feature_bool {
            FeatureValue::Bool(true)
        } else if feature == feature_uint {
            FeatureValue::UInt(1)
        } else {
            FeatureValue::StringSet(string_set(&["x"]))
        };
        let inputs = [
            (
                FeatureAvailability::Unknown(AvailabilityReason::HeaderUnparsed),
                ObservationCompleteness::Complete,
            ),
            (
                FeatureAvailability::AbsentConfirmed,
                ObservationCompleteness::Complete,
            ),
            (
                FeatureAvailability::Present(present_value),
                ObservationCompleteness::Partial,
            ),
        ];
        for (availability, completeness) in inputs {
            let outcome =
                outcome_for_state(rule.clone(), "PE", feature, availability, completeness);
            assert_eq!(
                outcome.findings()[0].status(),
                FindingStatus::Indeterminate,
                "case {index} {operator:?}"
            );
            let cond = &outcome.findings()[0].condition_results()[0];
            assert_eq!(cond.result(), ConditionResultValue::Unknown);
            assert_eq!(cond.actual_value(), None);
            assert_eq!(cond.stop_reason(), None);
        }
    }
}

#[test]
fn type_mismatch_context_value_is_evaluation_failed_not_no_match() {
    let rule = single_rule(
        "LT-INTEGRITY-0701",
        BinaryFormat::Pe,
        "pe.alignment_relation_inconsistent",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Bool(true)),
    );
    let mut ctx = context("PE");
    ctx.insert_present("pe.alignment_relation_inconsistent", FeatureValue::UInt(7))
        .expect("insert wrong type");
    let outcome = run(rule, &ctx);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::EvaluationFailed);
    assert_eq!(finding.status_reason(), Some("EVALUATION_FAILED"));
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::EvaluationFailed
    );
    assert_eq!(
        finding.evaluation_error().map(|error| error.code()),
        Some("FEATURE_VALUE_TYPE_MISMATCH")
    );
    assert_eq!(
        outcome.status(),
        layertrace_detection::EvaluationStatus::Partial
    );
}
