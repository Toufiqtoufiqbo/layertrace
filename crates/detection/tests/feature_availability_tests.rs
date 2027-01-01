mod common;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AvailabilityReason, ConditionResultValue, DetectionLimits, ExpectedValue, FeatureAvailability,
    FeatureCatalog, FeatureContext, FeatureObservation, FeatureProvenance, FeatureSourceLayer,
    FeatureValue, FindingStatus, NeverDeadline, ObservationCompleteness, ObservationKind,
    ParserProvenanceStatus, PredicateOperator, RuleRegistry, RuleSpec, evaluate,
};

fn simple_rule(
    id: &str,
    feature: &str,
    operator: PredicateOperator,
    expected: ExpectedValue,
) -> RuleSpec {
    active_rule(
        id,
        vec![BinaryFormat::Pe],
        vec![feature],
        predicate(feature, operator, expected),
    )
}

fn run(rule: RuleSpec, ctx: &FeatureContext) -> layertrace_detection::EvaluationOutcome {
    let catalog = FeatureCatalog::mvp();
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(vec![rule], &catalog, &limits).expect("valid rule");
    let mut deadline = NeverDeadline;
    evaluate(&registry, ctx, &limits, &mut deadline)
}

#[test]
fn present_absent_unknown_truth_preservation() {
    let rule_present = simple_rule(
        "LT-INTEGRITY-0101",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeaturePresent,
        ExpectedValue::none(),
    );
    let rule_absent = simple_rule(
        "LT-INTEGRITY-0102",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeatureAbsent,
        ExpectedValue::none(),
    );

    let mut present = context("PE");
    present
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("present");
    let mut absent = context("PE");
    absent
        .insert_absent_confirmed("pe.alignment_relation_inconsistent")
        .expect("absent");
    let mut unknown = context("PE");
    unknown
        .insert_unknown(
            "pe.alignment_relation_inconsistent",
            AvailabilityReason::ParserTruncated,
        )
        .expect("unknown");

    let finding = run(rule_present.clone(), &present).findings()[0].clone();
    assert_eq!(finding.status(), FindingStatus::Match);
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::True
    );

    let finding = run(rule_present.clone(), &absent).findings()[0].clone();
    assert_eq!(finding.status(), FindingStatus::NoMatch);
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::False
    );
    assert_eq!(
        finding.condition_results()[0].availability(),
        Some(&FeatureAvailability::AbsentConfirmed)
    );

    let outcome = run(rule_present, &unknown);
    let finding = outcome.findings()[0].clone();
    assert_eq!(finding.status(), FindingStatus::Indeterminate);
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::Unknown
    );
    assert_eq!(
        finding.condition_results()[0].availability_reason(),
        Some(AvailabilityReason::ParserTruncated)
    );
    assert_eq!(
        finding.availability_reasons(),
        &[AvailabilityReason::ParserTruncated]
    );

    let finding = run(rule_absent.clone(), &absent).findings()[0].clone();
    assert_eq!(finding.status(), FindingStatus::Match);
    let finding = run(rule_absent.clone(), &present).findings()[0].clone();
    assert_eq!(finding.status(), FindingStatus::NoMatch);
    let finding = run(rule_absent, &unknown).findings()[0].clone();
    assert_eq!(finding.status(), FindingStatus::Indeterminate);
}

#[test]
fn every_unknown_reason_is_preserved() {
    let reasons = [
        AvailabilityReason::UnsupportedFormat,
        AvailabilityReason::HeaderUnparsed,
        AvailabilityReason::FeatureNotImplemented,
        AvailabilityReason::ParserTruncated,
        AvailabilityReason::ParserLimitReached,
        AvailabilityReason::SilentPartialCap,
        AvailabilityReason::BudgetOrDeadline,
        AvailabilityReason::EvidenceCapacity,
        AvailabilityReason::InternalError,
    ];
    let rule = simple_rule(
        "LT-INTEGRITY-0103",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeaturePresent,
        ExpectedValue::none(),
    );
    for reason in reasons {
        let mut ctx = context("PE");
        ctx.insert_unknown("pe.alignment_relation_inconsistent", reason)
            .expect("insert");
        let outcome = run(rule.clone(), &ctx);
        let finding = &outcome.findings()[0];
        assert_eq!(finding.status(), FindingStatus::Indeterminate);
        assert_eq!(
            finding.condition_results()[0].result(),
            ConditionResultValue::Unknown
        );
        assert_eq!(
            finding.condition_results()[0].availability_reason(),
            Some(reason)
        );
        assert_eq!(finding.availability_reasons(), &[reason]);
    }
}

#[test]
fn missing_feature_is_unknown_never_absent_confirmed() {
    let rule = simple_rule(
        "LT-INTEGRITY-0104",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeatureAbsent,
        ExpectedValue::none(),
    );
    let ctx = context("PE");
    let outcome = run(rule, &ctx);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Indeterminate);
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::Unknown
    );
    assert_eq!(
        finding.condition_results()[0].availability_reason(),
        Some(AvailabilityReason::FeatureNotImplemented)
    );
    assert_ne!(
        finding.condition_results()[0].availability(),
        Some(&FeatureAvailability::AbsentConfirmed)
    );
}

#[test]
fn partial_feature_is_unknown_and_never_used_as_complete_value_or_absence() {
    let present_rule = simple_rule(
        "LT-INTEGRITY-0105",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeaturePresent,
        ExpectedValue::none(),
    );
    let absent_rule = simple_rule(
        "LT-INTEGRITY-0106",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeatureAbsent,
        ExpectedValue::none(),
    );
    let mut ctx = context("PE");
    let observation = FeatureObservation::present(
        key("pe.alignment_relation_inconsistent"),
        FeatureValue::Bool(true),
    )
    .partial();
    ctx.insert_observation(observation).expect("partial");

    for rule in [present_rule, absent_rule] {
        let outcome = run(rule, &ctx);
        let finding = &outcome.findings()[0];
        assert_eq!(finding.status(), FindingStatus::Indeterminate);
        assert_eq!(
            finding.condition_results()[0].availability_reason(),
            Some(AvailabilityReason::SilentPartialCap)
        );
        assert_eq!(
            finding.condition_results()[0].availability(),
            Some(&FeatureAvailability::Unknown(
                AvailabilityReason::SilentPartialCap
            ))
        );
    }
}

#[test]
fn unsupported_format_is_not_applicable_not_no_match() {
    let rule = simple_rule(
        "LT-INTEGRITY-0107",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::FeaturePresent,
        ExpectedValue::none(),
    );
    let ctx = context("ELF");
    let outcome = run(rule, &ctx);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::NotApplicable);
    assert_eq!(finding.status_reason(), Some("FORMAT_NOT_SUPPORTED"));
    assert!(finding.condition_results().is_empty());
    assert_eq!(
        finding.analysis_completeness(),
        layertrace_detection::AnalysisCompleteness::Complete
    );
}

#[test]
fn context_rejects_duplicate_observation_and_preserves_provenance() {
    let mut ctx = context("PE");
    ctx.insert_unknown(
        "pe.alignment_relation_inconsistent",
        AvailabilityReason::ParserLimitReached,
    )
    .expect("insert");
    assert!(
        ctx.insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true)
        )
        .is_err()
    );

    let provenance = FeatureProvenance::new(
        ARTIFACT_SHA,
        "layertrace-binary-analysis",
        Some(BinaryFormat::Pe),
        Some("pe".to_string()),
        "0.2.0",
        ParserProvenanceStatus::NotIndependentlyVersioned,
        "layertrace.detection.features.v1",
        FeatureSourceLayer::RootBinaryAnalysis,
        ObservationKind::Parsed,
        None,
        true,
    )
    .expect("valid provenance");
    let observation = FeatureObservation::new(
        key("pe.alignment_relation_inconsistent"),
        FeatureAvailability::Present(FeatureValue::Bool(false)),
        ObservationCompleteness::Complete,
        Some(provenance.clone()),
    );
    let mut with_provenance = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    with_provenance
        .insert_observation(observation)
        .expect("insert");
    with_provenance
        .insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .expect("format");

    let rule = simple_rule(
        "LT-INTEGRITY-0108",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Bool(false)),
    );
    let outcome = run(rule, &with_provenance);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Match);
    let condition_provenance = finding.condition_results()[0]
        .provenance()
        .expect("provenance");
    assert_eq!(condition_provenance.tool_version(), "0.2.0");
    assert_eq!(condition_provenance.parser_version(), None);
    assert_eq!(
        condition_provenance.parser_provenance_status(),
        ParserProvenanceStatus::NotIndependentlyVersioned
    );
    assert_eq!(
        condition_provenance.feature_model_version(),
        layertrace_detection::DETECTION_FEATURE_MODEL_VERSION
    );
}

#[test]
fn format_availability_scope_and_unavailability_are_explicit_and_truth_preserving() {
    let rule = simple_rule(
        "LT-INTEGRITY-0109",
        "pe.alignment_relation_inconsistent",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Bool(true)),
    );

    // AbsentConfirmed artifact.format and explicit UnsupportedFormat reason are
    // scope incompatibility: NOT_APPLICABLE with no fabricated condition results.
    for observation in [
        FeatureObservation::absent_confirmed(key("artifact.format")),
        FeatureObservation::unknown(
            key("artifact.format"),
            AvailabilityReason::UnsupportedFormat,
        ),
    ] {
        let mut ctx = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
        ctx.insert_observation(observation)
            .expect("format observation");
        let outcome = run(rule.clone(), &ctx);
        let finding = &outcome.findings()[0];
        assert_eq!(finding.status(), FindingStatus::NotApplicable);
        assert_eq!(finding.status_reason(), Some("FORMAT_NOT_SUPPORTED"));
        assert!(finding.condition_results().is_empty());
        assert_eq!(finding.artifact_format(), BinaryFormat::None);
    }

    // Other missing-format reasons remain UNKNOWN data -> INDETERMINATE,
    // even when the rule's own condition evaluates TRUE.
    let mut header_unknown = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    header_unknown
        .insert_unknown("artifact.format", AvailabilityReason::HeaderUnparsed)
        .expect("unknown format");
    header_unknown
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("feature");
    let outcome = run(rule.clone(), &header_unknown);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Indeterminate);
    assert_eq!(
        finding.status_reason(),
        Some("FORMAT_UNAVAILABLE:HEADER_UNPARSED")
    );
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::True
    );

    // Partial artifact.format is UNKNOWN(SilentPartialCap), never trusted.
    let mut partial_format = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    partial_format
        .insert_observation(
            FeatureObservation::present(
                key("artifact.format"),
                FeatureValue::Enum("PE".to_string()),
            )
            .partial(),
        )
        .expect("partial format");
    partial_format
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("feature");
    let outcome = run(rule.clone(), &partial_format);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Indeterminate);
    assert_eq!(
        finding.status_reason(),
        Some("FORMAT_UNAVAILABLE:SILENT_PARTIAL_CAP")
    );

    // Invalid context enum/type is EVALUATION_FAILED, not INDETERMINATE/NO_MATCH.
    let mut invalid_enum = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    invalid_enum
        .insert_present(
            "artifact.format",
            FeatureValue::Enum("UNKNOWN_FORMAT".to_string()),
        )
        .expect("format");
    let outcome = run(rule.clone(), &invalid_enum);
    assert_eq!(
        outcome.findings()[0].status(),
        FindingStatus::EvaluationFailed
    );
    assert_eq!(
        outcome.findings()[0]
            .evaluation_error()
            .map(|error| error.code()),
        Some("INVALID_ARTIFACT_FORMAT")
    );
    let mut wrong_type = FeatureContext::new(ARTIFACT_SHA).expect("valid test sha");
    wrong_type
        .insert_present("artifact.format", FeatureValue::UInt(1))
        .expect("format");
    let outcome = run(rule, &wrong_type);
    assert_eq!(
        outcome.findings()[0].status(),
        FindingStatus::EvaluationFailed
    );
    assert_eq!(
        outcome.findings()[0]
            .evaluation_error()
            .map(|error| error.code()),
        Some("INVALID_ARTIFACT_FORMAT")
    );
}
