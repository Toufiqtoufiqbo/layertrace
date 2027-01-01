mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    AnalysisCompleteness, Condition, ConditionResultValue, DeadlineCheck, DetectionError,
    DetectionLimits, EvaluationOutcome, EvaluationStatus, FeatureContext, FeatureValue,
    FindingStatus, NeverDeadline, NotEvaluatedReason, RuleRegistry, RuleStatus, RuleValidationCode,
    StopReason, evaluate,
};

fn registry_rules(rules: Vec<layertrace_detection::RuleSpec>) -> RuleRegistry {
    RuleRegistry::custom(
        rules,
        &test_catalog(),
        &DetectionLimits::provisional_default(),
    )
    .expect("valid registry")
}

fn eval_with_limits(
    registry: &RuleRegistry,
    ctx: &FeatureContext,
    limits: &DetectionLimits,
) -> EvaluationOutcome {
    let mut deadline = NeverDeadline;
    evaluate(registry, ctx, limits, &mut deadline)
}

fn format_only_rule(id: &str) -> layertrace_detection::RuleSpec {
    active_rule(
        id,
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    )
}

fn bool_only_rule(id: &str, feature: &str) -> layertrace_detection::RuleSpec {
    active_rule(
        id,
        vec![BinaryFormat::Pe],
        vec![feature],
        eq_bool(feature, true),
    )
}

fn two_bool_rule(id: &str) -> layertrace_detection::RuleSpec {
    active_rule(
        id,
        vec![BinaryFormat::Pe],
        vec!["pe.alignment_relation_inconsistent", "test.bool_b"],
        Condition::all(vec![
            eq_bool("pe.alignment_relation_inconsistent", true),
            eq_bool("test.bool_b", true),
        ]),
    )
}

#[test]
fn work_units_exact_charges_for_applicability_materialization_leaf_and_finalization() {
    let ctx = context("PE");
    let limits = DetectionLimits::provisional_default();

    let format_outcome = eval_with_limits(
        &registry_rules(vec![format_only_rule("LT-INTEGRITY-1001")]),
        &ctx,
        &limits,
    );
    assert_eq!(format_outcome.findings()[0].status(), FindingStatus::Match);
    // 1 applicability + 1 artifact.format materialization + 1 leaf + 1 finalization.
    assert_eq!(format_outcome.work_units_used(), 4);

    let mut bool_ctx = context("PE");
    bool_ctx
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("bool");
    let bool_outcome = eval_with_limits(
        &registry_rules(vec![bool_only_rule(
            "LT-INTEGRITY-1002",
            "pe.alignment_relation_inconsistent",
        )]),
        &bool_ctx,
        &limits,
    );
    assert_eq!(bool_outcome.findings()[0].status(), FindingStatus::Match);
    // 1 applicability + 1 format materialization + 1 bool materialization + 1 leaf + 1 finalization.
    assert_eq!(bool_outcome.work_units_used(), 5);

    let mut two_ctx = context("PE");
    two_ctx
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .expect("a");
    two_ctx
        .insert_present("test.bool_b", FeatureValue::Bool(true))
        .expect("b");
    let two_outcome = eval_with_limits(
        &registry_rules(vec![two_bool_rule("LT-INTEGRITY-1003")]),
        &two_ctx,
        &limits,
    );
    assert_eq!(two_outcome.findings()[0].status(), FindingStatus::Match);
    // 1 applicability + format + two distinct features materialized + 2 leaves + 1 finalization.
    assert_eq!(two_outcome.work_units_used(), 7);

    let elf_ctx = context("ELF");
    let not_applicable = eval_with_limits(
        &registry_rules(vec![format_only_rule("LT-INTEGRITY-1004")]),
        &elf_ctx,
        &limits,
    );
    assert_eq!(
        not_applicable.findings()[0].status(),
        FindingStatus::NotApplicable
    );
    // 1 applicability + 1 format materialization + 1 finalization; no leaf work.
    assert_eq!(not_applicable.work_units_used(), 3);

    // Feature materialization is cached per artifact/feature across rules.
    let two_rules = registry_rules(vec![
        bool_only_rule("LT-INTEGRITY-1005", "pe.alignment_relation_inconsistent"),
        bool_only_rule("LT-INTEGRITY-1006", "pe.alignment_relation_inconsistent"),
    ]);
    let repeated = eval_with_limits(&two_rules, &bool_ctx, &limits);
    assert_eq!(repeated.findings().len(), 2);
    // Rule 1: 5. Rule 2: applicability 1 + no materialization + leaf 1 + finalization 1 = 3.
    assert_eq!(repeated.work_units_used(), 8);
}

#[test]
fn work_budget_stops_before_rule_when_zero() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1010")]);
    let limits = DetectionLimits::provisional_default().with_work_budget_units(0);
    let outcome = eval_with_limits(&registry, &ctx, &limits);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(outcome.work_units_used(), 0);
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        NotEvaluatedReason::WorkBudget
    );
}

#[test]
fn work_budget_exhausted_at_materialization_produces_partial_never_match() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1011")]);
    let limits = DetectionLimits::provisional_default().with_work_budget_units(1);
    let outcome = eval_with_limits(&registry, &ctx, &limits);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(outcome.work_units_used(), 1);
    assert_eq!(outcome.findings().len(), 1);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Partial);
    assert_eq!(finding.status_reason(), Some("WORK_BUDGET"));
    assert_eq!(
        finding.analysis_completeness(),
        AnalysisCompleteness::Partial
    );
    assert_eq!(finding.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(finding.condition_results().len(), 1);
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::NotEvaluated
    );
    assert_eq!(
        finding.condition_results()[0].stop_reason(),
        Some(StopReason::WorkBudget)
    );
    assert_eq!(finding.matched_condition_count(), 0);
    assert_eq!(finding.not_evaluated_condition_count(), 1);
    assert_eq!(outcome.not_evaluated_total(), 0);
}

#[test]
fn work_budget_exhausted_at_finalization_turns_would_be_match_into_partial() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1012")]);
    let limits = DetectionLimits::provisional_default().with_work_budget_units(3);
    let outcome = eval_with_limits(&registry, &ctx, &limits);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(outcome.work_units_used(), 3);
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Partial);
    assert_eq!(finding.status_reason(), Some("WORK_BUDGET"));
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::True
    );
    assert_eq!(finding.matched_condition_count(), 1);
    assert_eq!(
        finding.analysis_completeness(),
        AnalysisCompleteness::Partial
    );
    assert_ne!(finding.status(), FindingStatus::Match);
}

#[test]
fn work_budget_exact_is_enough_and_second_rule_is_not_evaluated() {
    let ctx = context("PE");
    let registry = registry_rules(vec![
        format_only_rule("LT-INTEGRITY-1013"),
        format_only_rule("LT-INTEGRITY-1014"),
    ]);
    let limits = DetectionLimits::provisional_default().with_work_budget_units(4);
    let outcome = eval_with_limits(&registry, &ctx, &limits);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
    assert_eq!(outcome.work_units_used(), 4);
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(
        outcome.findings()[0].rule_id().as_str(),
        "LT-INTEGRITY-1013"
    );
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].rule_id().as_str(),
        "LT-INTEGRITY-1014"
    );
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        NotEvaluatedReason::WorkBudget
    );

    let enough = limits.with_work_budget_units(7);
    let completed = eval_with_limits(&registry, &ctx, &enough);
    assert_eq!(completed.status(), EvaluationStatus::Completed);
    assert_eq!(completed.stop_reason(), None);
    // Rule 1: 4 units; rule 2 reuses artifact.format: applicability + leaf + finalization = 3.
    assert_eq!(completed.work_units_used(), 7);
    assert_eq!(completed.findings().len(), 2);
    assert_eq!(completed.not_evaluated_total(), 0);
}

#[test]
fn work_units_never_exceed_budget_for_every_budget() {
    let mut ctx = context("PE");
    ctx.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .expect("bool");
    ctx.insert_present("test.bool_b", FeatureValue::Bool(true))
        .expect("bool2");
    let registry = registry_rules(vec![
        format_only_rule("LT-INTEGRITY-1015"),
        two_bool_rule("LT-INTEGRITY-1016"),
    ]);
    for budget in 0..=20 {
        let limits = DetectionLimits::provisional_default().with_work_budget_units(budget);
        let outcome = eval_with_limits(&registry, &ctx, &limits);
        assert!(outcome.work_units_used() <= budget, "budget {budget}");
        assert_eq!(outcome.work_budget_units(), budget);
        for finding in outcome.findings() {
            if finding.analysis_completeness() == AnalysisCompleteness::Partial {
                assert_eq!(finding.status(), FindingStatus::Partial, "budget {budget}");
            }
        }
        if budget >= 10 {
            assert_eq!(
                outcome.status(),
                EvaluationStatus::Completed,
                "budget {budget}"
            );
            assert_eq!(outcome.work_units_used(), 10, "budget {budget}");
            assert!(
                outcome
                    .findings()
                    .iter()
                    .all(|finding| finding.status() == FindingStatus::Match)
            );
        }
    }
}

#[test]
fn memory_budget_zero_rejects_condition_result_and_lists_rule_not_evaluated() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1020")]);
    let limits = DetectionLimits::provisional_default().with_memory_budget_bytes(0);
    let outcome = eval_with_limits(&registry, &ctx, &limits);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::MemoryBudget));
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.memory_peak_accounted_bytes(), 0);
    assert_eq!(outcome.memory_budget_bytes(), 0);
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert!(outcome.not_evaluated().is_empty());
    assert!(outcome.not_evaluated_truncated());
}

#[test]
fn memory_budget_rejected_at_finding_stage_releases_rule_memory_and_never_matches() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1021")]);
    let limits = DetectionLimits::provisional_default().with_memory_budget_bytes(500);
    let outcome = eval_with_limits(&registry, &ctx, &limits);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::MemoryBudget));
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        NotEvaluatedReason::MemoryBudget
    );
    assert!(outcome.memory_peak_accounted_bytes() > 0);
    assert!(outcome.memory_peak_accounted_bytes() <= 500);

    let normal = eval_with_limits(&registry, &ctx, &DetectionLimits::provisional_default());
    assert_eq!(normal.findings()[0].status(), FindingStatus::Match);
    assert!(normal.memory_peak_accounted_bytes() > outcome.memory_peak_accounted_bytes());
    assert!(normal.memory_peak_accounted_bytes() <= normal.memory_budget_bytes());
}

#[test]
fn max_findings_zero_and_one_stop_with_explicit_disclosure() {
    let ctx = context("PE");
    let registry = registry_rules(vec![
        format_only_rule("LT-INTEGRITY-1030"),
        format_only_rule("LT-INTEGRITY-1031"),
    ]);

    let zero_limits = DetectionLimits::provisional_default().with_max_findings(0);
    let zero = eval_with_limits(&registry, &ctx, &zero_limits);
    assert_eq!(zero.status(), EvaluationStatus::Partial);
    assert_eq!(zero.stop_reason(), Some(StopReason::MaxFindings));
    assert!(zero.findings().is_empty());
    assert_eq!(zero.not_evaluated_total(), 2);
    assert_eq!(zero.work_units_used(), 0);
    assert!(
        zero.not_evaluated()
            .iter()
            .all(|record| record.reason() == NotEvaluatedReason::MaxFindings)
    );

    let one_limits = DetectionLimits::provisional_default().with_max_findings(1);
    let one = eval_with_limits(&registry, &ctx, &one_limits);
    assert_eq!(one.status(), EvaluationStatus::Partial);
    assert_eq!(one.stop_reason(), Some(StopReason::MaxFindings));
    assert_eq!(one.findings().len(), 1);
    assert_eq!(one.findings()[0].rule_id().as_str(), "LT-INTEGRITY-1030");
    assert_eq!(one.findings()[0].status(), FindingStatus::Match);
    assert_eq!(one.not_evaluated_total(), 1);
    assert_eq!(
        one.not_evaluated()[0].rule_id().as_str(),
        "LT-INTEGRITY-1031"
    );
    assert_eq!(
        one.not_evaluated()[0].reason(),
        NotEvaluatedReason::MaxFindings
    );
}

struct FakeDeadline {
    calls: Rc<Cell<usize>>,
    expire_at_call: usize,
    log: Rc<RefCell<Vec<bool>>>,
}

impl FakeDeadline {
    fn new(expire_at_call: usize) -> Self {
        Self {
            calls: Rc::new(Cell::new(0)),
            expire_at_call,
            log: Rc::new(RefCell::new(Vec::new())),
        }
    }
}

impl DeadlineCheck for FakeDeadline {
    fn is_expired(&mut self) -> bool {
        let call = self.calls.get() + 1;
        self.calls.set(call);
        let expired = call >= self.expire_at_call;
        self.log.borrow_mut().push(expired);
        expired
    }
}

#[test]
fn deadline_expired_at_start_produces_no_findings_and_not_evaluated() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1040")]);
    let limits = DetectionLimits::provisional_default();
    let mut deadline = FakeDeadline::new(1);
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(deadline.calls.get(), 1);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.work_units_used(), 0);
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        NotEvaluatedReason::Deadline
    );
}

#[test]
fn deadline_expired_before_rule_boundary_lists_rule_not_evaluated() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1041")]);
    let limits = DetectionLimits::provisional_default();
    let mut deadline = FakeDeadline::new(2);
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(deadline.calls.get(), 2);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    assert!(outcome.findings().is_empty());
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        NotEvaluatedReason::Deadline
    );
}

#[test]
fn deadline_expired_after_applicability_produces_partial_with_not_evaluated_conditions() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1042")]);
    let limits = DetectionLimits::provisional_default();
    let mut deadline = FakeDeadline::new(3);
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Partial);
    assert_eq!(finding.status_reason(), Some("DEADLINE"));
    assert_eq!(
        finding.analysis_completeness(),
        AnalysisCompleteness::Partial
    );
    assert_eq!(finding.condition_results().len(), 1);
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::NotEvaluated
    );
    assert_eq!(
        finding.condition_results()[0].stop_reason(),
        Some(StopReason::Deadline)
    );
    assert_eq!(outcome.work_units_used(), 3);
    assert!(outcome.memory_peak_accounted_bytes() <= outcome.memory_budget_bytes());
}

#[test]
fn deadline_expired_before_finalization_keeps_evaluated_condition_but_marks_partial() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1043")]);
    let limits = DetectionLimits::provisional_default();
    let mut deadline = FakeDeadline::new(4);
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    let finding = &outcome.findings()[0];
    assert_eq!(finding.status(), FindingStatus::Partial);
    assert_eq!(finding.status_reason(), Some("DEADLINE"));
    assert_eq!(
        finding.condition_results()[0].result(),
        ConditionResultValue::True
    );
    assert_eq!(finding.matched_condition_count(), 1);
    assert_ne!(finding.status(), FindingStatus::Match);
    assert_eq!(outcome.work_units_used(), 4);
}

#[test]
fn deadline_between_rules_preserves_completed_prefix_and_stops_next_rule() {
    let ctx = context("PE");
    let registry = registry_rules(vec![
        format_only_rule("LT-INTEGRITY-1044"),
        format_only_rule("LT-INTEGRITY-1045"),
    ]);
    let limits = DetectionLimits::provisional_default();
    let mut deadline = FakeDeadline::new(5);
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    assert_eq!(outcome.findings().len(), 1);
    assert_eq!(
        outcome.findings()[0].rule_id().as_str(),
        "LT-INTEGRITY-1044"
    );
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
    assert_eq!(outcome.not_evaluated_total(), 1);
    assert_eq!(
        outcome.not_evaluated()[0].rule_id().as_str(),
        "LT-INTEGRITY-1045"
    );
    assert_eq!(
        outcome.not_evaluated()[0].reason(),
        NotEvaluatedReason::Deadline
    );
}

#[test]
fn check_interval_forces_cooperative_deadline_checks_and_zero_interval_is_bounded() {
    let ctx = context("PE");
    let mut ctx2 = ctx.clone();
    ctx2.insert_present(
        "pe.alignment_relation_inconsistent",
        FeatureValue::Bool(true),
    )
    .expect("bool");
    ctx2.insert_present("test.bool_b", FeatureValue::Bool(true))
        .expect("bool2");
    let registry = registry_rules(vec![two_bool_rule("LT-INTEGRITY-1046")]);
    let limits = DetectionLimits::provisional_default().with_check_interval_units(1);
    let mut deadline = FakeDeadline::new(3);
    let outcome = evaluate(&registry, &ctx2, &limits, &mut deadline);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::Deadline));
    // With interval 1, deadline was consulted after the very first work unit.
    assert!(deadline.calls.get() >= 3);
    assert!(outcome.work_units_used() <= outcome.work_budget_units());
    for finding in outcome.findings() {
        assert_ne!(finding.status(), FindingStatus::Match);
        assert_ne!(finding.status(), FindingStatus::NoMatch);
    }

    // Zero interval is treated as one work unit, never a panic/zero division.
    let zero_interval = DetectionLimits::provisional_default()
        .with_check_interval_units(0)
        .with_work_budget_units(2);
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx2, &zero_interval, &mut deadline);
    assert!(outcome.work_units_used() <= 2);
    assert_eq!(outcome.status(), EvaluationStatus::Partial);
    assert_eq!(outcome.stop_reason(), Some(StopReason::WorkBudget));
}

#[test]
fn limits_are_clamped_to_hard_ceilings_and_recorded_in_outcome() {
    let ctx = context("PE");
    let registry = registry_rules(vec![format_only_rule("LT-INTEGRITY-1050")]);
    let huge = DetectionLimits::provisional_default()
        .with_max_rules(usize::MAX)
        .with_max_conditions_per_rule(usize::MAX)
        .with_max_evaluation_depth(usize::MAX)
        .with_max_findings(usize::MAX)
        .with_max_evidence_refs_per_finding(usize::MAX)
        .with_work_budget_units(u64::MAX)
        .with_memory_budget_bytes(u64::MAX)
        .with_deadline_ms(u64::MAX)
        .with_check_interval_units(u64::MAX)
        .with_max_not_evaluated_records(usize::MAX);
    let outcome = eval_with_limits(&registry, &ctx, &huge);
    assert_eq!(
        outcome.work_budget_units(),
        DetectionLimits::HARD_MAX_WORK_BUDGET_UNITS
    );
    assert_eq!(
        outcome.memory_budget_bytes(),
        DetectionLimits::HARD_MAX_MEMORY_BUDGET_BYTES
    );
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
}

#[test]
fn registry_rule_count_limit_is_enforced() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default().with_max_rules(1);
    let error = RuleRegistry::custom(
        vec![
            format_only_rule("LT-INTEGRITY-1060"),
            format_only_rule("LT-INTEGRITY-1061"),
        ],
        &catalog,
        &limits,
    )
    .expect_err("rule count must be rejected");
    match error {
        DetectionError::RuleValidation(report) => {
            assert!(
                report
                    .issues()
                    .iter()
                    .any(|issue| issue.code() == RuleValidationCode::RuleCountLimitExceeded)
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Inactive rules still count toward max_rules and are never silently dropped.
    let mut pending = format_only_rule("LT-INTEGRITY-1062");
    pending = layertrace_detection::RuleSpec::new(
        pending.rule_id().clone(),
        1,
        pending.name(),
        pending.description(),
        pending.category(),
        pending.supported_formats().to_vec(),
        pending.required_features().to_vec(),
        pending.condition().clone(),
        pending.severity(),
        pending.finding_class(),
        RuleStatus::Disabled,
        pending.provenance().clone(),
        pending.compatibility().clone(),
    );
    let ok = RuleRegistry::custom(vec![pending], &catalog, &limits).expect("one disabled rule");
    assert_eq!(ok.len(), 1);
    assert_eq!(ok.active_rule_count(), 0);
}
