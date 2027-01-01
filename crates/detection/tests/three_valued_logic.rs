use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::TruthValue::{self, False, True, Unknown};
use layertrace_detection::{
    AvailabilityReason, Condition, DetectionLimits, ExpectedValue, FeatureContext, FeatureValue,
    FindingStatus, NeverDeadline, PredicateOperator, RuleRegistry, evaluate,
};

mod common;
use common::*;

#[test]
fn not_truth_table_every_row() {
    let rows = [(True, False), (False, True), (Unknown, Unknown)];
    for (input, expected) in rows {
        assert_eq!(input.negate(), expected, "NOT {input:?}");
    }
}

#[test]
fn and_truth_table_every_row() {
    let rows = [
        (True, True, True),
        (True, False, False),
        (True, Unknown, Unknown),
        (False, True, False),
        (False, False, False),
        (False, Unknown, False),
        (Unknown, True, Unknown),
        (Unknown, False, False),
        (Unknown, Unknown, Unknown),
    ];
    for (left, right, expected) in rows {
        assert_eq!(left.and(right), expected, "{left:?} AND {right:?}");
    }
}

#[test]
fn or_truth_table_every_row() {
    let rows = [
        (True, True, True),
        (True, False, True),
        (True, Unknown, True),
        (False, True, True),
        (False, False, False),
        (False, Unknown, Unknown),
        (Unknown, True, True),
        (Unknown, False, Unknown),
        (Unknown, Unknown, Unknown),
    ];
    for (left, right, expected) in rows {
        assert_eq!(left.or(right), expected, "{left:?} OR {right:?}");
    }
}

#[test]
fn truth_value_ordering_and_boolean_mapping_are_stable() {
    assert_eq!(TruthValue::from_bool(true), True);
    assert_eq!(TruthValue::from_bool(false), False);
    assert_eq!(True.as_str(), "TRUE");
    assert_eq!(False.as_str(), "FALSE");
    assert_eq!(Unknown.as_str(), "UNKNOWN");
    assert_eq!(TruthValue::all([True, Unknown, True]), Unknown);
    assert_eq!(TruthValue::any([False, Unknown, False]), Unknown);
    assert_eq!(TruthValue::all([Unknown, False]), False);
    assert_eq!(TruthValue::any([Unknown, True]), True);
    assert_eq!(TruthValue::all(Vec::<TruthValue>::new()), True);
    assert_eq!(TruthValue::any(Vec::<TruthValue>::new()), False);
}

// ---------------------------------------------------------------------------
// Evaluator-level Strong Kleene truth tables through actual condition ASTs
// ---------------------------------------------------------------------------

const FEATURE_A: &str = "test.bool_a";
const FEATURE_B: &str = "test.bool_b";

#[derive(Debug, Clone, Copy)]
enum Input {
    True,
    False,
    Unknown,
}

fn populate(ctx: &mut FeatureContext, feature: &str, input: Input) {
    match input {
        Input::True => ctx
            .insert_present(feature, FeatureValue::Bool(true))
            .expect("insert true"),
        Input::False => ctx
            .insert_present(feature, FeatureValue::Bool(false))
            .expect("insert false"),
        Input::Unknown => ctx
            .insert_unknown(feature, AvailabilityReason::ParserTruncated)
            .expect("insert unknown"),
    }
}

fn eval_binary(
    condition_kind: &str,
    left: Input,
    right: Input,
    expected_truth: TruthValue,
) -> layertrace_detection::EvaluationOutcome {
    let left_condition = eq_bool(FEATURE_A, true);
    let right_condition = eq_bool(FEATURE_B, true);
    let root = match condition_kind {
        "all" => Condition::all(vec![left_condition, right_condition]),
        "any" => Condition::any(vec![left_condition, right_condition]),
        "not-left" => Condition::negate(left_condition),
        _ => unreachable!(),
    };
    let rule = active_rule(
        "LT-INTEGRITY-0801",
        vec![BinaryFormat::Pe],
        vec![FEATURE_A, FEATURE_B],
        root,
    );
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(vec![rule], &catalog, &limits).expect("registry");
    let mut ctx = context("PE");
    populate(&mut ctx, FEATURE_A, left);
    populate(&mut ctx, FEATURE_B, right);
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    let finding = &outcome.findings()[0];
    let expected_status = match expected_truth {
        TruthValue::True => FindingStatus::Match,
        TruthValue::False => FindingStatus::NoMatch,
        TruthValue::Unknown => FindingStatus::Indeterminate,
    };
    assert_eq!(
        finding.status(),
        expected_status,
        "{condition_kind}({left:?}, {right:?}) expected {expected_truth:?}"
    );
    outcome
}

#[test]
fn evaluator_all_matches_all_nine_strong_kleene_rows_and_never_short_circuits() {
    use Input::{False as IFalse, True as ITrue, Unknown as IUnknown};
    use TruthValue::{False as TFalse, True as TTrue, Unknown as TUnknown};
    let rows = [
        (ITrue, ITrue, TTrue),
        (ITrue, IFalse, TFalse),
        (ITrue, IUnknown, TUnknown),
        (IFalse, ITrue, TFalse),
        (IFalse, IFalse, TFalse),
        (IFalse, IUnknown, TFalse),
        (IUnknown, ITrue, TUnknown),
        (IUnknown, IFalse, TFalse),
        (IUnknown, IUnknown, TUnknown),
    ];
    for (left, right, expected) in rows {
        let outcome = eval_binary("all", left, right, expected);
        let paths: Vec<&str> = outcome.findings()[0]
            .condition_results()
            .iter()
            .map(|result| result.path())
            .collect();
        assert_eq!(paths, vec!["root.0", "root.1"]);
        assert_eq!(
            outcome.findings()[0].matched_condition_count()
                + outcome.findings()[0].unmatched_condition_count()
                + outcome.findings()[0].unknown_condition_count(),
            2
        );
    }
}

#[test]
fn evaluator_any_matches_all_nine_strong_kleene_rows_and_never_short_circuits() {
    use Input::{False as IFalse, True as ITrue, Unknown as IUnknown};
    use TruthValue::{False as TFalse, True as TTrue, Unknown as TUnknown};
    let rows = [
        (ITrue, ITrue, TTrue),
        (ITrue, IFalse, TTrue),
        (ITrue, IUnknown, TTrue),
        (IFalse, ITrue, TTrue),
        (IFalse, IFalse, TFalse),
        (IFalse, IUnknown, TUnknown),
        (IUnknown, ITrue, TTrue),
        (IUnknown, IFalse, TUnknown),
        (IUnknown, IUnknown, TUnknown),
    ];
    for (left, right, expected) in rows {
        let outcome = eval_binary("any", left, right, expected);
        assert_eq!(outcome.findings()[0].condition_results().len(), 2);
    }
}

#[test]
fn evaluator_not_preserves_unknown_and_uses_root_not_path() {
    let outcome = eval_binary("not-left", Input::True, Input::True, TruthValue::False);
    assert_eq!(
        outcome.findings()[0].condition_results()[0].path(),
        "root.not"
    );
    eval_binary("not-left", Input::False, Input::True, TruthValue::True);
    let unknown = eval_binary("not-left", Input::Unknown, Input::True, TruthValue::Unknown);
    assert_eq!(
        unknown.findings()[0].condition_results()[0].availability_reason(),
        Some(AvailabilityReason::ParserTruncated)
    );
    assert_eq!(
        unknown.findings()[0].condition_results()[0].result(),
        layertrace_detection::ConditionResultValue::Unknown
    );
}

#[test]
fn nested_condition_paths_and_declaration_order_are_deterministic() {
    let root = Condition::any(vec![
        Condition::all(vec![
            eq_bool(FEATURE_A, true),
            Condition::negate(eq_bool(FEATURE_B, false)),
        ]),
        predicate(
            "artifact.format",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
        ),
    ]);
    let rule = active_rule(
        "LT-INTEGRITY-0802",
        vec![BinaryFormat::Pe],
        vec!["artifact.format", FEATURE_A, FEATURE_B],
        root,
    );
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(vec![rule], &catalog, &limits).expect("registry");
    let mut ctx = context("PE");
    populate(&mut ctx, FEATURE_A, Input::True);
    populate(&mut ctx, FEATURE_B, Input::True);
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &ctx, &limits, &mut deadline);
    let paths: Vec<&str> = outcome.findings()[0]
        .condition_results()
        .iter()
        .map(|result| result.path())
        .collect();
    assert_eq!(paths, vec!["root.0.0", "root.0.1.not", "root.1"]);
    assert_eq!(outcome.findings()[0].status(), FindingStatus::Match);
}
