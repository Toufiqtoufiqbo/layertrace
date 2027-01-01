#![no_main]
//! Bounded detection-core evaluation fuzzing.
//!
//! Uses arbitrary bytes only as deterministic synthetic choices to build valid
//! (and intentionally incomplete/wrong-type) feature contexts and custom
//! non-official rules, then exercises validation, registry construction,
//! evaluator states, resource limits, deterministic fake deadlines, finding-ID
//! consistency and outcome serialization round-trips. No files, network,
//! clock reads or production/official rule activation are involved.

use std::collections::BTreeSet;

use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    evaluate, AvailabilityReason, Condition, DeadlineCheck, DetectionLimits, EvaluationOutcome,
    EvaluationStatus, ExpectedValue, FeatureAvailability, FeatureCatalog, FeatureContext,
    FeatureKey, FeatureObservation, FeatureRole, FeatureSpec, FeatureValue, FeatureValueType,
    FindingClass, FindingStatus, NeverDeadline, ObservationCompleteness, Predicate,
    PredicateOperator, RuleCategory, RuleCompatibility, RuleId, RuleProvenance, RuleRegistry,
    RuleSpec, RuleStatus, Severity, CUSTOM_RULESET_VERSION_PREFIX,
};
use libfuzzer_sys::fuzz_target;

const ARTIFACT_SHA: &str =
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f";

fn at(data: &[u8], index: usize) -> u8 {
    data.get(index).copied().unwrap_or(0)
}

fn key(value: &str) -> FeatureKey {
    FeatureKey::new(value)
}

fn predicate(
    feature: &str,
    operator: PredicateOperator,
    expected: ExpectedValue,
) -> Condition {
    Condition::predicate(Predicate::new(key(feature), operator, expected))
}

fn test_catalog() -> FeatureCatalog {
    let mut specs: Vec<FeatureSpec> = FeatureCatalog::mvp()
        .iter()
        .map(|(_, spec)| spec.clone())
        .collect();
    let add = |specs: &mut Vec<FeatureSpec>, name: &str, ty: FeatureValueType| {
        specs.push(FeatureSpec::new(
            key(name),
            ty,
            FeatureRole::PredicateEligible,
            vec![BinaryFormat::Pe],
            None,
        ));
    };
    add(&mut specs, "test.bool_a", FeatureValueType::Bool);
    add(&mut specs, "test.bool_b", FeatureValueType::Bool);
    add(&mut specs, "test.uint", FeatureValueType::UInt);
    add(&mut specs, "test.set", FeatureValueType::StringSet);
    FeatureCatalog::new(specs)
}

fn generated_condition(data: &[u8], offset: usize) -> Condition {
    let base = offset.saturating_mul(7);
    let choice = at(data, base) % 8;
    let format_condition = predicate(
        "artifact.format",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
    );
    match choice {
        0 => Condition::all(vec![
            format_condition,
            predicate(
                "test.bool_a",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::Bool(at(data, base + 1) % 2 == 0)),
            ),
        ]),
        1 => Condition::all(vec![
            format_condition,
            Condition::any(vec![
                predicate(
                    "test.bool_b",
                    PredicateOperator::FeaturePresent,
                    ExpectedValue::none(),
                ),
                predicate(
                    "test.bool_b",
                    PredicateOperator::FeatureAbsent,
                    ExpectedValue::none(),
                ),
            ]),
        ]),
        2 => {
            let min = (at(data, base + 1) % 32) as u64;
            let max = min + (at(data, base + 2) % 32) as u64;
            Condition::all(vec![
                format_condition,
                predicate(
                    "test.uint",
                    PredicateOperator::BetweenInclusive,
                    ExpectedValue::range(FeatureValue::UInt(min), FeatureValue::UInt(max)),
                ),
            ])
        }
        3 => {
            let count = 1 + (at(data, base + 1) % 4) as u64;
            let values = (0..count).map(FeatureValue::UInt).collect();
            Condition::all(vec![
                format_condition,
                predicate(
                    "test.uint",
                    PredicateOperator::InSet,
                    ExpectedValue::values(values),
                ),
            ])
        }
        4 => {
            let items = 1 + (at(data, base + 1) % 3) as usize;
            let values = (0..items)
                .map(|index| format!("item-{}", index))
                .collect();
            Condition::all(vec![
                format_condition,
                predicate(
                    "test.set",
                    PredicateOperator::SetContainsAny,
                    ExpectedValue::strings(values),
                ),
            ])
        }
        5 => Condition::all(vec![
            format_condition,
            predicate(
                "test.set",
                PredicateOperator::CountAtLeast,
                ExpectedValue::count(1 + (at(data, base + 1) % 3) as u64),
            ),
        ]),
        6 => Condition::all(vec![
            format_condition,
            Condition::negate(predicate(
                "test.bool_a",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::Bool(true)),
            )),
        ]),
        _ => Condition::all(vec![
            format_condition,
            predicate(
                "test.uint",
                PredicateOperator::Lt,
                ExpectedValue::scalar(FeatureValue::UInt(100 + at(data, base + 1) as u64)),
            ),
        ]),
    }
}

fn generated_rule(data: &[u8], index: usize) -> RuleSpec {
    let active = at(data, 200 + index) % 4 != 0;
    RuleSpec::new(
        RuleId::new(format!("LT-INTEGRITY-{}", 9_000 + index)),
        1,
        format!("Synthetic fuzz rule {index}"),
        "Synthetic custom rule generated by detection_eval fuzz target.",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![
            key("artifact.format"),
            key("test.bool_a"),
            key("test.bool_b"),
            key("test.uint"),
            key("test.set"),
        ],
        generated_condition(data, index),
        Severity::Info,
        FindingClass::StructuralObservation,
        if active {
            RuleStatus::Active
        } else {
            RuleStatus::Disabled
        },
        RuleProvenance::new("fuzz", "synthetic deterministic rule", "fuzz target"),
        RuleCompatibility::current(),
    )
}

fn generated_context(data: &[u8]) -> FeatureContext {
    let mut context = FeatureContext::new(ARTIFACT_SHA).expect("valid fixed artifact sha");
    let mode = at(data, 100) % 8;
    let inserted = match mode {
        0 => context.insert_present(
            "artifact.format",
            FeatureValue::Enum("PE".to_string()),
        ),
        1 => context.insert_present(
            "artifact.format",
            FeatureValue::Enum("ELF".to_string()),
        ),
        2 => context.insert_present(
            "artifact.format",
            FeatureValue::Enum("MACH_O".to_string()),
        ),
        3 => context.insert_absent_confirmed("artifact.format"),
        4 => context.insert_unknown("artifact.format", AvailabilityReason::ParserTruncated),
        5 => context.insert_observation(
            FeatureObservation::present(
                key("artifact.format"),
                FeatureValue::Enum("PE".to_string()),
            )
            .partial(),
        ),
        6 => context.insert_present(
            "artifact.format",
            FeatureValue::Enum("BOGUS".to_string()),
        ),
        _ => context.insert_present("artifact.format", FeatureValue::Bool(true)),
    };
    let _ = inserted;

    if at(data, 101) % 3 == 0 {
        let _ = context.insert_absent_confirmed("test.bool_a");
    } else if at(data, 101) % 3 == 1 {
        let _ = context.insert_unknown("test.bool_a", AvailabilityReason::SilentPartialCap);
    } else {
        let value = if at(data, 102) % 5 == 0 {
            FeatureValue::UInt(at(data, 103) as u64)
        } else {
            FeatureValue::Bool(at(data, 103) % 2 == 0)
        };
        let observation = FeatureObservation::new(
            key("test.bool_a"),
            if at(data, 104) % 6 == 0 {
                FeatureAvailability::Unknown(AvailabilityReason::HeaderUnparsed)
            } else {
                FeatureAvailability::Present(value)
            },
            if at(data, 105) % 9 == 0 {
                ObservationCompleteness::Partial
            } else {
                ObservationCompleteness::Complete
            },
            None,
        );
        let _ = context.insert_observation(observation);
    }

    let _ = context.insert_present(
        "test.bool_b",
        FeatureValue::Bool(at(data, 106) % 2 == 0),
    );
    let _ = context.insert_present(
        "test.uint",
        FeatureValue::UInt(at(data, 107) as u64),
    );

    let set_mode = at(data, 108) % 7;
    if set_mode == 0 {
        let _ = context.insert_absent_confirmed("test.set");
    } else if set_mode == 1 {
        let _ = context.insert_unknown("test.set", AvailabilityReason::ParserLimitReached);
    } else {
        let mut set = BTreeSet::new();
        let count = 1 + (at(data, 109) % 4) as usize;
        for index in 0..count {
            set.insert(format!("item-{}", (at(data, 110 + index) % 5)));
        }
        let observation = FeatureObservation::new(
            key("test.set"),
            FeatureAvailability::Present(FeatureValue::StringSet(set)),
            if set_mode == 2 {
                ObservationCompleteness::Partial
            } else {
                ObservationCompleteness::Complete
            },
            None,
        );
        let _ = context.insert_observation(observation);
    }
    context
}

struct FakeDeadline {
    calls: usize,
    expire_at: usize,
}

impl DeadlineCheck for FakeDeadline {
    fn is_expired(&mut self) -> bool {
        self.calls = self.calls.saturating_add(1);
        self.calls >= self.expire_at
    }
}

fn assert_outcome_invariants(outcome: &EvaluationOutcome) {
    assert_eq!(
        outcome.rules_total(),
        outcome.rules_evaluated() + outcome.not_evaluated_total()
    );
    assert_eq!(outcome.rules_evaluated(), outcome.results().len());
    assert_eq!(outcome.rules_evaluated(), outcome.findings().len());
    assert!(outcome.rules_active() <= outcome.rules_total());
    assert!(outcome.rules_evaluated() <= outcome.rules_active());
    assert!(outcome.work_units_used() <= outcome.work_budget_units());
    assert!(outcome.memory_peak_accounted_bytes() <= outcome.memory_budget_bytes());
    assert_eq!(
        outcome.rule_set_provenance(),
        layertrace_detection::RuleSetProvenance::Custom
    );
    assert!(outcome
        .rule_set_version()
        .starts_with(CUSTOM_RULESET_VERSION_PREFIX));
    match outcome.status() {
        EvaluationStatus::Completed => {
            assert!(outcome.stop_reason().is_none());
            assert!(outcome.rules_active() > 0);
            assert!(!outcome.findings().is_empty());
            assert!(outcome
                .results()
                .iter()
                .all(|result| result.status() != FindingStatus::EvaluationFailed));
        }
        EvaluationStatus::Partial => {
            assert!(outcome.stop_reason().is_some());
            assert!(outcome.rules_active() > 0);
        }
        EvaluationStatus::Failed => {
            assert_eq!(
                outcome.stop_reason(),
                Some(layertrace_detection::StopReason::NoValidRules)
            );
            assert_eq!(outcome.rules_active(), 0);
            assert!(outcome.results().is_empty());
            assert!(outcome.findings().is_empty());
        }
    }
    for finding in outcome.findings() {
        if finding.stop_reason().is_some() {
            assert!(matches!(
                finding.status(),
                FindingStatus::Partial | FindingStatus::EvaluationFailed
            ));
        }
        if matches!(finding.status(), FindingStatus::Match | FindingStatus::NoMatch) {
            assert_eq!(finding.finding_id(), finding.computed_id());
            assert!(finding
                .condition_results()
                .iter()
                .all(|item| !item.is_not_evaluated()));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let catalog = test_catalog();
    let rule_count = 1 + (at(data, 0) % 3) as usize;
    let rules: Vec<RuleSpec> = (0..rule_count).map(|index| generated_rule(data, index)).collect();

    let validation_limits = DetectionLimits::provisional_default()
        .with_max_rules(1 + (at(data, 1) % 4) as usize)
        .with_max_conditions_per_rule(1 + (at(data, 2) % 64) as usize)
        .with_max_evaluation_depth(1 + (at(data, 3) % 8) as usize)
        .with_max_string_bytes(16 + (at(data, 4) as usize % 512))
        .with_max_collection_items(1 + (at(data, 5) as usize % 16))
        .with_max_payload_bytes(16 + (at(data, 6) as usize % 1_024))
        .with_max_diagnostics(1 + (at(data, 7) as usize % 16))
        .with_max_diagnostic_bytes(128 + (at(data, 8) as usize * 64));
    for rule in &rules {
        let report = layertrace_detection::validate_rule_spec(rule, &catalog, &validation_limits);
        let report_again =
            layertrace_detection::validate_rule_spec(rule, &catalog, &validation_limits);
        assert_eq!(report, report_again);
    }

    let default_limits = DetectionLimits::provisional_default();
    let Ok(registry) = RuleRegistry::custom(rules, &catalog, &default_limits) else {
        return;
    };
    let context = generated_context(data);
    let limits = default_limits
        .with_work_budget_units(at(data, 20) as u64 * 8)
        .with_memory_budget_bytes(256 + at(data, 21) as u64 * 128)
        .with_max_findings(at(data, 22) as usize % 4)
        .with_check_interval_units(at(data, 23) as u64 % 8);
    let expire_at = if at(data, 24) % 5 == 0 {
        1 + (at(data, 25) as usize % 12)
    } else {
        usize::MAX
    };
    let mut deadline1 = FakeDeadline {
        calls: 0,
        expire_at,
    };
    let outcome1 = evaluate(&registry, &context, &limits, &mut deadline1);
    let mut deadline2 = FakeDeadline {
        calls: 0,
        expire_at,
    };
    let outcome2 = evaluate(&registry, &context, &limits, &mut deadline2);
    assert_eq!(outcome1, outcome2);
    assert_outcome_invariants(&outcome1);

    let serialized = serde_json::to_string(&outcome1).expect("outcome serializes");
    let parsed: EvaluationOutcome =
        serde_json::from_str(&serialized).expect("evaluator outcome roundtrip parses");
    assert_eq!(parsed, outcome1);

    let mut never = NeverDeadline;
    let _ = evaluate(&registry, &context, &limits, &mut never);
});
