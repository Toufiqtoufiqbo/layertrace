//! Deterministic detection-core benchmark baseline harness (Stage 1 R-15).
//!
//! This example uses only synthetic deterministic fixtures and prints one
//! `metric=...` line per operation. It is not a production optimizer and does
//! not touch files/network unless `--emit-seeds <parse-dir> <eval-dir>` is
//! explicitly passed to write reviewed synthetic fuzz seed fixtures.

use std::hint::black_box;
use std::time::Instant;

use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    Condition, DETECTION_FEATURE_MODEL_VERSION, DetectionLimits, ExpectedValue, FeatureCatalog,
    FeatureContext, FeatureKey, FeatureObservation, FeatureProvenance, FeatureSourceLayer,
    FeatureValue, FindingClass, NeverDeadline, ObservationKind, ParserProvenanceStatus, Predicate,
    PredicateOperator, RuleCategory, RuleCompatibility, RuleId, RuleProvenance, RuleRegistry,
    RuleSpec, RuleStatus, Severity, evaluate, validate_rule_spec,
};

const ARTIFACT_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn key(value: &str) -> FeatureKey {
    FeatureKey::new(value)
}

fn predicate(feature: &str, operator: PredicateOperator, expected: ExpectedValue) -> Condition {
    Condition::predicate(Predicate::new(key(feature), operator, expected))
}

fn make_rule(id: &str, required: Vec<&str>, condition: Condition) -> RuleSpec {
    RuleSpec::new(
        RuleId::new(id),
        1,
        "Synthetic deterministic benchmark rule",
        "Synthetic deterministic benchmark rule; not a production rule.",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        required.into_iter().map(key).collect(),
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Active,
        RuleProvenance::new(
            "benchmark",
            "deterministic synthetic fixture",
            "Stage 1 R-15",
        ),
        RuleCompatibility::current(),
    )
}

fn five_node_rule() -> RuleSpec {
    make_rule(
        "LT-INTEGRITY-9900",
        vec![
            "artifact.format",
            "pe.alignment_relation_inconsistent",
            "binary.parser_diagnostic_codes",
            "binary.sections.rwx_descriptors",
        ],
        Condition::all(vec![
            predicate(
                "artifact.format",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
            ),
            predicate(
                "pe.alignment_relation_inconsistent",
                PredicateOperator::Eq,
                ExpectedValue::scalar(FeatureValue::Bool(true)),
            ),
            predicate(
                "binary.parser_diagnostic_codes",
                PredicateOperator::SetContains,
                ExpectedValue::scalar(FeatureValue::String("PE_SECTION_OUT_OF_BOUNDS".to_string())),
            ),
            predicate(
                "binary.sections.rwx_descriptors",
                PredicateOperator::CountAtLeast,
                ExpectedValue::count(1),
            ),
        ]),
    )
}

fn sixty_four_node_rule() -> RuleSpec {
    let mut children = Vec::with_capacity(63);
    for _ in 0..63 {
        children.push(predicate(
            "artifact.format",
            PredicateOperator::Eq,
            ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
        ));
    }
    make_rule(
        "LT-INTEGRITY-9901",
        vec!["artifact.format"],
        Condition::all(children),
    )
}

fn fixture_context() -> FeatureContext {
    let mut context = FeatureContext::new(ARTIFACT_SHA).expect("valid fixture sha");
    context
        .insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .unwrap();
    context
        .insert_present(
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(true),
        )
        .unwrap();
    context
        .insert_present(
            "binary.parser_diagnostic_codes",
            FeatureValue::StringSet(
                ["PE_SECTION_OUT_OF_BOUNDS"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
        )
        .unwrap();
    context
        .insert_present(
            "binary.sections.rwx_descriptors",
            FeatureValue::StringSet(
                ["section-0|0x1000|0x200|RWX"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            ),
        )
        .unwrap();
    context
}

fn fixture_provenance() -> FeatureProvenance {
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
        true,
    )
    .expect("valid provenance")
}

struct Fixtures {
    limits: DetectionLimits,
    catalog: FeatureCatalog,
    context: FeatureContext,
    rule5: RuleSpec,
    rule64: RuleSpec,
    registry5: RuleRegistry,
    registry64: RuleRegistry,
    outcome5: layertrace_detection::EvaluationOutcome,
    outcome64: layertrace_detection::EvaluationOutcome,
}

fn build_fixtures() -> Fixtures {
    let limits = DetectionLimits::provisional_default();
    let catalog = FeatureCatalog::mvp();
    let context = fixture_context();
    let rule5 = five_node_rule();
    let rule64 = sixty_four_node_rule();
    let registry5 =
        RuleRegistry::custom(vec![rule5.clone()], &catalog, &limits).expect("valid five-node rule");
    let registry64 =
        RuleRegistry::custom(vec![rule64.clone()], &catalog, &limits).expect("valid 64-node rule");
    let mut deadline = NeverDeadline;
    let outcome5 = evaluate(&registry5, &context, &limits, &mut deadline);
    let mut deadline = NeverDeadline;
    let outcome64 = evaluate(&registry64, &context, &limits, &mut deadline);
    assert_eq!(outcome5.findings().len(), 1);
    assert_eq!(outcome64.findings().len(), 1);
    Fixtures {
        limits,
        catalog,
        context,
        rule5,
        rule64,
        registry5,
        registry64,
        outcome5,
        outcome64,
    }
}

fn emit_seeds(parse_dir: &str, eval_dir: &str) {
    let fixtures = build_fixtures();
    let condition_leaf = predicate(
        "artifact.format",
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Enum("PE".to_string())),
    );
    let observation =
        FeatureObservation::present(key("artifact.format"), FeatureValue::Enum("PE".to_string()));
    let provenance = fixture_provenance();
    let report = validate_rule_spec(&fixtures.rule5, &fixtures.catalog, &fixtures.limits);

    let files = [
        (
            "condition-predicate.json",
            serde_json::to_string(&condition_leaf),
        ),
        (
            "condition-all.json",
            serde_json::to_string(fixtures.rule5.condition()),
        ),
        ("rule-spec.json", serde_json::to_string(&fixtures.rule5)),
        (
            "feature-context.json",
            serde_json::to_string(&fixtures.context),
        ),
        (
            "feature-observation.json",
            serde_json::to_string(&observation),
        ),
        (
            "feature-provenance.json",
            serde_json::to_string(&provenance),
        ),
        (
            "condition-result.json",
            serde_json::to_string(&fixtures.outcome5.findings()[0].condition_results()[0]),
        ),
        (
            "evaluation-result.json",
            serde_json::to_string(&fixtures.outcome5.results()[0]),
        ),
        (
            "finding.json",
            serde_json::to_string(&fixtures.outcome5.findings()[0]),
        ),
        (
            "evaluation-outcome.json",
            serde_json::to_string(&fixtures.outcome5),
        ),
        ("validation-report.json", serde_json::to_string(&report)),
        (
            "feature-value-uint.json",
            serde_json::to_string(&FeatureValue::UInt(42)),
        ),
        (
            "feature-value-string-set.json",
            serde_json::to_string(&FeatureValue::StringSet(
                ["alpha", "beta"].into_iter().map(str::to_string).collect(),
            )),
        ),
    ];
    std::fs::create_dir_all(parse_dir).expect("create parse seed dir");
    for (name, content) in files {
        let text = content.expect("serialize seed");
        std::fs::write(format!("{parse_dir}/{name}"), format!("{text}\n"))
            .expect("write parse seed");
    }

    std::fs::create_dir_all(eval_dir).expect("create eval seed dir");
    let varying: Vec<u8> = (0u16..=63).map(|value| (value % 251) as u8).collect();
    std::fs::write(format!("{eval_dir}/synthetic-pattern.bin"), varying).expect("write eval seed");
    std::fs::write(
        format!("{eval_dir}/synthetic-pe-context.json"),
        serde_json::to_string(&fixtures.context).expect("serialize eval seed"),
    )
    .expect("write eval json seed");
    println!("emitted_seeds parse_dir={parse_dir} eval_dir={eval_dir}");
}

fn measure(name: &str, reps: u64, mut operation: impl FnMut() -> u64) {
    // Warmup is deliberately small; measurements should be repeated externally
    // across multiple process runs rather than trusting one noisy sample.
    for _ in 0..5 {
        black_box(operation());
    }
    let start = Instant::now();
    let mut checksum = 0u64;
    for index in 0..reps {
        checksum = checksum
            .wrapping_add(black_box(operation()))
            .wrapping_add(index);
    }
    let elapsed = start.elapsed();
    let total_ns = elapsed.as_nanos();
    let ns_per_op = total_ns as f64 / reps.max(1) as f64;
    println!(
        "metric={name} reps={reps} total_ns={total_ns} ns_per_op={ns_per_op:.3} checksum={checksum:016x}"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 3 && args[0] == "--emit-seeds" {
        emit_seeds(&args[1], &args[2]);
        return;
    }
    let fixtures = build_fixtures();
    let json5 = serde_json::to_string(&fixtures.outcome5).expect("serialize five-node outcome");
    let json64 = serde_json::to_string(&fixtures.outcome64).expect("serialize 64-node outcome");
    let finding5 = &fixtures.outcome5.findings()[0];
    let finding64 = &fixtures.outcome64.findings()[0];
    let finding64_json = serde_json::to_string(finding64).expect("serialize finding fixture");

    println!(
        "fixture rule5_nodes={} rule64_nodes={} context_observations={} outcome5_json_bytes={} outcome64_json_bytes={} finding64_conditions={}",
        fixtures.rule5.condition().node_count(),
        fixtures.rule64.condition().node_count(),
        fixtures.context.len(),
        json5.len(),
        json64.len(),
        finding64.condition_results().len(),
    );

    measure("rule_validation_5_node", 10_000, || {
        let report = validate_rule_spec(&fixtures.rule5, &fixtures.catalog, &fixtures.limits);
        report.issues().len() as u64
    });
    measure("rule_validation_64_node", 10_000, || {
        let report = validate_rule_spec(&fixtures.rule64, &fixtures.catalog, &fixtures.limits);
        report.issues().len() as u64
    });
    measure("feature_lookup_hit", 200_000, || {
        fixtures
            .context
            .get("pe.alignment_relation_inconsistent")
            .map(|observation| observation.payload_bytes() as u64)
            .unwrap_or(0)
    });
    measure("feature_lookup_miss", 200_000, || {
        fixtures
            .context
            .get("feature.not.present")
            .map(|observation| observation.payload_bytes() as u64)
            .unwrap_or(0)
    });
    measure("evaluate_5_node", 20_000, || {
        let mut deadline = NeverDeadline;
        let outcome = evaluate(
            &fixtures.registry5,
            &fixtures.context,
            &fixtures.limits,
            &mut deadline,
        );
        outcome.findings().len() as u64
    });
    measure("evaluate_64_node", 5_000, || {
        let mut deadline = NeverDeadline;
        let outcome = evaluate(
            &fixtures.registry64,
            &fixtures.context,
            &fixtures.limits,
            &mut deadline,
        );
        outcome.findings()[0].condition_results().len() as u64
    });
    measure("finding_id_5_node", 50_000, || {
        finding5.computed_id().len() as u64
    });
    measure("finding_id_64_node", 20_000, || {
        finding64.computed_id().len() as u64
    });
    measure("serialize_finding_64_node", 5_000, || {
        serde_json::to_string(finding64)
            .expect("serialize finding")
            .len() as u64
    });
    measure("serialize_outcome_64_node", 2_000, || {
        serde_json::to_string(&fixtures.outcome64)
            .expect("serialize outcome")
            .len() as u64
    });
    measure("deserialize_outcome_64_node", 1_000, || {
        let outcome: layertrace_detection::EvaluationOutcome =
            serde_json::from_str(&json64).expect("deserialize outcome");
        outcome.findings().len() as u64
    });
    measure("deserialize_finding_64_node", 2_000, || {
        let finding: layertrace_detection::DetectionFinding =
            serde_json::from_str(&finding64_json).expect("deserialize finding");
        finding.condition_results().len() as u64
    });
}
