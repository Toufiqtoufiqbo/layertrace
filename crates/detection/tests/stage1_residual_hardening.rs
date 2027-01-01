mod common;

use common::*;
use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    Condition, ConditionResult, DETECTION_FEATURE_MODEL_VERSION, DetectionFinding, DetectionLimits,
    EvaluationOutcome, EvaluationStatus, ExpectedValue, FeatureAvailability, FeatureContext,
    FeatureKey, FeatureObservation, FeatureProvenance, FeatureSourceLayer, FeatureValue,
    FindingClass, FindingStatus, MAX_DTO_COLLECTION_ITEMS, MAX_DTO_CONDITION_DEPTH,
    MAX_DTO_CONDITION_NODES, MAX_DTO_PAYLOAD_BYTES, MAX_DTO_STRING_BYTES,
    MAX_FEATURE_CONTEXT_OBSERVATIONS, MemoryAccount, NeverDeadline, NotEvaluatedReason,
    ObservationKind, ParserProvenanceStatus, Predicate, PredicateOperator, RuleCategory,
    RuleCompatibility, RuleEvaluationResult, RuleId, RuleProvenance, RuleRegistry, RuleSpec,
    RuleStatus, Severity, StopReason, evaluate,
};
use serde_json::{Value, json};

fn leaf_condition() -> Condition {
    predicate(
        "test.bool_a",
        PredicateOperator::FeaturePresent,
        ExpectedValue::none(),
    )
}

fn condition_at_depth(depth: usize) -> Condition {
    assert!(depth >= 1);
    let mut condition = leaf_condition();
    for _ in 1..depth {
        condition = Condition::negate(condition);
    }
    condition
}

fn nested_not_json(depth: usize) -> String {
    assert!(depth >= 1);
    let leaf = serde_json::to_string(&leaf_condition()).expect("serialize leaf");
    let wrappers = depth - 1;
    let mut out = String::with_capacity(leaf.len() + wrappers * 32);
    for _ in 0..wrappers {
        out.push_str("{\"kind\":\"NOT\",\"value\":");
    }
    out.push_str(&leaf);
    for _ in 0..wrappers {
        out.push('}');
    }
    out
}

fn sample_rule(id: &str) -> RuleSpec {
    RuleSpec::new(
        RuleId::new(id),
        1,
        "Synthetic Stage 1 DTO rule",
        "Synthetic rule for Stage 1 bounded parsing tests.",
        RuleCategory::FormatIntegrity,
        vec![BinaryFormat::Pe],
        vec![key("artifact.format")],
        eq_enum("artifact.format", "PE"),
        Severity::Info,
        FindingClass::StructuralObservation,
        RuleStatus::Disabled,
        RuleProvenance::new("synthetic", "bounded DTO test", "Stage 1 test"),
        RuleCompatibility::current(),
    )
}

fn active_format_rule(id: &str) -> RuleSpec {
    condition_rule(
        id,
        RuleStatus::Active,
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    )
}

fn valid_provenance() -> FeatureProvenance {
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

#[test]
fn condition_deserialization_enforces_depth_nodes_and_bounded_cleanup() {
    // Maximum permitted logical depth parses, has the expected depth, and is
    // safely destroyed after successful parsing.
    let max_json = nested_not_json(MAX_DTO_CONDITION_DEPTH);
    let parsed: Condition =
        serde_json::from_str(&max_json).expect("max depth condition should parse");
    assert_eq!(parsed.depth(), MAX_DTO_CONDITION_DEPTH);
    drop(parsed);

    // One level above the limit is rejected during parsing.
    let over_json = nested_not_json(MAX_DTO_CONDITION_DEPTH + 1);
    let error = serde_json::from_str::<Condition>(&over_json)
        .expect_err("over-depth condition must be rejected");
    assert!(error.to_string().contains("maximum"), "error: {error}");

    // Extremely deep input must fail early without stack overflow, including
    // repeated failed-parse cleanup.
    let very_deep_json = nested_not_json(20_000);
    for _ in 0..20 {
        let error = serde_json::from_str::<Condition>(&very_deep_json)
            .expect_err("very deep condition must be rejected");
        assert!(error.to_string().contains("depth"), "error: {error}");
    }

    // Node-count boundary: root + (MAX-1) leaves is accepted, one more leaf is
    // rejected during parsing, and very wide arrays are rejected while parsing.
    let max_nodes = Condition::all(
        (0..(MAX_DTO_CONDITION_NODES - 1))
            .map(|_| leaf_condition())
            .collect(),
    );
    assert_eq!(max_nodes.node_count(), MAX_DTO_CONDITION_NODES);
    let max_nodes_json = serde_json::to_string(&max_nodes).expect("serialize max nodes");
    let parsed_nodes: Condition =
        serde_json::from_str(&max_nodes_json).expect("max node condition should parse");
    assert_eq!(parsed_nodes.node_count(), MAX_DTO_CONDITION_NODES);
    drop(parsed_nodes);

    let too_many_nodes = Condition::all(
        (0..MAX_DTO_CONDITION_NODES)
            .map(|_| leaf_condition())
            .collect(),
    );
    let too_many_json = serde_json::to_string(&too_many_nodes).expect("serialize over nodes");
    let error = serde_json::from_str::<Condition>(&too_many_json)
        .expect_err("over-node condition must be rejected");
    assert!(error.to_string().contains("node count"), "error: {error}");

    let wide = Condition::all((0..5_000).map(|_| leaf_condition()).collect());
    let wide_json = serde_json::to_string(&wide).expect("serialize wide");
    assert!(serde_json::from_str::<Condition>(&wide_json).is_err());

    // Malformed conditions fail deterministically.
    let mut value = serde_json::to_value(leaf_condition()).expect("to value");
    value["unknown"] = json!(true);
    assert!(serde_json::from_value::<Condition>(value).is_err());
    let mut value = serde_json::to_value(leaf_condition()).expect("to value");
    value.as_object_mut().unwrap().remove("kind");
    assert!(serde_json::from_value::<Condition>(value).is_err());
    let mut value = serde_json::to_value(leaf_condition()).expect("to value");
    value["kind"] = json!("BOGUS");
    assert!(serde_json::from_value::<Condition>(value).is_err());
    assert!(serde_json::from_str::<Condition>("{\"value\":{}}").is_err());
}

#[test]
fn condition_drop_is_iterative_for_deep_programmatic_trees() {
    // This would overflow a default recursive drop; iterative Drop must handle it.
    let mut deep = leaf_condition();
    for _ in 0..100_000 {
        deep = Condition::negate(deep);
    }
    assert_eq!(deep.depth(), 100_001);
    drop(deep);
}

#[test]
fn feature_value_expected_operand_key_and_provenance_bounds_during_parse() {
    // FeatureKey bounded string.
    let max_key = "k".repeat(MAX_DTO_STRING_BYTES);
    let parsed_key: FeatureKey = serde_json::from_value(json!(max_key)).expect("max feature key");
    assert_eq!(parsed_key.as_str().len(), MAX_DTO_STRING_BYTES);
    assert!(
        serde_json::from_value::<FeatureKey>(json!("k".repeat(MAX_DTO_STRING_BYTES + 1))).is_err()
    );

    // Every FeatureValue variant must round-trip using the exact derived
    // SCREAMING_SNAKE_CASE wire tags (including `U_INT` for UInt).
    for value in [
        FeatureValue::Bool(true),
        FeatureValue::UInt(42),
        FeatureValue::Int(-7),
        FeatureValue::Enum("E".to_string()),
        FeatureValue::String("text".to_string()),
        FeatureValue::StringSet(["a".to_string()].into_iter().collect()),
    ] {
        let encoded = serde_json::to_value(&value).expect("serialize value");
        let decoded: FeatureValue = serde_json::from_value(encoded).expect("decode feature value");
        assert_eq!(decoded, value);
    }

    // All FeatureAvailability variants keep their derived wire format.
    for availability in [
        FeatureAvailability::Present(FeatureValue::UInt(7)),
        FeatureAvailability::AbsentConfirmed,
        FeatureAvailability::Unknown(layertrace_detection::AvailabilityReason::ParserTruncated),
    ] {
        let encoded = serde_json::to_value(&availability).expect("serialize availability");
        let decoded: layertrace_detection::FeatureAvailability =
            serde_json::from_value(encoded).expect("decode availability");
        assert_eq!(decoded, availability);
    }

    // FeatureValue string and collection boundaries.
    let max_string = FeatureValue::String("x".repeat(MAX_DTO_STRING_BYTES));
    assert_eq!(
        serde_json::from_value::<FeatureValue>(serde_json::to_value(&max_string).unwrap()).unwrap(),
        max_string
    );
    let too_long = FeatureValue::String("x".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(
        serde_json::from_value::<FeatureValue>(serde_json::to_value(&too_long).unwrap()).is_err()
    );

    let max_set = FeatureValue::StringSet(
        (0..MAX_DTO_COLLECTION_ITEMS)
            .map(|index| format!("item-{index:03}"))
            .collect(),
    );
    assert_eq!(
        serde_json::from_value::<FeatureValue>(serde_json::to_value(&max_set).unwrap()).unwrap(),
        max_set
    );
    let too_many = FeatureValue::StringSet(
        (0..=MAX_DTO_COLLECTION_ITEMS)
            .map(|index| format!("item-{index:03}"))
            .collect(),
    );
    assert!(
        serde_json::from_value::<FeatureValue>(serde_json::to_value(&too_many).unwrap()).is_err()
    );
    let bad_item = FeatureValue::StringSet(
        ["ok".to_string(), "x".repeat(MAX_DTO_STRING_BYTES + 1)]
            .into_iter()
            .collect(),
    );
    assert!(
        serde_json::from_value::<FeatureValue>(serde_json::to_value(&bad_item).unwrap()).is_err()
    );

    // ExpectedValue collection and accumulated payload boundaries.
    let max_items = ExpectedValue::strings(vec!["a".to_string(); MAX_DTO_COLLECTION_ITEMS]);
    assert_eq!(
        serde_json::from_value::<ExpectedValue>(serde_json::to_value(&max_items).unwrap()).unwrap(),
        max_items
    );
    let too_many_items =
        ExpectedValue::strings(vec!["a".to_string(); MAX_DTO_COLLECTION_ITEMS + 1]);
    assert!(
        serde_json::from_value::<ExpectedValue>(serde_json::to_value(&too_many_items).unwrap())
            .is_err()
    );

    let exact_payload_items = MAX_DTO_PAYLOAD_BYTES / MAX_DTO_STRING_BYTES;
    let exact_payload =
        ExpectedValue::strings(vec!["p".repeat(MAX_DTO_STRING_BYTES); exact_payload_items]);
    assert_eq!(
        serde_json::from_value::<ExpectedValue>(serde_json::to_value(&exact_payload).unwrap())
            .unwrap(),
        exact_payload
    );
    let over_payload = ExpectedValue::strings(vec![
        "p".repeat(MAX_DTO_STRING_BYTES);
        exact_payload_items + 1
    ]);
    assert!(
        serde_json::from_value::<ExpectedValue>(serde_json::to_value(&over_payload).unwrap())
            .is_err()
    );

    // A condition containing over-limit operand values is rejected by the
    // operand parser before a trusted Condition object is constructed.
    let over_string_condition = Condition::predicate(Predicate::new(
        key("test.string"),
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::String("x".repeat(MAX_DTO_STRING_BYTES + 1))),
    ));
    let value = serde_json::to_value(&over_string_condition).unwrap();
    assert!(serde_json::from_value::<Condition>(value).is_err());

    // Provenance strings are bounded during parsing.
    let provenance = valid_provenance();
    let mut provenance_value = serde_json::to_value(&provenance).unwrap();
    provenance_value["tool_version"] = json!("t".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(serde_json::from_value::<FeatureProvenance>(provenance_value).is_err());
}

#[test]
fn rule_spec_and_feature_context_parsing_are_bounded_and_valid_roundtrips_hold() {
    // All five frozen official rule specs remain representable by the bounded
    // deserializer without changing their definitions/statuses.
    for official in layertrace_detection::approved_rule_specs() {
        let encoded = serde_json::to_value(&official).expect("serialize official rule");
        let decoded: RuleSpec =
            serde_json::from_value(encoded).expect("official rule bounded roundtrip");
        assert_eq!(decoded, official);
    }

    let rule = sample_rule("LT-INTEGRITY-8800");
    let rule_value = serde_json::to_value(&rule).expect("serialize rule");
    let roundtrip: RuleSpec = serde_json::from_value(rule_value.clone()).expect("rule roundtrip");
    assert_eq!(roundtrip, rule);

    let mut bad_name = rule_value.clone();
    bad_name["name"] = json!("n".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(serde_json::from_value::<RuleSpec>(bad_name).is_err());

    let mut bad_id = rule_value.clone();
    bad_id["rule_id"] = json!("x".repeat(65));
    assert!(serde_json::from_value::<RuleSpec>(bad_id).is_err());

    let mut too_many_features = rule_value.clone();
    too_many_features["required_features"] =
        Value::Array(vec![json!("artifact.format"); MAX_DTO_COLLECTION_ITEMS + 1]);
    assert!(serde_json::from_value::<RuleSpec>(too_many_features).is_err());

    let mut too_many_formats = rule_value.clone();
    too_many_formats["supported_formats"] =
        Value::Array(vec![json!("PE"); MAX_DTO_COLLECTION_ITEMS + 1]);
    assert!(serde_json::from_value::<RuleSpec>(too_many_formats).is_err());

    let mut deep_condition = rule_value.clone();
    deep_condition["condition"] =
        serde_json::to_value(condition_at_depth(MAX_DTO_CONDITION_DEPTH + 1)).unwrap();
    assert!(serde_json::from_value::<RuleSpec>(deep_condition).is_err());

    // FeatureContext roundtrip and collection/string/payload/provenance bounds.
    let mut base_context = FeatureContext::new(ARTIFACT_SHA).expect("context");
    base_context
        .insert_present("artifact.format", FeatureValue::Enum("PE".to_string()))
        .unwrap();
    let context_value = serde_json::to_value(&base_context).expect("serialize context");
    let context_roundtrip: FeatureContext =
        serde_json::from_value(context_value.clone()).expect("context roundtrip");
    assert_eq!(context_roundtrip, base_context);

    let mut long_value_context = FeatureContext::new(ARTIFACT_SHA).unwrap();
    long_value_context
        .insert_present("test.string", FeatureValue::String("x".to_string()))
        .unwrap();
    let mut value = serde_json::to_value(&long_value_context).unwrap();
    value["features"]["test.string"]["availability"]["data"]["value"] =
        json!("x".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(serde_json::from_value::<FeatureContext>(value).is_err());

    let mut provenance_context = context("PE");
    let observation = FeatureObservation::present(key("test.bool_a"), FeatureValue::Bool(true))
        .with_provenance(valid_provenance());
    provenance_context.insert_observation(observation).unwrap();
    let mut value = serde_json::to_value(&provenance_context).unwrap();
    value["features"]["test.bool_a"]["provenance"]["source_component"] =
        json!("s".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(serde_json::from_value::<FeatureContext>(value).is_err());

    // Maximum observations accepted by both construction and parsing.
    let mut max_context = FeatureContext::new(ARTIFACT_SHA).unwrap();
    for index in 0..MAX_FEATURE_CONTEXT_OBSERVATIONS {
        max_context
            .insert_absent_confirmed(format!("k{index:04}"))
            .unwrap();
    }
    let max_context_value = serde_json::to_value(&max_context).unwrap();
    let parsed_max: FeatureContext =
        serde_json::from_value(max_context_value.clone()).expect("max observations parse");
    assert_eq!(parsed_max.len(), MAX_FEATURE_CONTEXT_OBSERVATIONS);
    assert!(matches!(
        max_context.insert_absent_confirmed("one-too-many"),
        Err(layertrace_detection::DetectionError::PayloadLimitExceeded(
            _
        ))
    ));
    let observation_value = max_context_value["features"]["k0000"].clone();
    let mut too_many_observations = max_context_value;
    too_many_observations["features"]["extra"] = observation_value;
    assert!(serde_json::from_value::<FeatureContext>(too_many_observations).is_err());

    // Duplicate feature-map keys are rejected during bounded map parsing.
    let duplicate_observation = serde_json::to_string(
        &serde_json::to_value(FeatureObservation::present(
            key("test.bool_a"),
            FeatureValue::Bool(true),
        ))
        .unwrap(),
    )
    .unwrap();
    let duplicate_json = format!(
        "{{\"artifact_sha256\":\"{ARTIFACT_SHA}\",\"feature_model_version\":\"{DETECTION_FEATURE_MODEL_VERSION}\",\"features\":{{\"test.bool_a\":{duplicate_observation},\"test.bool_a\":{duplicate_observation}}}}}"
    );
    assert!(serde_json::from_str::<FeatureContext>(&duplicate_json).is_err());
}

#[test]
fn finding_result_and_outcome_deserialization_bounds_are_enforced_during_parse() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let rule = condition_rule(
        "LT-INTEGRITY-8900",
        RuleStatus::Active,
        vec![BinaryFormat::Pe],
        vec!["test.bool_a"],
        eq_bool("test.bool_a", true),
    );
    let registry = RuleRegistry::custom(vec![rule], &catalog, &limits).expect("registry");
    let mut eval_context = context("PE");
    eval_context
        .insert_present("test.bool_a", FeatureValue::Bool(true))
        .unwrap();
    let mut deadline = NeverDeadline;
    let outcome = evaluate(&registry, &eval_context, &limits, &mut deadline);
    assert_eq!(outcome.status(), EvaluationStatus::Completed);
    let outcome_value = serde_json::to_value(&outcome).expect("serialize outcome");
    let roundtrip: EvaluationOutcome =
        serde_json::from_value(outcome_value.clone()).expect("valid outcome parse");
    assert_eq!(roundtrip, outcome);

    let result_value = outcome_value["results"][0].clone();
    let result_roundtrip: RuleEvaluationResult =
        serde_json::from_value(result_value.clone()).expect("valid result parse");
    assert_eq!(result_roundtrip, outcome.results()[0]);

    let finding_value = outcome_value["findings"][0].clone();
    let finding_roundtrip: DetectionFinding =
        serde_json::from_value(finding_value.clone()).expect("valid finding parse");
    assert_eq!(finding_roundtrip, outcome.findings()[0]);

    let mut long_rule_name = finding_value.clone();
    long_rule_name["rule_name"] = json!("r".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(serde_json::from_value::<DetectionFinding>(long_rule_name).is_err());

    let condition_result = finding_value["condition_results"][0].clone();
    let mut long_path = finding_value.clone();
    long_path["condition_results"][0]["condition_path"] = json!("p".repeat(300));
    assert!(serde_json::from_value::<DetectionFinding>(long_path).is_err());

    let mut too_many_finding_conditions = finding_value.clone();
    too_many_finding_conditions["condition_results"] =
        Value::Array(vec![condition_result.clone(); 257]);
    assert!(serde_json::from_value::<DetectionFinding>(too_many_finding_conditions).is_err());

    let mut too_many_result_conditions = result_value.clone();
    too_many_result_conditions["condition_results"] =
        Value::Array(vec![condition_result.clone(); 257]);
    assert!(serde_json::from_value::<RuleEvaluationResult>(too_many_result_conditions).is_err());

    let mut long_result_reason = result_value.clone();
    long_result_reason["status_reason"] = json!("s".repeat(MAX_DTO_STRING_BYTES + 1));
    assert!(serde_json::from_value::<RuleEvaluationResult>(long_result_reason).is_err());

    let mut too_many_findings = outcome_value.clone();
    too_many_findings["findings"] = Value::Array(vec![finding_value.clone(); 257]);
    assert!(serde_json::from_value::<EvaluationOutcome>(too_many_findings).is_err());

    let mut too_many_results = outcome_value.clone();
    too_many_results["results"] = Value::Array(vec![result_value; 257]);
    assert!(serde_json::from_value::<EvaluationOutcome>(too_many_results).is_err());

    // not_evaluated bounded collection: a valid record repeated above 4096 is
    // rejected while parsing.
    let inactive_rule = condition_rule(
        "LT-INTEGRITY-8901",
        RuleStatus::Disabled,
        vec![BinaryFormat::Pe],
        vec!["artifact.format"],
        eq_enum("artifact.format", "PE"),
    );
    let inactive_registry =
        RuleRegistry::custom(vec![inactive_rule], &catalog, &limits).expect("inactive");
    let mut deadline = NeverDeadline;
    let inactive_outcome = evaluate(&inactive_registry, &context("PE"), &limits, &mut deadline);
    let inactive_value = serde_json::to_value(&inactive_outcome).expect("inactive outcome");
    let record = inactive_value["not_evaluated"][0].clone();
    let mut too_many_not_evaluated = inactive_value;
    too_many_not_evaluated["not_evaluated"] = Value::Array(vec![record; 4_097]);
    assert!(serde_json::from_value::<EvaluationOutcome>(too_many_not_evaluated).is_err());

    // ConditionResult standalone path and payload bounds.
    let mut condition_result_value = condition_result;
    condition_result_value["condition_path"] = json!("p".repeat(300));
    assert!(serde_json::from_value::<ConditionResult>(condition_result_value).is_err());
    let mut bad_expected = finding_value;
    bad_expected["condition_results"][0]["expected"] = json!({
        "kind": "SCALAR",
        "value": {"kind": "STRING", "value": "x".repeat(MAX_DTO_STRING_BYTES + 1)}
    });
    assert!(serde_json::from_value::<DetectionFinding>(bad_expected).is_err());
}

#[test]
fn memory_accounting_boundaries_overflow_and_partial_stop_are_deterministic() {
    let catalog = test_catalog();
    let limits = DetectionLimits::provisional_default();
    let registry = RuleRegistry::custom(
        vec![active_format_rule("LT-INTEGRITY-9100")],
        &catalog,
        &limits,
    )
    .expect("registry");
    let ctx = context("PE");

    let run = |budget: u64| {
        let mut deadline = NeverDeadline;
        evaluate(
            &registry,
            &ctx,
            &limits.clone().with_memory_budget_bytes(budget),
            &mut deadline,
        )
    };

    let baseline = run(limits.memory_budget_bytes());
    assert_eq!(baseline.status(), EvaluationStatus::Completed);
    assert_eq!(baseline.findings()[0].status(), FindingStatus::Match);
    let peak = baseline.memory_peak_accounted_bytes();
    assert!(peak > 0);
    assert_eq!(baseline, run(limits.memory_budget_bytes()));

    // Just below the required accounted budget: explicit memory stop, no
    // finding, no match/no-match invented, account never exceeds budget.
    let below = run(peak - 1);
    assert_eq!(below.status(), EvaluationStatus::Partial);
    assert_eq!(below.stop_reason(), Some(StopReason::MemoryBudget));
    assert!(below.findings().is_empty());
    assert_eq!(below.not_evaluated_total(), 1);
    assert_eq!(
        below.not_evaluated()[0].reason(),
        NotEvaluatedReason::MemoryBudget
    );
    assert!(below.memory_peak_accounted_bytes() < peak);

    // Exact boundary completes; above also completes with the same accounted
    // peak and deterministic output.
    let exact = run(peak);
    assert_eq!(exact.status(), EvaluationStatus::Completed);
    assert_eq!(exact.memory_peak_accounted_bytes(), peak);
    assert_eq!(exact.findings()[0].status(), FindingStatus::Match);
    let above = run(peak + 1);
    assert_eq!(above.status(), EvaluationStatus::Completed);
    assert_eq!(above.memory_peak_accounted_bytes(), peak);
    assert_eq!(above.findings(), exact.findings());
    assert_eq!(above.results(), exact.results());
    assert_eq!(above.work_units_used(), exact.work_units_used());

    // Zero budget and repeated deterministic accounting.
    let zero = run(0);
    assert_eq!(zero.status(), EvaluationStatus::Partial);
    assert_eq!(zero.stop_reason(), Some(StopReason::MemoryBudget));
    assert_eq!(zero.memory_peak_accounted_bytes(), 0);
    assert!(zero.not_evaluated().is_empty());
    assert!(zero.not_evaluated_truncated());

    // Partial evaluation memory stop retains an earlier completed finding and
    // explicitly lists the stopped rule as not evaluated.
    let two_rule_registry = RuleRegistry::custom(
        vec![
            active_format_rule("LT-INTEGRITY-9101"),
            active_format_rule("LT-INTEGRITY-9102"),
        ],
        &catalog,
        &limits,
    )
    .expect("two-rule registry");
    let mut deadline = NeverDeadline;
    let single_peak = evaluate(
        &RuleRegistry::custom(
            vec![active_format_rule("LT-INTEGRITY-9101")],
            &catalog,
            &limits,
        )
        .expect("single registry"),
        &ctx,
        &limits,
        &mut deadline,
    )
    .memory_peak_accounted_bytes();
    let mut deadline = NeverDeadline;
    let partial = evaluate(
        &two_rule_registry,
        &ctx,
        &limits.clone().with_memory_budget_bytes(single_peak),
        &mut deadline,
    );
    assert_eq!(partial.status(), EvaluationStatus::Partial);
    assert_eq!(partial.stop_reason(), Some(StopReason::MemoryBudget));
    assert_eq!(partial.findings().len(), 1);
    assert_eq!(partial.findings()[0].status(), FindingStatus::Match);
    assert_eq!(
        partial.findings()[0].rule_id().as_str(),
        "LT-INTEGRITY-9101"
    );
    assert_eq!(partial.not_evaluated_total(), 1);
    assert_eq!(
        partial.not_evaluated()[0].reason(),
        NotEvaluatedReason::MemoryBudget
    );
    assert!(partial.memory_peak_accounted_bytes() <= single_peak);

    // Account overflow/rejection is checked and leaves usage unchanged.
    let mut account = MemoryAccount::new(u64::MAX);
    account.charge("max", u64::MAX).expect("max charge");
    assert!(account.charge("overflow", 1).is_err());
    assert_eq!(account.used_bytes(), u64::MAX);
    assert_eq!(account.peak_bytes(), u64::MAX);
    account.release(u64::MAX);
    assert_eq!(account.used_bytes(), 0);

    let mut small = MemoryAccount::new(100);
    small.charge("first", 40).expect("first");
    assert!(small.charge("second", 61).is_err());
    assert_eq!(small.used_bytes(), 40);
    assert_eq!(small.peak_bytes(), 40);
}
