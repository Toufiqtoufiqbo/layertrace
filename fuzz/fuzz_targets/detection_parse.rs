#![no_main]
//! Bounded detection-core DTO parsing/deserialization fuzzing.
//!
//! Inputs are untrusted arbitrary bytes passed to public `Deserialize`
//! implementations for every externally reachable detection DTO. The target
//! enforces a raw input cap before parsing (the generic serde API itself cannot
//! inspect raw transport bytes); structural depth/node/collection/string/
//! payload limits are enforced by the DTO parsers. Successful parses are
//! checked for bounded invariants, deterministic serialization round-trips and
//! safe destruction; failed parses must return errors without panic/uncontrolled
//! recursion.

use layertrace_detection::{
    Condition, ConditionResult, DetectionFinding, EvaluationOutcome, FeatureContext,
    FeatureKey, FeatureObservation, FeatureProvenance, FeatureValue, RuleEvaluationResult,
    RuleSpec, RuleValidationReport, MAX_DTO_CONDITION_DEPTH, MAX_DTO_CONDITION_NODES,
    MAX_DTO_PAYLOAD_BYTES, MAX_FEATURE_CONTEXT_OBSERVATIONS,
};
use libfuzzer_sys::fuzz_target;

/// Raw input cap applied by the harness before invoking serde parsers. The
/// production caller must apply an equivalent transport-level byte cap.
const MAX_FUZZ_INPUT: usize = 256 * 1024;

fn check_condition(condition: &Condition) {
    let (nodes, depth) = condition.stats();
    assert!(depth <= MAX_DTO_CONDITION_DEPTH, "parsed condition depth {depth}");
    assert!(nodes <= MAX_DTO_CONDITION_NODES, "parsed condition nodes {nodes}");
    let serialized = serde_json::to_string(condition).expect("parsed condition serializes");
    let reparsed: Condition =
        serde_json::from_str(&serialized).expect("parsed condition roundtrip parses");
    assert_eq!(&reparsed, condition);
    drop(reparsed);
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FUZZ_INPUT {
        return;
    }

    if let Ok(value) = serde_json::from_slice::<FeatureValue>(data) {
        assert!(value.validate_bounds().is_ok());
        let serialized = serde_json::to_string(&value).expect("feature value serializes");
        let reparsed: FeatureValue =
            serde_json::from_str(&serialized).expect("feature value roundtrip parses");
        assert_eq!(reparsed, value);
    }

    if let Ok(key) = serde_json::from_slice::<FeatureKey>(data) {
        let serialized = serde_json::to_string(&key).expect("feature key serializes");
        let reparsed: FeatureKey =
            serde_json::from_str(&serialized).expect("feature key roundtrip parses");
        assert_eq!(reparsed, key);
    }

    if let Ok(provenance) = serde_json::from_slice::<FeatureProvenance>(data) {
        assert!(provenance.validate().is_ok());
        let serialized = serde_json::to_string(&provenance).expect("provenance serializes");
        let reparsed: FeatureProvenance =
            serde_json::from_str(&serialized).expect("provenance roundtrip parses");
        assert_eq!(reparsed, provenance);
    }

    if let Ok(observation) = serde_json::from_slice::<FeatureObservation>(data) {
        assert!(observation.payload_bytes() <= MAX_DTO_PAYLOAD_BYTES);
        let serialized = serde_json::to_string(&observation).expect("observation serializes");
        let reparsed: FeatureObservation =
            serde_json::from_str(&serialized).expect("observation roundtrip parses");
        assert_eq!(reparsed, observation);
    }

    if let Ok(context) = serde_json::from_slice::<FeatureContext>(data) {
        assert!(context.len() <= MAX_FEATURE_CONTEXT_OBSERVATIONS);
        assert!(context.total_payload_bytes() <= MAX_DTO_PAYLOAD_BYTES);
        let serialized = serde_json::to_string(&context).expect("context serializes");
        let reparsed: FeatureContext =
            serde_json::from_str(&serialized).expect("context roundtrip parses");
        assert_eq!(reparsed, context);
    }

    if let Ok(condition) = serde_json::from_slice::<Condition>(data) {
        check_condition(&condition);
        drop(condition);
    }

    if let Ok(rule) = serde_json::from_slice::<RuleSpec>(data) {
        check_condition(rule.condition());
        let report = layertrace_detection::validate_rule_spec(
            &rule,
            &layertrace_detection::FeatureCatalog::mvp(),
            &layertrace_detection::DetectionLimits::provisional_default(),
        );
        let report_again = layertrace_detection::validate_rule_spec(
            &rule,
            &layertrace_detection::FeatureCatalog::mvp(),
            &layertrace_detection::DetectionLimits::provisional_default(),
        );
        assert_eq!(report, report_again);
        let serialized_rule = serde_json::to_string(&rule).expect("rule serializes");
        let reparsed: RuleSpec =
            serde_json::from_str(&serialized_rule).expect("rule roundtrip parses");
        assert_eq!(reparsed, rule);
    }

    if let Ok(condition_result) = serde_json::from_slice::<ConditionResult>(data) {
        let serialized = serde_json::to_string(&condition_result).expect("condition result serializes");
        let reparsed: ConditionResult =
            serde_json::from_str(&serialized).expect("condition result roundtrip parses");
        assert_eq!(reparsed, condition_result);
    }

    if let Ok(result) = serde_json::from_slice::<RuleEvaluationResult>(data) {
        let serialized = serde_json::to_string(&result).expect("result serializes");
        let reparsed: RuleEvaluationResult =
            serde_json::from_str(&serialized).expect("result roundtrip parses");
        assert_eq!(reparsed, result);
    }

    if let Ok(finding) = serde_json::from_slice::<DetectionFinding>(data) {
        assert_eq!(finding.finding_id(), finding.computed_id());
        assert!(finding.finding_id().starts_with("df-"));
        let serialized = serde_json::to_string(&finding).expect("finding serializes");
        let reparsed: DetectionFinding =
            serde_json::from_str(&serialized).expect("finding roundtrip parses");
        assert_eq!(reparsed, finding);
    }

    if let Ok(outcome) = serde_json::from_slice::<EvaluationOutcome>(data) {
        assert_eq!(outcome.rules_total(), outcome.rules_evaluated() + outcome.not_evaluated_total());
        assert_eq!(outcome.rules_evaluated(), outcome.results().len());
        assert_eq!(outcome.rules_evaluated(), outcome.findings().len());
        assert!(outcome.work_units_used() <= outcome.work_budget_units());
        assert!(outcome.memory_peak_accounted_bytes() <= outcome.memory_budget_bytes());
        let serialized = serde_json::to_string(&outcome).expect("outcome serializes");
        let reparsed: EvaluationOutcome =
            serde_json::from_str(&serialized).expect("outcome roundtrip parses");
        assert_eq!(reparsed, outcome);
    }

    if let Ok(report) = serde_json::from_slice::<RuleValidationReport>(data) {
        assert!(report.issues().len() <= 256);
        let serialized = serde_json::to_string(&report).expect("validation report serializes");
        let reparsed: RuleValidationReport =
            serde_json::from_str(&serialized).expect("validation report roundtrip parses");
        assert_eq!(reparsed, report);
    }
});
