#![allow(dead_code)]

use layertrace_binary_analysis::BinaryFormat;
use layertrace_detection::{
    Condition, ExpectedValue, FeatureCatalog, FeatureContext, FeatureKey, FeatureRole,
    FeatureSpec, FeatureValue, FeatureValueType, FindingClass, PredicateOperator, RuleCategory,
    RuleCompatibility, RuleId, RuleProvenance, RuleSpec, RuleStatus, Severity,
};

pub fn test_catalog() -> FeatureCatalog {
    let mut specs: Vec<FeatureSpec> = FeatureCatalog::mvp()
        .iter()
        .map(|(_, spec)| spec.clone())
        .collect();
    let add = |specs: &mut Vec<FeatureSpec>,
               key: &str,
               value_type: FeatureValueType,
               allowed: Option<Vec<&str>>| {
        specs.push(FeatureSpec::new(
            FeatureKey::new(key),
            value_type,
            FeatureRole::PredicateEligible,
            vec![BinaryFormat::Pe],
            allowed.map(|values| values.into_iter().map(str::to_string).collect()),
        ));
    };
    add(&mut specs, "test.bool_a", FeatureValueType::Bool, None);
    add(&mut specs, "test.bool_b", FeatureValueType::Bool, None);
    add(&mut specs, "test.uint", FeatureValueType::UInt, None);
    add(&mut specs, "test.int", FeatureValueType::Int, None);
    add(&mut specs, "test.string", FeatureValueType::String, None);
    add(
        &mut specs,
        "test.enum",
        FeatureValueType::Enum,
        Some(vec!["A", "B"]),
    );
    add(&mut specs, "test.set", FeatureValueType::StringSet, None);
    FeatureCatalog::new(specs)
}

pub const ARTIFACT_SHA: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub fn key(value: &str) -> FeatureKey {
    FeatureKey::new(value)
}

pub fn predicate(
    feature: &str,
    operator: PredicateOperator,
    expected: ExpectedValue,
) -> Condition {
    Condition::predicate(layertrace_detection::Predicate::new(
        key(feature),
        operator,
        expected,
    ))
}

pub fn eq_bool(feature: &str, value: bool) -> Condition {
    predicate(
        feature,
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Bool(value)),
    )
}

pub fn eq_enum(feature: &str, value: &str) -> Condition {
    predicate(
        feature,
        PredicateOperator::Eq,
        ExpectedValue::scalar(FeatureValue::Enum(value.to_string())),
    )
}

pub fn condition_rule(
    id: &str,
    status: RuleStatus,
    formats: Vec<BinaryFormat>,
    required: Vec<&str>,
    condition: Condition,
) -> RuleSpec {
    RuleSpec::new(
        RuleId::new(id),
        1,
        format!("Test rule {id}"),
        "Synthetic test rule; not a production detection rule.".to_string(),
        RuleCategory::FormatIntegrity,
        formats,
        required.into_iter().map(key).collect(),
        condition,
        Severity::Info,
        FindingClass::StructuralObservation,
        status,
        RuleProvenance::new("test", "test rationale", "test review basis"),
        RuleCompatibility::current(),
    )
}

pub fn active_rule(
    id: &str,
    formats: Vec<BinaryFormat>,
    required: Vec<&str>,
    condition: Condition,
) -> RuleSpec {
    condition_rule(
        id,
        RuleStatus::Active,
        formats,
        required,
        condition,
    )
}

pub fn context(format: &str) -> FeatureContext {
    let mut context = FeatureContext::new(ARTIFACT_SHA).expect("valid test artifact sha");
    context
        .insert_present("artifact.format", FeatureValue::Enum(format.to_string()))
        .expect("insert artifact.format");
    context
}

pub fn rule_with_version(rule: &RuleSpec, rule_version: u32) -> RuleSpec {
    RuleSpec::new(
        rule.rule_id().clone(),
        rule_version,
        rule.name(),
        rule.description(),
        rule.category(),
        rule.supported_formats().to_vec(),
        rule.required_features().to_vec(),
        rule.condition().clone(),
        rule.severity(),
        rule.finding_class(),
        rule.status(),
        rule.provenance().clone(),
        rule.compatibility().clone(),
    )
}

pub fn rule_with_status(rule: &RuleSpec, status: RuleStatus) -> RuleSpec {
    RuleSpec::new(
        rule.rule_id().clone(),
        rule.rule_version(),
        rule.name(),
        rule.description(),
        rule.category(),
        rule.supported_formats().to_vec(),
        rule.required_features().to_vec(),
        rule.condition().clone(),
        rule.severity(),
        rule.finding_class(),
        status,
        rule.provenance().clone(),
        rule.compatibility().clone(),
    )
}
