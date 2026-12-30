# V0.4.0 Phase 1 — Detection Crate Architecture

Phase: V0.4.0 Phase 1 — Detection Rule Model & Validation Core
Crate: `layertrace-detection` at `crates/detection/`
Verdict: `PHASE 1 PASSED WITH LIMITATIONS`

## Dependency direction

```text
layertrace-core ─────────────┐
                             ▼
layertrace-binary-analysis ──► layertrace-detection
serde, thiserror ────────────►
serde_json (dev/test only) ──► tests
```

`layertrace-detection` has no dependency on analyzer, CLI, evidence ledger, investigation graph, reporting or similarity. It has no filesystem, network, environment, clock, randomness, process or thread access in library code. Deadlines are injected as a trait; finding IDs contain no time/path/host/machine data.

## Module map

| File | Responsibility | Key public API |
|---|---|---|
| `crates/detection/src/lib.rs` | Crate exports and frozen version/domain constants | `DETECTION_RESULT_SCHEMA_VERSION`, `DETECTION_ENGINE_VERSION`, `DETECTION_RULE_SET_VERSION`, `DETECTION_FEATURE_MODEL_VERSION`, `DETECTION_FINDING_ID_DOMAIN` |
| `crates/detection/src/rule.rs` | Static declarative rule model, validation, deterministic registry, approved five pending rules | `RuleId`, `RuleVersion`, `RuleCategory`, `FindingClass`, `Severity`, `RuleStatus`, `RuleProvenance`, `RuleCompatibility`, `EvidenceRequirement`, `AvailabilityPolicy`, `RuleSpec`, `RuleRegistry`, `validate_rule_spec`, `approved_rule_specs` |
| `crates/detection/src/condition.rs` | Bounded condition AST, typed expected operands, unique operator enum, iterative stats/paths | `Condition`, `Predicate`, `PredicateOperator`, `ExpectedValue` |
| `crates/detection/src/feature.rs` | Typed feature model/catalog/context/availability/provenance | `FeatureKey`, `FeatureValueType`, `FeatureValue`, `AvailabilityReason`, `FeatureAvailability`, `FeatureObservation`, `FeatureProvenance`, `FeatureSpec`, `FeatureCatalog`, `FeatureContext` |
| `crates/detection/src/logic.rs` | Strong Kleene three-valued truth tables and n-ary folds | `TruthValue` |
| `crates/detection/src/evaluate.rs` | Deterministic bounded evaluator with applicability gate, Strong Kleene recursion bounded by validated depth, work/memory/deadline controls, finding construction | `evaluate(&RuleRegistry, &FeatureContext, &DetectionLimits, &mut dyn DeadlineCheck) -> EvaluationOutcome` |
| `crates/detection/src/model.rs` | Pure evaluation results, findings, counts, canonical deterministic `df-<sha256>` finding ID | `FindingStatus`, `AnalysisCompleteness`, `EvaluationStatus`, `StopReason`, `NotEvaluatedReason`, `ConditionResult`, `RuleEvaluationResult`, `DetectionFinding`, `RuleNotEvaluated`, `EvaluationOutcome` |
| `crates/detection/src/limits.rs` | Provisional detection limits, clamping, work/memory accounts, deadline trait | `DetectionLimits`, `WorkAccount`, `MemoryAccount`, `DeadlineCheck`, `NeverDeadline` |
| `crates/detection/src/error.rs` | Stable validation diagnostics and structured errors | `RuleValidationCode`, `RuleValidationIssue`, `RuleValidationReport`, `MemoryBudgetExceeded`, `DetectionError` |

## Evaluation flow

1. Clone limits and clamp to hard ceilings; initialize deterministic work/memory accounts, feature-materialization cache and stop state.
2. Check cooperative deadline at start; sort rules were already ordered by `(rule_id, rule_version)` in `RuleRegistry`.
3. For each rule:
   - if not `ACTIVE`, add bounded `not_evaluated` record with `RULE_NOT_ACTIVE` without evaluating;
   - if stopped, add bounded `not_evaluated` record with stop reason;
   - check deadline, then `max_findings`; if exceeded, set `MAX_FINDINGS` and list rule not evaluated;
   - charge 1 applicability work unit, materialize `artifact.format` (1 unit first time), check deadline, resolve format applicability.
4. Format scope:
   - unsupported/absent/explicit `UnsupportedFormat` -> `NOT_APPLICABLE` (`FORMAT_NOT_SUPPORTED`), no condition results;
   - malformed format observation/type -> `EVALUATION_FAILED` (`INVALID_ARTIFACT_FORMAT`);
   - supported format -> evaluate condition; other unknown format -> evaluate condition but force `INDETERMINATE` with `FORMAT_UNAVAILABLE:<reason>`.
5. Condition evaluation:
   - depth-first declaration order with no truth short-circuit; each first feature materialization costs 1, each evaluated leaf costs 1, result memory charged before retention;
   - `All`/`Any` fold Strong Kleene truth values; any failed child marks failure, any not-evaluated child keeps node not-evaluated;
   - memory rejection discards current rule's provisional result, releases its memory and lists rule `MEMORY_BUDGET`.
6. Finalization: deadline check before finalization, charge 1 construction unit when possible, compute status (`MATCH`/`NO_MATCH`/`INDETERMINATE`/`NOT_APPLICABLE`/`EVALUATION_FAILED`/`PARTIAL`), charge finding memory, construct `DetectionFinding` with canonical ID, retain memory, push result/finding, deadline check after finalization for subsequent rules.
7. Build `EvaluationOutcome`: `COMPLETED` only if no stop and no evaluation failure; otherwise `PARTIAL`; include exact not-evaluated total, bounded sample and truncation flag, work used/budget and memory peak/budget.

## Determinism and safety properties

- `BTreeMap`/`BTreeSet` only; no `HashMap` iteration; rules, conditions, availability reasons and findings have deterministic order.
- No floats in typed values, expected operands or canonical finding ID encoding.
- No timestamps, paths, elapsed time, hostname, CWD, environment, randomness or machine data in library results/IDs.
- No unbounded recursive evaluation: validation enforces AST depth and node caps; evaluation is bounded by validated limits.
- No evidence IDs/finding evidence references are fabricated before Phase 3 evidence binding.
- Approved five rules are present only as pending/non-active specs; `RuleRegistry::approved` has zero active rules and evaluation emits no findings for them.

## Test layout

| Target | File |
|---|---|
| Unit tests | `src/limits.rs`, `src/logic.rs`, `src/feature.rs` `#[cfg(test)]` modules |
| Rule validation/status/history | `tests/rule_model_validation.rs` |
| Three-valued logic | `tests/three_valued_logic.rs` |
| Operator/availability matrix | `tests/operator_tests.rs` |
| Feature availability/provenance/format gate | `tests/feature_availability_tests.rs` |
| Determinism/serialization/IDs | `tests/determinism_tests.rs` |
| Resource limits/stops | `tests/resource_limit_tests.rs` |
| Approved five rules pending/semantics | `tests/initial_rule_registry.rs` |
| Shared test fixtures | `tests/common/mod.rs` |
