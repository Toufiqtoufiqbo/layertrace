# LayerTrace V0.4.0.1 — Phase 1 Implementation Plan and Subsequent Phase Gates

Status: planning freeze only. **Phase 1 is not started in this task.** No crate, source, test, Cargo, fuzz, or CLI file is created/modified here.

## 1. First executable phase after specification approval

**`V0.4.0 Phase 1 — Detection Rule Model & Validation Core`**

Goal: build the pure, deterministic rule model, condition AST, feature-availability/value types, Strong Kleene logic, validator, and bounded single-threaded evaluator with unit tests in the new `layertrace-detection` crate. It must prove rule model/evaluator correctness before evidence/report/graph/CLI integration.

### 1.1 In scope for Phase 1

- Workspace wiring for new crate `crates/detection/` package `layertrace-detection` (future implementation; workspace `Cargo.toml` + `Cargo.lock` only, using existing workspace deps `layertrace-core`, `layertrace-binary-analysis`, `serde`, `thiserror`; no new third-party dependency).
- Static declarative `RuleSpec` types/constants framework: `RuleId`, `RuleVersion`, `RuleSetVersion`, `RuleCategory`, `FindingClass`, `Severity`, `RuleStatus` (`ACTIVE`, `EXPERIMENTAL`, `DEPRECATED`, `DISABLED`), `RuleProvenance`, `RuleCompatibility`, evidence/availability policy fields, supported format enum (`PE`/`ELF`/`MACH_O`), required features.
- Condition AST: `Condition::{All, Any, Not, Predicate}` with non-empty `All`/`Any`, depth/condition count caps; unique operator set (`All`, `Any`, `Not`; `FeaturePresent`, `FeatureAbsent`, `Eq`, `Lt`, `Le`, `Gt`, `Ge`, `BetweenInclusive`, `InSet`, `SetContains`, `SetContainsAny`, `CountAtLeast`, `CountAtMost`, `CountEquals`), typed expected values (no floats; entropy scaled integer if ever added), no regex/closures/dynamic code/network/filesystem.
- Feature model types: `FeatureKey`, `FeatureValueType` (`Bool`, `UInt`, `Int`, `Enum`, `BoundedString`, `BoundedSet`), `FeatureAvailability` (`Present(value)`, `AbsentConfirmed`, `Unknown(reason)`), `AvailabilityReason` closed enum, `FeatureObservation`, `FeatureProvenance` (including `tool_version`, `parser`, `parser_version: Option<String>` currently None, `parser_provenance_status: NOT_INDEPENDENTLY_VERSIONED`, `feature_model_version`, `source_component`, `source_format`, `source_layer=ROOT_BINARY_ANALYSIS`, `raw_or_derived`, `transformation`, `reproducible`), completeness (`COMPLETE`/`PARTIAL`).
- Strong Kleene truth tables/logic module (`TRUE`/`FALSE`/`UNKNOWN`; NOT/AND/OR/n-ary All/Any; no unknown→false).
- Rule validation: duplicate/conflicting rules, unknown feature, format-feature mismatch, empty All/Any, max conditions/depth, type mismatch, expected bounds, unsupported operator, non-empty IDs/names/descriptions/rationale, compatibility engine/feature-model version, status/active rules constraints, historical/duplicate version rules.
- Deterministic evaluator core: applicability check, declaration-order condition evaluation (no short-circuit until limits), condition results with truth/availability/reason/actual canonical value (no evidence IDs yet), rule-level status (`MATCH`/`NO_MATCH`/`INDETERMINATE`/`NOT_APPLICABLE`/`EVALUATION_FAILED`/`PARTIAL`), deterministic ordering, pure evaluation result model (`RuleEvaluationResult`/condition result types); work-unit charging/checked_add; provisional memory accounting and cooperative deadline check hooks with fake/injectable deadline for tests; deterministic condition/rule result ordering.
- Unit tests (comprehensive, no analyzer/evidence/graph dependency).

### 1.2 Explicitly out of scope for Phase 1

- No Evidence Ledger integration/`EvidenceType::DetectionFeature` code.
- No `CaseReport.detections` field/report schema/serializer/signature/graph bridge/verify changes.
- No analyzer wiring/CLI detection commands/renderers/exit-code changes.
- No production active rules/outputs of malware/safe verdicts; approved 5 rules may be represented as data/test fixtures or implemented in Phase 2; Phase 1 must not ship an active CLI behavior.
- No parser changes/new parser features, no derived-layer binary analysis, no similarity context, no external rules, no regex, no parallelism.
- No source changes outside Phase 1 crate/workspace wiring in the future phase (still none now).

### 1.3 Phase 1 files/crates likely affected (future, not now)

| Path | Change (future) |
|---|---|
| `Cargo.toml` | add `crates/detection` workspace member + internal dependency entry |
| `crates/detection/Cargo.toml` | new crate; deps `layertrace-core`, `layertrace-binary-analysis`, `serde`, `thiserror` |
| `crates/detection/src/lib.rs` | public model exports (crate API; no analyzer/CLI/evidence deps) |
| `crates/detection/src/rule.rs` | RuleSpec/ID/version/category/status/provenance/compatibility/registry validation |
| `crates/detection/src/condition.rs` | Condition AST, operators, expected values, canonical condition paths |
| `crates/detection/src/feature.rs` | FeatureKey/value/availability/reason/observation/provenance/completeness |
| `crates/detection/src/logic.rs` | Strong Kleene truth tables/operators |
| `crates/detection/src/evaluate.rs` | applicability/leaf evaluation/rule outcome/order/work/memory/deadline hooks |
| `crates/detection/src/model.rs` | RuleEvaluationResult/ConditionResult core result types (pre-evidence binding) |
| `crates/detection/tests/*` or in-crate tests | unit/property tests for all above |
| `Cargo.lock` | update from normal cargo build (future phase only) |

No other existing crate source/test/Cargo/fuzz/CLI file should need changes in Phase 1. If a change outside this list appears necessary, stop and record a technical conflict/ADR rather than expanding Phase 1 silently.

### 1.4 Phase 1 required unit tests

- Truth table exhaustiveness: all 9 binary AND/OR combinations, 3 NOT; n-ary All/Any assoc/commutativity; unknown propagation; never unknown→false.
- Operator × availability tables: `FeaturePresent`, `FeatureAbsent`, `Eq`, `Lt`, `Le`, `Gt`, `Ge`, `BetweenInclusive` (inclusive bounds), `InSet` (duplicates/bounds/type), `SetContains`, `SetContainsAny`, `CountAtLeast`, `CountAtMost`, `CountEquals`; Present/AbsentConfirmed/Unknown(reason)/Partial; type mismatch/bounds invalid.
- Rule validation: duplicate ID/version same/different content; unknown feature; feature unsupported for format; empty All/Any; max conditions/depth exceeded; invalid expected bounds/type; incompatible engine/feature-model version; invalid status/empty rationale/invalid ID; deterministic diagnostics/order.
- Rule outcome: TRUE→MATCH, FALSE→NO_MATCH, UNKNOWN→INDETERMINATE, format/scope→NOT_APPLICABLE, internal failure→EVALUATION_FAILED, work/memory/deadline stop mid-rule→PARTIAL/no MATCH/NO_MATCH for unfinished.
- Evaluation determinism: fixed condition order/paths; deterministic ordering of results; no HashMap iteration; repeated runs identical.
- Work units: checked_add, never > budget, exact charges for applicability/feature observation/leaf/finding; budget stop leaves evaluated conditions/partial status correct; no unconsumed reservation charge.
- Memory accounting: charge/release balance, rejection unchanged, PARTIAL/error paths.
- Deadline: fake/injectable deadline checks at required boundaries; prefix/partial semantics deterministic; bounded check interval unit test.
- Serialization/canonical value tests (core result model if defined): no floats/paths/timestamps; deterministic ordering; parser_version null/status explicit; no malware/safe fields.
- Malformed/partial feature observations: no panics; unavailable/absent/unknown reasons preserved; actual value absent on unknown/absent.
- Static registry validation: no active rules by default in Phase 1 output/CLI (no CLI exists), duplicate/historical rule version handling deterministic.

### 1.5 Phase 1 acceptance criteria / exit conditions

- New crate builds and full workspace tests pass (future implementation).
- All above unit/property tests pass; coverage of truth tables/operators/validation/evaluation/limits documented.
- No dependency of `layertrace-detection` on analyzer/CLI/evidence/graph/similarity; no third-party deps beyond approved list; no I/O/network/time/random/env in detection crate (deadline uses injected clock/elapsed value for testability; no wall-clock in findings/IDs).
- Evaluator is deterministic, bounded, single-threaded; no unbounded recursion; AST depth/conditions enforced; work/memory/deadline stop yields PARTIAL and never MATCH/NO_MATCH for unfinished evaluation.
- No evidence/report/graph/CLI changes; no parser changes; no active production rule output; no malware verdict/confidence percentage.
- Reviewer/independent verification confirms Phase 1 exit before Phase 2 starts.

## 2. Subsequent phase gates (frozen acceptance criteria)

### Phase 2 — Approved Rule Set and Feature Extractors (Proposed)

- Implement the 5 approved RuleSpec constants/versions/IDs/status (`DISABLED`/not active until gate passes), feature extraction mapping from existing `BinaryAnalysis` per `V040_FEATURE_CONTRACT.csv` (including derived availability/unknown semantics, zero-default/truncation safeguards, complete section checks, RWX descriptors, Mach-O encryption slice/load-command caveats), no parser changes.
- Implement all five rules in static registry with rule tests: positive, negative, unknown-data, boundary, unsupported-format, evidence mapping, contradictory input, benign FP review fixtures; verify no rule matches incomplete data erroneously; Rule2 low-alignment/equal/zero/`file>section` cases; Rule3 incomplete→UNKNOWN even zero entry; Rule4 affected descriptors/permissions; Rule5 fat/truncation/encrypted scope.
- Acceptance: all 5 rules pass activation requirements; IDs/versions/class/severity frozen; any rule failing feature support is marked `DEFERRED — INSUFFICIENT FEATURE SUPPORT`/DISABLED (do not add parser features); deterministic extraction/evaluation IDs/results; no evidence/analyzer/CLI integration yet unless explicitly Phase 3; no malware/safe claims/thresholds.
- Exit: independent rule review + rule test suite green; only rules passing gate marked active target for Phase 3.

### Phase 3 — Evidence, Report, and Graph Integration (Proposed)

- Add `EvidenceType::DetectionFeature`, analyzer detection bridge (evidence recording/reuse/idempotence/capacity), optional `CaseReport.detections` field (serde default/skip-none placement before integrity), feature evidence binding into final `DetectionFinding`s, graph v1 mapping via existing `BINARY_FINDING`/`INDICATOR` + `EVIDENCE` + existing edges (`DetectionFindingFact` neutral builder), update `graph_bridge`/`verify` exact graph rebuild/limits, update docs/evidence/report docs.
- Required historical compatibility tests: actual legacy reports `legacy_v011/case-011`, `audit/legacy-cases/case-011`, `case-012` byte/seal/verify unchanged; old evidence IDs/ledger verification unchanged; frozen signed fixture from actual historical report bytes verifies; new report signed/sealed with detections verifies and tamper fails; old graph/verify behavior unchanged. If any fails, stop and implement versioned sidecar fallback instead of changing old reports/signatures.
- Acceptance: old reports/graphs/evidence IDs/seals/signatures unchanged; new report optional detections sealed/signed/verified; graph remains v1 with valid consistent rebuild; evidence capacity failure never emits MATCH without evidence; detector crate still independent; all workspace/CLI historical tests pass.
- Exit: independent compatibility/integrity review; no schema break; phase review green.

### Phase 4 — CLI and Reporting Presentation (Proposed)

- Integrate detection summary into scan/report JSON/human rendering (status/versions/counts/findings/evidence refs/condition matched/unmatched/unknown counts); distinguish No findings / Findings Detected / PARTIAL / EVALUATION_FAILED / Unsupported Input / Analysis Failed; explicit “No findings does not prove safe”; exit-code mapping for partial (proposed 2)/resource fatal (6) as approved; optional standalone re-evaluation command if approved writing only new output document and never modifying historical report; CLI contains no rule logic.
- Acceptance: all CLI/historical tests (v032/v033/graph/cli) pass; human/JSON output truthful on complete/partial/unsupported/no-findings; no historical command behavior changes for old reports; tamper/seal/signature checks; deterministic output except report-level existing timestamps; no new default rules/changes outside Phase 4 approval.
- Exit: independent CLI/output review; docs updated; Phase 5 can run evaluation/benchmark.

### Phase 5 — Evaluation, Benchmarking, and Hardening (Proposed)

- Build independent corpus/evaluation harness per `FALSE_POSITIVE_FALSE_NEGATIVE_STRATEGY.md`: synthetic fixtures for logic/rules, benign local controls with known provenance, malformed/anomalous/unsupported samples, unlabeled external corpus not treated as labels; Malicious Ground Truth remains `NOT AVAILABLE` (no malware accuracy/recall claims).
- Run benchmark plan from `V040_LIMITS_AND_BENCHMARK_PLAN.md`; freeze/revise provisional DetectionLimits with recorded measurements; fuzz evaluator/condition AST/result serialization (no new fuzz targets now; add only in future phase with tests/recorded campaign); determinism/partial/deadline tests; workspace/release tests; final evidence manifest/findings.
- Acceptance: no HIGH/CRITICAL; all rule activation gates + benign FP review passed or rule disabled/deferred; no guessed thresholds; resource defaults benchmarked/approved; fuzz results recorded (SHA/executions/0 crashes/timeouts/OOM/artifacts) if fuzz added; historical reports/evidence/graphs unchanged; documentation/manifest complete; final verdict recorded by independent review.
- Exit: V0.4.0 MVP acceptance review; limitations/excluded deferred list documented; no expansion into deferred features.

## 3. Phase 1 implementation non-goals reminder

Phase 1 must not create production CLI commands, malware verdicts, evidence/report/graph integration, derived-layer analysis, new parser features, or active rules without Phase 2 gate. The first Phase 1 prompt should reference this plan and frozen specification without expanding scope.
