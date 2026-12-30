# LayerTrace V0.4.0 Stage 1 — Implementation Summary (R-11, R-12, R-15)

Scope: only Phase 1.2 residual hardening in `crates/detection/`, directly related tests/example/fuzz wiring/documentation, and the new Stage 0/Stage 1 evidence bundles. No Phase 1.3 review, Phase 2 extraction/integration, rule activation, new dependency, historical evidence modification, or prohibited Git operation.

## Files changed / added

| Path | Change |
|---|---|
| `crates/detection/src/dto.rs` (new internal module) | Bounded deserialization helpers: `BoundedString<MAX>`, `BoundedVec<T, MAX>`, shared DTO safety limits; rejects over-limit strings/collections during parsing and avoids full collection allocation before rejection. |
| `crates/detection/src/limits.rs` | Added public DTO bounds: `MAX_DTO_CONDITION_DEPTH=16`, `MAX_DTO_CONDITION_NODES=256`, `MAX_DTO_STRING_BYTES=4096`, `MAX_DTO_COLLECTION_ITEMS=256`, `MAX_DTO_PAYLOAD_BYTES=65536`, `MAX_FEATURE_CONTEXT_OBSERVATIONS=1024`; doc clarifications around estimated/accounted memory. |
| `crates/detection/src/lib.rs` | Added internal `dto` module and exported new DTO constants/helpers. |
| `crates/detection/src/condition.rs` | Custom bounded `Condition`/`ExpectedValue` deserialization: depth/node/collection/string/payload limits enforced during parse; canonical `kind` then `value` field order; rejects malformed/duplicate/unknown fields; iterative `Drop` for `Condition` eliminates recursive destruction of deep trees; `stats`/leaf traversal remain iterative. |
| `crates/detection/src/feature.rs` | Bounded `Deserialize` for `FeatureKey`, `FeatureValue` (all variants including canonical `U_INT` tag), `FeatureProvenance`, `FeatureObservation`, `FeatureSpec`, `FeatureContext`; map count/cumulative payload/duplicate/provenance-key checks; `FeatureContext::insert_observation` now also enforces `MAX_FEATURE_CONTEXT_OBSERVATIONS=1024`; split validation into `validate_basic` + artifact-bound `validate`. |
| `crates/detection/src/rule.rs` | Bounded `Deserialize` for `RuleId` (max 64 bytes), `RuleProvenance`, `RuleCompatibility`, and `RuleSpec` (bounded strings/collections/condition) while preserving existing wire field names and all five official rule definitions. |
| `crates/detection/src/error.rs` | Bounded `Deserialize` for `RuleValidationIssue`/`RuleValidationReport` (≤256 issues, bounded strings) and `MemoryBudgetExceeded`. |
| `crates/detection/src/model.rs` | Bounded `Deserialize` for `ConditionResult` (path ≤256 bytes, bounded expected/availability/provenance), `EvaluationErrorInfo`, `RuleEvaluationResult` (≤256 condition results), `DetectionFinding` (≤256 condition results, ≤32 availability reasons), `EvaluationOutcome` (≤256 results/findings, ≤4096 not-evaluated records); preserves all existing semantic/ID validation. |
| `crates/detection/src/evaluate.rs` | R-11 audit improvements: feature-cache estimate includes per-item/value overhead; explicit `rule_result` charge before result construction; finding-retained bytes charged before finding allocation while canonical scratch is held; condition-result memory charged before allocation; no accounting rule weakened. |
| `crates/detection/tests/stage1_residual_hardening.rs` (new) | Six adversarial regression tests covering R-12 depth/node/collection/string/payload/parse bounds, iterative deep drop (100k nodes), malformed inputs, official rule DTO round-trips, all FeatureValue/FeatureAvailability variants, RuleSpec/FeatureContext/finding/result/outcome parse bounds, and R-11 exact/just-below/above/zero/overflow/partial-stop accounting determinism. |
| `crates/detection/examples/bench_detection.rs` (new) | Deterministic release benchmark baseline for validation, feature lookup, evaluation (5/64-node), finding ID generation, finding/outcome serialization/deserialization; optional `--emit-seeds` generates reviewed synthetic fuzz seed fixtures. |
| `fuzz/Cargo.toml` | Added path dependency `layertrace-detection` and two fuzz bins `detection_parse`, `detection_eval` (existing uncommitted fuzz entries preserved). |
| `fuzz/fuzz_targets/detection_parse.rs` (new) | Bounded DTO parse/round-trip/depth/width/payload/ID-verification/destruction fuzz target; raw harness input cap 256 KiB; exercises public `Deserialize` paths for all detection DTOs. |
| `fuzz/fuzz_targets/detection_eval.rs` (new) | Synthetic custom rule/context validation and evaluation invariants, deterministic fake deadline/resource boundaries, outcome round-trip/determinism fuzz target. |
| `fuzz/seeds/detection_parse/`, `fuzz/seeds/detection_eval/` (new) | Reviewed synthetic deterministic seed documents/bytes (no real samples/keys/paths); emitted by benchmark example; added `feature-value-uint.json` and `feature-value-string-set.json` after fuzz-discovered tag regression. |
| `fuzz/README.md` | Added target table entries, local commands and seed/CI target lists. |
| `.github/workflows/ci.yml` | Added `detection_parse detection_eval` to the two existing fuzz target loop lists (additive; pre-existing work preserved). |
| `docs/V0.4.0_PHASE1.2_RESIDUAL_HARDENING_REPORT.md` (new) | Stage 1 report; historical Phase 1/Phase 1.2 docs left untouched. |

## Public API impact and compatibility

- New public constants: `MAX_DTO_CONDITION_DEPTH`, `MAX_DTO_CONDITION_NODES`, `MAX_DTO_STRING_BYTES`, `MAX_DTO_COLLECTION_ITEMS`, `MAX_DTO_PAYLOAD_BYTES`, `MAX_FEATURE_CONTEXT_OBSERVATIONS`.
- Existing derive-based `Deserialize` changed to bounded custom implementations with the same canonical wire shapes; all existing/frozen API and serialization round-trips pass, including the five official `RuleSpec`s and all `FeatureValue` variants.
- `FeatureContext::insert_observation` now rejects an observation count above 1024 (matching the bounded context DTO limit) with `DetectionError::PayloadLimitExceeded`.
- `Condition` now implements iterative `Drop`; no public API/signature removed.
- No dependency added to `crates/detection` or workspace root; `serde_json` remains dev-only for the detection crate (the benchmark example and fuzz workspace only use existing workspace/dev graph). No analyzer/CLI/evidence/graph/report/similarity crate logic changed.

## Why each change was needed

- **R-12:** prior `serde` derives accepted arbitrary nesting before validation and recursive `Drop` could overflow on deeply nested `Condition` trees; DTO collections/strings/payloads needed parse-time bounds. New bounded parsers reject while descending/collecting and iterative Drop makes destruction non-recursive.
- **R-11:** prior memory estimator under-counted collection item overhead, did not explicitly charge retained `RuleEvaluationResult` metadata, and charged condition/finding bytes after allocations. New estimates charge before construction and distinguish estimates/accounted budget/OS limits in docs/evidence; existing overshoot/no-silent-match invariants remain.
- **R-15:** prior Phase 1.2 had only a plan and no executed campaign/benchmark. Added focused fuzz targets/seeds, executed bounded Windows GNU campaigns with the existing hardened libFuzzer archive, fixed the U_INT round-trip defect discovered by fuzzing, and recorded a three-run deterministic release benchmark baseline.
- **Stage 0:** verified actual baseline/Phase 1.2 hashes/manifests and tests before editing; no source changes occurred during Stage 0.
