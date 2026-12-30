# V0.4.0 Phase 1.2 — Detection Core Fuzzing & Benchmark Plan (R-15)

Status: **PLAN ONLY — NO FUZZ CAMPAIGN OR BENCHMARK WAS RUN IN PHASE 1.2.**

This document satisfies the R-15 requirement to explicitly state missing fuzzing/benchmark coverage, provide exact reproduction/commands/known limitations and a required future validation gate. No fuzzing results, execution counts or benchmark numbers are fabricated. Phase 1.2 did add deterministic adversarial regression tests in `crates/detection/tests/phase1_2_regression.rs` (13 tests) covering the repaired public API, registry identity, validation bounds/truncation, work/memory accounting, evaluation states, serialization/deserialization and deadlines.

## 1. Explicitly missing coverage (not tested in Phase 1.2)

1. Randomized/coverage-guided fuzz campaign over `Condition`/`RuleSpec` validation/deserialization and evaluator/finding deserialization.
2. Benchmark harness/measurements for work units, accounted memory, wall/CPU time, peak OS working set, serialization/report size, and fake-clock deadline gap across 1..2048 artifacts × 5..64 rules × condition/depth/finding matrices.
3. Fuzz target builds under Windows x86-64 GNU/libFuzzer (or equivalent) with recorded binary SHA-256/seed corpus/execution counts/timeouts/OOM/crash artifacts.
4. Any detection accuracy/precision/recall evaluation against labeled corpora: malicious ground truth remains **NOT AVAILABLE**; no such claim is made. Existing corpora are unlabeled and not treated as benign/malicious labels.

## 2. Planned focused fuzz targets (Phase 5 hardening; not created in Phase 1.2)

Suggested future paths: `fuzz/fuzz_targets/detection_validation.rs`, `fuzz/fuzz_targets/detection_eval.rs`, `fuzz/fuzz_targets/detection_result_serde.rs` (requires approved fuzz wiring/review in Phase 5; no fuzz/Cargo modifications were made here).

### 2.1 `detection_validation` target
- Inputs: arbitrary bytes parsed into bounded JSON/structured `RuleSpec`/`Condition` values or generated programmatically with bounded node/depth/payload budgets.
- Must include: empty `All`/`Any`, nested `Not`/`All`/`Any`, unknown/invalid category tokens, mismatched category/ID, official reserved IDs in custom input, oversized `InSet`/`Strings` collections, long strings near/over 4096 bytes, accumulated payload over 65536 bytes, duplicate values/strings, invalid numeric/range/enum operands, metadata/identity role predicates, over-limit rule counts, deep/wide structures, malformed JSON/missing fields.
- Invariants: no panic/hang/OOM; deterministic `RuleValidationReport` and serialization; `issues.len() <= max_diagnostics`, diagnostic fields/messages bounded and total bytes <= configured budget when feasible; `is_truncated` accurately signals early stop; over-limit traversal stops near the configured node/depth/rule count (bounded work); invalid rules never register; official registry remains pending/active 0; custom registry rejects official IDs/modified official definitions.

### 2.2 `detection_eval` target
- Inputs: bounded generated `FeatureContext` maps (arbitrary/valid keys, Present/AbsentConfirmed/Unknown(all 9 reasons)/Partial, Bool/UInt/Int/Enum/String/StringSet values, wrong types, values near string/set/total-payload limits) × custom registries (non-official IDs) × `DetectionLimits` sweeps (zero/tiny/exact/large work/memory/max findings/max rules/check interval/not-evaluated sample) × deterministic fake deadline hooks.
- Must include: strong Kleene nested combinations, presence negation contradictions, all 14 predicates, empty/complete vs partial collections, huge/edge strings/sets, malformed feature contexts (invalid SHA/model version/provenance), memory/work stop finalization boundaries, max-findings, deadline expiry at start/before rule/between rules/before finalization, monotonic deadline 0ms.
- Invariants: no panic; UNKNOWN never becomes FALSE; incomplete/stopped work never emits MATCH/NO_MATCH; `work_units_used <= work_budget_units`; `memory_peak_accounted_bytes <= memory_budget_bytes`; `rules_total == rules_evaluated + not_evaluated_total`; Completed has stop_reason None, Partial has stop_reason Some, Failed has stop_reason NO_VALID_RULES and zero active rules; deterministic ordering/IDs/serialization across repeated runs; no floats/paths/timestamps.

### 2.3 `detection_result_serde` target
- Inputs: arbitrary serialized `DetectionFinding`/`EvaluationOutcome` JSON mutations (changed IDs/content/counts/condition results/provenance/rule_set version/provenance/schema/engine/feature model/artifact SHA, missing fields, malformed IDs/enums/numbers) and generated valid findings via public evaluation.
- Invariants: valid findings/outcomes round-trip deterministically; any tampered ID/content/version/provenance/identity is rejected; official provenance requires exact official identity/version/metadata; custom provenance requires custom prefix; no panic/unbounded parse; canonical `df-<sha256>` recomputation matches.

## 3. Reproduction instructions / required commands (future Phase 5)

From `D:\layertrace` on Windows PowerShell (offline, existing workspace dependencies; use a fresh target path only if needed; never `cargo clean` historical evidence):

```powershell
$env:CARGO_NET_OFFLINE = 'true'
$env:CARGO_TARGET_DIR = 'D:\layertrace-residual-cargo-target'

# Deterministic regression baseline available now
cargo test -p layertrace-detection
cargo test -p layertrace-detection --test phase1_2_regression
cargo test -p layertrace-similarity
cargo test --workspace

# Future fuzz builds (after approved fuzz/Cargo.toml + target wiring in Phase 5;
# libFuzzer/cargo-fuzz tooling must exist locally; no network download in this phase)
# cargo fuzz build detection_validation
# cargo fuzz build detection_eval
# cargo fuzz build detection_result_serde
# cargo fuzz run detection_validation corpus/detection_validation -- -max_total_time=600 -timeout=10 -rss_limit_mb=2048
# cargo fuzz run detection_eval corpus/detection_eval -- -max_total_time=600 -timeout=10 -rss_limit_mb=2048
# cargo fuzz run detection_result_serde corpus/detection_result_serde -- -max_total_time=600 -timeout=10 -rss_limit_mb=2048
```

Each campaign must record: target/binary SHA-256, seed corpus hashes, command, platform/toolchain (`rustc/cargo 1.100.1`, Windows x86-64 GNU), executions, crashes, timeouts, OOM, artifacts, duration, and logs under new Phase 5 evidence (never overwrite historical manifests). `cargo fuzz` commands are planned future commands; they were NOT executed here and no fuzz results exist.

## 4. Planned benchmark harness (Phase 5)

Suggested future `crates/detection/examples/bench_detection.rs` (not created here):
- Synthetic deterministic contexts and non-official custom rules; official catalog checks separate (pending/active 0).
- Matrices: contexts 1/128/1024/2048; rules 5/16/64; conditions 1..64; AST depth 1..8; findings up to 20,000; not-evaluated sample 0/256/4096; payloads at 255/256/257 items and 4095/4096/4097 bytes; work budgets near exact charges; memory budgets near condition/scratch/finding boundaries; fake-clock expiry boundaries and `check_interval_units` 1/64/4096.
- Metrics: deterministic `work_units_used`/`work_units_unaccounted`, `memory_peak_accounted_bytes`, serialized outcome/finding bytes, elapsed wall/CPU observationally, OS working set/private bytes separately (not equated with accounted memory), deadline check gap in work units; repeated runs identical.
- Exit criteria: default 2048×5 scenario completes within provisional default budgets without PARTIAL; worst-case designed matrices fit hard ceilings; measured gaps recorded; if defaults need change, publish dated evidence/ADR before release. Existing `AnalysisLimits`/similarity/CLI supervisor budgets remain untouched.

## 5. Known limitations of this plan

- No campaign run in Phase 1.2; no coverage or robustness claim beyond deterministic regression tests/probes.
- Windows x86-64 GNU only tested/planned; Linux/ASan/MSVC require separate future validation.
- Fuzz target wiring requires Phase 5 approval; cargo-fuzz/libFuzzer availability is not assumed in current Phase 1.2 offline environment.
- Benchmark numbers cannot calibrate limits without recorded measurements; provisional values remain unbenchmarked.
- Fuzzing cannot establish malware accuracy or benign-FP adequacy; labeled ground truth and rule activation gates remain Phase 2/5 requirements.
