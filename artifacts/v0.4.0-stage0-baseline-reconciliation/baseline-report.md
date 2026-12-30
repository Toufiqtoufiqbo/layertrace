# LayerTrace V0.4.0 Stage 0 Baseline Reconciliation Report

- **Execution date (UTC):** 2026-12-27
- **Stage:** Stage 0 — Baseline Reconciliation (no source code modified)
- **Repository:** `D:\layertrace`
- **Branch:** `feature/v0.2-evidence-graph`
- **HEAD:** `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`
- **Main:** `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`
- **Working tree:** 0 staged; 17 pre-existing tracked modifications; 56 `git status --short` entries (55 pre-existing + `docs/V0.4.0_PHASE1.2_REPAIR_REPORT.md` added by Phase 1.2 execution); existing untracked `crates/detection/`, `artifacts/`, `crates/similarity/`, CLI similarity files, investigation-graph files and many pre-existing docs/fuzz files preserved byte-for-byte unchanged from the prior baseline.
- **Stage 0 evidence:** `artifacts/v0.4.0-stage0-baseline-reconciliation/`
- **Next authorized stage:** **Stage 1 — Phase 1.2 Residual Hardening (R-11, R-12, R-15)**. Phase 1.3 independent review and Phase 2 are **not** authorized in this execution.

## 1. Actual repository state verification

The checkout matches the supplied Phase 1.2 final state; no post-Phase-1.2 source fix was discovered.

- Phase 1.2 final-source hash list: **162/162 entries matched**, 0 mismatches, 0 missing.
- Phase 1.2 evidence manifest: **19/19 entries matched**, 0 mismatches, 0 missing.
- Phase 1.2 baseline-source comparison: only the 16 expected Phase 1.2 changed files differ from baseline; 0 missing.
- Phase 1.2 report exists and reports `REPAIR PASSED WITH LIMITATIONS` in `docs/V0.4.0_PHASE1.2_REPAIR_REPORT.md`.
- Official five rules remain pending/non-active in source and tests; `RuleRegistry::approved` active rule count is 0; frozen official ruleset digest `26f4d9b12fc1cb0475eafc0988922d932261e1ca4ea87ba8bddf74837ed51973` is verified by the unit test `rule::tests::official_ruleset_digest_matches_frozen_constant` (present in the baseline `cargo test -p layertrace-detection` run).
- The current detection source files are unchanged from the Phase 1.2 hashes; there are no post-Phase-1.2 code changes to duplicate or reconcile.

### Stage 0 test verification (actual rerun, offline, existing target cache)

| Command | Exit | Duration | Suites | Passed | Failed | Ignored |
|---|---:|---:|---:|---:|---:|---:|
| `cargo test -p layertrace-detection` | 0 | 10.648s | 10 | 102 | 0 | 0 |
| `cargo test -p layertrace-similarity` | 0 | 20.525s | 11 | 82 | 0 | 0 |
| `cargo test --workspace` | 0 | 63.405s | 60 | 525 | 0 | 3 |

Raw log: `artifacts/v0.4.0-stage0-baseline-reconciliation/stage0-test-results.log`. Environment: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, Windows x86-64 GNU, `CARGO_NET_OFFLINE=true`, `CARGO_TARGET_DIR=D:\layertrace-residual-cargo-target`, no `cargo clean`.

## 2. Historical/frozen evidence verification

Independent verification from the actual files (not relying solely on prior report claims):

| Evidence/manifest | Entries | Matched | Mismatched | Missing |
|---|---:|---:|---:|---:|
| `artifacts/v0.4.0-phase1.2/manifest.sha256` | 19 | 19 | 0 | 0 |
| `artifacts/v0.4.0-phase1.2/final-source-hashes.txt` | 162 | 162 | 0 | 0 |
| `artifacts/v0.4.0-phase1/manifest.sha256` | 18 | 18 | 0 | 0 |
| `artifacts/v0.4.0-phase1/independent-review-r1/manifest.sha256` | 27 | 27 | 0 | 0 |
| `artifacts/v0.4.0-architecture/manifest.sha256` | 28 | 28 | 0 | 0 |
| `artifacts/v0.4.0-architecture/decision-closure-r1/manifest.sha256` | 15 | 15 | 0 | 0 |
| `artifacts/v0.4.0-architecture/decision-closure-r2/manifest.sha256` | 15 | 15 | 0 | 0 |

All baseline-tracked historical/frozen manifest files remain unchanged. No historical manifest, review bundle or frozen architecture artifact was modified during Stage 0. Machine-readable log: `historical-verification.json`.

## 3. Frozen architecture / decision-closure alignment

- `docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md` and `artifacts/v0.4.0-architecture/decision-closure-r2/` remain the frozen architecture source of truth.
- Current crate follows the frozen boundaries: pure `layertrace-detection` depends only on `layertrace-core`, `layertrace-binary-analysis`, `serde`, `thiserror` (`serde_json` dev-only); no analyzer/evidence/graph/report/similarity/CLI dependency; single-threaded deterministic evaluation; Strong Kleene logic, no `Ne` (Decision closure R-13 resolved older architecture prose mentioning `Ne`), no floats, no dynamic/external rule loading, no AI/ML/LLM/runtime/network behavior.
- Resource model semantics in `V040_LIMITS_AND_BENCHMARK_PLAN.md` explicitly distinguish accounted detection memory from OS working set/Job Object limits; `DetectionLimits` remain provisional/unbenchmarked. The Stage 1 work must strengthen residual DTO safety/fuzz/benchmark evidence without silently changing frozen architecture decisions or defaults.
- The frozen spec explicitly defers external/dynamic rule loading and says evaluator has no unbounded recursion; R-12 residual direct DTO deserialization is a hardening gap in the currently exposed serde DTOs, not authorization to add an external rule pipeline.

## 4. Remaining limitations confirmed by source inspection

1. **R-11 — Conservative memory accounting:** `MemoryAccount` and evaluator estimates are deterministic conservative internal accounting, not an OS hard memory limit. Current accounting covers condition results/findings, feature cache, canonical scratch, not-evaluated sample and retained outputs; validation/deserialization buffers and caller-owned input context/container overhead are not charged to evaluator accounts; memory rejection drops a started rule's partial condition results into bounded `not_evaluated` disclosure (`PARTIAL`/`MEMORY_BUDGET`). Stage 1 requires audit, explicit separation of estimated/accounted/enforced memory, overflow/boundary tests and documentation of conservatism/limits.
2. **R-12 — External DTO parsing and destruction safety:** `Condition` currently derives recursive `Serialize`/`Deserialize` and has no custom `Drop`; `RuleSpec`, `ConditionResult`, `Predicate`/`ExpectedValue` and other nested DTOs rely on derived deserialization. Serde recursion occurs before validation; `Condition` depth/node limits are enforced only after construction, and recursive destruction/drop of arbitrarily deep parsed structures can overflow the stack. `FeatureContext`/`FeatureProvenance` custom deserializers validate after parsing their repr; collection/cardinality and nesting bounds during parsing are incomplete. Stage 1 must bound nesting/collections/payloads during parsing, ensure safe non-recursive destruction, reject over-limit input deterministically, and add adversarial depth/width/payload tests.
3. **R-15 — Fuzzing and benchmarking:** Phase 1.2 provided only a plan plus deterministic regression tests; no fuzz campaign or benchmark was executed. Local discovery found `cargo-fuzz 0.13.2`, nightly GNU toolchain, existing `fuzz/` infrastructure and the historical V0.2.6 hardened libFuzzer archive at `artifacts/v0.2.6-instrumentation-hardening/candidate-patches/libfuzzer/libfuzzer-hardened.a`. Stage 1 must inspect/avoid duplicate targets, add focused detection-core fuzzing if necessary, attempt a bounded reproducible campaign with actual logs/commands/seed/hash/target details, and establish reproducible deterministic benchmark measurements; if any infrastructure step is unavailable, report the exact blocker rather than fabricating results.

## 5. Next authorized stage and why later stages must not start

- **Authorized next:** Stage 1 — Phase 1.2 Residual Hardening (R-11, R-12, R-15). Its entry conditions are satisfied: baseline understood, working tree/historical evidence intact, no architecture conflict requiring a stop, and residuals verified as open.
- **Not authorized:** Phase 1.3 independent adversarial review requires a fresh independent context after Stage 1; this same agent cannot certify its own implementation as independent. **Phase 2** feature extraction/integration does not start until Stage 1 exits and a fresh Phase 1.3 review passes. No Phase 2, rule activation, analyzer/evidence/report/graph/CLI integration, or new dependency work is permitted in Stage 1.
- No stop condition from the roadmap was triggered at baseline. No source changes were made during Stage 0.
