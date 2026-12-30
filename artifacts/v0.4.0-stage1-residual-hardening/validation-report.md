# LayerTrace V0.4.0 Stage 1 — Validation Report (R-11, R-12, R-15)

Stage 1 verdict: **`RESIDUALS CLOSED WITH LIMITATIONS`**

## 1. R-12 — External DTO parsing and destruction safety

### Implemented bounds (enforced during parsing, before validation/trust)

| DTO / construct | Parse-time bound / behavior |
|---|---|
| `Condition` | depth ≤ `MAX_DTO_CONDITION_DEPTH` (16, hard evaluation-depth ceiling), nodes ≤ `MAX_DTO_CONDITION_NODES` (256, hard condition count), children list pre-checked/stopped by node count; field order `kind` then `value`; unknown/duplicate/missing fields rejected; iterative `Drop` (100,000-node drop test) removes recursive destruction. |
| `ExpectedValue` / `Predicate` operands | `NONE` carries no value; `Scalar`/`Range` bounded `FeatureValue`; `Values` ≤256 items with cumulative payload ≤65,536; `Strings` ≤256 items, each ≤4,096 bytes, cumulative payload ≤65,536; condition-wide accumulated operand payload ≤65,536 bytes. |
| `FeatureValue` | canonical tags `BOOL`, `U_INT`, `INT`, `ENUM`, `STRING`, `STRING_SET`; strings/enums ≤4,096 bytes; set ≤256 items and cumulative payload ≤65,536 bytes; `U_INT` mismatch discovered by fuzzing and fixed. |
| `FeatureKey` / `RuleId` | FeatureKey ≤4,096 bytes; RuleId ≤64 bytes (validation still checks exact syntax/category). |
| `FeatureProvenance` | all text fields bounded ≤4,096 bytes during parse; existing SHA/component/parser/model/layer/transformation/parser_version invariants validated after parse (rejects non-null parser version, unsupported model, etc.). |
| `FeatureObservation` | bounded key/value/provenance; basic key/value/provenance/payload validation during deserialization. |
| `FeatureContext` | artifact SHA/model strings bounded; feature map ≤`MAX_FEATURE_CONTEXT_OBSERVATIONS` (1,024), duplicate keys rejected, key/observation key equality checked during map parse, total observation payload ≤65,536; `insert_observation` also enforces the 1,024-observation cap. |
| `FeatureSpec` | bounded key/formats/allowed-enum collection (≤256) and strings (≤4,096). |
| `RuleSpec` / provenance / compatibility | bounded rule ID, name/description/provenance/compatibility strings ≤4,096; supported formats/required features ≤256; condition custom-bounded; all five official rule specs round-trip. |
| `ConditionResult` | path ≤256 bytes; bounded expected/availability/provenance; standalone round-trip verified. |
| `RuleEvaluationResult` | ≤256 condition results; bounded strings/rule ID/errors; semantic identity/count/provenance validation retained. |
| `DetectionFinding` | ≤256 condition results; ≤32 availability reasons (closed enum has 9); bounded strings/rule ID/path; canonical finding-ID verification retained. |
| `EvaluationOutcome` | ≤256 results/findings; ≤4,096 not_evaluated records; bounded strings/identities; existing status/stop/count/resource/provenance invariants retained. |
| `RuleValidationIssue` / `RuleValidationReport` / `MemoryBudgetExceeded` | issue report ≤256 issues, bounded strings; bounded error text. |

### Generic serde raw-input limitation (explicit)

`serde::Deserialize` is transport-agnostic and has no visibility into raw serialized byte length before the deserializer is invoked; structural limits stop parsing as soon as over-limit depth/nodes/collections/strings/payload are reached, but the caller/transport must cap raw input bytes (the new fuzz harness caps raw input at 256 KiB). No alternative unvalidated detection deserialization path was added. External/dynamic rule loading remains out of scope. Canonical `kind`-before-`value` JSON map order matches serde's emitted wire format; reversed/unknown/duplicate map fields are rejected deterministically.

### Adversarial tests (`tests/stage1_residual_hardening.rs`, 6 tests)

- `condition_deserialization_enforces_depth_nodes_and_bounded_cleanup`: max depth 16 accepted/depth preserved/destroyed; depth 17 rejected; 20,000-deep JSON rejected safely 20 repeated times (cleanup after partial parse failure); max-node (256) accepted; 257 nodes rejected; 5,000-wide rejected; malformed/unknown/missing/bad-tag/reversed field inputs rejected.
- `condition_drop_is_iterative_for_deep_programmatic_trees`: 100,000 nested `Not` tree validates depth iteratively and drops without stack overflow.
- `feature_value_expected_operand_key_and_provenance_bounds_during_parse`: all FeatureValue variants round-trip with canonical wire tags (including `U_INT`); FeatureAvailability variants round-trip; FeatureKey/string/set/ExpectedValue collection+payload boundaries (max accepted, max+1 rejected); over-limit operand inside Condition rejected; provenance string bound.
- `rule_spec_and_feature_context_parsing_are_bounded_and_valid_roundtrips_hold`: five official rules round-trip; RuleSpec overlong name/ID/collection/depth rejected; FeatureContext roundtrip, oversized context value/provenance rejected, max 1,024 observations accepted, 1,025 insertion and JSON parse rejected, duplicate map key rejected.
- `finding_result_and_outcome_deserialization_bounds_are_enforced_during_parse`: valid finding/result/outcome round-trips; overlong rule name/result reason, path 300 bytes, >256 condition results, >256 findings/results, >4096 not_evaluated records, malformed expected value all rejected.
- All existing Phase 1/1.2 tests (102) continue to pass: no prior test removed/weakened.

## 2. R-11 — Resource accounting audit

### Three separate concepts (explicit)

1. **Estimated memory consumption:** deterministic conservative per-object formulas in `evaluate.rs` (saturating arithmetic). Estimates approximate owned/retained data payloads and fixed overheads; they are not exact allocator sizes or OS working-set measurements.
2. **Accounted memory budget:** `MemoryAccount`/`DetectionLimits::memory_budget_bytes`; rejects a charge unchanged when `used + requested` overflows or exceeds the accounted limit; peak accounted bytes tracked. This is enforced only for accounted charges in evaluator-owned structures/scratch.
3. **Actual enforced process memory limit:** **not implemented inside `layertrace-detection`.** OS/process hard limits remain with the external supervisor/Job Object or host OS. No claim of hard memory enforcement is made.

### Accounting coverage audit

| Item | Treatment |
|---|---|
| Feature observation cache | Charged on first materialization per key: 64 + key bytes + value estimate (per-item set overhead included) + provenance estimate; retained across rules. |
| Strings / sets / collections | Feature/operand/availability estimates include text bytes and 16-byte per item/entry overheads; context/value total payload bounded ≤65,536. |
| Condition result | Estimated (path/feature/operator/expected/availability/provenance + 160 fixed) and charged **before** constructing/pushing the result. |
| Rule evaluation result | Fixed 160 + identity/version/SHA/reason/error estimate charged **before** `RuleEvaluationResult::new` at all construction paths. |
| Finding | Estimated fixed 256 + id/name/versions/reason/condition results/availability reasons upper bound charged **before** `DetectionFinding::from_evaluation`; retained. |
| Canonical serialization/scratch | Scratch estimate (512 + id + fields + condition results + reasons) charged before canonical finding construction; finding charge overlaps scratch; scratch released after construction; peak includes both. |
| Validation diagnostics | Bounded deterministically by `max_diagnostics`/`max_diagnostic_bytes` (separate validation bounds), **not** charged to evaluator `MemoryAccount`; documented unaccounted in evaluator budget. |
| Condition tree / registry / caller context input | Caller-owned/input structures bounded by structural limits; not owned/allocated by evaluator and not charged to evaluator budget. |
| DTO parsing buffers | Bounded during parsing by new DTO limits; parser/transport transient allocation not charged to evaluator `MemoryAccount`; documented. |
| Not-evaluated disclosure sample | Records charge memory when budget allows; if not, exact total/truncation discloses omission, no silent omission. |
| Intermediate/temporary structures | Finding/condition partial results released on memory rejection; canonical scratch explicitly released; saturated estimate leads to maximum charge which is safely rejected unchanged. |
| Outcome/result/finding vector output containers | Not individually exact-allocator-accounted; bounded by rule/result limits and fixed overhead estimates; documented as conservative-estimate limitation (R-11 partially fixed, not OS-level). |

### Boundary/determinism tests

`memory_accounting_boundaries_overflow_and_partial_stop_are_deterministic` verifies: repeated deterministic peak; budget = peak-1 -> `PARTIAL`/`MEMORY_BUDGET`, zero findings, rule listed `MEMORY_BUDGET`, peak ≤ budget; exact peak -> `COMPLETED` Match with same peak; peak+1 -> identical findings/results/work; zero budget -> explicit `PARTIAL`/`MEMORY_BUDGET`/peak 0/truncated disclosure; two-rule registry with first-rule peak budget retains first Match finding and explicitly lists second rule as `MEMORY_BUDGET` not evaluated, outcome `PARTIAL`, peak ≤ budget; `MemoryAccount` u64::MAX charge then +1 rejected unchanged and release bounded; 100-byte budget 40+61 rejected unchanged. Existing resource tests (17) cover work budgets 0..20, exact work charges, deadline boundaries, zero/500 memory, clamping, max findings. Large-payload scaling is covered by Phase 1.2 regression plus the new estimator.

## 3. R-15 — Fuzzing campaign and benchmark baseline

### Infrastructure actually used

- `cargo-fuzz 0.13.2`; `cargo +nightly-x86_64-pc-windows-gnu` (`rustc 1.102.0-nightly (a27f10be2 2026-12-13)`, `cargo 1.102.0-nightly (7eba9fe95 2026-12-11)`); Windows x86-64 GNU; offline; `-s none`.
- Existing V0.2.6 hardened local libFuzzer archive `artifacts/v0.2.6-instrumentation-hardening/candidate-patches/libfuzzer/libfuzzer-hardened.a`, SHA-256 `b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b` (matches V0.2.6 doc).
- Environment: `CUSTOM_LIBFUZZER_PATH=<archive>`, `CUSTOM_LIBFUZZER_STD_CXX=stdc++`, `RUSTFLAGS=-C link-arg=-Wl,--no-gc-sections`, `CARGO_NET_OFFLINE=true`.
- Targets added: `fuzz_targets/detection_parse.rs`, `fuzz_targets/detection_eval.rs`; reviewed synthetic seeds under `fuzz/seeds/detection_parse/` and `fuzz/seeds/detection_eval/` (generated via deterministic benchmark example `--emit-seeds`; no real samples/keys/paths); existing fuzz targets/corpora untouched; new corpus dirs `fuzz/corpus/detection_parse`, `fuzz/corpus/detection_eval` retained (no deletion).
- Builds: `detection_parse` build exit 0 in 131.842s; `detection_eval` build exit 0 in 15.448s; post-fix rebuild both exit 0 (logs `fuzz/build.log`, `fuzz/build-eval.log`, `fuzz/rebuild-after-fuzz-fix.log`). Exact target binary SHA-256 and seed/corpus hashes in `fuzz/fuzz-evidence.json`.

### Campaigns run (exact commands/results)

```powershell
cd D:\layertrace\fuzz
cargo +nightly-x86_64-pc-windows-gnu fuzz run detection_parse -s none -- -max_total_time=30 -rss_limit_mb=2048 -timeout=10 -seed=1 -print_final_stats=1
cargo +nightly-x86_64-pc-windows-gnu fuzz run detection_eval -s none -- -max_total_time=30 -rss_limit_mb=2048 -timeout=10 -seed=1 -print_final_stats=1
```

| Target/run | Exit | Internal | Wall | Executions | Exec/s | New units | Peak RSS | Artifacts/crashes |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `detection_parse` initial pre-fix (`detection_parse-30s-initial.log`) | 0 | 33s | 34.657s | 213,568 | 6,471 | 5,506 | 51 MB | 0 |
| `detection_parse` final post-fix (`detection_parse-30s.log`) | 0 | 31s | 32.499s | 234,832 | 7,575 | 3,188 | 37 MB | 0 |
| `detection_eval` pre-fix (`detection_eval-30s-failed.log`) | 1 | crashed at #3 | 3.350s | 3+ | — | — | — | panic found (S1-F01); failed log preserved; no artifact file |
| `detection_eval` final post-fix (`detection_eval-30s.log`) | 0 | 31s | 32.604s | 95,255 | 3,072 | 1,587 | 32 MB | 0 |

**Fuzz-discovered defect S1-F01 (fixed):** pre-fix `detection_eval` serialized a `FeatureValue::UInt` using derived `SCREAMING_SNAKE_CASE` tag `U_INT`, but the new custom parser expected `UINT`; round-trip deserialization failed (`unknown variant U_INT`). Fixed parser to accept canonical `U_INT`; added all-variant round-trip regression test and `feature-value-uint.json` fuzz seed; rebuilt and reran both campaigns successfully with zero artifacts. Failed pre-fix log preserved as evidence.

### Benchmark baseline (deterministic synthetic fixture, release profile)

- Command: `cargo build --release -p layertrace-detection --example bench_detection` (exit 0, 37.184s; workspace release profile `lto = "thin"`, `codegen-units = 1`); binary SHA-256 and 3 independent direct runs recorded in `benchmark-build.log`, `benchmark-run{1,2,3}.log`, `benchmark-results.log` (and `benchmark-summary.json`).
- Environment: Windows x86-64 GNU, `rustc 1.100.1`, `cargo 1.100.1`; synthetic fixtures: 5-node rule, 64-node (63-leaf) rule, 4-observation context, outcome JSON 4,725 bytes (5-node) / 38,676 bytes (64-node), finding64 has 63 condition results; 12 metrics; multiple repetitions per metric, warmup 5, three separate process runs. CPU/RAM environment details are in `benchmark-results.log`. These are single-host synthetic baseline observations, not calibrated production defaults; timings are noisy (e.g., lookup/cache variance across runs) and no optimization was performed.

| Metric | Reps | Median ns/op | Range ns/op (3 runs) |
|---|---:|---:|---:|
| `rule_validation_5_node` | 10,000 | 4,535.310 | 4,398.620–4,537.410 |
| `rule_validation_64_node` | 10,000 | 101,268.520 | 95,571.880–117,985.630 |
| `feature_lookup_hit` | 200,000 | 27.727 | 26.489–31.706 |
| `feature_lookup_miss` | 200,000 | 19.155 | 17.796–19.526 |
| `evaluate_5_node` | 20,000 | 25,886.945 | 25,194.900–26,574.640 |
| `evaluate_64_node` | 5,000 | 274,105.180 | 266,265.660–282,287.580 |
| `finding_id_5_node` | 50,000 | 16,673.276 | 16,355.076–17,792.474 |
| `finding_id_64_node` | 20,000 | 126,026.130 | 125,133.220–130,369.230 |
| `serialize_finding_64_node` | 5,000 | 26,400.800 | 25,843.540–27,554.800 |
| `serialize_outcome_64_node` | 2,000 | 56,916.200 | 51,443.400–57,127.550 |
| `deserialize_outcome_64_node` | 1,000 | 489,219.700 | 481,210.900–496,382.300 |
| `deserialize_finding_64_node` | 2,000 | 288,999.200 | 282,570.550–298,148.950 |

No fuzz/benchmark result is fabricated; all claims map to actual logs/JSON in this evidence bundle. Campaigns are bounded Windows GNU `-s none` runs with the local hardened archive; no Linux/sanitizer/MSVC or long-duration coverage claim is made.
