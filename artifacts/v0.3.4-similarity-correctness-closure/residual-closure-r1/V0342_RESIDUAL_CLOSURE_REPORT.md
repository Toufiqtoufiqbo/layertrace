# LayerTrace V0.3.4.2 — Residual Findings Closure & Final Stabilization Report

Date: 2026-12-25
Scope: V0.3.4.1 residual findings R-01..R-05 closure only; no V0.3.5/V0.4.0 work.
Repository: `D:\layertrace`

## 1. Final Verdict

**`RESIDUALS CLOSED WITH LIMITATIONS`**

All five residual findings R-01..R-05 are closed with executable tests, corrected documentation, portable reproduction scripts, and independent evidence. No HIGH or CRITICAL findings were introduced, and no MEDIUM finding remains open within the task scope. Low-impact, bounded limitations remain documented in Section 12 and do not prevent freezing V0.3.4.1 within the tested Windows x86-64 GNU scope.

## 2. Git and Integrity Status

Baseline captured before any V0.3.4.2 write (`baseline-git-state.txt`, `baseline-source-hashes.txt`):

| Item | Baseline | Final |
|---|---:|---:|
| Branch | `feature/v0.2-evidence-graph` | `feature/v0.2-evidence-graph` |
| HEAD | `fc97d1e32ee88b0691fb2b3da16050f8213c58a2` | `fc97d1e32ee88b0691fb2b3da16050f8213c58a2` |
| main | `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2` | `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2` |
| Staged | 0 | 0 |
| Tracked modified files | 17 (pre-existing) | 17 (same pre-existing list) |
| Status entries | 50 | 52 (50 baseline + 2 new docs) |

Historical integrity verified independently by `verify-integrity-portable-v2.ps1` (see `integrity-report.json` and `r03-portable-script-tests.log`):

- V0.3.3 deliverables: **3,462 checked / 0 mismatch / 0 missing / 0 unreadable**, with 4 manifest entries excluded (expected V0.3.4/V0.3.4.1 source changes) and 1 expected changed path absent from the V0.3.3 manifest (`crates/similarity/tests/v032_regressions.rs`).
- Revision 2 preserved manifest: **85 / 0 mismatch**.
- Independent Review r1 preserved manifest: **34 / 0 mismatch**.
- V0.3.4.1 repair manifest: **66 / 0 mismatch**.
- External corpus: **83 files / 218,378,108 bytes / 0 mismatch / 0 missing**.
- Historical manifests, reports, review folders, scripts, seeds, and external samples were not modified.
- Final residual evidence manifest `manifest.sha256` covers **39 files** recursively (all files in `residual-closure-r1` except the manifest itself); independent `verify-manifest-portable-v2.ps1` verification is recorded at `artifacts\v0342-final-manifest-verify\manifest-verification.json` with `checked=39, mismatches=0, missing=0, unreadable=0, malformed=0, overall=PASS`.

Git operations performed: none prohibited — no commit, push, merge, rebase, reset, clean, checkout, stash, branch change, dependency/tool installation, network download, or historical-file deletion.

## 3. R-01 Implementation and Engine-Level Test

Implementation:

- Added private internal plumbing only: `search_corpus_page_with_work_budget` (`corpus.rs:3028-3042`) → `execute_search_page(..., candidate_work_budget)` → `build_candidate_basis(..., candidate_work_budget)` → `select_candidate_pairs_v4_core(..., candidate_work_budget)`.
- Public `search_corpus_page` (`corpus.rs:3015-3026`) still passes `DEFAULT_CANDIDATE_WORK_BUDGET = 100_000_000`; no public setting or CLI option was added. Legacy `search_corpus` also uses the default constant.
- Work-units semantics unchanged: `work_units` is charged work actually performed and never exceeds the budget; reservations are not charged unless the row runs.

Engine-level tests (`corpus::v0342_tests`, `r01-engine-budget-regression.log`, all passed):

- **Test A / tiny budget (16):** `search_status = PARTIAL`; `search_truncation_reasons = ["CANDIDATE_WORK_BUDGET"]`; `pairs_skipped_by_candidate_filter = None`; `candidate_filter_reduction = None`; `candidate_enumeration_truncated = false`; `complete_search = false`; `exhaustive_search = Some(false)`; `work_units = 6 <= 16`; `validate_corpus_result` passed; no complete result claimed.
- **Test B / near-full budget (710):** actual charged work `693 > 0` then exhaustion; result reaches engine envelope as PARTIAL with `CANDIDATE_WORK_BUDGET`, `skipped_pairs = None`, no false candidate-cap truncation, `exhaustive_search = Some(false)`, `pairs_truncated = true`, and `validate_corpus_result` passed.
- **Test C / default compatibility:** public default result has budget `100_000_000`, version `layertrace.candidate-filter.v4`, basis `INDEXED_V4_EVIDENCE_BLOCKS`, not work-exhausted, no candidate-cap truncation, `exhaustive_search = Some(false)`, `complete_search = true`; internal call with the default budget produces byte-identical JSON (serde value equality).
- **Test D / independent stop reasons:** candidate-cap truncation (495 pairs, cap true, work/deadline false); work-budget exhaustion (PARTIAL path above); memory budget 1 → `MEMORY_BUDGET_EXCEEDED` error; 1 ms deadline on a 2 MB slow PE → `TIMEOUT` error; no conflation.

Machine-readable summary: `r01-partial-result-validation.json` (small: budget 16/work 6/PARTIAL/reason CANDIDATE_WORK_BUDGET/skipped null/truncated false; near: budget 710/work 693/PARTIAL/same flags).

## 4. R-02 Integrity Correction

Added `r02-integrity-wording-correction.md` without modifying any historical report or manifest:

- Previous `5-file exclusion` wording is corrected: the V0.3.4/V0.3.4.1 expected-change list has 5 paths, but only **4** exist in the 3,466-entry V0.3.3 manifest and are actually excluded.
- The 3,462 checked / 0 mismatch / 0 missing / 0 unreadable totals are confirmed correct.
- The four actual exclusions: `similarity_cli.rs`, `corpus.rs`, `lib.rs`, `fuzz_targets/similarity.rs`.
- The expected path absent from the V0.3.3 manifest: `crates/similarity/tests/v032_regressions.rs`.
- Independently re-derived by the portable verifier (`v033 checked=3462 mismatches=0 missing=0 unreadable=0 excluded_in_manifest=4 absent_expected=1`); full exclusion/absence detail is in the generated `integrity-verification.json`.

## 5. R-03 Portable Reproduction Scripts

New scripts in `artifacts/v0.3.4-similarity-correctness-closure/residual-closure-r1/scripts/`:

- `verify-integrity-portable-v2.ps1`
- `recompute-f07-portable-v2.ps1`
- `verify-manifest-portable-v2.ps1`

Properties:

- Repository root resolved dynamically from `$PSScriptRoot` using `.git` + `crates/similarity/src/corpus.rs` + `artifacts/`; no drive letter or machine path hardcoded; stops clearly if unresolved.
- Explicit `-OutputDir` required; must resolve inside `<repo>/artifacts/`; the first component under `artifacts/` must not already exist, so all historical evidence directories and prior reproduction outputs are rejected before any write.
- No overwrite, no force, no delete/clean, no `SilentlyContinue`; inputs read-only; files written only into a new output directory; generated `manifest.sha256` is re-read and hash-verified before `overall=PASS`.
- `-DryRun` (and `-WhatIf` alias) prints read/write paths without creating anything.
- Works from inside the repository, from outside the repository with explicit absolute output path, and through a relocated path containing spaces; `-ExternalCorpusRoot` supported if external samples move; manifest verifier supports `-BaseRoot` for directory-local output manifests vs repo-root-relative historical manifests.
- Guide: `docs/V0.3.4.2_REPRODUCTION_GUIDE.md` documents root requirements, commands, output safety, dry run, read/write files, refusal cases, and expected values.

Self-test run (`run-r03-portable-script-tests.ps1` → `r03-portable-script-tests.log`, `r03-script-safety-validation.json`): **15/15 cases passed** — dry run, `-WhatIf`, actual integrity run inside repo, F-07 actual recomputation outside via `C:\...\layertrace space` junction, manifest verification/generation outside via space path, existing output rejection with unchanged hashes, historical residual/repair directory rejection, existing manifest output rejection with unchanged hashes, outside-artifacts rejection, traversal rejection, blank output rejection, missing manifest input rejection, missing external corpus rejection, unresolved root rejection, and before/after historical manifest SHA-256 equality. No output was created for any rejected or dry-run case.

Historical scripts and manifests were not modified.

## 6. R-04 Work Units Documentation

- Corrected `DEFAULT_CANDIDATE_WORK_BUDGET` comment (`corpus.rs:72-98`) to define `work_units` as charged work actually performed (not CPU cycles/ms/bytes or reservation), listing all nine charged phases, reservation-vs-charged semantics, checked budget cap, work-budget vs candidate-cap separation, and memory-budget separation; references `docs/V0.3.4.2_WORK_UNITS.md`.
- New `docs/V0.3.4.2_WORK_UNITS.md` documents the definition, all phases with code mapping, reservation behavior, independent stop reasons, the reviewed 512 × 5,000 `99,095,839` decomposition, and related facts.
- `r04-work-units-comment-validation.md` maps every comment phase to exact implementation lines; no algorithm, charging expression, weight, fingerprint, normalization, comparison ID, filter identity, candidate-cap or COMPLETE semantics changed.

## 7. R-05 Checked Arithmetic and Deadline

### 7.1 format_total checked accumulation

- Replaced unchecked `.sum()` with `checked_format_total_entries` (`corpus.rs:1793-1819`): entry `length.checked_add(48)`, total `checked_add`, explicit `SimilarityError::LimitExceeded { what: "candidate_filter_format_estimate", .. }`; no saturating arithmetic hides overflow.
- `estimate_candidate_filter_work` returns `Result` and caller propagates error before memory charge/selection (`corpus.rs:1765-1791`, `1882`).
- Production formats are bounded parser labels and `max_files <= 4096`; even conservative max format string bound gives `4096 × (1024 + 48) = 4,390,912 << u64::MAX`, so production overflow is unreachable; helper/overflow test is defense-in-depth.
- Test `r05_checked_format_total_rejects_overflow` covers exact sums, entry overflow (`u64::MAX`), sum overflow after valid entries, and empty input; passed.

### 7.2 Touched-pair deadline behavior

- Touched evaluation loop is bounded by unique touched entries per row ≤ `HARD_MAX_FILES - 1 = 4,095` cheap iterations; deadline check occurs at row top, immediately after row reservation, every 4,096 row-increment operations, and before touched evaluation if accumulated units exceed the interval; row boundary and post-build check bound the remaining gap.
- Kept design without per-iteration check (documented in `r05-deadline-review.md`); new test `r05_touched_evaluation_deadline_stop_is_explicit_and_bounded` expires at the check before row 3 touched evaluation and verifies `deadline_exceeded=true`, no work/cap stop, only completed rows 0..=2 pairs (9) retained, row 3 pair absent; passed.
- Production maps deadline expiry to `Timeout` (exit code 6) before returning any result; no misleading complete result.

### 7.3 BTreeSet→Vec conversion deadline behavior

- Conversion bounded by hard candidate cap 500,000 pairs; transient Vec ≤ 8,000,000 B, covered by existing 96 B/pair candidate-work memory charge held during selection; adds zero work units (`work_units` unchanged).
- Measured at exactly 500,000 pairs: **14.6973 ms release**, **64.0092 ms debug** (`r05-release-conversion-measure.log`, `r01-engine-budget-regression.log`); strictly sorted unique output verified.
- Conversion has no inner check, but immediate post-build `check_deadline` (`corpus.rs:2593`) and `deadline_exceeded` propagation (`corpus.rs:1907-1912`) ensure a deadline hit during conversion returns `Timeout`, never a complete result. Bounded worst case is ~0.025% of the default 60,000 ms timeout; current design retained per measured bounded cost, documented in `r05-deadline-review.md`.

## 8. Similarity Regression Results

Command: `cargo test -p layertrace-similarity` (fresh D target `D:\layertrace-residual-cargo-target`) — **exit 0** (`similarity-tests.log`):

- 11 test-result groups (10 test binaries + doc-tests): **82 passed / 0 failed / 0 ignored**.
- Includes lib unit tests **19 passed** (including all 5 new `v0342_tests`), `v0341_filter_v4` **8 passed**, `v034_filter_v3` **5 passed**, `v032_regressions` **10 passed**, `corpus_tests` 5, `graph_tests` 6, `matrix_tests` 14, `v031_regressions` 2, `v033_cursor_determinism` 5, `v033_snapshot` 8, doc-tests 0.
- No similarity scoring, fingerprint, normalization, candidate filter or historical regression failure.

## 9. CLI and Historical Compatibility

`cli-compatibility.log` (fresh D target):

- `cargo test -p layertrace-cli --test similarity_cli_v032`: **3 passed / 0 failed**, exit 0 (6.47 s).
- `cargo test -p layertrace-cli --test similarity_cli_v033`: **4 passed / 0 failed**, exit 0 (0.57 s).
- Historical v2/v3 report, snapshot and cursor compatibility tests remain green; no CLI behavior or filter identity was changed by V0.3.4.2.

## 10. Workspace Results

Command: `cargo test --workspace` (fresh D target, no Cargo clean) — **exit 0** (`workspace-tests.log`):

- 50 test-result groups: **423 passed / 0 failed / 3 ignored**.
- Pre-existing ignored tests: 3 (unchanged); 423 = pre-closure 418 + 5 new `v0342_tests` (0 failures).
- No compile errors or test failures; all similarity/CLI/historical and other workspace crates pass.

## 11. Fuzz Results

Applicable because production candidate-generation plumbing/arithmetic in `crates/similarity/src/corpus.rs` changed; fuzz target itself was unchanged. Rebuilt the `similarity` fuzz target from the current working tree with `cargo +nightly-x86_64-pc-windows-gnu fuzz build similarity -s none`, `CUSTOM_LIBFUZZER_PATH` = verified V0.2.6 hardened archive (`b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b`), `CUSTOM_LIBFUZZER_STD_CXX=stdc++`, `RUSTFLAGS=-C link-arg=-Wl,--no-gc-sections`, `CARGO_NET_OFFLINE=true` (`fuzz-build.log`; failed default ASan attempt preserved as `fuzz-build.attempt1-asan-unsupported.log` because ASan is unsupported on this GNU target).

- Rebuilt binary: `fuzz/similarity-v0342.exe`, 36,151,823 bytes, SHA-256 `177028539d7559ae5575a8f5e02a5b4a9327e1dc4d9a9f280ca5b08a81ec9ca6`; contains `layertrace.candidate-filter.v4` (offset 5,414,273) and does not contain `layertrace.candidate-filter.v3`.
- Smoke: `-runs=500 -rss_limit_mb=2048 -timeout=25 -seed=1` — exit 0, **4.19 s**, 500 runs, 24 seeds, 0 artifacts, directed seed `candidate-v041-6files-cap14.bin` present.
- Campaign: `-max_total_time=120 -rss_limit_mb=2048 -timeout=25 -seed=1 -print_final_stats=1` over preserved V0.3.1 corpus (1,874 files) + 24 tracked seeds (1,886 initial; 2,434 after) — exit 0, **121.44 s**, **15,294 executions** (126 exec/s), 578 new units, 77,274 PCs, cov 7,784 / ft 15,944, peak RSS 47 MB (external peak working set 47.008 MB), **0 crashes / 0 timeouts / 0 OOM / 0 artifact files**, directed seed present.
- Results JSON: `fuzz-results.json`; logs: `fuzz/smoke-500-runs*`, `fuzz/similarity-120s*`, `fuzz/build.log`. Execution count differs from the prior review campaign (19,192) due corpus evolution/scheduling; both have 0 failures. Platform scope remains Windows x86-64 GNU/libFuzzer with `-s none`; no Linux/ASan/MSVC claim. Fuzz target does not inject wall-clock deadlines; deadline paths are covered by deterministic unit/engine tests.

## 12. Remaining Limitations

- **Deadline granularity (INFO):** touched evaluation has no per-iteration deadline check (bounded ≤4,095 cheap iterations, then boundary check); BTreeSet→Vec conversion has no inner check (measured ≤14.7 ms release at 500,000-pair hard cap, followed immediately by post-build check → Timeout). Both are documented, bounded, and do not block freezing.
- **Format overflow reachability (INFO):** checked overflow error for `format_total` is unreachable through bounded parser labels/hard limits; defensive test only.
- **Platform/measurement scope (INFO):** Windows x86-64 GNU only; external Working Set/Private Bytes, Linux/ASan/MSVC, and symlink CLI probes remain NOT TESTED; no hard process memory limit claimed.
- **Fuzz scope:** fuzz target does not inject wall-clock deadlines (deadline paths covered by deterministic unit and engine tests); fuzz campaign is short and not proof of absence of all defects.
- **Known similarity constraint unchanged:** synthetic ELF recall limitations remain as previously documented and are outside R-01..R-05 scope; INDEXED remains approximate/heuristic and not a guaranteed-recall claim.
- **R-03 output scope:** portable scripts intentionally allow only new top-level output directories under `artifacts/`; new runs require a fresh output directory name by design.

## 13. Exact Evidence Paths

`D:\layertrace\artifacts\v0.3.4-similarity-correctness-closure\residual-closure-r1\`

- `V0342_RESIDUAL_CLOSURE_REPORT.md`
- `baseline-git-state.txt`, `final-git-state.txt`
- `baseline-source-hashes.txt`, `final-source-hashes.txt`
- `r01-engine-budget-regression.log`, `r01-partial-result-validation.json`
- `r02-integrity-wording-correction.md`
- `r03-portable-script-tests.log`, `r03-script-safety-validation.json`
- `r04-work-units-comment-validation.md`
- `r05-arithmetic-review.md`, `r05-deadline-review.md`, `r05-release-conversion-measure.log`
- `similarity-tests.log`, `cli-compatibility.log`, `workspace-tests.log`
- `fuzz-results.json`, `fuzz/`
- `findings-after-closure.json`, `claims-audit.csv`, `integrity-report.json`, `manifest.sha256`
- `verify-r03` self-test outputs in new top-level artifacts directories (`v0342-r03-selftest-*`, `v0342-r03-autotest-*`) and final manifest verification output directory `artifacts\v0342-final-manifest-verify\manifest-verification.json`.
- Scripts: `scripts/verify-integrity-portable-v2.ps1`, `scripts/recompute-f07-portable-v2.ps1`, `scripts/verify-manifest-portable-v2.ps1`, `run-r03-portable-script-tests.ps1`, `run-fuzz-residual.ps1`
- Documentation: `D:\layertrace\docs\V0.3.4.2_WORK_UNITS.md`, `D:\layertrace\docs\V0.3.4.2_REPRODUCTION_GUIDE.md`

## 14. Confirmation of Historical Artifact Preservation

- No production source other than `crates/similarity/src/corpus.rs` was modified; changes are limited to R-01 private work-budget plumbing/tests, R-04 comment, and R-05 checked format total/tests.
- No test source, fuzz target, seed, external corpus, historical report, historical manifest, or prior review folder was modified.
- No historical evidence was overwritten; all new writes are in the new `residual-closure-r1` evidence directory, new documentation files, and new top-level self-test output directories created only by explicit new run names.
- V0.3.3 deliverables 3,462/0/0/0; Revision 2 85/0; Review r1 34/0; V0.3.4.1 repair 66/0; external corpus 83/218,378,108/0; verified before and after.
- No commit, push, merge, rebase, reset, clean, checkout, stash, branch change, tool/dependency install, network download, or historical-file deletion was performed.
- Baseline vs final source hashes: only `crates/similarity/src/corpus.rs` changed among the 11 tracked baseline-sensitive files; the other 10 source/doc/seed hashes are identical. Git status entries increased only by the two new docs (`docs/V0.3.4.2_WORK_UNITS.md`, `docs/V0.3.4.2_REPRODUCTION_GUIDE.md`) plus the already-untracked `artifacts/` tree; staged remains 0 and the pre-existing tracked-modified list is unchanged.
- V0.3.5/V0.4.0 was not started.

## Final Answer

**Yes — V0.3.4.1 is clear of remaining actionable residual findings within the tested scope and can be frozen as a stable basis before V0.4.0 design, with the documented low-impact limitations in Section 12.**
