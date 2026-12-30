# R-04 — Work Units Source Comment Validation

Scope: documentation/comment alignment only for `crates/similarity/src/corpus.rs`. No selector algorithm, weight, fingerprint, filter identity, candidate-cap or COMPLETE semantics were changed.

## 1. Corrected source comment

`DEFAULT_CANDIDATE_WORK_BUDGET` comment, `crates/similarity/src/corpus.rs:72-98`, now states that:

- work units are a deterministic counter of **charged work already performed**;
- work units are not CPU cycles, milliseconds or bytes, and are not merely a pre-reservation total;
- the v4 selector charges all nine phases:
  1. initial indexed-file count;
  2. document-frequency scan tokens;
  3. kept-token scan tokens;
  4. rare-token index insertions;
  5. rare-token, profile-bucket and incomplete-surface pair attempts;
  6. full format-keyed token-index insertions;
  7. per-row token setup;
  8. exact executed `row_increments` for completed rows;
  9. `touched.len()` pair evaluations for completed rows;
- a row's `row_increments + touched_upper_bound` reservation is checked with `checked_add` before `counts` are modified; reservation is not charged as work unless the row runs; `work_units` never exceeds the budget;
- exhaustion stops candidate generation explicitly and marks the search `PARTIAL` with `CANDIDATE_WORK_BUDGET`, and never sets candidate-cap truncation (`candidate_enumeration_truncated`, reserved for eligible pairs dropped by the candidate cap);
- memory-budget charges are separate;
- `docs/V0.3.4.2_WORK_UNITS.md` is the detailed reference.

## 2. Source-to-comment correspondence

| Phase described in comment / docs | Implementation evidence (`crates/similarity/src/corpus.rs`) |
|---|---|
| Counter transport and `checked_add` budget cap | `CandidateWorkState::consume` lines 888-910; `CandidateSelectionOutcome.work_units` set at 927 from `work.used` |
| Initial indexed-file count | 1056 `work.consume(count as u64)` |
| Document-frequency scan | 1074-1089 consumes `tokens.len()` before iterating each file's tokens |
| Kept-token scan | 1092-1118 consumes `tokens.len()` before scanning each file |
| Rare-token index insertion | 1121-1133 consumes kept-token count before insertion loop |
| Rare-token / profile-bucket / incomplete-surface pair attempts | 1151-1169 / 1173-1191 / 1195-1216 each `work.consume(1)` before eligibility/cap insertion |
| Full format-keyed index insertion | 1225-1241 consumes `tokens.len()` before the token insertion loop |
| Per-row token setup | 1249-1260: row deadline check, format-count check, then `work.consume(token_units)` before precompute |
| Reservation is not charged work | 1261-1289: `row_increments` precompute, `row_reserve = row_increments + row_eval_bound`, `checked_add`, budget comparison, return with `exhausted = true` without adding reserved units |
| Exact executed increments + touched evaluations | 1291-1319 executes row increments (with deadline interruption cleanup), then 1319-1320 adds actual `row_increments` and `touched.len()` |
| Touched pair evaluations | 1330-1358 evaluates the unique sorted `touched` list; `touched.len()` was already charged as work in 1320; conversion in `candidate_outcome` 917-929 adds no work units |
| Memory accounting separate | `estimate_candidate_filter_work` 1765-1791 and `build_candidate_basis` 1882-1883 charge memory under `"candidate_filter_work"`, released at 1906; unrelated to `work_units` |

The comment is narrower than neither the implementation nor the documentation; all nine phases are represented in both. Documentation `docs/V0.3.4.2_WORK_UNITS.md` matches this mapping and retains the reviewed 512 × 5,000 `99,095,839` decomposition.

## 3. Semantics preservation

- The selector's charging expressions, reservation logic and `CandidateWorkState` budget/deadline behavior were not changed by the R-04 comment edit.
- `work_units` remains the count of charged work actually performed; no historical work-unit metric, algorithm version, score, weight, fingerprint or candidate-filter identity changed.
- The R-01 and R-05 unit tests (and full similarity/workspace regression logs in this evidence folder) confirm the counter behavior remains bounded and deterministic.

## 4. Validation evidence

- `r01-engine-budget-regression.log`: `v0342_tests` 5 passed, including `r05_checked_format_total_rejects_overflow`, `r05_touched_evaluation_deadline_stop_is_explicit_and_bounded`, `r05_btreeset_to_vec_conversion_at_hard_cap_is_sorted_and_bounded`, `r01_engine_work_budget_exhaustion_is_explicit_partial_and_separate_from_cap`, `r01_independent_stop_reasons_are_distinct`.
- `similarity-tests.log`: full crate `cargo test -p layertrace-similarity` exit 0, 11 test-result groups, **82 passed / 0 failed / 0 ignored** (includes lib 19 with all 5 new `v0342_tests`, `v0341_filter_v4` 8, `v034_filter_v3` 5).
- `workspace-tests.log`: `cargo test --workspace` exit 0, 50 test-result groups, **423 passed / 0 failed / 3 ignored**.
- `cli-compatibility.log`: CLI `similarity_cli_v032` 3 passed and `similarity_cli_v033` 4 passed, both exit 0.
