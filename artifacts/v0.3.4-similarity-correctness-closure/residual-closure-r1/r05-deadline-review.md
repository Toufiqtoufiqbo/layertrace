# R-05 — Deadline Coverage Review (Touched Evaluation and BTreeSet→Vec Conversion)

Scope: candidate filter v4 touched-pair evaluation loop and the final sorted-basis conversion. No filter/identity/cap/work-budget semantics were changed.

## 1. Touched-pair evaluation review

Source: `crates/similarity/src/corpus.rs:1243-1360` (row loop), `limits.rs:71` (`HARD_MAX_FILES = 4096`).

Existing deadline checks around a row:

1. row top: `work.check_deadline()` before any row setup (`corpus.rs:1250`);
2. reservation boundary: `work.check_deadline()` immediately after the row reservation check, before `counts` are modified (`corpus.rs:1287`);
3. row-increment loop: `ops_since_check` check every `CANDIDATE_DEADLINE_CHECK_INTERVAL = 4,096` increment operations (`corpus.rs:1301-1308`), with `counts` cleanup on interruption;
4. after increment charge: if `work.since_check >= 4,096`, another `check_deadline()` occurs before the touched list is sorted/evaluated (`corpus.rs:1324-1329`);
5. next row repeats the row-top check; after the final row the selector returns and production calls `check_deadline(started, timeout_ms)?` immediately after `build_candidate_basis` (`corpus.rs:2593`).

The `for &j in &touched` loop (`corpus.rs:1332-1355`) has no internal `check_deadline()` call. Its bound is nevertheless strict:

- `touched` is a sorted list of **unique** file indices `j > i` within one format, populated when `counts[j]` transitions from 0 to 1 (`corpus.rs:1297-1299`);
- therefore `touched.len() <= count - i - 1 <= HARD_MAX_FILES - 1 = 4,095`;
- each iteration is bounded cheap work: one `counts[j]` read/reset, two saturating length operations, one integer threshold comparison, and at most one `add_candidate_pair_v4` call (a `BTreeSet` insert bounded by the 500,000 pair cap);
- the loop is followed by a row boundary check on the next row or by the post-build deadline check in production.

**Decision:** keeping the loop without a per-iteration deadline check is acceptable. The worst-case span is fewer than 4,096 cheap iterations, already bounded by the same interval used elsewhere; adding a per-iteration check would require extra cleanup state around `counts[]` for no meaningful deadline-responsiveness gain. The bounded gap is documented here rather than hidden.

### Touched deadline stop test

`crates/similarity/src/corpus.rs:3667-3703` adds `r05_touched_evaluation_deadline_stop_is_explicit_and_bounded`:

- 5 same-format files, 2 shared tokens each, distinct profiles; no rare-token candidate additions;
- deterministic fake deadline callback returns true on call 9, which is the check immediately before row 3's touched evaluation (`calls = 1` initial, 2 checks per completed row);
- asserted result: `deadline_exceeded = true`, `work_budget_exhausted = false`, `candidate_cap_truncated = false`, exactly 9 pairs retained from completed rows 0..=2, and pair `(3,4)` absent.

Observed in `r01-engine-budget-regression.log`:

```
test corpus::v0342_tests::r05_touched_evaluation_deadline_stop_is_explicit_and_bounded ... ok
```

Production mapping: `build_candidate_basis` maps `outcome.deadline_exceeded` to `SimilarityError::Timeout` (`corpus.rs:1907-1912`), and the post-build `check_deadline` catches deadline expiry that occurs during the final touched loop or conversion (`corpus.rs:2593`). No partial result is ever returned as complete; exit code is TIMEOUT (6) for this error. Existing `r01_independent_stop_reasons_are_distinct` verifies engine-level `SimilarityError::Timeout` has code `TIMEOUT` and is distinct from work-budget partial results and memory-budget errors.

## 2. BTreeSet→Vec conversion review

Source: `candidate_outcome` at `crates/similarity/src/corpus.rs:917-929` performs `pairs.into_iter().collect()` into `Vec<(usize, usize)>`. The selector is called with `SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS = 500_000` as its cap (`corpus.rs:1900`; `limits.rs:79`), and `add_candidate_pair_v4` stops once the cap is reached, so the `BTreeSet` and converted `Vec` each contain at most 500,000 entries.

- **Allocation impact:** conversion allocates a `Vec` of at most `500,000 × 16 B = 8,000,000 B` (64-bit tuple of two `usize`) while the `BTreeSet` still exists. The memory estimate already charges `min(same_format_pairs, 500,000) × 96 B` for the candidate BTreeSet plus transient Vec slot and slack (`corpus.rs:1827-1834`), i.e. up to 48,000,000 charged while both coexist; the charge is held across `select_candidate_pairs_v4_core`, including conversion, and released at `corpus.rs:1906` before the retained sorted basis is charged at `16 B/pair + 64` (`estimate_candidate_basis_bytes`, `corpus.rs:1914-1917`). No unbounded allocation is introduced.
- **Work budget semantics:** conversion adds **zero** work units; it happens after the selector's charged phases, and `work_units` remains `<= budget`. This is asserted by the conversion test (`work_units == 123` with no stops).
- **Worst-case time measured independently:** `r05_btreeset_to_vec_conversion_at_hard_cap_is_sorted_and_bounded` (`corpus.rs:3705-3743`) builds exactly 500,000 sorted unique pairs and times only `candidate_outcome`:
  - debug build (D: target): `R05_BTREESET_TO_VEC_NS=64009200 PAIRS=500000` = **64.0 ms** (debug/test build, in `r01-engine-budget-regression.log`);
  - release build (`cargo test --release -p layertrace-similarity --lib v0342_tests::r05_btreeset_to_vec_conversion_at_hard_cap_is_sorted_and_bounded -- --nocapture`): `R05_BTREESET_TO_VEC_NS=14697300 PAIRS=500000` = **14.7 ms** (`r05-release-conversion-measure.log`).
  - Assertions in the same test: length 500,000, strictly sorted unique order, no deadline/work/cap stop, `work_units = 123` unchanged.
- **Deadline behavior:** the conversion has no inner deadline check, but is bounded to at most ~14.7 ms in the production release build at the absolute 500,000-pair hard cap (about 0.025% of the 60,000 ms default timeout; the selector always uses the 500,000 hard cap as its candidate-list bound, while `max_candidate_pairs` controls the evaluation batch size). Immediately after `build_candidate_basis` returns, `execute_search_page` calls `check_deadline(started, timeout_ms)?` (`corpus.rs:2593`), so a deadline that expires during conversion produces `SimilarityError::Timeout`, never a result marked complete/exhaustive. `build_candidate_basis` also propagates `outcome.deadline_exceeded` as `Timeout` before charging the retained basis (`corpus.rs:1907-1912`).

**Decision:** 14.7 ms release worst case at the absolute hard cap is bounded and small relative to the default deadline; conversion is followed immediately by a deadline check and leaves no misleading complete result. The current design is retained with this measurement rather than adding incremental conversion/check complexity.

## 3. Regression confirmation

`r01-engine-budget-regression.log`: all 5 `v0342_tests` pass. `r05-release-conversion-measure.log`: release conversion test passes (1 passed). Existing fake-clock deadline tests in `v0341_tests` (immediate deadline and expensive-loop thresholds) plus the new touched-stop test confirm deadline stops are explicit and separate from work-budget/candidate-cap stops.
