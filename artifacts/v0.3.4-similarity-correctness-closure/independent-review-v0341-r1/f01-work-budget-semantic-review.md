# F-01 Work Budget Semantics — Independent Review

Reviewed implementation: `crates/similarity/src/corpus.rs`
(`CandidateWorkState`, `select_candidate_pairs_v4_core`, `build_candidate_basis`),
tests `corpus::v0341_tests` and `v0341_filter_v4::f01_*`.

## 1. Exact definition of `work_units`

`work_units` is a **deterministic count of charged work already consumed** (not a
pre-reservation total). It is incremented by `CandidateWorkState::consume(units)`
(checked add, reject before increment if `used + units > budget`) and by exact
post-row charges after a row is fully processed and its reservation succeeded.
It is not wall-clock time and not a byte count.

Charged stages (verified from source lines 1004–1325):

| Stage | Work charged |
|---|---|
| Initial guard | `count` (number of files) after start deadline check |
| Document-frequency scan | `tokens.len()` per file, plus 1 per 4096-token periodic deadline checks (not charged extra) |
| Kept-token scan | `tokens.len()` per file |
| Rare-token index build | number of kept tokens per file |
| Rare-token pair loops | 1 per candidate pair attempt (`consume(1)`) |
| Profile bucket pair loops | 1 per pair attempt |
| Incomplete-surface pair loops | 1 per pair attempt |
| Full token index build | `tokens.len()` per file |
| Row setup | `tokens.len()` per row (token lookup / `partition_point` setup) |
| Row overlap increments | exact `row_increments = Σ_{token in file i} |positions > i|`, charged only after the row's reservation check succeeds and increments complete |
| Row evaluation | `touched.len()` (unique j > i with shared count > 0), reserved before increments as upper bound `count - i - 1`, charged after evaluation |
| Rejected row | Only the row-setup `tokens.len()` consumed before the reservation check; `row_increments`/`touched` are **not executed and not charged** |

`row_reserve = row_increments + (count - i - 1)`. The reservation check
`checked_add(row_reserve)` / `> budget` happens **before** modifying `counts`.
If it fails, the row's overlap increments and pair evaluations do not run and
are not charged. The outcome `work_units` therefore equals actual charged work
performed (including token lookup/setup for the row whose reservation failed).

## 2. Explanation of the 512 files × 5,000 shared tokens case

Independent release probe (`probe-results.jsonl`) reproduces exactly:

- files = 512, common tokens = 5,000, unique token per file = 1, so 5,001
  tokens/file; possible pairs = 130,816; pair contributions = 654,080,000;
  cap = 500,000; budget = 100,000,000.
- Outcome: `v4_pairs = 18,241`, `candidate_cap_truncated = false`,
  `work_budget_exhausted = true`, `work_units = 99,095,839`.

Exact decomposition (independently recomputed):

- Fixed base before rows: initial 512 + doc-frequency 2,560,512 +
  kept-token 2,560,512 + rare-token index 512 + full index 2,560,512 =
  **7,682,560**.
- 37 completed rows (i=0..36):
  - row setup: 5,001 × 37 = **185,037**
  - overlap increments + touched evaluations: each token common to all 512
    files contributes `(511-i)` positions after row i; unique token contributes
    0; `S = Σ_{i=0..36}(511-i) = 18,241`; increments 5,000×S = 91,205,000 plus
    touched S = 18,241 → **91,223,241** (=5,001×18,241)
  - returned pairs equal exactly S = **18,241** (all pairs among rows 0..37)
- Next row i=37: `consume(5001)` succeeds and is charged = **5,001**; then
  `row_reserve = 5000×474 + 475 = 2,370,475`; remaining budget
  `100,000,000 - 99,090,838 = 909,162 < 2,370,475`, so reservation fails with
  `exhausted=true` before increments/evaluation.
- Total: 7,682,560 + 185,037 + 91,223,241 + 5,001 = **99,095,839** (≤100,000,000).

Thus 99,095,839 is **actual charged work already executed**, including the
5,001-unit row setup of the rejected row, not reserved work and not an
accounting bug. The 904,161 unused budget is because the next row's conservative
reservation exceeds remaining budget; no work was executed past the budget.

## 3. Boundary and overflow matrix (independent probe)

Tiny corpus: 2 PE files, one shared token, distinct profiles, exact total work
= 15 units. Independent probe results (`probe-results.jsonl`):

| Budget | pairs | cap_truncated | work_exhausted | work_units | Interpretation |
|---:|---:|---|---|---:|---|
| 0 | 0 | false | true | 0 | initial `consume(2)` fails |
| 1 | 0 | false | true | 0 | initial `consume(2)` fails |
| 2 | 0 | false | true | 2 | initial consume succeeds; next op fails |
| 3..8 | 0 | false | true | 3..8 | stops at next consume in v2/index phase |
| 9..14 | 1 `(0,1)` | false | true | 9..12,14 | v2 rare-token pair added at unit 9; later phase exhausts; row reserve stops at budget 12/13/14 |
| 15 | 1 | false | true→**false** | 15 | complete (exact total) |
| 16..20 | 1 | false | false | 15 | complete; unused budget remains |
| u64::MAX-1, u64::MAX | 1 | false | false | 15 | no overflow/panic |

No case produced `work_units > budget`. Budget 13 stops at 12 units because
`row_reserve` (2) cannot fit in remaining 1 unit; conservative reservation is
documented and does not execute the row. `candidate_cap_truncated` remained
false in every work-budget exhaustion case; work budget never masquerades as
candidate truncation.

Mismatched input lengths returned empty outcome with all flags false and no
panic. Malformed/extreme budgets did not wrap.

## 4. Assessment and gap

- Definition is sound: deterministic charged-work counter; no silent overshoot;
  rejected rows do not execute increments; cap truncation independent.
- **Coverage gap (R-01, MEDIUM):** tests exercise work-budget exhaustion at the
  selector API level (`select_candidate_pairs_v4_with_work_budget` assertions)
  and fuzz target tiny budget=1, but **no test invokes
  `search_corpus_page`/CLI with an exhausted work budget** because the
  production work budget is a fixed constant (100,000,000) with no
  `SimilarityLimits`/CLI override. The engine-envelope propagation
  (`search_status=PARTIAL`, `complete_search=false`,
  `exhaustive_search=Some(false)`, reason `CANDIDATE_WORK_BUDGET`,
  `pairs_skipped_by_candidate_filter=None`) is verified by static code review
  and validation logic only, not by an executable test. Recommend a test-only
  injectable work budget or option in a future phase.
- **Documentation precision (R-04, LOW):** the constant doc comment describes
  work units as "token-index insertions plus pair-overlap increments and pair
  evaluations"; the implementation also charges token scans in document
  frequency, kept-token, full-index and per-row setup. Report §5 is broader and
  accurate; comment should match.
