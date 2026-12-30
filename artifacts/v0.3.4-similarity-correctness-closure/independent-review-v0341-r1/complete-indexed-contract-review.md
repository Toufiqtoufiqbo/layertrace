# COMPLETE / INDEXED Contract — Independent Review

Reviewed source `crates/similarity/src/corpus.rs` (`build_candidate_basis`,
`CandidateBasis`, `query_identity`, validation, envelope construction),
independent CLI runs (`validation/`), dataset recalculation
(`dataset-recalculation.json`) and historical tests.

## COMPLETE — independence and completeness

- `build_candidate_basis(SearchMode::Complete, ...)` returns
  `CandidateBasis::Complete` and `possible_comparable` directly without
  invoking `select_candidate_pairs_v2/v3/v4` (source lines 1797-1810 region).
- `CandidateBasis::pair_at(Complete)` enumerates every `(i,j)` with `i<j` and
  equal format in deterministic index order; no token/profile/incomplete input
  is consulted.
- `query_identity` binds `mode=COMPLETE`, basis `ALL_SAME_FORMAT_PAIRS`,
  filter `layertrace.candidate-filter.complete.v1`.
- COMPLETE still obeys resource limits: batch `max_candidate_pairs` can make
  `complete_search=false` / `exhaustive_search=false` with cursor continuation;
  timeout returns explicit Timeout error; `complete_search=true` is forbidden
  with truncation by `validate_corpus_result`.
- Independent CLI real corpus COMPLETE: 1,291 same-format pairs evaluated,
  `complete_search=true`, `exhaustive_search=true`, work units 0, `matches`
  display capped at 1,000 by CLI `--limit 1000` only (`matches_truncated=true`
  display; total_matches=1291). Compiler diversity COMPLETE 120/120.
- COMPLETE results are computed once per dataset; dataset recalculation
  uses exhaustive `compare_fingerprints` over all possible pairs and reproduces
  all positive/high/same-origin denominators with 0 differences from repair
  evaluation. COMPLETE does not depend on INDEXED candidate cap/work logic.

## INDEXED v4 — heuristic contract

- Uses v4 candidate filter with separate outcome flags:
  `candidate_enumeration_truncated` (cap only), `candidate_work_budget_exhausted`
  (work only), deadline mapped to Timeout; `complete_search` means declared
  candidate basis evaluated; `exhaustive_search` is `Some(false)`.
- Independent real corpus INDEXED: 820 candidates, 820 evaluated, 471 skipped,
  reduction 36.4833%, positive recall >=0.50 137/137, high >=0.75 7/7,
  same-origin 36/36, `complete_search=true`, `exhaustive_search=false`,
  `candidate_work_units=780656/100000000`, no cap/work/deadline stop. This is
  not claimed as a general recall guarantee; synthetic ELF still misses 628
  positive >=0.50 pairs and expanded ELF 564 (recomputed independently).
- Field consistency verified from independent outputs and validation:
  - `candidate_enumeration_truncated=false`, `work_budget_exhausted=false`,
    `search_status=COMPLETE`, `complete_search=true`, `exhaustive_search=false`,
    `pairs_unexamined=0`, skipped+available=possible (471+820=1291).
  - Work-budget exhaustion semantics in code: `complete_search=false`,
    `search_status=PARTIAL`, reason `CANDIDATE_WORK_BUDGET`,
    `exhaustive_search=Some(false)`, skipped/reduction `None`,
    `candidate_enumeration_truncated` unchanged; validated in
    `validate_corpus_result`. **No engine-level executable test** exercises this
    path (finding R-01, MEDIUM); selector-level tests and validation rules
    verified by review.
  - Cap truncation semantics verified by selector/probe Cases A–E and existing
    validation tests; case A false truncation eliminated.
- Historical reports v2/v3 read/validate (`similarity_cli_v032` 3/3,
  `similarity_cli_v033` 4/4, report seed checks exit 0).

## Assessment

- COMPLETE independence and exhaustive contract: **PASS**.
- INDEXED heuristic disclosure, version identity, cursor binding: **PASS**.
- Work-budget PARTIAL envelope propagation: **statically verified; test coverage
  gap R-01 (MEDIUM)**; no behavioral contradiction found.
