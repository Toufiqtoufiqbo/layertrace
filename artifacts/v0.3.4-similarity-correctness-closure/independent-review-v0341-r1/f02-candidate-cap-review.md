# F-02 Candidate Cap and Truncation — Independent Review

Reviewed: `crates/similarity/src/corpus.rs` (`add_candidate_pair_v4`,
`select_candidate_pairs_v4_core`, `CandidateSelectionOutcome`), tests
`v0341_filter_v4`, fuzz target section 2c, and independent probe
`probe-results.jsonl`.

## Algorithm verification

- Intermediate overlap map removed. Rows are evaluated with a dense
  `Vec<u32>` of length `count`; `touched` holds unique `j > i` with shared
  count > 0, sorted ascending before eligibility checks. No HashMap iteration
  influences candidate selection (BTreeMap/BTreeSet + dense indexed rows only).
- Row increment precompute and actual increment loop use identical
  `positions.partition_point(|p| p <= i)` slicing; `positions` are appended in
  ascending file index order while building the format-keyed full index, so
  row offsets and indices are consistent; out-of-range impossible because
  positions come from `0..count`.
- `row_increments` is `u64` saturating sum; total reserved as
  `row_increments + (count-i-1)` with `checked_add` and `> budget` rejection
  before counts are modified. Actual increments equal precomputed
  `row_increments`; `touched.len() <= count-i-1`; no under-reservation.
- `counts[j]` is `u32` with `saturating_add(1)`; token count per file is far
  below `u32::MAX` under parser limits. Counts are reset after each row (or on
  deadline abort).
- `add_candidate_pair_v4` checks duplicate pair first (no cap effect), then
  checks `pairs.len() >= cap` **before** inserting a new eligible pair; if cap
  is reached it sets `candidate_cap_truncated=true` and returns false, breaking
  the active channel/row loop. `pairs.len()` can never exceed `cap`.
- Deterministic ordering: v2 rare-token channel (BTreeMap token order) →
  profile buckets → incomplete surface → Jaccard rows i ascending, touched j
  ascending. Duplicate pair across channels is stored once in `BTreeSet`.
- Cap truncation is independent from work budget and deadline:
  `candidate_cap_truncated`, `work_budget_exhausted`, `deadline_exceeded` are
  separate outcome fields. Work exhaustion never sets cap truncation; deadline
  returns Timeout in production.

## Five required cases (unit tests + independent probe)

| Case | Setup | Expected | Independent result |
|---|---|---|---|
| A | 1001 files, one shared token + 10 unique each, Jaccard=1/21=0.0476, cap 500000 | 0 pairs, cap=false | **0 pairs, cap=false, work_exhausted=false, work_units=1,056,055, 25.477 ms** |
| B | 32 identical 8-token files, 496 eligible, cap 495 | 495 pairs, cap=true, deterministic | **495 pairs, cap=true, work_units=5512** (unit test repeated equal; cap496/497 →496/false) |
| C | 6 files, profiles `p0,p1,p2,p3,p0,p1`, cap 14, each 1 common + 5 unique | `[(0,4),(1,5)]`, cap=false (old v3 falsely truncated) | **pairs [(0,4),(1,5)], cap=false, work_exhausted=false, work_units=212** |
| D | Exact cap = eligible count | all pairs, cap=false | 6 files identical 8 tokens cap 6: **all 6 pairs, cap=false, work_units=101**; 32 identical cap 496: **496 pairs, cap=false** |
| E | Eligible > cap | deterministic ≤cap pairs, cap=true | 32 identical cap 495: 495 pairs/cap=true; 300 files/1000 tokens cap100: **100 pairs, cap=true, work_units=1,201,800, 273.441 ms**; cap slice = lexicographically first deterministic pairs |

Additional cross-channel probe cases:

- v2 profile channel fills cap exactly with no other eligible pair
  (`cap_v2_exact_no_extra`, 4 files profiles p0,p0,p0,p1, file3 disjoint tokens,
  cap 3): returns `[(0,1),(0,2),(1,2)]`, **cap_truncated=false**.
- v2 fills cap exactly but Jaccard has an extra eligible pair with file3
  (`cap_v2_cap_with_jaccard_extra`, all 4 identical tokens, cap 3): returns
  `[(0,1),(0,2),(1,2)]`, **cap_truncated=true** (correctly detects eligible
  dropped pair after v2 fill).
- Duplicate across channels: identical profile + shared token pair appears once
  (unit test `v4_union_deduplicates_cross_channel_pairs_and_restricts_format`).
- Malformed lengths: returns empty outcome with flags false, no panic.

## Assessment

- **PASS**: cap semantics, deterministic selection, channel ordering,
  deduplication, format restriction, row increment safety, separation from
  work/deadline. No false truncation or zero-pair-on-cap defect found.
- Engine propagation for cap truncation is covered by existing validation and
  historical tests; work-budget result propagation has the coverage gap R-01
  (see `findings.json`).
