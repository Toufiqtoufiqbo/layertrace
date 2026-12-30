# F-03 Memory Accounting — Independent Review

Reviewed: `estimate_candidate_filter_work_parts`,
`estimate_candidate_filter_work`, `build_candidate_basis`
(`crates/similarity/src/corpus.rs`), `memory.rs`, tests
`corpus::v0341_tests::candidate_work_estimate_accounts_candidate_cap_and_saturates`
and `v0341_filter_v4::f03_memory_budget_reserves_candidate_bound_upfront_and_releases_cleanly`.

## Formula and coverage

`token_total*4 + format_total + 1024 + min(same_format_pairs, 500000)*96 + file_count*16`

- `token_total` = Σ over indexed files of `token_set_estimate_bytes(tokens_v2)`
  (`Σ(token.len()+64)+64`) + profile length +128. Multiplier 4 conservatively
  covers: `document_frequency` map, rare `token_index`, full format-keyed token
  index, `kept_tokens` vectors, `profile_buckets`/`format_positions`/
  `incomplete_by_format` maps and per-file overhead (token_total already adds
  128/file before ×4). This is a conservative estimate, not exact allocator
  bytes.
- `format_total` = Σ(format.len()+48); fixed `1024` slack.
- Candidate pairs: upper bound `min(same_format_pairs, HARD_MAX_CANDIDATE_PAIRS
  = 500000)` entries × 96 bytes (64 B BTreeSet node + 16 B Vec slot during
  `BTreeSet::into_iter().collect()` transient + 16 B slack) covers BTreeSet and
  transient result Vec while work charge is held. At cap this is 48,000,000 B,
  matching unit test assertion.
- Row state: `Vec<u32>` counts (4n) + `touched` Vec<usize> (up to 8n capacity) +
  slack = `file_count*16`. Sorting is in-place via `sort_unstable` (no extra
  buffer). `profile_buckets` etc. included in token_total/file overhead.
- Snapshot construction is charged separately by existing snapshot budgeting
  after candidate basis; not part of candidate work charge (no double count).
- `counts` length n only (not large intermediate overlap map; removed in v4).

## Arithmetic/overflow

- `token_total` accumulation and all terms in
  `estimate_candidate_filter_work_parts` use `saturating_add`/`saturating_mul`;
  `same_format_pairs` uses saturating mul/sub + fold saturating add.
- Unit test verifies exact formula value (4,000+100+1,024+48,000,000+16,000) and
  saturation to `u64::MAX` for `token_total=u64::MAX`/`same_format_pairs=u64::MAX`.
- Minor claim precision (R-05, INFO): caller `estimate_candidate_filter_work`
  computes `format_total` with unchecked `.sum()` and `format.len() as u64 + 48`.
  Formats come from the parser and are `"PE"/"ELF"/"MACH_O"` (≤4096 files), so
  overflow is not reachable in production; nevertheless the blanket statement
  "all estimates use saturating arithmetic" is slightly broader than code.
- `estimate_candidate_basis_bytes` uses saturating operations.

## Reservation/release balance

- `build_candidate_basis`: `budget.charge("candidate_filter_work", work_charge)?`
  before `select_candidate_pairs_v4_impl` (before candidate allocations).
- Work charge released unconditionally immediately after the selector closure,
  **before** checking `deadline_exceeded` and before basis charge. Deadline
  error therefore returns with work charge released; `outcome.pairs` is dropped.
- Basis charge `estimate_candidate_basis_bytes(pair_count)` happens after work
  release; if it fails, pairs Vec drops and budget remains consistent.
- `candidate_outcome` converts BTreeSet to Vec inside selector; work charge
  includes both BTreeSet and transient Vec per 96 B bound; after selector
  returns only Vec remains and work charge is released before basis charge; no
  double counting at steady state.
- No unsafe code; BTreeMap/Vec allocations themselves are Rust infallible
  allocations (OOM aborts); budget rejects before allocation based on estimate.

## Measurements (independent CLI runs)

From `validation/v4_snapshot_create.out.json`, `v4_snapshot_reuse.out.json`
(83 real files, default budget 536,870,912 B):

| Operation | Snapshot status | Accounted peak | % of 512 MiB |
|---|---|---:|---:|
| Fresh INDEXED + snapshot create | CREATED | **77,761,000 B** | 14.48% |
| Reused INDEXED snapshot | REUSED | **77,763,332 B** | 14.48% |

Matches repair report exactly. `memory_budget_1` exits 6 with
`MemoryBudgetExceeded ... walk_corpus_entries: 0 + 16021 > 1`. Independent
budget test: 50,000 B rejected explicitly and snapshot dir empty; generous
64 MiB run CREATED/REUSED; budget equal to measured reused peak succeeds.

## Boundaries / limitations

- Working Set / Private Bytes external process metrics: **NOT TESTED** in
  V0.3.4.1 (and not measured in this review). No hard process-wide memory limit
  is enforced or claimed.
- Parser internal allocations, allocator capacity slack, stack, static data and
  OS page cache remain unaccounted L2 (documented).
- Accounting remains a deterministic conservative estimate, not exact per-byte
  measurement.
