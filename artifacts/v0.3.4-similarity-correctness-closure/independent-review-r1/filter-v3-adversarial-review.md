# Filter v3 — Adversarial Code Review

Reviewed files (read-only):
- `crates/similarity/src/corpus.rs` (candidate selection, work estimate, basis building)
- `crates/similarity/src/lib.rs` (exports)
- `crates/similarity/tests/v034_filter_v3.rs`
- `fuzz/fuzz_targets/similarity.rs` (v3 assertions)

Probe evidence: `probe/src/main.rs`, `probe-edge.log`, `probe-fuzzcase.log`,
`probe-stress-200-500.log`, `probe-stress-300-1000.log`.

## 1. Mathematical equivalence of `shared * 4 >= union`

Let `S = |A ∩ B|` (shared), `U = |A ∪ B| = |A| + |B| - S`. The code requires
`union > 0` and computes `(S as u64).saturating_mul(4) >= U as u64`.

- For `U > 0`, `S/U >= 1/4` iff `4S >= U` over the integers. The comparison is
  exact; no floating-point rounding. `U == 0` (both token sets empty) is
  rejected explicitly by `union > 0`.
- **Verified** at the boundary: probe `edge` and unit test
  `v3_jaccard_threshold_is_exact_integer_boundary` cover shared=2/union=8
  (1/4, included) and shared=2/union=9 (<1/4, excluded).
- `union` uses `usize::saturating_add`/`saturating_sub`; `shared * 4` uses
  `u64::saturating_mul`; `shared` is accumulated in `u32` with
  `saturating_add`. Token counts are bounded by the parser limits
  (`max_content_chunks` 4096 + `max_symbols` 16384 + sections/libraries), far
  below `u32::MAX`, so no realistic overflow. Saturating arithmetic cannot
  wrap; a hypothetical overflow would saturate downward in the conservative
  direction for `union`/`shared` only in pathological >4B-token inputs, which
  are not constructible under the configured limits.
- **Minor accounting note:** `shared_counts` counts every shared token in the
  full token set (including duplicates impossible because `BTreeSet`), and the
  union uses original set lengths; `shared <= min(|A|,|B|)` always, so
  `saturating_sub` does not hide an inconsistency.

## 2. Determinism, duplicates, empty sets, format isolation

- `full_index` is a `BTreeMap<(&str, &str), Vec<usize>>` keyed by
  `(format, token)`; iteration order and pair order are deterministic.
  Positions are appended in ascending file-index order, so `(left, right)`
  pairs are generated deterministically and normalized to `(i < j)`.
- Duplicate tokens cannot occur inside a `BTreeSet<String>` input. The union of
  channels uses one `BTreeSet<(usize,usize)>` and `add_pair` deduplicates both
  channel overlaps and channel repeats.
- Empty token sets produce no `full_index` entries, so no overlap pairs; the
  `union > 0` guard also excludes a degenerate `0/0` candidate. Verified by
  probe/unit test `v3_empty_token_sets...` (`pairs.is_empty()`, `truncated=false`).
- Cross-format pairs are impossible from `full_index` (format is part of the
  key) and are additionally rejected by `add_pair` (`formats[i] != formats[j] ->
  true`, no insertion). Verified by unit test and fuzz assertions.
- `select_candidate_pairs_v2` calls the shared implementation with
  `token_jaccard_denominator = None`; the additive block is skipped, preserving
  v2 behavior (all v032 regression tests pass).

## 3. Candidate cap and truncation semantics — Findings

The cap is enforced only when inserting into `pairs` and `shared_counts`, not
before building `full_index` (which is proportional to total token occurrences).
Two adversarial defects were reproduced:

### F-02 (HIGH) — overlap-map cap conflates overlap pairs with candidate pairs

`crates/similarity/src/corpus.rs:743-780`: `shared_counts` is capped by the
candidate `cap` (`max_candidate_pairs`; production passes 500,000 from
`build_candidate_basis` line 1260). When `shared_counts.len() >= cap`:

- `truncated = true` and `break 'overlap` occur **before** the Jaccard loop
  (`if !truncated` at line 767). Therefore **no Jaccard candidates are added at
  all**, even if many qualify and would fit in the cap.
- Truncation is reported even when none of the counted overlapping pairs meet
  the Jaccard threshold (all `union` values large), whereas the true candidate
  set is empty and v2 reports `truncated=false`.

Reproduction (`probe-edge.log`):
- `n=1001 PE files`, each has one shared token `api:common` + 10 unique tokens;
  every pair has shared=1, union=21, Jaccard=0.0476; cap=500,000.
  - v2: pairs=0, truncated=**false**, 12.288 ms
  - v3: pairs=0, truncated=**true**, 134.453 ms (false PARTIAL / false
    `candidate_enumeration_truncated`; in engine `search_status=PARTIAL`,
    `complete_search=false`, `pairs_unexamined=0`, no continuation cursor).
- `n=32` identical 8-token PE files, C(32,2)=496 qualifying pairs:
  - cap=495: v3 pairs=**0**, truncated=true (495 qualifying candidates would
    fit, yet all are dropped);
  - cap=496: pairs=496, truncated=false;
  - cap=497: pairs=496, truncated=false.

The new unit test `v3_empty_token_sets_are_not_jaccard_candidates_and_cap_is_reported`
only asserts `capped.len() <= 2`, so it masks the zero-pair truncation.

### F-01 (HIGH) — unbounded overlap enumeration work; timeout not checked inside

`crates/similarity/src/corpus.rs:731-782`: the full index is enumerated with
nested loops over every token's positions, giving
`sum_t C(df_t, 2)` pair increments before the Jaccard filter. The candidate cap
only bounds the number of **distinct pairs stored**, not the number of
increments when `C(n,2) < cap` (e.g., n<=1000 or default `max_files=512`).
`execute_search_page` calls `check_deadline` before/after
`build_candidate_basis` (lines 1906 and 1929) but not inside it.

Measured release probe (`probe-stress-*.log`):
- n=200, k=500 common tokens: possible pairs=19,900, increments=9,950,000;
  v2 = 39.0 ms, v3 = 793.8 ms (20x).
- n=300, k=1000: possible pairs=44,850, increments=44,850,000;
  v2 = 116.1 ms, v3 = 3,377.8 ms (29x, ~75 ns/increment).
- Linear extrapolation to documented defaults (`max_files=512`, k=5,000 tokens
  shared, 130,816 pairs): ~654M increments ≈ 49 s in release before the
  post-filter deadline check; n=512, k=7,000 ≈ 69 s exceeds the default 60 s
  deadline only after the work finishes. Hard max `max_files=4096` is larger
  still. A valid corpus can therefore block candidate generation far past the
  configured wall-clock timeout and consume CPU proportional to shared-token
  count even when candidate output is tiny.

### Other cap checks

- When the `pairs` set itself reaches `cap`, `add_pair` sets `truncated=true`
  and the caller breaks; no false `COMPLETE` (line 2149-2150 includes
  `!candidate_list_truncated`). Boundary probe cap=496/exact 496 pairs gives
  `truncated=false`; cap=495 gives `truncated=true`.
- `select_candidate_pairs_v3` returns only sorted `i<j` pairs bounded by `cap`
  in all probes; no pair overflow was observed. The issue is loss/false
  truncation when the overlap map hits the cap first, not cap violation.
- Production `build_candidate_basis` passes `HARD_MAX_CANDIDATE_PAIRS` (500k),
  not the user `limits.max_candidate_pairs`; this matches the V0.3.2 documented
  hard enumeration cap, but means the v3 overlap-map cap behavior above is
  reachable at 1001+ similarly-structured files.

## 4. Evidence data validity

The v3 channel consumes `item.tokens_v2`, the same derived evidence set as v2;
snapshot reuse validation re-derives `tokens_v2`/`profile_key`/
`incomplete_surface` from every cached fingerprint before accepting a snapshot
(`snapshot.rs:476-488`). The additive channel therefore does not use
unvalidated snapshot metadata. Fingerprint/normalization/token generation code
was not modified in V0.3.4 (files remain identical to the V0.3.3 manifest).

## 5. Filter v3 Verdict

- Predicate arithmetic, determinism, deduplication, empty-set and format
  isolation: **PASS**.
- Cap and truncation correctness: **FAIL (F-02, HIGH)**.
- Resource/timeout behavior for large homogeneous corpora: **FAIL (F-01, HIGH)**.
- Existing regression tests cover the basic predicate but not the overlap-cap
  boundary or large-overlap work bound (coverage gap).
