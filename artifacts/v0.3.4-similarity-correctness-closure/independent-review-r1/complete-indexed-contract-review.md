# COMPLETE / INDEXED Contract Review

## COMPLETE — independence from candidate filtering

Verified in `crates/similarity/src/corpus.rs`:

- `build_candidate_basis(SearchMode::Complete, ...)` returns
  `CandidateBasis::Complete` and `possible_comparable` directly with
  `truncated=false` (lines 1237-1238); it never calls
  `select_candidate_pairs_v2/v3`.
- `CandidateBasis::pair_at` for `Complete` enumerates every `(i,j)` with
  `i<j`, `formats[i] == formats[j]` in deterministic index order (lines
  880-905 region). No token/profile/incomplete input is consulted.
- `query_identity` binds mode `COMPLETE`, `candidate_basis=ALL_SAME_FORMAT_PAIRS`
  and `candidate_filter=layertrace.candidate-filter.complete.v1`.
- The COMPLETE path still honors resource limits: `max_candidate_pairs` caps a
  batch (`planned_end = effective.max_candidate_pairs.min(candidate_count)`),
  and pages beyond that set `complete_search=false`, `search_status=PARTIAL`
  with `CANDIDATE_PAIR_BUDGET`/cursor continuation. A timeout returns an error
  (strict timeout) or PARTIAL in BOUNDED mode. Thus COMPLETE never claims
  exhaustive coverage after truncation/resource exhaustion.
- Revision 2 evidence: real corpus COMPLETE 1,291 pairs; compiler diversity
  COMPLETE 120/120; scaling S1-S4 and congestion COMPLETE rows all
  `pairs_unexamined=0`, `candidate_enumeration_truncated=false`. Independent
  recompute (`recomputed-filter-v3-evaluation.json`) uses exhaustive
  `compare_fingerprints` over all same-format pairs; v2 and v3 metrics match
  Revision 2 with `metric_diffs=0`.
- Determinism: pair enumeration is `(i,j)` over indexed entries sorted by
  relative path; `compare_match_order` provides deterministic ranking. v033
  determinism tests pass (rerun in workspace).
- COMPLETE contract result: **PASS** within tested Windows scope.

## INDEXED — heuristic semantics and accounting

- `SearchMode::Indexed` uses `build_candidate_basis` with v3; `candidate_basis`
  is `INDEXED_V2_EVIDENCE_BLOCKS`, `candidate_filter_version` is
  `layertrace.candidate-filter.v3`. CLI help (line 154-157) now explicitly says
  "heuristic approximate candidate-filter v3; may skip similar pairs, not an
  exhaustive guarantee"; `candidate_enumeration_rule` (corpus.rs:2225)
  describes the full v3 union.
- `pairs_skipped_by_candidate_filter` and `candidate_filter_reduction` are
  emitted for untruncated INDEXED; both are `None` when enumeration is
  truncated. CLI text output prints both in `pair_accounting` (lines 759-768).
- Saved result validation accepts v2 or v3 for INDEXED/BOUNDED
  (`validate_corpus_result`, lines 2505-2519), keeping historical reports
  readable. A single result has exactly one `candidate_filter_version`; v2 and
  v3 candidate sets are never merged in one search.

## Findings

### F-06 (MEDIUM) — `candidate_basis` still says V2 for v3 results

`corpus.rs:101-105`: `SearchMode::Indexed | Bounded =>
"INDEXED_V2_EVIDENCE_BLOCKS"` unchanged while `CANDIDATE_FILTER_VERSION` became
v3. Observed in Revision 2 JSON/CLI:
- `revision2-investigation/validation/real_indexed_v3.out.json`:
  `candidate_basis=INDEXED_V2_EVIDENCE_BLOCKS`,
  `candidate_filter_version=layertrace.candidate-filter.v3`,
  `search_status=COMPLETE`, `complete_search=true`,
  `possible_comparable_pairs=1291`, `candidate_pairs_available=820`,
  `pairs_skipped_by_candidate_filter=471`.
- `validate_corpus_result` accepts both filter v2 and v3 with the same
  `candidate_basis` string, so a consumer that keys only on `candidate_basis`
  cannot distinguish v2 from v3 saved results. The engine's own query identity
  does include `candidate_filter_version` (line 1103), so cursor security is not
  affected; this is a schema/labeling defect and compatibility ambiguity, not a
  silent result mix inside the engine.
- Proposed action (next phase): document the field explicitly or add a
  versioned basis label in a backward-compatible schema evolution; keep old
  results readable.

### F-07 (contract clarity) — `complete_search=true` on INDEXED means candidate-basis complete

`complete_search = !batch.timed_out && batch.end == candidate_count &&
!candidate_list_truncated` (corpus.rs:2149-2150) where `candidate_count` is the
candidate basis (820), not `possible_comparable` (1,291). Thus the real-corpus
INDEXED result reports `search_status=COMPLETE`, `complete_search=true` while
471 pairs were skipped by the filter. The semantics are documented in V0.3.4
§10 and the JSON includes `candidate_pairs_available`,
`pairs_skipped_by_candidate_filter` and `candidate_enumeration_truncated`;
CLI text prints the same in `pair_accounting`. However the boolean field name
alone can still mislead a consumer into treating INDEXED as exhaustive.
Classified **VERIFIED WITH LIMITATIONS / accepted inherited semantics**; any
future schema change should add an explicit exhaustive flag rather than
changing `complete_search` silently (compatibility).

### Truncation state consistency

- `candidate_enumeration_truncated=true` always forces `complete_search=false`
  and `search_status=PARTIAL`, `pairs_skipped_by_candidate_filter=None`,
  `candidate_filter_reduction=None`, `search_truncation_reasons` includes
  `CANDIDATE_ENUMERATION_CAP`; `validate_corpus_result` rejects `complete=true`
  with truncation (see validation lines 2568-2571). This is consistent in
  normal execution paths.
- **Exception from F-02:** when the overlap map hits the cap with zero
  qualifying pairs, the result is `PARTIAL`, `complete_search=false`,
  `pairs_unexamined=0`, `candidate_pairs_available=0`, no continuation cursor.
  This is an incoherent PARTIAL status (false truncation) caused by the v3
  overlap-map cap; see `filter-v3-adversarial-review.md`.
- Empty/no candidates/no matches above threshold: if no truncation, INDEXED
  `complete_search=true` means only the (possibly empty) basis was fully
  evaluated; JSON fields expose basis counts. If truncation is false and not
  timed out, empty candidate set returns COMPLETE with 0 candidates; correct
  within heuristic contract. Unsupported format files are skipped/excluded with
  reason, never paired cross-format.

## Cursor version binding

- `query_identity` material includes `candidate_basis`, `candidate_filter`
  (v3 via `mode.candidate_filter_version()`), `snapshot_id`, `min_score`,
  algorithm, fingerprint and limits (corpus.rs:1099-1110). A v2-issued cursor
  on the same snapshot therefore has a different `query_id` and fails
  `decode_cursor_token` (`cursor.query_id != expected_query` -> `InvalidCursor`,
  lines 1023-1027). Old snapshot payloads fail version binding in
  `snapshot.rs:515-528`.
- Decode validates cursor version, canonical digest fields, snapshot identity,
  query identity, candidate offsets, empty-basis cursor rejection and match
  offset bounds (lines 990-1056). Existing `v033_cursor_determinism` and
  `similarity_cli_v033` tests pass on rerun.

## Contract Verdict

- COMPLETE independence and truncation behavior: **PASS** (tested scope).
- INDEXED heuristic disclosure: **PASS WITH LIMITATIONS** (F-06 basis label;
  `complete_search` naming; F-02 false PARTIAL edge).
- No evidence of v2/v3 candidate mixing inside a single execution result or
  cursor; historical report compatibility preserved.
