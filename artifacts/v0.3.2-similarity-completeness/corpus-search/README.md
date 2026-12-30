# V0.3.2 Corpus Search Completeness

## Candidate modes

| Mode | Candidate basis | Candidate filter version | Timeout behavior | Purpose |
|---|---|---|---|---|
| `COMPLETE` | every same-format pair in deterministic `(path_i, path_j)` ordinal order | `complete.enumeration.v1` | strict (timeout error) | reference mode; no candidate filtering |
| `INDEXED` | candidate-filter v2 evidence blocks | `layertrace.candidate-filter.v2` | strict | candidate reduction with measured recall vs COMPLETE |
| `BOUNDED` | same candidate-filter v2 basis | `layertrace.candidate-filter.v2` | graceful partial page after >=1 evaluation in a new batch | resource-bounded search with continuation cursor |

`search_corpus(...)` is a backwards-compatible wrapper around `COMPLETE` mode
with strict timeout and the first page; it never silently applies a candidate
filter. `select_candidate_pairs(...)` (legacy v1) remains exported for
historical regression/fuzz coverage.

## Candidate-filter v2 predicate (same-format pairs only)

1. Share a rare evidence token whose within-format document frequency is
   `<= max(3, ceil(25% of same-format indexed files))`. Evidence tokens are
   normalized section descriptors (`desc:*`), import libraries (`lib:*`),
   imported functions (`api:*`), exports (`exp:*`), content chunk hashes
   (`chunk:*`) and the bounded empty-surface fallback tokens. **Section names
   (`name:*`) are never evidence tokens.**
2. OR share the same structural profile bucket: sorted normalized section
   descriptors + architecture/bits/endianness, or the empty-surface fallback
   profile when no sections/content/symbols exist.
3. OR either file has an incomplete feature surface: parser notes
   (`sections_truncated`, `imports_truncated`, `symbols_truncated`,
   `mach_o_import_functions_not_parsed`, `mach_o_exports_not_parsed`) or
   content coverage `SAMPLED`/`PARTIAL`. This prevents dropping candidates
   because a property was unavailable or sampled.

Candidate enumeration is hard-bounded by `HARD_MAX_CANDIDATE_PAIRS = 500,000`
with explicit `candidate_enumeration_truncated` + `CANDIDATE_ENUMERATION_CAP`
if exceeded. No unbounded pair/chunk collection is used; COMPLETE pairs are
enumerated lazily by ordinal.

## Measured results (V0.3.1 dataset reused unchanged: 83 files, 1,291 same-format pairs)

- Pre-fix baseline: 1,291 candidates, reduction 0%, all section-name driven.
- V0.3.2 INDEXED: **820 candidates / 1,291 comparable (candidate recall 63.52%,
  reduction 36.48%)**; 471 pairs skipped by filter; max skipped score 0.4220.
  - Same-origin variants: **36/36** candidate recall 100%.
  - High-score >= 0.75 pairs (v2 scores, 7 total): **7/7** recall 100%.
  - False-negative candidates: **0**.
  - Per format: PE 327/595 (45.0% reduction; high 4/4), ELF 427/630 (32.2%;
    high 2/2), Mach-O 66/66 (0%; high 1/1) because all Mach-O files carry
    unavailable imports/exports parser notes and are kept in the safety bucket.
  - Search time in harness 10.42 s (includes full re-index/fingerprint) vs
    COMPLETE 2-page 21.99 s; pure candidate selection 267.5 ms; direct
    exhaustive comparison reference 1,291 pairs 2,391.6 ms (1.852 ms/pair).
- Fixture corpus (36 inputs, 30 indexed, 6 excluded): COMPLETE 282/282
  comparable pairs, 0 diffs vs direct reference; INDEXED 115/282 (59.2%
  reduction), high-score 107/107, zero-section and empty-section pairs both
  candidates, engine matches pure filter.

## Accounting stages (no conflation of `matches`)

`input_files` -> `indexed_files` + `excluded_files`; `total_pairs_all_input_files`
= C(input,2); `indexed_unordered_pairs` = C(indexed,2);
`possible_comparable_pairs` = same-format indexed pairs;
`candidate_pairs_available` (mode basis, before batch budget);
`pairs_evaluated_in_batch` / `pairs_unexamined_in_batch`;
`pairs_evaluated_in_session` / `pairs_unexamined`;
`matching_pairs_in_evaluated_batch` (meets `min_score` or exact identity);
`displayed_pairs`; `remaining_matching_pairs_in_batch`;
`search_truncation_reasons` vs `display_truncation_reason`.

Legacy fields remain for schema v1 compatibility and describe the evaluated
batch/page (`candidate_pairs == pairs_evaluated`, `total_matches ==
matching_pairs_in_evaluated_batch`, `matches` is the page).

## Cursor and pagination

- Cursor token: `ltc1.<hex(JSON payload)>.<sha256(payload)>`, max 8192 bytes,
  includes snapshot id, query id, candidate count/list-truncated flag, batch
  start/end actual evaluated range, match offset, pages/matches emitted.
- Snapshot id hashes walked file observations (path,size), indexed entries
  (path, sha256,size, format, raw+normalized fingerprint hashes) and skipped
  count/sample. Any file add/remove/change invalidates cursors with
  `STALE_CURSOR`.
- Query id hashes mode, candidate basis/filter version, snapshot, threshold
  (micros), algorithm/fingerprint versions and all effective limits except
  page size (`max_results`), so changing page size across pages is allowed but
  changing threshold/mode/cap/filter/limits is rejected with `INVALID_CURSOR`.
- Cursors advance only over matching page offsets within the evaluated batch,
  then over the next unevaluated candidate batch; no pair is duplicated or
  skipped. Deterministic rank order uses score (micros), exact identity,
  artifact digests, paths.
- Cursor validation tests: valid roundtrip, repeated page identical, invalid
  format, tampered checksum, different corpus, different threshold, different
  mode, file modified, file deleted = 8/8 correct (all stale/invalid rejected).
- Fixture proof: COMPLETE 6 pages page size 50 -> 282/282 pairs; COMPLETE cap
  50/page 20 -> 17 pages -> 282/282 pairs; BOUNDED indexed cap 20 -> 6 pages
  -> 115/115 candidates, no duplicates, final page `COMPLETE`.

## Cap=50 truncation transparency

| | Pre-fix V0.3.1 | Post-fix V0.3.2 COMPLETE cap 50 | Post-fix V0.3.2 INDEXED cap 50 |
|---|---|---|---|
| Candidate basis available | 1,291 (legacy) | 1,291 | 820 |
| Evaluated in first batch | 50 | 50 | 50 |
| Unexamined | 1,241 | 1,241 | 770 |
| Unexamined same-origin variants | 36/36 | 36 (all visible/enumerable) | 36 (all visible/enumerable) |
| Unexamined high-score >=0.75 | 4/4 | 7 (all visible/enumerable, v2 scores) | 7 |
| First unexamined pair identity | NOT VISIBLE | visible (`candidate_ordinal=50`, paths, digests) + 16-pair sample | visible + 16-pair sample |
| Continuation | none | cursor (page pages first, then candidate batch) | cursor |
| Exit code | 0 with aggregate flags | 2 + explicit stderr/JSON/human partial notice | 2 |

With `--limit 5`, page 1 returns `NEXT_PAGE` (45 matches of the evaluated batch
remain); exhausting those pages yields `NEXT_CANDIDATE_BATCH`. This is
deliberate display/batch separation. Fixture continuation recovers every pair.
Full real-corpus continuation to the last page was not executed end-to-end
because each page re-verifies the full snapshot (documented limitation).

## Files

- `exhaustive-results/`: `complete-vs-reference.json`, real page1/page2,
  fixture complete, `corpus-arithmetic-v032.json`.
- `candidate-results/`: real indexed result + `candidate-filtering-real-v032.json`,
  fixture indexed + `candidate-filtering-fixture-v032.json`.
- `pagination/`: fixture complete pages, fixture cap continuation, bounded
  indexed continuation, cursor validation results, real cap50 page1 COMPLETE
  and INDEXED, summary.
- `truncation/`: `cap50-post-fix-comparison.json`,
  `truncation-accounting-matrix.json`.
