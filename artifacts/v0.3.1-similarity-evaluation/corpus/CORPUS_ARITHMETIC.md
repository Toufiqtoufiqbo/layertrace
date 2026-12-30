# V0.3.0 Corpus Arithmetic — Clarification and Post-Fix Verification

Source of V0.3.0 claims:
`docs/V0.3.0_SIMILARITY_EVALUATION.md` and
`artifacts/v0.3.0-similarity-engine/corpus-manifests/corpus-search-result.json`
(generator called `search_corpus(..., min_score=0.5, max_results=Some(20))`).
Verification and post-fix run: `corpus/v030-corpus-arithmetic.json`,
`candidate-filtering/v030-fixture-search.json`,
`baseline/pre-fix-results/corpus/v030-corpus-arithmetic.json`.

| Metric | Value | Explanation |
|---|---:|---|
| `input_files` | 36 | All files under `fingerprint-fixtures/` |
| `valid_indexed_files` | 30 | PE 24, ELF 3, Mach-O 3 |
| `excluded_files` | 6 | 4 malformed (2 PE, 1 ELF, 1 Mach-O) + 2 unsupported = 6 |
| `possible_pairs` — all input files, ignoring validity/format | **630** | C(36,2) = 630; this was the V0.3.0 denominator claim |
| `possible_pairs` — indexed files only, ignoring format | **435** | C(30,2) = 435 (includes cross-format pairs that can never be scored) |
| `possible_pairs` — indexed **comparable same-format** pairs | **282** | C(24,2) + C(3,2) + C(3,2) = 276 + 3 + 3 = 282 |
| `candidate_pairs` | **195** baseline / **196** post-fix | Pairs selected by candidate filter; post-fix adds the zero-section pair |
| `evaluated_pairs` | **195** baseline / **196** post-fix | All candidates evaluated (no `pairs_truncated`) |
| `skipped_pairs_by_candidate_filter` | **87** baseline / **86** post-fix | Comparable pairs not selected as candidates |
| `matched_pairs` at `min_score=0.5` | **139** baseline / **140** post-fix | Candidate comparisons with overall score >= 0.5 or exact identity |
| `displayed_results` | **20** in V0.3.0 artifact / **50** default post-fix | V0.3.0 generator explicitly requested `max_results=20`; default CLI/library limit is 50 (matches_truncated=true in both) |

## Denominator correction

- 630 = C(36,2) is the count over **all input files**, including the 6 that
  are excluded before indexing. It is not the number of comparable pairs.
- 435 = C(30,2) is the unordered-pair count over indexed files, but it counts
  cross-format pairs (PE/ELF/Mach-O) that the engine never scores.
- The correct denominator for candidate recall / exhaustive comparison is
  **282 = C(24,2) + C(3,2) + C(3,2)** same-format pairs among indexed files.
- Consequently V0.3.0's sentence "195 candidate pairs from 630 possible pairs"
  mixed an all-input denominator with an indexed-comparable numerator:
  - 195 / 630 = 30.95% (invalid comparison denominator for the numerator),
  - 195 / 435 = 44.83% (still includes cross-format impossible pairs),
  - 195 / 282 = 69.15% (correct baseline candidate share of comparable
    pairs; post-fix 196 / 282 = 69.50%).
- No candidate count bug produced 630 vs 435; the search engine never pairs
  excluded files or different formats. The issue was the report denominator
  label.
- V0.3.0 `matches_shown=20` came from the generator's explicit `limit=20`;
  default `max_results` is 50. Both are bounded and flags report truncation.

## Exhaustive candidate recall on the V0.3.0 fixture set

All 282 comparable pairs were exhaustively compared (`overall_score` from
`compare_fingerprints`):

- High-score pairs (`overall_score >= 0.75`): **107**.
- Baseline candidate-selected high-score pairs: **106 / 107 (99.07%)**;
  missed pair: `zero-sections-a.exe` vs `zero-sections-b.exe`, score
  **1.000000** (exact identity false). Both have zero sections, no imports/
  exports and no content chunks, so candidate token sets were empty and
  candidate filtering could never pair them. This is a proven recall defect.
- Post-fix candidate tokens include
  `empty_surface=1`, `empty_surface:format=PE`, `empty_surface:arch=x86-64`,
  `empty_surface:bits=64`, `empty_surface:endian=little`,
  `empty_surface:entry_present=false`; the pair becomes candidate #196.
- Post-fix exhaustive high-score recall: **107 / 107 (100%)**; total matches
  at min_score 0.5 are 140 (139 + the recovered pair).

## Real-world corpus candidate arithmetic

| Metric | Value |
|---|---:|
| input files / valid indexed / excluded | 83 / 83 / 0 |
| total unordered pairs all files | 3,403 |
| comparable same-format pairs | 1,291 (PE 595 + ELF 630 + Mach-O 66) |
| candidate pairs post-fix | 1,291 |
| evaluated pairs | 1,291 |
| skipped pairs | 0 |
| candidate recall (all comparable) | 100% |
| same-origin variant recall | 36 / 36 (100%) |
| high-score (`>=0.75`) recall | 4 / 4 (100%) |
| reduction vs exhaustive same-format | **0.0%** |

On the real corpus every same-format pair shares at least one standard
section-name/descriptor token (e.g. `.text`, `.data`, `.rodata`, `__TEXT`,
`__text`), so candidate filtering did not reduce comparison work at all,
though it did eliminate all cross-format pairs (2,112 of 3,403) and all
cross-split/unusable content. This is an honest performance limitation, not
a correctness failure; the hard `max_candidate_pairs` cap (default 50,000)
bounds worst-case work. With `max_candidate_pairs=50`, 50 pairs were
evaluated, `pairs_truncated=true`, `matches_truncated=true`, and 1,241 full
candidates were lost, including all 36 same-origin variants and all 4
high-score pairs; the truncation flags are present in JSON and human CLI
output, though the engine does not list which specific pairs were lost
(`candidate-filtering/cap-behavior.json`).
