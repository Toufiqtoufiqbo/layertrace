# V0.3.1 Defects Proven, Fixes and Regression Evidence

Baseline (pre-fix) results are preserved under
`baseline/pre-fix-results/` with hashes in
`checksums/pre-fix-results.sha256`; baseline working-tree source hashes are
in `checksums/baseline-working-tree.sha256`.

## Defect 1 — Candidate filtering missed structurally identical zero-section binaries (confirmed)

- **Severity:** recall correctness (silent omission from corpus search).
- **Baseline evidence:** V0.3.0 fixture corpus exhaustive comparison:
  107 same-format pairs with overall score >= 0.75; candidate filter found
  106 (99.07%). Missed pair: `zero-sections-a.exe` vs `zero-sections-b.exe`
  with structural score **1.000000**, exact identity false. Both files have
  zero sections, no imports/exports, no content chunks; `candidate_tokens()`
  was empty, so the inverted index could never pair them.
  Baseline files: `baseline/pre-fix-results/candidate-filtering/
  v030-fixture-search.json`, `baseline/pre-fix-results/corpus/
  v030-corpus-arithmetic.json` (candidate pairs 195, total matches 139).
- **Fix (post-baseline):** in `FeatureTokens::candidate_tokens`, when the
  normal section/import/export/content token set is empty, add scoped coarse
  metadata fallback tokens (`empty_surface=1`,
  `empty_surface:format=...`, `arch=...`, `bits=...`, `endian=...`,
  `entry_present=...`). Only other empty-surface binaries can share them, so
  unrelated files are not broadened into candidates. No fingerprint format,
  comparison algorithm, weight, limit or JSON schema changed.
- **Regression test:** `crates/similarity/tests/v031_regressions.rs`
  `zero_section_pe_pair_has_fallback_candidate_tokens_and_is_found`
  (builds two zero-section PEs, verifies non-empty fallback tokens, score
  1.0, corpus search candidate/evaluated/total/matches = 1 and result valid).
- **Post-fix verification:** zero-section pair becomes candidate #196;
  fixture candidates 196, evaluated 196, total matches at min_score 0.5 = 140,
  high-score recall **107/107 (100%)**, `zero_section_pair_is_candidate_after_fix=true`
  (`corpus/v030-corpus-arithmetic.json`). Real 83-file corpus unaffected
  (all 1,291 pairs already candidates).

## Defect 2 — Candidate filtering was not fuzzable/testable in isolation (testability gap)

- **Baseline evidence:** `fuzz/fuzz_targets/similarity.rs` covered
  fingerprinting, normalization, comparisons, serialization, graph and
  limits, but had no candidate-filtering code path; candidate pair selection
  was embedded in filesystem-dependent `search_corpus`.
- **Fix:** extracted deterministic `select_candidate_pairs(formats,
  candidate_tokens, max_candidate_pairs) -> (Vec<(usize,usize)>, bool)` in
  `crates/similarity/src/corpus.rs`; `search_corpus` calls it with identical
  semantics (verified by replicated candidate counts matching engine output
  in candidate evaluation). Exposed for fuzzing/regression.
- **Regression/fuzz tests:** `select_candidate_pairs_is_same_format_
  deterministic_and_bounded` verifies same-format restriction, deterministic
  sorted output, cap truncation, subset property, and mismatched-length
  safety. Fuzz target now fuzzes candidate filtering (same-format, cap,
  determinism, subset, mismatch safety) and asserts non-empty bounded
  candidate tokens for every valid fingerprint; new seed
  `fuzz/seeds/similarity/pe-zero-sections.bin` covers the regression class.
- **Post-fix fuzz:** 300 s campaign, 76,747 executions, 0 crashes/timeouts/
  OOM, coverage `cov=5041 ft=7793` (up from baseline target surface), 1,862
  new corpus entries (`fuzz/similarity-fuzz-results.json`).

## Documentation/analysis findings (not code behavior changes)

- **V0.3.0 corpus arithmetic erratum:** 630 possible pairs was C(36,2) over
  all input files; the comparable indexed denominator is 282 same-format
  pairs (C(30,2)=435 includes cross-format pairs). V0.3.0 displayed 20
  matches because its generator passed limit=20; default limit is 50.
  Correction table in `corpus/CORPUS_ARITHMETIC.md`. V0.3.0 docs/artifacts
  were preserved unmodified.
- **V0.3.0 threshold calibration caveat:** 0.75 was a synthetic working
  threshold; real same-origin variants score 0.420–0.813 and at 0.75 recall
  is 0 on held-out variants while ROC-AUC is 0.959–1.0. No weights/threshold
  were tuned on held-out test; range/weights left unchanged.
- **Candidate filtering real-world reduction = 0%:** all 1,291 same-format
  real pairs shared standard section-name/descriptor tokens; recorded as a
  performance limitation, not patched with an unproven heuristic in V0.3.1.
- **Content sample cap and short-section effects:** files differing only
  after the 1 MiB sampled window score content 1.0; a short (<256 B) section
  with completely different bytes scores content 0.0 while overall can be
  0.75 if all other components match. Documented in evaluation/robustness
  reports; not silently normalized away.

## Final verification status

- Regression tests: 2/2 passed; full workspace after fix: 43 suites,
  **371 passed, 0 failed, 3 existing ignored** (exit 0).
- CLI reliability: 26/26 passed.
- Graph integration checks: all passed.
- Fuzz 300 s: PASSED (0 crash/timeout/OOM).
- Prior V0.3.0 artifacts and docs byte-identical to baseline; prior
  reports/old binaries/seeds unchanged (see final integrity manifest).
