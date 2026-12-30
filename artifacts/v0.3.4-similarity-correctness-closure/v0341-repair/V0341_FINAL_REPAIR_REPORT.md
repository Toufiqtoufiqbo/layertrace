# V0.3.4.1 Final Repair Report

**Verdict: `REPAIR PASSED WITH LIMITATIONS`**

Full engineering report: `docs/V0.3.4.1_CORRECTNESS_RESOURCE_CONTROL_REPAIR.md`.
All evidence is under `artifacts/v0.3.4-similarity-correctness-closure/v0341-repair/`.
No commit, push, merge, rebase, reset, clean, checkout or stash was executed.

## 1. Baseline / Git

- Branch: `feature/v0.2-evidence-graph`
- HEAD: `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`
- main: `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`
- Staged: 0; tracked modified files: 17 (pre-existing V0.2.x, unchanged)
- Baseline status entries: 49; final: 50 (only new untracked `docs/V0.3.4.1_CORRECTNESS_RESOURCE_CONTROL_REPAIR.md`; all other status lines identical).
- Baseline files: `baseline-git-state.txt`, `baseline-source-hashes.txt`; final: `final-git-state.txt`, `final-source-hashes.txt`.

## 2. Findings Resolution

| Finding | Original Severity | Final Status | Evidence |
|---|---|---|---|
| F-01 | HIGH | RESOLVED | f01-deadline-tests.log; f01-work-budget-test.log; f01-performance-results.csv; f01-probe-raw.jsonl |
| F-02 | HIGH | RESOLVED | f02-candidate-cap-regressions.log; f05-fuzz-regression.log; f01-probe-raw.jsonl |
| F-03 | MEDIUM | RESOLVED WITH LIMITATION (estimate, not exact bytes) | f03-memory-accounting-results.json; f03-memory-regression.log |
| F-04 | MEDIUM | RESOLVED | f04-integrity-correction.json; verify-integrity-v0341.ps1 |
| F-05 | MEDIUM | RESOLVED | f05-fuzz-regression.log; fuzz-results.json; new seed candidate-v041-6files-cap14.bin |
| F-06 | MEDIUM | RESOLVED | f06-metadata-compatibility.log; snapshot-cursor-compatibility.json |
| F-07 | LOW | RESOLVED | f07-documentation-corrections.csv; f07-recomputed-values.json; correction addendum in docs/V0.3.4.1... |

## 3. Key Results

- **F-01:** default work budget 100,000,000 units; deadline checks inside index/loop/row phases (fake-clock deterministic tests). Release probe: 300 files/1000 tokens v2 120.686 ms vs v4 489.941 ms complete (44,850 pairs, 46,096,650 units); 512 files/5000 tokens bounded at 99,095,839 units/2,905.566 ms with `work_budget_exhausted=true`, `cap_truncated=false`, 18,241 partial pairs; 1001-file low-Jaccard 26.058 ms, 0 pairs, no false truncation.
- **F-02:** no intermediate overlap map; dense row counts; cap only on eligible pairs. 1001 low Jaccard→0/false; 32 identical cap495→495/true; cap496/497→496/false; 6-file cap14 profiles→[(0,4),(1,5)]/false; cap100/300→100/true.
- **F-03:** accounted peaks 77,761,000 B create / 77,763,332 B reuse (14.48% of 512 MiB); budget 1 exit 6; tight budget rejects before candidate allocation, no leftovers; exact-peak reuse succeeds; external Working Set/Private Bytes NOT TESTED; no hard process limit.
- **F-04:** old claim reproduced 3,463 checked / 1 mismatch (CLI file); corrected 5-file exclusion 3,462 / 0 / 0 / 0; revision2 preserved 85/0; review-r1 manifest 34/0; external samples 83 / 218,378,108 B / 0.
- **F-05:** full workspace 50 suites 418 passed / 0 failed / 3 ignored; similarity crate 77 passed; v4 tests 8 passed; fuzz 500-run smoke (4.37s, 0 artifacts) + 120s campaign 14,845 execs, 122 exec/s, 0 crashes/timeouts/OOM/artifacts; binary SHA-256 `545e742a12029b3def1a2ab698b29e7041fbe869459ad21424c25430fb252d6a` contains v4.
- **F-06:** filter v4, basis `INDEXED_V4_EVIDENCE_BLOCKS`, `exhaustive_search` explicit; real INDEXED 820/820 skipped471 complete_search=true exhaustive=false; COMPLETE 1,291 exhaustive=true; v4 snapshot CREATED/REUSED 15,545,916 B; old v2/v3 snapshots rejected exit4 hashes preserved; archived v3 cursor rejected exit4 InvalidCursor filter mismatch; historical reports readable.
- **F-07:** chunks min6/max23/mean9.80; desc Jaccard skipped >=0.50 0.1600–0.8947 (n64), >=0.75 0.7143–0.8947 (n26); kept rare kinds chunk-only13 / chunk+desc8 / desc-only6; historical V0.3.4 doc untouched, addendum added.

## 4. Dataset Evaluation

v4 metrics are identical to v3 across all 11 datasets with no cap/work/deadline exhaustion:
real 820/1,291 (137/137, 7/7, 36/36), synthetic PE 509/780 (162/162), synthetic
ELF 152/780 (152/780, 628 skipped), synthetic Mach-O 780/780, expanded PE
1,155/2,775 (194/194), expanded ELF 924/2,850 (303/867, 564 skipped), expanded
Mach-O 1,326/1,326, compiler diversity 120/120 (91/91, 38/38, same-origin
120/120). Full table: `filter-evaluation-after-repair.json`.

## 5. Remaining Limitations

Synthetic ELF recall limitation; compiler-family diversity BLOCKED (only GCC
16.2.0/GNU binutils 2.47/rustc); memory estimate not exact bytes and external
process metrics NOT TESTED; unkeyed SHA-256 snapshot/cursor digests, symlink CLI
NOT TESTED, no concurrency support; Windows x86-64 GNU scope only; historical
V0.3.4 report retained unedited with correction addendum.

## 6. Notes

Initial workspace test attempt failed linking on full C: drive; preserved as
`workspace-tests-attempt1-diskfull.log`; rerun with `CARGO_TARGET_DIR=D:\v0341-cargo-target`
passed with 50 suites / 418 passed / 0 failed / 3 ignored. No repository source
was modified to recover; C: build cache was not cleaned.
