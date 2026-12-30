# V0.3.4.1 Independent Adversarial Revalidation & Final Stabilization Freeze

**Final Review Verdict: `REVIEW PASSED WITH FINDINGS`**

Reviewed revision: V0.3.4.1 — Complete Correctness Repair, Resource Control &
Evidence Closure (repair manifest 66 entries, verified 0 mismatches).
Review folder: `artifacts/v0.3.4-similarity-correctness-closure/independent-review-v0341-r1/`.
Date: 2026-12-25. Platform: Windows x86-64 GNU.

No production source, test source, fuzz target, historical evidence, external
sample or previous manifest was modified during this review. Only new evidence
inside this review folder was created. Mid-review, at the user's explicit
request, the entire repository (≈20 GB, including `target` and artifacts) was
moved from `C:\Users\Rahim\Documents\Default Project\layertrace` to
`D:\layertrace`; Git branch/HEAD/status and all repair manifest hashes were
preserved (0 mismatches after move). Historical evidence remains intact.

---

## 1. Final Review Verdict

`REVIEW PASSED WITH FINDINGS`: all seven repair findings F-01..F-07 are
resolved within the verified scope; no CRITICAL or HIGH finding remains. Five
review findings are recorded (1 MEDIUM coverage gap, 3 LOW documentation/evidence
hygiene findings, 1 INFO precision note). They do not block freezing V0.3.4.1
for the tested scope, but are documented for the next engineering cycle.

---

## 2. Git and Integrity Status

| Item | Value |
|---|---|
| Branch (baseline/final) | `feature/v0.2-evidence-graph` |
| HEAD | `fc97d1e32ee88b0691fb2b3da16050f8213c58a2` |
| main | `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2` |
| Staged | 0 |
| Tracked modified files | 17 (pre-existing V0.2.x, unchanged) |
| status entries | 50 (unchanged during review) |
| Source/report hashes before/after | identical (`baseline-source-hashes.txt` == `final-source-hashes.txt`) |
| Commit/Push/Merge/Rebase/Reset/Clean/Checkout/Stash | none |

Independent integrity verification (`verify-integrity-review.ps1` →
`f04-integrity-reverification.json`):

- V0.3.3 deliverables manifest (3466 entries): **3,462 checked / 0 mismatches /
  0 missing / 0 unreadable**; 4 manifest-present expected V0.3.4 changed files
  excluded (CLI, corpus.rs, lib.rs, fuzz target). `v032_regressions.rs` is
  **not present** in the V0.3.3 manifest; `v034_filter_v3.rs` is new in V0.3.4.
- Re reproduced old 4-file claim: **3,463 checked / 1 mismatch**
  (`apps/layertrace-cli/src/similarity_cli.rs`).
- Revision 2 manifest protected evidence: **85 checked / 0 mismatches** (6
  expected V0.3.4.1 source changes excluded; reasons recorded).
- Independent-review-r1 manifest: **34 checked / 0 mismatches**.
- V0.3.4.1 repair manifest: **66 checked / 0 mismatches**.
- External corpus: **83 files / 218,378,108 bytes / 0 mismatches / 0 missing**.
- Repair `f04-integrity-correction.json` consistent with independent recompute.

---

## 3. F-01 Work Budget Semantics

Detailed: `f01-work-budget-semantic-review.md`.

- `work_units` is a **deterministic count of charged work already consumed**, not
  reserved work. Charged stages: initial file count; document-frequency token
  scan; kept-token scan; rare-token index insertions; every v2/profile/
  incomplete pair attempt (1 each); full token-index scan; per-row token setup;
  exact `row_increments`; touched pair evaluations (`touched.len()`).
- Reservation `row_increments + (count-i-1)` is checked with `checked_add`
  before modifying counts; if rejected, row increments/evaluation do not run
  and are not charged. The rejected row's setup `tokens.len()` was charged
  because it executed before the reserve check.
- **99,095,839 explanation (512 files × 5,000 shared tokens + 1 unique each):**
  fixed base 7,682,560 (initial 512 + doc-freq 2,560,512 + kept 2,560,512 +
  rare index 512 + full index 2,560,512) + completed rows i=0..36: setup
  5,001×37=185,037 + increments/touched 5,001×18,241=91,223,241 (18,241 pairs
  returned) + rejected row i=37 setup 5,001 = **99,095,839**; next row reserve
  2,370,475 > remaining 909,162 → explicit exhaustion, no increments executed,
  no cap truncation. Independently reproduced exact units/pairs in release probe.
- Boundary matrix (2 files/1 token, total 15 units): budgets 0/1 → units 0,
  exhausted; 2..8 → exhausted with units 2..8; 9..14 → pair (0,1) retained from
  v2 channel with exhausted true (units 9..12/14); budget 15 → complete units
  15 exhausted false; budgets 16..20/u64::MAX → complete units 15. No case had
  `work_units > budget`; cap truncated always false; malformed lengths empty no
  panic; overflow budgets safe.
- **R-01 MEDIUM:** engine-level work-budget-exhausted envelope path
  (`search_corpus_page` PARTIAL/CANDIDATE_WORK_BUDGET/skipped None) is verified
  by static code/validation review only; no executable engine test because
  production work budget is fixed constant with no limits/CLI override.
- **R-04 LOW:** constant comment's work-unit description omits several charged
  token-scan phases; report §5 is broader/accurate.

---

## 4. F-01 Deadline Responsiveness

Detailed: `f01-deadline-review.md`.

- Deadline checked at start, periodic `consume` when `since_check >= 4096`, and
  inside document-frequency, kept-token, rare-token index, full-index loops
  (every 4096 tokens), rare/profile/incomplete pair loops (every 4096 pair
  attempts via consume(1)), row start, row increment precompute (every 4096
  tokens), before row increments, and row increment loop (every 4096 increments).
- Fake-clock unit tests (`v0341_tests`, rerun 3/3 passed) verify immediate
  expiry (work_units=0) and expiry at thresholds 2/4/7/10/11 covering
  document-frequency/index build, kept/full index and inside Jaccard row
  increments; all set deadline_exceeded=true, never work/cap flags, no complete
  result. Production maps deadline_exceeded to `SimilarityError::Timeout`
  (exit 6) after releasing work charge.
- Bounded residual gaps (INFO R-05): touched sort/evaluation ≤4095 pairs and
  final BTreeSet→Vec conversion ≤500k entries have no inner check; bounded and
  followed by post-basis `check_deadline` so over-time operations still return
  Timeout, never COMPLETE.

---

## 5. F-01 Performance Reproduction

Independent release probe (`probe/`, `probe-results.jsonl`,
`f01-independent-performance-results.csv`; built with D:
target, release mode; same input/cap/budget for v2 and v4; single run):

| Case | Files | Shared tokens | Possible | Pair contributions | Cap | v2 ms | v4 ms | v4 pairs | cap trunc | work exhausted | v4 units |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|
| stress_300_1000_all_shared | 300 | 1000 | 44,850 | 44,850,000 | 500,000 | 123.844 | 470.281 | 44,850 | false | false | 46,096,650 |
| stress_512_5000_all_shared | 512 | 5000 | 130,816 | 654,080,000 | 500,000 | 1,093.738 | 2,237.446 | 18,241 | false | **true** | 99,095,839 |
| stress_512_1shared_10unique | 512 | 1 | 130,816 | 130,816 | 500,000 | 6.378 | 12.907 | 0 | false | false | 289,792 |
| low_jaccard_1001_1shared_10unique | 1001 | 1 | 500,500 | 500,500 | 500,000 | 14.893 | 25.477 | 0 | false | false | 1,056,055 |
| cap100_300_1000_all_shared | 300 | 1000 | 44,850 | 44,850,000 | 100 | 132.113 | 273.441 | 100 | **true** | false | 1,201,800 |
| small_budget_300_1000 | 300 | 1000 | 44,850 | 44,850,000 | 500,000 | 128.861 | 0.006 | 0 | false | **true** | 300 |
| small_6_1shared_5unique | 6 | 1 | 15 | 15 | 14 | 0.044 | 0.055 | 0 | false | false | 210 |

Work units and candidate counts match repair evidence exactly; timings differ
modestly (e.g., 300/1000 470.3 vs 489.9 ms; 512/5000 2237.4 vs 2905.6 ms) as
expected single-host single-run variance. No fairness issue found (same token
sets, cap, budget, release build, machine; token sets built before timers).
Repair probe's exact-cap v2 timing was a documented placeholder (v2 not invoked
there); our probe tests cap exact/channel cases directly.

---

## 6. F-02 Candidate Cap Correctness

Detailed: `f02-candidate-cap-review.md`, `f02-regression-results.json`.

- Intermediate overlap map removed; dense per-row `Vec<u32>` counts; rows
  evaluated in deterministic `(i,j)` order; touched sorted unique; v2 channels
  precede Jaccard as documented; BTreeMap/BTreeSet only; no HashMap order effect.
- `add_candidate_pair_v4` deduplicates first, checks `pairs.len() >= cap` before
  inserting new eligible pair, sets `candidate_cap_truncated=true` and stops;
  pairs never exceed cap; truncation is cap-only and independent of work/deadline.
- Row increment safety: exact precompute via same `positions[after..]` slice as
  actual loop; saturating arithmetic; checked reservation; counts reset; no
  out-of-range index path; touched ≤ count-i-1 bound.
- Five cases independently verified: A 1001 low Jaccard → 0 pairs/cap=false
  (units 1,056,055, 25.477 ms); B 32 identical cap495 → 495 pairs/cap=true,
  cap496/497 → 496/false; C 6 files profiles p0,p1,p2,p3,p0,p1 cap14 →
  [(0,4),(1,5)]/cap=false (units 212; old v3 false truncation pinned); D exact
  cap → all pairs/cap=false (6 pairs units101; 496 pairs false); E overflow →
  deterministic first cap pairs, cap=true (cap100/300x1000 →100 pairs,
  units 1,201,800). Cross-channel: v2 fills cap with no extra → cap=false; v2
  fills cap plus later Jaccard eligible → cap=true; duplicate across channels
  stored once; malformed lengths empty with flags false.

---

## 7. F-03 Memory Accounting

Detailed: `f03-memory-review.md`.

- Formula `token_total*4 + format_total + 1024 +
  min(same_format_pairs,500000)*96 + file_count*16` reviewed term by term:
  conservative cover for df map, rare/full token indices, kept vectors,
  profile/format/incomplete maps; candidate BTreeSet+transient Vec 96 B/entry
  (48,000,000 B at cap); dense counts+touched vec 16 B/file; snapshot separately
  accounted. Helper arithmetic saturating; unit test exact value/saturation
  passed. Caller `format_total` uses unchecked sum but parser formats bounded
  (INFO R-05).
- Reserve/release balance: work charge before selector, released unconditionally
  after selector before deadline check and before basis charge; failure drops
  temporary pairs; no double counting at steady state; no unsafe.
- Independent CLI peaks match repair exactly: create **77,761,000 B**, reuse
  **77,763,332 B** (14.48% of 512 MiB). Budget 1 exit 6; tight budget test
  rejects before allocation with empty snapshot dir; exact-peak budget succeeds.
- External Working Set/Private Bytes remain **NOT TESTED**; no hard process-wide
  memory limit claimed; accounting is conservative estimate, not exact bytes.

---

## 8. F-04 Integrity Reverification

`f04-integrity-reverification.json` (independent script, no historical writes):
v033 **3462/0/0/0**, old 4-file claim reproduced **3463/1** (CLI file),
revision2 preserved **85/0**, review-r1 **34/0**, repair manifest **66/0**,
external corpus **83/218,378,108/0**, repair f04 consistent = true.

- **R-02 LOW:** repair docs/correction say "correct 5-file exclusion" but V0.3.3
  manifest contains only 4 of the 5 expected changed files
  (`v032_regressions.rs` absent; `v034_filter_v3.rs` new). Result 3462 is
  correct (3466−4); `corrected_v033_verification.excluded` lists 4 present
  entries with reasons; absent-path explanation should be added to evidence
  prose (no integrity error).

---

## 9. F-05 Fuzz Audit

Detailed: `f05-fuzz-audit.md`, `fuzz-results-independent.json`.

- Repair binary SHA-256 `545e742a12029b3def1a2ab698b29e7041fbe869459ad21424c25430fb252d6a`
  matches repair JSON, D fuzz build target copy; binary mtime after source
  mtimes; contains `layertrace.candidate-filter.v4`, no v3 string. Target calls
  v4/v4_with_work_budget; assertions match corrected semantics.
- Directed seed `candidate-v041-6files-cap14.bin` (141 B, SHA
  `1e76efdd...e950e2`) decodes to 6 PE files, profiles p0,p1,p2,p3,p0,p1, 3
  tokens each, common token `api:tok0` + unique pair → Jaccard 1/5=0.20<0.25,
  expected [(0,4),(1,5)], cap14 no truncation. Seed present in smoke and
  campaign corpora (`directed_seed_present=true` both).
- Independent rerun: smoke 500 runs exit 0, 4.21 s, 0 artifacts; campaign 120 s
  exit 0, 121.21 s, **19,192 execs** (158 exec/s), 0 crashes/timeouts/OOM/
  artifacts (repair run 14,845 execs also verified 0 issues). Directed cap=1
  input executed `-runs=1` exit 0 (exercises cap assertion path).
- Coverage labels: Candidate Cap reachable + directed input verified (campaign
  frequency not instrumented); Work Budget exhaustion covered by target tiny
  budget=1; Deadline interruption **NOT COVERED by fuzz** (unit fake-clock only);
  high DF & low Jaccard covered by directed seed; cross-channel overlap not
  measured by campaign (unit test covers dedup); empty inputs handled.
- Platform Windows x86-64 GNU only; no Linux/ASan/MSVC claim; short campaign not
  proof of absence of all defects.

---

## 10. F-06 Filter Identity and Compatibility

Detailed: `f06-version-identity-review.md`.

- Production filter v4 (`layertrace.candidate-filter.v4`), basis
  `INDEXED_V4_EVIDENCE_BLOCKS`; Complete unchanged. Real indexed CLI:
  completeness/basis/filter/exhaustive/work fields coherent; real complete
  exhaustive_search=true 1291 pairs.
- Historical v2/v3 results accepted only with `INDEXED_V2_EVIDENCE_BLOCKS`;
  cross-pairing rejected by test/validation. Historical report seeds v032/v033
  report exit 0; CLI v032 3/3, v033 4/4 passed.
- `exhaustive_search`: Some(true) only fully evaluated COMPLETE, Some(false)
  INDEXED/partial, None historical; matches actual behavior. `complete_search`
  documented as declared-basis complete (INDEXED not exhaustive).
- Independent CLI: v4 snapshot CREATED exit0 (116.27s) / REUSED exit0 (36.14s),
  15,545,916 B; v2 snapshot (hash 13493b84…) exit4 version mismatch hash
  unchanged; v3 snapshot (hash 926bb740…) exit4 version mismatch hash unchanged;
  archived v3 cursor exit4 InvalidCursor filter version mismatch; memory budget1
  exit6. Query identity includes basis+filter v4; snapshot validation requires
  v4. SHA-256 unkeyed not MAC; symlink CLI NOT TESTED; concurrent unsupported.

---

## 11. COMPLETE / INDEXED Contract

Detailed: `complete-indexed-contract-review.md`.

- COMPLETE independent of v2/v3/v4 (source path returns CandidateBasis::Complete
  without filter calls; all same-format pairs enumerated); real 1,291 pairs,
  compiler 120/120, exhaustive_search=true, work_units=0; truncation/timeout
  never reported complete.
- INDEXED v4 heuristic; real 820 candidates/820 evaluated/471 skipped/reduction
  36.48%/positive 137/137/high 7/7/same-origin 36/36; `complete_search=true`
  `exhaustive_search=false`, no cap/work/deadline stop. Fields consistent.
- Work-budget-exhausted envelope propagation static verified, executable test
  gap R-01 MEDIUM. No contradictory state found.

---

## 12. Dataset Recalculation

`dataset-recalculation.json` independently reran all 11 datasets with v2/v3/v4
against exhaustive comparison: **0 metric differences** vs repair evaluation.
Key values (v4): real 820/1291 (137/137, 7/7, 36/36); real PE 327/595; real ELF
427/630; real Mach-O 66/66; synthetic PE 509/780 (162/162); synthetic ELF
152/780 (152/780, **628 positives missed**, max skipped 0.61); synthetic
Mach-O 780/780; expanded PE 1155/2775 (194/194); expanded ELF 924/2850
(303/867, **564 positives missed**); expanded Mach-O 1326/1326; compiler
diversity 120/120 (91/91, 38/38, same-origin 120/120). All cap/work/deadline
flags false; work units match repair. ELF limitations preserved and not hidden;
no Ground Truth changed.

---

## 13. Scoring and Historical Regression

- V0.3.3 manifest check (3,462 entries 0 mismatch) covers fingerprint.rs,
  normalize.rs, compare.rs, similarity.rs, limits.rs, snapshot.rs, memory.rs —
  unchanged; no weight/normalization/scoring/comparison-id changes.
- Historical fixtures/tests: similarity crate 77/77, CLI v032 3/3, CLI v033
  4/4, workspace 50 suites 418 passed/0 failed/3 ignored; report seeds exit 0.
- Dataset exhaustive denominators/order/scores match repair evaluation 0 diffs.

---

## 14. Test Reproducibility

Detailed: `test-results.log`, `tests/*.log`.

- Relocation note: after user moved repo to D:, first test attempt on moved
  `target` cache failed because cached binaries embed C: absolute paths
  (`*.stale-moved-target.log`); no old cache deleted/cleaned; fresh
  `CARGO_TARGET_DIR=D:\v0341-review-cargo-target` reruns passed.
- Authoritative reruns: v0341 unit 3/3 exit0 74.5s; v0341_filter_v4 8/8 exit0
  16.9s; similarity crate 11 suites 77/0/0 exit0 103.2s; CLI v032 3/3 exit0
  88.8s; CLI v033 4/4 exit0 6.0s; workspace 50 suites 418/0/3 exit0 298.1s.
- Dataset eval exit0 241.2s 0 diffs; probe release build 43.9s; CLI validation
  and fuzz independent runs pass. Toolchain rustc/cargo 1.100.1 Windows GNU.

---

## 15. Claims Audit

Full table: `claims-audit.csv` (30 rows). Summary:

| Status | Count | Notes |
|---|---:|---|
| VERIFIED | 22 | Work budget definition/99,095,839 decomposition, F-01 deadlines, F-02 cases A–E, memory peaks/formula, F-04 corrected counts/preservation, snapshot/cursor, F-05 seed/binary/campaign, F-06 metadata/identity, COMPLETE/INDEXED, dataset recalculation, historical regression, tests, F-07 values, NOT TESTED disclosures |
| VERIFIED WITH LIMITATIONS | 4 | F-01 timing variance; work-budget engine envelope static-only (R-01); F-03 saturating wording (R-05); F-04 5-file wording (R-02) |
| NOT TESTED | 1 | External WS/Private Bytes and symlink CLI explicit NOT TESTED row (C27) |
| CONTRADICTED | 2 | Relocation script paths/overwrite risk (R-03, C28); work-unit comment scope (R-04, C29) |
| CONTRADICTED WITH LOW IMPACT | 1 | "All estimates saturating" wording (R-05, C30) |

No claim about real/synthetic recall, COMPLETE independence, version identity,
snapshot rejection, memory peaks or work-unit counts was contradicted. The
two contradicted claims concern new-review environment/script/code-comment
precision (R-03/R-04); the low-impact one concerns bounded format arithmetic
wording (R-05).

---

## 16. Remaining Findings

| ID | Severity | Summary | Blocks freeze? |
|---|---|---|---|
| R-01 | MEDIUM | Engine-level work-budget-exhausted PARTIAL envelope path untested executably; work budget fixed/non-injectable in limits/CLI (static review only) | No; recommend test knob/integration test next |
| R-02 | LOW | F-04 "5-file exclusion" wording vs V0.3.3 manifest containing 4 of 5 expected files (v032_regressions absent; JSON excluded list 4); counts 3462/0/0 correct | No |
| R-03 | LOW | Repair scripts/docs hardcode C:\ root and write into historical repair evidence; after relocation to D: commands need path changes, rerun risks overwriting evidence | No; review scripts separate |
| R-04 | LOW | Work-unit comment narrower than actual charged phases; rejected-row setup included in 99,095,839 not documented | No |
| R-05 | INFO | `format_total` unchecked sum (bounded formats); bounded deadline gaps in touched evaluation/final Vec conversion; external WS NOT TESTED | No |

No CRITICAL or HIGH findings. Detailed repro/evidence/impact/next action in
`findings.json`.

---

## 17. Exact Evidence Paths

Under `artifacts/v0.3.4-similarity-correctness-closure/independent-review-v0341-r1/`:

- `V0341_INDEPENDENT_FINAL_REVIEW.md` (this report)
- `baseline-git-state.txt`, `final-git-state.txt`, `baseline-source-hashes.txt`, `final-source-hashes.txt`
- `f01-work-budget-semantic-review.md`, `f01-deadline-review.md`, `f01-independent-performance-results.csv`
- `f02-candidate-cap-review.md`, `f02-regression-results.json`
- `f03-memory-review.md`
- `f04-integrity-reverification.json`, `verify-integrity-review.ps1`
- `f05-fuzz-audit.md`, `fuzz-results-independent.json`, `fuzz/`, `run-fuzz-review.ps1`
- `f06-version-identity-review.md`
- `complete-indexed-contract-review.md`
- `dataset-recalculation.json`, `dataset-recalculation.log`
- `historical-compatibility-results.json`, `validation/`
- `claims-audit.csv`, `findings.json`, `test-results.log`, `integrity-report.json`
- `probe/`, `probe-main.rs`, `probe-results.jsonl`, `probe/build.log`
- `tests/` (including `*.stale-moved-target.log` relocation artifacts and authoritative logs)
- `manifest.sha256` (covers review outputs excluding itself; probe target build cache excluded because stored at D:\v0341-review-probe-target, outside evidence)

---

## 18. Confirmation of Source and Evidence Preservation

- No production source, test source, or fuzz target was modified during this
  review (baseline-source-hashes == final-source-hashes; tracked diff unchanged
  at 17 pre-existing V0.2.x files; staged 0).
- No historical artifact, manifest, fixture, seed, corpus or external sample was
  modified or overwritten. Repair manifest 66/0; review-r1 manifest 34/0;
  revision2 preserved 85/0; v033 3462/0/0; samples 83/218,378,108/0.
- No commit/push/merge/rebase/reset/clean/checkout/stash; no tool/dependency
  installation; no network downloads.
- The only repository location change was the user-requested move to
  `D:\layertrace` (whole repo including Git/artifacts preserved).
- No V0.3.5/V0.4.0 work started.

---

## Final Answer

**Has the review proven V0.3.4.1 to be a stable foundation that can be frozen
within the tested scope, or does a blocking problem remain?**

**Yes — V0.3.4.1 is proven stable within the tested scope (Windows x86-64 GNU)
and can be frozen with the documented limitations and findings.** All seven
original repair findings are verified resolved; no CRITICAL or HIGH finding
remains; work budget semantics including 99,095,839 are understood and
reproduced; deadline coverage, candidate cap cases, memory accounting,
integrity correction, v4 filter identity, snapshot/cursor isolation,
COMPLETE/INDEXED contract and 11-dataset metrics are independently verified.
Residual findings R-01..R-05 are MEDIUM/LOW/INFO (engine work-budget envelope
test gap, wording/listing precision, script path/overwrite hygiene, comment
precision, bounded gaps/NOT TESTED external metrics) and do not block freezing
the tested scope. Final engineering decision remains with the next review.
