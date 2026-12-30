# F-05 Fuzz Target and Campaign Audit

Reviewed: `fuzz/fuzz_targets/similarity.rs`, `fuzz/seeds/similarity/*`,
`v0341-repair/fuzz/*`, independent rerun in `independent-review-v0341-r1/fuzz/*`.

## Source-to-binary correspondence

- Repair fuzz binary `v0341-repair/fuzz/similarity-v0341.exe`:
  SHA-256 `545e742a12029b3def1a2ab698b29e7041fbe869459ad21424c25430fb252d6a`,
  36,152,373 B. Matches `v0341-repair/fuzz-results.json` and the D: fuzz build
  target binary `D:\v30fuzz-v033\x86_64-pc-windows-gnu\release\similarity.exe`.
- Binary mtime 2026-12-25T08:30:53-08:00 is after source mtimes
  (`fuzz_targets/similarity.rs` 07:39:31, `corpus.rs` 07:45:43) and build log
  08:30:54; binary contains `layertrace.candidate-filter.v4` at ASCII offset
  5,414,393 and does **not** contain `layertrace.candidate-filter.v3`.
- Target now imports/calls `select_candidate_pairs_v4` and
  `select_candidate_pairs_v4_with_work_budget`; no legacy v3 assertions remain
  (grep confirms no v3 calls in target body; only historical constants remain
  in library for compatibility).

## Assertion semantics review

Target section 2c verifies for inputs: deterministic repeated outcome equality;
`work_units <= DEFAULT_CANDIDATE_WORK_BUDGET`; no deadline; pairs ≤ cap;
same-format and strictly sorted unique pairs; `candidate_cap_truncated ⇒
pairs.len() == cap` (proved invariant of `add_candidate_pair_v4`); no deadline;
unbounded v4 contains outcome pairs; exact equality when neither cap-truncated
nor work-exhausted; unbounded v4 contains every v2 candidate; tiny work budget
1 sets `work_budget_exhausted=true`, `candidate_cap_truncated=false`,
`deadline=false`, `work_units<=1`; single-file input empty/no stops. These
assertions match the corrected v4 semantics; no false invariant found.

## Directed seed

`fuzz/seeds/similarity/candidate-v041-6files-cap14.bin`, SHA-256
`1e76efdd17a11bb130cde626d3f68c6818b2d76e7c5bc092b9516e06d8e950e2`, 141 B.
Decoded fields: file count = 6; formats PE×6; profiles = 0,1,2,3,0,1
(`p0,p1,p2,p3,p0,p1`); token counts = 3 each; token values 0 plus two unique
values per file (1..12) → all files share `api:tok0`, other tokens unique, so
shared=1, union=5, Jaccard=0.20 < 0.25 → no Jaccard candidates; profile buckets
yield exactly pairs [(0,4),(1,5)]; cap=14 → `candidate_cap_truncated=false`.
Seed is present in both smoke corpus and campaign corpus (verified independently;
`fuzz-results-independent.json`: both `directed_seed_present=true`).

## Independent campaign rerun

Using the same verified binary copy and separate output directories
(`D:\v0341-review-fuzz-run`), same preserved V0.3.1 corpus + 24 tracked seeds:

- Smoke: 500 runs, exit 0, 4.21 s, 0 artifacts, directed seed present.
- Campaign: 120 s (`-max_total_time=120 -rss_limit_mb=2048 -timeout=25 -seed=1`),
  exit 0, 121.21 s, **19,192 executions** (158 exec/s), 0 crashes, 0 timeouts,
  0 OOM, 0 artifact files, directed seed present. (Repair run recorded 14,845
  execs in 121.33 s; different corpus evolution/seed scheduling explains
  execution count difference; both 0 failures.)
- Hardened libFuzzer archive hash verified
  `b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b`.
- Platform Windows x86-64 GNU only; no Linux/ASan/MSVC claim.

## Path coverage assessment

| Path | Target capability | Evidence / status |
|---|---|---|
| Candidate Cap | cap 1..14, ≤6 files, profiles can make up to 15 eligible pairs; assertion `truncated ⇒ len==cap` | **Reachable + directed input verified**: `fuzz/cap-directed-corpus/cap-directed.bin` (6 files, all profiles p0, 1 token each, cap=1) executed with `-runs=1` exit 0, 0 crash artifacts (`fuzz/directed-cap-run.log`). Campaign branch frequency not instrumented → NOT MEASURED by campaign. |
| Work Budget exhaustion | every input with ≥2 files invokes tiny budget=1; direct assertion | **COVERED by target** (smoke/campaign inputs include count≥2; assertion passed) |
| Deadline interruption | target does not call production search with deadline; v4 public API has no deadline parameter (private fake-clock core only in unit tests) | **NOT COVERED in fuzzing**; covered only by unit fake-clock tests (`tests/v0341_unit.log`) |
| High Document Frequency | token universe 20 strings, ≤6 files; df up to 6 > rarity threshold 3 reachable; directed seed common token df=6 | **COVERED by directed seed** |
| Low Jaccard | directed seed Jaccard=0.20 < 0.25 | **COVERED by directed seed** |
| Candidate overlap across channels | random token/profile combinations can produce same pair via profile/rare token/Jaccard; target checks v2 containment and dedup | Unit test covers dedup; campaign branch frequency NOT MEASURED |
| Empty inputs | target handles `get().unwrap_or(0)` / count 0; single-file path asserted | **COVERED by target** (static + smoke) |

## Finding R-01 note

Fuzz target covers selector-level work-budget exhaustion but not engine-level
`search_corpus_page` envelope propagation (same coverage gap as R-01 in
`findings.json`). No Linux/ASan/MSVC coverage claimed; short campaign is not
proof of absence of all defects.
