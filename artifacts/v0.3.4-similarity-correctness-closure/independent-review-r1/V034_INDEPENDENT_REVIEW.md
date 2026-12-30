# V0.3.4 Independent Adversarial Review & Stabilization Freeze

**Final Review Verdict: `REVIEW PASSED WITH FINDINGS`**

Reviewed revision: `V0.3.4 — Similarity Engine Correctness Closure — Revision 2`
Review folder: `artifacts/v0.3.4-similarity-correctness-closure/independent-review-r1/`
Review date: 2026-12-25 (Windows x86-64 GNU).

No production source, test source, corpus, manifest or prior artifact was
modified during this review. All new files are confined to this review folder.

---

## 1. Executive Summary

The V0.3.4 repair (candidate-filter v3 additive Jaccard>=1/4 channel) is
mathematically sound, deterministic, format-isolated and independently
reproduces all Revision 2 metrics on the real, synthetic and 16-variant
compiler-diversity datasets (0 metric differences across 11 datasets). The
workspace regression suite reproduces exactly (49 suites / 407 passed / 0
failed / 3 ignored), snapshot/cursor and CLI compatibility tests pass, and the
v2 snapshot rejection/non-overwrite behavior is confirmed.

However, this adversarial review found **two HIGH, four MEDIUM and one LOW
finding** that are not covered by Revision 2 tests:

1. **F-01 HIGH** — The v3 overlap enumeration has unbounded CPU cost
   (`sum_t C(df_t,2)`) within documented `max_files` and no deadline check
   inside candidate generation; release probe measured 29x slowdown at n=300 and
   extrapolates beyond the default 60 s timeout at n=512 with 5k shared tokens.
2. **F-02 HIGH** — The overlap-map cap conflates overlapping pairs with
   candidate pairs: on n=1001 files it reports `truncated=true` with zero
   candidates when the true set is empty (v2 says false), and when overlap pairs
   exceed the cap it drops ALL Jaccard candidates (`pairs=0` at cap=495 of 496
   qualifying pairs). This produces false/incoherent `PARTIAL` status and
   candidate loss (never false `COMPLETE`).
3. **F-03 MEDIUM** — Memory accounting undercounts the candidate pair
   `BTreeSet` (`formats.len()*64` vs up to `cap` entries; ~24 MB unaccounted at
   cap 500k), so L1 accounted usage is not a strict upper bound.
4. **F-04 MEDIUM** — Revision 2 integrity claim `3,463 checked / 0 mismatch`
   is stale: the recorded 4-file exclusion list omits the changed
   `apps/layertrace-cli/src/similarity_cli.rs`; reproducing it yields 1
   mismatch. Excluding all 5 expected V0.3.4 source changes yields 3,462 / 0 / 0.
5. **F-05 MEDIUM** — The fuzz target's new v3 cap assertion
   (`if trunc_v3 { len==cap }`) contradicts actual behavior (probe: v3 returns
   2 pairs < cap 14 with `truncated=true`); the 13,729-execution campaign did
   not reach the overlap-cap case.
6. **F-06 MEDIUM** — `candidate_basis` still emits
   `INDEXED_V2_EVIDENCE_BLOCKS` for v3 results; saved-result validation accepts
   v2 and v3 under the same basis label (filter version field still separates
   them internally).
7. **F-07 LOW** — Three factual inaccuracies in the V0.3.4 root-cause narrative
   (chunk-count minimum, descriptor-Jaccard range for skipped positives, and
   claim that all 27 kept pairs had a rare content chunk).

---

## 2. Git and Integrity Status

| Item | Value |
|---|---|
| Branch (before/after) | `feature/v0.2-evidence-graph` |
| HEAD (before/after) | `fc97d1e32ee88b0691fb2b3da16050f8213c58a2` |
| main/base | `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2` |
| Staged | 0 |
| `git status --short` lines before/after | 49 / 49, diff = 0 |
| Tracked modified files | 17 pre-existing V0.2.x tracked changes, unchanged |
| Commit / push / merge / rebase / reset / clean / checkout / stash | none |

Integrity results (see `integrity-report.json`):

- V0.3.3 manifest with Revision 2 recorded 4-file exclusion:
  **3,463 checked, 1 mismatch (`apps/layertrace-cli/src/similarity_cli.rs`), 0
  missing** → F-04.
- V0.3.3 manifest excluding the correct 5 expected V0.3.4 source changes
  (`apps/layertrace-cli/src/similarity_cli.rs`, `crates/similarity/src/corpus.rs`,
  `crates/similarity/src/lib.rs`, `crates/similarity/tests/v032_regressions.rs`,
  `fuzz/fuzz_targets/similarity.rs`): **3,462 checked, 0 mismatches, 0 missing**.
- Revision 2 manifest (`revision2-investigation/manifest.sha256`): **91
  entries, 0 mismatches/missing**. Coverage checked: it covers the 5
  pre-existing V0.3.4 files, all revision2 evidence, 7 changed/new source files,
  new test/example, and the V0.3.4 doc. Excluded (documented): transient
  `scaling-work/**` (786 files, synthetic corpus work) and the manifest itself.
  It does **not** cover the entire repository (only V0.3.4 deliverables);
  V0.3.3 manifest covers historical files.
- External corpus: **83 files, 218,378,108 bytes, 0 mismatches/missing**.
- Snapshot old-v2 copy unchanged: SHA-256 equals original
  `13493b84eaeef8629e571a7922063c92a3925f4812f9583bbfcbe32da555673e`.
- Semantic source files (`fingerprint.rs`, `normalize.rs`, `compare.rs`,
  `similarity.rs`, `limits.rs`, `snapshot.rs`, `memory.rs`) match V0.3.3
  manifest (not among expected source changes).

---

## 3. Findings Summary

| ID | Severity | Area | Status | One-line description |
|---|---|---|---|---|
| F-01 | **HIGH** | Filter v3 CPU/timeout | NEW_IN_V034 | Unbounded `sum_t C(df_t,2)` overlap enumeration; deadline not checked inside candidate generation |
| F-02 | **HIGH** | Filter v3 cap/truncation | NEW_IN_V034 | Overlap-map cap conflates overlaps with candidates: false `truncated`, zero Jaccard candidates on cap hit |
| F-03 | MEDIUM | Memory accounting | PRE_EXISTING_PARTIALLY_ADDRESSED | Candidate pair BTreeSet undercounted (`n*64` vs up to cap entries ~24 MB) |
| F-04 | MEDIUM | Evidence/claims integrity | NEW_EVIDENCE_DEFECT | Revision 2 `3,463/0 mismatch` claim stale: CLI file omitted from exclusion set (actual 3,463/1; correct 3,462/0) |
| F-05 | MEDIUM | Fuzz test | NEW_IN_V034 | v3 cap assertion `len==cap` contradicts overlap-cap behavior; cap path not covered by campaign |
| F-06 | MEDIUM | Schema/contract | NEW_IN_V034_CONSEQUENCE | `candidate_basis` remains `INDEXED_V2_EVIDENCE_BLOCKS` for v3; v2/v3 saved results share basis label |
| F-07 | LOW | Documentation | NEW_DOCUMENTATION_DEFECT | Report says chunks "12 or more" (actual 6–23), desc-Jaccard 0.80–0.89 (actual bands wider), all kept via rare chunk (6/27 desc-only) |

Detailed descriptions, repro steps, evidence and proposed next actions are in
`findings.json`. No CRITICAL findings. None of the findings is a silent data
corruption or false `COMPLETE` result; F-01/F-02 concern the new heuristic
channel's scale/cap correctness and require resolution before treating V0.3.4
as a proven large-corpus foundation.

---

## 4. Filter v3 Correctness Assessment

Details: `filter-v3-adversarial-review.md`.

- **Math:** `shared * 4 >= union` with `union > 0` is exact integer equivalence
  to Jaccard >= 1/4; boundary verified by unit test and probe. All arithmetic is
  saturating; token counts are far below u32/u64 limits under parser bounds.
- **Sets/determinism:** BTreeSet/BTreeMap ordering deterministic; duplicates
  deduplicated by pair set; empty sets produce no pairs; format is part of the
  full-index key and double-checked in `add_pair`; v2 legacy path (`None`
  denominator) unchanged and its regression tests pass.
- **Evidence validity:** uses the same validated `tokens_v2`; snapshot reuse
  re-derives tokens/profile/incomplete before reuse.
- **Cap/truncation:** FAIL for overlap-map cap (F-02): probe `edge` n=1001 gives
  v2 0/false vs v3 0/true; n=32 cap=495 gives v3 0 pairs/true despite 496
  qualifying pairs. Normal `pairs` cap boundary (cap=496 exact) behaves
  correctly. No false COMPLETE because `complete_search` includes
  `!candidate_list_truncated`.
- **Scalability/timeout:** FAIL for unbounded overlap work (F-01): released
  probe n=300,k=1000: 3.38 s vs 0.116 s v2; extrapolated n=512,k=5000 ~49 s
  before the post-filter deadline check. Only default `max_files=512` counts;
  no deadline check inside `build_candidate_basis`.

**Assessment: predicate logic PASS; cap/truncation and scale/timeout FAIL
(F-01, F-02).**

---

## 5. COMPLETE / INDEXED Contract Assessment

Details: `complete-indexed-contract-review.md`.

- **COMPLETE:** independently verified in code (`build_candidate_basis` returns
  `CandidateBasis::Complete` / `possible_comparable` without calling any
  candidate filter; `CandidateBasis::pair_at` enumerates all same-format
  `(i,j)` pairs). Real 1,291 pairs and compiler 120/120 confirmed. Resource
  caps/timeouts force PARTIAL/cursor or explicit error; no hidden truncation.
- **INDEXED:** described as heuristic/approximate in CLI help and
  `candidate_enumeration_rule`; skipped count and reduction emitted for
  untruncated runs; query/snapshot identity binds filter v3. No single result
  mixes v2/v3.
- **Findings:** F-06 stale `candidate_basis` V2 label + accepted v2/v3 under
  same basis; F-02 false PARTIAL/incoherent truncation edge. `complete_search`
  on INDEXED means candidate-basis complete (471 pairs skipped on real corpus),
  which is documented and accompanied by pair accounting but remains a
  potentially misleading boolean name (accepted inherited semantics /
  limitation).

**Assessment: PASS WITH LIMITATIONS (F-02, F-06; naming/contract clarity).**

---

## 6. Memory Assessment

Details: `memory-accounting-review.md`.

- `MemoryBudget` arithmetic (512 MiB default, 2 GiB hard cap, checked_add,
  no partial charge on rejection, saturating release) is correctly implemented.
- Candidate-filter work charge is taken before selection and released after the
  closure on success/error paths; basis charge follows. Parser and allocator
  slack remain unaccounted L2 (documented).
- Accounted peaks verified from Revision 2 outputs: create **64,251,124 B**,
  reuse **64,255,456 B** (11.97% of 512 MiB); `--memory-budget 1` exits 6.
- **F-03 MEDIUM:** `estimate_candidate_filter_work` charges candidate pair set
  as `formats.len()*64`, not `min(same_format_pairs, cap)*64`; at cap 500k this
  undercounts ~24 MB. V0.3.4 accounts the overlap map but not the candidate set;
  L1 is an estimate, not a provable upper bound.
- **NOT TESTED:** external process Working Set / Private Bytes for v3; no new
  measurement was made in V0.3.4. No hard process-wide limit is claimed or
  enforced by the engine.

**Assessment: PASS WITH LIMITATIONS (F-03; external process metrics NOT TESTED).**

---

## 7. Snapshot / Cursor Security Assessment

Details: `snapshot-cursor-security-review.md`.

- Snapshot payload validation strictly binds fingerprint/normalization/
  algorithm/filter/profile/coverage/query/accounting versions (v3 current).
  V0.3.3 v2 snapshot rejected exit 4 (`INVALID_SNAPSHOT`) and copy hash
  unchanged. New v3 snapshot 15,545,916 B CREATED then REUSED with 83 verified
  files. Payload SHA-256 checked before parse, header length/canonicality,
  traversal labels, symlink/hardlink guards present.
- Cursor query identity includes filter version; decode compares snapshot/query
  digests, offsets, empty-basis rejection. Archived V0.3.3 seed cursor rejected
  exit 4 (`STALE_CURSOR`, different snapshot); direct same-snapshot v2->v3
  cursor replay **NOT TESTED** because Revision 2 artifacts persist only cursor
  hashes (query binding verified by code/unit tests).
- SHA-256 digests are unkeyed, **not a MAC/authentication**; OS ACLs remain the
  boundary. Symlink CLI probe **NOT TESTED** (elevation required); concurrent
  access not supported/tested. Legacy v0.3.2 cursors without corpus_key remain
  a documented compatibility caveat.

**Assessment: PASS WITH LIMITATIONS (disclosed NOT TESTED items; no snapshot
or cursor code changed in V0.3.4).**

---

## 8. Fuzzing and Test Reproducibility

Details: `fuzzing-review.md`, `test-results.log`.

- Independent test reruns all passed with identical counts: v034 filter 5/5;
  similarity crate 66/66 (10 suites); snapshot+cursor 13/13; CLI v033 4/4; CLI
  v032 3/3; workspace **49 suites, 407 passed, 0 failed, 3 ignored** in 89.8 s.
- Independent recompute of v2/v3 metrics across 11 datasets: **0 differences**
  against Revision 2 JSON.
- Fuzzing artifacts: binary hash
  `b209e2a2d5f51c6be2272b2e827b235254259cbeac3193389a0c0143d143a245` matches
  JSON; binary contains `layertrace.candidate-filter.v3`; smoke 500 runs
  (5.22 s, 0 artifacts); 120 s campaign 13,729 executions, 113 exec/s, 0
  crashes/timeouts/OOM/artifacts; archived hardened libFuzzer hash verified.
- **F-05 MEDIUM:** fuzz target assertion `if trunc_v3 { len==cap }` is
  inconsistent with overlap-cap behavior (probe fuzzcase: 2 pairs, cap 14,
  truncated=true) and the campaign did not exercise that path. v3 is invoked
  on every input, but cap/oversubscription coverage is not proven.
- Scope limitation: Windows x86-64 GNU only; no Linux/ASan/MSVC claim; short
  campaign absence of crashes is not proof of absence of defects.

---

## 9. Claims Audit Summary

Full table: `claims-audit.csv` (25 claims).

| Status | Count | Notes |
|---|---:|---|
| VERIFIED | 14 | Root cause, recall/candidate metrics, COMPLETE independence, snapshot/memory numbers, tests, tools, external integrity |
| VERIFIED WITH LIMITATIONS | 4 | INDEXED heuristic/complete_search naming, v2/v3 version separation, cursor replay evidence, fuzzing coverage |
| NOT TESTED | 1 | External process memory and symlink CLI probe combined row (both disclosed) |
| UNSUPPORTED | 1 | Memory accounting as conservative/strict coverage of candidate generation (F-03) |
| CONTRADICTED | 4 | Chunk count claim, descriptor-Jaccard range, rare-chunk claim (F-07), integrity 3,463/0 claim (F-04) |

Important: all quantitative recall/reduction/candidate numbers independently
recomputed from source and evidence match Revision 2 exactly. The
CONTRADICTED items are narrative/integrity-report inaccuracies and the
truncation-accuracy claim, not losses in the reported recall metrics.

---

## 10. Remaining Limitations

- Filter v3 remains a heuristic; synthetic ELF still skips 628 positive pairs
  (max skipped 0.61) and expanded ELF 564; COMPLETE is required for guaranteed
  recall.
- Compiler-family diversity remains **BLOCKED — No second compiler family
  available** (only gcc/g++/rustc; no clang/cl/zig/lld/gold). 16 GCC variants
  are flag/strip/linker/driver variants, not compiler diversity.
- Large-corpus INDEXED behavior at overlap-cap scale is defective (F-01/F-02)
  and not validated beyond 83 real / 200 synthetic / 16 controlled files.
- Memory accounting is approximate/per-operation; external Working Set and
  Private Bytes for v3 are NOT TESTED; no process-wide hard limit.
- Snapshot/cursor digests are unkeyed SHA-256, not authentication; symlink CLI
  probe NOT TESTED; concurrent access unsupported/untested.
- Windows x86-64 GNU scope only.

---

## 11. Evidence Paths

All under `artifacts/v0.3.4-similarity-correctness-closure/independent-review-r1/`:

- `V034_INDEPENDENT_REVIEW.md` (this report)
- `baseline-git-state.txt`, `final-git-state.txt`, `final-status-short.txt`
- `filter-v3-adversarial-review.md`
- `complete-indexed-contract-review.md`
- `memory-accounting-review.md`
- `snapshot-cursor-security-review.md`
- `fuzzing-review.md`
- `claims-audit.csv`
- `findings.json`
- `test-results.log`
- `integrity-report.json`
- `tests/` (targeted logs, workspace log, toolchain, result JSONs)
- `probe/` (probe Cargo project and `src/main.rs`), `probe-edge.log`,
  `probe-fuzzcase.log`, `probe-stress-200-500.log`, `probe-stress-300-1000.log`
- `recomputed-filter-v3-evaluation.json`, `recompute-filter.log`
- `manifest.sha256` (hashes of review deliverables, logs, changed/deliverable
  references and pre-existing protected files; excludes `probe/target/**`
  build cache and itself)

---

## 12. Confirmation

- No production source or test source file was modified by this review.
- No corpus, external sample, prior artifact, manifest or V0.3.3/V0.3.4
  historical evidence was overwritten or deleted.
- No commit, push, merge, rebase, reset, clean, checkout or stash was executed.
- No tools or dependencies were installed and no network was used for this
  review; the only new Cargo project is the local probe inside this review
  folder, using the existing path dependency and local target directory.

---

## Final Engineering Question

**Is V0.3.4 a trustworthy foundation that can be frozen and built upon, or are
there defects blocking progression?**

**Answer:** V0.3.4 is **trustworthy for the documented and independently
reproduced scope** (real 83-file corpus, synthetic expansion,
compiler-diversity 16-variant set, snapshot/cursor and compatibility), and all
Revision 2 recall/reduction numbers are verified. However it should **not be
frozen as a general large-corpus foundation without addressing the HIGH
findings F-01 and F-02**, which affect candidate generation CPU/timeout bounds
and cap/truncation correctness for corpora with large overlapping token sets
(≥1001 files or large shared-token counts), and before correcting F-04/F-05
(integrity evidence and fuzz assertion). Recommended decision: **accept V0.3.4
for the validated scope only, record F-01–F-07, and resolve HIGH findings in
the next stabilization step before expanding scale claims or building further
features on INDEXED v3.**
