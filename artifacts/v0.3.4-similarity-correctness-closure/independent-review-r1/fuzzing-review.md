# Fuzzing Review

## Artifacts checked

Directory: `artifacts/v0.3.4-similarity-correctness-closure/revision2-investigation/fuzz/`

- `fuzz/similarity-fuzz-results.json`
- `fuzz/smoke-500-runs.log`
- `fuzz/similarity-120s.log`
- `fuzz/similarity-v034.exe`
- `fuzz/build.log`
- `fuzz/run-fuzz-v034.ps1`
- target source: `fuzz/fuzz_targets/similarity.rs`

## Binary and campaign authenticity

- Binary SHA-256 recomputed:
  `b209e2a2d5f51c6be2272b2e827b235254259cbeac3193389a0c0143d143a245`,
  35,912,377 B; matches `similarity-fuzz-results.json`.
- Binary contains both new strings `layertrace.candidate-filter.v3` (index
  5,360,001) and legacy `layertrace.candidate-filter.v2` (index 5,222,647),
  confirming the built fuzzer includes V0.3.4 code rather than a stale V0.3.3
  binary. Build log timestamp/size align with the Revision 2 changes and
  binary mtime 2026-12-25 02:13:31 (`similarity-120s.log` 02:17:33, smoke
  02:15:29).
- LibFuzzer hardened archive hash recorded in JSON equals the verified V0.2.6
  archive hash `b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b`.
- Campaign log stats independently read: executed units=13,729, average
  exec/sec=113, new units=546, peak RSS=46 MB; JSON matches. Smoke 500 runs
  exit 0, duration 5.22 s, 0 artifacts. Campaign 120 s, exit 0, 0 crashes,
  0 timeouts, 0 OOM, 0 artifact files.
- Corpus construction: preserved V0.3.1 fuzz corpus (1,874 files) + 23 tracked
  seeds (1,885 total); after campaign 2,403 files / 7,786,976 bytes; new units
  518 in corpus. Prior V0.3.1 corpus untouched (copied). Windows x86-64 GNU
  nightly/libFuzzer only; no Linux, ASan/sanitizer or MSVC claim.

## Coverage of Filter v3

- `fuzz/fuzz_targets/similarity.rs:310-358` directly calls
  `select_candidate_pairs_v3` twice plus an unbounded-cap call and a
  single-file call. The production search paths elsewhere in the target also
  invoke corpus search with v3. So every fuzz input exercises the v3 predicate
  at least through section 2c.
- Input geometry limits v3 testing: file count is `data[0] % 7` (0..6), token
  count per file is `% 7` (0..6), profiles use `profile{0..3}`, cap is
  `1 + data[140] % 14` (1..14). This is adequate for small predicate
  determinism/cap but **cannot exercise** the large-overlap performance or
  cap semantics defects F-01/F-02 (requires n≥1001 or large shared-token
  counts).

## Finding F-05 (MEDIUM) — fuzz assertion contradicts actual v3 cap behavior; cap path not reached

`fuzz/fuzz_targets/similarity.rs:332-333`:

```rust
if trunc_v3 {
    assert_eq!(pairs_v3.len(), cap);
}
```

This assumes truncated v3 always returns exactly `cap` pairs. The overlap-map
cap path (`corpus.rs:758-767`) sets `truncated=true` and skips Jaccard pair
insertion entirely, so v3 can return fewer than `cap` pairs (even 0) with
`truncated=true`. Probe reproduction (`probe-fuzzcase.log`): 6 PE files, cap=14,
all share one non-rare token, profiles `p0,p1,p2,p3,p0,p1`:
- v2: 2 pairs (same-profile), truncated=false
- v3: 2 pairs, **truncated=true** (overlap pairs 15 > cap 14; Jaccard loop
  skipped)
- The fuzz assertion would require `pairs_v3.len()==14` and would panic.

The 13,729-execution campaign did not hit this combination (no crash
artifacts), so the "cap" coverage claimed in the V0.3.4 report is exercised
only for the ordinary `pairs` cap, not the overlap-map cap. This is a fuzz
test defect and a coverage gap, not evidence of a production crash.

## Verdict

- Campaign logs, counts, binary identity and v3 invocation: **VERIFIED**.
- Fuzz target cap assertion correctness / overlap-cap coverage:
  **FAIL (F-05, MEDIUM)**.
- Absence of crashes in a 120 s Windows GNU campaign is **not** evidence of
  absence of defects; no broader fuzzing or sanitizer claim is made.
