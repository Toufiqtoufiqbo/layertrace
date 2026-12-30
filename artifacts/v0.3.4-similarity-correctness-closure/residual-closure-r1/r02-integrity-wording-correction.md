# R-02 — F-04 Integrity Exclusion Wording Correction (Addendum)

Schema: `layertrace.v0342.r02-integrity-wording-correction.v1`
Date: 2026-12-25
Scope: documentation correction only. No historical report, manifest, review folder, source, test, or external corpus file was modified.

## 1. Previous wording

The V0.3.4.1 closure report described the V0.3.3 deliverable verification as a `5-file exclusion` and reported `3,462 checked / 0 mismatch / 0 missing / 0 unreadable`.

## 2. Actual verified state

Independent re-verification of the preserved V0.3.3 manifest (`artifacts/v0.3.3-large-corpus-validation/checksums/v033-deliverables.sha256`, 3,466 entries) shows:

| Previous claim | Actual state |
|---|---|
| 5-file exclusion | The V0.3.4/V0.3.4.1 expected-change list contains 5 paths, but only **4** of those paths exist in the V0.3.3 manifest and are actually excluded from the hash check. The fifth path, `crates/similarity/tests/v032_regressions.rs`, is absent from the V0.3.3 manifest (it was introduced after V0.3.3) and therefore is not an exclusion entry. |
| 3,462 checked | Correct: 3,466 manifest entries minus the 4 present exclusions = **3,462** entries checked. |
| 0 mismatch | Correct: **0** mismatches among the 3,462 checked entries. |
| 0 missing | Correct: **0** missing entries. |
| 0 unreadable | Correct: **0** unreadable entries. |

The four manifest entries actually excluded (all expected V0.3.4/V0.3.4.1 source changes):

1. `apps/layertrace-cli/src/similarity_cli.rs`
2. `crates/similarity/src/corpus.rs`
3. `crates/similarity/src/lib.rs`
4. `fuzz/fuzz_targets/similarity.rs`

The expected change path absent from the V0.3.3 manifest:

- `crates/similarity/tests/v032_regressions.rs` — present in the working tree, not present in the V0.3.3 manifest.

## 3. Independent verification evidence

Recomputed by the portable script:

```
powershell -NoProfile -ExecutionPolicy Bypass -File `
  artifacts\v0.3.4-similarity-correctness-closure\residual-closure-r1\scripts\verify-integrity-portable-v2.ps1 `
  -OutputDir artifacts\v0342-r03-autotest-20261225-123956-integrity-inside
```

Observed output:

```
v033 checked=3462 mismatches=0 missing=0 unreadable=0 excluded_in_manifest=4 absent_expected=1
revision2 checked=85 mismatches=0 missing=0
review_r1 checked=34 mismatches=0
repair checked=66 mismatches=0
external samples=83 bytes=218378108 mismatches=0 missing=0
overall=PASS
```

Corresponding machine-readable details are in `v0342-r03-autotest-20261225-123956-integrity-inside/integrity-verification.json`:

- `v033_deliverables.checked = 3462`
- `mismatches = 0`, `missing = 0`, `unreadable = 0`
- `excluded_in_manifest` has length 4
- `expected_changes_absent_from_manifest` has length 1 (`v032_regressions.rs`, `present_in_manifest: false`)

The same correction was independently produced by the previous V0.3.4.1 review (`independent-review-v0341-r1/f04-integrity-reverification.json`), which recorded the actual 4-file exclusion and the 3,462/0/0/0 totals; the `5-file exclusion` wording was the documentation error.

## 4. Preservation statement

- The V0.3.4.1 historical report, Independent Review r1, Revision 2 report, V0.3.3 manifest, and all historical manifests were **not edited, replaced, renamed, or overwritten**.
- This addendum is the only correction record for the wording; it does not alter the historical numeric outcome, which remains valid: **3,462 checked / 0 mismatch / 0 missing / 0 unreadable**.
