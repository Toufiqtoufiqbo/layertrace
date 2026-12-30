# V0.3.1 Final Integrity Check

Captured: 2026-12-19T08:27:37.0650221-08:00

Overall: **VERIFIED** - mismatches=0 missing=0 malformed=0

| Scope | Entries | Mismatches | Missing | Malformed |
|---|---:|---:|---:|---:|
| v031_deliverables | 2021 | 0 | 0 | 0 |
| baseline_protected_excluding_expected_source_fixes | 1318 | 0 | 0 | 0 |
| v030_docs_and_artifacts_protected | 1281 | 0 | 0 | 0 |
| v030_deliverables_protected_excluding_expected_source_fixes | 1297 | 0 | 0 | 0 |
| prior_docs_and_fuzz_binaries_v030 | 20 | 0 | 0 | 0 |
| prior_fuzz_seeds_v026 | 22 | 0 | 0 | 0 |
| prior_fuzz_target_sources | 7 | 0 | 0 | 0 |
| legacy_fixture_v011 | 4 | 0 | 0 | 0 |
| pre_fix_results_snapshot | 21 | 0 | 0 | 0 |

Expected V0.3.1 source changes (baseline hash differs; all other baseline entries matched): crates/similarity/src/corpus.rs, crates/similarity/src/lib.rs, crates/similarity/src/similarity.rs, fuzz/fuzz_targets/similarity.rs, fuzz/README.md

| Git / deliverable check | Result |
|---|---|
| Branch unchanged (feature/v0.2-evidence-graph) | True |
| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | True |
| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | True |
| No staged changes | True |
| V0.3.1 evaluation & robustness docs present | True |
| Baseline manifest present | True |
| No external sample binaries inside artifacts | True |

| Record | Value |
|---|---|
| V0.3.1 deliverables manifest entries | 2021 |
| V0.3.1 evaluation report SHA-256 (record only) | 76917f70f22f9cfce262cba8a702d67bac97a16860dbb8a4b97dfeb5f2150cef |
| V0.3.1 robustness report SHA-256 (record only) | ce001128c4cf6a2cacd209f3ab49693ce7503e208a028e052ce8df846e201916 |
