# V0.3.2 Final Integrity Check

Captured: 2026-12-20T03:22:51.5170637-08:00

Overall: **VERIFIED** - mismatches=0 missing=0 malformed=0

| Scope | Entries | Mismatches | Missing | Malformed |
|---|---:|---:|---:|---:|
| v032_deliverables | 3453 | 0 | 0 | 0 |
| v031_deliverables_protected_excluding_expected_source_changes | 2016 | 0 | 0 | 0 |
| v030_deliverables_protected_excluding_expected_source_changes | 1290 | 0 | 0 | 0 |
| v031_v030_docs_and_artifacts_protected | 1281 | 0 | 0 | 0 |
| prior_docs_and_fuzz_binaries_before_v031 | 20 | 0 | 0 | 0 |
| prior_fuzz_seeds_v026 | 22 | 0 | 0 | 0 |
| prior_fuzz_target_sources_v030 | 7 | 0 | 0 | 0 |
| legacy_fixture_v011 | 4 | 0 | 0 | 0 |
| v031_reports | 2 | 0 | 0 | 0 |
| v031_pre_fix_results_snapshot | 21 | 0 | 0 | 0 |
| baseline_v032_pre_fix | 11 | 0 | 0 | 0 |
| external_samples_v031_manifest_hashes | 83 | 0 | 0 | 0 |

Expected V0.3.2 source changes (all differ from the V0.3.0 baseline manifest; prior tests/docs/artifacts/seeds/fixtures/corpora unchanged):
- `apps/layertrace-cli/src/main.rs`
- `apps/layertrace-cli/src/similarity_cli.rs`
- `crates/similarity/src/compare.rs`
- `crates/similarity/src/corpus.rs`
- `crates/similarity/src/error.rs`
- `crates/similarity/src/fingerprint.rs`
- `crates/similarity/src/graph.rs`
- `crates/similarity/src/lib.rs`
- `crates/similarity/src/limits.rs`
- `crates/similarity/src/similarity.rs`
- `fuzz/README.md`
- `fuzz/fuzz_targets/similarity.rs`

| Git / deliverable check | Result |
|---|---|
| branch_unchanged | True |
| head_unchanged | True |
| main_unchanged | True |
| no_staged_changes | True |
| v032_docs_present | True |
| no_external_sample_binaries_inside_artifacts | True |

| Record | Value |
|---|---|
| V0.3.2 deliverables manifest entries | 3453 |
| V0.3.2 similarity completeness report SHA-256 | 300a7c8f2ffe7b4be5d2cb7c578809dea6a5b64ca6c50f0bab31323df8d64dbb |
| V0.3.2 content coverage report SHA-256 | 2f3546c030245818f31813b61c220f9b2aed4b8e0616a2cef69181769a6b2479 |
| External V0.3.1 samples verified | 83 files, 218378108 bytes, 0 mismatch/missing |

## Pre/Post Comparison (key outcomes)

```json
{
    "candidate_filtering_real":  {
                                     "pre_fix_candidates":  1291,
                                     "pre_fix_reduction":  0.0,
                                     "post_fix_candidates":  820,
                                     "post_fix_reduction":  0.36483346243222303,
                                     "post_fix_candidate_recall":  0.635166537567777,
                                     "post_fix_same_origin_recall":  1.0,
                                     "post_fix_high_score_recall":  1.0,
                                     "post_fix_false_negative_candidates":  0
                                 },
    "candidate_filtering_fixture":  {
                                        "pre_fix_candidates":  196,
                                        "pre_fix_high_score_recall":  1.0,
                                        "post_fix_candidates":  115,
                                        "post_fix_reduction":  0.5921985815602837,
                                        "post_fix_high_score_recall":  1.0,
                                        "post_fix_zero_section_pair_candidate":  true,
                                        "post_fix_empty_section_pair_candidate":  true
                                    },
    "truncation_cap50":  {
                             "pre_fix_lost_pairs":  1241,
                             "pre_fix_lost_same_origin_variants":  36,
                             "pre_fix_lost_high_score_pairs":  4,
                             "pre_fix_missing_pair_visibility":  "NOT VISIBLE in legacy result: only aggregate flags/counts are exposed; the engine does not return a cursor, first unexamined pair, or per-pair exclusion ledger.",
                             "post_fix_complete_available":  1291,
                             "post_fix_complete_unexamined":  1241,
                             "post_fix_complete_first_unexamined_visible":  true,
                             "post_fix_indexed_unexamined":  770,
                             "post_fix_indexed_first_unexamined_visible":  true,
                             "fixture_cap_continuation_pairs_recovered":  282,
                             "fixture_cap_continuation_pages":  17
                         },
    "content_tail_after_1mib":  {
                                    "pre_fix_truncated":  true,
                                    "pre_fix_content_similarity":  1.0,
                                    "pre_fix_overall_score":  1.0,
                                    "post_fix_default_budget_content_similarity":  0.998572,
                                    "post_fix_default_budget_overall_score":  0.999643,
                                    "post_fix_default_budget_coverage":  "FULL",
                                    "post_fix_partial_budget_content_similarity":  1.0,
                                    "post_fix_partial_budget_coverage":  "PARTIAL",
                                    "post_fix_partial_budget_fully_examined":  false,
                                    "post_fix_partial_budget_unexamined_bytes":  524288
                                }
}
```
