# V0.3.0 Final Integrity Check

Captured: 2026-12-19T05:20:04.0432014-08:00

Overall: **VERIFIED** - mismatches=0 missing=0 malformed=0

| Scope | Entries | Mismatches | Missing | Malformed |
|---|---:|---:|---:|---:|
| v30_deliverables | 1302 | 0 | 0 | 0 |
| prior_docs_and_fuzz_binaries_v030 | 20 | 0 | 0 | 0 |
| prior_fuzz_seeds_v030 | 22 | 0 | 0 | 0 |
| prior_fuzz_target_sources_v030 | 7 | 0 | 0 | 0 |
| legacy_fixture_v011 | 4 | 0 | 0 | 0 |
| v026_protected_unchanged_only | 8 | 0 | 0 | 0 |
| v026_protected_intentionally_updated | 4 | 0 | 0 | 0 |
| v026_seeds | 22 | 0 | 0 | 0 |
| v026_reports_v021_v025 | 6 | 0 | 0 | 0 |
| v026_fuzz_binaries_v023 | 7 | 0 | 0 | 0 |
| v023_tools_and_patches | 92 | 0 | 0 | 0 |
| original_corpus_v023 | 11490 | 0 | 0 | 0 |
| extended_corpus_v024 | 28769 | 0 | 0 | 0 |
| deep_v025_pe | 5717 | 0 | 0 | 0 |
| deep_v025_elf | 5804 | 0 | 0 | 0 |
| deep_v025_macho | 4916 | 0 | 0 | 0 |
| deep_v025_layer-engine | 8938 | 0 | 0 | 0 |
| deep_v025_zip_consistency | 1519 | 0 | 0 | 0 |
| deep_v025_report_parsing | 15102 | 0 | 0 | 0 |
| deep_v025_graph | 12464 | 0 | 0 | 0 |
| original_and_v025_source_hashes | 9 | 0 | 0 | 0 |
| v026_candidate_patches | 11 | 0 | 0 | 0 |

Intentional V0.2.6-protected updates: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock` were updated to register the V0.3.0 crate/target and are verified under `v026_protected_intentionally_updated` and `v030_deliverables`; the other 8 V0.2.6-protected files (reports, graph tests/example, graph fuzz target) match `v026-protected-unchanged-only.sha256` byte-for-byte.

| Git check | Result |
|---|---|
| Branch unchanged (feature/v0.2-evidence-graph) | True |
| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | True |
| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | True |
| No staged changes | True |
| V0.3.0 design/evaluation/report present | True |

| Record | Value |
|---|---|
| V0.3.0 deliverables manifest entries | 1302 |
| V0.3.0 report SHA-256 (record only) | c27d77da6731c0c197adab0cc573a08ef37d5e48f0df48ce8ef540aef4cf9f20 |
