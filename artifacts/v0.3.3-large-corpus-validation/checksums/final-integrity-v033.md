# V0.3.3 Final Integrity Check

Captured: 2026-12-24T14:24:13.9607884-08:00

Overall: **VERIFIED** - mismatches=0 missing=0 malformed=0

| Scope | Entries | Mismatches | Missing | Malformed |
|---|---:|---:|---:|---:|
| v033_deliverables | 3466 | 0 | 0 | 0 |
| v032_deliverables_protected_excluding_expected_source_changes | 3447 | 0 | 0 | 0 |
| v031_deliverables_protected_excluding_expected_source_changes | 2016 | 0 | 0 | 0 |
| v030_deliverables_protected_excluding_expected_source_changes | 1289 | 0 | 0 | 0 |
| v031_v030_docs_and_artifacts_protected | 1281 | 0 | 0 | 0 |
| prior_docs_and_fuzz_binaries_before_v031 | 20 | 0 | 0 | 0 |
| prior_fuzz_seeds_v026 | 22 | 0 | 0 | 0 |
| prior_fuzz_target_sources_v030 | 7 | 0 | 0 | 0 |
| legacy_fixture_v011 | 4 | 0 | 0 | 0 |
| v031_reports | 2 | 0 | 0 | 0 |
| v031_pre_fix_results_snapshot | 21 | 0 | 0 | 0 |
| v032_reports | 2 | 0 | 0 | 0 |
| v032_pre_fix_baseline | 11 | 0 | 0 | 0 |
| baseline_v033_pre_fix | 2 | 0 | 0 | 0 |
| external_samples_v031_manifest_hashes | 83 | 0 | 0 | 0 |

Expected V0.3.3 source changes (all differ from the V0.3.2 baseline manifest; no prior tests/docs/artifacts/seeds/fixtures/corpora changed):
- `apps/layertrace-cli/src/main.rs`
- `apps/layertrace-cli/src/similarity_cli.rs`
- `crates/similarity/src/corpus.rs`
- `crates/similarity/src/error.rs`
- `crates/similarity/src/lib.rs`
- `crates/similarity/src/normalize.rs`
- `fuzz/fuzz_targets/similarity.rs`

| Git / deliverable check | Result |
|---|---|
| branch_unchanged | True |
| head_unchanged | True |
| main_unchanged | True |
| no_staged_changes | True |
| v033_docs_present | True |
| all_required_artifact_dirs_present | True |
| work_dir_excluded_from_deliverables | True |
| no_external_sample_binaries_inside_artifacts | True |
| fuzz_readme_unchanged | True |

| Record | Value |
|---|---|
| V0.3.3 deliverables manifest entries (work/** excluded) | 3466 |
| V0.3.3 large-corpus validation report SHA-256 | 3831e981da4973e392c9a98e077f65e7dcc8577d8116b15650ae0fbfb3e03b21 |
| V0.3.3 memory engineering report SHA-256 | b18e820d1a8c1e163ca353428822e93cccef71d15d7d5e92ef50853b3979b766 |
| New V0.3.3 files present and absent from V0.3.2 baseline | 25 / 25 |
| External V0.3.1 samples verified | 83 files, 218378108 bytes, 0 mismatch/missing |
| External sample hash overlap in V0.3.3 artifacts | 0 |
