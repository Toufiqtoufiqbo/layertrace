# V0.3.3 Regression and Compatibility Evidence

Captured: 2026-12-24T13:11:22.0290379-08:00

Overall: **PASSED**

Release CLI SHA-256: `50d7ef64c1e4290720c20019fc161334dcecb20506bdf456cd8ba76d6e3d216b`

## Cargo test runs

| Run | Command | Exit | Suites | Passed | Failed | Ignored | Duration ms | Log |
|---|---|---:|---:|---:|---:|---:|---:|---|
| workspace | `cargo test --workspace` | 0 | 48 | 402 | 0 | 3 | 103620.9 | `regression/workspace-tests-v033.log` |
| v033_snapshot | `cargo test -p layertrace-similarity --test v033_snapshot` | 0 | 1 | 8 | 0 | 0 | 2108.7 | `regression/logs/test-v033-snapshot.log` |
| v033_cursor_determinism | `cargo test -p layertrace-similarity --test v033_cursor_determinism` | 0 | 1 | 5 | 0 | 0 | 10576.8 | `regression/logs/test-v033-cursor-determinism.log` |
| similarity_cli_v033 | `cargo test -p layertrace-cli --test similarity_cli_v033` | 0 | 1 | 4 | 0 | 0 | 1528.9 | `regression/logs/test-cli-v033.log` |
| similarity_cli_v032 | `cargo test -p layertrace-cli --test similarity_cli_v032` | 0 | 1 | 3 | 0 | 0 | 5700.5 | `regression/logs/test-cli-v032.log` |
| legacy_v1_documents | `cargo test -p layertrace-similarity --test v032_regressions legacy_v1_documents_remain_readable_verifiable_and_graphable -- --exact` | 0 | 1 | 1 | 0 | 0 | 1087.8 | `regression/logs/test-legacy-v1-documents.log` |
| version_mismatch_rejection | `cargo test -p layertrace-similarity --test v033_cursor_determinism cursor_and_snapshot_reject_filter_and_fingerprint_version_mismatch -- --exact` | 0 | 1 | 1 | 0 | 0 | 833.1 | `regression/logs/test-version-mismatch.log` |

## Compatibility CLI runs

| Case | Exit | Expected | JSON parsed | Graph written | Pass | Command |
|---|---:|---:|---|---|---|---|
| version | 0 | 0 |  |  | True | `layertrace version` |
| v011-legacy-report-summary | 0 | 0 |  |  | True | `layertrace report case-011 --cases-dir crates\analyzer\tests\fixtures\legacy_v011 --summary` |
| v011-legacy-verify-json | 0 | 0 | True |  | True | `layertrace verify case-011 --cases-dir crates\analyzer\tests\fixtures\legacy_v011 --trust-store "C:\Users\Rahim\Documents\Default Project\layertrace\artifacts\v0.3.3-large-corpus-validation\work\v033-regression\absent-trust.json" --json` |
| v030-comparison-report-json | 0 | 0 | True |  | True | `layertrace similarity report artifacts\v0.3.0-similarity-engine\comparison-results\elf-similar.json --json` |
| v030-comparison-graph-out | 0 | 0 |  | True | True | `layertrace similarity report artifacts\v0.3.0-similarity-engine\comparison-results\elf-similar.json --graph-out "C:\Users\Rahim\Documents\Default Project\layertrace\artifacts\v0.3.3-large-corpus-validation\work\v033-regression\v030-elf-similar.graph.json"` |
| v030-identical-report-json | 0 | 0 | True |  | True | `layertrace similarity report artifacts\v0.3.0-similarity-engine\comparison-results\identical.json --json` |
| v030-cross-format-report-json | 0 | 0 | True |  | True | `layertrace similarity report artifacts\v0.3.0-similarity-engine\comparison-results\pe-vs-elf.json --json` |
| v030-corpus-report-json | 0 | 0 | True |  | True | `layertrace similarity report artifacts\v0.3.0-similarity-engine\corpus-manifests\corpus-search-result.json --json` |
| v031-comparison-result-json | 0 | 0 | True |  | True | `layertrace similarity report artifacts\v0.3.1-similarity-evaluation\cli\compare-json.stdout.log --json` |
| v032-indexed-page-seed-json | 0 | 0 | True |  | True | `layertrace similarity report fuzz\seeds\similarity\corpus-v032-indexed-page.json --json` |
| v032-comparison-partial-seed-json | 0 | 0 | True |  | True | `layertrace similarity report fuzz\seeds\similarity\comparison-v032-partial-coverage.json --json` |
| v032-bounded-partial-seed-json-exit2 | 2 | 2 | True |  | True | `layertrace similarity report fuzz\seeds\similarity\corpus-v032-bounded-partial.json --json` |
| v033-snapshot-page-seed-json | 0 | 0 | True |  | True | `layertrace similarity report fuzz\seeds\similarity\corpus-v033-indexed-snapshot-page1.json --json` |
| v033-bounded-partial-seed-json-exit2 | 2 | 2 | True |  | True | `layertrace similarity report fuzz\seeds\similarity\corpus-v033-bounded-partial-accounting.json --json` |

## Version and migration notes

- **fingerprint_v2**: layertrace.fingerprint.v2 (unchanged from V0.3.2; schema layertrace.similarity.fingerprint.v1)
- **fingerprint_v1**: legacy readable/verifiable, rejected for new snapshot binding
- **algorithm**: layertrace.similarity.weighted-jaccard.v1 (unchanged; weights 0.20/0.35/0.20/0.25)
- **candidate_filter**: layertrace.candidate-filter.v2 (unchanged)
- **complete_enumeration**: layertrace.complete-enumeration.v1 (unchanged)
- **cursor**: layertrace.similarity.cursor.v1 (optional corpus_key added; legacy cursors without corpus_key accepted)
- **snapshot_file**: layertrace.similarity.snapshot-file.v1 (new in V0.3.3)
- **snapshot_payload**: layertrace.similarity.snapshot-payload.v1 (new in V0.3.3)
- **memory_accounting**: layertrace.similarity.memory-accounting.v1 (new in V0.3.3)
- **version_mismatch_tests**: v033_cursor_determinism::cursor_and_snapshot_reject_filter_and_fingerprint_version_mismatch; v033_snapshot::snapshot_corruption_foreign_files_and_version_binding_are_rejected_without_overwrite

## Notes
- Workspace tests include all pre-existing tests (V0.1.x analyzer, V0.2.x graph, V0.3.0/V0.3.1/V0.3.2 similarity) plus additive V0.3.3 snapshot/cursor/CLI tests.
- Legacy V0.1.1 fixture report and verification run against the preserved crates/analyzer/tests/fixtures/legacy_v011/case-011 report.
- V0.3.0/V0.3.1 result documents, V0.3.2 seeds and new V0.3.3 seeds are validated by the same release CLI report path. Reporting a PARTIAL corpus result returns exit code 2 by design while still emitting validated JSON.
- Prior docs/artifacts/fixtures/seeds/corpora protection is proven separately by checksums/final-integrity-v033.{json,md}.
