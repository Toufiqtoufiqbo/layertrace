# LayerTrace V0.4.0 Stage 1 Residual Hardening Evidence Index

New isolated Stage 1 evidence bundle for R-11/R-12/R-15 only. Stage 1 verdict: **`RESIDUALS CLOSED WITH LIMITATIONS`**. Phase 1.3 independent review and Phase 2 not started.

| File | Purpose |
|---|---|
| `baseline.json`, `baseline-git-state.txt`, `baseline-source-hashes.txt` | Pre-Stage-1 state/hashes captured before source edits. |
| `implementation-summary.md` | Files changed, technical changes, API/dependency impact. |
| `findings-disposition.json` | R-11/R-12/R-15 and fuzz-discovered S1-F01 dispositions/evidence. |
| `validation-report.md` | R-12 bounded parsing/destruction details, R-11 accounting audit, R-15 fuzzing/benchmark results. |
| `known-limitations.md` | Honest residual limitations and scope boundaries. |
| `test-results.log`, `detection-full-tests.log`, `stage1-hardening-tests.log`, `similarity-tests.log`, `workspace-tests.log` | Final exact test commands/output (detection 108 passed, stage1 6 passed, similarity 82 passed, workspace 531 passed/3 ignored). |
| `benchmark-build.log`, `benchmark-run1.log`, `benchmark-run2.log`, `benchmark-run3.log`, `benchmark-results.log`, `benchmark-summary.json` | Deterministic release benchmark baseline (3 runs, median/range). |
| `fuzz/build.log`, `fuzz/build-eval.log`, `fuzz/rebuild-after-fuzz-fix.log` | cargo-fuzz build logs with Windows GNU hardened libFuzzer archive. |
| `fuzz/detection_parse-30s-initial.log`, `fuzz/detection_parse-30s.log` | Detection parse fuzz campaign logs (initial and final post-fix). |
| `fuzz/detection_eval-30s-failed.log`, `fuzz/detection_eval-30s.log` | Pre-fix crash log (S1-F01) and final post-fix campaign log. |
| `fuzz/fuzz-evidence.json` | Toolchain/commands/binaries/seed hashes/corpus stats/campaign stats/defect/dispositions. |
| `final-git-state.txt`, `final-source-hashes.txt`, `integrity-report.json`, `manifest.sha256` | Final state/hashes, historical preservation verification, evidence manifest. |

Docs report: `docs/V0.4.0_PHASE1.2_RESIDUAL_HARDENING_REPORT.md`. Stage 0 evidence: `artifacts/v0.4.0-stage0-baseline-reconciliation/`.
