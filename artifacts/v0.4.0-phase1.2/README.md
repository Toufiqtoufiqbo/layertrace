# LayerTrace V0.4.0 Phase 1.2 Repair Evidence Index

This directory is the new, isolated evidence bundle for **V0.4.0 Phase 1.2 — Detection Core Authorization, Registry Integrity & Adversarial Correctness Repair**. It was created after confirming the directory did not exist at baseline; no historical Phase 1, Phase 1.1 review, frozen architecture, or earlier V0.3.x evidence/manifest was modified or overwritten.

- Repository: `D:\layertrace`
- Branch: `feature/v0.2-evidence-graph`
- Baseline HEAD: `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`
- Baseline main: `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`
- Scope: remediation of independent Phase 1.1 review findings `R-01`–`R-15` in `crates/detection/`, related tests and documentation only. **No Phase 2 work, real extraction, evidence/graph/report/CLI integration, rule activation, malware claim, similarity change, new dependency, or prohibited Git operation.**
- Official ruleset: all five built-in rules remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW`; official `RuleRegistry::approved` active rule count is **0**; frozen digest `OFFICIAL_RULESET_SHA256=26f4d9b12fc1cb0475eafc0988922d932261e1ca4ea87ba8bddf74837ed51973` is verified by `RuleRegistry::approved` and unit tests.
- Final repair verdict (see `docs/V0.4.0_PHASE1.2_REPAIR_REPORT.md`): **`REPAIR PASSED WITH LIMITATIONS`**.

## Deliverables

| File | Purpose |
|---|---|
| `baseline-git-state.txt`, `baseline-source-hashes.txt` | State captured before Phase 1.2 source edits (142 baseline hashed paths). |
| `final-git-state.txt`, `final-source-hashes.txt` | Final read-only Git state and final hashes (baseline paths plus new Phase 1.2 files). |
| `implementation-change-summary.md` | Source/test/documentation changes by file and reason. |
| `finding-to-fix-mapping.csv` | R-01–R-15 dispositions, implementation summary, regression tests and residual notes. |
| `tests-added-and-updated.md` | New regression tests and existing-test adaptations; no removed/weakened/skipped tests. |
| `api-authorization-and-registry-evidence.md` | API authorization, official/custom registry identity, deserialization and strict registry evidence. |
| `resource-state-and-deadline-evidence.md` | Evaluation-state, bounds, work/memory accounting and deadline evidence. |
| `serialization-and-provenance-evidence.md` | Provenance, roles, contradictions and finding/result/outcome serialization integrity evidence. |
| `known-limitations.md` | Honest remaining limitations and deferred work. |
| `fuzzing-and-benchmark-plan.md` | Actionable R-15 fuzzing/benchmark plan; explicitly **PLAN ONLY, no campaign run**. |
| `test-results.log` | Combined exact offline test log for `cargo test -p layertrace-detection`, `--test phase1_2_regression`, `cargo test -p layertrace-similarity`, `cargo test --workspace` with exit codes/durations. |
| `detection-full-tests.log`, `phase1_2-regression-tests.log`, `similarity-tests.log`, `workspace-tests.log` | Per-command verbatim logs extracted from the same run. |
| `integrity-report.json` | Machine-readable integrity verification (baseline/final hashes, changed/new files, historical/frozen manifest checks, Git state). |
| `manifest.sha256` | SHA-256 manifest of this Phase 1.2 evidence bundle (excludes itself). |

## Final test summary (offline, existing target cache)

| Command | Exit | Duration | Result |
|---|---:|---:|---|
| `cargo test -p layertrace-detection` | 0 | 0.963s | **102 passed, 0 failed, 0 ignored**, 10 result suites, no detection warnings |
| `cargo test -p layertrace-detection --test phase1_2_regression` | 0 | 0.293s | **13 passed, 0 failed** |
| `cargo test -p layertrace-similarity` | 0 | 13.446s | **82 passed, 0 failed, 0 ignored**, 11 suites |
| `cargo test --workspace` | 0 | 93.083s | **525 passed, 0 failed, 3 ignored**, 60 result suites |

No fuzz campaign, benchmark measurement, real extraction, rule activation, or detection-accuracy claim was performed. Exact reproduction commands and environment are in `test-results.log` and in the repair report.
