# LayerTrace V0.4.0 Phase 1.3 Remediation Evidence Index

Remediation evidence bundle for the **Phase 1.3 independent-review findings** in the V0.4.0 detection core.

The historical review verdict remains **`REVIEW BLOCKED`** in the untouched Phase 1.3 review bundle (`artifacts/v0.4.0-stage2-phase1.3-independent-review/`). This separate remediation bundle records fixes for all actionable findings (P13-01 through P13-06) and explicit documentation of P13-07. Phase 2 has **not** started and remains gated on a fresh independent re-review.

| File | Purpose |
|---|---|
| `V040_PHASE13_REMEDIATION.md` | Remediation report (byte-identical copy also at `docs/V0.4.0_PHASE1.3_REMEDIATION.md`). |
| `findings-disposition.json` | Machine-readable finding-to-fix mapping and post-remediation probe outcome. |
| `baseline-git-state.txt`, `baseline-source-hashes.txt` | Baseline commit/branch context and pre-remediation source/invariant path hashes. |
| `detection-tests.log` | `cargo test -p layertrace-detection --locked` (115 passed, 0 failed, 0 ignored). |
| `workspace-tests.log` | `cargo test --workspace --locked` (538 passed, 0 failed, 3 pre-existing ignored). |
| `clippy.log` | `cargo clippy -p layertrace-detection --all-targets --locked` (exit 0; no new warnings from remediation; pre-existing style warnings remain). |
| `probe-after.log` | Re-run of the independent public-API adversarial probe against the remediated source; all attack cases rejected, deadline clamped, official baseline unchanged. |
| `final-git-state.txt`, `final-source-hashes.txt` | Pre-commit working-tree state and hashes of changed/new files plus historical manifests. |
| `integrity-report.json`, `manifest.sha256` | Machine-readable verification/integrity report and evidence-bundle manifest. |

Cross-references:
- Historical Phase 1.3 review report: `docs/V0.4.0_PHASE1.3_INDEPENDENT_REVIEW.md`.
- Remediation report: `docs/V0.4.0_PHASE1.3_REMEDIATION.md`.
- Regression tests: `crates/detection/tests/phase1_3_remediation.rs`.
