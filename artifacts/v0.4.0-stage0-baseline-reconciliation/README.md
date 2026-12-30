# LayerTrace V0.4.0 Stage 0 Baseline Reconciliation Evidence Index

New isolated Stage 0 evidence (no source code modified during Stage 0).

- `baseline-report.md` — repository state, Phase 1.2 verification, historical evidence verification, remaining R-11/R-12/R-15 limitations, frozen architecture alignment, next authorized stage and why later stages must not start.
- `baseline.json` — machine-readable baseline summary.
- `baseline-git-state.txt` — actual branch/HEAD/main/status at Stage 0.
- `baseline-source-hashes.txt` — 179 relevant baseline paths (detection source/tests, V0.4.0 docs/evidence, Cargo/fuzz wiring, manifests).
- `historical-verification.json` — Phase 1.2/Phase 1/review-r1/architecture/decision-closure manifest verification and Phase 1.2 baseline comparison.
- `stage0-test-results.log` — actual rerun of `cargo test -p layertrace-detection` (102 passed), `cargo test -p layertrace-similarity` (82 passed), `cargo test --workspace` (525 passed, 3 ignored).
- `integrity-report.json`, `manifest.sha256` — verify Stage 0 evidence files (manifest excludes itself; 8/8 entries verified after README index inclusion).

Stage 0 verdict: baseline understood; no stop condition; no source changes. Next authorized stage: Stage 1 — Phase 1.2 Residual Hardening (R-11, R-12, R-15). Phase 1.3/Phase 2 not started.
