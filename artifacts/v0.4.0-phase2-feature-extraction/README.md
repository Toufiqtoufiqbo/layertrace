# LayerTrace V0.4.0 Phase 2 — Feature Extraction Evidence Index

Evidence bundle for **Phase 2 — Deterministic Feature Extraction** of the V0.4.0 detection core.

This phase implements the bridge from the static parsers (`layertrace-binary-analysis`) to the detection evaluator: `extract_feature_context(&BinaryAnalysis) -> FeatureContext`, following the frozen `V040_FEATURE_CONTRACT.csv`, plus activation tests for the five approved MVP rules.

**The five official rules remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW` (active count 0).** No rule is activated, no malware/safe verdict is produced, and no evidence/report/graph/CLI integration is added. `crates/detection/src/rule.rs` is byte-identical to the baseline (frozen ruleset intact). Rule activation remains a later gate.

| File | Purpose |
|---|---|
| `V040_PHASE2_FEATURE_EXTRACTION.md` | Phase 2 report (byte-identical copy of `docs/V0.4.0_PHASE2_FEATURE_EXTRACTION.md`). |
| `baseline-git-state.txt`, `baseline-source-hashes.txt` | Baseline commit/branch (HEAD `1967321bd`) and hashes of invariant files Phase 2 must not touch. |
| `detection-tests.log` | `cargo test -p layertrace-detection --locked` (129 passed, 0 failed, 0 ignored). |
| `workspace-tests.log` | `cargo test --workspace --locked` (552 passed, 0 failed, 3 pre-existing ignored). |
| `clippy.log` | `cargo clippy -p layertrace-detection --all-targets --locked` (exit 0; no warnings from new files). |
| `final-git-state.txt`, `final-source-hashes.txt` | Pre-commit working-tree state and hashes of changed/new files plus invariants. |
| `integrity-report.json`, `manifest.sha256` | Machine-readable verification/integrity report and evidence-bundle manifest. |

Source changes:
- `crates/detection/src/extract.rs` (new) — the feature extractor.
- `crates/detection/src/lib.rs` (+2 lines) — additive module wiring (`mod extract;`, `pub use extract::extract_feature_context;`).
- `crates/detection/tests/phase2_feature_extraction.rs` (new) — 13 activation/availability tests.
- `docs/V0.4.0_PHASE2_FEATURE_EXTRACTION.md` (new) — the report.

No `Cargo.toml`/`Cargo.lock`, rule definition/status, fuzz target/seed, parser, or historical evidence was changed.