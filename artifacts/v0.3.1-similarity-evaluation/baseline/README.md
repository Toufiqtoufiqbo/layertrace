# V0.3.1 Baseline Snapshot

- Git state before any V0.3.1 work: `checksums/git-state-before.txt`
  (branch `feature/v0.2-evidence-graph`, HEAD
  `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`, main
  `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`; pre-existing V0.2.x/V0.3.0
  working-tree changes listed there).
- Baseline SHA-256 manifest of the working tree as V0.3.1 began (1,323
  entries: docs, V0.3.0 similarity crate/CLI/graph/fuzz files,
  `fuzz/seeds/similarity`, `artifacts/v0.3.0-similarity-engine`, and
  tracked files modified through V0.3.0): `checksums/
  baseline-working-tree.sha256`.
- Prior protected manifests copied before any edits:
  `prior-docs-and-fuzz-binaries-before.sha256` (20),
  `prior-fuzz-seeds-v026.sha256` (22), `v030-deliverables-before.sha256`
  (1,302 V0.3.0 deliverables), `legacy-fixture-before.sha256` (4).
- Pre-fix evaluation results snapshot (21 JSON files):
  `baseline/pre-fix-results/`, hashes in
  `checksums/pre-fix-results.sha256`. This includes the defect baseline
  (fixture candidates 195/282, high-score recall 106/107, missed
  zero-section pair score 1.0), pre-fix metric/weight/normalization/content/
  graph/CLI-evidence/benchmark outputs, and pre-fix corpus arithmetic.
- No baseline file was overwritten. Post-fix outputs are written in the
  corresponding evaluation directories and clearly reflect the fixed
  candidate fallback; baseline copies remain for before/after comparison.
- Exact source files intentionally changed after the baseline:
  `crates/similarity/src/similarity.rs` (empty-surface fallback),
  `crates/similarity/src/corpus.rs` (pure candidate helper),
  `crates/similarity/src/lib.rs` (re-export),
  `fuzz/fuzz_targets/similarity.rs` (candidate-filter fuzz coverage),
  `fuzz/README.md` (seed/fuzz documentation), plus new additive files
  (`crates/similarity/tests/v031_regressions.rs`,
  `crates/similarity/examples/evaluate_v031.rs`,
  `fuzz/seeds/similarity/pe-zero-sections.bin`, V0.3.1 docs/artifacts).
  No prior V0.3.0 doc/artifact/test/fixture/seed was replaced; V0.3.0
  artifacts and docs remain byte-identical to baseline.
