# V0.3.1 Security, Licensing and Data-Handling Review

## New/changed production code

- `crates/similarity/src/similarity.rs` — empty-surface candidate-token
  fallback (coarse metadata tokens scoped to otherwise tokenless binaries).
- `crates/similarity/src/corpus.rs` — pure `select_candidate_pairs` helper
  extracted with identical filter/cap semantics for testability/fuzzing;
  `search_corpus` calls it.
- `crates/similarity/src/lib.rs` — re-export helper.
- `crates/similarity/tests/v031_regressions.rs` — new regression tests.
- `fuzz/fuzz_targets/similarity.rs` — candidate-filtering and empty-surface
  token invariant coverage; `fuzz/seeds/similarity/pe-zero-sections.bin`
  added; `fuzz/README.md` seed description updated.
- `crates/similarity/examples/evaluate_v031.rs` — evaluation-only harness
  (new file; not part of production CLI/library).
- No change to `apps/layertrace-cli` in V0.3.1; no report/graph schema
  changes; no new external dependencies (`Cargo.lock` unchanged in V0.3.1).

## Automated checks

- Non-test similarity library scan: no `unsafe`, no `std::process`/network
  calls, no `unwrap`/`expect`/`panic!` in data paths (only one `unwrap` in a
  `#[cfg(test)]` unit test in `limits.rs`).
- `cargo audit --no-fetch`: exit 0, 1,662 cached advisories, 131 crate
  dependencies scanned; log `security/cargo-audit-no-fetch.log`.
- Workspace tests after fix: **371 passed, 0 failed, 3 existing ignored**
  (`regression/workspace-tests-after-fix.stdout.log`).
- Regression tests: `v031_regressions` 2/2 passed (empty-surface pair found;
  pure candidate filter deterministic/same-format/cap/mismatch safety).
- Fuzz campaign: 300 s Windows GNU/libFuzzer with V0.2.6 hardened archive,
  76,747 executions, 0 crashes/timeouts/OOM, 1,862 new corpus entries
  (`fuzz/similarity-fuzz-results.json`); no sanitizer/Linux validation
  claimed.
- CLI reliability: 26/26 checks passed (`cli/cli-reliability-results.json`),
  including spaces/Unicode paths, permission-denied error (exit 1),
  unsupported/malformed exit 7, size/timeout/pair-cap exit 6, invalid report
  exit 4, overwrite and in-corpus output refusal, deterministic bytes, and
  source files unchanged.

## Dataset handling and licensing

- Samples are real open-source binaries only; **no malware** and no
  attribution/family labels. All 83 samples (19 projects) are stored outside
  Git/artifacts on `D:\v031-corpus\samples`; only manifests/hashes/feature
  results are in `artifacts/v0.3.1-similarity-evaluation/`.
- Samples were never executed, never sent to external services, and were
  downloaded only from official trusted sources:
  - GitHub official project release assets (40 files; ripgrep/jq verified
    against release SHA-256 sidecars).
  - `deb.debian.org` official bullseye/bookworm packages (22 files; each
    `.deb` SHA-256 verified against release `Packages.gz`).
  - Existing local Git for Windows and WinLibs GCC/binutils binaries
    (16 files; referenced in place, not executed).
  - Five controlled builds from an authored CC0 source (5 files).
- Licenses: every sample has a license identifier, URL/source and evidence
  in `dataset/license-records.json`; external binaries are not redistributed
  in the repository. The only downloaded helper is standalone `7zr.exe`
  (7-Zip 26.04, SHA-256 `256feca8...`, used solely to extract `data.tar.xz`),
  kept under `D:\v031-corpus\tools` and not committed.
- No sample was written into `artifacts/` except the authored C source text
  (`dataset/controlled/controlled_source.c`) and manifests/results; no
  external executable bytes are present in repository/artifacts.
- Ground-truth splits are project-confined; `ground-truth/
  split-leakage-audit.json` verifies 0 leaks and 0 duplicate hashes.

## Residual security/robustness risks

- Candidate fallback only addresses empty-surface pairs; real-world standard
  section names still make 100% of same-format pairs candidates (no work
  reduction) and the pair cap can drop same-origin/high-score pairs with
  only aggregate truncation flags visible.
- Relocation-sensitive content bytes are not masked; 1 MiB sample cap hides
  modifications beyond sampled bytes; short sections (<256 B) can yield
  content score 0 with overall 0.75 when all other components match.
- No Linux/sanitizer/MSVC validation; 300 s fuzz campaign is still bounded.
- No real-world labelled dataset beyond 83 benign samples; no malware-family
  or attribution evaluation is possible or claimed.
