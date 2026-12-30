# LayerTrace V0.2.3 Linux validation bundle

Self-contained snapshot of the LayerTrace working tree, prepared for Linux runtime
validation and real coverage-guided fuzzing. No GitHub connection is required:
copy the folder to a Linux host and run the scripts.

## Provenance

| Item | Value |
|------|-------|
| Repository | `layertrace` |
| Branch | `feature/v0.2-evidence-graph` |
| HEAD | `fc97d1e32ee88b0691fb2b3da16050f8213c58a2` (V0.2.0 tip) |
| Base (V0.1.3, preserved) | `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2` |
| Working tree | V0.2.1, V0.2.2 and V0.2.3 changes are **uncommitted**; this bundle copies the actual working tree, not `git archive HEAD` |
| Prepared on | Windows 10 x64, 2026-12-16 |
| Bundle creation status | Linux validation has **not** been performed; this bundle exists because no Linux environment is available on the preparation host |

`layertrace/` is a byte-for-byte copy of the working tree (169 files, ~1.3 MB)
excluding `.git/`, `target/`, generated fuzz output and `audit/logs/`. It includes
every modified and untracked V0.2.1/V0.2.2 file, the `fuzz/Cargo.lock` (gitignored
but required for reproducible fuzz builds) and the local historical fixtures
`audit/legacy-cases/` (gitignored; produced by an earlier audit).

## Requirements

- Linux x86_64 (Ubuntu 22.04/24.04 or equivalent), internet access to crates.io
  for the first build (dependencies are not vendored), or a pre-populated Cargo cache.
- `rustup`, `clang`, `cmake`, `build-essential`, `pkg-config` (for libFuzzer and
  the workspace dependencies).
- Disk: about 5 GB for both toolchains and build output. RAM: 4 GB+ recommended.

## Toolchain setup (pinned versions)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

rustup toolchain install 1.100.1 --component rustfmt clippy
rustup toolchain install nightly-2026-12-13
cargo +nightly-2026-12-13 install cargo-fuzz --version 0.13.2 --locked
cargo install cargo-audit
sudo apt-get update && sudo apt-get install -y clang cmake build-essential pkg-config
```

If the pinned nightly `nightly-2026-12-13` can no longer be installed, use the
newest nightly, record the deviation in your results and note it in
`logs/summary.txt`. Do not silently substitute a different stable toolchain.

## Verify and run

```bash
cd v0.2.3-linux-validation-bundle

# 1. Integrity + tools only (no tests, no fuzzing)
CHECK_ONLY=1 ./run_validation.sh

# 2. Full validation: fmt, clippy, workspace tests, graph release tests,
#    release build, audit, security regressions, legacy CLI, 7 fuzz targets
./run_validation.sh

# 3. Fuzzing alone, or a single target
./run_fuzz.sh
./run_fuzz.sh graph
FUZZ_SECONDS=300 ./run_fuzz.sh graph
```

Both scripts must be executable (`chmod +x run_validation.sh run_fuzz.sh`) or
invoked as `bash run_validation.sh`.

## What the scripts do

`run_validation.sh`:

1. Prints tool versions (Rust, Cargo, rustup toolchains, cargo-fuzz, cargo-audit,
   clang, LLVM).
2. Fails with exit 3 if a required tool/toolchain is missing.
3. Verifies every file against `manifest.sha256` (exit 4 on mismatch).
4. Runs, each in its own log under `logs/`: `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
   `cargo test --workspace`, `cargo test -p layertrace-investigation-graph --release`,
   `cargo build --workspace --release`, `cargo audit`.
5. Re-runs the graph security suites explicitly (`security_audit_v021`,
   `independent_reproof_v022`, `properties`).
6. Runs the legacy CLI (`verify`, `graph validate`) against the committed V0.1.1
   fixture and the local V0.1.1/V0.1.2 audit cases.
7. Runs all seven fuzz targets through `run_fuzz.sh`.
8. Writes `logs/summary.txt` and exits nonzero if any stage failed.

`run_fuzz.sh` runs the targets sequentially (`pe`, `elf`, `macho`,
`layer-engine`, `zip_consistency`, `report_parsing`, `graph`), 60 seconds each by
default, with `-rss_limit_mb=2048 -seed=1 -print_final_stats=1`, a wall-clock
`timeout` per target, seeds copied into the corpus, per-target logs under
`fuzz-logs/`, and crash/timeout/OOM artifacts kept in `fuzz/artifacts/<target>/`.
It records executions, exec/s, coverage, corpus size before/after and artifact
counts in `fuzz-logs/summary.txt`.

## Generated output (not part of the manifest)

`layertrace/target/`, `layertrace/fuzz/corpus/`, `layertrace/fuzz/artifacts/`,
`logs/`, `fuzz-logs/`. Source files are never modified by the scripts.

## Known limitations at bundle creation

- No Linux host was available on the preparation machine (WSL has no
  distribution; Docker/Podman are not installed), so nothing in this bundle has
  been executed on Linux yet.
- Hosted GitHub CI cannot run until an authorized push creates a remote branch.
- The `audit/legacy-cases` fixtures are gitignored local files: their provenance
  cannot be reproduced from Git alone.
- Historical fixtures exist only for report versions 0.1.1 and 0.1.2; 0.1.0 and
  0.1.3 are unavailable, and no signed legacy report exists.
