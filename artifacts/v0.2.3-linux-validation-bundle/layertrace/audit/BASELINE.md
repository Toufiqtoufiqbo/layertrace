# Audit baseline (LayerTrace V0.1.1)

## Environment

| Item | Value |
| ---- | ----- |
| Platform | Windows 10 x64 (AMD64) |
| Toolchain | `rustc 1.100.1 (20ddd0171 2025-11-25)` / `cargo 1.100.1` |
| Host triple | `x86_64-pc-windows-gnu` |
| Linker | WinLibs MinGW-w64 GCC 16.2.0 (UCRT) |
| rustfmt | 1.11.0-stable |
| clippy | 0.1.100 |
| cargo-audit | 0.23.0 (installed for this audit) |
| Git | **not available in this environment; the directory is not a Git repository** |

Because there is no Git repository, the audit baseline is a source-tree hash
over sorted relative paths and file SHA-256 digests (LF-joined, UTF-8), excluding
`target/`, `layertrace-cases/` and `audit/`:

```
files: 68
source-tree SHA-256: f2ae7bb5fa85279b6b0ee34de594a900b0b01f1ad41d6384a13c70b0fb3aa797
```

The manifest is preserved in `audit/logs/source-tree-manifest.txt`.

## Workspace structure (resolved discrepancy)

`cargo metadata --no-deps` lists **8 workspace packages**:

1. `layertrace-core`
2. `layertrace-evidence`
3. `layertrace-file-intelligence`
4. `layertrace-layer-engine`
5. `layertrace-binary-analysis`
6. `layertrace-reporting`
7. `layertrace-analyzer`
8. `layertrace-cli` (binary `layertrace`)

The previous delivery narrative claimed "9 packages (8 libraries + CLI)". That
was **incorrect**: there are 7 libraries and 1 binary, 8 packages total. The
count in the narrative was wrong; the workspace itself is consistent. This is a
documentation defect, not a code defect.

## The `arduino-cli` reference

The previous narrative contained the line
`arduino-cli → analyzer → ...` when describing the dependency direction.

Investigation: a case-insensitive full-text search over every file in the
repository (excluding `target/`) returns **zero matches** for `arduino`.
`arduino-cli` is not a dependency, a binary, a file or a string in the project.
It was an erroneous token in the narrative only, with no effect on the code or
build. The correct direction is `layertrace-cli → layertrace-analyzer → ...`.
This audit corrects the record.

## Baseline commands and raw logs

All were run from the repository root before any change:

| Command | Exit code | Raw log |
| ------- | --------- | ------- |
| `cargo test --workspace` | 0 | `audit/logs/baseline-cargo-test.log` |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | `audit/logs/baseline-clippy.log` |
| `cargo fmt --all -- --check` | 0 | `audit/logs/baseline-fmt-check.log` |
| `cargo build --release` | 0 | `audit/logs/baseline-release-build.log` |

Baseline test count: **147 passed, 0 failed** across 11 test targets.
Baseline release binary: `target/release/layertrace.exe`, 2,269,220 bytes.
