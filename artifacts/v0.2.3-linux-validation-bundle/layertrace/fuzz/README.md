# Fuzz targets and seeds

Targets live in `fuzz_targets/` and are managed with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). Curated starting seeds
live in `seeds/` and are tracked in Git.

## Targets

| Target | Source | Surface | Tracked seeds (`seeds/`) |
| ------ | ------ | ------- | ---------------------------------- |
| `pe` | `fuzz_targets/pe.rs` | PE COFF/optional header, sections, imports/exports; the wrapper prepends a `MZ`/`PE\0\0` stub | `minimal-pe-body.bin` (valid PE32 body from offset `0x84` of the test builder), `hostile-coff-body.bin` (`0xFF` fields), `crash-export-ordinal-overflow.bin` (regression payload from the export-ordinal fuzz crash) |
| `elf` | `fuzz_targets/elf.rs` | ELF header, program headers, dynamic section, sections, symbols; the wrapper prepends the ELF64 LE identification | `minimal-elf64-body.bin` (valid ELF64 body without identification), `hostile-elf64-body.bin` (`0xFF` fields), `crash-dynamic-entry-overflow.bin` (regression payload from the `PT_DYNAMIC` offset fuzz crash) |
| `macho` | `fuzz_targets/macho.rs` | Mach-O header and load commands; the wrapper prepends the thin 64-bit LE magic | `minimal-macho64-body.bin` (valid thin Mach-O 64 body without magic), `hostile-load-commands.bin` (`0xFF` load commands) |
| `layer-engine` | `fuzz_targets/layer_engine.rs` | Detection, ZIP/TAR/GZIP, Base64/hex decoding, embedded scanning and all recursion limits | `plain-utf8.txt`, `base64-text.txt` (valid Base64 of synthetic text), `small-stored.zip` (stored ZIP with `seed.txt`) |
| `zip_consistency` | `fuzz_targets/zip_consistency.rs` | EOCD/ZIP64 EOCD, central directory, local headers, ZIP64 extras and data descriptors | `stored-basic.zip` (stored ZIP), `streaming-descriptor.zip` (ZIP with data descriptor), `truncated-local-header.bin` (truncated header) |
| `report_parsing` | `fuzz_targets/report_parsing.rs` | Evidence ledger, case report and signature record parsing plus verification | `case-report.json`, `evidence-ledger.json`, `signature-record.json` (from a synthetic one-file case) |
| `graph` | `fuzz_targets/graph.rs` | Graph construction from synthetic neutral facts under strict/clamped limits, validation, bounded queries (ancestors, descendants, evidence, operations, origin trace, components), JSON round-trip and export assembly/revalidation | `graph-build.json` (valid 17-node/18-edge graph), `graph-export.json` (valid export document), `graph-invalid-endpoint.json` (dangling edge endpoint), `graph-export-tampered-source.json` (export claiming authenticity with a mismatched source schema and no integrity digest), `graph-empty-metadata.json` (minimal empty graph) |

All seeds are non-malicious and contain no private keys, credentials or personal
paths. The JSON seeds were produced by scanning a temporary case containing only
a synthetic `note.txt`; `signature-record.json` was signed with an ephemeral
throwaway key that was not retained or committed. The hand-built binary seed
files are deterministic byte arrays; their layouts are documented in the table
above and in the corresponding Rust test builders. The two `crash-*.bin` seeds
are preserved payloads from fuzzing that exposed fixed parser overflow defects;
byte-identical copies live under `crates/binary-analysis/tests/fixtures/` for
the deterministic regression tests. The `graph` seeds are self-contained
synthetic documents; the tampered variants are deliberately invalid so the
target exercises rejection paths as well as acceptance.

## Local commands

```console
cd fuzz
cargo +nightly fuzz run pe -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run elf -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run macho -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run layer-engine -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run zip_consistency -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run report_parsing -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run graph -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
```

Before running, copy the tracked seeds into the generated corpus:

```console
for target in pe elf macho layer-engine zip_consistency report_parsing graph; do
  mkdir -p "fuzz/corpus/$target"
  cp -n "fuzz/seeds/$target/"* "fuzz/corpus/$target/"
done
```

## CI commands

The `fuzz` job in `.github/workflows/ci.yml` runs on `ubuntu-latest` and is
triggered by `push`, `pull_request` and `workflow_dispatch`. After restoring the
cached corpus it copies `fuzz/seeds/<target>/*` into `fuzz/corpus/<target>/`,
then runs every target with the same bounded settings:

```console
for target in pe elf macho layer-engine zip_consistency report_parsing graph; do
  cargo fuzz run "$target" -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 2>&1 | tee "fuzz/logs/$target.log"
done
```

The job continues through all targets, exits nonzero if any target fails, and
always uploads `fuzz/corpus`, `fuzz/artifacts` and `fuzz/logs` as the
`fuzz-corpus-and-artifacts` artifact.

## Corpus policy

- `seeds/` is tracked and contains only reviewed, non-malicious inputs.
- `corpus/`, `artifacts/` and `coverage/` are generated and git-ignored; the CI
  cache preserves the evolving corpus and the artifact upload preserves crash
  reproducers and per-target logs.
- Add a crashing input to `corpus/<target>/` locally to keep a reproducer; add
  reviewed starting points to `seeds/<target>/`.
- Inputs that exposed parser defects are kept as reviewed regression seeds in
  `seeds/` and exercised deterministically by
  `crates/binary-analysis/tests/fuzz_regressions.rs`, which reconstructs the
  same wrappers as the fuzz targets. CI uploads the full corpus, crash
  artifacts and per-target logs as `fuzz-corpus-and-artifacts`.

## Platform note

cargo-fuzz could not be built on the Windows/MinGW toolchain used for the V0.1.2
and V0.2.1 audits: `libfuzzer-sys`'s bundled libFuzzer C++ sources fail to
compile with MinGW g++ (`FuzzerExtFunctionsWindows.cpp`), and the MSVC target
has no `link.exe` on the audit host. The seven targets are therefore exercised
by the Linux CI job; Windows runs deterministic mutation fuzzing
(`crates/*/tests/mutation_fuzz.rs`), the ZIP corpus tests and the graph property
tests instead. As a local smoke check the `graph` target body was compiled
standalone with the libFuzzer entry point replaced by a file-reading `main` and
executed against every tracked seed plus edge inputs (all exit 0); this is not
coverage-guided fuzzing and is not reported as such.
