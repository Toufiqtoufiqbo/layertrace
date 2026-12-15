# Fuzz targets and synthetic seeds

Targets live in `fuzz_targets/` and are managed with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). Curated synthetic seeds
live in `seeds/` and are tracked in Git.

## Targets

| Target | Source | Surface | Tracked synthetic seeds (`seeds/`) |
| ------ | ------ | ------- | ---------------------------------- |
| `pe` | `fuzz_targets/pe.rs` | PE COFF/optional header, sections, imports/exports; the wrapper prepends a `MZ`/`PE\0\0` stub | `minimal-pe-body.bin` (valid PE32 body from offset `0x84` of the test builder), `hostile-coff-body.bin` (`0xFF` fields) |
| `elf` | `fuzz_targets/elf.rs` | ELF header, program headers, dynamic section, sections, symbols; the wrapper prepends the ELF64 LE identification | `minimal-elf64-body.bin` (valid ELF64 body without identification), `hostile-elf64-body.bin` (`0xFF` fields) |
| `macho` | `fuzz_targets/macho.rs` | Mach-O header and load commands; the wrapper prepends the thin 64-bit LE magic | `minimal-macho64-body.bin` (valid thin Mach-O 64 body without magic), `hostile-load-commands.bin` (`0xFF` load commands) |
| `layer-engine` | `fuzz_targets/layer_engine.rs` | Detection, ZIP/TAR/GZIP, Base64/hex decoding, embedded scanning and all recursion limits | `plain-utf8.txt`, `base64-text.txt` (valid Base64 of synthetic text), `small-stored.zip` (stored ZIP with `seed.txt`) |
| `zip_consistency` | `fuzz_targets/zip_consistency.rs` | EOCD/ZIP64 EOCD, central directory, local headers, ZIP64 extras and data descriptors | `stored-basic.zip` (stored ZIP), `streaming-descriptor.zip` (ZIP with data descriptor), `truncated-local-header.bin` (truncated header) |
| `report_parsing` | `fuzz_targets/report_parsing.rs` | Evidence ledger, case report and signature record parsing plus verification | `case-report.json`, `evidence-ledger.json`, `signature-record.json` (from a synthetic one-file case) |

All seeds are synthetic, non-malicious and contain no private keys, credentials
or personal paths. The JSON seeds were produced by scanning a temporary case
containing only a synthetic `note.txt`; `signature-record.json` was signed with
an ephemeral throwaway key that was not retained or committed. The binary seed
files are deterministic hand-built byte arrays; their layouts are documented in
the table above and in the corresponding Rust test builders.

## Local commands

```console
cd fuzz
cargo +nightly fuzz run pe -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run elf -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run macho -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run layer-engine -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run zip_consistency -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
cargo +nightly fuzz run report_parsing -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1
```

Before running, copy the tracked seeds into the generated corpus:

```console
for target in pe elf macho layer-engine zip_consistency report_parsing; do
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
for target in pe elf macho layer-engine zip_consistency report_parsing; do
  cargo fuzz run "$target" -- -max_total_time=60 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 2>&1 | tee "fuzz/logs/$target.log"
done
```

The job continues through all targets, exits nonzero if any target fails, and
always uploads `fuzz/corpus`, `fuzz/artifacts` and `fuzz/logs` as the
`fuzz-corpus-and-artifacts` artifact.

## Corpus policy

- `seeds/` is tracked and contains only reviewed synthetic inputs.
- `corpus/`, `artifacts/` and `coverage/` are generated and git-ignored; the CI
  cache preserves the evolving corpus and the artifact upload preserves crash
  reproducers and per-target logs.
- Add a crashing input to `corpus/<target>/` locally to keep a reproducer; add
  reviewed synthetic starting points to `seeds/<target>/`.

## Platform note

cargo-fuzz could not be built on the Windows/MinGW toolchain used for the
V0.1.2 audit (`libfuzzer-sys`'s Windows C++ runtime fails with MinGW g++). The
six targets are exercised by the Linux CI job; Windows runs deterministic
mutation fuzzing (`crates/*/tests/mutation_fuzz.rs`) and the ZIP corpus tests
instead.
