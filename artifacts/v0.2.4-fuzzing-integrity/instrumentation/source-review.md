# V0.2.4 libFuzzer Source and Build Audit

## Scope and provenance

Audited location: `artifacts/v0.2.3-windows-validation/tools/libfuzzer/` and
`tools/patches/` (read-only; nothing under V0.2.3 was changed during V0.2.4).
All 92 V0.2.3 tooling files were SHA-256 fingerprinted before use in
`../checksums/v023-tools-before.sha256`.

Source origin: vendored C++ sources of `libfuzzer-sys 0.4.13` at
`C:\Users\Rahim\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\libfuzzer-sys-0.4.13\libfuzzer`.
Byte-for-byte SHA-256 comparison of every `.cpp`, `.h`, and `.def` file found:

- Only **`FuzzerExtraCountersWindows.cpp`** and **`FuzzerTracePC.cpp`** differ
  from the vendored originals.
- Saved `.orig` files under `tools/patches/` match the vendored originals
  exactly (`E4E6BCA5...F801C` and `04D0F8AD...618E`).
- `FuzzerExtFunctionsWindows.cpp` is **unmodified** at source level.
- Local additions: `sancov_markers.c`, `sancov_markers.o`, build objects and
  `libfuzzer.a` (18,274,982 bytes), and an unchanged upstream `README.txt`.
- No local source file imports production LayerTrace code; no production
  `Cargo.toml`/`Cargo.lock`/fuzz target was changed.

## Build and link configuration (observed)

Local libFuzzer static archive build (`g++ 16.2.0`, MinGW-W64 UCRT POSIX SEH):

```text
g++ -O2 -ffunction-sections -fdata-sections -g -gdwarf-2 \
    -fno-omit-frame-pointer -m64 -std=c++17 -w \
    -D__pragma(x)= -D__builtin_function_start(fn)=((void*)0) \
    -c <libfuzzer .cpp files>
g++ ... -c sancov_markers.c
ar rcs libfuzzer.a <objects including sancov_markers.o>
```

Build logs: `tools/libfuzzer-build.log` (per-file OK statuses; initial failure
on unmodified `FuzzerExtFunctionsWindows.cpp` before macro workaround) and
`../fuzz-build-final-graph.log`, `../fuzz-build-all.log` (cargo-fuzz build
exit 0). The archive has no MSVC runtime dependency; C++ stdlib is linked via
`CUSTOM_LIBFUZZER_STD_CXX=stdc++`.

Fuzz target build (V0.2.3 and V0.2.4 synthetic harness):

```text
cargo +nightly-x86_64-pc-windows-gnu fuzz build [-s none] \
  --target x86_64-pc-windows-gnu --release
RUSTFLAGS="-C link-arg=-Wl,--no-gc-sections"
CUSTOM_LIBFUZZER_PATH=<...>/tools/libfuzzer/libfuzzer.a
CUSTOM_LIBFUZZER_STD_CXX=stdc++
```

Compiler instrumentation flags applied by cargo-fuzz 0.13.2 (`-s none`, no
ASan) as recorded in `../fuzz-build-rustflags-test.log` and builds:

```text
-Cpasses=sancov-module
-Cllvm-args=-sanitizer-coverage-level=4
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters
-Cllvm-args=-sanitizer-coverage-pc-table
-Cllvm-args=-sanitizer-coverage-trace-compares
--cfg fuzzing
-Cllvm-args=-simplifycfg-branch-fold-threshold=0
-Cdebug-assertions -Ccodegen-units=1
-C link-arg=-Wl,--no-gc-sections
```

`--no-include-main-msvc` was **not used** in V0.2.3; a search of all V0.2.3
logs/scripts found 0 occurrences. `cargo fuzz run --help` (0.13.2) documents
it as controlling the MSVC-only `/include:main` linker argument, which is not
applicable to the GNU target. No `/include:main` argument is present.

## Section layout and runtime ranges

Instrumentation markers `sancov_markers.c` define:
`__start___sancov_cntrs` (.SCOV$CA, 8 B), `__stop___sancov_cntrs` (.SCOV$CZ),
`__start___sancov_guards` (.SCOV$GA), `__stop___sancov_guards` (.SCOV$GZ),
`__start___sancov_pcs` (.SCOVP$A, 8 B), `__stop___sancov_pcs` (.SCOVP$Z).
Compiler-emitted counters/PC entries land in `.SCOV$CM`/`.SCOVP$M` and merge
between start/stop markers in suffix order.

Measured examples:

- Production `graph.exe` (V0.2.3 build):
  - `__start___sancov_cntrs=0x140278000`, `__stop___sancov_cntrs=0x14027ea8c`,
    delta 0x6a8c=27,276; runtime logs loaded 27,268 counters in
    `[start+8, stop)`; PC table delta = 8 + 27,265*16 = 0x6a818; runtime loaded
    27,265 PCs `[start_pcs+8, stop_pcs)`. Excess = 3 bytes.
  - `.SCOV` section size 0x6a9c includes counters, guard markers and alignment.
- Synthetic harness (`synth.exe`, build-a and build-b, identical layout):
  - counters=544, PCs=542, excess=2; symbol delta 552 = 8 + 544; PC delta
    8680 = 8 + 542*16; section sizes `.SCOV` 0x23c, `.SCOVP` 0x21ec.
  - Runtime range logging and symbol arithmetic are in
    `../instrumentation/harness-results.log` and `../instrumentation/section-layout.log`.

Start/stop marker bytes are excluded from both runtime ranges (runtime begins
8 bytes after `__start___sancov_*` and ends exactly at `__stop___sancov_*`).
The only discrepancy between counters and PCs is the 0-3 byte tail caused by
GNU ld aligning the `.SCOV$CZ` section/marker to a 4-byte boundary.

## `extra_counters` layout

`FuzzerExtraCountersWindows.cpp` original MSVC layout uses:
`.data$__libfuzzer_extra_countaaa` (16-byte aligned start marker array, 16 B),
optional user counters in `.data$__libfuzzer_extra_counters`, and
`.data$__libfuzzer_extra_countzzz` (1-byte stop marker, align 1).
`ExtraCountersBegin()` = start + 16; `ExtraCountersEnd()` = &stop;
`ClearExtraCounters()` zeroes `[Begin, End)` with `SecureZeroMemory`.

Observed production `graph.exe`: start `0x140277800`, stop `0x140277810`
(begin=stop=0x140277810, length 0); no extra counters are used by LayerTrace
targets, so no user data lies between markers.

Synthetic harness defines a 32-byte array plus 16-byte sentinel arrays before
and after. Layout from `section-layout.log`:

```text
sentinel_before 0x140131aa0 (16 B)
start marker    0x140131ab0 (16 B)
user counters   0x140131ac0..0x140131ae0 (32 B, begin=0x140131ac0, end=0x140131ae0)
stop marker     0x140131ae0
sentinel_after  0x140131af0 (16 B)
```

Every synthetic run printed `INFO: 32 Extra Counters` and passed in-target
sentinel assertions; `ClearExtraCounters` therefore zeroed the 32 user bytes
only and did not overlap the sentinels.

## Dependency patch-safety summary

|---|---|---|
| `FuzzerExtraCountersWindows.cpp` | GNU section attributes replace ignored MSVC `__declspec(allocate)`; verified range length 32 + sentinels + zero-length in production |
| `FuzzerTracePC.cpp` | Trims only tail padding 1..3 bytes in single-module/table case; assumes tail bytes are unreferenced alignment padding, not real counters |
| `sancov_markers.c` | Defines missing COFF boundary symbols; markers excluded from runtime ranges; guard markers unused but harmless |
| `RUSTFLAGS --no-gc-sections` | Preserves `.SCOVP$M` PC table from linker GC; increases binary size; no coverage relaxation |
| compile-time `__pragma`/`__builtin_function_start` macros | Compiles unmodified Windows hook loader with g++; consequence: ALL optional sanitizer hooks resolve to null (not just three warnings) |

Detailed patch analysis, assumptions, boundary checks, and failure modes are in
`patches-review.md`.
