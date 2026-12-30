# V0.2.4 Patch-by-Patch Audit

All patches are confined to the local V0.2.3 tooling under
`artifacts/v0.2.3-windows-validation/tools/`. Originals and `.patch` files
were preserved unchanged. None of these patches was added to production
crates or `Cargo.toml`/`Cargo.lock`.

## 1. `FuzzerExtraCountersWindows.cpp`

**Original behavior.** MSVC uses `#pragma section` plus `__declspec(allocate)`
to put a 16-byte aligned `__start___libfuzzer_extra_counters[16]` in
`.data$__libfuzzer_extra_countaaa` and `__stop___libfuzzer_extra_counters` in
`.data$__libfuzzer_extra_countzzz`. Runtime extra-counter range is
`[start + 16, &stop)`; `ClearExtraCounters` calls
`SecureZeroMemory(Begin, End - Begin)`.

**Modification.** Replaced both `__pragma`/`__declspec(allocate)` pairs with
`__attribute__((section(".data$..."), used))` while keeping alignment 16 for
start and 1 for stop. The patch is in `patches/FuzzerExtraCountersWindows.patch`.

**Why necessary.** MinGW g++ ignores `__declspec(allocate(...))`. In V0.2.3
GDB showed `ClearExtraCounters` passing an enormous length to `__stosb`
because the start/stop symbols were placed in the wrong order in `.data`,
crashing every target with `0xC0000005` before input processing. GNU section
attributes restore the intended ordering.

**Assumptions introduced.** (a) GNU ld PE sorts `.data$<suffix>` subsections
lexicographically by suffix; (b) no unrelated section with suffix between
`...countaaa` and `...countzzz` is present; (c) `used` prevents elimination;
(d) if user extra counters are present, their section suffix sorts between
`...countaaa` and `...countzzz`.

**Memory / arithmetic / indexing.** No array indexing or arithmetic change in
the patch itself. `Begin = start + sizeof(start)` (start is a 16-byte array;
address of start symbol through array decay is exercised as documented by
upstream). `End - Begin` is a `ptrdiff_t` converted to `size_t` by
`SecureZeroMemory`; if ordering breaks, underflow occurs - this is exactly the
failure mode observed before the patch. With correct ordering, Begin <= End.
Production `graph.exe` layout: start `0x140277800`, stop `0x140277810`
(Begin == End, length 0). Synthetic harness: Begin `0x140131ac0`, stop
`0x140131ae0`, length exactly 32; sentinels at `0x140131aa0` and `0x140131af0`
are outside and passed assertions over all 78 synthetic runs.

**Can it silently discard valid coverage?** It only determines which bytes
`ClearExtraCounters` zeroes between runs. In target binaries no extra counters
exist (length 0), so nothing is cleared. With user extra counters, GNU ld can
align the stop marker to 4 bytes, so up to 3 bytes of inter-section padding
could be included in `[Begin, End)`; they are linker padding, not unrelated
data, and are zeroed harmlessly. No inline counters or PC tables are touched.

**Can it create artificial coverage/features?** No. It defines only boundary
markers; extra counter bytes are zeroed, and targets do not define extra
counters. Synthetic extra counters remained 32 bytes and sentinels intact; no
unexplained coverage appeared.

**Can it miss paths?** No inline coverage impact. If a future target uses
extra counters, they are still cleared and reported if present; the 3-byte
alignment-padding caveat could make the reported extra-counter count include
up to 3 padding bytes, but cannot hide real extra counters.

## 2. `FuzzerTracePC.cpp` padding trim

**Original behavior.** `TracePC::PrintModuleInfo()` prints loaded module and
PC-table counts, then checks:
`if (NumInline8bitCounters && NumInline8bitCounters != NumPCsInPCTables) { print
ERROR; _Exit(1); }`. Then it counts extra counters and computes maximum
features. No coverage data is modified in the original code.

**Modification (11 lines, `patches/FuzzerTracePC.patch`).** Before the
consistency check, when `NumPCTables == 1 && NumModules == 1 &&
NumInline8bitCounters > NumPCsInPCTables && diff <= 3`:

```cpp
size_t Excess = NumInline8bitCounters - NumPCsInPCTables;
Modules[0].Regions[Modules[0].NumRegions - 1].Stop -= Excess;
NumInline8bitCounters -= Excess;
```

**Why necessary.** GNU ld aligns `.SCOV$CZ` (stop marker) to 4 bytes, so the
runtime inline-counter range includes 0..3 trailing padding bytes while the PC
table is exact. Without this trim V0.2.3 targets abort with the mismatch
error. Observed differences: `pe/elf/macho/zip_consistency/graph` 3 bytes,
`report_parsing` 1 byte, `layer-engine` 0 bytes; synthetic harness 2 bytes.

**Assumptions introduced.**
1. There is exactly one coverage module and one PC table.
2. Counter slots correspond to PC-table entries in order; only the tail is
   affected by linker alignment.
3. Any excess in 1..3 is section-end padding, not real counters or a compiler
   bug.
4. The last region's `Stop` covers the tail of the module.

**Memory boundaries and indexing.** `NumModules == 1` ensures `Modules[0]` is
valid; `HandleInline8bitCountersInit` only registers non-empty modules and
asserts `M.NumRegions > 0`, so `Regions[NumRegions - 1]` is in bounds.
`Stop -= Excess` stays within the same section and cannot underflow because
`NumInline8bitCounters > NumPCsInPCTables` and `Excess <= 3`; if `PCs==0` and
counters<=3, `Stop` would become `Start` (zero-length region, still valid).
No array is resized or indexed beyond range.

**Integer arithmetic.** `size_t` subtraction only after a strict `>` guard;
`<= 3` bounds the adjustment. No multiplication or signed arithmetic.
`NumInline8bitCounters` is reduced by the same `Excess` applied to the region,
keeping the module size invariant consistent.

**Can it silently discard valid coverage?** Only up to 3 tail bytes in the
single-module/table case, and only when counter count exceeds PC count by
1..3. If a genuine 1..3 counter/PC mismatch ever occurred (e.g., compiler bug
or a manually removed PC entry), this patch would mask the error and ignore at
most 3 tail counters, potentially missing paths that are represented only by
those final counters. This is the patch's main residual assumption. Evidence
supporting that it is padding in practice: section symbol arithmetic shows
exact 8-byte marker + 542 real PCs versus 544 raw counter bytes and 4-byte
alignment of `.SCOV$CZ`; synthetic harness distinguishes all branch paths,
cov never exceeds PC count (max 21/542), and padding bytes are never
incremented by instrumented code.

**Can it create artificial coverage/features?** No. It only shortens a range;
it never adds counters/PCs or marks anything observed. Padding bytes are
zero-initialized and cleared each iteration, and even if nonzero they had no
PC-table entry after trimming.

**Can it miss paths?** Only the same ≤3-tail-counter risk above. Start/stop
markers are outside the runtime range (runtime starts at `start+8`, stops at
the stop symbol), so marker bytes do not count as coverage. No other range or
feature collection code is modified. Synthetic nested branches, loops, pattern
gates and one-byte-critical inputs all produced expected distinct feature sets.

## 3. `sancov_markers.c` and `--no-gc-sections`

**Original/Toolchain behavior.** MinGW ld/COFF does not synthesize
`__start___sancov_*`/`__stop___sancov_*` symbols for the compiler coverage
sections, and default `--gc-sections` removed `.SCOVP$M` (observed `.SCOVP`
size 0x0c instead of 436 KB in V0.2.3).

**Modification.** Added local C file defining start markers in `.SCOV$CA`,
`.SCOV$GA`, `.SCOVP$A` (uint64_t, aligned 8) and stop markers in `.SCOV$CZ`,
`.SCOV$GZ`, `.SCOVP$Z` (uint8_t, aligned 1), compiled into `libfuzzer.a`.
Fuzz targets are built with `RUSTFLAGS="-C link-arg=-Wl,--no-gc-sections"`.

**Assumptions.** Markers sort before/after compiler sections via `$` suffix;
only one coverage module is produced; GNU linker 4-byte section alignment is
the only extra padding; guard markers are harmless (trace-pc-guard
instrumentation is not used, only inline 8-bit counters + PC table).

**Boundary/arithmetic checks.** Marker symbols are non-weak data; start
symbol is 8 bytes, but compiler's generated init passes start+8 so marker
bytes are outside runtime range (verified in logs/symbols). Stop symbol points
at the byte immediately after counters/PC entries. No pointer arithmetic is
performed on these symbols inside production code.

**Silent discard / artificial coverage / missed paths.** Markers themselves
are excluded from ranges; they cannot add features. Disabling GC keeps PC
tables instead of losing them, so it prevents missed paths; the only cost is
larger binaries and inclusion of unreachable code (never observed unless
executed). No artificial coverage observed.

`--no-include-main-msvc` was not used; it is documented by cargo-fuzz 0.13.2 as
an MSVC-only `/include:main` switch and is not applicable to GNU builds.

## 4. Compile-time macros for `FuzzerExtFunctionsWindows.cpp` (unmodified source)

**Original behavior.** On MSVC, `__pragma(comment(linker,
"/alternatename:..."))` aliases missing sanitizer hooks to default stubs; on
Clang/Windows `__builtin_function_start(fn)` resolves function addresses. On
MinGW g++ both constructs fail to compile.

**Workaround.** Local archive compiled with `-D__pragma(x)=` (removes linker
comment) and `-D__builtin_function_start(fn)=((void*)0)`. Source file remains
byte-identical to vendored libFuzzer.

**Consequences/assumptions.** `GET_FUNCTION_ADDRESS(fn)` becomes `(void*)0` for
both the external name and its default stub, so `Fun == FunDef` and
`GetFnPtr()` returns `nullptr` for **every** external hook (not only the three
warn-enabled missing hooks; hooks with `WarnIfMissing=false` are silently
null). LibFuzzer must null-check all hooks. In practice all seven targets and
the synthetic harness ran without crashes, and inline counters/PC tables plus
trace-cmp callbacks are defined directly in `FuzzerTracePC.cpp` rather than
through `ExternalFunctions`, so coverage feedback remains functional.
Consequences to document: `__sanitizer_print_stack_trace`,
`__sanitizer_set_death_callback`, `__sanitizer_acquire_crash_state`,
`LLVMFuzzerCustomMutator`/`CustomCrossOver`, `LLVMFuzzerInitialize` and
sanitizer symbolizer hooks are all null; stack traces and `-print_coverage=1`
symbolization are unavailable, and future sanitizer-dependent behavior is out
of scope. The three observed warnings correspond to the entries marked
`WARN=true`; silent hooks cannot be observed at startup but were confirmed by
source review.

**Can it create artificial coverage?** No. It does not alter coverage
counters, PC tables or comparison callbacks. **Can it miss paths?** It does not
change instrumentation; only post-crash diagnostics and optional hooks are
missing.

## 5. Verification status

- Synthetic harness: 29/29 checks passed on two independent builds; full
  results in `../instrumentation/harness-results.log`.
- Section layout arithmetic and range boundaries: logged in
  `../instrumentation/section-layout.log`.
- Residual risk: patch trims up to 3 tail counters on a 1..3 mismatch without
  distinguishing padding from a hypothetical real mismatch; acceptable for
  this local tooling with the documented assumption, but this is a custom
  runtime and not an upstream-supported MSVC/ASan configuration.
