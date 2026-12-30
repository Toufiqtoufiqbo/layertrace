# V0.2.5 `FuzzerTracePC.cpp` Padding-Trim Audit

## Scope

- Patched runtime: V0.2.3 local libFuzzer archive
  (`artifacts/v0.2.3-windows-validation/tools/libfuzzer/libfuzzer.a`,
  `FuzzerTracePC.cpp` with the MinGW/COFF 1-3-byte tail trim in
  `PrintModuleInfo`). Patch was **not modified**.
- Original runtime: `FuzzerTracePC.cpp.orig` compiled from
  `artifacts/v0.2.3-windows-validation/tools/patches/` into a copy of the
  archive; the original archive/source were not modified.
- Original-vs-patched source diff is exactly one added block in
  `PrintModuleInfo`:

  ```c++
  if (NumPCTables == 1 && NumModules == 1 &&
      NumInline8bitCounters > NumPCsInPCTables &&
      NumInline8bitCounters - NumPCsInPCTables <= 3) {
    size_t Excess = NumInline8bitCounters - NumPCsInPCTables;
    Modules[0].Regions[Modules[0].NumRegions - 1].Stop -= Excess;
    NumInline8bitCounters -= Excess;
  }
  ```

  No other source differences exist.
- Method: isolated C++ harness `tracepc_boundary_test.cpp` registers synthetic
  counter/PC ranges through `__sanitizer_cov_8bit_counters_init` /
  `__sanitizer_cov_pcs_init`; run with `-runs=1 -seed=1 -rss_limit_mb=2048`.
  Results: `tracepc-results.json` / `.log` (patched exe SHA-256
  `4685158039a6e557686950865b627aaee8ef6968019d3ee5c1614bae88767214`),
  `original-results.json` / `.log` (original exe SHA-256
  `dc0c491d5356a78645147ec0b34530a099019b2d71b689f23962025beb989403`),
  `tracepc-comparison.md` / `.json`. Crash artifacts from assertion cases are
  retained in `test-artifacts/` (0-byte empty test-unit artifacts from the
  empty-corpus run; no production input).

## Boundary results (patched vs original)

| Case | Layout tested | Patched exit / cov / ft | Original exit / cov / ft | Finding |
|---|---|---|---|---|
| `diff0_all` / `diff0_none` | counters=PCs=4 | 0 / 4 / 4; 0 / blank / blank | same | baseline exact; no trimming |
| `diff1_first`, `diff1_all` | counters=5, PCs=4 (excess 1) | 0 / 4 / 4 | 1 / PC_TABLE_SIZE_MISMATCH | patch trims 1 tail byte and runs |
| `diff1_tail` | counters=5, PCs=4; only trimmed tail counter active | 0 / blank / blank | 1 / PC_TABLE_SIZE_MISMATCH | tail byte not observed (silent discard; see finding 2) |
| `diff2_first` | excess 2, first counters active | 0 / 4 / 4 | 1 / PC_TABLE_SIZE_MISMATCH | patch trims 2 |
| `diff2_tail` | excess 2, only tail counters active | 0 / blank / blank | 1 / PC_TABLE_SIZE_MISMATCH | silent tail discard |
| `diff3_first` | excess 3, first counters active | 0 / 4 / 4 | 1 / PC_TABLE_SIZE_MISMATCH | patch trims 3 |
| `diff3_tail` | excess 3, only tail counters active | 0 / blank / blank | 1 / PC_TABLE_SIZE_MISMATCH | silent tail discard |
| `diff4_all` | excess 4 | 1 / PC_TABLE_SIZE_MISMATCH | 1 / PC_TABLE_SIZE_MISMATCH | trim boundary: >3 rejected |
| `deficit1_all` | counters=3 < PCs=4 | 1 / PC_TABLE_SIZE_MISMATCH | 1 / PC_TABLE_SIZE_MISMATCH | deficit rejected |
| `two_modules_exact_all` | 2 modules, 2 PC tables, exact 4+2=6 | 0 / 6 / 6 | same | multi-module tables work |
| `two_modules_excess1_all` | 2 modules, 2 tables, 6 counters / 5 PCs | 1 / PC_TABLE_SIZE_MISMATCH | same | trimming not applied multi-module; rejected |
| `two_modules_one_table_all` | 2 modules, 1 PC table | 77 / deadly signal (assert `M.Size() == PC table size` at FuzzerTracePC.cpp:195) | same | invalid layout rejected by assert (pre-existing) |
| `two_tables_one_module_all` | 1 module, 2 PC tables | 77 / deadly signal (same assert) | same | invalid layout rejected by assert (pre-existing) |
| `pcs_only` | PC table only, no counters | 0 / no coverage | same | module without counter section |
| `counters_only_all` | counters only, no PC table | 0 / no cov, ft=4 | same | counters without PC table safe; features only |
| `unaligned_all` | VirtualAlloc start+1, 5 counters, guards around | 0 / 5 / 5, guards intact | same | unaligned safe; no OOB | 
| `page_split_all` | 5 counters crossing page boundary (`page_end-2`), guards | 0 / 5 / 5, guards intact | same | page-split region logic safe |
| `page_split_excess3_safe_all` | 8 counters crossing boundary, PCs=5, last region size 4 >= excess 3 | 0 / 5 / 5 | 1 / PC_TABLE_SIZE_MISMATCH | trim across page split safe when last region >= excess |
| `page_split_excess3_underflow_first` | invalid: 5 counters, PCs=2, regions 4+1, excess 3 > last region size 1 | **77 / deadly signal (no coverage)** | 1 / PC_TABLE_SIZE_MISMATCH | invalid synthetic layout: trim moves last region Stop before Start; see finding 3 |
| `invalid_range` | direct callback with Start > Stop (`base+8`, `base`) | **-1073741819 (access violation)** | same | reversed range crashes during init; pre-existing; not safely rejected |
| `empty_both` | Start==Stop counters and PCs | 0 / no coverage | same | empty ranges safe |
| `empty_counters` | empty counters + 4 PCs | 0 / no coverage | same | safe |
| `empty_pcs` | 4 counters + empty PCs | 0 / no coverage | same | safe |

## Production/target section layout audit

`instrumentation/section-layout/analyze-layout.ps1` / `logs/section-layout.log`
derive symbol-delimited counts from the actual target binaries and compare
with runtime `Loaded` values:

| Target | Counters derived (pre-trim, printed Loaded) | PCs derived / printed Loaded | Excess trimmed | Extra-counter span / derived | Result |
|---|---:|---:|---:|---|---|
| pe | 3112 | 3109 | 3 | 16 / 0 | `Loaded` line prints pre-trim 3112 / 3109; patch trims 3 in PrintModuleInfo; mismatch check passes; fuzzing runs |
| elf | 3124 | 3121 | 3 | 16 / 0 | same pattern (trim 3; runs pass) |
| macho | 3124 | 3121 | 3 | 16 / 0 | same pattern (trim 3; runs pass) |
| layer-engine | 30252 | 30252 | 0 | 16 / 0 | exact, no trim |
| zip_consistency | 7796 | 7793 | 3 | 16 / 0 | trim 3; runs pass |
| report_parsing | 99360 | 99359 | 1 | 16 / 0 | trim 1; runs pass |
| graph | 27268 | 27265 | 3 | 16 / 0 | trim 3; runs pass |
| synth harness (Rust) | 544 | 542 | 2 | 48 / 32 | trim 2; harness runs cov<=pcs; extra 32 exact |

Note: `PrintModuleInfo` prints the "Loaded N modules (M inline 8-bit counters)"
line before executing the trim block in the same function, so target logs show
the pre-trim counter count alongside the PC-table count; the trim then updates
the module region Stop and `NumInline8bitCounters` before the mismatch check and
before fuzzing. Because the mismatch check would call `_Exit(1)` if trimming did
not make the counts equal, every successful target run (and the synthetic
harness) confirms the internal post-trim counter count equals the PC-table count.
For all seven production targets, the excess is 0–3 bytes of GNU ld end-marker
padding; no target has extra counters (span 16 => derived 0), so extra-counter
findings do not affect them.

## Findings

1. **Patch is narrowly scoped and correct for genuine GNU ld COFF padding.**
   The diff adds only the single-module/single-PC-table excess<=3 trim; all
   other behavior matches the original binary. Exact layouts work identically
   (baseline, multi-module exact, unaligned, page-split, empty cases); excess
   1-3 single-module layouts are accepted by the patch where the original
   rejects them with `PC_TABLE_SIZE_MISMATCH`; excess 4, deficit 1, and
   multi-module excess remain rejected. All seven production targets and the
   synthetic harness resolve to equal counter/PC counts after trimming.
2. **Tail identification is count-based only; extra active tail counters are
   silently dropped in synthetic mismatch layouts.** `diff1_tail`,
   `diff2_tail`, and `diff3_tail` mark only the trimmed tail counters and yield
   no coverage/features and exit 0 with no warning. In valid compiler/linker
   output those bytes are padding with no PC entries (verified by layout
   audit), so no real instrumented PC is lost on production targets; however
   the patch does not verify that trimmed bytes are unreferenced/zero, so a
   malformed registration carrying active excess counters is silently ignored.
   This is a robustness limitation of the patch, not reachable from valid local
   linker output.
3. **Invalid page-split excess underflow causes an out-of-bounds / huge clear
   write (not a graceful rejection).** With counters=5, PCs=2 and regions 4+1
   (last region smaller than excess 3), trimming moves the last region's
   `Stop` below its `Start`. The patched binary exits 77 with libFuzzer
   `deadly signal` before any coverage. A manual rerun with no counters
   activated (`mode=none`) reproduced exit 77 with no assertion text,
   confirming the crash occurs in the reset/clear path: `R.Stop - R.Start`
   underflows to a huge `size_t`, and `ClearInlineCounters` calls
   `memset(R.Start, 0, huge)` starting at the page boundary, writing beyond
   the intended counter region/guards until hitting the PAGE_NOACCESS page
   (OOB write). In an assertions-disabled build `ForEachNonZeroByte` would
   also return a wrapped `End - Begin` and first-region counters could index
   beyond the 2-entry PC table. The original runtime rejected this layout
   cleanly with `PC_TABLE_SIZE_MISMATCH` (exit 1). The invalid layout is only
   representable via synthetic callbacks, not linker-generated sections, but
   the patch has no region-size check before subtracting `Excess`.
4. **Reversed range is not rejected and crashes (pre-existing).**
   `invalid_range` (`Start > Stop` via direct callback) exits with access
   violation `-1073741819` during initialization before printing module info
   in both patched and original runtimes. Invalid layouts that reach
   `UpdateObservedPCs` with mismatched module/PC-table counts abort via
   assertion (`exit 77` + retained 0-byte test artifact) in both versions; they
   are not gracefully rejected. These are pre-existing upstream invariants,
   not introduced by the padding patch, and are not reachable from valid local
   linker-generated sections.
5. **No OOB reads observed for valid layouts.** Guard bytes before/after
   unaligned and page-split counter ranges stayed intact; the page-split safe
   excess case observed all 5 PCs and left trimmed tail bytes unobserved; no
   coverage exceeded the PC-table count (`cov <= pcs`). Empty and
   counter-only/PC-only cases handled safely.
6. **Integer boundaries / overflow.** Exercised boundaries: diff 0/1/2/3/4,
   deficit 1, excess 3/4 threshold, empty ranges, 2-module/2-table counts.
   Totals > `SIZE_MAX`, physical ranges of `SIZE_MAX` bytes, and
   `NumInline8bitCounters += M.Size()` wrap-around cannot be represented with
   real allocations in this environment and were not fabricated; source uses
   `size_t` sums without overflow checks. Reversed-pointer subtraction in
   `invalid_range` demonstrates the underflow hazard (huge `size_t`).

## Representability of malformed cases (not fabricated via linker)

| Case class | Produced by local GNU ld/compiler? | Test method |
|---|---|---|
| counter-PC diff 1-4, deficit 1 | No. Normal compiler sections produce matching counts; GNU ld only adds 0-3 end padding counted in `.SCOV` (trimmed by patch) | direct `__sanitizer_cov_*_init` callbacks in isolated harness |
| >1 module / >1 PC table mismatch (2 modules 1 table, 1 module 2 tables) | No. Normal single binary link produces matching module/table sets | direct callbacks |
| reversed counter range (`Start > Stop`) | No. Linker-generated section bounds are valid by construction | direct callbacks |
| page-split excess underflow (last region < excess) | No. Valid `.SCOV` padding is accounted within the section span; requires synthetic non-padding excess | direct callbacks; manual `mode=none` rerun reproduces reset/clear crash |
| >`SIZE_MAX` counter totals / address wrap | No; requires impossible memory allocation/address layout | not run; documented |
| extra-counter wrong marker order / missing markers | No for normal builds; missing markers fail link | test-only source variants under `extra-counters/variants/` |

## Requirement checklist

| Requirement | Result |
|---|---|
| Original vs modified comparison | PASS (`tracepc-comparison.md`, all 25 cases compared; only trimming/invalid-underflow cases differ) |
| diff 0/1/2/3/4 tests | PASS |
| >1 module / >1 PC table tests | PASS (rejected via exit 1 / assertion exit 77; pre-existing) |
| Module without counter section | PASS (`pcs_only`, `empty_counters`) |
| Unaligned counter section | PASS (5/5 coverage, guards intact) |
| Invalid section range | PARTIAL: crashes in both versions (`-1073741819`), not gracefully rejected |
| Integer boundary values | PARTIAL: representable boundaries tested; >SIZE_MAX/address wrap not representable (documented) |
| No OOB reads (valid layouts) | PASS (guards intact, unaligned/page-split/safe-excess; cov <= pcs) |
| No silent trimming of real counters | VERIFIED for valid layouts (only padding beyond PC count trimmed; production layouts equalize); LIMITATION for synthetic mismatch tail (tail-only counters silently ignored) |
| Invalid layouts rejected | PARTIAL: excess>3, deficit, multi-module excess rejected exit 1; module/table mismatch asserts exit 77; reversed range crashes; underflow triggers OOB/huge clear + deadly signal exit 77 (manual mode=none confirmed) |
| No size overflow | FAIL (invalid synthetic layouts): reversed range/underflow produce size_t underflow and huge memset/End-Begin wrap; representable valid ranges showed no overflow; >SIZE_MAX not representable |
| Not representable cases documented | PASS (table above; no fabrication) |
| Patch not modified | PASS (v0.2.3 tools/patch hash verified) |
