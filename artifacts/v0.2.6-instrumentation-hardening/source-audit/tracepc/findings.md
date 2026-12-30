# V0.2.6 TracePC Source Audit and Reproduction of V0.2.5 Findings

Sources re-read (unmodified): `artifacts/v0.2.3-windows-validation/tools/libfuzzer/FuzzerTracePC.cpp`
(and `.h`, V0.2.3/V0.2.5 patched), `tools/patches/FuzzerTracePC.cpp.orig`,
`FuzzerTracePC.patch`, and V0.2.5 evidence under
`artifacts/v0.2.5-coverage-verification/instrumentation/tracepc/`.
The V0.2.6 candidate implementations are separate under
`candidate-patches/tracepc/`; original tooling was not modified.

## 1. Tail-only counters silently ignored (V0.2.5 patch)

- **Mechanism:** V0.2.5 `PrintModuleInfo` trimmed
  `NumInline8bitCounters - NumPCsInPCTables` bytes (1..3) from the last region
  whenever `NumPCTables == 1 && NumModules == 1`, without checking whether the
  excess was actually linker end-marker padding. It was purely a count
  heuristic.
- **Independent re-examination:** V0.2.5 `diff1_tail` / `diff2_tail` /
  `diff3_tail` showed active tail counters produced no coverage/features with
  exit 0 (V0.2.5 `tracepc-results.log`); source review confirms no zero/alignment
  validation existed before `Stop -= Excess`. In valid GNU ld production
  layouts the excess bytes are padding with no PC entries, so no valid PC is
  lost; the failure is in synthetic/malformed mismatched layouts.
- **Severity / scope:** Medium robustness defect for malformed metadata;
  **not reachable** through normal compiler/linker output on the seven
  targets (their excess equals 4-byte end-marker padding). Not a production
  coverage defect observed on valid builds.
- **V0.2.6 candidate:** rejects unproven padding. `ValidateGnuLdPaddingContract`
  accepts excess > 0 only when excess is 1..3, the raw module `Stop` address is
  4-byte aligned, and excess exactly equals the bytes required to round
  `(Start + PC_count)` up to that alignment. It never trims by count alone;
  otherwise the layout fails closed with a specific status before any write.
  A valid layout with nonzero bytes in proven padding still reports only the
  logical PCs (tested by `valid_tail_padding_active`: cov=3 = PCs, padding not
  counted).

## 2. Page-split underflow / oversized clear (V0.2.5 patch)

- **Mechanism:** V0.2.5 trimmed `Regions[NumRegions-1].Stop -= Excess`
  without checking `last_region.length >= Excess`. With malformed counters=5,
  PCs=2 and regions 4+1, `Stop` moved below `Start`; `ForEachNonZeroByte`
  returned a wrapped `End - Begin`; `ClearInlineCounters` computed a huge
  `memset` length and wrote out of bounds until a guard/no-access page,
  producing libFuzzer deadly signal exit 77.
- **Independent re-examination:** V0.2.5 archived evidence and
  `instrumentation/tracepc` boundary case reproduce exit 77 (deadly signal,
  no coverage); manual V0.2.5 `mode=none` rerun confirmed crash in ResetMaps/
  clear path before coverage. Source review confirms no bounds check.
- **Severity / scope:** High severity memory-safety defect **if** malformed
  callback metadata is supplied; not reachable from valid GNU ld sections.
- **V0.2.6 candidate:** validates ranges at registration with checked integer
  arithmetic, validates every module/PC pair including padding proof and
  checks `last_region.length >= excess` before any mutation; `ResetMaps`
  finalizes/validates before clearing and exits 1 with a status on failure;
  `ClearInlineCounters` checks validated layout, non-empty region, and max
  length before `memset`. The malformed V0.2.5 underflow layout is rejected
  with `ERR_PADDING_NOT_PROVEN` in the hardened runtime, exit 1, no crash
  artifact, guard pages/canaries untouched (`invalid_page_split_underflow`).
  The defensive last-region-too-small check remains in source (unreachable
  under the proven 4-byte-aligned padding contract, but protects future
  changes).

## 3. Reversed range crash (original and V0.2.5)

- **Mechanism:** `HandleInline8bitCountersInit`/`HandlePCsInit` compared raw
  pointers and built page-split regions without checking `Stop >= Start`;
  reversed ranges caused invalid pointer arithmetic/dereference during init
  or clear (V0.2.5 `invalid_range` exit `-1073741819` in original and patched).
- **Independent re-examination:** V0.2.5 logs/source; V0.2.6 hardened harness
  case `invalid_reversed_range` returns exit 1 with
  `ERROR: hardened libFuzzer coverage layout rejected: ERR_REVERSED_RANGE`
  and creates no crash artifact; guard page untouched.
- **Severity / scope:** High on malformed callback metadata; pre-existing and
  not reachable via linker-generated sections.
- **V0.2.6 candidate:** validates numeric ordering, null one-sided addresses,
  range size, page arithmetic, PC alignment/multiple, `VirtualQuery` mapped
  writable/readable pages (Windows), module/table pairing before any
  allocation/index/clear. Rejects safely with exit 1 and documented code.

## 4. Valid production padding (0–3 trailing alignment bytes)

- **Mechanism:** GNU ld aligns the `.SCOV$CZ` end marker to 4 bytes; the
  runtime counter range (after the 8-byte start marker) includes 0–3 trailing
  padding bytes. The V0.2.5 production section audit shows excess 3 for
  `pe`/`elf`/`macho`/`zip_consistency`/`graph`, 1 for `report_parsing`, 0 for
  `layer-engine`; visual `Loaded` lines print pre-trim counts while the patch
  trimmed before fuzzing.
- **Independent re-examination:** The raw module `Stop` addresses are
  4-byte aligned and `rawLen - PC_count` equals the rounding padding computed
  from `(Start + PC_count) mod 4`:
  - pe: 3112 raw counters, 3109 PCs, stop aligned, pad = 3
  - elf/macho: 3124 / 3121, pad = 3
  - zip_consistency: 7796 / 7793, pad = 3
  - report_parsing: 99360 / 99359, pad = 1
  - graph: 27268 / 27265, pad = 3
  - layer-engine: 30252 = 30252, excess 0
  - synthetic harness: 544 raw / 542 PCs, excess 2 (stop 4-aligned)
- **Severity / scope:** Informational/valid-linker behavior; contract required
  instead of heuristic. V0.2.6 layout audit of rebuilt binaries is in
  `fuzz-regression/target-layout-audit.log`.
- **V0.2.6 candidate:** `PrintModuleInfo` finalizes the layout before printing
  (so hardened target logs show post-trim counters == PCs, e.g. 3109/3109 for
  pe); all padding trims are validated by the alignment proof; exact layouts
  are accepted for any matched module/table count; module/table count
  mismatches, deficits, excess >3, or unproven padding are rejected.

## 5. Additional hardening changes in candidate

- `TracePC` scalar layout members have no dynamic default initializers; the
  global `TPC` registration state is statically zero-initialized and cannot be
  overwritten by static-constructor ordering (observed with the rebuilt Rust
  harness where a default-initialized `TracePC` ctor wiped registrations
  after the Rust sancov constructor; fixed and verified by loading 542/542
  counters/PCs).
- All pointer relational comparisons in range handling use `uintptr_t`
  integer checks; `ForEachNonZeroByte` uses offsets/memcpy and returns 0 on
  empty/invalid bounds; counter clear uses validated lengths; `UpdateObservedPCs`
  and PC lookup use bounds-checked integer offsets; focus-function lookup no
  longer indexes modules beyond `NumModules`.
- `ResetMaps` is out-of-line and runs `FinalizeLayout()` plus extra-counter
  validation before clearing; failures print `ERROR: hardened libFuzzer ...`
  and exit 1 without memory writes or crash artifacts.

## Reproduction summary (V0.2.5 vs V0.2.6)

| Finding | V0.2.5 observed | V0.2.6 hardened observed | Classification |
|---|---|---|---|
| Valid production excess 0-3 | trimmed, runs pass | accepted via alignment proof; counters==PCs logged; runs pass | VERIFIED |
| Tail-only synthetic mismatch | silently ignored (cov blank) | unproven layout rejected (`ERR_PADDING_NOT_PROVEN`/alignment) | VERIFIED fix |
| Page-split underflow invalid | exit 77 deadly signal | exit 1 `ERR_PADDING_NOT_PROVEN`, no artifact, guards intact | VERIFIED fix |
| Reversed range | crash `-1073741819` | exit 1 `ERR_REVERSED_RANGE`, no artifact | VERIFIED fix |
| Huge length / unmapped | not safely checked | exit 1 `ERR_RANGE_TOO_LARGE` / `ERR_UNMAPPED_RANGE` | VERIFIED fix (Windows) |
| Module/table mismatch | assert exit 77 | exit 1 `ERR_MODULE_TABLE_MISMATCH` | VERIFIED fix |
