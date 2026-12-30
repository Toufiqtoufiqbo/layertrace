# V0.2.6 TracePC Range-Validation Contract

Scope: custom Windows GNU/libFuzzer `TracePC` initialization and clearing.
All checks use `uintptr_t`/`size_t` integer arithmetic before pointer
conversion; no pointer relational comparison between unrelated objects is
used. Validation is implemented in
`candidate-patches/tracepc/HardenedRangeValidation.h` and enforced by
`candidate-patches/tracepc/FuzzerTracePC.cpp` before any allocation, indexing,
clear, or iteration.

## Limits

- Maximum counter bytes per module: 64 MiB (`kMaxCounterRangeBytes`).
- Maximum PC-table entries per table: 16,777,216; PC entry = 16 bytes
  (`2 * sizeof(uintptr_t)`), 8-byte aligned.
- Maximum modules / PC tables: 4096 each.
- Page size: power of two, 4096..1 MiB; default Windows page size 4096.
- Maximum regions per module: `ceil(64 MiB / 4096) + 2`.
- GNU ld padding: 1..3 bytes accepted only under the proof below.

## Counter range contract (`ValidateCounterRange`)

1. Empty range `Start == Stop` (including null/null) is a valid no-op
   (`empty=true`).
2. If non-empty: both addresses must be non-zero (`ERR_NULL_ADDRESS`), and
   `Stop > Start` as unsigned integers (`ERR_REVERSED_RANGE`).
3. `length = Stop - Start` must be <= 64 MiB (`ERR_RANGE_TOO_LARGE`).
4. Page decomposition: optional first partial page, zero or more full pages,
   optional last partial page. Region count and contiguity are checked with
   checked arithmetic; all regions must be non-empty and partition
   `[0,length)` without gaps/overlaps (`ValidateRegionList`).
5. Runtime additionally checks on Windows that every byte in `[Start,Stop)`
   is in committed pages with readable+writable protection, rejecting
   `MEM_FREE`, `MEM_RESERVE`, `PAGE_NOACCESS`, `PAGE_GUARD`, or non-writable
   pages (`ERR_UNMAPPED_RANGE`).
6. Any failure records the first error status; the module is not added and
   `ResetMaps`/`PrintModuleInfo` exit 1 before any memory write.

## PC table contract (`ValidatePCRange`)

- Empty range is valid no-op.
- Non-empty: non-null, `Stop > Start`, `Start % 8 == 0`, byte length multiple
  of 16, entries <= limit, plus committed readable mapped pages on Windows.
- Invalid PC tables record an error and are not added.

## Module/table consistency contract (`FinalizeLayout`)

1. If no modules and no PC tables, layout is valid (no coverage) and
   `CollectFeatures` returns 0.
2. Otherwise `NumModules == NumPCTables`; each module is paired by index with
   one PC table; both counts <= 4096.
3. Every module's regions must be contiguous, ordered, non-empty, total
   <= max counter bytes; every PC table range must be aligned/multiple and
   entry count <= limit.
4. If `rawCounters == pcCount`, pair is exact (any number of matched modules).
5. If `rawCounters < pcCount`, reject `ERR_COUNTER_PC_DEFICIT`.
6. If `rawCounters > pcCount`:
   - excess > 3 rejects `ERR_PADDING_TOO_LARGE`;
   - the raw module `Stop` address must be 4-byte aligned;
   - excess must equal `(4 - ((rawStart + pcCount) mod 4)) mod 4`;
   - otherwise reject `ERR_PADDING_NOT_PROVEN` (no guessing);
   - the last region must have length >= excess
     (`ERR_LAST_REGION_TOO_SMALL`, defensive);
   - trim removes excess from the last region (popping it if it becomes
     empty) and from `NumInline8bitCounters`.
7. Validation of all module/table pairs completes **before** any trim/write;
   after trimming, module region sizes are revalidated and must equal paired
   PC counts and `NumInline8bitCounters == sum PC counts`
   (`ERR_MODULE_TABLE_MISMATCH`).
8. `ResetMaps` (out-of-line) finalizes/validates layout and extra counters
   first; on failure it prints `ERROR: hardened libFuzzer ...` with the status
   name and `_Exit(1)` without touching `ValueProfileMap`, counters, PCs,
   regions, or extra counters. `PrintModuleInfo` also calls this defensively.
9. `ClearInlineCounters` refuses to run unless layout is finalized and valid;
   it writes only regions with `Stop > Start` and length <= 64 MiB.
10. `ForEachNonZeroByte` returns 0 for `Begin >= End` and iterates via safe
    offset arithmetic and `memcpy`, never returning a wrapped length.
11. `UpdateObservedPCs`/PC lookup/focus lookup use bounds-checked integer
    offsets; module/PC index mismatches are skipped rather than indexed.
12. `TracePC` registration fields are statically zero-initialized with no
    dynamic default initializers, so static-constructor order cannot wipe
    registration state before main.

## GNU ld padding proof input layout (local Windows GNU)

For every production target the raw `.SCOV` section (after the 8-byte
`__sancov_cntrs` start marker) has a 4-byte-aligned end marker and contains
PC_count real counters followed by 0..3 padding bytes. The candidate records
the raw start/stop and proves the padding by alignment rounding; it does not
infer padding merely from a small count difference. A synthetic layout with
the same count difference but unaligned/unproven end is rejected.

## Error statuses

`RS_OK=0`; negative codes with names: `RS_ERR_PAGE_SIZE`,
`RS_ERR_NULL_ADDRESS`, `RS_ERR_REVERSED_RANGE`, `RS_ERR_RANGE_TOO_LARGE`,
`RS_ERR_PC_UNALIGNED`, `RS_ERR_PC_NOT_MULTIPLE`, `RS_ERR_PC_TOO_LARGE`,
`RS_ERR_REGION_COUNT`, `RS_ERR_REGION_LIST`, `RS_ERR_PADDING_NOT_PROVEN`,
`RS_ERR_PADDING_TOO_LARGE`, `RS_ERR_LAST_REGION_TOO_SMALL`,
`RS_ERR_COUNTER_PC_DEFICIT`, `RS_ERR_MODULE_TABLE_MISMATCH`,
`RS_ERR_INIT_ORDER`, `RS_ERR_TOO_MANY_MODULES`, `RS_ERR_TOO_MANY_PCTABLES`,
`RS_ERR_UNMAPPED_RANGE`.

## Tests

- `range-validation/range_validation_tests.cpp`: 38 pure unit checks
  (empty/one/multiple pages, aligned boundaries, reversed, gaps/order,
  crossing, near-`UINTPTR_MAX`, huge synthetic lengths, PC alignment/
  multiples/limits, all padding contract boundaries).
- `range-validation/tracepc_hardened_harness.cpp`: 28 child-process cases
  linked with the hardened archive using VirtualAlloc guard pages, canaries,
  explicit positive/negative registration layouts and expected error codes.
- `memory-safety/extra_counters_pure_tests.cpp` and
  `extra-counters-linked-tests` cover the separate extra-counter contract.

## Representability / platform notes

Malformed range layouts (unproven padding, underflow, reversed ranges,
module/table mismatches, huge lengths, unmapped addresses) are only
representable through direct sanitizer-callback registration or explicit test
callers; normal GNU ld-generated sections are valid by construction. Tests use
controlled callbacks in isolated child processes and never dereference
fabricated addresses. The mapped-page check is Windows-specific
(`VirtualQuery`); non-Windows builds retain the pure integer contract.
