# V0.2.5 Extra Counters (Windows) Audit

## Scope and runtime under test

- Source: `artifacts/v0.2.3-windows-validation/tools/libfuzzer/FuzzerExtraCountersWindows.cpp`
  (V0.2.3 MinGW/GCC portability patch; SHA-256
  `3e3fd7d23d6cdd657cc8c31c3c2d690f6ce1e89fee16aef7a66201a69360198c`).
  The patch was not modified.
- Original/upstream intent: `__start___libfuzzer_extra_counters` prefix marker
  in `.data$__libfuzzer_extra_countaaa` (align 16, size 16), user counters in
  `.data$__libfuzzer_extra_counters` (and subsections), stop marker
  `__stop___libfuzzer_extra_counters` in `.data$__libfuzzer_extra_countzzz`
  (align 1). `ExtraCountersBegin()` = `start + 16`; `ExtraCountersEnd()` =
  `&__stop`; `ClearExtraCounters()` = `SecureZeroMemory(Beg, End - Beg)`.
- Isolated driver: `instrumentation/extra-counters/extra_counters_driver.cpp`
  compiled against the patched `FuzzerExtraCountersWindows.o`; test-only
  variants of the runtime source for missing markers and swapped markers are
  in `variants/` (original source untouched). Results:
  `extra-counters-results.json` / `.log`; runner
  `run-extra-counters-tests.ps1`.

## Results

Runtime range, alignment, sentinels, and clear behavior:

| Case | Class | Range distance (bytes) | begin/end mod 16 | Sentinels before/after/after-clear | Nonzero before -> after clear | Exit | Assessment |
|---|---|---:|---|---|---|---|---|
| `zero_counters` (no user section) | valid | 0 | 0 / 0 | INTACT / INTACT / INTACT | 0 -> 0 | 0 | PASS: begin == end; no fake coverage |
| `one_counter` (1-byte array) | valid | 16 | 0 / 0 | INTACT / INTACT / INTACT | 16 -> 0 | 0 | PASS for clear/sentinels; **range is padded to 16** (finding 1) |
| `minimum_region_one_counter` | valid | 16 | 0 / 0 | INTACT / INTACT / INTACT | 16 -> 0 | 0 | same as one_counter |
| `maximum_allowed_64k` (64 KiB) | valid | 65536 | 0 / 0 | INTACT / INTACT / INTACT | 65536 -> 0 | 0 | PASS: exact range, full clear |
| `full_buffer_32k_all_ones` (32 KiB) | valid | 32768 | 0 / 0 | INTACT / INTACT / INTACT | 32768 -> 0 | 0 | PASS: exact range, full clear |
| `unaligned_user_counters` (6-byte struct, counters at offset 1) | valid/unaligned | 16 | 0 / 0 | INTACT / INTACT / INTACT | 16 -> 0 | 0 | PASS for bounds/sentinels; range includes prefix byte and padding (finding 1) |
| `multiple_regions` (two subsections 3 B + 5 B) | valid | 32 | 0 / 0 | INTACT / INTACT / INTACT | 32 -> 0 | 0 | PASS: contiguous combined range, both regions cleared; padding included |
| `wrong_order` (markers swapped) | invalid synthetic | 18446744073709551584 (`0xffffffffffffffe0`, underflow) | 0 / 0 | before/after read INTACT, clear crashes | n/a | inspect 0; clear `-1073741819` | **FAIL SAFE (finding 2)**: no validation; huge `SecureZeroMemory` → access violation |
| `missing_start_marker` | invalid build | n/a | n/a | n/a | n/a | compile 0, link 1 | PASS: link fails `undefined reference` to `__start___libfuzzer_extra_counters` |
| `missing_end_marker` | invalid build | n/a | n/a | n/a | n/a | compile 0, link 1 | PASS: link fails `undefined reference` to `__stop___libfuzzer_extra_counters` |

Symbol/section layout from `nm` (representative):

| Variant | `SENTINEL_BEFORE` | start marker | user section(s) | stop marker | `SENTINEL_AFTER` |
|---|---|---|---|---|---|
| zero | `0x14000a0f0` | `0x14000a100` | — | `0x14000a110` | `0x14000a120` |
| one | `0x14000a0f0` | `0x14000a100` | `0x14000a110` (1 B `USER_COUNTERS`) | `0x14000a120` | `0x14000a130` |
| unaligned | `0x14000a0f0` | `0x14000a100` | `0x14000a110` (`USER_REGION`) | `0x14000a120` | `0x14000a130` |
| multiple | `0x14000a0f0` | `0x14000a100` | `0x14000a110` (part A), `0x14000a120` (part B) | `0x14000a130` | `0x14000a140` |

`objdump -h`: `.data` has alignment `2**4` (16) for all variants. For the
1-byte and 6-byte user arrays, GNU ld placed the stop marker at the next
16-byte boundary (`a120`) while the user section begins at `a110`.

## Findings

1. **Start/end marker arithmetic and sentinel exclusion work for valid
   layouts.** `ExtraCountersBegin()` equals start-marker address + 16 = first
   user-section address; zero counters yields `begin == end`; 32 KiB and
   64 KiB ranges are exact and fully cleared. Both sentinels (placed in
   `.data$__libfuzzer_extra_countaa0` before start and
   `.data$__libfuzzer_extra_countzzz_sentinel` after stop) remain intact
   before and after `ClearExtraCounters()` in every valid variant, including
   unaligned, multiple-region and full-buffer cases. The measured range never
   includes either sentinel: `SENTINEL_BEFORE` sits at `0x14000a0f0` (before
   the start marker at `0x14000a100`), and `SENTINEL_AFTER` sits after the
   stop marker (`0x14000a130` for one/unaligned, `0x14000a140` for multiple).
2. **GNU ld section alignment inflates the reported range for short user
   arrays (instrumentation limitation).** Because the stop symbol is placed
   after 16-byte-aligned user sections, a 1-byte counter array reports a
   16-byte range and `INFO: 16 Extra Counters`, a 6-byte unaligned struct
   reports 16 bytes (including its `0xCC` prefix byte and following padding),
   and two short subsections report 32 bytes. The extra
   padding bytes are within the section layout between user data and stop (not
   sentinel memory), so clearing them did not corrupt the sentinels here.
   However, any unrelated data the linker might place in that padding, or a
   caller expecting exactly one extra counter, would be affected; the runtime
   counts/clears bytes rather than user-declared counters. Production targets
   have no extra counters (section-layout audit: extra span 16, derived count
   0 for all seven targets), so this does not affect the campaign targets. The
   synthetic harness has 32 extra counters (exact multiple of 16; span 48,
   derived 32) and reported 32.
3. **Wrong marker order is not validated at runtime and fails unsafely.**
   With `.data$__libfuzzer_extra_countzzz` and `.data$__libfuzzer_extra_countaaa`
   swapped by the test variant, `ExtraCountersBegin()` is `0x...a120` and
   `ExtraCountersEnd()` is `0x...a100`; `end - begin` underflows to
   `0xffffffffffffffe0`. Reading/inspecting the pointers did not crash, but
   `ClearExtraCounters()` called `SecureZeroMemory` with that huge size and
   crashed with access violation (`-1073741819`). This invalid layout is not
   produced by normal target builds (markers are in the runtime archive in
   fixed sections), but there is no defensive ordering check; invalid order
   does not become fake coverage, yet it does not fail safely.
4. **Missing markers fail safely at link time.** Test-only source variants
   lacking the start or end marker compiled (exit 0) but failed to link
   (exit 1) with an undefined reference to the corresponding
   `fuzzer::__start___libfuzzer_extra_counters` /
   `fuzzer::__stop___libfuzzer_extra_counters` symbol; no partial binary was
   produced.
5. **Resource/limit note.** The runtime has no explicit maximum counter count
   check; the documented example uses `uint8_t any_name_variable[64 * 1024]`.
   The 64 KiB case is the largest tested (maximum allowed example in this
   environment) and cleared successfully. Substantially larger static
   sections were not tested to avoid fabricating impractical layouts.

## Requirement checklist

| Requirement | Result |
|---|---|
| Start/end marker arithmetic | PASS (begin = start+16, zero case begin==end) |
| Ordering / sizes / alignment | PASS for valid order; padding inflation documented; wrong order fails unsafely |
| Sentinels outside measured range / intact after clear | PASS (all valid variants) |
| Zero counters | PASS (distance 0) |
| One counter / minimum region | PASS functionally; reports 16 due to alignment |
| Maximum allowed example (64 KiB) | PASS |
| Full buffer (32 KiB) | PASS |
| Unaligned buffer | PASS bounds/sentinels; includes prefix + padding |
| Missing start marker | PASS (link failure) |
| Missing end marker | PASS (link failure) |
| Wrong order | FAIL SAFE: crash on clear, no runtime validation |
| Multiple regions | PASS |
| Invalid cases never become fake coverage | PASS (zero range / crash / link failure; no fabricated counters) |

No production code, runtime patch, or dependency was modified.
