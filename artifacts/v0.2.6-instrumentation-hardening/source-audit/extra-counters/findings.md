# V0.2.6 Extra Counters Source Audit and Reproduction of V0.2.5 Findings

Sources re-read (unmodified): `artifacts/v0.2.3-windows-validation/tools/libfuzzer/FuzzerExtraCountersWindows.cpp`,
`tools/patches/FuzzerExtraCountersWindows.cpp.orig`, `.patch`, and V0.2.5
evidence under
`artifacts/v0.2.5-coverage-verification/instrumentation/extra-counters/`.
Candidate implementation is separate under
`candidate-patches/extra-counters/`.

## Findings

### 1. Valid layouts passed sentinel tests

- V0.2.5 verified zero, one, 32 KiB, 64 KiB, unaligned and multiple-region
  layouts kept sentinels outside the range intact and cleared the measured
  bytes.
- **Re-examination:** the V0.2.5 implementation counted/cleared the entire
  physical `[start+16, stop)` range; this is safe for zero counters and exact
  multiple-of-16 user arrays (e.g., harness 32 B), but the range includes
  linker padding for short arrays (finding 2).
- **Severity/scope:** Low/valid for full-slot regions; padding issue only for
  short/partial regions. Production targets have zero extra counters.

### 2. GNU linker alignment enlarges physical sections

- `.data$__libfuzzer_extra_counters*` sections are placed on 16-byte
  boundaries in the local GNU ld output; a 1-byte array produced a 16-byte
  physical range (`INFO: 16 Extra Counters`), a 6-byte struct produced 16
  bytes (prefix + counters + padding), and two short subsections produced 32
  bytes.
- **Severity/scope:** Medium instrumentation limitation: physical range
  includes bytes that are not user counters; `ClearExtraCounters` would zero
  padding, and feature iteration would include padding (if nonzero) or shift
  feature numbering. Sentinels were outside the physical range and intact.
- **V0.2.6 candidate:** separates physical marker boundary from logical usable
  region using explicit 16-byte descriptors in section
  `libfuzzer_extra_counter_descs` (offsets relative to physical begin).
  Descriptors must lie within physical bounds, be non-overlapping, length>0,
  total logical bytes <=64 KiB, and physical length <=64 KiB. Logical regions
  alone are counted (`CollectFeatures`, logical count log) and cleared
  (`ClearExtraCounters`); padding/gaps/markers/sentinels are never counted or
  modified. If physical length >0 and no logical descriptors are present, the
  layout is rejected (`ERR_NO_LOGICAL_DESCS`) rather than guessing—fail
  closed. This is tested by `one_counter_no_desc_unproven` (status -12, no
  write) and `one_counter_desc` (logical 1, padding untouched).

### 3. Reversed marker ordering can crash during Clear

- V0.2.5 swapped marker sections produced `begin > end`; `end - begin`
  underflowed to `0xffffffffffffffe0`; `ClearExtraCounters` called
  `SecureZeroMemory` with the huge size and crashed with access violation
  `-1073741819`.
- **Severity/scope:** High memory-safety risk on malformed marker layout;
  normal builds order markers in fixed runtime sections, so not reachable
  without corrupted/swapped sections.
- **V0.2.6 candidate:** validates markers as integers: non-null, `stop >=
  start + 16`, length <=64 KiB, physical range mapped? (section symbols are
  runtime-owned; descriptor section validated); on error the cache stores a
  negative status, `ExtraCountersBegin/End` return one shared empty sentinel
  pointer, `ClearExtraCounters` performs **no writes**, and logical/region
  queries return 0. Linked reversed-marker variant returns
  `ES_ERR_MARKER_ORDER (-2)`, exit 0 driver, sentinels and user byte unchanged
  (no crash). Equal marker addresses and start-slot overlap are rejected by
  the pure validator; missing start/end markers fail at link time with
  undefined references; descriptor overlap/oob/zero-length-nonzero-offset are
  rejected.

### 4. Production targets report zero extra counters

- V0.2.5 section layout showed extra span 16 => derived 0 on all seven
  targets. Rebuilt V0.2.6 targets also report no `INFO: ... Extra Counters`
  line (zero logical counters); the candidate keeps this valid and separate
  from target acceptance criteria. Production targets were not modified to
  add extra counters.

## Candidate API behavior

- `ExtraCountersValidate()`: 0 (`ES_OK`) or negative status.
- `ExtraCountersError()`: status name.
- Logical queries: `ExtraCountersLogicalCount()`, `ExtraCountersRegionCount()`,
  `ExtraCountersRegionStart(i)`, `ExtraCountersRegionLength(i)`.
- Physical markers: `ExtraCountersPhysicalBegin/End()` (0 on rejected layout).
- Legacy `ExtraCountersBegin/End()`: physical range when valid; shared empty
  sentinel pointer when rejected. `CollectFeatures` and `PrintModuleInfo` use
  only logical regions/count.
- `ClearExtraCounters()`: zeroes only validated logical regions; no-op on any
  error; never uses sentinel bytes as counters.

## Reproduction summary (V0.2.5 vs V0.2.6)

| Case | V0.2.5 observed | V0.2.6 hardened observed | Classification |
|---|---|---|---|
| zero counters | distance 0, sentinels intact | status OK, logical 0, physical 0, no writes | VERIFIED |
| one counter (short physical 16) | 16 Extra Counters, pads cleared | with descriptor: logical 1, clear only byte 0; without descriptor: rejected -12, no writes, byte/padding/sentinels intact | VERIFIED fix |
| 32 KiB / 64 KiB | exact, cleared | with descriptor: exact logical/clear | VERIFIED |
| 64 KiB + 1 | not tested | physical over limit rejected -3; no writes | VERIFIED fix |
| unaligned region | 16 range including prefix | descriptor offset 1 len 5: clears only 5 counter bytes; prefix/padding unchanged | VERIFIED fix |
| multiple regions (3+5 in 32 B) | 32 range cleared | descriptors 0/3 and 16/5: logical 8; gaps 3..15,21..31 unchanged | VERIFIED fix |
| reversed markers | crash -1073741819 on Clear | status -2, empty begin/end, no writes, sentinels intact | VERIFIED fix |
| missing start/end marker | link failure | link failure undefined reference; no executable produced; pure validator null marker error | VERIFIED |
| overlap / OOB / malformed descriptors | not validated | rejected -10 / -9 / -8; no writes | VERIFIED fix |
