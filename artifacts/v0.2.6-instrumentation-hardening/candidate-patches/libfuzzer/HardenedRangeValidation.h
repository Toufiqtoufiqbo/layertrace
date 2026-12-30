// V0.2.6 LayerTrace hardened inline-counter / PC-table range validation contract.
// Pure checked-integer validation helpers: no pointer dereference, no allocation,
// no writes. Shared by the hardened FuzzerTracePC runtime and isolated tests.
#ifndef LAYERTRACE_V26_HARDENED_RANGE_VALIDATION_H
#define LAYERTRACE_V26_HARDENED_RANGE_VALIDATION_H

#include <cstddef>
#include <cstdint>
#include <limits>

namespace fuzzer {
namespace v26 {

// Documented limits of the supported coverage-layout contract.
constexpr size_t kMaxCounterRangeBytes = 64ull * 1024ull * 1024ull; // 64 MiB
constexpr size_t kMaxPCTableEntries = 16ull * 1024ull * 1024ull;   // 16 Mi entries
constexpr size_t kMaxModules = 4096;
constexpr size_t kMaxPCTables = 4096;
constexpr size_t kMinPageSize = 4096;
constexpr size_t kMaxPageSize = 1024ull * 1024ull;
constexpr size_t kMaxRegionsPerModule = (kMaxCounterRangeBytes / kMinPageSize) + 2;
constexpr size_t kMaxGnuLdTailPadding = 3;
constexpr uintptr_t kGnuLdEndMarkerAlignment = 4;

// Status codes: 0 = valid (possibly empty), negative = rejected with reason.
enum RangeStatus : int {
  RS_OK = 0,
  RS_ERR_PAGE_SIZE = -1,
  RS_ERR_NULL_ADDRESS = -2,
  RS_ERR_REVERSED_RANGE = -3,
  RS_ERR_RANGE_TOO_LARGE = -4,
  RS_ERR_PC_UNALIGNED = -5,
  RS_ERR_PC_NOT_MULTIPLE = -6,
  RS_ERR_PC_TOO_LARGE = -7,
  RS_ERR_REGION_COUNT = -8,
  RS_ERR_REGION_LIST = -9,
  RS_ERR_PADDING_NOT_PROVEN = -10,
  RS_ERR_PADDING_TOO_LARGE = -11,
  RS_ERR_LAST_REGION_TOO_SMALL = -12,
  RS_ERR_COUNTER_PC_DEFICIT = -13,
  RS_ERR_MODULE_TABLE_MISMATCH = -14,
  RS_ERR_INIT_ORDER = -15,
  RS_ERR_TOO_MANY_MODULES = -16,
  RS_ERR_TOO_MANY_PCTABLES = -17,
  RS_ERR_UNMAPPED_RANGE = -18
};

inline const char *RangeStatusName(int code) {
  switch (code) {
    case RS_OK: return "OK";
    case RS_ERR_PAGE_SIZE: return "ERR_PAGE_SIZE";
    case RS_ERR_NULL_ADDRESS: return "ERR_NULL_ADDRESS";
    case RS_ERR_REVERSED_RANGE: return "ERR_REVERSED_RANGE";
    case RS_ERR_RANGE_TOO_LARGE: return "ERR_RANGE_TOO_LARGE";
    case RS_ERR_PC_UNALIGNED: return "ERR_PC_UNALIGNED";
    case RS_ERR_PC_NOT_MULTIPLE: return "ERR_PC_NOT_MULTIPLE";
    case RS_ERR_PC_TOO_LARGE: return "ERR_PC_TOO_LARGE";
    case RS_ERR_REGION_COUNT: return "ERR_REGION_COUNT";
    case RS_ERR_REGION_LIST: return "ERR_REGION_LIST";
    case RS_ERR_PADDING_NOT_PROVEN: return "ERR_PADDING_NOT_PROVEN";
    case RS_ERR_PADDING_TOO_LARGE: return "ERR_PADDING_TOO_LARGE";
    case RS_ERR_LAST_REGION_TOO_SMALL: return "ERR_LAST_REGION_TOO_SMALL";
    case RS_ERR_COUNTER_PC_DEFICIT: return "ERR_COUNTER_PC_DEFICIT";
    case RS_ERR_MODULE_TABLE_MISMATCH: return "ERR_MODULE_TABLE_MISMATCH";
    case RS_ERR_INIT_ORDER: return "ERR_INIT_ORDER";
    case RS_ERR_TOO_MANY_MODULES: return "ERR_TOO_MANY_MODULES";
    case RS_ERR_TOO_MANY_PCTABLES: return "ERR_TOO_MANY_PCTABLES";
    case RS_ERR_UNMAPPED_RANGE: return "ERR_UNMAPPED_RANGE";
    default: return "ERR_UNKNOWN";
  }
}

inline bool IsValidPageSize(size_t pageSize) {
  if (pageSize < kMinPageSize || pageSize > kMaxPageSize) return false;
  return (pageSize & (pageSize - 1)) == 0;
}

// Numeric check: start/stop converted to uintptr_t by caller. No pointer
// relational comparison is performed here.
struct CounterRangePlan {
  bool empty = true;
  uintptr_t start = 0;
  uintptr_t stop = 0;
  size_t length = 0;
  size_t pageSize = 0;
  size_t firstLen = 0;
  size_t fullPages = 0;
  size_t lastLen = 0;
  size_t regionCount = 0;
};

// Decompose [start, stop) into page-aligned regions:
//  - optional first partial page region,
//  - zero or more full page regions,
//  - optional last partial page region.
// The decomposition is validated for ordering, length, overflow and region
// count without forming a pointer outside [start, stop].
inline int ValidateCounterRange(uintptr_t start, uintptr_t stop,
                                size_t pageSize, CounterRangePlan &out) {
  out = CounterRangePlan();
  out.start = start;
  out.stop = stop;
  out.pageSize = pageSize;
  if (!IsValidPageSize(pageSize)) return RS_ERR_PAGE_SIZE;
  if (start == stop) {
    out.empty = true;
    return RS_OK; // empty range, including (0, 0)
  }
  if (start == 0 || stop == 0) return RS_ERR_NULL_ADDRESS;
  if (stop < start) return RS_ERR_REVERSED_RANGE;
  size_t len = static_cast<size_t>(stop - start);
  if (len == 0) {
    out.empty = true;
    return RS_OK;
  }
  if (len > kMaxCounterRangeBytes) return RS_ERR_RANGE_TOO_LARGE;

  size_t pageOff = static_cast<size_t>(start % pageSize);
  size_t firstCap = pageSize - pageOff; // 1..pageSize
  size_t firstLen = len < firstCap ? len : firstCap;
  size_t remaining = len - firstLen;
  size_t fullPages = remaining / pageSize;
  size_t lastLen = remaining % pageSize;
  if (firstLen == 0) return RS_ERR_REGION_LIST;
  if (remaining != fullPages * pageSize + lastLen) return RS_ERR_REGION_LIST;
  if (lastLen >= pageSize) return RS_ERR_REGION_LIST;
  // Checked region count (all values are small because len <= 64 MiB).
  size_t count = 1 + fullPages + (lastLen ? 1 : 0);
  if (count == 0 || count > kMaxRegionsPerModule) return RS_ERR_REGION_COUNT;
  // Contiguity / ordering invariant of the generated plan.
  if (firstLen + fullPages * pageSize + lastLen != len) return RS_ERR_REGION_LIST;

  out.empty = false;
  out.length = len;
  out.firstLen = firstLen;
  out.fullPages = fullPages;
  out.lastLen = lastLen;
  out.regionCount = count;
  return RS_OK;
}

struct RegionSpan {
  size_t offset;
  size_t length;
  bool fullPage;
};

// Validate an explicitly supplied region list for coverage of [0,totalLength).
// Used by tests for missing page segments / invalid page ordering, and as a
// self-check of the generated plan in the runtime.
inline int ValidateRegionList(const RegionSpan *regions, size_t count,
                              size_t totalLength, size_t pageSize) {
  if (!IsValidPageSize(pageSize)) return RS_ERR_PAGE_SIZE;
  if (totalLength == 0) return count == 0 ? RS_OK : RS_ERR_REGION_LIST;
  if (count == 0 || count > kMaxRegionsPerModule) return RS_ERR_REGION_COUNT;
  size_t expectedOffset = 0;
  for (size_t i = 0; i < count; i++) {
    size_t off = regions[i].offset;
    size_t len = regions[i].length;
    if (off != expectedOffset) return RS_ERR_REGION_LIST; // gap/overlap/order
    if (len == 0) return RS_ERR_REGION_LIST;
    if (off > totalLength || len > totalLength - off) return RS_ERR_REGION_LIST;
    if (regions[i].fullPage) {
      if (len != pageSize) return RS_ERR_REGION_LIST;
    }
    expectedOffset += len;
  }
  if (expectedOffset != totalLength) return RS_ERR_REGION_LIST;
  return RS_OK;
}

// Fill an output region array from a validated plan. Caller must provide
// capacity >= plan.regionCount.
inline int MaterializeCounterRegions(const CounterRangePlan &plan,
                                     RegionSpan *out, size_t capacity) {
  if (plan.empty) return RS_OK;
  if (capacity < plan.regionCount) return RS_ERR_REGION_COUNT;
  size_t r = 0;
  size_t off = 0;
  if (!plan.empty) {
    // firstLen is a full page only when it equals pageSize and starts aligned.
    bool firstFull = (plan.firstLen == plan.pageSize) &&
                     (plan.start % plan.pageSize == 0);
    out[r++] = {off, plan.firstLen, firstFull};
    off += plan.firstLen;
    for (size_t p = 0; p < plan.fullPages; p++) {
      out[r++] = {off, plan.pageSize, true};
      off += plan.pageSize;
    }
    if (plan.lastLen) {
      out[r++] = {off, plan.lastLen, false};
      off += plan.lastLen;
    }
  }
  if (r != plan.regionCount || off != plan.length) return RS_ERR_REGION_LIST;
  return ValidateRegionList(out, r, plan.length, plan.pageSize);
}

struct PCRangePlan {
  bool empty = true;
  uintptr_t start = 0;
  uintptr_t stop = 0;
  size_t entries = 0;
};

// PC table contract: non-empty table must be 8-byte aligned and span an exact
// multiple of 2*sizeof(uintptr_t)=16 bytes; entry count is bounded.
inline int ValidatePCRange(uintptr_t start, uintptr_t stop, PCRangePlan &out) {
  out = PCRangePlan();
  out.start = start;
  out.stop = stop;
  if (start == stop) {
    out.empty = true;
    return RS_OK;
  }
  if (start == 0 || stop == 0) return RS_ERR_NULL_ADDRESS;
  if (stop < start) return RS_ERR_REVERSED_RANGE;
  uintptr_t bytes = stop - start;
  const uintptr_t kEntryBytes = 16;
  const uintptr_t kEntryAlign = 8;
  if ((start % kEntryAlign) != 0) return RS_ERR_PC_UNALIGNED;
  if ((bytes % kEntryBytes) != 0) return RS_ERR_PC_NOT_MULTIPLE;
  uintptr_t entries = bytes / kEntryBytes;
  if (entries == 0) return RS_ERR_PC_NOT_MULTIPLE;
  if (entries > kMaxPCTableEntries) return RS_ERR_PC_TOO_LARGE;
  out.empty = false;
  out.entries = static_cast<size_t>(entries);
  return RS_OK;
}

// GNU ld COFF padding contract for inline 8-bit counters:
//  - exact counters == PCs is accepted without padding.
//  - counters < PCs is rejected (deficit).
//  - counters > PCs is accepted only when excess is 1..3 bytes AND the raw
//    module Stop address is 4-byte aligned AND excess equals the number of
//    bytes needed to round (start + pcCount) up to that 4-byte alignment.
// This is the validated linker-layout invariant observed on the seven local
// GNU ld targets and the synthetic harness (end marker 4-byte alignment),
// not a free-standing count heuristic. If the layout cannot be proven, it is
// rejected.
struct PaddingPlan {
  size_t excess = 0;
  bool hasPadding = false;
};
inline int ValidateGnuLdPaddingContract(uintptr_t rawStart, uintptr_t rawStop,
                                        size_t rawCounters, size_t pcCount,
                                        PaddingPlan &out) {
  out = PaddingPlan();
  if (rawStop < rawStart) return RS_ERR_REVERSED_RANGE;
  if (static_cast<size_t>(rawStop - rawStart) != rawCounters)
    return RS_ERR_REGION_LIST;
  if (rawCounters == pcCount) {
    out.excess = 0;
    out.hasPadding = false;
    return RS_OK;
  }
  if (rawCounters < pcCount) return RS_ERR_COUNTER_PC_DEFICIT;
  size_t excess = rawCounters - pcCount;
  if (excess == 0 || excess > kMaxGnuLdTailPadding)
    return RS_ERR_PADDING_TOO_LARGE;
  // rawStart + pcCount cannot overflow because pcCount <= rawCounters and
  // rawStart + rawCounters == rawStop <= UINTPTR_MAX.
  uintptr_t pcEnd = rawStart + static_cast<uintptr_t>(pcCount);
  size_t expectedPad = static_cast<size_t>(
      (kGnuLdEndMarkerAlignment - (pcEnd % kGnuLdEndMarkerAlignment)) %
      kGnuLdEndMarkerAlignment);
  if ((rawStop % kGnuLdEndMarkerAlignment) != 0)
    return RS_ERR_PADDING_NOT_PROVEN;
  if (excess != expectedPad || expectedPad == 0)
    return RS_ERR_PADDING_NOT_PROVEN;
  out.excess = excess;
  out.hasPadding = true;
  return RS_OK;
}

} // namespace v26
} // namespace fuzzer

#endif // LAYERTRACE_V26_HARDENED_RANGE_VALIDATION_H
