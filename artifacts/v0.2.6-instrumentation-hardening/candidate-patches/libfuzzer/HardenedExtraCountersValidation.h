// V0.2.6 LayerTrace hardened Windows extra-counters validation contract.
// Pure integer validation helpers shared by the hardened runtime and tests.
#ifndef LAYERTRACE_V26_HARDENED_EXTRA_COUNTERS_VALIDATION_H
#define LAYERTRACE_V26_HARDENED_EXTRA_COUNTERS_VALIDATION_H

#include <cstddef>
#include <cstdint>

namespace fuzzer {
namespace v26 {

constexpr size_t kExtraStartMarkerBytes = 16;
constexpr size_t kMaxExtraCountersPhysicalBytes = 64ull * 1024ull; // documented max
constexpr size_t kMaxExtraCountersLogicalBytes = 64ull * 1024ull;
constexpr size_t kMaxExtraCounterDescriptors = 512;
constexpr size_t kExtraCounterDescriptorBytes = 16;
constexpr uintptr_t kExtraCounterDescriptorAlign = 8;

// Status: 0 = valid (including valid empty layout), negative = rejected.
enum ExtraStatus : int {
  ES_OK = 0,
  ES_ERR_NULL_MARKER = -1,
  ES_ERR_MARKER_ORDER = -2,
  ES_ERR_PHYSICAL_TOO_LARGE = -3,
  ES_ERR_DESC_SECTION_RANGE = -4,
  ES_ERR_DESC_SECTION_MISALIGNED = -5,
  ES_ERR_DESC_SECTION_SIZE = -6,
  ES_ERR_TOO_MANY_DESCS = -7,
  ES_ERR_DESC_MALFORMED = -8,
  ES_ERR_DESC_OUT_OF_BOUNDS = -9,
  ES_ERR_DESC_OVERLAP = -10,
  ES_ERR_LOGICAL_TOO_LARGE = -11,
  ES_ERR_NO_LOGICAL_DESCS = -12,
  ES_ERR_OVERFLOW = -13
};

inline const char *ExtraStatusName(int code) {
  switch (code) {
    case ES_OK: return "OK";
    case ES_ERR_NULL_MARKER: return "ERR_NULL_MARKER";
    case ES_ERR_MARKER_ORDER: return "ERR_MARKER_ORDER";
    case ES_ERR_PHYSICAL_TOO_LARGE: return "ERR_PHYSICAL_TOO_LARGE";
    case ES_ERR_DESC_SECTION_RANGE: return "ERR_DESC_SECTION_RANGE";
    case ES_ERR_DESC_SECTION_MISALIGNED: return "ERR_DESC_SECTION_MISALIGNED";
    case ES_ERR_DESC_SECTION_SIZE: return "ERR_DESC_SECTION_SIZE";
    case ES_ERR_TOO_MANY_DESCS: return "ERR_TOO_MANY_DESCS";
    case ES_ERR_DESC_MALFORMED: return "ERR_DESC_MALFORMED";
    case ES_ERR_DESC_OUT_OF_BOUNDS: return "ERR_DESC_OUT_OF_BOUNDS";
    case ES_ERR_DESC_OVERLAP: return "ERR_DESC_OVERLAP";
    case ES_ERR_LOGICAL_TOO_LARGE: return "ERR_LOGICAL_TOO_LARGE";
    case ES_ERR_NO_LOGICAL_DESCS: return "ERR_NO_LOGICAL_DESCS";
    case ES_ERR_OVERFLOW: return "ERR_OVERFLOW";
    default: return "ERR_UNKNOWN";
  }
}

// Logical extra-counter region descriptor, placed in section
// "libfuzzer_extra_counter_descs" (16 bytes, no pointers/relocations).
// Offset is relative to the physical begin marker (start marker + 16 bytes).
struct ExtraCounterRegionDesc {
  uint64_t Offset;
  uint64_t Length;
};
static_assert(sizeof(ExtraCounterRegionDesc) == kExtraCounterDescriptorBytes,
              "extra counter descriptor must be 16 bytes");

struct ExtraPhysicalPlan {
  uintptr_t physicalBegin;
  uintptr_t physicalEnd;
  size_t physicalLength;
};

// Validate physical marker pair. The 16-byte start marker is part of the
// marker slot and is never counted or cleared. stopMarker must be >=
// startMarker + 16. Equal/reversed markers are rejected. Physical length is
// bounded to the documented 64 KiB maximum.
inline int ValidateExtraCounterMarkers(uintptr_t startMarker, uintptr_t stopMarker,
                                       ExtraPhysicalPlan &out) {
  out = ExtraPhysicalPlan();
  if (startMarker == 0 || stopMarker == 0) return ES_ERR_NULL_MARKER;
  if (stopMarker < startMarker) return ES_ERR_MARKER_ORDER;
  uintptr_t begin = 0;
  if (startMarker > UINTPTR_MAX - kExtraStartMarkerBytes) return ES_ERR_OVERFLOW;
  begin = startMarker + kExtraStartMarkerBytes;
  if (begin > stopMarker) return ES_ERR_MARKER_ORDER; // reversed or overlapping
  uintptr_t len = stopMarker - begin;
  if (len > kMaxExtraCountersPhysicalBytes) return ES_ERR_PHYSICAL_TOO_LARGE;
  out.physicalBegin = begin;
  out.physicalEnd = stopMarker;
  out.physicalLength = static_cast<size_t>(len);
  return ES_OK;
}

struct ExtraDescSectionPlan {
  uintptr_t start;
  uintptr_t stop;
  size_t descriptorCount;
};

// Validate the physical bounds of the descriptor section (span must be a
// multiple of 16 bytes, 8-byte aligned, count bounded). The section may be
// empty (no descriptors) only when start == stop.
inline int ValidateExtraDescriptorSection(uintptr_t start, uintptr_t stop,
                                          ExtraDescSectionPlan &out) {
  out = ExtraDescSectionPlan();
  out.start = start;
  out.stop = stop;
  if (start == stop) {
    out.descriptorCount = 0;
    return ES_OK;
  }
  if (start == 0 || stop == 0) return ES_ERR_DESC_SECTION_RANGE;
  if (stop < start) return ES_ERR_DESC_SECTION_RANGE;
  uintptr_t bytes = stop - start;
  if ((start % kExtraCounterDescriptorAlign) != 0)
    return ES_ERR_DESC_SECTION_MISALIGNED;
  if ((bytes % kExtraCounterDescriptorBytes) != 0)
    return ES_ERR_DESC_SECTION_SIZE;
  uintptr_t count = bytes / kExtraCounterDescriptorBytes;
  if (count > kMaxExtraCounterDescriptors) return ES_ERR_TOO_MANY_DESCS;
  out.descriptorCount = static_cast<size_t>(count);
  return ES_OK;
}

struct ExtraLogicalRegion {
  size_t offset;
  size_t length;
};

// Validate marker pair plus descriptor entries and produce logical regions.
// Descriptor {0,0} is a reserved dummy (allows the descriptor section to exist
// with zero user descriptors). Any other descriptor must have length > 0,
// offset/length within the physical candidate range, no overlap with another
// logical region, and total logical bytes bounded to 64 KiB. If physicalLength
// > 0 and no user descriptors are present, the layout is rejected because
// linker alignment padding cannot be distinguished from logical counters
// without an explicit logical boundary (fail closed, never guess).
inline int ValidateExtraCounterLayout(uintptr_t startMarker, uintptr_t stopMarker,
                                      const ExtraCounterRegionDesc *descs,
                                      size_t descCount,
                                      ExtraLogicalRegion *outRegions,
                                      size_t maxOut, size_t &outCount,
                                      size_t &outLogicalBytes,
                                      ExtraPhysicalPlan *outPhysical = nullptr) {
  outCount = 0;
  outLogicalBytes = 0;
  ExtraPhysicalPlan phys;
  int st = ValidateExtraCounterMarkers(startMarker, stopMarker, phys);
  if (st != ES_OK) return st;
  if (outPhysical) *outPhysical = phys;
  if (descCount > kMaxExtraCounterDescriptors) return ES_ERR_TOO_MANY_DESCS;
  if (descCount > 0 && descs == nullptr) return ES_ERR_DESC_MALFORMED;

  // First pass: validate descriptors and accumulate logical regions.
  ExtraLogicalRegion Local[v26::kMaxExtraCounterDescriptors];
  size_t localCount = 0;
  size_t totalLogical = 0;
  for (size_t i = 0; i < descCount; i++) {
    uint64_t off64 = descs[i].Offset;
    uint64_t len64 = descs[i].Length;
    if (off64 == 0 && len64 == 0) continue; // reserved dummy entry
    if (len64 == 0) return ES_ERR_DESC_MALFORMED;
    if (off64 > phys.physicalLength) return ES_ERR_DESC_OUT_OF_BOUNDS;
    size_t off = static_cast<size_t>(off64);
    if (len64 > phys.physicalLength - off) return ES_ERR_DESC_OUT_OF_BOUNDS;
    size_t len = static_cast<size_t>(len64);
    if (off > phys.physicalLength || len > phys.physicalLength - off)
      return ES_ERR_DESC_OUT_OF_BOUNDS;
    if (len > kMaxExtraCountersLogicalBytes - totalLogical)
      return ES_ERR_LOGICAL_TOO_LARGE;
    totalLogical += len;
    // Reject overlaps against previously accepted regions.
    for (size_t j = 0; j < localCount; j++) {
      size_t a0 = Local[j].offset;
      size_t a1 = a0 + Local[j].length;
      size_t b0 = off;
      size_t b1 = off + len;
      if (b0 < a1 && a0 < b1) return ES_ERR_DESC_OVERLAP;
    }
    Local[localCount++] = {off, len};
  }
  if (phys.physicalLength > 0 && localCount == 0)
    return ES_ERR_NO_LOGICAL_DESCS;
  if (totalLogical > kMaxExtraCountersLogicalBytes)
    return ES_ERR_LOGICAL_TOO_LARGE;
  if (outRegions != nullptr) {
    if (maxOut < localCount) return ES_ERR_TOO_MANY_DESCS;
    for (size_t i = 0; i < localCount; i++) outRegions[i] = Local[i];
  }
  outCount = localCount;
  outLogicalBytes = totalLogical;
  return ES_OK;
}

} // namespace v26
} // namespace fuzzer

#endif // LAYERTRACE_V26_HARDENED_EXTRA_COUNTERS_VALIDATION_H
