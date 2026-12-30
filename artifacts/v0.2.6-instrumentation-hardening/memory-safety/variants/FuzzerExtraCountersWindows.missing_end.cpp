//===- FuzzerExtraCountersWindows.cpp - Hardened extra coverage counters -===//
//
// V0.2.6 instrumentation hardening candidate for Windows GNU.
// Preserves the original and V0.2.5 marker protocol, but validates marker
// ordering, physical bounds and explicit logical region descriptors before
// counting or clearing. Malformed metadata is rejected with a status and
// never causes an unrestricted clear or silent padding inflation.
//
//===----------------------------------------------------------------------===//

#include "FuzzerPlatform.h"
#include <cstdint>

#if LIBFUZZER_WINDOWS
#include "FuzzerDefs.h"
#include "HardenedExtraCountersValidation.h"
#include <windows.h>

namespace fuzzer {

// Marker protocol preserved from V0.2.5:
//   __start___libfuzzer_extra_counters: 16-byte aligned marker slot (16 B).
//   user counters: .data$__libfuzzer_extra_counters (and subsections).
//   __stop___libfuzzer_extra_counters: stop marker placed after user sections.
// The start marker slot is never part of the logical counter range.
ATTRIBUTE_ALIGNED(16)
__attribute__((section(".data$__libfuzzer_extra_countaaa"), used))
uint8_t __start___libfuzzer_extra_counters[16] = {0};

// REMOVED_END_MARKER_BEGIN
ATTRIBUTE_ALIGNED(1)
__attribute__((section(".data$__libfuzzer_extra_countzzz"), used))
// stop marker definition removed for negative link test

// Reserved zero descriptor guarantees a well-formed descriptor section even
// when user code declares no logical regions.
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
const v26::ExtraCounterRegionDesc __libfuzzer_extra_counter_dummy_desc = {0, 0};

extern "C" const v26::ExtraCounterRegionDesc
    __start_libfuzzer_extra_counter_descs[];
extern "C" const v26::ExtraCounterRegionDesc
    __stop_libfuzzer_extra_counter_descs[];

namespace {

struct ExtraCountersCache {
  bool Initialized = false;
  int Status = v26::ES_ERR_NULL_MARKER;
  v26::ExtraLogicalRegion Regions[v26::kMaxExtraCounterDescriptors];
  size_t RegionCount = 0;
  size_t LogicalBytes = 0;
  uintptr_t PhysicalBegin = 0;
  uintptr_t PhysicalEnd = 0;
};

ExtraCountersCache g_ExtraCountersCache;
uint8_t g_ExtraCountersEmptySentinel = 0;

void InitExtraCountersCache() {
  ExtraCountersCache &C = g_ExtraCountersCache;
  if (C.Initialized) return;
  C.Initialized = true;
  C.RegionCount = 0;
  C.LogicalBytes = 0;
  C.PhysicalBegin = 0;
  C.PhysicalEnd = 0;

  uintptr_t StartMarker =
      reinterpret_cast<uintptr_t>(__start___libfuzzer_extra_counters);
  uintptr_t StopMarker =
      reinterpret_cast<uintptr_t>(&__stop___libfuzzer_extra_counters);

  v26::ExtraPhysicalPlan Phys;
  int MarkerStatus =
      v26::ValidateExtraCounterMarkers(StartMarker, StopMarker, Phys);
  if (MarkerStatus != v26::ES_OK) {
    C.Status = MarkerStatus;
    return;
  }

  uintptr_t DescStart =
      reinterpret_cast<uintptr_t>(__start_libfuzzer_extra_counter_descs);
  uintptr_t DescStop =
      reinterpret_cast<uintptr_t>(__stop_libfuzzer_extra_counter_descs);
  v26::ExtraDescSectionPlan DescPlan;
  int DescSectionStatus =
      v26::ValidateExtraDescriptorSection(DescStart, DescStop, DescPlan);
  if (DescSectionStatus != v26::ES_OK) {
    C.Status = DescSectionStatus;
    return;
  }
  const v26::ExtraCounterRegionDesc *Descs = nullptr;
  if (DescPlan.descriptorCount > 0) {
    Descs = reinterpret_cast<const v26::ExtraCounterRegionDesc *>(DescStart);
  }
  size_t Count = 0;
  size_t Logical = 0;
  v26::ExtraPhysicalPlan PhysOut;
  int LayoutStatus = v26::ValidateExtraCounterLayout(
      StartMarker, StopMarker, Descs, DescPlan.descriptorCount, C.Regions,
      v26::kMaxExtraCounterDescriptors, Count, Logical, &PhysOut);
  if (LayoutStatus != v26::ES_OK) {
    C.Status = LayoutStatus;
    return;
  }
  C.Status = v26::ES_OK;
  C.RegionCount = Count;
  C.LogicalBytes = Logical;
  C.PhysicalBegin = PhysOut.physicalBegin;
  C.PhysicalEnd = PhysOut.physicalEnd;
}

const ExtraCountersCache &GetExtraCountersCache() {
  if (!g_ExtraCountersCache.Initialized) InitExtraCountersCache();
  return g_ExtraCountersCache;
}

} // namespace

int ExtraCountersValidate() { return GetExtraCountersCache().Status; }

const char *ExtraCountersError() {
  return v26::ExtraStatusName(GetExtraCountersCache().Status);
}

size_t ExtraCountersLogicalCount() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  return C.Status == v26::ES_OK ? C.LogicalBytes : 0;
}

size_t ExtraCountersRegionCount() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  return C.Status == v26::ES_OK ? C.RegionCount : 0;
}

const uint8_t *ExtraCountersRegionStart(size_t Index) {
  const ExtraCountersCache &C = GetExtraCountersCache();
  if (C.Status != v26::ES_OK || Index >= C.RegionCount) return nullptr;
  uintptr_t Addr = C.PhysicalBegin + C.Regions[Index].offset;
  return reinterpret_cast<const uint8_t *>(Addr);
}

size_t ExtraCountersRegionLength(size_t Index) {
  const ExtraCountersCache &C = GetExtraCountersCache();
  if (C.Status != v26::ES_OK || Index >= C.RegionCount) return 0;
  return C.Regions[Index].length;
}

uintptr_t ExtraCountersPhysicalBegin() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  return C.Status == v26::ES_OK ? C.PhysicalBegin : 0;
}

uintptr_t ExtraCountersPhysicalEnd() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  return C.Status == v26::ES_OK ? C.PhysicalEnd : 0;
}

uint8_t *ExtraCountersBegin() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  if (C.Status != v26::ES_OK)
    return &g_ExtraCountersEmptySentinel;
  return reinterpret_cast<uint8_t *>(C.PhysicalBegin);
}

uint8_t *ExtraCountersEnd() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  if (C.Status != v26::ES_OK)
    return &g_ExtraCountersEmptySentinel;
  return reinterpret_cast<uint8_t *>(C.PhysicalEnd);
}

ATTRIBUTE_NO_SANITIZE_ALL
void ClearExtraCounters() {
  const ExtraCountersCache &C = GetExtraCountersCache();
  if (C.Status != v26::ES_OK) return; // fail closed: no memory writes
  for (size_t i = 0; i < C.RegionCount; i++) {
    uint8_t *Start = reinterpret_cast<uint8_t *>(
        C.PhysicalBegin + C.Regions[i].offset);
    size_t Len = C.Regions[i].length;
    if (Len == 0) continue;
    SecureZeroMemory(Start, Len);
  }
}

} // namespace fuzzer

#endif

