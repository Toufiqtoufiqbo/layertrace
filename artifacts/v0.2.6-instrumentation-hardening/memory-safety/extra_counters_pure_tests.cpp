// V0.2.6 pure extra-counters validation contract tests (no dereference).
#include "HardenedExtraCountersValidation.h"
#include <cstdio>
#include <cstdint>

using namespace fuzzer::v26;
static int g_total = 0, g_fail = 0;
static void check(const char *name, bool ok, int st) {
  g_total++;
  if (!ok) g_fail++;
  std::printf("%s | %s | status=%d (%s)\n", ok ? "PASS" : "FAIL", name, st,
              ExtraStatusName(st));
}

int main() {
  const uintptr_t S = 0x20000000ULL;
  const uintptr_t B = S + 16;
  ExtraPhysicalPlan phys;
  ExtraLogicalRegion regions[16];
  size_t count = 0, logical = 0;

  // Marker validation cases.
  int st = ValidateExtraCounterMarkers(0, S + 16, phys);
  check("marker_null_start", st == ES_ERR_NULL_MARKER, st);
  st = ValidateExtraCounterMarkers(S, 0, phys);
  check("marker_null_end", st == ES_ERR_NULL_MARKER, st);
  st = ValidateExtraCounterMarkers(S + 16, S, phys);
  check("marker_reversed", st == ES_ERR_MARKER_ORDER, st);
  st = ValidateExtraCounterMarkers(S, S, phys);
  check("marker_equal_addresses", st == ES_ERR_MARKER_ORDER, st);
  st = ValidateExtraCounterMarkers(S, S + 15, phys);
  check("marker_overlap_start_slot", st == ES_ERR_MARKER_ORDER, st);
  st = ValidateExtraCounterMarkers(S, S + 16, phys);
  check("markers_zero_counters_empty", st == ES_OK && phys.physicalLength == 0, st);
  st = ValidateExtraCounterMarkers(UINTPTR_MAX - 8, UINTPTR_MAX - 1, phys);
  check("marker_address_overflow", st == ES_ERR_MARKER_ORDER || st == ES_ERR_OVERFLOW, st);
  st = ValidateExtraCounterMarkers(S, S + 16 + kMaxExtraCountersPhysicalBytes, phys);
  check("marker_physical_at_limit_64k", st == ES_OK && phys.physicalLength == kMaxExtraCountersPhysicalBytes, st);
  st = ValidateExtraCounterMarkers(S, S + 16 + kMaxExtraCountersPhysicalBytes + 1, phys);
  check("marker_physical_exceeds_limit", st == ES_ERR_PHYSICAL_TOO_LARGE, st);

  // Descriptor section validation.
  ExtraDescSectionPlan dp;
  st = ValidateExtraDescriptorSection(0, 0, dp);
  check("desc_section_empty_null", st == ES_OK && dp.descriptorCount == 0, st);
  st = ValidateExtraDescriptorSection(S, S + 16, dp);
  check("desc_section_one_entry", st == ES_OK && dp.descriptorCount == 1, st);
  st = ValidateExtraDescriptorSection(S, S + 32, dp);
  check("desc_section_two_entries", st == ES_OK && dp.descriptorCount == 2, st);
  st = ValidateExtraDescriptorSection(S + 4, S + 4 + 16, dp);
  check("desc_section_misaligned", st == ES_ERR_DESC_SECTION_MISALIGNED, st);
  st = ValidateExtraDescriptorSection(S, S + 17, dp);
  check("desc_section_nonmultiple", st == ES_ERR_DESC_SECTION_SIZE, st);
  st = ValidateExtraDescriptorSection(S + 16, S, dp);
  check("desc_section_reversed", st == ES_ERR_DESC_SECTION_RANGE, st);
  st = ValidateExtraDescriptorSection(0, S + 16, dp);
  check("desc_section_null_start", st == ES_ERR_DESC_SECTION_RANGE, st);
  st = ValidateExtraDescriptorSection(S, S + 16 * (kMaxExtraCounterDescriptors + 1), dp);
  check("desc_section_too_many", st == ES_ERR_TOO_MANY_DESCS, st);

  ExtraCounterRegionDesc dummy[1] = {{0, 0}};
  // Zero counters, no user descriptors.
  st = ValidateExtraCounterLayout(S, S + 16, dummy, 1, regions, 16, count, logical, nullptr);
  check("zero_counters_dummy_only_ok", st == ES_OK && count == 0 && logical == 0, st);
  // Physical non-empty without descriptors must fail closed.
  st = ValidateExtraCounterLayout(S, S + 16 + 16, dummy, 1, regions, 16, count, logical, nullptr);
  check("short_region_without_descriptor_rejected", st == ES_ERR_NO_LOGICAL_DESCS, st);
  // One counter with descriptor (physical 16, logical 1).
  ExtraCounterRegionDesc one[1] = {{0, 1}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, one, 1, regions, 16, count, logical, nullptr);
  check("one_counter_descriptor_ok", st == ES_OK && count == 1 && regions[0].offset == 0 && regions[0].length == 1 && logical == 1, st);
  // Normal 32 B region.
  ExtraCounterRegionDesc normal[1] = {{0, 32}};
  st = ValidateExtraCounterLayout(S, S + 16 + 32, normal, 1, regions, 16, count, logical, nullptr);
  check("normal_32_ok", st == ES_OK && count == 1 && logical == 32, st);
  // 32 KiB and 64 KiB.
  ExtraCounterRegionDesc r32k[1] = {{0, 32768}};
  st = ValidateExtraCounterLayout(S, S + 16 + 32768, r32k, 1, regions, 16, count, logical, nullptr);
  check("region_32k_ok", st == ES_OK && logical == 32768, st);
  ExtraCounterRegionDesc r64k[1] = {{0, 65536}};
  st = ValidateExtraCounterLayout(S, S + 16 + 65536, r64k, 1, regions, 16, count, logical, nullptr);
  check("region_64k_ok", st == ES_OK && logical == 65536, st);
  // Counter range exceeding documented limit.
  ExtraCounterRegionDesc rtoo[1] = {{0, 65537}};
  st = ValidateExtraCounterMarkers(S, S + 16 + 65537, phys);
  check("region_over_64k_physical_rejected", st == ES_ERR_PHYSICAL_TOO_LARGE, st);
  st = ValidateExtraCounterLayout(S, S + 16 + 65536, rtoo, 1, regions, 16, count, logical, nullptr);
  check("descriptor_len_over_physical_rejected", st == ES_ERR_DESC_OUT_OF_BOUNDS, st);
  // Unaligned logical region at offset 1 length 5 in physical 16.
  ExtraCounterRegionDesc unal[1] = {{1, 5}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, unal, 1, regions, 16, count, logical, nullptr);
  check("unaligned_region_ok", st == ES_OK && count == 1 && regions[0].offset == 1 && regions[0].length == 5 && logical == 5, st);
  // Multiple non-overlapping regions with padding gap.
  ExtraCounterRegionDesc multi[2] = {{0, 3}, {16, 5}};
  st = ValidateExtraCounterLayout(S, S + 16 + 32, multi, 2, regions, 16, count, logical, nullptr);
  check("multiple_regions_padded_ok", st == ES_OK && count == 2 && logical == 8 && regions[1].offset == 16 && regions[1].length == 5, st);
  // Overlap rejection.
  ExtraCounterRegionDesc overlap[2] = {{0, 8}, {4, 4}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, overlap, 2, regions, 16, count, logical, nullptr);
  check("overlapping_regions_rejected", st == ES_ERR_DESC_OVERLAP, st);
  // Malformed zero-length nonzero-offset descriptor.
  ExtraCounterRegionDesc malformed[1] = {{4, 0}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, malformed, 1, regions, 16, count, logical, nullptr);
  check("malformed_zero_len_descriptor_rejected", st == ES_ERR_DESC_MALFORMED, st);
  // Out-of-bounds descriptors.
  ExtraCounterRegionDesc oob1[1] = {{16, 1}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, oob1, 1, regions, 16, count, logical, nullptr);
  check("descriptor_offset_oob_rejected", st == ES_ERR_DESC_OUT_OF_BOUNDS, st);
  ExtraCounterRegionDesc oob2[1] = {{8, 9}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, oob2, 1, regions, 16, count, logical, nullptr);
  check("descriptor_length_oob_rejected", st == ES_ERR_DESC_OUT_OF_BOUNDS, st);
  // Dummy descriptor can coexist with a real one.
  ExtraCounterRegionDesc mixed[2] = {{0, 0}, {0, 4}};
  st = ValidateExtraCounterLayout(S, S + 16 + 16, mixed, 2, regions, 16, count, logical, nullptr);
  check("dummy_plus_real_descriptor_ok", st == ES_OK && count == 1 && logical == 4, st);
  // Overflow arithmetic near UINTPTR_MAX.
  ExtraCounterRegionDesc near[1] = {{0, 16}};
  st = ValidateExtraCounterLayout(UINTPTR_MAX - 8, UINTPTR_MAX, near, 1, regions, 16, count, logical, nullptr);
  check("markers_overflow_near_uintptr_max_rejected", st != ES_OK, st);

  std::printf("SUMMARY | total=%d fail=%d\n", g_total, g_fail);
  return g_fail ? 1 : 0;
}
