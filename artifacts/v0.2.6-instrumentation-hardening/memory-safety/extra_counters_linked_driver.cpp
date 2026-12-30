// V0.2.6 hardened extra-counters linked boundary/sentinel driver.
// Compile-time variant selected with -DV26_VARIANT=N.
#include "HardenedExtraCountersValidation.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace fuzzer {
int ExtraCountersValidate(); const char *ExtraCountersError();
size_t ExtraCountersLogicalCount(); size_t ExtraCountersRegionCount();
const uint8_t *ExtraCountersRegionStart(size_t); size_t ExtraCountersRegionLength(size_t);
uintptr_t ExtraCountersPhysicalBegin(); uintptr_t ExtraCountersPhysicalEnd();
uint8_t *ExtraCountersBegin(); uint8_t *ExtraCountersEnd();
void ClearExtraCounters();
}

#ifndef V26_VARIANT
#define V26_VARIANT 0
#endif

__attribute__((section(".data$__libfuzzer_extra_countaa0"), used, aligned(1)))
static uint8_t SENTINEL_BEFORE[16] = {0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5,0xA5};
__attribute__((section(".data$__libfuzzer_extra_countzzz_sentinel"), used, aligned(1)))
static uint8_t SENTINEL_AFTER[16] = {0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A,0x5A};

using fuzzer::v26::ExtraCounterRegionDesc;

#if V26_VARIANT == 1 || V26_VARIANT == 2 || V26_VARIANT == 9
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[1] = {0x77};
#endif
#if V26_VARIANT == 1 || V26_VARIANT == 9
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{0, 1}};
#endif
#if V26_VARIANT == 3
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[32];
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{0, 32}};
#endif
#if V26_VARIANT == 4
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[32768];
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{0, 32768}};
#endif
#if V26_VARIANT == 5
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[65536];
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{0, 65536}};
#endif
#if V26_VARIANT == 6
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[65537];
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{0, 65537}};
#endif
#if V26_VARIANT == 7
struct UnalignedRegion { uint8_t prefix; uint8_t counters[5]; };
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static UnalignedRegion REGION = {0xCC, {1, 2, 3, 4, 5}};
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{1, 5}};
#endif
#if V26_VARIANT == 8
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_A[3] = {1, 2, 3};
__attribute__((section(".data$__libfuzzer_extra_counters$part2"), used, aligned(1)))
static uint8_t USER_B[5] = {4, 5, 6, 7, 8};
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[2] = {{0, 3}, {16, 5}};
#endif
#if V26_VARIANT == 10
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[16];
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[1] = {{0, 17}};
#endif
#if V26_VARIANT == 11
__attribute__((section(".data$__libfuzzer_extra_counters"), used, aligned(1)))
static uint8_t USER_COUNTERS[16];
__attribute__((section("libfuzzer_extra_counter_descs"), used, aligned(16)))
static const ExtraCounterRegionDesc DESC[2] = {{0, 8}, {4, 4}};
#endif

static int g_fail = 0;
static void check(const char *name, bool ok, const char *detail = "") {
  if (!ok) { g_fail++; std::printf("FAIL | %s | %s\n", name, detail); }
  else { std::printf("PASS | %s | %s\n", name, detail); }
}
static bool AllSentinel(const uint8_t *p, uint8_t v) {
  for (int i = 0; i < 16; i++) if (p[i] != v) return false;
  return true;
}
static void PrintStatus(int st) {
  std::printf("status=%d (%s) logical=%zu regions=%zu begin=%p end=%p\n",
              st, fuzzer::ExtraCountersError(), fuzzer::ExtraCountersLogicalCount(),
              fuzzer::ExtraCountersRegionCount(),
              (void *)fuzzer::ExtraCountersBegin(), (void *)fuzzer::ExtraCountersEnd());
}

int main() {
#if V26_VARIANT == 1 || V26_VARIANT == 2 || V26_VARIANT == 9
  USER_COUNTERS[0] = 0x77;
#elif V26_VARIANT == 3
  std::memset(USER_COUNTERS, 0x11, sizeof(USER_COUNTERS));
#elif V26_VARIANT == 4
  std::memset(USER_COUNTERS, 0x22, sizeof(USER_COUNTERS));
#elif V26_VARIANT == 5
  std::memset(USER_COUNTERS, 0x33, sizeof(USER_COUNTERS));
#elif V26_VARIANT == 6
  USER_COUNTERS[0] = 0x44;
#elif V26_VARIANT == 7
  REGION.prefix = 0xCC;
#endif
  int st = fuzzer::ExtraCountersValidate();
  PrintStatus(st);
  uintptr_t pb = fuzzer::ExtraCountersPhysicalBegin();
  uintptr_t pe = fuzzer::ExtraCountersPhysicalEnd();
  size_t physLen = (pe >= pb) ? static_cast<size_t>(pe - pb) : 0;
  std::printf("physLen=%zu physBegin=%p physEnd=%p before=%d after=%d\n",
              physLen, (void *)pb, (void *)pe,
              int(AllSentinel(SENTINEL_BEFORE, 0xA5)),
              int(AllSentinel(SENTINEL_AFTER, 0x5A)));
  check("sentinels_before_intact", AllSentinel(SENTINEL_BEFORE, 0xA5) && AllSentinel(SENTINEL_AFTER, 0x5A));

  // Capture up to 64 KiB physical bytes before clear (only when physical
  // markers validated and length bounded).
  static uint8_t Snapshot[70000];
  bool haveSnapshot = (st == 0 && pb != 0 && physLen <= sizeof(Snapshot));
  if (haveSnapshot) std::memcpy(Snapshot, reinterpret_cast<const void *>(pb), physLen);

#if V26_VARIANT == 1
  check("expected_ok_logical1", st == 0 && fuzzer::ExtraCountersLogicalCount() == 1 && fuzzer::ExtraCountersRegionCount() == 1, "");
  check("physical_len_16", physLen == 16, "");
  // Fill padding 1..15 with 0xEE; clear must not touch it.
  std::memset(reinterpret_cast<void *>(pb + 1), 0xEE, 15);
  if (haveSnapshot) { Snapshot[0] = USER_COUNTERS[0]; for (size_t i = 1; i < 16; i++) Snapshot[i] = 0xEE; }
#elif V26_VARIANT == 2
  check("expected_no_descriptor_error", st == fuzzer::v26::ES_ERR_NO_LOGICAL_DESCS && fuzzer::ExtraCountersLogicalCount() == 0 && fuzzer::ExtraCountersRegionCount() == 0, "");
  check("physical_range_not_exposed_on_error", physLen == 0 && pb == 0 && pe == 0, "");
#elif V26_VARIANT == 3
  check("expected_ok_logical32", st == 0 && fuzzer::ExtraCountersLogicalCount() == 32 && fuzzer::ExtraCountersRegionCount() == 1, "");
  check("physical_len_32", physLen == 32, "");
#elif V26_VARIANT == 4
  check("expected_ok_logical32k", st == 0 && fuzzer::ExtraCountersLogicalCount() == 32768 && fuzzer::ExtraCountersRegionCount() == 1, "");
  check("physical_len_32k", physLen == 32768, "");
#elif V26_VARIANT == 5
  check("expected_ok_logical64k", st == 0 && fuzzer::ExtraCountersLogicalCount() == 65536 && fuzzer::ExtraCountersRegionCount() == 1, "");
  check("physical_len_64k", physLen == 65536, "");
#elif V26_VARIANT == 6
  check("expected_over_limit_rejected", st == fuzzer::v26::ES_ERR_PHYSICAL_TOO_LARGE && fuzzer::ExtraCountersLogicalCount() == 0, "");
#elif V26_VARIANT == 7
  check("expected_ok_unaligned_logical5", st == 0 && fuzzer::ExtraCountersLogicalCount() == 5 && fuzzer::ExtraCountersRegionCount() == 1, "");
  check("physical_len_16_unaligned", physLen == 16, "");
  std::printf("unaligned_offset=%lld\n", (long long)(reinterpret_cast<uintptr_t>(&REGION.counters) - pb));
  check("descriptor_offset1_matches", reinterpret_cast<uintptr_t>(&REGION.counters) - pb == 1, "");
  if (pb) { for (size_t i = 6; i < 16; i++) reinterpret_cast<uint8_t *>(pb)[i] = 0xEE; }
  if (haveSnapshot) { for (size_t i = 6; i < 16; i++) Snapshot[i] = 0xEE; }
#elif V26_VARIANT == 8
  check("expected_ok_multiple_logical8", st == 0 && fuzzer::ExtraCountersLogicalCount() == 8 && fuzzer::ExtraCountersRegionCount() == 2, "");
  check("physical_len_32_multiple", physLen == 32, "");
  std::printf("regionB_offset=%lld regionA_offset=%lld\n",
              (long long)(reinterpret_cast<uintptr_t>(USER_B) - pb),
              (long long)(reinterpret_cast<uintptr_t>(USER_A) - pb));
  if (pb) {
    // Paint padding gaps 3..15 and 21..31; clear must leave them unchanged.
    for (size_t i = 3; i < 16; i++) reinterpret_cast<uint8_t *>(pb)[i] = 0xEE;
    for (size_t i = 21; i < 32; i++) reinterpret_cast<uint8_t *>(pb)[i] = 0xEE;
  }
  if (haveSnapshot) { for (size_t i = 3; i < 16; i++) Snapshot[i] = 0xEE; for (size_t i = 21; i < 32; i++) Snapshot[i] = 0xEE; }
#elif V26_VARIANT == 9
  check("expected_reversed_marker_rejected", st == fuzzer::v26::ES_ERR_MARKER_ORDER && fuzzer::ExtraCountersLogicalCount() == 0 && fuzzer::ExtraCountersRegionCount() == 0, "");
#elif V26_VARIANT == 10
  check("expected_desc_oob_rejected", st == fuzzer::v26::ES_ERR_DESC_OUT_OF_BOUNDS && fuzzer::ExtraCountersLogicalCount() == 0, "");
#elif V26_VARIANT == 11
  check("expected_desc_overlap_rejected", st == fuzzer::v26::ES_ERR_DESC_OVERLAP && fuzzer::ExtraCountersLogicalCount() == 0, "");
#else
  check("expected_ok_zero", st == 0 && fuzzer::ExtraCountersLogicalCount() == 0 && fuzzer::ExtraCountersRegionCount() == 0, "");
  check("physical_len_zero", physLen == 0, "");
#endif

  // Snapshot logical region descriptors before clear for post-clear checks.
  size_t rc = fuzzer::ExtraCountersRegionCount();
  size_t regionOff[16] = {0}, regionLen[16] = {0};
  for (size_t i = 0; i < rc && i < 16; i++) {
    const uint8_t *rs = fuzzer::ExtraCountersRegionStart(i);
    regionLen[i] = fuzzer::ExtraCountersRegionLength(i);
    regionOff[i] = static_cast<size_t>(reinterpret_cast<uintptr_t>(rs) - pb);
    std::printf("region[%zu]=offset:%zu len:%zu\n", i, regionOff[i], regionLen[i]);
  }

  fuzzer::ClearExtraCounters();

  check("sentinels_after_clear_intact", AllSentinel(SENTINEL_BEFORE, 0xA5) && AllSentinel(SENTINEL_AFTER, 0x5A));
  if (haveSnapshot) {
    bool logicalZero = true;
    for (size_t r = 0; r < rc; r++)
      for (size_t i = 0; i < regionLen[r]; i++)
        if (reinterpret_cast<const volatile uint8_t *>(pb + regionOff[r] + i)[0] != 0) logicalZero = false;
    check("logical_regions_zero_after_clear", logicalZero, "");
    bool outsideUnchanged = true;
    for (size_t i = 0; i < physLen; i++) {
      bool inLogical = false;
      for (size_t r = 0; r < rc; r++)
        if (i >= regionOff[r] && i < regionOff[r] + regionLen[r]) inLogical = true;
      if (!inLogical) {
        uint8_t actual = reinterpret_cast<const volatile uint8_t *>(pb + i)[0];
        if (actual != Snapshot[i]) { outsideUnchanged = false; std::printf("outside_changed_at=%zu exp=%02x act=%02x\n", i, Snapshot[i], actual); break; }
      }
    }
    check("outside_regions_unchanged", outsideUnchanged, "");
  }
  // Invalid layout checks must leave user memory untouched.
  if (st != 0) {
#if V26_VARIANT == 2
    check("invalid_no_desc_user_unchanged", USER_COUNTERS[0] == 0x77, "");
#elif V26_VARIANT == 6
    check("invalid_overlimit_user_unchanged", USER_COUNTERS[0] == 0x44, "");
#elif V26_VARIANT == 9
    check("invalid_reversed_user_unchanged", USER_COUNTERS[0] == 0x77, "");
#elif V26_VARIANT == 10 || V26_VARIANT == 11
    // USER_COUNTERS were zero-initialized; remain zero.
    bool allZero = true; for (size_t i = 0; i < sizeof(USER_COUNTERS); i++) if (USER_COUNTERS[i] != 0) allZero = false;
    check("invalid_desc_user_unchanged", allZero, "");
#endif
  }
  std::printf("RESULT | variant=%d status=%d fail=%d\n", V26_VARIANT, st, g_fail);
  return g_fail ? 1 : 0;
}
