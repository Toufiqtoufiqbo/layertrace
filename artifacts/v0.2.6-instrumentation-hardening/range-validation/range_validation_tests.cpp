// V0.2.6 pure range-validation contract tests (no libFuzzer runtime, no deref).
#include "HardenedRangeValidation.h"
#include <cstdio>
#include <cstdint>
#include <cstring>

using namespace fuzzer::v26;

static int g_fail = 0;
static int g_total = 0;
static void check(const char *name, bool ok, const char *detail = "") {
  g_total++;
  if (!ok) g_fail++;
  std::printf("%s | %s | %s\n", ok ? "PASS" : "FAIL", name, detail);
}

static bool regions_ok(uintptr_t start, uintptr_t stop, size_t page,
                       size_t expectRegions, size_t firstLen, size_t fullPages,
                       size_t lastLen) {
  CounterRangePlan plan;
  int st = ValidateCounterRange(start, stop, page, plan);
  if (st != RS_OK) { std::printf("  status=%s\n", RangeStatusName(st)); return false; }
  RegionSpan out[64];
  int ms = MaterializeCounterRegions(plan, out, 64);
  if (ms != RS_OK) return false;
  return plan.regionCount == expectRegions && plan.firstLen == firstLen &&
         plan.fullPages == fullPages && plan.lastLen == lastLen;
}

int main() {
  const size_t P = 4096;
  const uintptr_t B = 0x10000000ULL; // synthetic page-aligned address

  // 1. Empty page range.
  {
    CounterRangePlan plan;
    int st = ValidateCounterRange(B, B, P, plan);
    check("empty_start_eq_stop", st == RS_OK && plan.empty, RangeStatusName(st));
  }
  // 2. One valid page.
  check("one_valid_page", regions_ok(B, B + P, P, 1, P, 0, 0));
  // 3. Multiple valid pages.
  check("three_valid_pages", regions_ok(B, B + 3 * P, P, 3, P, 2, 0));
  // 4. Start exactly on page boundary (non-page-multiple length).
  check("start_page_boundary_partial", regions_ok(B, B + P + 100, P, 2, P, 0, 100));
  // 5. End exactly on page boundary (unaligned start).
  check("end_page_boundary", regions_ok(B + 100, B + 3 * P, P, 3, P - 100, 2, 0));
  // 6. Start below end generic.
  check("start_below_end", regions_ok(B + 7, B + 7 + 50, P, 1, 50, 0, 0));
  // 7. Start equal end (non-zero address).
  {
    CounterRangePlan plan;
    int st = ValidateCounterRange(B + 123, B + 123, P, plan);
    check("start_eq_end_nonzero", st == RS_OK && plan.empty, RangeStatusName(st));
  }
  // 8. Start above end.
  {
    CounterRangePlan plan;
    int st = ValidateCounterRange(B + 10, B, P, plan);
    check("start_above_end", st == RS_ERR_REVERSED_RANGE, RangeStatusName(st));
  }
  // 9. Missing page segment: drop middle region from a 3-region plan.
  {
    RegionSpan r[2] = {{0, P, true}, {2 * P, P, true}};
    int st = ValidateRegionList(r, 2, 3 * P, P);
    check("missing_page_segment", st == RS_ERR_REGION_LIST, RangeStatusName(st));
  }
  // 10. Invalid page ordering: swapped regions.
  {
    RegionSpan r[2] = {{P, P, true}, {0, P, true}};
    int st = ValidateRegionList(r, 2, 2 * P, P);
    check("invalid_page_ordering", st == RS_ERR_REGION_LIST, RangeStatusName(st));
  }
  // 11. Counter range crossing a boundary.
  check("cross_page_boundary", regions_ok(B + P - 6, B + P - 6 + 10, P, 2, 6, 0, 4));
  // 12. Arithmetic near integer limits.
  {
    CounterRangePlan plan;
    uintptr_t hi = UINTPTR_MAX;
    int st1 = ValidateCounterRange(hi - 100, hi - 50, P, plan);
    RegionSpan out[4];
    int ms = (st1 == RS_OK) ? MaterializeCounterRegions(plan, out, 4) : -999;
    check("near_uintptr_max_valid", st1 == RS_OK && ms == RS_OK && plan.length == 50,
          RangeStatusName(st1));
    int st2 = ValidateCounterRange(hi - 50, hi - 100, P, plan);
    check("near_uintptr_max_reversed", st2 == RS_ERR_REVERSED_RANGE, RangeStatusName(st2));
  }
  // 13. Page-split underflow / invalid padding.
  {
    PaddingPlan pad;
    // V0.2.5 underflow layout: raw 5 bytes starting at page-4 (mod4=0), 2 PCs.
    int st = ValidateGnuLdPaddingContract(B + P - 4, B + P + 1, 5, 2, pad);
    check("page_split_underflow_padding_rejected", st == RS_ERR_PADDING_NOT_PROVEN,
          RangeStatusName(st));
    // Valid 4-byte-aligned stop with excess 3 and pcCount 1.
    int ok = ValidateGnuLdPaddingContract(B, B + 4, 4, 1, pad);
    check("valid_padding_excess3", ok == RS_OK && pad.hasPadding && pad.excess == 3,
          RangeStatusName(ok));
  }
  // 14. Extremely large synthetic lengths (no allocation, no deref).
  {
    CounterRangePlan plan;
    uintptr_t start = 0x1000;
    int st = ValidateCounterRange(start, start + (1ULL << 40), P, plan);
    check("extremely_large_length_rejected", st == RS_ERR_RANGE_TOO_LARGE,
          RangeStatusName(st));
    int st2 = ValidateCounterRange(start, UINTPTR_MAX, P, plan);
    check("huge_span_rejected", st2 == RS_ERR_RANGE_TOO_LARGE, RangeStatusName(st2));
  }
  // Invalid page sizes / null one-sided addresses / extra region list cases.
  {
    CounterRangePlan plan;
    int s0 = ValidateCounterRange(B, B + 1, 0, plan);
    int s1 = ValidateCounterRange(B, B + 1, 3000, plan);
    int s2 = ValidateCounterRange(0, B + 1, P, plan);
    check("invalid_page_size", s0 == RS_ERR_PAGE_SIZE && s1 == RS_ERR_PAGE_SIZE);
    check("one_sided_null", s2 == RS_ERR_NULL_ADDRESS, RangeStatusName(s2));
    RegionSpan overlap[2] = {{0, P + 1, false}, {P, P, true}};
    int s3 = ValidateRegionList(overlap, 2, 2 * P, P);
    RegionSpan gap[2] = {{0, P, true}, {P + 1, P - 1, false}};
    int s4 = ValidateRegionList(gap, 2, 2 * P, P);
    RegionSpan shortlist[1] = {{0, P, true}};
    int s5 = ValidateRegionList(shortlist, 1, 2 * P, P);
    RegionSpan badfull[1] = {{0, P - 1, true}};
    int s6 = ValidateRegionList(badfull, 1, P - 1, P);
    check("region_list_rejects_overlap", s3 == RS_ERR_REGION_LIST, RangeStatusName(s3));
    check("region_list_rejects_gap", s4 == RS_ERR_REGION_LIST, RangeStatusName(s4));
    check("region_list_rejects_truncated", s5 == RS_ERR_REGION_LIST, RangeStatusName(s5));
    check("region_list_rejects_bad_fullpage", s6 == RS_ERR_REGION_LIST, RangeStatusName(s6));
  }
  // PC range contract.
  {
    PCRangePlan plan;
    int ok = ValidatePCRange(B, B + 5 * 16, plan);
    check("pc_valid_5_entries", ok == RS_OK && plan.entries == 5, RangeStatusName(ok));
    int unaligned = ValidatePCRange(B + 4, B + 4 + 16, plan);
    check("pc_unaligned_rejected", unaligned == RS_ERR_PC_UNALIGNED, RangeStatusName(unaligned));
    int nonmul = ValidatePCRange(B, B + 24, plan);
    check("pc_non_multiple_rejected", nonmul == RS_ERR_PC_NOT_MULTIPLE, RangeStatusName(nonmul));
    int rev = ValidatePCRange(B + 16, B, plan);
    check("pc_reversed_rejected", rev == RS_ERR_REVERSED_RANGE, RangeStatusName(rev));
    int nul = ValidatePCRange(0, B + 16, plan);
    check("pc_null_rejected", nul == RS_ERR_NULL_ADDRESS, RangeStatusName(nul));
    int emp = ValidatePCRange(0, 0, plan);
    check("pc_empty_null_ok", emp == RS_OK && plan.empty, RangeStatusName(emp));
    int huge = ValidatePCRange(B, B + (uintptr_t)(kMaxPCTableEntries + 1) * 16, plan);
    check("pc_too_large_rejected", huge == RS_ERR_PC_TOO_LARGE, RangeStatusName(huge));
  }
  // GNU ld padding contract boundaries.
  {
    PaddingPlan pad;
    int e0 = ValidateGnuLdPaddingContract(B, B + 8, 8, 8, pad);
    check("padding_exact_ok", e0 == RS_OK && !pad.hasPadding, RangeStatusName(e0));
    int d1 = ValidateGnuLdPaddingContract(B, B + 3, 3, 4, pad);
    check("padding_deficit_rejected", d1 == RS_ERR_COUNTER_PC_DEFICIT, RangeStatusName(d1));
    int e4 = ValidateGnuLdPaddingContract(B, B + 8, 8, 4, pad);
    check("padding_excess4_rejected", e4 == RS_ERR_PADDING_TOO_LARGE, RangeStatusName(e4));
    int e1 = ValidateGnuLdPaddingContract(B, B + 4, 4, 3, pad);
    check("padding_excess1_ok", e1 == RS_OK && pad.excess == 1, RangeStatusName(e1));
    int e2 = ValidateGnuLdPaddingContract(B, B + 4, 4, 2, pad);
    check("padding_excess2_ok", e2 == RS_OK && pad.excess == 2, RangeStatusName(e2));
    int e3 = ValidateGnuLdPaddingContract(B, B + 4, 4, 1, pad);
    check("padding_excess3_ok", e3 == RS_OK && pad.excess == 3, RangeStatusName(e3));
    int unproven = ValidateGnuLdPaddingContract(B, B + 5, 5, 4, pad);
    check("padding_unproven_alignment_rejected", unproven == RS_ERR_PADDING_NOT_PROVEN,
          RangeStatusName(unproven));
    int unproven2 = ValidateGnuLdPaddingContract(B + 1, B + 6, 5, 3, pad);
    check("padding_unproven_excess_mismatch", unproven2 == RS_ERR_PADDING_NOT_PROVEN,
          RangeStatusName(unproven2));
  }

  std::printf("SUMMARY | total=%d fail=%d\n", g_total, g_fail);
  return g_fail ? 1 : 0;
}
