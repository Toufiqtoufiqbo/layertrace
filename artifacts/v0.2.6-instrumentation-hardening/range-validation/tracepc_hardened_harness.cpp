// V0.2.6 hardened TracePC boundary / memory-safety child harness.
// Linked with libfuzzer-hardened.a; each case runs in a separate child process
// and exercises callback registration, layout validation, guards and canaries.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <windows.h>

extern "C" {
void __sanitizer_cov_8bit_counters_init(uint8_t *Start, uint8_t *Stop);
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end);
}

static const size_t kPage = 4096;
static const uint32_t kCanaryVal = 0xCDAB1234u;
static const char *g_case = "";
static uint32_t *g_canaries[8];
static int g_canary_count = 0;
static uint8_t *g_guard_pages[4];
static int g_guard_count = 0;
static uint8_t *g_pad_byte = nullptr;
static uint8_t g_pad_original = 0;
static uint8_t **g_counters_list = nullptr;
static size_t *g_counters_len = nullptr;
static int g_counter_regions = 0;
static size_t g_total_counters = 0;
static int g_expected_cov = -1;
static bool g_check_padding = false;

static uintptr_t g_pcs_a[2 * 8192];
static uintptr_t g_pcs_b[2 * 8192];
static uintptr_t g_pcs_c[2 * 8192];
static uintptr_t g_pcs_d[2 * 8192];
static uintptr_t g_pcs_e[2 * 8192];
static uintptr_t g_pcs_f[2 * 8192];

__attribute__((noinline)) static void dummy_pc_target() {}

static void init_pcs(uintptr_t *buf, size_t n) {
  for (size_t i = 0; i < n; i++) {
    buf[2 * i] = reinterpret_cast<uintptr_t>(&dummy_pc_target) + i * 16;
    buf[2 * i + 1] = (i == 0) ? 1u : 0u;
  }
}

static void fail_setup(const char *msg) {
  std::printf("SETUP_FAIL case=%s msg=%s\n", g_case, msg);
  std::fflush(stdout);
  std::_Exit(90);
}

static uint32_t *AddCanary(uint32_t value) {
  uint32_t *p = static_cast<uint32_t *>(VirtualAlloc(nullptr, kPage,
      MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
  if (!p) fail_setup("VirtualAlloc canary");
  *p = value;
  g_canaries[g_canary_count++] = p;
  return p;
}

static void CheckCanaries() {
  for (int i = 0; i < g_canary_count; i++) {
    if (*g_canaries[i] != kCanaryVal) {
      std::printf("CANARY_CORRUPTED case=%s idx=%d val=%08x\n",
                  g_case, i, (unsigned)*g_canaries[i]);
      std::fflush(stdout);
      std::_Exit(42);
    }
  }
}

// Allocate a region whose end is at a guard-page boundary: [base+page-len,
// base+page), followed by a PAGE_NOACCESS guard page at base+page.
// Returns start pointer; a canary is placed at start-4 when room exists.
static uint8_t *AllocGuardTail(size_t len, bool writable_before) {
  uint8_t *base = static_cast<uint8_t *>(
      VirtualAlloc(nullptr, 2 * kPage, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
  if (!base) fail_setup("VirtualAlloc guardtail");
  DWORD oldp = 0;
  if (!VirtualProtect(base + kPage, kPage, PAGE_NOACCESS, &oldp))
    fail_setup("VirtualProtect guard page");
  g_guard_pages[g_guard_count++] = base + kPage;
  uint8_t *start = base + kPage - len;
  if (writable_before) {
    // Canary just before start (in writable page) when there is room; for
    // page-aligned start use a separate canary page only.
    if (start >= base + 4) {
      uint32_t *c = reinterpret_cast<uint32_t *>(start - 4);
      *c = kCanaryVal;
      g_canaries[g_canary_count++] = c;
    }
  }
  return start;
}

// Allocate 4 pages, protect page 3, and place a range of `len` bytes starting
// `pre` bytes before the boundary between writable pages 1 and 2. This lets a
// range cross a page boundary while staying in committed writable memory and
// hitting a NOACCESS guard page if it overruns by >= (4096 - endOff).
static uint8_t *AllocBoundaryRange(size_t pre, size_t len, uint8_t **out_base) {
  uint8_t *base = static_cast<uint8_t *>(
      VirtualAlloc(nullptr, 4 * kPage, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
  if (!base) fail_setup("VirtualAlloc boundaryrange");
  DWORD oldp = 0;
  if (!VirtualProtect(base + 3 * kPage, kPage, PAGE_NOACCESS, &oldp))
    fail_setup("VirtualProtect boundaryrange");
  g_guard_pages[g_guard_count++] = base + 3 * kPage;
  if (pre > kPage || len > 2 * kPage) fail_setup("boundaryrange len");
  if (out_base) *out_base = base;
  return base + 2 * kPage - pre;
}

static void AddCounterModule(uint8_t *start, size_t len) {
  if (g_counter_regions < 8) {
    g_counters_list[g_counter_regions] = start;
    g_counters_len[g_counter_regions] = len;
  }
  __sanitizer_cov_8bit_counters_init(start, start + len);
  g_counter_regions++;
  g_total_counters += len;
}

static void SetupNormal(uint8_t *start, size_t rawLen, size_t pcCount,
                        uintptr_t *pcs) {
  init_pcs(pcs, pcCount);
  AddCounterModule(start, rawLen);
  __sanitizer_cov_pcs_init(pcs, pcs + 2 * pcCount);
}

__attribute__((constructor)) static void setup_case() {
  const char *c = std::getenv("V26_CASE");
  if (!c) c = "valid_exact_4";
  g_case = c;
  g_counters_list = new uint8_t *[8];
  g_counters_len = new size_t[8];
  for (int i = 0; i < 8; i++) { g_counters_list[i] = nullptr; g_counters_len[i] = 0; }

  if (std::strcmp(c, "valid_exact_4") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    g_expected_cov = 4;
    SetupNormal(s, 4, 4, g_pcs_a);
  } else if (std::strcmp(c, "valid_exact_1") == 0) {
    uint8_t *s = AllocGuardTail(1, true);
    g_expected_cov = 1;
    SetupNormal(s, 1, 1, g_pcs_a);
  } else if (std::strcmp(c, "valid_pad1") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    s[3] = 0xCC; g_pad_byte = s + 3; g_pad_original = 0xCC; g_check_padding = true;
    g_expected_cov = 3;
    SetupNormal(s, 4, 3, g_pcs_a);
  } else if (std::strcmp(c, "valid_pad2") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    s[2] = 0xCC; s[3] = 0xCC; g_pad_byte = s + 2; g_pad_original = 0xCC; g_check_padding = true;
    g_expected_cov = 2;
    SetupNormal(s, 4, 2, g_pcs_a);
  } else if (std::strcmp(c, "valid_pad3") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    s[1] = 0xCC; s[2] = 0xCC; s[3] = 0xCC; g_pad_byte = s + 1; g_pad_original = 0xCC; g_check_padding = true;
    g_expected_cov = 1;
    SetupNormal(s, 4, 1, g_pcs_a);
  } else if (std::strcmp(c, "valid_pad_unaligned_start") == 0) {
    // start = page-3 (mod 4 = 1), raw=3, PCs=2 -> excess1, stop page-aligned.
    uint8_t *s = AllocGuardTail(3, true);
    s[2] = 0xCC; g_pad_byte = s + 2; g_pad_original = 0xCC; g_check_padding = true;
    g_expected_cov = 2;
    SetupNormal(s, 3, 2, g_pcs_a);
  } else if (std::strcmp(c, "valid_tail_padding_active") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    s[3] = 0xCC; g_pad_byte = s + 3; g_pad_original = 0xCC; g_check_padding = true;
    g_expected_cov = 3;
    SetupNormal(s, 4, 3, g_pcs_a);
  } else if (std::strcmp(c, "valid_pagesplit_cross") == 0) {
    uint8_t *base = nullptr;
    uint8_t *s = AllocBoundaryRange(6, 10, &base);
    g_expected_cov = 10;
    SetupNormal(s, 10, 10, g_pcs_a);
  } else if (std::strcmp(c, "valid_one_full_page") == 0) {
    uint8_t *base = nullptr;
    // allocate 2 pages RW + guard third; put 4096 bytes ending at guard page
    uint8_t *b = static_cast<uint8_t *>(VirtualAlloc(nullptr, 3 * kPage,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!b) fail_setup("alloc page");
    DWORD oldp = 0;
    VirtualProtect(b + 2 * kPage, kPage, PAGE_NOACCESS, &oldp);
    g_guard_pages[g_guard_count++] = b + 2 * kPage;
    uint8_t *s = b + 2 * kPage - kPage; // full page ending at guard
    g_expected_cov = 4096;
    SetupNormal(s, kPage, 4096, g_pcs_a);
    (void)base;
  } else if (std::strcmp(c, "valid_multi_module_exact") == 0) {
    uint8_t *s0 = AllocGuardTail(4, true);
    uint8_t *s1 = AllocGuardTail(2, true);
    init_pcs(g_pcs_a, 4); init_pcs(g_pcs_b, 2);
    AddCounterModule(s0, 4);
    AddCounterModule(s1, 2);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
    __sanitizer_cov_pcs_init(g_pcs_b, g_pcs_b + 4);
    g_expected_cov = 6;
  } else if (std::strcmp(c, "valid_empty_both") == 0) {
    __sanitizer_cov_8bit_counters_init(nullptr, nullptr);
    __sanitizer_cov_pcs_init(nullptr, nullptr);
    g_expected_cov = 0;
  } else if (std::strcmp(c, "invalid_reversed_range") == 0) {
    uint8_t *s = AllocGuardTail(16, true);
    // From base+8 to base (reversed) within a mapped page.
    __sanitizer_cov_8bit_counters_init(s + 8, s);
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else if (std::strcmp(c, "invalid_diff1_unaligned") == 0) {
    // start 4-byte aligned (page-4), raw 5 bytes crossing into next page:
    // stop is not 4-byte aligned -> unproven padding.
    uint8_t *base = nullptr;
    uint8_t *s = AllocBoundaryRange(4, 5, &base);
    SetupNormal(s, 5, 4, g_pcs_a);
  } else if (std::strcmp(c, "invalid_diff4") == 0) {
    uint8_t *s = AllocGuardTail(8, true);
    SetupNormal(s, 8, 4, g_pcs_a);
  } else if (std::strcmp(c, "invalid_deficit") == 0) {
    uint8_t *s = AllocGuardTail(3, true);
    SetupNormal(s, 3, 4, g_pcs_a);
  } else if (std::strcmp(c, "invalid_page_split_underflow") == 0) {
    uint8_t *base = nullptr;
    uint8_t *s = AllocBoundaryRange(4, 5, &base); // 5 bytes crossing boundary, 2 PCs
    SetupNormal(s, 5, 2, g_pcs_a);
  } else if (std::strcmp(c, "invalid_pc_unaligned") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    AddCounterModule(s, 4);
    init_pcs(g_pcs_a, 4);
    const uintptr_t *ps = reinterpret_cast<const uintptr_t *>(
        reinterpret_cast<uintptr_t>(g_pcs_a) + 4);
    __sanitizer_cov_pcs_init(ps, reinterpret_cast<const uintptr_t *>(
        reinterpret_cast<uintptr_t>(ps) + 8 * 16));
  } else if (std::strcmp(c, "invalid_pc_nonmultiple") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    AddCounterModule(s, 4);
    init_pcs(g_pcs_a, 4);
    const uintptr_t *ps = reinterpret_cast<const uintptr_t *>(
        reinterpret_cast<uintptr_t>(g_pcs_a) + 24);
    __sanitizer_cov_pcs_init(g_pcs_a, ps);
  } else if (std::strcmp(c, "invalid_counters_only") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    AddCounterModule(s, 4);
  } else if (std::strcmp(c, "invalid_pcs_only") == 0) {
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else if (std::strcmp(c, "invalid_empty_counters_nonempty_pcs") == 0) {
    __sanitizer_cov_8bit_counters_init(nullptr, nullptr);
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else if (std::strcmp(c, "invalid_nonempty_counters_empty_pcs") == 0) {
    uint8_t *s = AllocGuardTail(4, true);
    AddCounterModule(s, 4);
    __sanitizer_cov_pcs_init(nullptr, nullptr);
  } else if (std::strcmp(c, "invalid_two_modules_one_table") == 0) {
    uint8_t *s0 = AllocGuardTail(2, true);
    uint8_t *s1 = AllocGuardTail(2, true);
    AddCounterModule(s0, 2);
    AddCounterModule(s1, 2);
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else if (std::strcmp(c, "invalid_one_module_two_tables") == 0) {
    uint8_t *s0 = AllocGuardTail(4, true);
    AddCounterModule(s0, 4);
    init_pcs(g_pcs_a, 2); init_pcs(g_pcs_b, 2);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 4);
    __sanitizer_cov_pcs_init(g_pcs_b, g_pcs_b + 4);
  } else if (std::strcmp(c, "invalid_multi_module_excess") == 0) {
    uint8_t *s0 = AllocGuardTail(4, true);
    uint8_t *base = nullptr;
    uint8_t *s1 = AllocBoundaryRange(4, 5, &base); // unaligned stop excess
    init_pcs(g_pcs_a, 3); init_pcs(g_pcs_b, 4);
    AddCounterModule(s0, 4);
    AddCounterModule(s1, 5);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 6);
    __sanitizer_cov_pcs_init(g_pcs_b, g_pcs_b + 8);
  } else if (std::strcmp(c, "invalid_unmapped_address") == 0) {
    uint8_t *s = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(0x1000));
    AddCounterModule(s, 4);
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else if (std::strcmp(c, "invalid_huge_length") == 0) {
    uint8_t *s = AllocGuardTail(16, false);
    uint8_t *stop = reinterpret_cast<uint8_t *>(
        reinterpret_cast<uintptr_t>(s) + (64ull * 1024ull * 1024ull) + 1);
    __sanitizer_cov_8bit_counters_init(s, stop);
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else if (std::strcmp(c, "invalid_null_range") == 0) {
    __sanitizer_cov_8bit_counters_init(nullptr,
        reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(0x1000)));
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
  } else {
    std::printf("UNKNOWN_CASE %s\n", c);
    std::_Exit(91);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  (void)Data; (void)Size;
  CheckCanaries();
  if (g_check_padding && g_pad_byte) {
    bool tail = std::strcmp(g_case, "valid_tail_padding_active") == 0;
    bool ok = (*g_pad_byte == g_pad_original) || (tail && *g_pad_byte == 1);
    if (!ok) {
      std::printf("PADDING_CORRUPTED case=%s expected=%02x actual=%02x\n",
                  g_case, (unsigned)g_pad_original, (unsigned)*g_pad_byte);
      std::fflush(stdout);
      std::_Exit(43);
    }
  }
  // Activate only the logical counters (expected coverage count); padding is
  // not written for padded layouts. For the tail-padding-active case the
  // proven padding byte is explicitly made non-zero afterwards.
  size_t remaining = g_expected_cov >= 0 ? (size_t)g_expected_cov : g_total_counters;
  for (int m = 0; m < g_counter_regions; m++) {
    for (size_t i = 0; i < g_counters_len[m] && remaining > 0; i++, remaining--) {
      g_counters_list[m][i] = 1;
    }
  }
  if (std::strcmp(g_case, "valid_tail_padding_active") == 0 && g_pad_byte) {
    *g_pad_byte = 1; // proven padding: must not add coverage
  }
  CheckCanaries();
  if (g_check_padding && g_pad_byte && *g_pad_byte != g_pad_original &&
      std::strcmp(g_case, "valid_tail_padding_active") != 0) {
    std::printf("PADDING_CORRUPTED_AFTER case=%s\n", g_case);
    std::fflush(stdout);
    std::_Exit(43);
  }
  return 0;
}
