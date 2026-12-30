// V0.2.5 isolated TracePC boundary test harness.
// Links against the V0.2.3 locally built, patched libFuzzer archive.
// It is NOT production code and does not modify the runtime or patch.
//
// The harness registers synthetic counter/PC ranges directly through the
// libFuzzer runtime init callbacks. Cases that need malformed arguments
// (Start > Stop, mismatched module/PC-table counts) are only representable
// through these callbacks; linker-generated sections are valid by construction.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <windows.h>

extern "C" {
void __sanitizer_cov_8bit_counters_init(uint8_t *Start, uint8_t *Stop);
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end);
}

static uint8_t g_counters_a[64];
static uint8_t g_counters_b[64];
static uintptr_t g_pcs_a[2 * 64];
static uintptr_t g_pcs_b[2 * 64];
static uint8_t *g_guard_before = nullptr;
static uint8_t *g_guard_after = nullptr;
static uint8_t g_guard_before_val = 0xCD;
static uint8_t g_guard_after_val = 0xCD;
static size_t g_active_counters = 0;
static uint8_t *g_active_ptr = g_counters_a;
static size_t g_tail_start = 0;
static const char *g_case = "";
static bool g_check_guards = false;

__attribute__((noinline)) static void dummy_pc_target() {}

static void init_pcs(uintptr_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        buf[2 * i] = reinterpret_cast<uintptr_t>(&dummy_pc_target) + i * 16;
        buf[2 * i + 1] = (i == 0) ? 1u : 0u;
    }
}

static void register_range(uint8_t *start, size_t n, uintptr_t *pcs, size_t npcs) {
    init_pcs(pcs, npcs);
    if (n > 0 || start != nullptr)
        __sanitizer_cov_8bit_counters_init(start, start + n);
    if (npcs > 0)
        __sanitizer_cov_pcs_init(pcs, pcs + 2 * npcs);
}

static void register_empty_counters_and_pcs() {
    __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a);
}

static void register_empty_counters_only() {
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
}

static void register_empty_pcs_only() {
    __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a + 4);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a);
}

static void register_unaligned() {
    uint8_t *base = (uint8_t *)VirtualAlloc(nullptr, 2 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) { std::printf("HARNESS_ALLOC_FAIL\n"); std::_Exit(90); }
    g_guard_before = base;
    g_guard_after = base + 1 + 5;
    *g_guard_before = g_guard_before_val;
    *g_guard_after = g_guard_after_val;
    g_check_guards = true;
    g_active_counters = 5;
    g_active_ptr = base + 1;
    init_pcs(g_pcs_a, 5);
    __sanitizer_cov_8bit_counters_init(base + 1, base + 1 + 5);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 10);
}

static void register_page_split() {
    uint8_t *base = (uint8_t *)VirtualAlloc(nullptr, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) { std::printf("HARNESS_ALLOC_FAIL\n"); std::_Exit(90); }
    uint8_t *start = base + 4096 - 2;
    g_guard_before = start - 1;
    g_guard_after = start + 5;
    *g_guard_before = g_guard_before_val;
    *g_guard_after = g_guard_after_val;
    g_check_guards = true;
    g_active_counters = 5;
    g_active_ptr = start;
    init_pcs(g_pcs_a, 5);
    __sanitizer_cov_8bit_counters_init(start, start + 5);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 10);
}

static void register_page_split_excess_safe() {
    // counters=8, PCs=5, excess=3. Last region is [page_end, start+8) of size 4,
    // so trimming 3 leaves a 1-byte region; total after trim = 5 PCs.
    uint8_t *base = (uint8_t *)VirtualAlloc(nullptr, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) { std::printf("HARNESS_ALLOC_FAIL\n"); std::_Exit(90); }
    uint8_t *start = base + 4096 - 4;
    g_guard_before = start - 1;
    g_guard_after = start + 8;
    *g_guard_before = g_guard_before_val;
    *g_guard_after = g_guard_after_val;
    g_check_guards = true;
    g_active_counters = 8;
    g_tail_start = 5;
    g_active_ptr = start;
    init_pcs(g_pcs_a, 5);
    __sanitizer_cov_8bit_counters_init(start, start + 8);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 10);
}

static void register_page_split_excess_underflow() {
    // counters=5, PCs=2, excess=3. Regions are [start, page_end) size 4 and
    // [page_end, start+5) size 1. Trimming 3 from the last region moves its Stop
    // below its Start (page_end-2 < page_end); first region still has 4 counters
    // while only 2 PCs exist. Invalid synthetic layout; page 3 is PAGE_NOACCESS
    // so any oversized clear fails deterministically instead of corrupting RAM.
    uint8_t *base = (uint8_t *)VirtualAlloc(nullptr, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) { std::printf("HARNESS_ALLOC_FAIL\n"); std::_Exit(90); }
    DWORD oldProtect = 0;
    VirtualProtect(base + 2 * 4096, 4096, PAGE_NOACCESS, &oldProtect);
    uint8_t *start = base + 4096 - 4;
    g_guard_before = start - 1;
    g_guard_after = start + 5;
    *g_guard_before = g_guard_before_val;
    *g_guard_after = g_guard_after_val;
    g_check_guards = true;
    g_active_counters = 5;
    g_tail_start = 4;
    g_active_ptr = start;
    init_pcs(g_pcs_a, 2);
    __sanitizer_cov_8bit_counters_init(start, start + 5);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 4);
}

static void register_invalid_range() {
    uint8_t *base = (uint8_t *)VirtualAlloc(nullptr, 2 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) { std::printf("HARNESS_ALLOC_FAIL\n"); std::_Exit(90); }
    init_pcs(g_pcs_a, 4);
    __sanitizer_cov_8bit_counters_init(base + 8, base);
    __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
}

__attribute__((constructor)) static void setup_case() {
    const char *c = std::getenv("V25_TRACEPC_CASE");
    if (!c) c = "diff0";
    g_case = c;
    if (std::strcmp(c, "diff0") == 0) {
        g_active_counters = 4; register_range(g_counters_a, 4, g_pcs_a, 4);
    } else if (std::strcmp(c, "diff1") == 0) {
        g_active_counters = 5; g_tail_start = 4; register_range(g_counters_a, 5, g_pcs_a, 4);
    } else if (std::strcmp(c, "diff2") == 0) {
        g_active_counters = 6; g_tail_start = 4; register_range(g_counters_a, 6, g_pcs_a, 4);
    } else if (std::strcmp(c, "diff3") == 0) {
        g_active_counters = 7; g_tail_start = 4; register_range(g_counters_a, 7, g_pcs_a, 4);
    } else if (std::strcmp(c, "diff4") == 0) {
        g_active_counters = 8; g_tail_start = 4; register_range(g_counters_a, 8, g_pcs_a, 4);
    } else if (std::strcmp(c, "deficit1") == 0) {
        g_active_counters = 3; register_range(g_counters_a, 3, g_pcs_a, 4);
    } else if (std::strcmp(c, "two_modules_exact") == 0) {
        g_active_counters = 6;
        init_pcs(g_pcs_a, 4); init_pcs(g_pcs_b, 2);
        __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a + 4);
        __sanitizer_cov_8bit_counters_init(g_counters_b, g_counters_b + 2);
        __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
        __sanitizer_cov_pcs_init(g_pcs_b, g_pcs_b + 4);
    } else if (std::strcmp(c, "two_modules_excess1") == 0) {
        g_active_counters = 6;
        init_pcs(g_pcs_a, 4); init_pcs(g_pcs_b, 1);
        __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a + 4);
        __sanitizer_cov_8bit_counters_init(g_counters_b, g_counters_b + 2);
        __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
        __sanitizer_cov_pcs_init(g_pcs_b, g_pcs_b + 2);
    } else if (std::strcmp(c, "two_modules_one_table") == 0) {
        g_active_counters = 6;
        init_pcs(g_pcs_a, 6);
        __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a + 3);
        __sanitizer_cov_8bit_counters_init(g_counters_b, g_counters_b + 3);
        __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 12);
    } else if (std::strcmp(c, "two_tables_one_module") == 0) {
        g_active_counters = 6;
        init_pcs(g_pcs_a, 3); init_pcs(g_pcs_b, 3);
        __sanitizer_cov_8bit_counters_init(g_counters_a, g_counters_a + 6);
        __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 6);
        __sanitizer_cov_pcs_init(g_pcs_b, g_pcs_b + 6);
    } else if (std::strcmp(c, "pcs_only") == 0) {
        g_active_counters = 0;
        init_pcs(g_pcs_a, 4);
        __sanitizer_cov_pcs_init(g_pcs_a, g_pcs_a + 8);
    } else if (std::strcmp(c, "counters_only") == 0) {
        g_active_counters = 4;
        register_range(g_counters_a, 4, g_pcs_a, 0);
    } else if (std::strcmp(c, "unaligned") == 0) {
        register_unaligned();
    } else if (std::strcmp(c, "page_split") == 0) {
        register_page_split();
    } else if (std::strcmp(c, "page_split_excess_safe") == 0) {
        register_page_split_excess_safe();
    } else if (std::strcmp(c, "page_split_excess_underflow") == 0) {
        register_page_split_excess_underflow();
    } else if (std::strcmp(c, "invalid_range") == 0) {
        register_invalid_range();
    } else if (std::strcmp(c, "empty_both") == 0) {
        register_empty_counters_and_pcs();
    } else if (std::strcmp(c, "empty_counters") == 0) {
        register_empty_counters_only();
    } else if (std::strcmp(c, "empty_pcs") == 0) {
        register_empty_pcs_only();
    } else {
        std::printf("UNKNOWN_CASE %s\n", c);
        std::_Exit(91);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    (void)Data; (void)Size;
    if (g_check_guards) {
        if (*g_guard_before != g_guard_before_val || *g_guard_after != g_guard_after_val) {
            std::printf("GUARD_CORRUPTED before=%02x after=%02x case=%s\n",
                        (unsigned)*g_guard_before, (unsigned)*g_guard_after, g_case);
            std::_Exit(42);
        }
    }
    const char *mode = std::getenv("V25_SET_MODE");
    if (!mode) mode = "none";
    if (std::strcmp(mode, "all") == 0) {
        for (size_t i = 0; i < g_active_counters; i++) g_active_ptr[i] = 1;
        if (std::strcmp(g_case, "two_modules_exact") == 0 || std::strcmp(g_case, "two_modules_excess1") == 0 ||
            std::strcmp(g_case, "two_modules_one_table") == 0 || std::strcmp(g_case, "two_tables_one_module") == 0) {
            for (size_t i = 0; i < 6; i++) g_counters_b[i] = 1;
        }
    } else if (std::strcmp(mode, "first") == 0) {
        size_t n = g_tail_start ? g_tail_start : g_active_counters;
        for (size_t i = 0; i < n; i++) g_active_ptr[i] = 1;
    } else if (std::strcmp(mode, "tail") == 0) {
        for (size_t i = g_tail_start; i < g_active_counters; i++) g_active_ptr[i] = 1;
    }
    if (g_check_guards) {
        if (*g_guard_before != g_guard_before_val || *g_guard_after != g_guard_after_val) {
            std::printf("GUARD_CORRUPTED_AFTER_TARGET before=%02x after=%02x case=%s\n",
                        (unsigned)*g_guard_before, (unsigned)*g_guard_after, g_case);
            std::_Exit(42);
        }
    }
    return 0;
}

