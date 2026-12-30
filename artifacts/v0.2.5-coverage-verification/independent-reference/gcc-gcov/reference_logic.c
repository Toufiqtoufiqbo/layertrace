/* V0.2.5 independent behavioral reference logic for the synthetic coverage
 * harness. This file is NOT production code and is built with GCC --coverage
 * (gcov) outside the production workspace. It mirrors the branch structure of
 * the Rust libFuzzer synthetic harness so that GCC gcov and the custom
 * GNU/libFuzzer runtime can be compared behaviorally on the same fixed inputs.
 */
#include <stddef.h>
#include <stdint.h>

volatile uint32_t ref_sink;

__attribute__((noinline)) static uint32_t fn_baseline(void) {
    ref_sink = 1u;
    return 1u;
}

__attribute__((noinline)) static uint32_t fn_bit0_hit(void) {
    ref_sink = 11u;
    return 11u;
}

__attribute__((noinline)) static uint32_t fn_bit1_hit(void) {
    ref_sink = 22u;
    return 22u;
}

__attribute__((noinline)) static uint32_t fn_bit0(uint8_t v) {
    if ((v & 0x01u) != 0u) {
        return fn_bit0_hit();
    }
    ref_sink = 0u;
    return 0u;
}

__attribute__((noinline)) static uint32_t fn_bit1(uint8_t v) {
    if ((v & 0x02u) != 0u) {
        return fn_bit1_hit();
    }
    ref_sink = 0u;
    return 0u;
}

__attribute__((noinline)) static uint32_t fn_nested_true(void) {
    ref_sink = 31u;
    return 31u;
}

__attribute__((noinline)) static uint32_t fn_nested_false(void) {
    ref_sink = 32u;
    return 32u;
}

__attribute__((noinline)) static uint32_t fn_nested_outer(uint8_t v) {
    uint32_t out = 0u;
    if ((v & 0x04u) != 0u) {
        if ((v & 0x08u) != 0u) {
            out ^= fn_nested_true();
        } else {
            out ^= fn_nested_false();
        }
    }
    return out;
}

__attribute__((noinline)) static uint32_t fn_loop_deep(void) {
    ref_sink = 41u;
    return 41u;
}

__attribute__((noinline)) static uint32_t fn_loop(uint8_t count) {
    size_t n = (size_t)(count % 8u);
    uint32_t sum = 0u;
    for (size_t i = 0; i < n; i++) {
        sum = sum + (uint32_t)i;
        if (i == 3u) {
            sum = sum + fn_loop_deep();
        }
    }
    return sum;
}

__attribute__((noinline)) static uint32_t fn_critical_zero(void) {
    ref_sink = 51u;
    return 51u;
}

__attribute__((noinline)) static uint32_t fn_critical_one(void) {
    ref_sink = 52u;
    return 52u;
}

__attribute__((noinline)) static uint32_t fn_critical_other(void) {
    ref_sink = 53u;
    return 53u;
}

__attribute__((noinline)) static uint32_t fn_pattern(const uint8_t *data, size_t len) {
    if (len >= 5u && data[1] == (uint8_t)'P' && data[2] == (uint8_t)'4' &&
        data[3] == (uint8_t)'T') {
        switch (data[4]) {
            case 0x00u:
                return fn_critical_zero();
            case 0x01u:
                return fn_critical_one();
            default:
                return fn_critical_other();
        }
    }
    ref_sink = 0u;
    return 0u;
}

uint32_t reference_run(const uint8_t *data, size_t len) {
    uint8_t b0 = len > 0u ? data[0] : 0u;
    uint8_t second = len > 1u ? data[1] : 0u;
    uint32_t acc = fn_baseline();
    acc ^= fn_bit0(b0);
    acc ^= fn_bit1(b0);
    acc ^= fn_nested_outer(b0);
    if ((b0 & 0x10u) != 0u) {
        acc ^= fn_loop(second);
    }
    acc ^= fn_pattern(data, len);
    ref_sink = acc;
    return acc;
}
