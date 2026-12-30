#![no_main]
//! V0.2.5 independent-reference synthetic coverage-validation harness.
//!
//! This file lives entirely outside the production workspace. It is compiled
//! with the same local GNU nightly + patched libFuzzer runtime used in V0.2.3
//! to validate that inline-8-bit-counter + PC-table observations distinguish
//! deliberately different execution paths.

use std::hint::black_box;
use libfuzzer_sys::fuzz_target;

// Guard statics placed before and after the user extra-counters section.
// They must never be cleared or touched by ClearExtraCounters().
#[used]
#[link_section = ".data$__libfuzzer_extra_countaa0"]
static mut SENTINEL_BEFORE: [u8; 16] = [0xA5; 16];


// V0.2.6 hardened extra-counters logical-region descriptor (16 bytes).
// Offset is relative to the physical begin marker (start marker + 16).
// The 32-byte user counter region at offset 0 is declared exactly; linker
// alignment padding outside [0,32) is not counted or cleared.
#[repr(C, align(16))]
struct ExtraCounterRegionDesc {
    offset: u64,
    length: u64,
}
#[used]
#[link_section = "libfuzzer_extra_counter_descs"]
static EXTRA_COUNTER_DESC: ExtraCounterRegionDesc = ExtraCounterRegionDesc { offset: 0, length: 32 };
// User-defined extra counters sorting between the start/stop marker sections.
#[used]
#[link_section = ".data$__libfuzzer_extra_counters"]
static mut EXTRA_COUNTERS: [u8; 32] = [0x00; 32];

#[used]
#[link_section = ".data$__libfuzzer_extra_countzzz_sentinel"]
static mut SENTINEL_AFTER: [u8; 16] = [0x5A; 16];

#[inline(never)]
fn fn_baseline() -> u32 {
    black_box(1u32)
}

#[inline(never)]
fn fn_bit0_hit() -> u32 {
    black_box(11u32)
}

#[inline(never)]
fn fn_bit1_hit() -> u32 {
    black_box(22u32)
}

#[inline(never)]
fn fn_bit0(v: u8) -> u32 {
    if v & 0x01 != 0 {
        fn_bit0_hit()
    } else {
        black_box(0u32)
    }
}

#[inline(never)]
fn fn_bit1(v: u8) -> u32 {
    if v & 0x02 != 0 {
        fn_bit1_hit()
    } else {
        black_box(0u32)
    }
}

#[inline(never)]
fn fn_nested_true() -> u32 {
    black_box(31u32)
}

#[inline(never)]
fn fn_nested_false() -> u32 {
    black_box(32u32)
}

#[inline(never)]
fn fn_nested_outer(v: u8) -> u32 {
    let mut out = black_box(0u32);
    if v & 0x04 != 0 {
        if v & 0x08 != 0 {
            out ^= fn_nested_true();
        } else {
            out ^= fn_nested_false();
        }
    }
    out
}

#[inline(never)]
fn fn_loop_deep() -> u32 {
    black_box(41u32)
}

#[inline(never)]
fn fn_loop(count: u8) -> u32 {
    let n = (count % 8) as usize;
    let mut sum = black_box(0u32);
    for i in 0..n {
        sum = sum.wrapping_add(i as u32);
        if i == 3 {
            sum = sum.wrapping_add(fn_loop_deep());
        }
    }
    sum
}

#[inline(never)]
fn fn_critical_zero() -> u32 {
    black_box(51u32)
}

#[inline(never)]
fn fn_critical_one() -> u32 {
    black_box(52u32)
}

#[inline(never)]
fn fn_critical_other() -> u32 {
    black_box(53u32)
}

#[inline(never)]
fn fn_pattern(data: &[u8]) -> u32 {
    if data.len() >= 5 && &data[1..4] == b"P4T" {
        match data[4] {
            0x00 => fn_critical_zero(),
            0x01 => fn_critical_one(),
            _ => fn_critical_other(),
        }
    } else {
        black_box(0u32)
    }
}

fuzz_target!(|data: &[u8]| {
    // If extra-counters boundaries overlap these sentinels, libFuzzer's
    // ClearExtraCounters() will zero them and this assertion will fail.
    let (before, after) = unsafe { (SENTINEL_BEFORE[0], SENTINEL_AFTER[0]) };
    assert_eq!(before, 0xA5, "extra-counters range overlapped SENTINEL_BEFORE");
    assert_eq!(after, 0x5A, "extra-counters range overlapped SENTINEL_AFTER");

    let b0 = data.first().copied().unwrap_or(0);
    let mut acc = fn_baseline();
    acc ^= fn_bit0(black_box(b0));
    acc ^= fn_bit1(black_box(b0));
    acc ^= fn_nested_outer(black_box(b0));
    if b0 & 0x10 != 0 {
        acc ^= fn_loop(black_box(data.get(1).copied().unwrap_or(0)));
    }
    acc ^= fn_pattern(data);
    black_box(acc);

    // Keep EXTRA_COUNTERS observably live without writing into it.
    let extra = unsafe { black_box(EXTRA_COUNTERS[0]) };
    black_box(extra);
});


