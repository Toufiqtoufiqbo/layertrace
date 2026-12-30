# Synthetic harness expected-path table and results (V0.2.4)

Compiled with the V0.2.3 local Windows GNU nightly + custom libFuzzer runtime
(`-s none`, inline-8-bit-counters + PC-table, branch-folding disabled), twice
from scratch into separate target directories (`target-a`, `target-b`).
No production crate is imported by this harness.

## Controlled inputs and observed coverage

Per-input runs use `-runs=0 -rss_limit_mb=2048 -seed=1` on a single-file corpus
directory; each value below was identical across 3 repetitions and across both
rebuilds. `cov` is covered-PC count and `ft` is libFuzzer feature count (both
19 or 20 mean the same *number* of PCs/features, not necessarily the same set).

| Label | Input bytes (hex / ASCII) | Intended path | Observed cov/ft (each single input) | Verified relation |
|-------|---------------------------|---------------|--------------------------------------|-------------------|
| `empty` | 0 bytes | baseline + false arms | 19 / 19 | baseline path, exit 0, reproducible; cov <= all intended branch inputs |
| `zero` | `00` | baseline + false arms (non-empty reference) | 18 / 18 | reference for corpus-union tests |
| `bit0` | `01` | `fn_bit0` true -> `fn_bit0_hit` | 19 / 19 | zero+bit0 union = 20/20 > zero; merge retains bit0 |
| `bit1` | `02` | `fn_bit1` true -> `fn_bit1_hit` | 19 / 19 | zero+bit1 union = 20/20 > zero; merge retains bit1 |
| `bit0_bit1` | `03` | both `fn_bit0` true + `fn_bit1` true | 20 / 20 | union(bit0,bit1)=22/22 > each; distinct functions not merged |
| `nested_false` | `04` | outer true -> `fn_nested_false` | 19 / 19 | zero+nested_false union = 20/20 > zero |
| `nested_true` | `0c` | outer true -> inner true -> `fn_nested_true` | 19 / 19 | zero+nested_true union = 20/20 > zero; nested_false+true union = 21/21 |
| `loop_zero` | `10 00` | `fn_loop` with 0 iterations | 20 / 20 | zero+loop_zero union = 21/21 > zero |
| `loop_two` | `10 02` | `fn_loop` with 2 iterations | 20 / 20 | loop_zero+loop_two union = 21/21 > each |
| `loop_four` | `10 04` | `fn_loop` 4 iterations reaching `i == 3` -> `fn_loop_deep` | 21 / 21 | loop_four 21 > loop_two 20; union(loop_two,loop_four)=22 > each; merge retains all 3 |
| `pattern_miss` | `00 50 33 54 00` (`\0P3T\0`) | gate fails, no critical helper | 18 / 18 | no critical path; miss+pattern_zero union = 20/20 > miss |
| `pattern_zero` | `00 50 34 54 00` (`\0P4T\0`) | gate passes, `match 0x00` -> `fn_critical_zero` | 19 / 19 | miss+zero union=20/20 > each; merge retains zero |
| `pattern_one` | `00 50 34 54 01` (`\0P4T\1`) | gate passes, `match 0x01` -> `fn_critical_one` | 19 / 19 | differs from pattern_zero by one critical byte; union(zero,one)=21/21 > each; merge retains both |

Important measurement finding: comparing raw `cov`/`ft` cardinalities between
two different single inputs is **not** a valid test of path identity. For
example, `bit0` and `empty` both report 19 PCs because each covers 19 different
PCs (one arm vs another), while their union covers 20 and `-merge=1` retains
both. Coverage observations must be compared as feature sets/union behavior.

## Checks (all 29 passed on both rebuilds)

1. `empty` executes baseline + false arms, exits 0, is reproducible (3/3), and
   its cov is <= every intended branch input's cov (19 <= 19).
2. Every new branch path raises corpus-union cov/ft above the baseline union:
   zero+bit0 20 > 18; zero+bit1 20 > 18; zero+nested_false/true 20 > 18;
   zero+loop_zero 21 > 18; miss+pattern_zero 20 > 18.
3. Distinct branch inputs are distinguishable by coverage features:
   - bit0+bit1 union 22 > bit0 19 and > bit1 19; merge retains both.
   - nested_false+nested_true union 21 > zero+false 20 and > zero+true 20;
     merge retains both.
   - loop_zero+loop_two union 21 > each 20; loop_two+loop_four union 22 > each
     (20/21); merge retains all three.
   - pattern_zero+pattern_one union 21 > each 19; merge retains both.
4. Replaying identical input `zero` twice in one corpus union leaves cov/ft at
   18/18 (no unexplained increase); `-merge=1` retains exactly one copy.
5. Rebuilding from scratch in a second target directory (`build-a` vs
   `build-b`) produces different binary SHA-256 (build metadata differs) but
   identical cov/ft/counter/PC/extra-counter values for all 13 inputs and all
   tests; 0 rebuild diffs, 0 reproducibility failures.
6. Section/padding audit (`../section-layout.log`): loaded counters=544,
   PCs=542, excess=2; symbol delta stop-start=552 (8-byte start marker
   excluded from runtime range -> 544), PC delta=8680 = 8-byte marker + 542*16
   entries. The 2-byte tail is GNU ld `.SCOV$CZ` 4-byte end alignment padding;
   max observed cov=21 <= 542 PCs, and padding bytes never produce coverage.
7. Runtime loaded counter range starts at `__start___sancov_cntrs + 8` and stops
   at `__stop___sancov_cntrs`; PC range starts at `__start___sancov_pcs + 8` and
   stops at `__stop___sancov_pcs`; markers are excluded from both ranges.
8. `extra_counters`: startup reports `INFO: 32 Extra Counters` on every run;
   layout shows `start` marker at 0x140131ab0, user array at 0x140131ac0..0x140131ae0
   (32 bytes), `stop` marker at 0x140131ae0; sentinels at 0x140131aa0 and
   0x140131af0 are outside the range and passed in-target assertions every run.
9. Distinct functions not merged: bit0_bit1 (20) > bit0 (19) and > bit1 (19);
   union(bit0,bit1) 22 > either single; merge retains both bit0 and bit1.
10. Nested branches (`0c`, `loop_four`, `pattern_one`) execute without crashes;
    all 78 runs (13 inputs x 3 reps x 2 builds) exit 0, no timeouts.
11. Independent reference limitation: no `llvm-cov`, `llvm-profdata`,
    `llvm-symbolizer` or `grcov` is installed. Reference is the symbolic
    expected-path model above plus union/merge behavioral checks; exact PC
    identity symbolization was not available.
