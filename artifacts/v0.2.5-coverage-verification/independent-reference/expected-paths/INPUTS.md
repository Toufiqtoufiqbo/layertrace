# V0.2.5 Independent Reference Inputs (fixed set)

All inputs are fixed byte sequences shared by the GCC gcov reference driver
and the Rust libFuzzer synthetic harness. The table records the intended
semantic path, not a numeric counter equality requirement.

| Label | Hex bytes | Category | Intended path |
|---|---|---|---|
| `empty` | (0 bytes) | A: Baseline | baseline + false arms; no gate/loop |
| `zero` | `00` | A: Baseline (non-empty) | baseline + false arms |
| `bit0` | `01` | B: Branch A | `fn_bit0` true -> `fn_bit0_hit` |
| `bit1` | `02` | C: Branch B | `fn_bit1` true -> `fn_bit1_hit` |
| `bit0_bit1` | `03` | Multiple functions | both `fn_bit0_hit` and `fn_bit1_hit` |
| `nested_false` | `04` | D: Nested branch | outer true -> inner false -> `fn_nested_false` |
| `nested_true` | `0c` | D: Nested branch | outer true -> inner true -> `fn_nested_true` |
| `loop_zero` | `10 00` | E/F: Loop branch (zero iterations) | `fn_loop` entered, body 0 times |
| `loop_two` | `10 02` | E/F: Loop branch (2 iterations) | `fn_loop` body 2 times, `i==3` false |
| `loop_four` | `10 04` | G: Boundary case | `fn_loop` body 4 times, `i==3` true -> `fn_loop_deep` |
| `pattern_miss` | `00 50 33 54 00` (`\0P3T\0`) | F: Invalid structure | gate fails (`data[2] != '4'`), no critical helper |
| `pattern_zero` | `00 50 34 54 00` (`\0P4T\0`) | Pattern-gated + critical byte 0 | gate passes, `match 0x00` -> `fn_critical_zero` |
| `pattern_one` | `00 50 34 54 01` (`\0P4T\1`) | E: Critical byte changed | gate passes, `match 0x01` -> `fn_critical_one` |
| `pattern_other` | `00 50 34 54 7f` (`\0P4T\x7f`) | Critical byte other | gate passes, default -> `fn_critical_other` |
