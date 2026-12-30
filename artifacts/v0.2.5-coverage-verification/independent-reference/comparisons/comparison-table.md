# V0.2.5 Independent Reference Comparison (GCC gcov vs libFuzzer synthetic harness)

Fixed inputs A-G from `../expected-paths/INPUTS.md` (14 concrete byte sequences).
Reference = standalone GCC `--coverage`/gcov driver (`reference_logic.c` mirroring the Rust harness logic).
libFuzzer = Rust synthetic harness (`synth.exe`, V0.2.3 patched local libFuzzer) run 3x per input in isolated corpus dirs.
Match is behavioral path discrimination, not numeric equality of gcov line/branch counts and libFuzzer cov/ft.

| Input | Expected path | Reference result | libFuzzer result | Match |
|---|---|---|---|---|
| empty (A: Baseline (0 bytes)) | baseline + false arms; no gate/loop | fns=6/15; helpers=[]; taken=[L28#1=1,L36#1=1,L55#1=1,L98#1=1,L114#1=1,L115#1=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); empty+zero union=18 (0-byte skipped by libFuzzer loader); single 19 vs zero 18 shows distinct path | YES |
| zero (A: Baseline (non-empty)) | baseline + false arms (non-empty) | fns=6/15; helpers=[]; taken=[L28#1=1,L36#1=1,L55#1=1,L98#1=1,L114#0=1,L115#1=1,L120#1=1] | single cov=18 ft=18 (3/3 reps identical=True, exit 0); zero+bit0=20, zero+bit1=20, zero+nested_false=20, zero+nested_true=20, zero+pattern_zero=20, zero+pattern_one=20 | YES |
| bit0 (B: Branch A) | fn_bit0 true -> fn_bit0_hit | fns=7/15; helpers=[fn_bit0_hit]; taken=[L28#0=1,L36#1=1,L55#1=1,L98#1=1,L114#0=1,L115#1=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); zero+bit0=20; bit0+bit1=22; merge keeps bit0+bit1 | YES |
| bit1 (C: Branch B) | fn_bit1 true -> fn_bit1_hit | fns=7/15; helpers=[fn_bit1_hit]; taken=[L28#1=1,L36#0=1,L55#1=1,L98#1=1,L114#0=1,L115#1=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); zero+bit1=20; bit0+bit1=22; merge keeps bit0+bit1 | YES |
| bit0_bit1 (B+C: Multiple functions) | both fn_bit0_hit and fn_bit1_hit | fns=8/15; helpers=[fn_bit0_hit, fn_bit1_hit]; taken=[L28#0=1,L36#0=1,L55#1=1,L98#1=1,L114#0=1,L115#1=1,L120#1=1] | single cov=20 ft=20 (3/3 reps identical=True, exit 0); zero+both=22; bit0+bit1 union=22; merge keeps both | YES |
| nested_false (D: Nested branch (false)) | outer true -> inner false -> fn_nested_false | fns=7/15; helpers=[fn_nested_false]; taken=[L28#1=1,L36#1=1,L55#0=1,L56#1=1,L98#1=1,L114#0=1,L115#1=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); zero+nested_false=20; false+true=21; merge keeps both | YES |
| nested_true (D: Nested branch (true)) | outer true -> inner true -> fn_nested_true | fns=7/15; helpers=[fn_nested_true]; taken=[L28#1=1,L36#1=1,L55#0=1,L56#0=1,L98#1=1,L114#0=1,L115#1=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); zero+nested_true=20; false+true=21; merge keeps both | YES |
| loop_zero (E/F: Loop zero iterations) | fn_loop entered, body 0 times | fns=7/15; helpers=[fn_loop]; taken=[L28#1=1,L36#1=1,L55#1=1,L73#1=1,L98#1=1,L114#0=1,L115#0=1,L120#0=1] | single cov=20 ft=20 (3/3 reps identical=True, exit 0); loop_zero+loop_two=21; zero+loop_four=21; merge keeps zero/two/four (3 files) | YES |
| loop_two (E/F: Loop two iterations) | fn_loop body 2 times, i==3 false | fns=7/15; helpers=[fn_loop]; taken=[L28#1=1,L36#1=1,L55#1=1,L73#0=2,L73#1=1,L75#1=2,L98#1=1,L114#0=1,L115#0=1,L120#0=1] | single cov=20 ft=20 (3/3 reps identical=True, exit 0); loop_zero+loop_two=21; loop_two+loop_four=22; merge keeps zero/two/four | YES |
| loop_four (G: Boundary loop four iterations) | fn_loop body 4 times, i==3 true -> fn_loop_deep | fns=8/15; helpers=[fn_loop_deep, fn_loop]; taken=[L28#1=1,L36#1=1,L55#1=1,L73#0=4,L73#1=1,L75#0=1,L75#1=3,L98#1=1,L114#0=1,L115#0=1,L120#0=1] | single cov=21 ft=21 (3/3 reps identical=True, exit 0); loop_two+loop_four=22; zero+loop_four=21; merge keeps zero/two/four; single cov 21 > loop_two 20 | YES |
| pattern_miss (F: Invalid structure / gate fails) | gate fails (data[2] != 4), no critical helper | fns=6/15; helpers=[]; taken=[L28#1=1,L36#1=1,L55#1=1,L98#0=1,L98#2=1,L98#5=1,L114#0=1,L115#0=1,L120#1=1] | single cov=18 ft=18 (3/3 reps identical=True, exit 0); miss+pattern_zero=20; zero+miss=19; merge keeps miss+pattern_zero | YES |
| pattern_zero (Pattern-gated + critical byte 0) | gate passes, match 0x00 -> fn_critical_zero | fns=7/15; helpers=[fn_critical_zero]; taken=[L28#1=1,L36#1=1,L55#1=1,L98#0=1,L98#2=1,L98#4=1,L99#0=1,L100#0=1,L114#0=1,L115#0=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); pattern_zero+pattern_one=21; pattern_zero+one+other=22; merge keeps zero/one/other | YES |
| pattern_one (E: Critical byte changed) | gate passes, match 0x01 -> fn_critical_one | fns=7/15; helpers=[fn_critical_one]; taken=[L28#1=1,L36#1=1,L55#1=1,L98#0=1,L98#2=1,L98#4=1,L99#0=1,L100#1=1,L114#0=1,L115#0=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); pattern_zero+pattern_one=21; pattern_zero+one+other=22; merge keeps zero/one/other | YES |
| pattern_other (Critical byte other) | gate passes, default -> fn_critical_other | fns=7/15; helpers=[fn_critical_other]; taken=[L28#1=1,L36#1=1,L55#1=1,L98#0=1,L98#2=1,L98#4=1,L99#0=1,L100#2=1,L114#0=1,L115#0=1,L120#1=1] | single cov=19 ft=19 (3/3 reps identical=True, exit 0); pattern_zero+one+other=22; merge keeps zero/one/other | YES |

## Category A-G roll-up

| Category | Inputs | Reference distinction | libFuzzer distinction | Match |
|---|---|---|---|---|
| A: Baseline | empty, zero | empty L114#1 vs zero L114#0 (distinct branch edge; same 6 functions) | single cov 19 vs 18 (distinct); 0-byte input skipped by libFuzzer corpus loader, so union corpus contains zero only | YES |
| B: Branch A | bit0 | fn_bit0_hit executed, L28#0 | cov 19, union zero+bit0=20, merge retains | YES |
| C: Branch B | bit1 | fn_bit1_hit executed, L36#0 | cov 19, union zero+bit1=20, merge retains | YES |
| D: Nested branch | nested_false, nested_true | distinct helper fns + L56#1 vs L56#0 | 19/19 each, union=21, merge retains both | YES |
| E: Critical byte | pattern_one, pattern_other | fn_critical_one vs fn_critical_other, L100#1 vs #2 | 19/19 each, union zero/one/other=22, merge retains all | YES |
| F: Loop / invalid structure | loop_zero, loop_two, pattern_miss, pattern_zero | loop L73 counts 1 vs 2 vs 4; pattern gate L98#1 vs #0 and L100#0 | loop union 23, pattern gate+critical union 20-22, merge retains | YES |
| G: Boundary loop four | loop_four | fn_loop_deep executed, L75#0 | cov 21 (vs loop_two 20), union 23, merge retains | YES |

Notes:
- `empty` is a 0-byte file. libFuzzer skips 0-byte files when loading a corpus, so `empty` and `zero` cannot be represented together in one corpus directory; each was run alone and also compared through single-run coverage (19 vs 18) and gcov branch edge (L114#1 vs L114#0).
- GCC gcov numeric counts (functions/lines/branches) are not numerically comparable to libFuzzer inline-counter `cov`/`ft`; the comparison is behavioral path discrimination, union coverage retention, and merge retention.
- All 42 harness single runs exited 0 with no timeout; all 20 harness checks passed (see `../harness/harness-checks.json`).
