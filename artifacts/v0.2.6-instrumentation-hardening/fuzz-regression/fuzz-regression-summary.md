=== V0.2.6 Fuzz Regression Campaign Summary (Hardened Runtime) ===
captured=2026-12-18T14:01:35.8440193-08:00

## smoke
| Target | Exit | Duration (s) | Executions | Exec/s | Init cov/ft | Final cov/ft | Counters/PCs/Extra | New entries | Corpus files before -> after | Peak WS MB | Crashes/Timeouts/OOM | Status |
|---|---:|---:|---:|---:|---|---|---|---:|---|---:|---|---|
| pe | 0 | 62.07 | 67083 | 1099 | 773 / 3672 | 773 / 3677 | 3109 / 3109 / 0 | 112 | 5717 -> 5829 | 39.3 | 0 / 0 / 0 | EXECUTED AND PASSED |
| elf | 0 | 62.38 | 79451 | 1302 | 660 / 3262 | 660 / 3269 | 3121 / 3121 / 0 | 100 | 5804 -> 5904 | 34.6 | 0 / 0 / 0 | EXECUTED AND PASSED |
| macho | 0 | 62.04 | 164377 | 2694 | 487 / 2170 | 487 / 2170 | 3121 / 3121 / 0 | 128 | 4916 -> 5044 | 39.1 | 0 / 0 / 0 | EXECUTED AND PASSED |
| zip_consistency | 0 | 61.78 | 957462 | 15696 | 435 / 2073 | 435 / 2073 | 7793 / 7793 / 0 | 70 | 1519 -> 1589 | 33.6 | 0 / 0 / 0 | EXECUTED AND PASSED |
| layer-engine | 0 | 70.97 | 8939 | 127 | 2278 / 12391 | 2278 / 12391 | 30252 / 30252 / 0 | 0 | 8938 -> 8938 | 34.2 | 0 / 0 / 0 | EXECUTED AND PASSED |
| report_parsing | 0 | 139.55 | 15103 | 109 | 4280 / 9383 | 4280 / 9383 | 99359 / 99359 / 0 | 0 | 15102 -> 15102 | 37.3 | 0 / 0 / 0 | EXECUTED AND PASSED |
| graph | 0 | 113.62 | 12465 | 111 | 7233 / 22518 | 7233 / 22518 | 27265 / 27265 / 0 | 0 | 12464 -> 12464 | 51.9 | 0 / 0 / 0 | EXECUTED AND PASSED |

## extended
| Target | Exit | Duration (s) | Executions | Exec/s | Init cov/ft | Final cov/ft | Counters/PCs/Extra | New entries | Corpus files before -> after | Peak WS MB | Crashes/Timeouts/OOM | Status |
|---|---:|---:|---:|---:|---|---|---|---:|---|---:|---|---|
| layer-engine | 0 | 302.03 | 767987 | 2551 | 2280 / 12392 | 2332 / 12544 | 30252 / 30252 / 0 | 912 | 8938 -> 9850 | 42.6 | 0 / 0 / 0 | EXECUTED AND PASSED |
| report_parsing | 0 | 302.43 | 866991 | 2880 | 4280 / 9385 | 4327 / 9581 | 99359 / 99359 / 0 | 2067 | 15102 -> 17169 | 45.2 | 0 / 0 / 0 | EXECUTED AND PASSED |
| graph | 0 | 302.34 | 386037 | 1282 | 7233 / 22521 | 7254 / 22716 | 27265 / 27265 / 0 | 1244 | 12464 -> 13708 | 63.3 | 0 / 0 / 0 | EXECUTED AND PASSED |
