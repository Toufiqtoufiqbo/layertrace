# V0.2.5 Deep Fuzzing Results

Conditions: sequential native Windows GNU/libFuzzer runs (`-s none`; ASan unavailable), four 5-minute targets (`pe`, `elf`, `macho`, `zip_consistency`) and three 15-minute targets (`layer-engine`, `report_parsing`, `graph`), each starting from a fresh copy of its V0.2.4 extended corpus in `deep-fuzz/<target>/corpus/` with `-rss_limit_mb=2048 -timeout=25`, external monitor working-set ceiling 1536 MB and watchdog duration+180 s. No target was modified; no target was run concurrently with another.

| Target | Duration (s) | Executions | Exec/s | cov / ft | New entries | Corpus files before -> after | Corpus bytes before -> after | Crashes | Timeouts | OOM | Exit | Status |
|---|---:|---:|---:|---|---:|---|---|---:|---:|---:|---:|---|
| pe | 302.15 | 1212700 | 4028 | 773 / 3672 | 1559 | 4158 -> 5717 | 2120155 -> 2964995 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| elf | 302.33 | 1652464 | 5489 | 660 / 3262 | 1668 | 4136 -> 5804 | 857542 -> 1269165 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| macho | 302.41 | 1957440 | 6503 | 487 / 2170 | 1328 | 3588 -> 4916 | 527090 -> 948333 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| zip_consistency | 301.9 | 5214655 | 17324 | 435 / 2073 | 412 | 1107 -> 1519 | 1027971 -> 1465214 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| layer-engine | 902.92 | 3437915 | 3811 | 2284 / 12428 | 4702 | 4236 -> 8938 | 784207 -> 2161536 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| report_parsing | 903.25 | 4517413 | 5008 | 4280 / 9384 | 9099 | 6003 -> 15102 | 3287847 -> 6537910 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| graph | 903.27 | 2238721 | 2481 | 7233 / 22531 | 6923 | 5541 -> 12464 | 32209086 -> 51130166 | 0 | 0 | 0 | 0 | EXECUTED AND PASSED |
| **Total** | **3918.23** | **20231308** | - | - | **+25691** | - -> 54460 | - -> 66477319 | **0** | **0** | **0** | all 0 | all EXECUTED AND PASSED |

| Target | Binary SHA-256 | Binary bytes | Loaded inline counters / PCs | Seed | libFuzzer peak RSS (MB) | External peak WS (MB) | Peak CPU % (system) | Samples | Raw stdout bytes | Raw stderr bytes | Peak log bytes | Done line |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| pe | 349d27e354451ab3b52173e7aec95bbeaa91a0e2d25e5046c0777bc3b0aeb0b9 | 18577625 | 3112 / 3109 | 303684608 | 37 | 37.3 | 23.9 | 141 | 0 | 216737 | 215810 | 1212700 runs / 301 s |
| elf | a0f66873b890f2ec6fc7954f674fe49cf6213cb116d925fdfca688138e37518c | 18581634 | 3124 / 3121 | 714297684 | 36 | 36.1 | 22.4 | 142 | 0 | 219969 | 219538 | 1652464 runs / 301 s |
| macho | 247a3d4a98106461f157f57d5ea6bc36799953accd8bb3168f08456df77462cb | 18581762 | 3124 / 3121 | 1508696716 | 35 | 35.4 | 22.1 | 142 | 0 | 178816 | 178816 | 1957440 runs / 301 s |
| zip_consistency | 5c91a1279e5ee6af97b128bd70e688de3390c21cb1242a70f6918c83703ab5f7 | 20116249 | 7796 / 7793 | 2041552380 | 32 | 32.6 | 24 | 143 | 0 | 59728 | 58714 | 5214655 runs / 301 s |
| layer-engine | bdba76970caf6b424d2a2b4bbd3747afef25473789a517b028d91e1fc9ef1444 | 25408419 | 30252 / 30252 | 3049690336 | 43 | 43.1 | 23.9 | 422 | 0 | 844033 | 843296 | 3437915 runs / 902 s |
| report_parsing | 44502f1cf357944f58fa8ebd60fcdb48073293aef24a38e38a30b7cd888b8c6f | 42779135 | 99360 / 99359 | 19830992 | 42 | 42.7 | 20.4 | 394 | 0 | 2004635 | 2003336 | 4517413 runs / 902 s |
| graph | 79a452a17360bfe75e8177a88a2e1da6d64853020ac07b8359641b40dc481121 | 25156908 | 27268 / 27265 | 3099006556 | 66 | 66.5 | 22.3 | 415 | 0 | 1542928 | 1542784 | 2238721 runs / 902 s |

Evidence per target under `deep-fuzz/<target>/`: `run.log` (full libFuzzer output with header/trailer), `raw-stdout.log`, `raw-stderr.log`, `summary.json`, `resource-samples.csv`, `corpus-manifest.sha256`, and the grown working corpus directory. Any artifacts would be under `../crashes/`; see Crash Analysis.
