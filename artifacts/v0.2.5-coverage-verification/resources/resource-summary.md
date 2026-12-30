# V0.2.5 Resource Measurements (Deep Fuzzing)

External monitor in `deep-fuzz/run-deep-fuzz.ps1`: samples process working set, private bytes, CPU time, corpus file count/bytes and raw log bytes every 2 s (corpus stats every 5 s); max wall watchdog = duration + 180 s; memory ceiling = 1536 MB working set (kill if exceeded). libFuzzer itself was run with `-rss_limit_mb=2048 -timeout=25` and `-max_total_time=<duration>`. No large resource probes were run during fuzzing; corpus manifests and SHA-256 hashing were computed after each target run completed. Runs were strictly sequential.

| Target | Duration (s) | Executions | Exec/s | Peak WS external (MB) | Peak Private (MB) | Peak CPU % (system) | libFuzzer peak RSS (MB) | Samples | Kill reason | Exit | Corpus before -> after (files / bytes) | Peak sampled corpus files | Raw log peak (bytes) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|
| pe | 302.15 | 1212700 | 4028 | 37.3 | 34.3 | 23.9 | 37 | 141 |  | 0 | 4158/2120155 -> 5717/2964995 | 5697 | 215810 |
| elf | 302.33 | 1652464 | 5489 | 36.1 | 32.9 | 22.4 | 36 | 142 |  | 0 | 4136/857542 -> 5804/1269165 | 5804 | 219538 |
| macho | 302.41 | 1957440 | 6503 | 35.4 | 32.3 | 22.1 | 35 | 142 |  | 0 | 3588/527090 -> 4916/948333 | 4907 | 178816 |
| layer-engine | 902.92 | 3437915 | 3811 | 43.1 | 39.6 | 23.9 | 43 | 422 |  | 0 | 4236/784207 -> 8938/2161536 | 8928 | 843296 |
| zip_consistency | 301.9 | 5214655 | 17324 | 32.6 | 29.6 | 24 | 32 | 143 |  | 0 | 1107/1027971 -> 1519/1465214 | 1516 | 58714 |
| report_parsing | 903.25 | 4517413 | 5008 | 42.7 | 39.3 | 20.4 | 42 | 394 |  | 0 | 6003/3287847 -> 15102/6537910 | 15087 | 2003336 |
| graph | 903.27 | 2238721 | 2481 | 66.5 | 62.4 | 22.3 | 66 | 415 |  | 0 | 5541/32209086 -> 12464/51130166 | 12456 | 1542784 |

Totals: duration=3918.23 s, executions=20231308, maximum external peak working set=66.5 MB (ceiling 1536 MB), all kill reasons empty=True, all within memory ceiling=True.
