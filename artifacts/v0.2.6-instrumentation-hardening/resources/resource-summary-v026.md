# V0.2.6 Resource Measurements (Hardened Runtime)

Monitor: per-target external process loop sampling working set/private bytes/CPU every 2 s (corpus stats every 5 s) with 1536 MB working-set ceiling, libFuzzer `-rss_limit_mb=2048`, per-input timeout 25 s, max_total_time 60 s (smoke) / 300 s (extended). Runs sequential on final hardened binaries. Corpus manifest hashing occurred after each run (not during fuzzing).

| Mode | Target | Duration (s) | Executions | Exec/s | Peak WS external (MB) | Peak CPU % system | libFuzzer peak RSS (MB) | Samples | Kill reason | Exit | Corpus files before -> after | New entries | Peak raw log bytes | Crashes/Timeouts/OOM |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|---|
| smoke | pe | 62.07 | 67083 | 1099 | 39.3 | 21.4 | 39 | 29 |  | 0 | 5717 -> 5829 | 112 | 16191 | 0/0/0 |
| smoke | elf | 62.38 | 79451 | 1302 | 34.6 | 21.2 | 34 | 29 |  | 0 | 5804 -> 5904 | 100 | 15006 | 0/0/0 |
| smoke | macho | 62.04 | 164377 | 2694 | 39.1 | 22.5 | 39 | 29 |  | 0 | 4916 -> 5044 | 128 | 18502 | 0/0/0 |
| smoke | zip_consistency | 61.78 | 957462 | 15696 | 33.6 | 23.3 | 33 | 30 |  | 0 | 1519 -> 1589 | 70 | 10468 | 0/0/0 |
| smoke | layer-engine | 70.97 | 8939 | 127 | 34.2 | 8.2 | 34 | 33 |  | 0 | 8938 -> 8938 | 0 | 1225 | 0/0/0 |
| smoke | report_parsing | 139.55 | 15103 | 109 | 37.3 | 14.5 | 37 | 56 |  | 0 | 15102 -> 15102 | 0 | 1602 | 0/0/0 |
| smoke | graph | 113.62 | 12465 | 111 | 51.9 | 11.9 | 52 | 47 |  | 0 | 12464 -> 12464 | 0 | 1229 | 0/0/0 |
| extended | layer-engine | 302.03 | 767987 | 2551 | 42.6 | 23.3 | 42 | 138 |  | 0 | 8938 -> 9850 | 912 | 131799 | 0/0/0 |
| extended | report_parsing | 302.43 | 866991 | 2880 | 45.2 | 20.8 | 45 | 120 |  | 0 | 15102 -> 17169 | 2067 | 280056 | 0/0/0 |
| extended | graph | 302.34 | 386037 | 1282 | 63.3 | 21.5 | 63 | 128 |  | 0 | 12464 -> 13708 | 1244 | 174301 | 0/0/0 |

Totals: runs=10, maximum external working set=63.3 MB (ceiling 1536 MB), maximum libFuzzer peak RSS=63 MB (limit 2048 MB), maximum CPU=23.3% of system; any kill reasons=0; all exits 0=True.
