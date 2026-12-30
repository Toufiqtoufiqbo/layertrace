# V0.2.5 Coverage Reproducibility

Design: per target, 3 independent 60-second runs (`-max_total_time=60`, `-print_final_stats=1`, `-rss_limit_mb=2048`, `-timeout=25`, `-seed=1`, `-shuffle=0`), each starting from its own byte-for-byte copy of the same initial V0.2.4 extended corpus into a separate `run-N/corpus` directory and separate artifact prefix. Runs were executed strictly sequentially by `run-reproducibility.ps1`; logs, raw stdout/stderr, resource CSV, and per-run `summary.json` are under `reproducibility/<target>/run-N/`. Two additional `-runs=0 -seed=1 -shuffle=0` replay probes per target loaded an unchanged copy of the initial corpus to test whether initial corpus loading/coverage is deterministic independent of fuzzing.

## Per-run measurements

| Target | Run | Cov (final) | Ft (final) | Init Cov / Ft | Executions | Exec/s | Corpus Files | Corpus Bytes | New Units | Duration (s) | Exit Code |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| pe | 1 | 765 | 3638 | 765 / 3624 | 162731 | 2667 | 4485 | 2329429 | 330 | 61.86 | 0 |
| pe | 2 | 768 | 3639 | 765 / 3624 | 150220 | 2462 | 4500 | 2331612 | 344 | 61.89 | 0 |
| pe | 3 | 765 | 3629 | 765 / 3624 | 150310 | 2464 | 4509 | 2340263 | 351 | 61.86 | 0 |
| elf | 1 | 645 | 3201 | 645 / 3196 | 213146 | 3494 | 4490 | 956839 | 356 | 62.09 | 0 |
| elf | 2 | 648 | 3211 | 645 / 3196 | 246606 | 4042 | 4545 | 961615 | 417 | 62.06 | 0 |
| elf | 3 | 645 | 3207 | 645 / 3196 | 244141 | 4002 | 4519 | 972118 | 387 | 61.54 | 0 |
| macho | 1 | 481 | 2143 | 476 / 2129 | 395532 | 6484 | 3920 | 614632 | 333 | 62.25 | 0 |
| macho | 2 | 479 | 2142 | 476 / 2129 | 269698 | 4421 | 3852 | 637156 | 274 | 61.75 | 0 |
| macho | 3 | 479 | 2146 | 476 / 2129 | 454934 | 7457 | 3976 | 649968 | 391 | 61.76 | 0 |
| layer-engine | 1 | 2210 | 11661 | 2191 / 11594 | 169830 | 2784 | 4629 | 918064 | 405 | 62.06 | 0 |
| layer-engine | 2 | 2197 | 11688 | 2188 / 11587 | 191986 | 3147 | 4658 | 938380 | 445 | 61.69 | 0 |
| layer-engine | 3 | 2198 | 11695 | 2190 / 11591 | 198363 | 3251 | 4735 | 959339 | 520 | 61.92 | 0 |
| zip_consistency | 1 | 434 | 2052 | 434 / 2051 | 1333526 | 21861 | 1230 | 1130898 | 126 | 62.33 | 0 |
| zip_consistency | 2 | 434 | 2061 | 434 / 2051 | 1496182 | 24527 | 1239 | 1164194 | 136 | 61.69 | 0 |
| zip_consistency | 3 | 435 | 2060 | 434 / 2051 | 1283313 | 21037 | 1247 | 1202559 | 144 | 61.74 | 0 |
| report_parsing | 1 | 3569 | 7076 | 3530 / 6941 | 112556 | 1845 | 6612 | 3545435 | 636 | 62.08 | 0 |
| report_parsing | 2 | 3586 | 7088 | 3530 / 6943 | 155998 | 2557 | 6767 | 3599839 | 813 | 62 | 0 |
| report_parsing | 3 | 3583 | 7124 | 3530 / 6943 | 148410 | 2432 | 6717 | 3595166 | 760 | 62.29 | 0 |
| graph | 1 | 6575 | 19609 | 6520 / 19402 | 44608 | 731 | 5920 | 33387148 | 393 | 62.1 | 0 |
| graph | 2 | 6571 | 19710 | 6520 / 19402 | 59917 | 982 | 6023 | 33658180 | 501 | 61.8 | 0 |
| graph | 3 | 6577 | 19777 | 6520 / 19400 | 67973 | 1114 | 6089 | 33823093 | 578 | 62.1 | 0 |

## Variability and initial-corpus replay probes

| Target | Binary SHA-256 (same all 3 runs) | Cov range | Ft range | Init Cov range | Init Ft range | Executions range | Exec/s range | Corpus files range | Corpus bytes range | Replay Cov (2 probes) | Replay Ft (2 probes) | Replay Cov same | Replay Ft same |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pe | 349d27e354451ab3... | 765..768 | 3629..3639 | 765..765 | 3624..3624 | 150220..162731 | 2462..2667 | 4485..4509 | 2329429..2340263 | 765 | 3624 | True | True |
| elf | a0f66873b890f2ec... | 645..648 | 3201..3211 | 645..645 | 3196..3196 | 213146..246606 | 3494..4042 | 4490..4545 | 956839..972118 | 645 | 3196 | True | True |
| macho | 247a3d4a98106461... | 479..481 | 2142..2146 | 476..476 | 2129..2129 | 269698..454934 | 4421..7457 | 3852..3976 | 614632..649968 | 476 | 2129 | True | True |
| layer-engine | bdba76970caf6b42... | 2197..2210 | 11661..11695 | 2188..2191 | 11587..11594 | 169830..198363 | 2784..3251 | 4629..4735 | 918064..959339 | 2190 | 11589/11593 | True | False |
| zip_consistency | 5c91a1279e5ee6af... | 434..435 | 2052..2061 | 434..434 | 2051..2051 | 1283313..1496182 | 21037..24527 | 1230..1247 | 1130898..1202559 | 434 | 2051 | True | True |
| report_parsing | 44502f1cf357944f... | 3569..3586 | 7076..7124 | 3530..3530 | 6941..6943 | 112556..155998 | 1845..2557 | 6612..6767 | 3545435..3599839 | 3530 | 6940 | True | True |
| graph | 79a452a17360bfe7... | 6571..6577 | 19609..19777 | 6520..6520 | 19400..19402 | 44608..67973 | 731..1114 | 5920..6089 | 33387148..33823093 | 6520 | 19400/19403 | True | False |

## Observations and jitter classification

- **Binary/toolchain differences:** none within each target; all three runs per target used the same binary with identical recorded SHA-256. Different targets naturally have different binaries/builds; no cross-target comparison is made.
- **Instrumentation differences:** none within a target; the same patched libFuzzer archive and counters/PC tables are loaded. Counter/PC counts are fixed per binary and are not affected by corpus copies.
- **Corpus order:** initial copies were verified by file count and byte count before each run, and baseline manifests were verified in the pre-state check. `-shuffle=0` was passed. The `-runs=0` replay probes above test whether loading the same initial corpus twice yields identical initial coverage/features (see replay columns).
- **Initial-corpus replay probes (same corpus, `-runs=0`, `-seed=1`, `-shuffle=0`, two probes):** PC coverage (`cov`) was identical across both probes for all seven targets: pe 765, elf 645, macho 476, layer-engine 2190, zip_consistency 434, report_parsing 3530, graph 6520. Feature counts (`ft`) were identical for pe (3624), elf (3196), macho (2129), zip_consistency (2051), and report_parsing (6940), but differed for **layer-engine** (11589 vs 11593; INITED active corpus also differed: 1911 files/426Kb vs 1915 files/431Kb out of 4236 initial files) and **graph** (19400 vs 19403). Because `cov` (inline-counter PC coverage) stayed fixed while `ft`/retained-seed counts varied, the residual feature-count nondeterminism is target-side value-profile/randomized-hash behavior, not inline-counter PC instrumentation. In the 60 s runs, `init_cov` also varied slightly for layer-engine (2188..2191) while `init_ft` varied for layer-engine, report_parsing and graph (table above), consistent with target-side hash-map iteration/compare-value nondeterminism escaping into feature/retained-seed selection.
- **Mutation randomness vs. time-limited stopping:** `-seed=1` fixes libFuzzer PRNG initial state, so for a fixed corpus state and fixed execution count the mutation sequence should be reproducible. However each 60 s run stops after a different number of executions because wall-clock throughput and initial loading vary; a run that executes more units explores a longer mutation prefix and has more opportunities to add corpus entries, and corpus growth changes subsequent mutation choices. In the 60 s runs, `init_cov` was stable for pe, elf, macho, zip_consistency, report_parsing and graph, while `init_ft` was stable only for pe, elf, macho and zip_consistency; layer-engine init_cov/init_ft and report_parsing/graph init_ft showed small target-side variation. Final Cov/Ft/corpus differences are therefore a mix of time-budgeted stopping/corpus growth and, for target-side feature counts (and slightly layer-engine PC coverage), randomized-hash behavior; none is explained by instrumentation/binary/toolchain differences within a target.
- **Corpus growth:** every run wrote new units into its own `run-N/corpus`; corpus size, bytes and new-unit counts differ per run (see table). The initial corpus was never shared or reused as an output directory.
- **Scheduling:** `Exec/s` and `Executions` ranges show host scheduling/timing variation (e.g., background load, CPU frequency, disk cache state, first-run cold cache). No concurrent target runs were started by this phase.
- **Conclusion on jitter:** coverage jitter is not assumed to be a bug and is not attributed to instrumentation: (a) binary/toolchain/instrumentation constants were identical per target; (b) PC coverage from initial corpus replay was identical for all targets, while feature counts varied for layer-engine/graph due to target-side randomized hash behavior; (c) time-limited 60 s runs executed different numbers of units and grew private corpora differently. These are expected sources of variation in time-budgeted fuzzing; they do not prove determinism across different seeds/hosts or absolute stability of feature counts.

These measurements distinguish expected fuzzing/timing variation from instrumentation non-determinism; they do not prove that every mutation schedule is deterministic across different seeds or hosts.
