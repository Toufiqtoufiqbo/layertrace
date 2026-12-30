# V0.2.5 Baseline Reconciliation (V0.2.4)

Captured: 2026-12-18 (see `artifacts/v0.2.5-coverage-verification/baseline/reconciliation.json`).
Source report: `docs/V0.2.4_FUZZING_INTEGRITY_AND_EXTENDED_CAMPAIGN.md`
SHA-256: `e4f2f66fc2bca3593e27293ae77a6ae760535c86a4352627331f1fa4286b2901`

Method: the extended-campaign table and resource table were parsed from the
V0.2.4 report and compared field-by-field with each target's `summary.json`,
`raw-stderr.log` (`DONE` line, `Done ... runs`, `stat::*` lines),
`resource-samples.csv`, `resource-summary.json`, the on-disk extended corpus,
and `corpus-manifest.sha256`. Totals were re-summed independently.

**Result: `VERIFIED` — 0 mismatches across 7 targets and all checked fields.**

| Target | Report Executions | JSON Executions | Log DONE Executions | Report Cov / ft | JSON Cov / ft | Log DONE Cov / ft | Report Exec/s | JSON avg Exec/s | Log DONE Exec/s | Report Duration | JSON Duration | Report Corpus (before -> after, new) | Disk Corpus files / bytes | Manifest lines |
|---|---:|---:|---:|---|---|---|---:|---:|---:|---:|---:|---|---|---:|
| pe | 1,216,652 | 1,216,652 | 1,216,652 | 765 / 3,624 | 765 / 3,624 | 765 / 3,624 | 4,042 | 4,042 | 4,042 | 302.66 s | 302.66 s | 2,026 -> 4,158 (+2,132) | 4,158 / 2,120,155 | 4,158 |
| elf | 1,348,308 | 1,348,308 | 1,348,308 | 645 / 3,196 | 645 / 3,196 | 645 / 3,196 | 4,479 | 4,479 | 4,479 | 302.76 s | 302.76 s | 1,712 -> 4,136 (+2,424) | 4,136 / 857,542 | 4,136 |
| macho | 4,437,081 | 4,437,081 | 4,437,081 | 476 / 2,129 | 476 / 2,129 | 476 / 2,129 | 14,741 | 14,741 | 14,741 | 302.58 s | 302.58 s | 1,563 -> 3,588 (+2,025) | 3,588 / 527,090 | 3,588 |
| layer-engine | 1,269,956 | 1,269,956 | 1,269,956 | 2,192 / 11,608 | 2,192 / 11,608 | 2,192 / 11,608 | 4,205 | 4,205 | 4,219 | 303.35 s | 303.35 s | 1,775 -> 4,236 (+2,461) | 4,236 / 784,207 | 4,236 |
| zip_consistency | 5,394,612 | 5,394,612 | 5,394,612 | 434 / 2,051 | 434 / 2,051 | 434 / 2,051 | 17,922 | 17,922 | 17,922 | 302.50 s | 302.50 s | 534 -> 1,107 (+573) | 1,107 / 1,027,971 | 1,107 |
| report_parsing | 876,128 | 876,128 | 876,128 | 3,530 / 6,944 | 3,530 / 6,944 | 3,530 / 6,944 | 2,901 | 2,901 | 2,910 | 303.44 s | 303.44 s | 1,911 -> 6,003 (+4,092) | 6,003 / 3,287,847 | 6,003 |
| graph | 443,377 | 443,377 | 443,377 | 6,520 / 19,411 | 6,520 / 19,411 | 6,520 / 19,411 | 1,468 | 1,468 | 1,473 | 303.18 s | 303.18 s | 1,969 -> 5,541 (+3,572) | 5,541 / 32,209,086 | 5,541 |
| **Total** | **14,986,114** | **14,986,114** | - | - | - | - | - | - | - | **2,120.47 s** | **2,120.47 s** | **+17,279** | - | - |

| Target | Report Peak WS | JSON Peak WS | CSV sample max WS | Report libFuzzer RSS | JSON RSS | Log RSS | Report peak single-core | Resource JSON peak single-core | Report mean CPU | Resource JSON mean CPU | Crashes / Timeouts / OOM / Exit (all sources) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| pe | 34.6 MB | 34.6 MB | 34.2 MB | 34 MB | 34 | 34 | 91.2% | 91.2% | 17.46% | 17.46% | 0 / 0 / 0 / 0 |
| elf | 47.7 MB | 47.7 MB | 47.7 MB | 47 MB | 47 | 47 | 86.4% | 86.4% | 16.82% | 16.82% | 0 / 0 / 0 / 0 |
| macho | 47.7 MB | 47.7 MB | 47.7 MB | 47 MB | 47 | 47 | 99.2% | 99.2% | 18.86% | 18.86% | 0 / 0 / 0 / 0 |
| layer-engine | 53.4 MB | 53.4 MB | 53.4 MB | 53 MB | 53 | 53 | 78.8% | 78.8% | 14.73% | 14.73% | 0 / 0 / 0 / 0 |
| zip_consistency | 47.3 MB | 47.3 MB | 47.2 MB | 47 MB | 47 | 47 | 99.2% | 99.2% | 21.50% | 21.50% | 0 / 0 / 0 / 0 |
| report_parsing | 51.1 MB | 51.1 MB | 51.1 MB | 51 MB | 51 | 51 | 54.4% | 54.4% | 9.91% | 9.91% | 0 / 0 / 0 / 0 |
| graph | 73.9 MB | 73.9 MB | 73.9 MB | 73 MB | 73 | 73 | 70.4% | 70.4% | 11.81% | 11.81% | 0 / 0 / 0 / 0 |

Additional checks passed:

- Report total executions `14,986,114`, total duration `2,120.47 s`, and total new
  corpus entries `17,279` match independently summed per-target values.
- Each extended corpus on disk has the exact file count/byte total reported and
  in `summary.json`, and `corpus-manifest.sha256` has the same number of entries.
- Inline 8-bit counter and PC-table counts in `summary.json` match the `Loaded`
  lines in each target's raw stderr.
- `resource-summary.json` fields match both the report resource table and each
  target's `summary.json` where fields overlap.
- `crashes=0`, `timeout_count=0`, `oom_count=0`, `exit_code=0`, and
  `status="EXECUTED AND PASSED"` agree across report, summary JSON, and run log.

Reconciled, non-mismatch notes:

- `exec/s` in the report table is `stat::average_exec_per_sec` from the final
  stats (also stored in `summary.json`), which averages over the whole run. The
  libFuzzer `DONE` progress line prints a slightly higher instantaneous
  `exec/s` for layer-engine (4,219 vs 4,205), report_parsing (2,910 vs 2,901),
  and graph (1,473 vs 1,468). The report consistently uses the final-stat
  average, so this is a definition difference, not a data mismatch.
- `peak_working_set_mb` is the external monitor's peak (above the largest CSV
  sample for pe and zip_consistency); `sample_max_working_set_mb` is the
  maximum sampled CSV value. Both agree with `resource-summary.json`.
- `peak_corpus_files_sampled` is the maximum sampled corpus file count and can
  lag the final on-disk count because the monitor samples periodically; final
  disk counts match `corpus_after_files` exactly.

No baseline discrepancy blocks further V0.2.5 work.
