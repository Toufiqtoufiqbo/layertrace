# V0.2.6 Instrumentation Regression Matrix

All tests are isolated from production Rust code and run on Windows GNU
(MinGW-W64 GCC 16.2.0). Negative tests are controlled child-process rejections
with expected status/exit; they are not production crashes.

| Suite | File / evidence | Cases | Result |
|---|---|---:|---|
| TracePC pure range contract | `range-validation/range_validation_tests.cpp`, `range-validation-tests.log` | 38 | 38 PASS, 0 FAIL |
| TracePC hardened boundary/memory harness | `range-validation/tracepc_hardened_harness.cpp`, `run-tracepc-hardened-cases.ps1`, `tracepc-hardened-results.log/.json` | 28 (11 valid + 17 invalid) | 28 PASS, 0 FAIL; valid cov/ft exact; invalid exit 1 + documented error, no canary/padding corruption, no deadly signal/artifact |
| Extra counters pure validation | `memory-safety/extra_counters_pure_tests.cpp`, `extra-counters-pure-tests.log` | 33 | 33 PASS |
| Extra counters linked variants | `memory-safety/extra_counters_linked_driver.cpp`, `build-and-run-extra-linked.ps1`, `extra-counters-linked-tests.log`, `extra-counters-linked-results.json` | 12 variants (0,1,2,3,4,5,6,7,8,9,10,11) + 2 link-failure variants | 12/12 run exit 0 with expected status/sentinel/padding checks; missing_start/end link exit 1 with undefined references; no executable |
| Synthetic harness rebuild | `synthetic-harness/run-harness.ps1`, `harness-checks.json`, `harness-results.log` | 20 checks (42 single runs, 21 unions, merges) | 20/20 PASS; 542 counters = 542 PCs, 32 logical extra counters |
| Packaging/contract checks | `source-audit/tracepc/findings.md`, `source-audit/extra-counters/findings.md`, `range-validation/RANGE_VALIDATION_CONTRACT.md` | Original V0.2.5 defect reproductions | Reproduced baseline findings; candidate fixes verified |
| Product logical determinism | `reproducibility/product-determinism/`, `product-determinism-*.log` | 10 processes × 2 input sets | Identical logical output hashes within each set |
| Hardened target section layout | `fuzz-regression/target-layout-audit.log/.json` | 7 targets | All padding proofs valid; counters/PC counts recorded; extra 0 |
| Seven-target smoke | `fuzz-regression/smoke-results.json`, per-target `smoke/` | 7 targets × 60 s | 7/7 EXECUTED AND PASSED, 0 crashes/timeouts/OOM |
| Extended confirmation | `fuzz-regression/extended-results.json`, per-target `extended/` | layer-engine, report_parsing, graph × 300 s | 3/3 EXECUTED AND PASSED, 0 crashes/timeouts/OOM |
| Replay determinism | `reproducibility/hardened-replay/replay-results.log` | 5 targets × 3 processes | All 15 exit 0; PC coverage stable for pe/zip/report/graph; layer-engine product-side PC variation 2188–2190; ft/corpus variation for layer-engine/graph/report |

## Negative rejection expectations

- TracePC invalid cases exit 1 with `ERROR: hardened libFuzzer coverage layout
  rejected: <code>` and no memory writes/crash artifacts; statuses:
  `ERR_REVERSED_RANGE`, `ERR_PADDING_NOT_PROVEN`, `ERR_PADDING_TOO_LARGE`,
  `ERR_COUNTER_PC_DEFICIT`, `ERR_PC_UNALIGNED`, `ERR_PC_NOT_MULTIPLE`,
  `ERR_MODULE_TABLE_MISMATCH`, `ERR_RANGE_TOO_LARGE`, `ERR_UNMAPPED_RANGE`,
  `ERR_NULL_ADDRESS`.
- Extra-counters invalid variants exit 0 from the test driver with a negative
  `ExtraCountersValidate()` status, zero logical/region counts, empty
  Begin/End sentinel pointers, unchanged user/sentinel bytes and unchanged
  padding after a no-op Clear; missing-marker link variants exit 1 at link.
- No negative test is reported as a production crash; retained zero-byte
  libFuzzer artifacts from controlled tests live only in test-artifact
  directories.
