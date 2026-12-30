# V0.2.5 TracePC Original vs Patched Runtime Comparison

Original: `FuzzerTracePC.cpp.orig` compiled from `FuzzerTracePC.cpp.orig` into a copied archive (original libFuzzer archive untouched). Patched: V0.2.3 local archive with 1-3-byte tail trim in `PrintModuleInfo`. Both linked against the same isolated harness; `-runs=1 -seed=1 -rss_limit_mb=2048`.

| Case | Patched exit / cov / ft / error | Original exit / cov / ft / error | Same exit / cov / ft | Note |
|---|---|---|---|---|
| diff0_all | 0 / 4 / 4 /  | 0 / 4 / 4 /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| diff0_none | 0 /  /  /  | 0 /  /  /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| diff1_first | 0 / 4 / 4 /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / False / False | patched trims 1-3 tail bytes and runs; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff1_tail | 0 /  /  /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / True / True | patched trims tail; tail-only counters produce no coverage; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff1_all | 0 / 4 / 4 /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / False / False | patched trims 1-3 tail bytes and runs; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff2_first | 0 / 4 / 4 /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / False / False | patched trims 1-3 tail bytes and runs; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff2_tail | 0 /  /  /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / True / True | patched trims tail; tail-only counters produce no coverage; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff3_first | 0 / 4 / 4 /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / False / False | patched trims 1-3 tail bytes and runs; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff3_tail | 0 /  /  /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / True / True | patched trims tail; tail-only counters produce no coverage; original rejected (PC_TABLE_SIZE_MISMATCH) |
| diff4_all | 1 /  /  / PC_TABLE_SIZE_MISMATCH | 1 /  /  / PC_TABLE_SIZE_MISMATCH | True / True / True | both reject with PC_TABLE_SIZE_MISMATCH (exit 1); trimming limited to single module/table and excess 1-3 |
| deficit1_all | 1 /  /  / PC_TABLE_SIZE_MISMATCH | 1 /  /  / PC_TABLE_SIZE_MISMATCH | True / True / True | both reject with PC_TABLE_SIZE_MISMATCH (exit 1); trimming limited to single module/table and excess 1-3 |
| two_modules_exact_all | 0 / 6 / 6 /  | 0 / 6 / 6 /  | True / True / True | 2 modules + 2 PC tables works; exact count |
| two_modules_excess1_all | 1 /  /  / PC_TABLE_SIZE_MISMATCH | 1 /  /  / PC_TABLE_SIZE_MISMATCH | True / True / True | both reject with PC_TABLE_SIZE_MISMATCH (exit 1); trimming limited to single module/table and excess 1-3 |
| two_modules_one_table_all | 77 /  /  / ASSERT | 77 /  /  / ASSERT | True / True / True | both assert at FuzzerTracePC.cpp:195 (exit 77 + libFuzzer deadly signal artifact); pre-existing invariant |
| two_tables_one_module_all | 77 /  /  / ASSERT | 77 /  /  / ASSERT | True / True / True | both assert at FuzzerTracePC.cpp:195 (exit 77 + libFuzzer deadly signal artifact); pre-existing invariant |
| pcs_only | 0 /  /  /  | 0 /  /  /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| counters_only_all | 0 /  /  /  | 0 /  /  /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| unaligned_all | 0 / 5 / 5 /  | 0 / 5 / 5 /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| page_split_all | 0 / 5 / 5 /  | 0 / 5 / 5 /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| page_split_excess3_safe_all | 0 / 5 / 5 /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / False / False | patched trims 3 bytes from last region which still has >=3 bytes; safe |
| page_split_excess3_underflow_first | 77 /  /  /  | 1 /  /  / PC_TABLE_SIZE_MISMATCH | False / True / True | INVALID synthetic layout: excess 3 > last region size 1; trim moves last region Stop below Start; see observed result |
| invalid_range | -1073741819 /  /  /  | -1073741819 /  /  /  | True / True / True | both crash with access violation (Start > Stop via direct callback); not reachable via valid linker layout |
| empty_both | 0 /  /  /  | 0 /  /  /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| empty_counters | 0 /  /  /  | 0 /  /  /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
| empty_pcs | 0 /  /  /  | 0 /  /  /  | True / True / True | patched and original behavior equivalent (no trimming triggered / no counters) |
