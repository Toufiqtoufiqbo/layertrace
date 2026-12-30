# V0.3.3 Measured Memory Evidence

Schema: `layertrace.v033.memory-evidence.v1` Â· Accounting model:
`layertrace.similarity.memory-accounting.v1` Â· Machine-readable source:
`memory/memory-evidence.json` (raw measurements pulled from
`performance/performance-v033.json`, `performance/stage-timings-v033.json`,
`pagination/*`, `snapshots/real-snapshot-costs.json`,
`cli/cli-reliability-v033.json`, `security/security-v033.json`,
`fuzz/similarity-fuzz-results.json`).

This evidence covers the documented 83-file / 218,378,108-byte real corpus
(`D:\v031-corpus\samples`). It reports three layers separately: **L1**
engine-accounted per-operation memory, **L2** unaccounted in-process memory,
and **L3** external process memory.

## 1. Budget configuration

| Property | Value |
|---|---:|
| Default per-operation budget | 512 MiB (`536,870,912` B) |
| Hard maximum per-operation budget | 2 GiB (`2,147,483,648` B) |
| Clamp | `MemoryBudget::new` clamps to `[1, 2 GiB]`; `0` â†’ 1 B |
| Snapshot default / hard max size | 128 MiB (`134,217,728` B) / 256 MiB (`268,435,456` B) |
| Snapshot default / hard max age | 24 h (`86,400,000` ms) / 30 days (`2,592,000,000` ms) |
| Production defaults raised by V0.3.3 | No |

Allocation-path audit: 14 paths (`M01`â€“`M14`) in
`memory/allocation-audit.json`.

## 2. L1 â€” engine-accounted peaks

| Operation (real corpus) | Accounted peak (bytes) | % of 512 MiB budget | Source |
|---|---:|---:|---|
| COMPLETE page 1, snapshot CREATED (fresh indexing) | 41,659,279 | 7.7600% | `pagination/real-complete-page10.json` (`per_page[0]`) |
| COMPLETE page 2, snapshot REUSED | 41,661,611 | 7.7604% | `pagination/real-complete-page10.json` (`per_page[1]`) |
| INDEXED snapshot create (page 1, limit 50) | 50,699,952 | 9.4436% | `snapshots/real-snapshot-costs.json`, `performance/stage-timings-v033.json` |
| INDEXED snapshot load + search (page or full 820) | 50,702,284 | 9.4440% | `pagination/real-indexed-page10.json`, `performance/stage-timings-v033.json` |
| Snapshot artifact size (fits within 128 MiB default) | 15,545,916 (256 B header + 15,545,660 B payload) | 7.118% of corpus bytes | `snapshots/real-derived-snapshot.ltsnap` |

The snapshot artifact SHA-256 is
`13493b84eaeef8629e571a7922063c92a3925f4812f9583bbfcbe32da555673e` and
`stores_executable_bytes=false`.

### Stage-level in-process timings (ms, three repeats, warm cache)

| Stage | Samples (ms) |
|---|---|
| Walk | 0.713 / 0.743 / 0.794 |
| File read for verification | 113.352 / 114.630 / 116.799 |
| SHA-256 standalone for verification | 1066.850 / 1068.982 / 1073.074 |
| Snapshot file load + validation (bytes pre-read) | 330.269 / 341.579 / 348.007 |
| Fingerprinting (includes internal SHA-256/parser/normalization/content model) | 8256.917 / 8257.164 / 8618.048 |
| Feature tokens | 53.109 / 54.509 / 63.560 |
| Candidate tokens v2 + profile | 38.223 / 42.204 / 52.819 |
| Candidate generation | 167.479 / 171.122 / 198.088 |
| Pair comparison, COMPLETE (1,291 pairs) | 2391.407 / 2398.513 / 2448.248 |
| Pair comparison, INDEXED candidates (820 pairs) | 1730.156 / 1737.326 / 1744.719 |
| Serialization compact | 23.539 / 23.704 / 25.072 |
| Serialization pretty | 34.341 / 34.941 / 35.114 |

## 3. L3 â€” external process memory

Method: 34 release CLI runs, `WorkingSet64` and `PrivateMemorySize64` sampled
every 50 ms, 1 GiB external stop limit enforced by killing the process if
either counter exceeded it; 2,780 samples total.

| Scenario | Runs | Max WorkingSet (MiB) | Max Private (MiB) | Samples |
|---|---:|---:|---:|---:|
| indexed_no_snapshot_page1_limit20 | 5 | 122.344 | 121.168 | 876 |
| complete_no_snapshot_page1_limit1000 | 5 | 158.320 | 158.477 | 915 |
| snapshot_create_and_reuse_page1_limit20 | 5 | 123.340 | 122.559 | 396 |
| fingerprint_real_sample | 5 | 36.977 | 33.906 | 72 |
| compare_real_pe_pair | 5 | 1.797 | 0.391 | 5 |
| pagination_snapshot_reuse_limit10 | 5 | 123.516 | 123.156 | 278 |
| full_indexed_snapshot_reuse_limit1000 | 4 | 123.336 | 122.977 | 238 |

Overall peaks: WorkingSet 166,010,880 B (158.320 MiB), Private 166,174,720 B
(158.477 MiB), both far below the 1 GiB stop limit.
`external_stop_limit_exceeded_any=false`, `any_nonzero_exit=false`.
External peaks include L2 allocations and OS/runtime overhead, not L1 only.
50 ms sampling can miss shorter spikes.

## 4. Enforcement and release-after-failure

| Scenario | Observed result | Evidence |
|---|---|---|
| Exact charge/release arithmetic | Rejected charge leaves usage/peak untouched, increments `rejected_charges`; release and re-charge exact | `memory::tests::charge_and_release_are_exact_and_rejection_does_not_charge` |
| Clamp and overflow | `u64::MAX` budget â†’ 2 GiB; `0` â†’ 1 B; overflow mapped to `MemoryBudgetExceeded` with `projected_bytes=u64::MAX` and no partial charge | `v033_snapshot::memory_budget_rejects_explicitly_releases_and_snapshot_load_is_bounded` |
| Snapshot load with budget below payload/file size | Rejected before deserialization; snapshot SHA-256 unchanged; later normal run `REUSED` | same integration test |
| Fresh indexing with 1-byte budget | Explicit `MemoryBudgetExceeded`; no snapshot/temp files; same/larger budget run succeeds | integration test + CLI case |
| CLI low memory (1,024 B) | Exit `6`, `MEMORY_BUDGET_EXCEEDED`: `walk_corpus_entries`: used 0 + requested 2524 = 2524 > limit 1024; snapshot files 0, temp files 0; recovery run exit `0` `CREATED` | `cli/cli-reliability-v033.json` case `low_memory_budget_rejected_and_releases` |
| Snapshot write budget failure | Explicit rejection; tight snapshot dir has no snapshot or at most a complete valid `.ltsnap`, never a partial/temp file; same-budget plain search and larger-budget run succeed | `v033_snapshot::memory_budget_rejects_explicitly_releases_and_snapshot_load_is_bounded` |
| Oversized snapshot (file 72,274 B > 1,024 B limit) | Exit `6`, `LIMIT_EXCEEDED` in 34.541 ms before payload read | `security/security-v033.json` case `oversized_snapshot_rejected_before_payload_read` |
| Corrupt/foreign/version-mismatched snapshots | Exit `4` `INVALID_SNAPSHOT`; files never overwritten; reservations released on every error path | 10/10 security cases, integration tests |
| Expired validated snapshot | Exit `4` `SNAPSHOT_EXPIRED`; validated file removed; fresh run `CREATED` | `snapshots/real-snapshot-costs.json` `expiry_probe` |

## 5. Fuzzing coverage of budget/snapshot logic

Windows x86-64 GNU/libFuzzer with the verified V0.2.6 hardened archive
(SHA-256 `b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b`)
and fuzz binary SHA-256
`74b7dc3b54bc7820db8c0c678309bf6547fd2c5633f139d8a293425b0712108e`:

- Status **PASSED**; seed smoke 500 runs exit 0 in 4.57 s; 300 s campaign
  (`-max_total_time=300`, 301.19 s wall) exit 0.
- Executions: **42,874** (142 exec/s); new units added 1,370; PCs 75,806;
  coverage `cov=7,594`, `ft=15,029`; peak RSS 53 MB (external WS 53.586 MiB).
- Crashes **0**, timeouts **0**, OOM **0**, artifact files **0**.
- Sections exercised include `2e` snapshot-file/payload validation and budget
  bounds and `2f` memory-budget exhaustion/release/overflow plus cursor,
  pagination, candidate enumeration, accounting and metadata cases.
- Platform limitation: no Linux, ASan or MSVC validation is claimed.

## 6. Residual limitations

1. Parser-internal allocations, serde_json parse temporaries beyond the
   payload-length reserve, allocator capacity slack, stack, code/static data
   and OS page cache are not exactly accounted (L2).
2. `input_file_bytes` is charged from metadata before read; if a file grows
   between stat and read, extra bytes are charged after buffer allocation
   (bounded by `max_file_size` and rejected if the budget rejects the extra
   charge).
3. Retained matches are charged after the comparison object exists and before
   pushing into the batch vector; comparison temporaries are unaccounted.
4. Caller-side CLI JSON serialization and `--out` string copies are outside the
   engine budget.
5. Per-operation budgets are independent; concurrent operations/processes are
   not bounded by the engine. Callers must enforce a process-level limit; the
   validation harness uses a separate 1 GiB external stop limit.
6. 50 ms external polling can miss sub-50 ms allocation spikes; external peaks
   are observations, not hard bounds.
7. Snapshot integrity hashes are unkeyed SHA-256, not a MAC; same-user cache
   forgery is outside the threat model unless OS-protected keys/MAC are added.
