# V0.3.3 Performance Evidence

Executable SHA-256: `50d7ef64c1e4290720c20019fc161334dcecb20506bdf456cd8ba76d6e3d216b`

External stop limit: 1024 MiB; exceeded any: **False**; any nonzero exit: **False**

| Scenario | Role | Exit | Wall ms | Peak WS MiB | Peak Private MiB | Out bytes | Result |
|---|---|---:|---:|---:|---:|---:|---|
| indexed_no_snapshot_page1_limit20 | cold | 0 | 11078.9 | 121.879 | 120.746 | 403828 |  |
| indexed_no_snapshot_page1_limit20 | warm | 0 | 11143.64 | 121.551 | 120.32 | 403828 |  |
| indexed_no_snapshot_page1_limit20 | repeat_1 | 0 | 11390.142 | 120.836 | 119.652 | 403828 |  |
| indexed_no_snapshot_page1_limit20 | repeat_2 | 0 | 11417.814 | 120.973 | 119.691 | 403828 |  |
| indexed_no_snapshot_page1_limit20 | repeat_3 | 0 | 10871.967 | 122.344 | 121.168 | 403828 |  |
| complete_no_snapshot_page1_limit1000 | cold | 0 | 11984.485 | 158.168 | 158.457 | 19000973 |  |
| complete_no_snapshot_page1_limit1000 | warm | 0 | 12357.064 | 156.363 | 156.551 | 19000973 |  |
| complete_no_snapshot_page1_limit1000 | repeat_1 | 0 | 11864.514 | 155.91 | 156.027 | 19000973 |  |
| complete_no_snapshot_page1_limit1000 | repeat_2 | 0 | 11571.261 | 158.199 | 158.402 | 19000973 |  |
| complete_no_snapshot_page1_limit1000 | repeat_3 | 0 | 11701.142 | 158.32 | 158.477 | 19000973 |  |
| snapshot_create_and_reuse_page1_limit20 | create | 0 | 10919.864 | 123.34 | 122.184 | 404655 |  |
| snapshot_create_and_reuse_page1_limit20 | warm_reuse | 0 | 3560.992 | 120.809 | 120.406 | 404654 |  |
| snapshot_create_and_reuse_page1_limit20 | repeat_1 | 0 | 3558.089 | 121.023 | 120.562 | 404654 |  |
| snapshot_create_and_reuse_page1_limit20 | repeat_2 | 0 | 3658.45 | 122.922 | 122.559 | 404654 |  |
| snapshot_create_and_reuse_page1_limit20 | repeat_3 | 0 | 3682.364 | 121.195 | 120.754 | 404654 |  |
| fingerprint_real_sample | cold | 0 | 944.656 | 36.953 | 33.883 | 534961 |  |
| fingerprint_real_sample | warm | 0 | 906.548 | 36.977 | 33.902 | 534961 |  |
| fingerprint_real_sample | repeat_1 | 0 | 948.104 | 36.965 | 33.906 | 534961 |  |
| fingerprint_real_sample | repeat_2 | 0 | 908.012 | 36.969 | 33.902 | 534961 |  |
| fingerprint_real_sample | repeat_3 | 0 | 900.841 | 36.969 | 33.906 | 534961 |  |
| compare_real_pe_pair | cold | 0 | 66.631 | 1.746 | 0.391 | 17122 |  |
| compare_real_pe_pair | warm | 0 | 74.329 | 1.691 | 0.391 | 17122 |  |
| compare_real_pe_pair | repeat_1 | 0 | 70.813 | 1.77 | 0.391 | 17122 |  |
| compare_real_pe_pair | repeat_2 | 0 | 62.098 | 1.746 | 0.391 | 17122 |  |
| compare_real_pe_pair | repeat_3 | 0 | 60.859 | 1.797 | 0.387 | 17122 |  |
| pagination_snapshot_reuse_limit10 | page_1 | 0 | 3598.767 | 122.438 | 122.109 | 218915 |  |
| pagination_snapshot_reuse_limit10 | page_2 | 0 | 3496.061 | 122.395 | 121.973 | 216616 |  |
| pagination_snapshot_reuse_limit10 | page_3 | 0 | 3488.471 | 121.246 | 120.742 | 216577 |  |
| pagination_snapshot_reuse_limit10 | page_4 | 0 | 3792.962 | 122.996 | 122.652 | 220295 |  |
| pagination_snapshot_reuse_limit10 | page_5 | 0 | 3500.753 | 123.516 | 123.156 | 225016 |  |
| full_indexed_snapshot_reuse_limit1000 | warm | 0 | 3618.775 | 123.336 | 122.977 | 15832754 |  |
| full_indexed_snapshot_reuse_limit1000 | repeat_1 | 0 | 3564.401 | 122.953 | 122.555 | 15832754 |  |
| full_indexed_snapshot_reuse_limit1000 | repeat_2 | 0 | 3844.841 | 119.805 | 119.504 | 15832754 |  |
| full_indexed_snapshot_reuse_limit1000 | repeat_3 | 0 | 4707.11 | 122.383 | 122.016 | 15832754 |  |

Stage-level timings (in-process, sequential) are in `performance/stage-timings-v033.json`.

## Definitions and Limitations

- **cold**: first invocation of the scenario in this script (no prior snapshot reuse in this process)
- **warm**: second invocation of the scenario (or warm-up reuse immediately after snapshot creation)
- **repeated**: three further identical invocations, reported separately as repeat_1..repeat_3
- **rss_note**: Windows process WorkingSet64 (RSS-equivalent) and PrivateMemorySize64 are sampled externally every 50 ms; sampled peaks can miss short spikes. The engine-reported accounted memory budget is separate and recorded in execution metadata/stage timings.
- External memory peaks are process-level observations, not allocator measurements; the engine accounted memory budget is a separate accounted-operation layer.
- Snapshot reuse re-walks and re-SHA-256-verifies all 83 files on every page; reuse time is verification-dominated and improvements are reported accordingly.
- Cold/warm process repeats do not flush the OS page cache; D: drive sample files are read-only and were never modified.
- All scenarios ran sequentially; no heavy parallel workloads were launched during measurement.
