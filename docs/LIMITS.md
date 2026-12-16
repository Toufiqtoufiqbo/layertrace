# Analysis limits

Every limit is recorded in the report (`limits`) and every trip produces a
diagnostic (`LIMIT_*`, `ARCHIVE_BOMB_SUSPECTED`, ...). Limits are clamped by
`AnalysisLimits::sanitized()`, so a hostile configuration cannot disable the
safety envelope.

## Defaults

| Limit | Default | Hard clamp |
| ----- | ------- | ---------- |
| `max_input_file_size` | 256 MiB | 4 GiB |
| `max_single_artifact` | 32 MiB | ≤ input limit |
| `max_total_extracted` | 256 MiB | none (≥ 1) || `max_archive_entries` | 4096 per archive | none (≥ 1) |
| `max_depth` | 6 | 64 |
| `max_compression_ratio` | 200 | none (≥ 1) |
| `max_files_per_scan` | 2048 | none (≥ 1) |
| `max_embedded_candidates` | 16 per artifact | 1024 |
| `max_strings_per_artifact` | 2000 stored | 1 000 000 |
| `max_string_length` | 512 chars | 16 – 16 384 |
| `max_evidence_records` | 100 000 per case | none (≥ 1) |
| `max_layers_total` | 50 000 per case | 1 000 000 |
| `memory_budget_bytes` | 512 MiB (runtime-only) | none (≥ 1) |

`memory_budget_bytes` is deliberately **not serialized** into the report's
`limits`: V0.1.0/V0.1.1 report seals cover their exact JSON, so adding a field
there would break verification of old cases. The applied budget and its peak
are recorded in the optional `memory` section of new reports instead.

## What happens when a limit is hit

- **Oversized input**: the file is skipped with `LIMIT_INPUT_FILE_SIZE`; the
  rest of the case continues.
- **Oversized entry/decoded artifact**: the entry is skipped with
  `LIMIT_ARTIFACT_SIZE`.
- **Total budget**: extraction stops with `LIMIT_TOTAL_SIZE`; already stored
  artifacts remain valid. The same value is also a work budget: every entry or
  decoded payload actually read counts, even when its content is a duplicate
  that is stored only once. Exhausting the work budget stops processing with
  `LIMIT_WORK_BUDGET`. This closes the amplification where 8 MiB of duplicate
  entries were decompressed while only 1 MiB was stored.
- **Archive entries**: the first N are inspected; `LIMIT_ENTRIES`.
- **Depth**: the artifact is still recorded as a layer but not expanded;
  `LIMIT_MAX_DEPTH`.
- **Compression ratio**: entry skipped with `ARCHIVE_BOMB_SUSPECTED`.
- **Layer/evidence caps**: stop adding; `LIMIT_LAYERS_TOTAL` /
  `LIMIT_EVIDENCE_RECORDS`.
- **Live-memory budget**: the extraction, decoding or root file is skipped
  before its allocation with `LIMIT_MEMORY_BUDGET`.

A report whose analysis was limited has `summary.truncated_or_limited = true`.
Absence of a finding in a truncated analysis is not evidence of absence, and the
report says so explicitly.

## Evidence graph limits (V0.2)

`InvestigationGraph` validation and queries use `GraphLimits`, recorded with no
runtime-only fields and clamped by `GraphLimits::sanitized()` to hard ceilings:

| Limit | Default | Hard clamp |
| ----- | ------- | ---------- |
| `max_nodes` | 200,000 | 2,000,000 |
| `max_edges` | 500,000 | 5,000,000 |
| `max_traversal_depth` | 64 | 256 |
| `max_query_results` | 1,000 | 100,000 |
| `max_serialized_bytes` | 64 MiB | 512 MiB |
| `max_provenance_chain` | 64 | 256 |
| `max_metadata_entries` | 64 | 256 |
| `max_string_length` | 4,096 bytes | 65,536 bytes |

The analyzer derives limits for a case from its report content
(`graph_limits_for_report`), never below the defaults and never above the hard
ceilings. Exceeding a limit during graph validation/CLI queries maps to exit
code 6. Graphs are immutable per report and do not relax any analysis limit.

## CLI overrides

`scan` accepts `--max-depth`, `--max-file-size` and `--max-total-extracted`.
Other limits are library-level (`ScanOptions.limits`) for now; a JSON limits
file is planned for V0.2. `inspect` accepts `--max-depth`.

## Wall-clock watchdog (CLI)

`layertrace scan` runs the parsing in a **separate worker process** supervised by
the CLI. `--timeout` (default 15 minutes) is a hard deadline: on expiry the
worker is terminated (on Windows it is attached to a Job Object configured with
kill-on-close, so it cannot survive the supervisor), already-written
content-addressed artifacts are preserved, `timeout.json` is written into the
case directory, and the command exits with code 5. **No report is produced**, so
a timed-out case can never look complete. `verify` reports it as
`analysis-timeout` and `report` refuses with exit code 5.

## OS-enforced worker limits (Windows)

The worker's Job Object is configured before parsing starts:

| Control | Value |
| ------- | ----- |
| `JOB_OBJECT_LIMIT_PROCESS_MEMORY` / `JOB_OBJECT_LIMIT_JOB_MEMORY` | `memory_budget + 256 MiB` |
| `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` | 1 (the worker cannot create child processes) |
| `JOB_OBJECT_LIMIT_JOB_TIME` | the wall-clock timeout |
| `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` | always |

A memory- or CPU-limit termination writes `failure.json` (with the configured
limits and peak usage) and exits with code 6; it is never reported as a timeout
and never leaves a completed report. These limits are resource controls, **not**
network or filesystem sandboxing.

## Residual limits

- The wall-clock deadline is enforced by the CLI supervisor. Direct users of the
  `layertrace-analyzer` library must impose their own deadline.
- Recursion keeps at most `depth × max_single_artifact` payload bytes live
  (defaults: 6 × 32 MiB worst case) plus the current input. The live-memory
  budget caps the whole stack; lower it on memory-constrained devices.
- The report seal proves integrity, not authenticity: a fully rewritten and
  re-sealed case verifies. Ed25519 signatures with an explicit trust anchor are
  the authenticity mechanism; unsigned cases remain unauthenticated by design.
