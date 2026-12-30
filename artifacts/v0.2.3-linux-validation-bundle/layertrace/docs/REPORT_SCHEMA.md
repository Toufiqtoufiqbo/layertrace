# Report schema (`layertrace.report.v1`)

The report is a single JSON object. Field order is the Rust struct order and all
maps are `BTreeMap`: re-serializing a parsed report reproduces the exact bytes
that were sealed.

## Top level

| Field | Type | Meaning |
| ----- | ---- | ------- |
| `schema_version` | string | `layertrace.report.v1` |
| `tool` | `{name, version}` | tool identity |
| `case_id` | string | validated case identifier |
| `generated_at` | string | RFC 3339 UTC timestamp (non-reproducible by design) |
| `input` | object | `path`, `kind` (`FILE`/`DIRECTORY`), `files_seen`, `files_analyzed`, `files_skipped` |
| `limits` | object | every limit in force for this analysis |
| `roots` | array | one entry per analyzed input file: `ordinal`, `path`, `layer_id`, `artifact_sha256`, `size`, `kind`, `evidence_id` |
| `files` | array | file intelligence per root: detection, extension assessment, metadata |
| `layers` | array | layer tree nodes (see below) |
| `embedded_signatures` | array | signatures found inside artifacts but not extracted |
| `binaries` | array | static binary analyses, one per unique executable artifact (duplicate files are analyzed once) |
| `evidence` | object | `tool_version` + ordered `records` |
| `operations` | array | flattened layer edges (same data as `layers[].operation`) |
| `diagnostics` | array | non-fatal errors, limits, skipped entries |
| `summary` | object | counters and `truncated_or_limited` |
| `memory` | object (optional) | 0.1.2+: `limit_bytes`, `peak_live_bytes`, `enforcement` |
| `graph` | object (optional) | 0.2.0+: deterministic `InvestigationGraph` (`layertrace.graph.v1`) derived from this report; absent in V0.1.0–V0.1.3 reports |
| `integrity` | object | `algorithm`, `value`, `covers` |

## Layer node

```json
{
  "layer_id": "L0002",
  "parent_layer_id": "L0001",
  "depth": 1,
  "artifact_sha256": "1b4f...",
  "size": 1234,
  "display_name": "docs/readme.txt",
  "virtual_path": "evidence.zip!/docs/readme.txt",
  "kind": "UTF8_TEXT",
  "operation": {
    "transform": "ZIP_ENTRY",
    "input_sha256": "9f86...",
    "output_sha256": "1b4f...",
    "input_size": 4096,
    "output_size": 1234,
    "confidence": "CONFIRMED",
    "parent_layer_id": "L0001",
    "layer_id": "L0002",
    "source_offset": null,
    "entry_name": "docs/readme.txt"
  }
}
```

Root layers have `parent_layer_id: null`, `depth: 0` and no `operation`.
Transforms: `ZIP_ENTRY`, `TAR_ENTRY`, `GZIP_DECOMPRESS`, `BASE64_DECODE`,
`HEX_DECODE`, `EMBEDDED_CONTAINER`.

## Integrity

`integrity.covers` states the rule:

> SHA-256 over the UTF-8 JSON serialization of this report with
> `integrity.value` set to the empty string.

Sealing (`CaseReport::seal`):

1. set `integrity.value = ""`,
2. `serde_json::to_vec(&report)`,
3. store the lowercase hex SHA-256.

Verification recomputes step 2–3 from the parsed report and compares. Any
changed, removed or added field changes the digest.

Optional fields added after V0.1 (`memory`) use `#[serde(default,
skip_serializing_if = "Option::is_none")]`: when absent they deserialize to
`None` and are omitted again on re-serialization, so V0.1.0/V0.1.1 seals keep
verifying byte for byte.

## Detached signature (`report.sig.json`)

Authenticity is separate from integrity and lives in a sidecar file:

```json
{
  "schema_version": "layertrace.signature.v1",
  "algorithm": "ed25519",
  "key_id": "<sha256 of the raw public key, hex>",
  "public_key": "<32-byte public key, hex>",
  "signature": "<64-byte Ed25519 signature, hex>",
  "report_sha256": "<sha256 of the canonical report, hex>",
  "signed_at": "2026-12-14T20:00:00Z",
  "tool_version": "0.1.2"
}
```

The signed message is
`b"layertrace.report.signature.v1\0" || canonical_report_json`, where
`canonical_report_json` is the same compact `serde_json` serialization used by
the integrity seal. Reformatting `report.json` does not break the signature;
changing any report content does. `verify` checks the signature and then asks
whether its key is in the explicit trusted set (`--trusted-key <FILE>`). An
unsigned case still verifies, with an authenticity check that says
`UNSIGNED ... not established`.

## Timeout record (`timeout.json`)

Written instead of a report when the supervised worker exceeds its deadline:
`code` (`ANALYSIS_TIMEOUT`), `message`, `case_id`, `timeout_ms`, `elapsed_ms`,
`worker_pid`, `artifacts_preserved`, `worker_stderr_tail`, `tool_version`,
`recorded_at`, plus the OS limits (`os_memory_limit_bytes`,
`os_active_process_limit`, `os_cpu_time_limit_ms`), peak job usage and
`termination_reason` (`WALL_CLOCK_TIMEOUT`).

## Failure record (`failure.json`)

Written instead of a report when the worker is terminated by an OS limit:
`reason` (`MEMORY_LIMIT` or `CPU_TIME_LIMIT`), `exit_code`, `elapsed_ms`,
`worker_pid`, the configured OS limits, `job_peak_process_memory`,
`job_peak_job_memory`, `job_total_user_time_100ns`, `artifacts_preserved` and
`recorded_at`. A case with this file is reported as `analysis-failure` and is
never treated as valid, even if a report file raced into existence (it is
renamed to `report.partial.json`).

## Independent verification

`layertrace verify <case-id>` performs seven checks for legacy V0.1.0–V0.1.3
reports:

1. `case-identity` – the report's `case_id` matches the directory name.
2. `report-integrity` – the seal above (which also covers the embedded graph
   when present).
3. `artifact-integrity` – each `artifacts/<sha256>` file hashes to its name; every
   referenced digest exists; no unreferenced artifact exists.
4. `evidence-ledger` – the ledger rules in [EVIDENCE.md](EVIDENCE.md).
5. `layer-graph` – unique IDs, parent-before-child, depth = parent + 1,
   operation input/output digests and sizes match the actual layers, the
   flattened `operations` array equals the layer edges, roots and file records
   point at real layers.
6. `authenticity` – signature/trust-store assessment (`UNSIGNED` is reported
   neutrally).
7. `case-layout` – the case directory contains exactly `report.json` and
   `artifacts/` (plus an optional `report.sig.json`).

For V0.2.0 reports carrying an embedded `graph`, an additional `evidence-graph`
check (between `layer-graph` and `authenticity`, for eight checks total)
requires the embedded graph to validate under bounded limits, match the case
ID/schema/tool/evidence count, reference existing artifact digests and exactly
equal the graph rebuilt from the report.

Exit code is 4 when any check fails, 0 otherwise. Details of the graph schema,
limits and CLI are in [V0.2-GRAPH.md](V0.2-GRAPH.md).
