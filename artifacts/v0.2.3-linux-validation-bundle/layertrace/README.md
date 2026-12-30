# LayerTrace

**Static digital forensics and layer analysis engine.**

LayerTrace analyzes files and directories *without executing them*: it identifies
content by binary signature, hashes every artifact with SHA-256, walks bounded
layers (archives, nested files, Base64/hex payloads), performs static PE/ELF/Mach-O
analysis, and records every finding as verifiable evidence in a sealed JSON report.

> **Evidence before conclusions.** Nothing is asserted without a recorded
> detection method, a confidence class and a traceable artifact digest.

## Status: V0.2.0

V0.2.0 introduces **Evidence Graph Intelligence**: a deterministic,
provenance-first investigation graph derived from every sealed `CaseReport`,
with typed nodes and edges, content-derived SHA-256 identifiers, strict bounded
validation, bounded queries, a versioned JSON export and the `graph` CLI
commands (`build`, `validate`, `show`, `trace`, `export`). The graph contains
only facts already recorded in the report: no functions, execution events,
malware identities, attribution or inferred relationships. Legacy V0.1.0–V0.1.3
reports keep their exact bytes, seals, signatures and 7 verification checks;
new reports embed the graph (8 checks, including `evidence-graph`). See
`CHANGELOG.md`, `SECURITY.md`, `docs/LIMITS.md` and
[`docs/V0.2-GRAPH.md`](docs/V0.2-GRAPH.md).

It is a working, tested CLI first release:

- content-based file intelligence (signatures, SHA-256, extension cross-check),
- bounded recursive layer analysis for ZIP, TAR, GZIP, nested containers,
  embedded containers, Base64 and hex,
- static PE (headers, sections, imports, exports), ELF (headers, sections,
  interpreter, needed libraries, dynamic symbols) and Mach-O (header, segments,
  sections, dylibs, encryption flag) analysis,
- ASCII and UTF-16LE string extraction with indicator categories,
- a deterministic, tamper-evident evidence ledger,
- sealed JSON reports that can be re-verified offline,
- a supervised analysis worker with a configurable wall-clock timeout
  (Windows Job Object kill-on-close),
- OS-enforced worker limits on Windows: process/job memory, active processes
  (no child processes) and CPU time, configured before parsing starts,
- a case-wide live-memory budget enforced before extraction/decoding
  allocations,
- optional Ed25519 signatures with an explicit trusted-key check,
- DPAPI-protected private keys and a managed trust store with revocation,
- bounded ZIP64 and data-descriptor validation independent of the ZIP library,
- a deterministic, provenance-first investigation graph derived from each
  sealed report: typed nodes (`ARTIFACT`, `LAYER`, `OPERATION`, `EVIDENCE`,
  `BINARY_FINDING`) and edges, content-derived IDs, bounded validation,
  bounded queries and versioned JSON export,
- a Windows 10 x64 CLI (`scan`, `inspect`, `report`, `verify`, `sign`,
  `keygen`, `trust`, `graph`, `version`).

What it is **not**: an antivirus, a verdict engine, a sandbox or a malware
classifier. Heuristics are reported as `PROBABLE` or `UNVERIFIED`, never as facts.

## Requirements

- Rust **1.85+** (Edition 2024). Developed and tested with Rust 1.100.1.
- A linker: MSVC build tools or MinGW-w64 (this repository was built with the
  `x86_64-pc-windows-gnu` toolchain and WinLibs GCC 16.2.0 on Windows 10 x64).
- No network access is needed at analysis time. There are no external services,
  no AI models and no paid APIs.

## Build and test

```console
cargo build --release
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The binary is `target/release/layertrace.exe` on Windows.

## CLI

```console
layertrace scan <path> [--case-id ID] [--json] [--quiet]
                       [--max-depth N] [--max-file-size BYTES]
                       [--max-total-extracted BYTES] [--memory-budget BYTES]
                       [--timeout DURATION]
layertrace inspect <file> [--json] [--max-depth N]
layertrace report <case-id> [--out FILE] [--summary]
layertrace verify <case-id> [--trusted-key FILE] [--json]
layertrace sign <case-id> --key FILE [--force]
layertrace keygen [--out DIR]
layertrace trust import <PUBKEY_FILE> [--label LABEL]
layertrace trust list
layertrace trust revoke <KEY_ID>
layertrace graph build <case-id>
layertrace graph validate <case-id>
layertrace graph show <case-id> [--json]
layertrace graph trace <case-id> <artifact_sha256>
                     [--max-depth N] [--max-results N] [--json]
layertrace graph export <case-id> [--out FILE]
layertrace version
```

`--cases-dir DIR` and `--trust-store FILE` (default
`./layertrace-trust.json`) are global options. Byte sizes accept suffixes
(`64MiB`, `256MB`, `1024`); durations accept `500ms`, `30s`, `10m`, `1h`. The
default worker deadline is 15 minutes.

Exit codes:

| Code | Meaning |
| ---- | ------- |
| 0 | success |
| 1 | analysis or I/O error |
| 2 | CLI usage error (from clap) |
| 3 | case not found |
| 4 | case verification failed (missing/invalid seal, or embedded graph mismatch for `graph`) |
| 5 | analysis timed out (or the case has no report because it timed out) |
| 6 | worker terminated by an OS resource limit (memory/CPU), or a graph limit was exceeded |

`graph` commands also return 2 for invalid CLI input (for example a malformed
artifact digest), 3 for an unknown case, 4 for a missing/invalid report seal or
an embedded graph that does not match the report-derived graph, 6 for a graph
limit, and 1 for other errors. `graph build/show/trace/export` read a stored
case without modifying it; `graph validate` reports structured JSON with exit 4
when invalid.

Example:

```console
layertrace keygen --out keys
layertrace scan suspicious.zip --case-id case-001
layertrace sign case-001 --key keys/signing.key
layertrace verify case-001 --trusted-key keys/signing.pub
layertrace report case-001 --summary
layertrace graph validate case-001
layertrace graph trace case-001 <artifact-sha256>
layertrace graph export case-001 --out graph.json
```

The private key is read only by `sign`; it is never copied into the case, the
report or the signature file.

## Workspace layout

```
layertrace/
  Cargo.toml                 workspace (resolver 3, Edition 2024)
  crates/
    core/                    hashing, limits, diagnostics, versioning
    evidence/                evidence records and verifiable ledger
    file-intelligence/       signature detection, extension cross-check
    layer-engine/            bounded recursive extraction/decoding
    binary-analysis/         PE / ELF / Mach-O, sections, imports, strings
    investigation-graph/     deterministic evidence graph, bounded queries,
                             validation and JSON export
    reporting/               JSON serialization and integrity sealing
    analyzer/                case orchestration, artifact store, verification
  apps/
    layertrace-cli/          the `layertrace` binary
  tests/                     (per-crate integration tests live next to each crate)
  fixtures/                  synthetic fixtures policy
  docs/                      architecture, limits, evidence, report schema
  .github/workflows/ci.yml
```

The `analyzer` crate is a documented addition to the original layout: the CLI
must stay thin and a future GUI must reuse the same pipeline, so orchestration
cannot live in `main.rs`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Safety model

LayerTrace is static-only by construction:

- it never executes, loads, installs or interprets analyzed content,
- it never runs analyzed files through a shell,
- it opens no network connection during analysis,
- archive entries are stored **content-addressed** (`artifacts/<sha256>`), so
  entry names can never become filesystem paths (path traversal is structurally
  impossible and separately reported),
- every recursion is bounded: input size, single artifact, total bytes, archive
  entries, nesting depth, compression ratio, files per scan, embedded candidates,
  strings, layers and evidence records all have limits,
- corrupt input is handled as a diagnostic, never as a panic.

See [SECURITY.md](SECURITY.md) and [docs/LIMITS.md](docs/LIMITS.md).

## Evidence and reports

Every case directory contains:

```
<case-id>/
  report.json          sealed report (schema layertrace.report.v1)
  report.sig.json      optional detached Ed25519 signature
  artifacts/<sha256>   every analyzed or extracted byte sequence
```

A timed-out analysis intentionally has **no** `report.json`: the case contains
the partial `artifacts/` and a `timeout.json` diagnostic instead, and commands
exit with code 5 (or report an invalid case in `verify`).

Evidence records carry a deterministic content-derived ID, the artifact digest,
type, source offset, description, detection method, confidence
(`CONFIRMED` / `PROBABLE` / `UNVERIFIED`), parent evidence ID and tool version.
`layertrace verify` recomputes the report seal, every artifact hash, the evidence
ledger, the layer graph and (for V0.2 reports) the embedded evidence graph.
Details: [docs/EVIDENCE.md](docs/EVIDENCE.md),
[docs/REPORT_SCHEMA.md](docs/REPORT_SCHEMA.md) and
[docs/V0.2-GRAPH.md](docs/V0.2-GRAPH.md).

## Tests

`cargo test --workspace` runs 298 tests (3 ignored): unit tests, integration
tests (archive nesting, corrupt files, limits, traversal, tamper detection,
reproducibility, adversarial parser abuse, memory-budget boundaries, watchdog
termination, signature trust, graph construction/validation/traversal/export,
legacy report compatibility) and property-based tests (Base64/hex roundtrips,
entry-name sanitization, graph identifier stability, permutation independence,
export roundtrips and bounded traversal). All fixtures are synthetic; no real
malware is used or needed.

Additional graph verification: `cargo bench -p layertrace-investigation-graph`
runs dependency-free deterministic benchmarks; `cargo fuzz` target `graph`
(fuzz harness, synthetic seeds, hosted Linux CI) exercises graph parsing,
validation, queries and export on hostile input. Tests demonstrate the tested
properties under synthetic fixtures; they are not a production-readiness or
malware-verdict claim.

## Known limitations (V0.2.0)

- Mach-O symbol tables and code signing data are not parsed.
- No executable-file carving: embedded executables are recorded, not extracted.
- Only the first GZIP member group is expanded via `MultiGzDecoder`; concatenated
  members are handled by flate2 but the output is a single artifact.
- 7-Zip/RAR/XZ/Zstd/Bzip2 are detected but not opened.
- Heuristics are indicators only, with no scoring or verdict.
- Single-threaded analysis; the design allows parallel workers later.
- Only Windows 10 x64 is officially tested in V0.1.
- OS-enforced limits are Windows Job Object based; other platforms get the
  wall-clock deadline only.
- Trusted signing time is not available (no timestamp authority); `signed_at`
  is self-asserted.
- ZIP64/data-descriptor validation covers the documented fields but is not a
  replacement for the ZIP library's decompression correctness.
- The evidence graph is a derived view over recorded facts only: it models no
  functions, execution events, malware identities, attribution or inferred
  relationships, and there is no STIX 2.1 adapter yet (the export is
  format-neutral `layertrace.graph.export.v1`).
- The graph is built synchronously before sealing and stored inside
  `report.json` for new cases, increasing report size and analysis memory/time;
  `inspect` outputs are not `CaseReport`s and carry no graph. Graphs are
  immutable per report (no incremental update).
- Local V0.2 verification on this branch was performed on Windows 10 x64;
  Linux CI and hosted fuzzing for the new `graph` target run after the branch
  is pushed. Tests passed so far are not a claim of production readiness.

Further V0.2/V0.3 goals are listed in [docs/ROADMAP.md](docs/ROADMAP.md).
