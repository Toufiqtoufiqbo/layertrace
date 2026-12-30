<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f0c29,50:302b63,100:00c9a7&height=230&section=header&text=LayerTrace&fontSize=76&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=Evidence%20before%20conclusions&descAlignY=60&descSize=21" alt="LayerTrace neon banner" width="100%"/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=22&duration=2600&pause=900&color=00C9A7&center=true&vCenter=true&width=920&lines=Static+digital+forensics+in+Rust;Evidence+Graph+Intelligence;Binary+Similarity+Engine;Deterministic+Detection+Core;No+execution.+No+network.+No+verdicts+without+evidence." alt="LayerTrace animated typing" />

<br/>

![Rust](https://img.shields.io/badge/Rust-Edition_2024-000000?style=for-the-badge&logo=rust&logoColor=00F5D4)
![Status](https://img.shields.io/badge/Status-V0.4.0_Stage_0%2B1-302B63?style=for-the-badge)
![Crates](https://img.shields.io/badge/Workspace-10_crates-0F0C29?style=for-the-badge)
![Static only](https://img.shields.io/badge/Analysis-Static_only-00C9A7?style=for-the-badge)
![No network](https://img.shields.io/badge/Network-None_during_analysis-00C9A7?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-302B63?style=for-the-badge)

**Static digital forensics and layer analysis engine.**

[Status](#status-v040-stage-01) · [Architecture](#architecture) · [CLI](#cli) · [Safety model](#safety-model) · [Evidence](#evidence-and-reports) · [Docs](#documentation) · [Limitations](#known-limitations)

</div>

---

LayerTrace analyzes files and directories *without executing them*: it identifies
content by binary signature, hashes every artifact with SHA-256, walks bounded
layers (archives, nested files, Base64/hex payloads), performs static PE/ELF/Mach-O
analysis, builds a deterministic investigation graph, compares binaries with an
explainable similarity engine, and records every finding as verifiable evidence
in a sealed JSON report.

> **Evidence before conclusions.** Nothing is asserted without a recorded
> detection method, a confidence class and a traceable artifact digest.

## Status: V0.4.0 Stage 0+1


The engine has grown in validated stages, each with its own evidence bundles
under `artifacts/` and design/validation documents under `docs/`:

| Stage | What landed |
|---|---|
| **V0.1.x** | Static layer analysis, PE/ELF/Mach-O parsing, sealed evidence ledger, Ed25519 signatures, Windows Job Object worker isolation, ZIP64 validation, fuzz targets |
| **V0.2.0** | **Evidence Graph Intelligence**: deterministic provenance-first investigation graph, bounded queries, versioned JSON export, `graph` CLI |
| **V0.2.x** | Security validation, Linux/Windows validation closure, extended fuzzing campaigns, coverage and instrumentation hardening |
| **V0.3.x** | **Binary Similarity Intelligence**: exact byte identity plus explainable structural fingerprints for PE/ELF/Mach-O, pairwise comparison, bounded corpus search, graph-attached similarity facts, large-corpus and memory engineering |
| **V0.4.0 Stage 0+1** | **Deterministic Detection Core**: declarative rule model and validation, bounded condition AST, Strong Kleene three-valued logic, missing-data model, deterministic findings with `df-<sha256>` identifiers |

Honest boundary: the V0.4.0 detection crate is a validated core. Its five
approved MVP rules are defined but intentionally **non-active**, and it is not
yet integrated into the analyzer/report pipeline. LayerTrace still emits no
malware or safe verdicts.

## Architecture

```mermaid
%%{init: {"theme": "dark", "themeVariables": {"primaryColor": "#302b63", "primaryTextColor": "#ffffff", "primaryBorderColor": "#00f5d4", "lineColor": "#00c9a7", "secondaryColor": "#0f0c29", "tertiaryColor": "#1b1b3a"}}}%%
flowchart LR
    A["File / directory"] --> B["Bounded layer engine"]
    B --> C["Binary analysis<br/>PE · ELF · Mach-O"]
    B --> D["Content-addressed<br/>artifact store"]
    C --> E["Sealed evidence<br/>ledger + report"]
    E --> F["Investigation<br/>graph"]
    C --> G["Similarity<br/>fingerprints"]
    G --> F
    F -. "facts, not verdicts" .-> H["Detection core<br/>V0.4.0 Stage 0+1"]
    E --> I["Offline verify<br/>+ Ed25519 trust"]
```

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
- explainable binary similarity: exact SHA-256 identity kept separate from
  structural component scores, shared/different/unavailable features, bounded
  corpus search with deterministic ranking,
- a deterministic detection rule core (V0.4.0 Stage 0+1): validated rule
  specs, three-valued logic for missing data, bounded evaluation and
  content-derived finding identifiers — rules intentionally non-active,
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
    similarity/              binary fingerprints, pairwise comparison,
                             bounded corpus search
    detection/               V0.4.0 deterministic detection rule core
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

`cargo test --workspace` runs the full suite across all 10 crates: unit tests, integration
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

## Known limitations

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
- The V0.4.0 detection core is not yet integrated into the analyzer, evidence
  ledger or report pipeline, and its approved MVP rules are non-active by
  design; it produces findings models, not verdicts.
- Similarity scores are explainable structural evidence, not proof of identity,
  authorship or maliciousness; exact identity is reported separately.
- The graph is built synchronously before sealing and stored inside
  `report.json` for new cases, increasing report size and analysis memory/time;
  `inspect` outputs are not `CaseReport`s and carry no graph. Graphs are
  immutable per report (no incremental update).
- Local V0.2 verification on this branch was performed on Windows 10 x64;
  Linux CI and hosted fuzzing for the new `graph` target run after the branch
  is pushed. Tests passed so far are not a claim of production readiness.

Further V0.2/V0.3 goals are listed in [docs/ROADMAP.md](docs/ROADMAP.md).

## Documentation

<details>
<summary><b>Design and validation documents</b></summary>

- [Architecture](docs/ARCHITECTURE.md) · [Evidence](docs/EVIDENCE.md) · [Limits](docs/LIMITS.md) · [Report schema](docs/REPORT_SCHEMA.md) · [Roadmap](docs/ROADMAP.md)
- V0.2: [Evidence Graph](docs/V0.2-GRAPH.md) and the V0.2.x security, fuzzing and coverage validation reports in `docs/`
- V0.3: similarity design, engine, evaluation, robustness, content coverage, large-corpus validation and memory engineering reports in `docs/`
- V0.4: [Detection engine architecture](docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md), [Phase 1 implementation](docs/V0.4.0_PHASE1_IMPLEMENTATION.md) and residual-hardening reports in `docs/`
- Evidence bundles for each validation stage live under `artifacts/`

</details>

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:00c9a7,50:302b63,100:0f0c29&height=110&section=footer" alt="LayerTrace footer" width="100%"/>

**LayerTrace — evidence before conclusions.**

</div>
