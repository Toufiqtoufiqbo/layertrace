# LayerTrace

**Static digital forensics and layer analysis engine.**

LayerTrace analyzes files and directories *without executing them*: it identifies
content by binary signature, hashes every artifact with SHA-256, walks bounded
layers (archives, nested files, Base64/hex payloads), performs static PE/ELF/Mach-O
analysis, and records every finding as verifiable evidence in a sealed JSON report.

> **Evidence before conclusions.** Nothing is asserted without a recorded
> detection method, a confidence class and a traceable artifact digest.

## Status: V0.1.3

V0.1.3 hardens the V0.1.2 baseline with OS-enforced worker limits (Windows Job
Object memory/process/CPU limits), DPAPI-protected signing keys, a managed
trust store with revocation, and bounded ZIP64/data-descriptor validation.
See `CHANGELOG.md`, `SECURITY.md` and `docs/LIMITS.md`.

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
- a Windows 10 x64 CLI (`scan`, `inspect`, `report`, `verify`, `sign`,
  `keygen`, `trust`, `version`).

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
| 4 | case verification failed |
| 5 | analysis timed out (or the case has no report because it timed out) |
| 6 | worker terminated by an OS resource limit (memory/CPU) |

Example:

```console
layertrace keygen --out keys
layertrace scan suspicious.zip --case-id case-001
layertrace sign case-001 --key keys/signing.key
layertrace verify case-001 --trusted-key keys/signing.pub
layertrace report case-001 --summary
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
ledger and the layer graph. Details: [docs/EVIDENCE.md](docs/EVIDENCE.md),
[docs/REPORT_SCHEMA.md](docs/REPORT_SCHEMA.md).

## Tests

`cargo test --workspace` runs 253 tests: unit tests, integration tests
(archive nesting, corrupt files, limits, traversal, tamper detection,
reproducibility, adversarial parser abuse, memory-budget boundaries, watchdog
termination, signature trust) and property-based tests (Base64/hex roundtrips,
entry-name sanitization). All fixtures are synthetic; no real malware is used
or needed.

## Known limitations (V0.1.3)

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

V0.2 goals are listed in [docs/ROADMAP.md](docs/ROADMAP.md).
