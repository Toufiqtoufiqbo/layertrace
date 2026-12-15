# Architecture

LayerTrace is a Cargo workspace of small crates with a strict dependency
direction. Analysis crates are pure: they take bytes and limits, and return
structured results. Only the `analyzer` crate touches the filesystem for cases,
and only the CLI touches user input.

## Dependency graph

```
                         layertrace-cli
                               |
                         layertrace-analyzer
                 /------/------|------\--------\
        reporting   evidence   |   binary-analysis
                            layer-engine
                 /----------/   |   \
   file-intelligence        zip  tar  flate2/base64/memchr
          |
   layertrace-core (hashing, limits, diagnostics, version)
```

- **core** – SHA-256/hex helpers, `AnalysisLimits`, `Diagnostic`, `Confidence`,
  version constants. No analysis logic.
- **evidence** – `EvidenceRecord` with deterministic IDs and `EvidenceLedger`
  verification (unique IDs, reproducible IDs, valid digests, parent chain).
- **file-intelligence** – content-based detection (`FileKind`), signature table,
  extension cross-check, metadata. Never trusts the extension.
- **layer-engine** – bounded recursive walker. Opens ZIP/TAR/GZIP, decodes strict
  Base64/hex, detects embedded containers/executables, records every edge as a
  `LayerOperation`, and stores artifacts through an `ArtifactSink` trait.
- **binary-analysis** – bounds-checked PE/ELF/Mach-O parsers, section/symbol
  extraction, Shannon entropy, strings, explicit `Indicator`s.
- **reporting** – JSON serialization and SHA-256 integrity sealing helpers.
- **analyzer** – the only crate that knows about cases: walks input, drives the
  layer engine, translates findings into evidence, stores artifacts on disk,
  builds/seals `CaseReport`, and verifies cases.
- **layertrace-cli** – argument parsing, human summaries, exit codes.

The `analyzer` crate is an intentional, documented deviation from the original
sketch (`core`, `file-intelligence`, `layer-engine`, `binary-analysis`,
`evidence`, `reporting`). Orchestration must be reusable by a future GUI and
must not live in `main.rs`.

## Data flow of a scan

1. Validate the input path and enumerate files (sorted, symlinks skipped,
   bounded by `max_files_per_scan`).
2. Create the case directory; open a content-addressed `DiskArtifactSink`.
3. For each file: enforce the input size limit, read it, detect its type,
   cross-check the extension, store it, and register a root layer.
4. The layer engine expands the root recursively (depth/count/ratio/budget
   limits), storing each derived artifact and recording an operation edge.
5. Binary analysis runs on root executables; strings and indicators are
   collected.
6. Findings are translated into evidence records with parent links.
7. The report is assembled, sealed and written; diagnostics record every limit
   that was hit or parse that failed.

The CLI runs steps 1–7 inside a **separate worker process**. The parent prepares
the case directory and supervises the worker: on Windows the worker is placed
in a Job Object with process/job memory limits, an active-process limit of 1
and a CPU-time limit, plus kill-on-close. A stdin gate keeps the worker blocked
until the job is configured. A deadline expiry terminates the job, keeps
partial artifacts and writes `timeout.json`; an OS memory/CPU limit termination
writes `failure.json`. Neither case leaves a `report.json` that looks complete.

## Memory accounting

The layer engine keeps a `MemoryAccounting` stack: each artifact buffer is
reserved when it is expanded and released when the recursion frame returns, so
a parent archive and its child are counted simultaneously. Before allocating a
ZIP/TAR entry or a decoded payload, the engine checks the remaining budget and
caps the read accordingly. Exceeding it is a `LIMIT_MEMORY_BUDGET` diagnostic,
never an abort. The budget is runtime-only in `AnalysisLimits` (so V0.1 report
seals stay valid) and is recorded in the report's optional `memory` section.

## Authenticity

`reporting::signing` provides detached Ed25519 signatures over the canonical
report JSON. Trust anchors live in a local trust store (`TrustStore`) that is
independent of the report: keys can be imported, listed and revoked. Revocation
takes precedence over membership, and the public key embedded in a signature
record is never trusted automatically. `analyzer::verify_case_with_trust_store`
performs the decision. The private key is only read by the CLI `sign` command;
the sidecar contains the public key and its SHA-256 key id. Key files are
DPAPI-protected and ACL-restricted on Windows.

## ZIP structural validation

`layer-engine::zip_consistency` independently parses the EOCD, ZIP64 EOCD,
central directory, local headers, ZIP64 extended information and data
descriptors. It compares three views of the same entry (the ZIP library, the
central directory, the local header) and reports disagreement. It never
allocates from untrusted declared sizes.

## Determinism

- Directory traversal is sorted by file name.
- Layer IDs are assigned sequentially in a deterministic walk order.
- Evidence IDs are SHA-256-derived from record content.
- Report maps use `BTreeMap`, never `HashMap`, so serialization is stable.
- `generated_at` and `case_id` are the only intentionally non-reproducible
  fields. Two scans of the same input produce identical layers, evidence,
  operations, files, binaries and summaries (covered by an integration test).

## Integrity model

```
report.json  ---SHA-256 over JSON with integrity.value=""--->  integrity.value
artifacts/<sha256>  ---SHA-256(content) must equal filename--->  content address
evidence_id  ---SHA-256(domain || type || artifact || ...)--->  reproducible ID
layer edge   ---input/output digests and sizes must chain--->  parent layer
```

`layertrace verify` checks all four plus the case directory layout.
