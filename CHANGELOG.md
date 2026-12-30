# Changelog

## Unreleased — V0.4.0 Stage 0+1, V0.3.x similarity, V0.2.x validation

### Added

- **V0.4.0 Deterministic Detection Core** (`crates/detection`): declarative
  rule model and validation, bounded condition AST with typed values,
  feature-availability/missing-data model, Strong Kleene three-valued logic,
  deterministic bounded evaluation and `df-<sha256>` finding identifiers.
  The five approved MVP rules are defined but intentionally non-active; no
  analyzer/report integration and no malware/safe verdicts yet.
- **V0.3.x Binary Similarity Intelligence** (`crates/similarity`): exact
  byte-identity fingerprints kept separate from explainable structural
  fingerprints for PE/ELF/Mach-O, pairwise comparison with component scores
  and shared/different/unavailable features, bounded corpus search with
  deterministic ranking, and similarity facts attachable to the investigation
  graph without changing its schema.
- Validation evidence bundles and reports for V0.2.x security/fuzzing/coverage
  hardening, V0.3.x similarity evaluation, robustness, content coverage,
  large-corpus validation and memory engineering, and V0.4.0 Stage 0/1
  baseline reconciliation and residual hardening (`docs/`, `artifacts/`).

### Changed

- Workspace grew to 10 crates plus the CLI app.
- README and roadmap now describe the V0.4.0 Stage 0+1 state; the workspace
  package version remains 0.2.0 until the V0.4.0 release is cut.

## 0.2.0 - Evidence Graph Intelligence

### Added

- **Standalone `layertrace-investigation-graph` crate** (depends only on
  `layertrace-core`, `serde`, `serde_json`, `sha2`, `thiserror`; property tests
  use `proptest`). No analyzer, report or binary-parser types leak in.
- Typed, provenance-first graph derived entirely from a `CaseReport`:
  - nodes: `ARTIFACT`, `LAYER`, `OPERATION`, `EVIDENCE`, `BINARY_FINDING`;
  - edges: `DERIVED_FROM`, `EXTRACTED_FROM`, `DECODED_FROM`, `PRODUCED`,
    `ANALYZED_BY`, `SUPPORTED_BY`, `LOCATED_IN`, `REFERENCES`, each carrying
    provenance, supporting evidence IDs, confidence and creation method.
  - No functions, execution events, malware identities, attribution or
    inferred relationships; only facts already recorded in the report.
- Deterministic SHA-256 content-derived IDs (`nd-…`, `ed-…`, `op-…`) over a
  domain-separated, length-prefixed canonical encoding; `graph_id` binds the
  sorted graph body. Timestamp-, order- and platform-independent.
- Strict bounded validation: structural/provenance rules, provenance-hierarchy
  acyclicity (`DERIVED_FROM`/`EXTRACTED_FROM`/`DECODED_FROM`/`PRODUCED`/
  `SUPPORTED_BY`), confidence ordering, digest/ID recomputation, evidence
  references, and resource limits (nodes, edges, depth, query results,
  serialized size, provenance chain, metadata entries, string length).
- Bounded queries: evidence per artifact, derived artifacts, operations per
  artifact, evidence per finding, artifact origin trace, binary findings,
  ancestors/descendants, connected components and invalid/unreferenced nodes.
- Versioned, deterministic JSON export (`layertrace.graph.export.v1`) with
  source case metadata, seal digest and validation outcome.
- Analyzer integration: new reports embed the graph (`CaseReport.graph`,
  optional field), built before sealing so seals and Ed25519 signatures cover
  it. `verify` adds an `evidence-graph` check for reports carrying a graph
  (8 checks); legacy reports keep their 7 checks and bytes.
- CLI `layertrace graph build|validate|show|trace|export` with bounded,
  deterministic output and explicit error codes. Read-only: never modifies a
  case directory, never executes analyzed content, opens no network.
- `fuzz/fuzz_targets/graph.rs` (+ synthetic seeds), property-based tests
  (`proptest`), graph integration tests, analyzer graph integration tests,
  CLI graph tests (including legacy fixture behavior and tamper rejection),
  and dependency-free benchmarks (`cargo bench -p layertrace-investigation-graph`).

### Changed

- Workspace version bumped to 0.2.0.
- Graph validation uses indexed lookups and adjacency maps, so large graphs
  validate near-linearly.

## 0.1.3 - OS-level isolation, trust hardening and ZIP64 validation

### Added

- **Windows Job Object enforcement**: per-process and per-job memory limits,
  active-process limit 1 (workers cannot create children), CPU-time limit,
  kill-on-close; configured before a stdin gate releases the worker.
- **Termination classification**: wall-clock timeout (exit 5) is distinguished
  from OS memory/CPU-limit termination (exit 6), each recorded in
  `timeout.json` / `failure.json` with the actual limits and peak usage.
- **DPAPI-protected signing keys** for the current Windows user, exclusive
  atomic key creation, ACL restriction, and refusal to overwrite keys.
- **Managed trust store** (`trust import|list|revoke`) with revocation that
  overrides `--trusted-key`; verification distinguishes unknown, revoked and
  key-id-mismatched keys.
- **Independent ZIP64/data-descriptor validation**: EOCD and ZIP64 EOCD,
  central directory, ZIP64 extended information, local-header sentinels,
  descriptors with or without signature, 32/64-bit values, CRC and size
  cross-checks, duplicate/ambiguous metadata.
- Two new fuzz targets (`zip_consistency`, `report_parsing`).

### Changed

- Worker supervision now fails closed if the Job Object cannot be configured.
- The project contains two documented FFI modules; the "no unsafe code" claim
  was replaced by a precise statement.

## 0.1.2 - resource isolation and forensic authenticity

### Added

- **Supervised worker process** for CLI scans with a configurable wall-clock
  deadline (`--timeout`, default 15m) and Windows Job Object kill-on-close.
  Timeouts terminate the worker, preserve partial artifacts and write
  `timeout.json` (exit code 5); no report is produced.
- **Case-wide live-memory budget** (`--memory-budget`, default 512 MiB)
  accounting for simultaneous parent and child buffers, enforced before
  extraction/decoding allocations and recorded in the report.
- **Optional Ed25519 report signatures** (`keygen`, `sign`, `verify
  --trusted-key`) with key identifiers and explicit trust anchors. Private keys
  never enter the case.
- **Independent ZIP local-header validation** (name, method, CRC, sizes)
  against the central directory.
- CI dependency audit and bounded Linux fuzzing with corpus/artifact
  preservation.

### Changed

- `zip` upgraded from 2.6.1 to 9.9.0 (RustSec advisories in extraction/AES/
  streaming APIs, none reachable in LayerTrace's use).
- `chrono` removed (unmaintained) in favour of a tested UTC formatter in
  `layertrace-core`.
- CLI scans now run in a worker process; the library API is unchanged.

### Fixed

- Duplicate executable roots are analyzed once.
- Embedded-signature candidate accounting no longer lets offset 0 consume the
  quota.

## 0.1.1 - security audit fixes

All changes are responses to the independent adversarial audit; no features
were added.

### Fixed

- **Extraction work budget.** Duplicate archive entries are stored once, but
  were still decompressed and hashed without limit. `max_total_extracted` now
  also caps case-wide extraction work (including duplicates); exceeding it
  records `LIMIT_WORK_BUDGET` and stops processing.
- **Decode before size check.** Base64/hex payloads were fully decoded before
  `max_single_artifact` was enforced, allowing a 128 MiB input to peak at
  ~356 MiB. Decoded-size estimates are now checked before allocating; the same
  input peaks at ~132 MiB.
- **Duplicate root analysis.** Identical executable files were parsed once per
  file. Binary analysis is now performed once per unique artifact digest.
- **Predictable temporary files.** Artifact writes and the inspect workspace
  now use `tempfile` (exclusive random names) instead of predictable
  `.tmp-<pid>-<n>` paths.
- **Entry-name display hardening.** Colons (drive/alternate data stream),
  bidirectional control characters and reserved device names with trailing
  spaces are now flagged; bidi and control characters are stripped from the
  displayed name.
- **Hex decode confidence.** A hex string that decodes to arbitrary
  non-printable bytes (for example a SHA-256 digest) is now `UNVERIFIED`
  instead of `PROBABLE`.

### Added

- Adversarial parser tests (ZIP/TAR/GZIP truncation and corruption, lying
  sizes, embedded candidate bounds, Unicode names).
- Hostile binary corpus tests for PE/ELF/Mach-O.
- Resource-boundary tests at and beyond each configured limit.
- An explicit test proving that a rewritten and re-sealed case passes
  verification: the SHA-256 seal is integrity, not authenticity.
- `cargo-fuzz` targets for PE, ELF, Mach-O and the layer engine.

### Not fixed (documented)

- No wall-clock time budget exists; work is bounded in bytes, not seconds.
- No digital signatures: case authenticity remains out of scope.
- Mach-O symbol tables, executable carving and more archive formats remain
  V0.2 work.
