# Roadmap

## V0.2.0 (delivered on `feature/v0.2-evidence-graph`)

- Deterministic, provenance-first **Evidence Graph Intelligence** over sealed
  `CaseReport` facts: typed nodes/edges, content-derived SHA-256 IDs, clamped
  limits, bounded validation and queries, versioned JSON export and the
  `layertrace graph` CLI (`build`, `validate`, `show`, `trace`, `export`).
  See [V0.2-GRAPH.md](V0.2-GRAPH.md).

## V0.2.x validation (delivered)

- Security validation, Linux/Windows validation closure, extended fuzzing
  campaigns, independent coverage and instrumentation hardening, each with
  evidence bundles under `artifacts/`.

## V0.3.x Similarity (delivered)

- Binary Similarity Intelligence: exact identity plus explainable structural
  fingerprints, pairwise comparison, bounded corpus search, graph-attached
  similarity facts, large-corpus validation and memory engineering.

## V0.4.0 Detection (Stage 0+1 delivered, integration remaining)

- Deterministic detection rule model and validation core, three-valued logic,
  missing-data model and deterministic findings. Approved MVP rules are
  non-active.
- Remaining: analyzer/evidence/report integration, rule activation policy,
  and the V0.4.0 release cut (including the workspace version bump).

## Remaining from V0.2.x

- More container formats: 7-Zip, RAR (via optional pure-Rust parsers), XZ, Zstd,
  Bzip2, and ISO/OVB images.
- Executable carving from overlays and embedded containers, with the same
  content-addressed store and depth limits.
- Mach-O symbol tables, code-signing blob parsing, and fat-binary analysis of
  every architecture (not just the first).
- ELF dynamic symbol versioning, RELRO/NX/PIE hardening summary.
- PE resources, TLS callbacks, debug directory, delay imports, .NET metadata.
- JSON limits file and per-case configuration recorded in the report.
- Parallel artifact analysis with deterministic result ordering.
- Optional SQLite case index for very large cases.

## Later

- HTML/PDF report renderers on top of the JSON schema.
- GUI front-end reusing `layertrace-analyzer`.
- Evidence import/merge across cases.
- Signed cases are available since 0.1.2 (`sign`, `verify --trusted-key`);
  hardware-backed keys and key rotation are future work.

Non-goals remain: executing samples, dynamic analysis, and automatic malware
verdicts.
