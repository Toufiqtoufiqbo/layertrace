# Roadmap

## V0.2.0 (delivered on `feature/v0.2-evidence-graph`)

- Deterministic, provenance-first **Evidence Graph Intelligence** over sealed
  `CaseReport` facts: typed nodes/edges, content-derived SHA-256 IDs, clamped
  limits, bounded validation and queries, versioned JSON export and the
  `layertrace graph` CLI (`build`, `validate`, `show`, `trace`, `export`).
  See [V0.2-GRAPH.md](V0.2-GRAPH.md).

## V0.2.x (remaining)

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

## V0.3+

- HTML/PDF report renderers on top of the JSON schema.
- GUI front-end reusing `layertrace-analyzer`.
- Evidence import/merge across cases.
- Signed cases are available since 0.1.2 (`sign`, `verify --trusted-key`);
  hardware-backed keys and key rotation are future work.

Non-goals remain: executing samples, dynamic analysis, and automatic malware
verdicts.
