# ADR-009 — Parser and Feature Ownership

**Status:** Proposed
**Decision area:** who parses raw bytes, who owns structured features, and how feature availability/version provenance is represented (decision 10).

## Context

Existing `layertrace-binary-analysis` owns raw parsing of PE/ELF/Mach-O into `BinaryAnalysis` (`PeInfo`/`ElfInfo`/`MachOInfo`, common `SectionInfo`, imports/exports, strings, indicators, diagnostics). It has fixed parser caps and some gaps/silent caps; no per-parser version constant exists. `layertrace-similarity` owns its own normalized fingerprint/feature representation (`Fingerprint`) separate from detection needs and must not depend on detection. Analyzer currently runs binary analysis only on root executables, not derived archive layers.

## Options considered

1. Add detection logic/rule features inside `layertrace-binary-analysis` — violates parser independence and grows parser with detection semantics; rejected.
2. Put feature extraction in `layertrace-analyzer` — mixes reusable deterministic extraction/evaluation with filesystem/case orchestration; harder to test; rejected.
3. `layertrace-detection` owns a pure **feature extraction layer** over existing `BinaryAnalysis` + artifact metadata (`FeatureKey`, typed values, availability/reason, completeness, provenance), while `binary-analysis` remains the sole byte parser; `analyzer` owns artifact/layer orchestration and evidence/graph bridges; **Selected**.
4. Reuse similarity `Fingerprint` as detection features — couples engines, features normalized for similarity not detection semantics, and `Fingerprint` requires bytes/fingerprint flow; rejected for MVP.
5. Add new extractors to binary-analysis for every missing category now (PE resources/TLS, ELF hardening, Mach-O symbols/fat-all) — deferred; requires parser work/tests/limits and is outside MVP; must be scheduled separately and not hidden.

## Selected option

- `layertrace-binary-analysis` owns raw parsing (`analyze`), parser caps/diagnostics, and remains independent of detection/evidence/graph/analyzer.
- `layertrace-detection` owns feature mapping/model/version: deterministic extraction of `FeatureObservation`s from `BinaryAnalysis` + artifact metadata; format-specific keys/semantics documented in `FORMAT_FEATURE_COMPATIBILITY_MATRIX.csv`; availability derived conservatively from parser fields/diagnostics/known gaps; derived features transparent/versioned.
- `layertrace-analyzer` owns root input scanning, artifact/layer metadata, evidence ledger recording (via future detection bridge), report sealing, graph embedding; in MVP detection features come from root `BinaryAnalysis` only.
- **Parser version provenance:** current `BinaryAnalysis` has no parser version; `TOOL_VERSION` is shared crate/package version `0.2.0`. MVP provenance records `source_component`, `parser` (`pe`/`elf`/`macho`), `parser_version = TOOL_VERSION` with explicit documented limitation, plus `feature_model_version`. Adding dedicated parser version metadata (optional/additive or constant) is a planned Phase 3/roadmap item before claiming independent parser-version reproducibility; not fabricated in this design.
- **Derived-layer gap:** extracted child artifacts are stored/layered but not binary-analyzed. This is a kernel gap; MVP scope is root binaries only. Extending binary-analysis/features to derived layers requires reading stored bytes/layer context, evidence/graph mapping, limits and tests in a separate future phase; no claim of archive-child detection until then.

## Rejected alternatives and reasoning

- Parser dependence on detection would create cycles and contaminate parsing/fingerprinting/similarity.
- Analyzer-owned feature logic reduces testability/reusability and blurs ownership.
- Reusing similarity fingerprints for detection hides semantic differences and expands dependence.
- Pretending parser version exists or equating normalized similarity features with raw detection features would misstate provenance.

## Consequences

- No `binary-analysis` source changes needed for MVP feature extraction beyond consuming existing public types (except potentially additive parser-version metadata in a later approved phase).
- New feature extractor must encode availability/completeness carefully for parser caps/silent gaps; compatibility matrix is the contract.
- Future parser improvements (PE resources/TLS, ELF hardening, Mach-O symtab/all fat arch, derived layers) extend parser/feature pipeline in separate phases with fuzzing/limits/evidence tests; they must not silently change existing feature semantics (version bump).

## Risks / revisit conditions

- Parser silent caps could make derived features wrong if extractor assumes completeness; mitigate with explicit availability rules, compatibility matrix, tests for each diagnostic/cap, and conservative UNKNOWN defaults.
- If parser-version metadata addition changes existing report serialization, must be additive optional/skip-none preserving old seals; revisit in Phase 3.
- Revisit derived-layer strategy if detection must cover archive-contained executables; do not claim coverage before implementation.
