# ADR-014 — Parser Provenance in the Detection MVP

**Status:** Accepted for V0.4.0 MVP specification freeze.
**Decision area:** honest representation of parser/extractor provenance; not equating `TOOL_VERSION` with parser version.

## Context

Source inspection shows `BinaryAnalysis` (`crates/binary-analysis/src/model.rs`) has `artifact_sha256`, `format`, `pe/elf/macho`, `sections`, `imports`, `exports`, `strings`, `indicators`, `diagnostics`, but **no independent parser version/schema version field/constant**. `TOOL_VERSION` (`crates/core/src/version.rs`) is `env!("CARGO_PKG_VERSION")`, currently `0.2.0` from workspace package version, shared by crates. `EvidenceRecord` carries `tool_version`; detection feature model will have its own version. Current parser behavior has fixed caps/some silent limits; detection feature extractor derives availability/unknown reasons conservatively.

## Options considered

1. Treat `TOOL_VERSION` as Parser Version / put `TOOL_VERSION` in `parser_version` field — rejected: conflates tool/crate version with parser behavior, misleading provenance.
2. Fabricate parser version strings or add fake fields — rejected: violates honesty/no invented capabilities.
3. Add independent parser version field/constant now to `binary-analysis`/reports — deferred/outside MVP; would require source/report compatibility design and tests, and current task forbids source/report changes.
4. MVP records `tool_version` (existing `TOOL_VERSION`), explicit `feature_model_version`, parser module identity (`pe`/`elf`/`macho`), and explicit `parser_version: null` + `parser_provenance_status: NOT_INDEPENDENTLY_VERSIONED`; feature provenance/evidence/documentation state limitation; proposed future parser versioning ADR outside MVP unless direct necessity — **Selected**.

## Decision

- Detection `FeatureProvenance` includes:
  - `source_component: "layertrace-binary-analysis"` (MVP), `source_format` (`PE`/`ELF`/`MACH_O`), `parser` module label (`pe`/`elf`/`macho`), `tool_version` = existing `TOOL_VERSION` (`0.2.0` currently), `feature_model_version` = `layertrace.detection.features.v1`, `source_layer` = `ROOT_BINARY_ANALYSIS`, `raw_or_derived`, `transformation`, `reproducible`;
  - `parser_version: null` in MVP and `parser_provenance_status: "NOT_INDEPENDENTLY_VERSIONED"` explicitly present in every feature provenance/finding metadata/documentation; never fill parser_version with a fabricated value.
- Evidence records carry existing `tool_version`; their canonical description states source format/parser/feature-model version; no parser version invented.
- Detection report `engine_version`/`rule_set_version`/`feature_model_version` are independent and explicit; `tool.version` in report remains existing `ToolInfo`.
- Documentation/schema (`DETECTION_FINDING_SCHEMA`/closure docs) states parser version limitation; no claim of independent parser-version reproducibility.
- Future: if parser behavior evolves/needs independent provenance, add an explicit parser version/schema field/constant via a separate ADR/phase with additive compatibility tests (old report seals must remain valid); until then current limitation remains documented.

## Rejected alternatives / consequences / risks

- Claiming `TOOL_VERSION` is Parser Version would misstate provenance; adding parser version now exceeds scope/source freeze. Consequences: users/auditors see parser version unavailable explicitly; detection results still reproducible for same tool build/feature model/parser input (same binary/tool version); changes in parser code require tool version/feature-model version bump/review until dedicated version exists. Risk of overclaiming reproducibility across differing parser builds without independent version; mitigated by explicit status/limitations and future ADR requirement.

## Revisit conditions

- Add independent parser versioning when parser features/caps change independently or external evidence/audit requires exact parser provenance; must preserve historical report compatibility/additive schema; do not retrofit fake values into old reports.
