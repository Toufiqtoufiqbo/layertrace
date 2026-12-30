# ADR-005 — Rule Versioning and Historical Compatibility

**Status:** Proposed
**Decision area:** version identities and historical behavior for rules/engine/results.

## Context

Existing report/graph/evidence/similarity artifacts are versioned and sealed; old cases must remain verifiable and old reports/graphs must not change meaning. Detection rules may evolve; a changed rule must not silently change what an old report means. Existing `TOOL_VERSION` is workspace package version (`0.2.0` today), shared across crates, so it is not sufficient alone to identify detection engine/rule set/parser behavior.

## Options considered

1. **Single tool version only** — too coarse; cannot identify rule set/evaluator/feature model changes; rejected.
2. **Mutable rules under same ID/version with changelog** — silently changes historical meaning; rejected.
3. **Separate immutable identifiers: stable Rule ID + monotonically incremented Rule Version + Rule Set Version + Engine Version + Feature Model Version + Detection Result Schema Version; old rule versions retained for re-evaluation/tests** — **Selected** (with per-parser version identified as a separate future additive gap).
4. **Bump whole report schema on every rule change** — unnecessary and breaks historical format stability; rejected.
5. **In-place migration/rewriting old reports with new rules** — destroys historical artifact meaning; rejected; re-evaluation must create new output referencing source report.

## Selected option

- **Rule ID**: stable immutable identifier (`LT-<CATEGORY>-<digits>` proposed); never reused for a different conceptual observation.
- **Rule Version**: integer (starts 1) incremented on any semantic/metadata change affecting interpretation (predicate/operator/expected values/severity/finding_class/supported formats/required features/evidence requirements/provenance rationale). Any changed rule produces a different rule version and therefore different `finding_id` (engine/rule-set versions included in canonical finding ID).
- **Rule Set Version**: constant identity of active static set (e.g., `layertrace.ruleset.v040.1`), included in every finding/report; rules statements and validation diagnostics deterministic.
- **Engine Version**: `DETECTION_ENGINE_VERSION` identifies evaluation/result behavior implementation; included in report/findings and canonical IDs.
- **Feature Model Version**: `DETECTION_FEATURE_MODEL_VERSION` identifies feature keys/availability/provenance mapping; included in report. Per-parser version is currently not present in `BinaryAnalysis`; MVP records `TOOL_VERSION` + feature model version and documents the gap; adding dedicated parser version metadata is a roadmap item (must be additive/compatible, not fabricated now).
- **Detection Result Schema Version**: `layertrace.detection.report.v1` independently versioned; `CaseReport.schema_version` remains `layertrace.report.v1` for optional additive field following existing `memory`/`graph` precedent; any breaking report change requires explicit new schema/version rules.
- **Historical rule versions**: retained in code/registry (`DEPRECATED`/archived, not active for new scans) so old rule definitions and tests remain reproducible; historical reports keep their embedded versions/meaning unchanged.
- **Re-evaluation**: `evaluate_report`/future CLI reads a sealed report, verifies/seals source report identity (case id/report integrity hash/tool version) and writes a **new** result document (proposed output file or new case) with current engine/rule-set versions and reference to source; it never overwrites/modifies historical `report.json`, signature, or artifacts. Absence of `detections` in old reports means “not evaluated by detection engine”, not “no matches”.
- **Compatibility**: old reports verify unchanged (optional field absent re-serializes absent; evidence IDs old formula unchanged; graph schema v1 unchanged); new reports embed versions and are covered by seal/signature; old binaries fail closed on unknown new fields/variants rather than silently dropping detection results.

## Rejected alternatives and reasoning

- Tool version alone cannot express rule-set changes; in-place rewrites destroy historical meaning; immutable versioned identities + new outputs satisfy reproducibility/auditability with minimal complexity.

## Consequences

- Any rule change requires code version bump + review + tests + documentation; static Rust representation supports this naturally.
- Finding IDs change when engine/rule-set/feature-model/rule version or conditions/evidence change; deterministic/stable for identical versions/inputs.
- Old rules retained add small code/test maintenance; justified for historical reproducibility.
- Old reports have no detections; CLI/report must clearly show “not evaluated” rather than safe/no findings.

## Risks

- Version inflation/mistakes; mitigate with tests asserting rule metadata/version constants and snapshot IDs.
- Feature model/parser version mismatch could make old rule interpretation unclear; require `RuleCompatibility` validation and documented parser-version gap; add parser-version metadata in Phase 3 if approved.
- Optional report field pattern means old binaries can't parse new reports; ensure fail-closed (unknown enum/fields) and documented; never promise old binary compatibility with new detection reports.

## Revisit conditions

- If dedicated parser/extractor version fields are added to `BinaryAnalysis`/evidence, update detection provenance/compatibility tests; preserve old report seals via additive optional fields.
- If report schema must change (e.g., graph v2/detection node types), issue a new schema version with explicit migration/re-evaluation rules; never mutate old reports.
