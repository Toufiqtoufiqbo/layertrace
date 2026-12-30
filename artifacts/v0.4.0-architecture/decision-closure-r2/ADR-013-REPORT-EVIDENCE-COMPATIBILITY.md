# ADR-013 — Report, Evidence, and Graph Compatibility for Detection

**Status:** Accepted for V0.4.0 MVP specification freeze; implementation deferred to future Phase 3 with mandatory compatibility tests.
**Decision area:** `EvidenceType::DetectionFeature`, optional `CaseReport.detections`, signatures/seals, and graph v1 integration.

## Context

Existing old reports are sealed with SHA-256 over compact JSON with `integrity.value=""`; optional fields `memory` and `graph` were added with `#[serde(default, skip_serializing_if = "Option::is_none")]` preserving old reserialization/seals. Detached Ed25519 signatures sign compact canonical report bytes including stored integrity value. Evidence IDs are content-derived from existing fields/enum strings; old reports/evidence IDs must remain valid. Graph v1 is fixed with content-derived IDs and exact rebuild verification in `verify_case`. Similarity already reuses existing `BINARY_FINDING`/`INDICATOR`+metadata to avoid graph schema changes. No historical signed fixture is committed currently; actual historical report fixtures exist (`legacy_v011/case-011`, `audit/legacy-cases/case-011`, `case-012`).

## Options considered

1. Create a parallel detection evidence store / new graph schema / required report fields — rejected: breaks single evidence contract/historical seals/signatures/graph v1, fragments verification.
2. Add optional `CaseReport.detections: Option<DetectionReport>` with `#[serde(default, skip_serializing_if="Option::is_none")]` after `graph` before `integrity`; add only `EvidenceType::DetectionFeature`; reuse existing graph v1 nodes/edges — **Selected**, conditional on actual historical tests in Phase 3.
3. Add a separate sealed detection document/sidecar (versioned) linked to report hash — **Fallback** if optional-field compatibility tests fail; no historical report mutation.
4. Bump report schema to v2 immediately — deferred/unnecessary for additive optional payload; breaking changes require explicit versioned plan.

## Decision

- **Evidence:** add only `EvidenceType::DetectionFeature` (`"DETECTION_FEATURE"`) in future Phase 3; existing 13 variants, `EvidenceRecord` fields, `computed_id()` formula/domain/field order unchanged. Reuse existing evidence records when semantically identical (`artifact.format` -> `BINARY_FORMAT`; `macho.encrypted true` -> existing `encrypted_binary` `PACKING_INDICATOR` when present); otherwise create one deterministic idempotent `DetectionFeature` record per evaluated feature observation; no unused feature evidence, no per-rule duplicate evidence, no evidence for NOT_APPLICABLE/no-observation.
- **Report:** optional `CaseReport.detections` field placed after `graph`, before `integrity`, serde default/skip-none; old reports `None` omitted and re-serialize identically; new reports covered by seal/signature; `CaseReport.schema_version` remains `layertrace.report.v1`; detection schema independent `layertrace.detection.report.v1`; `AnalysisLimits` untouched.
- **Signatures/seals:** design-level proof holds only if old parsed/serialized canonical bytes remain identical; mandatory Phase 3 tests on actual historical report files (`legacy_v011/case-011`, `audit/legacy-cases/case-011`, `case-012`) verify integrity/verify_case/byte equality; build a frozen signed correctness fixture from actual historical report bytes + fixed test key (since no historical signature file is committed) before enabling field; verify new reports signed/sealed with detections; tampering detections must fail seal/signature. If any test fails, **stop and use versioned separate detection document fallback**, not silent field changes/re-signing historical files.
- **Graph v1:** keep `layertrace.graph.v1`; feature evidence = existing `EVIDENCE` nodes; detection findings = existing `BINARY_FINDING` with `finding_type=INDICATOR`, metadata `finding_subtype=detection_finding` + bounded rule/status/class/severity/version/counts; existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges; no new node/relationship types/schema bump. `graph_bridge`/`verify` future include detection facts from sealed report; old reports detections None produce identical graph/checks. Full condition detail in report; graph metadata bounded by GraphLimits. New dedicated graph v2 node types deferred.

## Rejected alternatives

- Required report field/parallel evidence/new graph schema immediately: breaks historical compatibility/verification and violates single evidence store.
- Silent migration/overwrite old reports/signatures: rejected.
- Claiming old signed compatibility without actual tests: rejected; design proof conditional and tested in Phase 3.

## Consequences / risks

- New evidence enum variant means old binaries fail closed on new reports; documented compatibility direction is new tool reads old/new, old tool not promised new detection reports.
- Optional field changes serialization only for new reports; risk of accidental field-order/serializer change mitigated by actual-file canonical-bytes tests and fallback.
- Graph metadata/limits pressure and `graph_limits_for_report` count update required Phase 3; verify exact graph rebuild must include detection facts; no silent graph mismatch.

## Revisit conditions

- If synthesized signed fixture or actual-file tests fail, switch to separate versioned detection document fallback (own seal/signature/reference to report hash) and record ADR amendment.
- Any graph schema change requires separate graph v2 ADR preserving v1; never mutate old graphs.
