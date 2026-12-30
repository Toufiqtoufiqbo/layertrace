# ADR-011 — Historical Compatibility and Re-evaluation

**Status:** Proposed
**Decision area:** historical report/graph/evidence compatibility and re-evaluating old reports (decision 12).

## Context

Existing historical reports (`layertrace.report.v1`, optional `memory`/`graph`), evidence IDs (`EvidenceRecord::computed_id`), graph schema `layertrace.graph.v1`, similarity documents/snapshots, and signed cases are verified by independent scripts and tests. `CaseReport` seal covers all serialized fields; optional fields absent re-serialize absent preserving old seals. Old reports lack detection results and lack derived-layer binary analysis. Rule evolution must not alter old report meaning.

## Options considered

1. Rewriting/migrating old reports to include detections in place — rejected: destroys seals/signatures and historical meaning.
2. Adding required fields/enum changes/non-optional fields to report/evidence/graph v1 — rejected: breaks old serialization/IDs/verification.
3. Keep historical documents immutable; add optional `CaseReport.detections` (`serde(default, skip_serializing_if="Option::is_none")`), additive `EvidenceType::DetectionFeature`, reuse graph v1 types; old reports without detections mean “not evaluated by detection engine”; re-evaluation creates new standalone/new-case output referencing source report hash/versions — **Selected**.
4. Bumping report schema to v2 immediately — deferred/unnecessary for additive optional payload; future breaking changes require explicit versioned rules.

## Selected option

- **Old reports:** `detections` absent → `None`; re-serialization omits field; seals/signatures verify as before; `verify_case` behavior for legacy reports unchanged; `AnalysisLimits` untouched; old `EvidenceRecord` IDs/formula untouched; old graph schema/IDs unchanged.
- **New reports:** optional sealed `detections`; new feature evidence uses additive `DETECTION_FEATURE` enum variant; graph embeds detection findings using existing `BINARY_FINDING`/`EVIDENCE`/edges; new report verification extends to detection schema/IDs/evidence refs and exact graph rebuild.
- **Old binaries reading new reports:** must fail closed due unknown fields/variant; no silent dropping of detection payload. Documented compatibility direction is new tool verifies old reports; old tool is not promised to verify new detection reports.
- **Re-evaluation:** future library/CLI reads a sealed historical report (verifies seal/artifacts first), evaluates binary analyses with current rule set into a **new output document** (or new case) that records source reference: source case ID, report integrity hash, source tool/schema versions, new engine/rule-set/feature-model versions; historical `report.json`, `report.sig.json`, artifacts unchanged. No in-place migration.
- **Rule versions:** old rule definitions retained (Deprecated/archive) for tests/historical reproducibility; reports store engine/rule-set/rule/feature-model versions; meaning of old finding version never changed.
- **Graph schema evolution:** only additive reuse in v1 MVP; any future dedicated detection node/relationship types require `layertrace.graph.v2` with v1 preservation, never mutate v1 IDs/schema.

## Rejected alternatives and reasoning

- In-place migration/rewrite breaks seals/signatures and provenance; required new fields break old reports; mutating evidence/graph hash formulas invalidates historical IDs. Additive optional + standalone re-evaluation preserves history and enables new results.

## Consequences / risks

- Old reports cannot be assumed to have detection results; CLI/report must say “not evaluated” and distinguish from no matches.
- New `EvidenceType` variant means old parsers fail on new reports; documented fail-closed direction; verification tests must cover both old report verification and new report verification.
- Re-evaluation output needs clear source identity/provenance fields (covered in schema/roadmap); dependency on source report integrity check before evaluation.
- Risk of future schema drift; mitigate with compatibility tests using historical fixtures/manifests (existing v032/v033/graph tests + artifacts) and manifest checks in future phases.

## Revisit conditions

- Any future breaking report/graph/detection schema change requires explicit versioned design/ADR with migration/re-evaluation policy; never silently reinterpret old fields or evidence IDs.
