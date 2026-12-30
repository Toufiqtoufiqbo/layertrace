# ADR-004 — Evidence Integration and Graph Mapping

**Status:** Proposed
**Decision area:** how Detection Findings map to Evidence Ledger and Investigation Graph (covers evidence mapping and graph integration decisions).

## Context

Existing `EvidenceLedger` is append-only/content-addressed and already used by all analysis findings; `InvestigationGraph` is deterministic/provenance-first with fixed `layertrace.graph.v1` node/relationship enums and content-derived IDs. `CaseReport.graph` is sealed and verified by exact rebuild from report. Similarity integration already reuses existing `BINARY_FINDING` (`INDICATOR`) nodes with metadata subtype and existing edges, preserving graph schema v1. Detection must link every finding to audit evidence and appear in graph/report without breaking historical reports/evidence IDs or creating a parallel evidence system.

## Options considered

1. **New parallel detection evidence store** — rejected; violates single-contract evidence, splits verification/trace, duplicates IDs/verification, breaks `verify_case` story.
2. **Modify existing `EvidenceRecord` with many new required structured fields** — rejected for MVP: changes historical ID/hash/serialization semantics and report/graph compatibility; bigger blast radius.
3. **Reuse existing `EvidenceLedger` with one additive `EvidenceType::DetectionFeature` variant + feature evidence records; put structured condition/predicate/provenance in sealed `DetectionReport` referencing evidence IDs** — **Selected** for MVP.
4. **Graph: add new node types `DetectionRule`, `DetectionFinding`, `FeatureEvidence` and new relationship types immediately** — rejected for MVP: breaks graph schema v1/IDs/old parsers/verifiers; `FeatureEvidence` duplicates `EVIDENCE`; `DetectionRule` unnecessary per-finding node; dedicated node types deferred to a future `graph.v2` only if typed queries require.
5. **Graph: reuse existing `BINARY_FINDING` (`INDICATOR` + metadata `finding_subtype=detection_finding`) + existing `EVIDENCE` nodes + existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges** — **Selected** for MVP; mirrors similarity precedent; no schema change.
6. **Report placement:** optional `CaseReport.detections` field (`serde(default, skip_serializing_if="Option::is_none")`) inside sealed report vs sidecar document. Selected optional field for scan integration so graph rebuild/verify can reconstruct detection facts; standalone re-evaluation can write a separate new document without modifying historical report.

## Selected option

- Add `EvidenceType::DetectionFeature` (serialized `DETECTION_FEATURE`) as an additive enum variant. Existing variants/IDs untouched. Feature evidence records use existing fields (`artifact_sha256`, `evidence_type`, bounded `description`, `detection_method`, `confidence` from existing `Confidence`, optional `source_offset`, `parent_evidence_id` linking to root/format evidence where available, `tool_version`).
- Create feature evidence once per artifact/feature key (idempotent via ledger) before rule findings rely on it; condition results reference `evidence_id`; findings carry sorted unique `evidence_ids`; `NOT_APPLICABLE` entries do not fabricate observations; ledger capacity failure -> EVALUATION_FAILED/PARTIAL, never MATCH without evidence.
- Structured facts (`FeatureProvenance`, actual value, operator/expected, availability/reason, rule/engine versions) live in `DetectionReport`/`DetectionFinding` inside the sealed report; no second evidence store.
- Extend analyzer graph bridge/`GraphBuilder` (Proposed neutral `DetectionFindingFact` + builder method) to add `BINARY_FINDING` nodes (existing `INDICATOR` type, bounded metadata including `finding_subtype=detection_finding`, rule/status/class/severity/versions/counts), `SUPPORTED_BY` edges for each evidence ID, `ANALYZED_BY`/`LOCATED_IN` edges to artifact, reusing existing graph node/edge computation. Graph schema remains `layertrace.graph.v1`.
- `verify_case`/`verify_evidence_graph` extended in future phase to validate detection schema/IDs/evidence refs and rebuilt graph equality; old reports (`detections=None`) behavior unchanged.
- Report placement: optional `CaseReport.detections: Option<DetectionReport>` (Proposed), sealed by existing integrity/signature; no changes to `AnalysisLimits`; old report seals preserved.

## Rejected alternatives and reasoning

- Parallel evidence: violates maintainability/contract and verification.
- New graph node types in v1: breaks historical graph schema/IDs/validation/export; `FeatureEvidence` is redundant with existing `EVIDENCE`.
- Invasive `EvidenceRecord` changes: risky for historical evidence IDs; MVP structured facts fit in sealed detection report referenced by evidence ID. If structured ledger queries become necessary, add optional fields/versioned schema preserving old computed IDs (revisit condition).

## Consequences

- Feature evidence descriptions/metadata must be canonical/bounded to keep evidence IDs deterministic and report size bounded; parser-version gap currently recorded as `TOOL_VERSION` + feature-model version.
- Condition/evidence count consumes existing `max_evidence_records` and graph limits (`max_nodes/max_edges/max_metadata_entries` default 64); detection limits must bound findings/evidence refs so reports/graphs fit.
- Old graphs/evidence IDs remain valid; old binaries reading new reports fail closed on new evidence variant/fields rather than silently ignoring detections.
- New `EvidenceType` variant is a source change deferred to Phase 3; no source is changed now.

## Risks

- Evidence capacity exhaustion partway through detection; mitigated by explicit PARTIAL/EVALUATION_FAILED and no unlinked MATCH, plus `max_findings`/ref limits.
- Graph metadata overflow due too many fields; keep condition detail in report, bounded summary metadata in graph; `graph_limits_for_report` must count future detection nodes/edges.
- Mapping conflict with existing root/format evidence parents; use deterministic parent selection (root evidence for artifact or binary format evidence when available, else None with note) and never forward parent references.

## Revisit conditions

- Revisit new dedicated graph node types only if graph queries/validation need typed detection fields beyond metadata and existing `EVIDENCE`/`BINARY_FINDING` representation; must introduce `layertrace.graph.v2` with v1 compatibility, never mutate v1.
- Revisit structured `EvidenceRecord` fields only with a versioned additive scheme that preserves historical evidence IDs and verification.
