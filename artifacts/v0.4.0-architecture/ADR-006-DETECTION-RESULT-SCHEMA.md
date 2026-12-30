# ADR-006 — Detection Result Schema and Status Semantics

**Status:** Proposed
**Decision area:** shape and semantics of detection result/finding records (decision 4 of the required architecture decisions).

## Context

Detection results must answer what matched, which conditions/evidence proved or contradicted it, what data was missing, whether the result is a suspicious indicator vs structural observation, which rule/engine/rule-set versions produced it, and whether analysis was complete/partial. It must not encode malware verdicts, percentage confidence, or safe-file claims. Existing case report schema is sealed JSON with ordered structs/BTreeMap; graph verification rebuilds from report.

## Options considered

1. Only a flat list of matched rule IDs/names — insufficient for condition/evidence/unknown/version traceability; rejected.
2. Percentage confidence/severity merged into one score — rejected (probabilistic/confidence ambiguity; severity ≠ probability).
3. Richer result record with separate status, finding class, severity, evidence strength, completeness, condition results, evidence refs, versions, optional evaluation error; optional sealed report embedding — **Selected**.
4. Separate standalone detection file only (not in `CaseReport`) — rejected for default scan/graph integration/verification because embedded graph must be reconstructible from sealed report; standalone re-evaluation output is still allowed as a new document.

## Selected option

`DetectionReport` + `DetectionFinding` + `ConditionResult` schema as specified in `DETECTION_FINDING_SCHEMA.md`:

- separate `FindingStatus` (`MATCH`, `NO_MATCH`, `INDETERMINATE`, `NOT_APPLICABLE`, `EVALUATION_FAILED`), `finding_class` (`STRUCTURAL_OBSERVATION`, `SECURITY_OBSERVATION`, `SUSPICIOUS_INDICATOR` reserved), `severity` (triage priority `INFO`..`HIGH`), `evidence_strength` (existing `Confidence` enum, support level), `analysis_completeness` (`COMPLETE`/`PARTIAL`);
- per-condition result with feature key, predicate/expected value, availability/reason, actual value, truth result, feature provenance, evidence ID; matched/unmatched/unknown counts derived from canonical results;
- finding ID content-derived deterministic; no timestamp/path/elapsed/float;
- report-level evaluation summary/rule summaries/rule diagnostics/not-evaluated bounded disclosure; complete/partial/failed and stop reasons explicit;
- `CaseReport.detections` optional sealed field proposed; old reports absent = not evaluated.

## Rejected alternatives and reasoning

- Status-less/score-based schema loses UNKNOWN/NO_MATCH/N/A/evaluation failure separation and is easily misread as safe/malicious.
- Duplicating matched/unmatched/unknown arrays risks inconsistency; condition results are canonical and counts/grouping derived.
- A “safe”/“malware” verdict field is explicitly rejected.

## Consequences / risks

- More verbose findings/conditions; bounded by limits/evidence caps and noted in resource design.
- Code changes deferred to Phase 1/2/3; no current source changed.
- Risk of rule prose/severity implying maliciousness; mitigated by finding_class/severity policy, tests, CLI explicit non-safe wording and review.

## Revisit conditions

- Revisit schema only with `layertrace.detection.report.v2` rules if new evidence/status types are needed; never mutate old report meanings.
