# LayerTrace V0.4.0 — Detection Finding and Result Schema

Status: **Proposed** schema for V0.4.0. No source or report schema is changed in this phase. Names are design identifiers in the proposed `layertrace-detection` crate and future analyzer bridge.

## 1. Reporting placement and compatibility

Recommended placement: an **optional** field on `CaseReport` (Proposed):

```text
CaseReport.detections: Option<DetectionReport>   // serde(default, skip_serializing_if = "Option::is_none")
```

Properties:

- Historical `CaseReport` JSON has no `detections` field; new deserialization yields `None` and re-serialization omits it → historical report seals remain byte-for-byte valid.
- New reports carry `detections` inside the sealed JSON, so the SHA-256 seal and optional Ed25519 signature cover rule/engine versions, findings, condition results, evidence references, and evaluation completeness.
- `CaseReport.schema_version` can remain `layertrace.report.v1` for additive optional fields following the existing `memory`/`graph` precedent; the detection payload has its own independent schema version. A future major report schema bump is allowed only with explicit versioned rules, never silent in-place migration.
- `AnalysisLimits` is already serialized inside old report seals; **do not** add detection limits there. Detection limits are recorded inside `DetectionReport.limits`.
- Existing `EvidenceType` is a closed enum; adding `DetectionFeature` (Proposed) is additive for new reports, while old reports still contain only old variants and old evidence IDs remain unchanged. Old binaries reading new reports must fail closed, not silently treat detections as absent.
- Old reports without `detections` must never be interpreted as “detection evaluated and no findings”; their status is “not evaluated by detection engine” (absence of field).

## 2. Top-level `DetectionReport` fields

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `schema_version` | string | yes | `layertrace.detection.report.v1` (Proposed) |
| `engine_version` | string | yes | `layertrace.detection.engine.v1` (Proposed) |
| `rule_set_version` | string | yes | Identity of active static rule set, e.g. `layertrace.ruleset.v040.1` |
| `feature_model_version` | string | yes | `layertrace.detection.features.v1` (Proposed) |
| `limits` | `DetectionLimits` | yes | Applied limits (rules, conditions, depth, findings, evidence refs, work, memory, deadline, check interval) |
| `evaluation` | `DetectionEvaluationSummary` | yes | Completeness/stop reason/counts/limits used; never omitted |
| `rule_summaries` | `RuleSummary[]` | yes | One deterministic summary per declared rule (valid/invalid/deprecated, evaluated counts, not-evaluated counts) |
| `rule_diagnostics` | `RuleDiagnostic[]` | yes | Invalid/disabled/incompatible rule diagnostics with deterministic codes; empty if valid |
| `findings` | `DetectionFinding[]` | yes | Deterministic rule-evaluation results; may be empty while evaluation status explains why |
| `not_evaluated` | `NotEvaluatedRecord[]` | yes | Bounded disclosure of rule/artifact pairs not evaluated due to limits/deadline/caps; exact remaining count in summary; may be truncated with explicit flag |

All arrays and maps use deterministic ordering; no `HashMap`, no timestamp, no path, no elapsed time in the detection report.

## 3. `DetectionFinding`

Each finding represents **one `(artifact_sha256, rule_id, rule_version)` evaluation result** (Proposed). It carries everything needed to answer the eight detection questions.

| Field | Type | Meaning |
|---|---|---|
| `finding_id` | string | `df-` + 64 lowercase hex SHA-256; content-derived from canonical finding fields (domain `layertrace.detection.finding.v1`), excluding `finding_id`; deterministic/tamper-evident |
| `artifact_sha256` | string | Lowercase 64-hex SHA-256 of the affected artifact (content identity; paths are derived from `CaseReport.files/roots/layers` by CLI) |
| `artifact_format` | enum | `PE`, `ELF`, `MACH_O` (or `UNSUPPORTED` only if evaluation records N/A; MVP findings on binary analyses) |
| `rule_id` | string | Stable rule ID |
| `rule_version` | u32 | Rule version used |
| `rule_name` | string | Human name from rule spec |
| `category` | enum | `STRUCTURAL_ANOMALY`, `IMPORT_EXPORT`, `ENTROPY_CONTENT`, `FORMAT_INTEGRITY`, `CROSS_EVIDENCE`, `SIMILARITY_CONTEXT` |
| `finding_class` | enum | `STRUCTURAL_OBSERVATION`, `SECURITY_OBSERVATION`, `SUSPICIOUS_INDICATOR` (MVP has no active suspicious indicators) |
| `severity` | enum | `INFO`, `LOW`, `MEDIUM`, `HIGH` — triage priority, **not** probability of maliciousness |
| `status` | enum | `MATCH`, `NO_MATCH`, `INDETERMINATE`, `NOT_APPLICABLE`, `EVALUATION_FAILED` |
| `finding_status_reason` | string/optional | Required for `NOT_APPLICABLE` (e.g., `FORMAT_NOT_SUPPORTED`, `RULE_SCOPE_EXCLUDED`) and `EVALUATION_FAILED` (stable code) |
| `evidence_strength` | enum | Reuses existing `Confidence` (`CONFIRMED`, `PROBABLE`, `UNVERIFIED`) as evidence support level; **not** a percentage and not severity |
| `analysis_completeness` | enum | `COMPLETE` or `PARTIAL` for this finding's evaluation (separate from rule status) |
| `engine_version` | string | Engine that executed the rule |
| `rule_set_version` | string | Active rule set identity |
| `condition_results` | `ConditionResult[]` | Canonical ordered results for all evaluated leaves (including unmatched and unknown; see §4) |
| `matched_condition_count` | u32 | Derived count of `result=TRUE` conditions |
| `unmatched_condition_count` | u32 | Derived count of `result=FALSE` conditions |
| `unknown_condition_count` | u32 | Derived count of `result=UNKNOWN` conditions |
| `evidence_ids` | string[] | Sorted unique evidence IDs supporting this finding (from condition results; required nonempty for MATCH/INDETERMINATE/NO_MATCH with evaluated observations) |
| `evaluation_error` | optional `{code, message}` | Present when status=`EVALUATION_FAILED`; distinguishes computation/extraction/evidence failure from logical UNKNOWN |
| `limits_note` | optional string/reason | Set when partial due to budget/limit; aligns with report stop reason |

### 3.1 Status definitions

| Status | Meaning | Does it mean file is malicious? | Does it mean file is safe? |
|---|---|---|---|
| `MATCH` | Rule condition root evaluated `TRUE` under three-valued logic with required evidence | No — rule observation only; depends on finding_class/severity | No |
| `NO_MATCH` | Rule condition root evaluated `FALSE` completely for applicable observations | No | **No** — file may still match other rules/unmodeled behavior |
| `INDETERMINATE` | Applicable rule evaluated with UNKNOWN conditions; root could not become TRUE/FALSE | No | No |
| `NOT_APPLICABLE` | Rule scope/format does not apply (format outside supported list, unsupported/non-binary input, or rule status not active for this run) | No | No |
| `EVALUATION_FAILED` | Internal/extractor/evidence failure prevented valid evaluation; error recorded | No | No |

`NO_MATCH`/`NOT_APPLICABLE`/empty findings must never be rendered as “clean” or “safe”. `INDETERMINATE` must never be rendered as malicious. Severity is not probability; evidence_strength is not severity; analysis_completeness is separate from all three.

## 4. `ConditionResult` and `FeatureProvenance`

### 4.1 `ConditionResult`

Each leaf predicate that was evaluated (or attempted until a limit) produces:

| Field | Meaning |
|---|---|
| `condition_path` | Deterministic AST path, e.g. `root.0.1` (used for stable sorting/explanation; no random IDs) |
| `feature` | Stable `FeatureKey`, e.g. `pe.entry_point_rva` |
| `operator` | Predicate operator and canonical expected value (bounded; type-matched) |
| `availability` | `PRESENT`, `ABSENT_CONFIRMED`, `UNKNOWN` |
| `availability_reason` | Required when UNKNOWN (closed reason enum); optional when absent |
| `actual_value` | Canonical typed value for PRESENT (integers/bool/enum/bounded set; entropy scaled integer); null/omitted for absent/unknown |
| `result` | `TRUE`, `FALSE`, or `UNKNOWN` (per truth tables) |
| `evidence_id` | Existing `EvidenceRecord.evidence_id` for the feature observation (required for evaluated conditions with observation evidence; omitted only for non-applicable/no-observation statuses) |
| `provenance` | `FeatureProvenance` below |
| `notes` | Bounded optional note; never raw input bytes/paths |

CLI/report can derive matched/unmatched/unknown condition lists by filtering `condition_results.result`; the schema does not duplicate them into three arrays (avoids inconsistency).

### 4.2 `FeatureProvenance`

| Field | Meaning |
|---|---|
| `artifact_sha256` | Artifact digest observed |
| `source_component` | `layertrace-binary-analysis` (MVP) or later extractor component name |
| `source_format` | `PE`, `ELF`, `MACH_O` (source parser format) |
| `parser` | `pe`, `elf`, `macho`, or `unsupported` |
| `parser_version` | Currently only `TOOL_VERSION` (`0.2.0` in workspace) + explicit note that dedicated parser version is not yet present; future additive parser version field/constant is a roadmap gap, not fabricated here |
| `feature_model_version` | `layertrace.detection.features.v1` |
| `source_layer` | `ROOT_BINARY_ANALYSIS` in MVP (derived layer analysis is unavailable today; future value `DERIVED_BINARY_ANALYSIS`) |
| `raw_or_derived` | `PARSED` (direct header/section value) or `DERIVED` (bounded deterministic calculation from parser facts, e.g., `pe.entry_point_in_parsed_section`) |
| `transformation` | Optional bounded description (e.g., `entropy_scaled_x10000`, `derived_from_pe_header_and_sections`); null for direct values |
| `reproducible` | Bool; true when extractor is deterministic with recorded versions/limits; false for any non-reproducible observation (must not be used in MATCH) |
| `availability` | Mirrors condition availability; reason is inside condition result/feature evidence |

Parser version gap note: current `BinaryAnalysis` has no `parser_version` field and `TOOL_VERSION` is the cargo package version (`0.2.0`), shared by all crates. V0.4 MVP records `TOOL_VERSION` + `feature_model_version` + `source_component`; adding an explicit parser version/schema metadata to `BinaryAnalysis` (additive optional field or version constant) is required before claiming independent parser-version provenance, and is scheduled in Phase 3/roadmap, not assumed present.

## 5. `DetectionEvaluationSummary`

| Field | Meaning |
|---|---|
| `status` | `COMPLETE`, `PARTIAL`, or `FAILED` |
| `stop_reason` | `null` when complete; otherwise `WORK_BUDGET`, `DEADLINE`, `MEMORY_BUDGET`, `MAX_FINDINGS`, `MAX_EVIDENCE_REFS`, `EVIDENCE_LEDGER_CAPACITY`, `MAX_NOT_EVALUATED`, `EVALUATION_ERROR` |
| `rules_total` | Declared rules in set |
| `rules_valid` | Rules passing validation |
| `rules_invalid` | Rules rejected with diagnostics |
| `rules_not_evaluated` | Valid active rules with zero evaluated artifact pairs |
| `artifacts_considered` | Unique binary artifacts considered for evaluation |
| `evaluations_completed` | Completed rule-artifact evaluations (all statuses except not-evaluated/partial failures) |
| `matches` | Count of `MATCH` |
| `no_matches` | Count of `NO_MATCH` |
| `indeterminate` | Count of `INDETERMINATE` |
| `not_applicable` | Count of `NOT_APPLICABLE` |
| `evaluation_failures` | Count of `EVALUATION_FAILED` |
| `evaluations_not_evaluated` | Count of rule-artifact pairs not evaluated due to stop; exact number |
| `not_evaluated_sample_truncated` | Bool; `not_evaluated` array is bounded sample |
| `work_units_used` | Deterministic detection work units charged |
| `work_budget_units` | Limit from `DetectionLimits` |
| `memory_peak_accounted_bytes` | Peak accounted detection working memory (not OS Working Set) |
| `memory_budget_bytes` | Limit from `DetectionLimits` |
| `deadline_ms` | Configured cooperative deadline (no elapsed timestamp in deterministic report) |

## 6. `RuleSummary` and `RuleDiagnostic`

- `RuleSummary { rule_id, rule_version, name, status, category, finding_class, severity, evaluated_artifacts, matched, no_match, indeterminate, not_applicable, evaluation_failed, not_evaluated_artifacts, validation_status }` — sorted by `(rule_id, rule_version)`.
- `RuleDiagnostic { rule_id, rule_version, code, message, field_path }` — deterministic validation errors (`DUPLICATE_RULE`, `UNKNOWN_FEATURE`, `FORMAT_FEATURE_MISMATCH`, `EMPTY_CONDITION`, `MAX_DEPTH_EXCEEDED`, `MAX_CONDITIONS_EXCEEDED`, `UNSUPPORTED_OPERATOR`, `TYPE_MISMATCH`, `INVALID_BOUNDS`, `INCOMPATIBLE_ENGINE`, etc.); sorted by rule/version/code/field_path.
- `NotEvaluatedRecord { rule_id, rule_version, artifact_sha256, reason, sequence }` — bounded sample; `sequence` is deterministic global evaluation sequence; never represented as NO_MATCH.

## 7. Finding identity, ordering, and deduplication

- **ID**: `finding_id = "df-" + lowercase_hex(SHA-256(canonical_fields))` using the canonical domain-separated length-prefixed encoder pattern already used by graph IDs (`CanonicalHasher`-style fields). Canonical fields include engine/rule-set/feature-model versions, artifact SHA, rule ID/version, status/class/severity/evidence strength/completeness, canonical `condition_results` (path/feature/operator/expected/availability/result/actual canonical value/evidence_id/provenance), `evidence_ids`, and bounded evaluation error. `finding_id` itself excluded. No timestamps, paths, case IDs, elapsed time, HashMap order.
- **Ordering**: sort by `(artifact_sha256 asc, rule_id asc, rule_version asc, status_rank asc, finding_id asc)` where `status_rank` is a documented stable order (`MATCH`, `INDETERMINATE`, `NO_MATCH`, `NOT_APPLICABLE`, `EVALUATION_FAILED` or canonical by enum order; choose and fix in code). All arrays are sorted/deterministic; rule diagnostics/order as above.
- **Deduplication**: rule-evaluation identity is `(artifact_sha256, rule_id, rule_version, rule_set_version, engine_version)`. Identical duplicate findings are collapsed to one; findings with different artifacts or different evidence are never merged merely because they share a rule ID. Identical feature observations across rules map to the same evidence ID (via content-addressed ledger idempotency) but each rule evaluation/finding remains its own record. Rule validation rejects conflicting duplicate rules.

## 8. Illustrative JSON shape (example only — not a production rule/finding)

```json
{
  "schema_version": "layertrace.detection.report.v1",
  "engine_version": "layertrace.detection.engine.v1",
  "rule_set_version": "layertrace.ruleset.v040.1",
  "feature_model_version": "layertrace.detection.features.v1",
  "limits": { "max_rules": 64, "max_conditions_per_rule": 64, "max_evaluation_depth": 8,
              "max_findings": 10000, "max_evidence_refs_per_finding": 64,
              "work_budget_units": 10000000, "memory_budget_bytes": 134217728,
              "deadline_ms": 60000, "check_interval_units": 4096 },
  "evaluation": {
    "status": "COMPLETE", "stop_reason": null, "rules_total": 5, "rules_valid": 5,
    "rules_invalid": 0, "rules_not_evaluated": 0, "artifacts_considered": 1,
    "evaluations_completed": 5, "matches": 1, "no_matches": 3,
    "indeterminate": 0, "not_applicable": 1, "evaluation_failures": 0,
    "evaluations_not_evaluated": 0, "not_evaluated_sample_truncated": false,
    "work_units_used": 12, "work_budget_units": 10000000,
    "memory_peak_accounted_bytes": 4096, "memory_budget_bytes": 134217728,
    "deadline_ms": 60000
  },
  "rule_summaries": [],
  "rule_diagnostics": [],
  "findings": [
    {
      "finding_id": "df-0000000000000000000000000000000000000000000000000000000000000000",
      "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "artifact_format": "PE",
      "rule_id": "LT-EXAMPLE-0001",
      "rule_version": 1,
      "rule_name": "Illustrative observation only",
      "category": "FORMAT_INTEGRITY",
      "finding_class": "STRUCTURAL_OBSERVATION",
      "severity": "INFO",
      "status": "MATCH",
      "finding_status_reason": null,
      "evidence_strength": "CONFIRMED",
      "analysis_completeness": "COMPLETE",
      "engine_version": "layertrace.detection.engine.v1",
      "rule_set_version": "layertrace.ruleset.v040.1",
      "condition_results": [],
      "matched_condition_count": 1,
      "unmatched_condition_count": 0,
      "unknown_condition_count": 0,
      "evidence_ids": ["ev-example"],
      "evaluation_error": null,
      "limits_note": null
    }
  ],
  "not_evaluated": []
}
```

The placeholder hash/rule ID above is illustrative only; production IDs are assigned in the static rule registry and must be stable/unique.

## 9. Non-claims enforced by the schema

- A finding never contains `malware: true`, family name, threat actor attribution, autonomous verdict, percentage confidence, or “safe” boolean.
- Empty `findings` + `evaluation.status=COMPLETE` means “no active rule matched”; it does **not** prove safety. CLI must display this explicitly.
- `evaluation.status=PARTIAL` or `FAILED` forbids any “clean”/complete presentation; `not_evaluated` and rule summaries identify unevaluated rules/artifacts.
- `INDETERMINATE` is not treated as a match or as malicious; `NOT_APPLICABLE` is not a negative finding; `EVALUATION_FAILED` is not missing data.
