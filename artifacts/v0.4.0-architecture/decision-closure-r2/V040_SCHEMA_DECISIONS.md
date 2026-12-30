# LayerTrace V0.4.0.1 — Final Finding, Evidence, Report, and Graph Schema Decisions

Status: **Frozen MVP specification** for `V0.4.0` detection engine design. No source, Cargo, report, graph, or evidence schema is changed in this documentation phase. Names/types below are proposed implementation identifiers under `crates/detection/` (not created yet).

## 1. Schema/version identities (frozen for MVP)

| Identifier | Frozen value | Meaning |
|---|---|---|
| Crate path/package | `crates/detection/` / `layertrace-detection` | pure detection crate (Proposed, not created) |
| `DETECTION_REPORT_SCHEMA_VERSION` | `layertrace.detection.report.v1` | DetectionReport serialization schema |
| `DETECTION_ENGINE_VERSION` | `layertrace.detection.engine.v1` | evaluator/result semantics implementation version |
| `DETECTION_RULE_SET_VERSION` | `layertrace.ruleset.v040.1` | exact active static rule set for MVP |
| `DETECTION_FEATURE_MODEL_VERSION` | `layertrace.detection.features.v1` | feature keys/availability/provenance semantics |
| `DETECTION_FINDING_ID_DOMAIN` | `layertrace.detection.finding.v1` | canonical hash domain for finding IDs |
| Existing report schema | `layertrace.report.v1` (unchanged) | optional detection payload added additively |
| Existing graph schema | `layertrace.graph.v1` (unchanged) | reuse existing nodes/edges for MVP |
| Existing evidence ID domain | `layertrace.evidence.v1` (unchanged) | add only `EvidenceType::DetectionFeature` variant |
| Evidence type variant | `DETECTION_FEATURE` (Proposed) | feature observation evidence in existing ledger |

## 2. Required distinctions

| Term | Definition / representation |
|---|---|
| **Feature Observation** (`FeatureObservation`) | Internal deterministic value extracted from existing `BinaryAnalysis`/artifact context: `{ artifact_sha256, feature_key, value_type, value, availability, completeness, provenance }`. Not evidence and not a finding. Created only for features required/reachable by evaluation; only observations actually used to evaluate conditions produce evidence drafts. |
| **Evidence Reference** (`EvidenceReference`) | A reference from a condition/finding to an existing `EvidenceLedger` record: `{ evidence_id, feature_key, condition_paths[] (or per-condition evidence_id), source_component, source_format }`. Actual `EvidenceRecord` lives only in `CaseReport.evidence`. |
| **Rule Evaluation Result** (`RuleEvaluationResult`) | Pure output of evaluating one `(artifact, rule)` pair (detection crate): rule/artifact identity, status, condition results, missing reasons, evaluation completeness/stop info. It references feature observations/features; ledger evidence IDs are bound later by analyzer bridge without changing evaluator logic. |
| **Detection Finding** (`DetectionFinding`) | Frozen serializable record in `DetectionReport.findings`, created by the detection crate from a `RuleEvaluationResult` plus the feature-observation→evidence-ID binding map supplied as plain data by analyzer bridge. Carries deterministic `finding_id`, rule/engine/feature-model/rule-set versions, status, class, severity, condition results with evidence IDs, evidence references, and analysis completeness. |
| **Rule Match** | The boolean outcome `status == MATCH` (root condition TRUE with required evidence). Not a malware verdict and not a separate record type. `DetectionFinding` is the record; `FindingStatus::MATCH` is the rule match. |
| **Analysis Completeness** (`AnalysisCompleteness`) | `COMPLETE` or `PARTIAL` on a finding; `COMPLETED`, `PARTIAL`, or `FAILED` on the report evaluation summary. Separate from status (a MATCH/NO_MATCH/INDETERMINATE/NOT_APPLICABLE/EVALUATION_FAILED finding can be `PARTIAL` only when specifically stopped per rules below; report-level PARTIAL identifies global stop). |

## 3. Finding statuses (including approved PARTIAL row)

`FindingStatus` enum (frozen):
- `MATCH`: root condition evaluates TRUE; all required condition evidence references bound; no stop; not a malware verdict.
- `NO_MATCH`: root evaluates FALSE with complete evaluation of evaluated conditions; not proof of safety.
- `INDETERMINATE`: root evaluates UNKNOWN due missing/unknown data with explicit `availability_reason`; not proof of maliciousness.
- `NOT_APPLICABLE`: format/scope incompatible (e.g., rule supported formats exclude artifact format) or rule status not active for run; not a benign/safe verdict.
- `EVALUATION_FAILED`: internal evaluator/extractor/evidence-binding error prevented a valid logical result; `evaluation_error` present with stable code; not missing data and not NO_MATCH.
- `PARTIAL`: evaluation of this pair started but was stopped by work/memory/deadline/evidence-capacity/limit before reaching a complete logical result; `analysis_completeness = PARTIAL`, stop reason recorded, evaluated conditions retained; remaining conditions marked not-evaluated/reason (never NO_MATCH/MATCH).

Never-started `(artifact, rule)` pairs are not emitted as fabricated findings; they are counted in `RuleSummary.not_evaluated_artifacts` and disclosed in bounded `not_evaluated` records with exact totals; report `evaluation.status = PARTIAL`/`FAILED` and stop reason. No complete/clean/safe verdict is allowed.

## 4. `DetectionFinding` frozen fields

All fields deterministic; no timestamps/elapsed/paths/hostname/cwd/machine data/floats.

| Field | Type | Required | Notes |
|---|---|---:|---|
| `finding_id` | string `df-` + 64 lowercase hex SHA-256 | yes | canonical hash of stable fields (§7) |
| `artifact_sha256` | string 64 hex | yes | content identity; no path in ID |
| `artifact_format` | enum `PE` \| `ELF` \| `MACH_O` | yes for findings on binary analyses (N/A records may carry actual unsupported marker only if needed; MVP findings are for recognized formats) |
| `rule_id` | string stable ID | yes | from approved RuleSet |
| `rule_version` | u32 | yes | 1 for MVP approved rules |
| `rule_name` | string bounded | yes | from RuleSpec |
| `rule_set_version` | string | yes | `layertrace.ruleset.v040.1` |
| `engine_version` | string | yes | `layertrace.detection.engine.v1` |
| `feature_model_version` | string | yes | `layertrace.detection.features.v1` |
| `category` | enum (`STRUCTURAL_ANOMALY`, `IMPORT_EXPORT`, `ENTROPY_CONTENT`, `FORMAT_INTEGRITY`, `CROSS_EVIDENCE`, `SIMILARITY_CONTEXT`) | yes | approved MVP categories only |
| `finding_class` | enum (`STRUCTURAL_OBSERVATION`, `SECURITY_OBSERVATION`, `SUSPICIOUS_INDICATOR`) | yes | MVP active rules use first two; third reserved |
| `severity` | enum (`INFO`, `LOW`, `MEDIUM`, `HIGH`) | yes | triage priority, never probability/maliciousness |
| `status` | `FindingStatus` | yes | see §3 |
| `status_reason` | bounded code string | conditional | required for NOT_APPLICABLE (`FORMAT_NOT_SUPPORTED`, `RULE_NOT_ACTIVE`, etc.) and EVALUATION_FAILED/PARTIAL stop reasons |
| `evidence_strength` | existing `Confidence` (`CONFIRMED`, `PROBABLE`, `UNVERIFIED`) | yes | support strength, not severity/probability; derived as weakest relevant condition evidence (or documented rule-level value) |
| `analysis_completeness` | `COMPLETE` \| `PARTIAL` | yes | per finding; PARTIAL for stopped evaluations |
| `condition_results` | `ConditionResult[]` | yes | canonical declaration order; every evaluated leaf (or attempted until stop) |
| `matched_condition_count` | u32 | yes | derived count result TRUE |
| `unmatched_condition_count` | u32 | yes | derived count result FALSE |
| `unknown_condition_count` | u32 | yes | derived count result UNKNOWN |
| `not_evaluated_condition_count` | u32 | yes | count conditions not reached due stop (0 when complete) |
| `evidence_references` | `EvidenceReference[]` | yes | sorted unique by evidence ID; required for evaluated observations; may be empty only for NOT_APPLICABLE with no observations (then no evidence claim) |
| `evaluation_error` | optional `{code,message}` | conditional | present when status EVALUATION_FAILED |
| `limits_note` / `stop_reason` | optional code | conditional | present when PARTIAL due budget/deadline/evidence/limit |

No field for malware verdict, family, actor, probability percentage, confidence score, or "safe".

## 5. `ConditionResult` frozen fields

| Field | Type | Notes |
|---|---|---|
| `condition_path` | string | deterministic path (`root`, `root.0.1`) from rule AST; no random IDs |
| `feature` | string `FeatureKey` | from frozen feature contract |
| `operator` | enum/string | from approved unique operator set; expected value included |
| `expected` | canonical JSON scalar/set | typed; no floats; bounded |
| `availability` | `PRESENT` \| `ABSENT_CONFIRMED` \| `UNKNOWN` | feature contract semantics |
| `availability_reason` | optional closed enum | required for UNKNOWN (e.g., UNSUPPORTED_FORMAT, FORMAT_HEADER_UNPARSED, FEATURE_NOT_IMPLEMENTED, PARSER_TRUNCATED, PARSER_LIMIT_REACHED, PARSER_SILENT_PARTIAL, SECTION_DATA_INCOMPLETE, MACHO_LOAD_COMMANDS_INCOMPLETE, MACHO_FAT_SLICE_SCOPE, BUDGET_STOPPED, EVIDENCE_BINDING_FAILED, INTERNAL_ERROR) |
| `actual_value` | canonical typed value/optional | present only for availability PRESENT; for set features canonical sorted bounded descriptors; no floats/paths |
| `result` | `TRUE` \| `FALSE` \| `UNKNOWN` | Strong Kleene predicate result |
| `evidence_id` | optional string | ledger evidence ID bound by analyzer bridge; required for evaluated conditions with assertion/observation; absent for NOT_APPLICABLE/unreached conditions |
| `provenance` | `FeatureProvenance` | see §6 |
| `notes` | optional bounded string | no raw input/path/timestamp |

`available` / `matched` / `unmatched` / `unknown` views are derived from `condition_results`; not duplicated as separate arrays to avoid inconsistency.

## 6. `FeatureProvenance` frozen fields (Parser Provenance handled honestly)

| Field | Value in MVP |
|---|---|
| `artifact_sha256` | artifact digest |
| `source_component` | `layertrace-binary-analysis` (only source in MVP; detection feature mapping owned by detection crate) |
| `source_format` | `PE` / `ELF` / `MACH_O` |
| `parser` | `pe` / `elf` / `macho` (parser module identity, **not version**) |
| `tool_version` | existing `TOOL_VERSION` (currently `0.2.0` from Cargo/workspace; recorded as Tool Version) |
| `parser_version` | `null` in MVP — **not fabricated** |
| `parser_provenance_status` | `NOT_INDEPENDENTLY_VERSIONED` in MVP (explicit limitation) |
| `feature_model_version` | `layertrace.detection.features.v1` |
| `source_layer` | `ROOT_BINARY_ANALYSIS` in MVP (derived layers unsupported) |
| `raw_or_derived` | `PARSED` (direct field/diagnostic) or `DERIVED` (deterministic calculation from parsed fields) |
| `transformation` | optional bounded deterministic label/id (e.g., `pe_alignment_relation_v1`, `pe_entry_point_section_status_v1`, `entropy_scaled_x10000`), null for direct |
| `reproducible` | bool (`true` for deterministic MVP features); false not allowed for MATCH |

`FeatureObservation` carries these fields plus `feature_key`, `value_type`, `value/availability`, `completeness`; `EvidenceRecord` stores `tool_version` and bounded canonical description/detection_method referencing format/feature/extractor/feature-model; no fake parser version in any field.

## 7. Canonical IDs, serialization, ordering, dedup

- **Finding ID:** `df-` + lowercase hex SHA-256 over length-prefixed domain-separated canonical fields: schema/engine/rule-set/feature-model versions, artifact_sha256, rule_id/version/name/category/finding_class/severity/status/status_reason/evidence_strength/analysis_completeness, canonical condition results (path/feature/operator/expected/availability/reason/actual value/result/evidence_id/provenance with parser_version null as explicit marker), sorted evidence_references, evaluation_error/limits_note. `finding_id` excluded. No floats; canonical scalar encoding (bool/int/bounded string/enum/sorted set); query: no third-party serializer variance beyond existing deterministic serde/CanonicalHasher-compatible approach.
- **Rule Evaluation Result identity:** `(artifact_sha256, rule_id, rule_version, rule_set_version, engine_version)`; duplicate identical collapsed; conflicting duplicates rejected. Findings with different artifact/evidence never merged solely by rule ID.
- **Ordering:** artifacts sorted by `artifact_sha256`; rules by `(rule_id, rule_version)`; conditions by declaration path (depth-first left-to-right); findings sorted by `(artifact_sha256, rule_id, rule_version, status_rank, finding_id)` with fixed `status_rank` enum order (`MATCH`, `INDETERMINATE`, `NO_MATCH`, `NOT_APPLICABLE`, `EVALUATION_FAILED`, `PARTIAL`); rule summaries by `(rule_id, rule_version)`; rule diagnostics by `(rule_id, rule_version, code, field_path)`; evidence references sorted unique; no HashMap iteration.
- **Maps/sets:** BTreeMap/BTreeSet; sets sorted unique; strings bounded; entropy scaled integer if encountered (not used by 5 MVP rules).
- **Serialization compatibility:** `CaseReport.detections: Option<DetectionReport>` with `#[serde(default, skip_serializing_if = "Option::is_none")]`, placed after `graph` and before `integrity` (field omission preserves old field order). Old reports parse `None` and re-serialize identically; new reports include detections covered by SHA-256 seal and Ed25519 signature. Full proof/test plan in `V040_EVIDENCE_COMPATIBILITY.md`.

## 8. Report-level `DetectionEvaluationSummary` (frozen)

Fields: `status` (`COMPLETED`/`PARTIAL`/`FAILED`), `stop_reason` (nullable enum: `WORK_BUDGET`, `MEMORY_BUDGET`, `DEADLINE`, `MAX_FINDINGS`, `MAX_EVIDENCE_REFERENCES`, `EVIDENCE_BUDGET`, `MAX_NOT_EVALUATED`, `RULE_VALIDATION_ERROR`, `EVALUATION_ERROR`), `rules_total`, `rules_valid`, `rules_invalid`, `rules_not_evaluated`, `artifacts_considered`, `evaluations_completed`, `matches`, `no_matches`, `indeterminate`, `not_applicable`, `evaluation_failures`, `partial_findings`, `evaluations_not_evaluated`, `not_evaluated_sample_truncated`, `work_units_used`, `work_budget_units`, `memory_peak_accounted_bytes`, `memory_budget_bytes`, `deadline_ms` (no elapsed timestamp). `RuleSummary` per rule includes rule/version/status/category/finding_class/severity/evaluated_artifacts/status counts/not_evaluated_artifacts/validation_status. `RuleDiagnostic` lists invalid/incompatible rules deterministically. `not_evaluated` bounded records exact reason/sequence + rule summaries exact counts.

## 9. Evidence integration and Graph v1 freeze

- Existing `EvidenceLedger` reused; only additive `EvidenceType::DetectionFeature`; old variants/IDs/fields unchanged; `EvidenceRecord::computed_id()` unchanged; new feature evidence deterministic/idempotent; only feature observations actually used by evaluated conditions are recorded; NOT_APPLICABLE/no-observation entries create no fake evidence; evidence capacity failure -> EVALUATION_FAILED/PARTIAL/no MATCH without evidence.
- Evidence references per condition/finding map as §2/§5; `FeatureProvenance` supplies required provenance; evidence description canonical bounded includes feature key/actual value or availability/reason/source format/extractor/feature-model version/transformation; parent root evidence where deterministic/available, else none with note.
- Graph remains `layertrace.graph.v1`: feature evidence = existing `EVIDENCE` nodes; detection finding = existing `BINARY_FINDING` with `finding_type=INDICATOR`, `metadata["finding_subtype"]="detection_finding"` + bounded rule/status/class/severity/version/count metadata; existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges. No new node types, relationship types, schema version in MVP; no DetectionRule/FeatureEvidence nodes; `verify_case` future rebuild includes detection facts from sealed report. Graph limits (`max_metadata_entries` default 64, string 4096, node/edge/serialized) apply; full condition details stay in report, not graph metadata.
- Historical report: `detections=None` -> graph unchanged and old checks unchanged. New report with detections: graph rebuild must include detection facts; known limitation: typed detection queries are via existing `binary_findings_for_artifact` + metadata filter until a future graph v2 ADR.

## 10. Operator names conflict resolution (frozen unique set)

The Decision 2 list contained `Any` twice; one is the logical operator and the second (between `SetContains` and `CountAtLeast`) is resolved as **`SetContainsAny`** (collection contains any of supplied values). Final unique operator set:

- Logical: `All`, `Any`, `Not`.
- Predicates: `FeaturePresent`, `FeatureAbsent`, `Eq`, `Lt`, `Le`, `Gt`, `Ge`, `BetweenInclusive`, `InSet`, `SetContains`, `SetContainsAny`, `CountAtLeast`, `CountAtMost`, `CountEquals`.
- No `Ne` separate operator (express as `Not(Eq(...))`); no regex, no floats, no arithmetic expressions, no closures. All operations bounded; `All`/`Any` non-empty; AST depth/condition caps validated.
