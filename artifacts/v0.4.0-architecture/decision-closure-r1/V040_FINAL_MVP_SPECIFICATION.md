# LayerTrace V0.4.0.1 — Final Frozen MVP Specification

Status: **MVP SPECIFICATION FROZEN WITH LIMITATIONS** (see closure report). Documentation only; no execution started. This document is the complete normative MVP specification for the future `V0.4.0` Detection Engine; detailed tables/CSV/ADRs in this folder are normative companions.

## 1. Scope and placement (Decision 1, 5)

- **Crate:** new pure crate `layertrace-detection` at `crates/detection/` (Proposed, **not created in this phase**).
- **Dependencies:** only `layertrace-core`, `layertrace-binary-analysis`, workspace `serde`, `thiserror`. Must **not** depend on analyzer, CLI, investigation-graph, similarity, or evidence storage.
- **Responsibilities in crate:** Rule Model, Condition AST, rule validation, Rule Evaluation, Strong Kleene three-valued logic, Feature Availability model, Detection Finding/Evaluation result model, deterministic ordering/finding components, detection work/memory/deadline controls.
- **Analyzer owns:** root input parsing orchestration, evidence ledger recording/reuse (`detection_bridge` future), optional report field integration, graph v1 mapping, verification. CLI owns presentation only. No circular dependencies; no microservices/plugin framework.
- **Scope:** **Root executables only** — PE, ELF, Mach-O `BinaryAnalysis` entries already produced by current analyzer for root files. ZIP/TAR/derived layers are **not** binary-detected in MVP; no claim archive children underwent binary detection. Derived-layer analysis is Deferred.
- **No AI/ML/LLM, no sandbox/runtime/network behavior/emulation, no malware family attribution, no plugin framework, no external rule files/dynamic loading/regex/shell/filesystem/network inside detection crate, no parallel evaluation in MVP (single-threaded deterministic).**

## 2. Rule representation and unique operator set (Decision 2)

- Rules are **Static Declarative Rust RuleSpec constants** compiled into the crate; generic evaluator interprets data; no arbitrary Rust closures/functions as rule logic; no TOML/JSON/dynamic/external/script rules in MVP.
- Frozen unique operator set (the duplicate `Any` in the decision prompt is resolved as logical `Any` and collection `SetContainsAny`; no duplicate enum names):
  - Logical: `All`, `Any`, `Not`.
  - Predicates: `FeaturePresent`, `FeatureAbsent`, `Eq`, `Lt`, `Le`, `Gt`, `Ge`, `BetweenInclusive`, `InSet`, `SetContains`, `SetContainsAny`, `CountAtLeast`, `CountAtMost`, `CountEquals`.
  - No `Ne` separate (use `Not(Eq(...))`); no regex, floats, free-form arithmetic, arbitrary closures.
- RuleSpec fields: `id` (`LT-<CATEGORY>-<digits>`, immutable), `version: u32` (starts 1), `name`, `description`, `category`, `supported_formats` (`PE`/`ELF`/`MACH_O`), `required_features`, `condition` bounded AST, `severity` (`INFO`/`LOW`/`MEDIUM`/`HIGH` triage priority, not probability), `finding_class` (`STRUCTURAL_OBSERVATION`/`SECURITY_OBSERVATION`/`SUSPICIOUS_INDICATOR` reserved), `evidence_requirement` (all evaluated observations require evidence), `availability_policy` (no UNKNOWN→FALSE), `provenance` (origin/rationale/review basis), `compatibility` (engine/feature-model minimums), `status` (`ACTIVE`/`EXPERIMENTAL`/`DEPRECATED`/`DISABLED`).
- Validation: non-empty All/Any; max conditions/depth; valid feature for supported formats; type/expected bounds; duplicate/conflicting rule IDs/versions; compatibility; deterministic diagnostics; invalid rules excluded without blocking valid rules.
- Values bounded: Bool/UInt/Int/Enum/BoundedString/BoundedSet; entropy/real metrics as integer scaled (`×10_000` for 4 decimals) when/if used; no floats in predicates/IDs.

## 3. Strong Kleene logic and result statuses (Decision 3)

- Truth values `TRUE`, `FALSE`, `UNKNOWN`; Strong Kleene: NOT swaps T/F, U→U; AND FALSE dominates (T∧U=U; F∧anything=F; U∧U=U); OR TRUE dominates (T∨anything=T; F∨U=U; U∨U=U); n-ary `All`/`Any` associative/commutative folds.
- `FeatureAvailability`: `Present(value)`, `AbsentConfirmed` (only with proof extraction complete and feature genuinely absent), `Unknown(reason)` with closed reason codes (`UNSUPPORTED_FORMAT`, `FORMAT_HEADER_UNPARSED`, `FEATURE_NOT_IMPLEMENTED`, `PARSER_TRUNCATED`, `PARSER_LIMIT_REACHED`, `PARSER_SILENT_PARTIAL`, `SECTION_DATA_INCOMPLETE`, `MACHO_LOAD_COMMANDS_INCOMPLETE`, `MACHO_FAT_SLICE_SCOPE`, `PE_ALIGNMENT_ZERO_OR_DEFAULT`, `BUDGET_STOPPED`, `EVIDENCE_BINDING_FAILED`, `INTERNAL_ERROR`). **UNKNOWN never converts to FALSE; absence only `AbsentConfirmed`; missing/truncated/unsupported = UNKNOWN with reason.**
- `FindingStatus` mapping (frozen):
  - root TRUE → `MATCH`
  - root FALSE → `NO_MATCH`
  - root UNKNOWN → `INDETERMINATE`
  - format/scope incompatible → `NOT_APPLICABLE`
  - internal evaluation/evidence error → `EVALUATION_FAILED`
  - Work/Memory/Deadline/limit stop mid-evaluation → `PARTIAL` (evaluated conditions retained; `analysis_completeness=PARTIAL`; unstarted pairs in rule summaries/not_evaluated; never converted to NO_MATCH or MATCH).
- Conditions evaluated in deterministic declaration order without short-circuiting while budget allows; all evaluated condition results/availability/reasons recorded; on budget stop identify evaluated/unfinished rules and conditions.
- Explicit non-claims: `NO_MATCH` does not mean safe; `INDETERMINATE` does not mean malicious; `NOT_APPLICABLE` does not mean benign; `PARTIAL` is incomplete, not clean/safe.

## 4. Exact feature contract (frozen; full detail `V040_FEATURE_CONTRACT.csv`)

Only features actually supported by current `BinaryAnalysis`/artifact context are used. No parser features added in this design phase.

| Feature | Source | Formats | Availability summary | Frozen use |
|---|---|---|---|---|
| `artifact.format` | `BinaryAnalysis.format`/root detection | PE/ELF/Mach-O | Present recognized binary; unsupported/non-binary → NOT_APPLICABLE scope | format gate/conditions; reuse `BINARY_FORMAT` evidence |
| `artifact.sha256` | `BinaryAnalysis.artifact_sha256`/content store | all | Always content identity | finding/evidence/sort context; not predicate |
| `binary.parser_diagnostic_codes` | `BinaryAnalysis.diagnostics[].code` | PE/ELF (Mach-O feature exists but rules N/A) | Present unique codes when header parsed; Unknown `FORMAT_HEADER_UNPARSED` if `pe/elf=None`; existing codes only | Rule1 |
| `pe.section_alignment` | `PeInfo.section_alignment` | PE | Present nonzero if pe parsed; zero/missing → Unknown `PE_ALIGNMENT_ZERO_OR_DEFAULT`/header unparsed (`unwrap_or(0)` no presence bit) | source-only Rule2 |
| `pe.file_alignment` | `PeInfo.file_alignment` | PE | same | source-only Rule2 |
| `pe.alignment_relation_inconsistent` | derived from above | PE | Present(true/false) only when pe parsed + both nonzero; true iff `file_alignment > section_alignment` OR (`section_alignment < 0x1000` && `file_alignment != section_alignment`); else Unknown | direct Rule2 |
| `pe.entry_point_rva` | `PeInfo.entry_point_rva` | PE | Present if pe parsed and no `PE_TRUNCATED`/`PE_BAD_OPTIONAL_HEADER`; else Unknown | source-only Rule3 |
| `pe.sections.parsed_complete` | derived counts + diagnostics | PE | Present(true) only if pe Some, declared>0, parsed==declared, declared<=256, no `PE_SECTION_LIMIT`/`PE_TRUNCATED`/`PE_NO_SECTIONS`; else Unknown | source-only Rule3 |
| `pe.entry_point_in_parsed_sections` | derived entry+parsed sections+completeness | PE | Present enum (`NO_ENTRY_POINT` if rva=0; `INSIDE` if exact parser span `rva>=VA && rva<VA+max(vsize,fsize)`; `OUTSIDE` otherwise) only when complete; otherwise Unknown (even if entry=0) | direct Rule3 |
| `binary.sections.parse_complete` | derived PE/ELF counts/diagnostics | PE/ELF | Present(true) only complete: PE as above; ELF `section_header_count>1<=256`, no `ELF_SECTION_LIMIT`/`ELF_TRUNCATED`, parsed non-null count == `section_header_count-1` and parsed count>0 (null section 0 excluded; guards silent `section_entry_size==0` break/stripped); else Unknown; Mach-O excluded | source-only Rule4 |
| `binary.sections.rwx_descriptors` | derived PE/ELF `SectionInfo` permissions | PE/ELF | Present bounded canonical descriptor set (name, file_offset, file_size, virtual_address, virtual_size, R/W/X) for `writable&&executable` only when parse complete; empty complete set Present(empty); else Unknown; sorted deterministic; descriptors expose affected sections | direct Rule4 `CountAtLeast 1` |
| `macho.load_commands_complete` | derived `MachOInfo.number_of_commands` + diagnostics | Mach-O | Present(true) only header parsed, commands<=512, no load-command limit/truncation/bad/fat-slice diagnostics; else Unknown | source-only Rule5 |
| `macho.encrypted` | `MachOInfo.encrypted` / `encrypted_binary` | Mach-O | Present(true) if cryptid!=0 observed (even later truncation; analyzed slice scope); Present(false) only if load commands complete AND fat_architectures<=1; else Unknown (`MACHO_LOAD_COMMANDS_INCOMPLETE`/`MACHO_FAT_SLICE_SCOPE`); header absent Unknown | direct Rule5 |
| raw section range information | existing parser diagnostics `PE_SECTION_OUT_OF_BOUNDS`/`ELF_SECTION_OUT_OF_BOUNDS` | PE/ELF | No new feature; Rule1 uses diagnostic codes only; Mach-O has no such diagnostic | Rule1 only |

Deferred/unusable for MVP: overlay/data directories/imports/exports/entropy/whole-file entropy/Mach-O symbols/imports/exports/ELF hardening/derived-layer binaries etc. No evidence records for unused values.

## 5. Approved rule set (full detail `V040_APPROVED_RULE_SET.csv`, ADR-012)

All version 1 in `layertrace.ruleset.v040.1`, approval status `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW` (not runtime active merely by spec). No `SUSPICIOUS_INDICATOR` active; no malware verdicts.

1. **`LT-INTEGRITY-0001`** — PE/ELF Section Raw-Range Out-of-Bounds Diagnostic; `STRUCTURAL_OBSERVATION`, severity `INFO`, supported PE/ELF. Condition:
   `Any(All(Eq(artifact.format, PE), SetContains(binary.parser_diagnostic_codes, "PE_SECTION_OUT_OF_BOUNDS")), All(Eq(artifact.format, ELF), SetContains(binary.parser_diagnostic_codes, "ELF_SECTION_OUT_OF_BOUNDS")))`. Only existing stable parser diagnostic codes; no invented diagnostic; no header parsed → diagnostic feature UNKNOWN → INDETERMINATE; no code observed → NO_MATCH (not in-bounds proof; not safe).
2. **`LT-INTEGRITY-0002`** — PE Alignment Relationship Inconsistency; `STRUCTURAL_OBSERVATION`, severity `INFO`, supported PE. Condition: `All(Eq(artifact.format, PE), Eq(pe.alignment_relation_inconsistent, true))`. Derived formula as §4: `file_alignment > section_alignment` OR (`section_alignment < 0x1000` && `file_alignment != section_alignment`). Equal small alignment (e.g., 0x200/0x200) → NO_MATCH; `file<=section` with section>=0x1000 → NO_MATCH; zeros/missing/truncated → UNKNOWN (not MATCH because `unwrap_or(0)` cannot prove zero value); 0x1000 is PE spec page size not statistical threshold. Must pass boundary/benign FP review; downgrade/disable if legitimate layouts unresolved.
3. **`LT-STRUCT-0001`** — Non-zero PE Entry RVA Outside Fully Parsed Sections; `STRUCTURAL_OBSERVATION`, severity `INFO`, supported PE. Condition: `All(Eq(artifact.format, PE), Eq(pe.entry_point_in_parsed_sections, OUTSIDE))`. Feature availability enforces complete parsing (declared>0, parsed==declared, no PE_SECTION_LIMIT/PE_TRUNCATED/PE_NO_SECTIONS), nonzero entry, exact section spans; incomplete sections → UNKNOWN even if entry=0; zero entry with complete sections → NO_ENTRY_POINT → NO_MATCH; complete+outside → MATCH. Evidence shows entry RVA, declared/parsed counts, status.
4. **`LT-STRUCT-0002`** — PE/ELF Section with Writable + Executable Permissions; `SECURITY_OBSERVATION`, severity `LOW`, supported PE/ELF. Condition: `All(InSet(artifact.format, [PE, ELF]), CountAtLeast(binary.sections.rwx_descriptors, 1))`. Complete PE/ELF sections only; descriptors expose affected sections/permissions; empty complete set NO_MATCH; incomplete/absent sections UNKNOWN; Mach-O NOT_APPLICABLE; not `SuspiciousIndicator`; not malware proof.
5. **`LT-STRUCT-0003`** — Mach-O Encryption Metadata Present; `STRUCTURAL_OBSERVATION`, severity `INFO`, supported Mach-O. Condition: `All(Eq(artifact.format, MACH_O), Eq(macho.encrypted, true))`. Existing `MachOInfo.encrypted` cryptid!=0 observation; positive match confirmed in parsed image/slice; false only complete load-command scan & single-slice; incomplete/multi-slice absence UNKNOWN; evidence states analyzed slice scope; not malware/packing inference.

Every rule before runtime ACTIVE must have Positive, Negative, Unknown-data, Boundary, Unsupported-format, Evidence Mapping, and Benign False-positive Review tests. If predicate cannot be reliably supported → `DEFERRED — INSUFFICIENT FEATURE SUPPORT` (no parser additions in design). No thresholds from one dataset; no malware accuracy claims.

## 6. Finding/Result schema and deterministic IDs (full detail `V040_SCHEMA_DECISIONS.md`)

- Frozen versions: `DETECTION_REPORT_SCHEMA_VERSION=layertrace.detection.report.v1`, `DETECTION_ENGINE_VERSION=layertrace.detection.engine.v1`, `DETECTION_RULE_SET_VERSION=layertrace.ruleset.v040.1`, `DETECTION_FEATURE_MODEL_VERSION=layertrace.detection.features.v1`, `DETECTION_FINDING_ID_DOMAIN=layertrace.detection.finding.v1`.
- Distinctions: `FeatureObservation` (internal feature value/availability/provenance) ≠ `EvidenceReference` (evidence_id reference) ≠ `RuleEvaluationResult` (pure evaluator result) ≠ `DetectionFinding` (frozen serializable finding record created by detection crate after evidence-ID binding map) ≠ `Rule Match` (`status=MATCH`, not malware verdict) ≠ `AnalysisCompleteness` (`COMPLETE`/`PARTIAL` finding; `COMPLETED`/`PARTIAL`/`FAILED` report).
- `DetectionFinding` fields include deterministic `finding_id=df-`+SHA-256 canonical stable fields; artifact sha/format; rule id/name/version; rule-set/engine/feature-model versions; category; finding_class; severity; status (MATCH/NO_MATCH/INDETERMINATE/NOT_APPLICABLE/EVALUATION_FAILED/PARTIAL); status_reason; evidence_strength (existing Confidence, not severity/probability); analysis_completeness; condition_results (path, feature, operator/expected, availability, availability_reason, actual_value, result, evidence_id optional, FeatureProvenance, notes); matched/unmatched/unknown/not_evaluated condition counts; evidence_references sorted unique; optional evaluation_error; optional limits_note/stop_reason.
- `FeatureProvenance`: artifact_sha256, source_component=layertrace-binary-analysis, source_format, parser label (`pe`/`elf`/`macho`), tool_version=existing `TOOL_VERSION` (currently `0.2.0`), **parser_version=null + parser_provenance_status=NOT_INDEPENDENTLY_VERSIONED**, feature_model_version, source_layer=ROOT_BINARY_ANALYSIS, raw_or_derived (PARSED/DERIVED), transformation label if derived, reproducible.
- Canonical IDs/order: no floats, timestamps, elapsed, relative/absolute paths, hostname, cwd, machine-specific data, randomness; condition results canonical declaration path order; findings sorted `(artifact_sha256, rule_id, rule_version, status_rank, finding_id)`; rules `(rule_id, rule_version)`; artifacts sorted SHA; BTreeMap/set; dedup key `(artifact_sha256, rule_id, rule_version, rule_set_version, engine_version)`; no merging different evidence/artifacts; same artifact+versions+inputs → same findings/IDs.
- Report: optional `CaseReport.detections: Option<DetectionReport>` proposed future (after `graph`, before `integrity`, serde default/skip_none); old reports unchanged; seal/signature compatibility conditional on Phase 3 actual-file tests; fallback sidecar if failed. Report summary statuses/counts/stop reasons/work/memory/deadline; rule summaries/diagnostics; bounded not_evaluated with exact counts.

## 7. Evidence, report, graph integration (Decision 4; details `V040_EVIDENCE_COMPATIBILITY.md`)

- Reuse existing EvidenceLedger only; no parallel store. Add only `EvidenceType::DetectionFeature` (`"DETECTION_FEATURE"`) in future Phase 3; existing enum variants/record fields/`computed_id()` unchanged; old evidence IDs/ledger verification preserved.
- Only evaluated feature observations used in conditions produce/reuse evidence; no evidence for unused values/NOT_APPLICABLE; idempotent content-derived IDs; reuse existing exact evidence where semantically matching (`BINARY_FORMAT` for format; `PACKING_INDICATOR` `encrypted_binary` for MachO encrypted true where present), otherwise one `DetectionFeature` record per artifact/feature observation; canonical bounded description includes feature key, value/availability/reason, source format/parser/tool version/feature-model version/raw-or-derived/transformation (no paths/timestamps/floats); parent deterministic root evidence where available else none; capacity failure → EVALUATION_FAILED/PARTIAL no MATCH without evidence.
- Every condition with evaluated observation carries `evidence_id`; finding evidence_references sorted unique; provenance/feature evaluation IDs trace to ledger.
- Report optional field compatibility: design proof based on existing serde optional `memory`/`graph` pattern and source inspection; mandatory Phase 3 tests on actual historical reports (`crates/analyzer/tests/fixtures/legacy_v011/case-011/report.json`, `audit/legacy-cases/case-011/report.json`, `case-012/report.json`), canonical-bytes/seals/verify unchanged; frozen signed fixture derived from actual historical report bytes + fixed test key (no committed historical `report.sig.json` exists); new signed/sealed report with detections verifies; tampering fails; if failure -> versioned separate document fallback, never overwrite old reports.
- Graph v1 stays unchanged: `EVIDENCE` nodes for feature evidence; detection finding → existing `BINARY_FINDING` with `finding_type=INDICATOR`, `metadata.finding_subtype=detection_finding` + bounded rule/status/class/severity/version/count metadata; existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges; no new node/relationship types/schema bump. Full condition detail in report; graph metadata within GraphLimits; future `graph_bridge/verify/graph_limits_for_report` include detection facts and exact graph rebuild; old detections='None' graph/check unchanged. Graph v2 dedicated node types Deferred.

## 8. Resource controls (Decision 7; details `V040_LIMITS_AND_BENCHMARK_PLAN.md`)

- Separate detection `DetectionLimits` inside detection payload (do not modify `AnalysisLimits`); separate deterministic detection work units (not similarity work_units/candidate cap); single-threaded; no background threads/processes/network/filesystem writes.
- Provisional/unbenchmarked proposed defaults: max_rules 64 (hard 256), max_conditions_per_rule 64 (256), max_evaluation_depth 8 (16), max_findings 20,000 (100,000; covers 2048 files × 5 rules = 10,240 + headroom), max_evidence_refs_per_finding 64 (256), work_budget_units 10,000,000 (100,000,000), memory_budget_bytes 128 MiB (512 MiB), deadline_ms 60,000 (600,000), check_interval_units 4,096 (65,536), max_not_evaluated_records 256 (4,096). Marked **PROVISIONAL_UNBENCHMARKED**; Phase 5 benchmark before freeze.
- Work units charged per applicability check, first feature observation materialization per artifact/feature, per leaf predicate evaluation, per finding/result construction; checked_add; never > budget; no pre-reservation charged unless performed.
- Memory accounting deterministic estimate for observation maps/results/findings/scratch; charge/release; reject unchanged; memory stop explicit.
- Deadline checks start/artifact/rule/every check_interval work units/finding/finalization; bounded gap measured in Phase 5; deadline stop PARTIAL fixed-order prefix; OS supervisor remains hard watchdog.
- Stop semantics: PARTIAL with stop reason; rule summaries/not_evaluated identify unevaluated; no clean/safe verdict; incomplete not converted NO_MATCH; evidence capacity no MATCH without evidence; rule invalid separate from evaluation failed/partial; no valid rules -> FAILED.
- Phase 5 benchmark plan includes 1..2048 artifacts × 5..64 rules, conditions/depth, findings/evidence refs, work/memory/timing, serialization/graph limits, fake-clock deadline gap, determinism/repeated runs; revise defaults with recorded measurements before release. No accuracy/resource claims before benchmark.

## 9. Parser provenance and ground truth (Decisions 6, 8; ADR-014, ADR-015)

- `TOOL_VERSION` (workspace `0.2.0`) is not Parser Version; no independent parser version field/constant exists in current `BinaryAnalysis`. MVP records `tool_version`, `feature_model_version`, parser module identity, explicit `parser_version=null` and `parser_provenance_status=NOT_INDEPENDENTLY_VERSIONED`; no fabricated parser version. Independent parser versioning deferred to future ADR/phase with additive compatibility.
- `Malicious Ground Truth = NOT AVAILABLE`. No malware detection accuracy/precision/recall/family/actor claims; no general malicious recall calculation without trusted labels; no threshold calibration from one set; synthetic fixtures only validate logic; local benign controls only with known identity/provenance; existing external/similarity corpora unlabeled, not treated as benign/malicious; similarity scores never security verdicts; suspicious thresholds deferred/disabled; metrics report counts/rates only with trusted denominators/labels, else `NOT AVAILABLE`.

## 10. Included vs Deferred (frozen)

**Included in MVP:** Detection crate/`crates/detection`; static RuleSpec constants; bounded Condition AST; Strong Kleene evaluator; Feature Availability model; Detection Finding/Result model; deterministic ordering/IDs; future evidence integration bridge (`DetectionFeature`); optional report integration after compatibility proof; existing Graph v1 integration; root binary analysis PE/ELF/Mach-O only; five approved rules subject to activation gates; resource controls; unit/integration/rule tests.

**Deferred (must not enter MVP):** dynamic TOML/JSON rules/external rule packs/scripts; regex; malware family attribution/AI/ML/LLM; sandbox/runtime behavior/network execution; archive child/derived-layer recursive analysis; similarity-based detection verdicts; suspicious threshold rules without independent calibration; new Graph node types/Graph v2; microservices/distributed execution/plugin framework; parser expansion beyond MVP contract; standalone CLI re-evaluation command (optional future Phase 4 subject to approval); additional parsers/feature extractors.

## 11. First executable phase and next gates

First implementation phase: **`V0.4.0 Phase 1 — Detection Rule Model & Validation Core`** (see `V040_PHASE1_IMPLEMENTATION_PLAN.md`): creates `crates/detection` with RuleSpec model/IDs/versions, Condition AST/unique operators, Validation, FeatureAvailability/value/provenance model, Strong Kleene logic, deterministic bounded single-threaded evaluator, work/memory/deadline hooks, unit/property tests. **No evidence integration/analyzer/report/graph/CLI changes in Phase 1; no CLI detection command; no malware verdict; no production active output.** Later gates: Phase 2 approved rules + feature extraction/tests; Phase 3 evidence/report/graph integration + actual historical compatibility tests; Phase 4 CLI/report presentation; Phase 5 evaluation/benchmark/fuzz/hardening. Detailed acceptance criteria in Phase 1 plan.

## 12. MVP acceptance summary

- Decisions 1–8 resolved/frozen; only limitations/deferred items remain explicit (see closure report).
- No source/tests/Cargo/graph/report/evidence code changes in this closure task; baseline/final Git state saved; manifest verified.
- Implementation not started; Phase 1 prompt can be prepared after approval. Final verdict: **MVP SPECIFICATION FROZEN WITH LIMITATIONS** (limitations do not prevent Phase 1).
