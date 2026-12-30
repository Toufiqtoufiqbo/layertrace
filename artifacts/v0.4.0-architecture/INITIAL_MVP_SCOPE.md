# LayerTrace V0.4.0 — Initial MVP Scope

Status: proposal for the smallest useful deterministic detection MVP. It is intentionally smaller than the full category study; no rule is implemented or activated in this architecture phase.

## 1. MVP goal

Prove the full deterministic pipeline end-to-end on **existing, reliable, root-binary static data**:

`BinaryAnalysis (root executables) → FeatureObservation → bounded 3-valued rule evaluation → DetectionFeature evidence in existing ledger → DetectionFinding in sealed report → existing graph reuse → clear CLI/report status`, with explicit UNKNOWN/partial behavior and without guessed thresholds or malware verdicts.

## 2. MVP feature set (only features that actually exist today)

The MVP uses a small, documented feature subset extracted from existing `BinaryAnalysis` fields/diagnostics and artifact metadata; all other available fields remain in the capability matrix but are not required by active rules.

| Proposed FeatureKey | Source (existing) | Availability/derivation rule | Formats |
|---|---|---|---|
| `artifact.format` | `FileTypeDetection.kind` / `BinaryAnalysis.format` | Present for PE/ELF/MACH_O root binaries; unsupported/non-binary → NOT_APPLICABLE | PE/ELF/Mach-O |
| `artifact.sha256` | `BinaryAnalysis.artifact_sha256` / artifact store | Present (root binary analysis) | all |
| `binary.parser_diagnostic_codes` | `BinaryAnalysis.diagnostics[].code` | Bounded sorted unique set; Present for recognized binary format; if format unrecognized → rule not applicable | PE/ELF/Mach-O |
| `pe.entry_point_rva` | `PeInfo.entry_point_rva` | Present if `pe` parsed; else UNKNOWN (`FORMAT_HEADER_UNPARSED`/`FEATURE_NOT_IMPLEMENTED`) | PE |
| `pe.section_alignment` | `PeInfo.section_alignment` | Present if `pe` parsed; else UNKNOWN | PE |
| `pe.file_alignment` | `PeInfo.file_alignment` | Present if `pe` parsed; else UNKNOWN | PE |
| `pe.alignment_order_inconsistent` (derived) | derived from `section_alignment`, `file_alignment` | UNKNOWN if either missing/pe unparsed; TRUE if either == 0 or `file_alignment > section_alignment`; FALSE otherwise; provenance `DERIVED`, transformation documented | PE |
| `pe.sections.parsed_complete` (derived) | `analysis.sections.len()`, `PeInfo.number_of_sections`, diagnostics (`PE_SECTION_LIMIT`, `PE_TRUNCATED`, etc.) | TRUE only when all declared section headers parsed without limit/truncation; else UNKNOWN with reason | PE |
| `pe.entry_point_in_parsed_section` (derived) | `PeInfo.entry_point_rva` + parsed `SectionInfo` virtual ranges | UNKNOWN if sections not complete or pe unparsed; TRUE/FALSE only when complete; uses existing parser range convention `virtual_size.max(file_size)` | PE |
| `sections.parsed_complete` (format-aware derived) | PE: as above; ELF: `section_header_count` vs parsed sections + `ELF_SECTION_LIMIT`/`ELF_TRUNCATED`; Mach-O excluded from rule in MVP | TRUE only when complete; else UNKNOWN | PE/ELF |
| `sections.any_writable_executable` (derived) | PE/ELF `SectionInfo.readable/writable/executable` | UNKNOWN if sections not complete; TRUE if any parsed section has writable && executable; FALSE if complete and none; MVP excludes Mach-O because `push_section` mixes segment init_protection with section flags | PE/ELF |
| `macho.encrypted` | `MachOInfo.encrypted` | Present if Mach-O header parsed; else UNKNOWN | Mach-O |

**Not in MVP feature set:** whole-file entropy thresholds, import combination heuristics, PE overlay thresholds, PE resources/TLS/debug/.NET/Authenticode, ELF hardening flags, Mach-O symbols/imports/exports/code signing, derived-layer binary features, similarity score context. These require new extractors/calibration and/or are explicitly deferred.

## 3. Minimal rule types and proposed initial active rules

Active rule set: **5 small exact structural/security observation rules** (provisional IDs per `LT-<CATEGORY>-<4 digits>` convention; freeze in Phase 4 after approval). All are static Rust `RuleSpec` constants; no thresholds beyond exact structural relationships/zero checks; no `SUSPICIOUS_INDICATOR` class in MVP.

| Proposed rule ID | Category / class | Formats | Condition (sketch) | Severity | Rationale / non-claim |
|---|---|---|---|---|---|
| `LT-INTEGRITY-0001` | FormatIntegrity / `STRUCTURAL_OBSERVATION` | PE, ELF | `Any( All(Eq(format,PE), SetContains(diagnostic_codes,"PE_SECTION_OUT_OF_BOUNDS")), All(Eq(format,ELF), SetContains(diagnostic_codes,"ELF_SECTION_OUT_OF_BOUNDS")) )` | INFO | Existing parser observed a declared section raw range outside file; indicates malformed/truncated/structural inconsistency, not malware; Mach-O does not emit this diagnostic (not applicable) |
| `LT-INTEGRITY-0002` | FormatIntegrity / `STRUCTURAL_OBSERVATION` | PE | `Eq(pe.alignment_order_inconsistent, true)` | INFO | PE header alignment relation is structurally inconsistent (zero alignment or file_alignment > section_alignment); exact relation, no guessed numeric threshold; not malware; validate against legitimate/custom PE layouts |
| `LT-STRUCT-0001` | StructuralAnomaly / `STRUCTURAL_OBSERVATION` | PE | `All( Gt(pe.entry_point_rva, 0), Eq(pe.sections.parsed_complete, true), Eq(pe.entry_point_in_parsed_section, false) )` | INFO | Non-zero PE entry RVA lies outside all declared sections when sections were fully parsed; known legitimate exceptions (protectors/unusual layouts) possible; observe only |
| `LT-STRUCT-0002` | StructuralAnomaly / `SECURITY_OBSERVATION` | PE, ELF | `All( Eq(sections.parsed_complete, true), Eq(sections.any_writable_executable, true) )` | LOW | Parsed section is writable and executable; legitimate JIT/packed/older binaries exist; security observation, not malware; Mach-O excluded due parser protection semantics |
| `LT-STRUCT-0003` | StructuralAnomaly / `SECURITY_OBSERVATION` | Mach-O | `Eq(macho.encrypted, true)` | INFO | Mach-O encryption info declares encrypted content (`cryptid != 0`); legitimate DRM/protectors exist; existing `encrypted_binary` indicator evidence |

**Validation requirements before activation:** each rule must pass positive/negative/unknown/boundary/contradictory tests and benign FP review. If any rule's benign MATCH rate/reasoning is unresolved, it stays `EXPERIMENTAL`/`DISABLED`, not active. `LT-STRUCT-0003` could also be considered `INFO` observation; no malware verdict.

## 4. Minimal logical operator set

- Required by MVP rules: `All`, `Any`, `Eq`, `Gt`, `SetContains`/`SetContainsAny`, `InSet` (format constants), `FeaturePresent` (validator/type availability), plus derived boolean features.
- Evaluator implements the bounded operator list in `DETECTION_RULE_MODEL.md` including `Not`, numeric `Lt/Le/Gt/Ge`, `BetweenInclusive`, `InSet`, `SetContains/SetContainsAny`, `CountAtLeast/AtMost/Equals`, `FeaturePresent/FeatureAbsent` (all unit-tested), even if first active rules use a subset. No regex, no arbitrary arithmetic, no external code.

## 5. Minimal finding/result types

- `FindingStatus`: `MATCH`, `NO_MATCH`, `INDETERMINATE`, `NOT_APPLICABLE`, `EVALUATION_FAILED` — all required semantics; NO_MATCH/NOT_APPLICABLE not safe; INDETERMINATE not malicious; EVALUATION_FAILED separate.
- `FindingClass`: `STRUCTURAL_OBSERVATION`, `SECURITY_OBSERVATION`; `SUSPICIOUS_INDICATOR` reserved, inactive.
- `Severity`: `INFO`/`LOW` only for MVP; `MEDIUM`/`HIGH` require future approved rule/calibration.
- `EvidenceStrength`: existing `Confidence` enum, separate from severity.
- `AnalysisCompleteness`: `COMPLETE`/`PARTIAL` (plus evaluation `FAILED` when report cannot be produced reliably).
- Top-level `DetectionReport` with evaluation summary, rule summaries/diagnostics, findings, bounded not-evaluated list.

## 6. Minimal evidence/graph integration

- Reuse existing `EvidenceLedger`; add one proposed `EvidenceType::DetectionFeature`; record feature evidence once per artifact/feature key, prepend root evidence parent where available; findings reference evidence IDs per condition.
- Store detection payload in optional `CaseReport.detections` (sealed by existing integrity/signature); old reports unchanged.
- Graph: reuse existing `BINARY_FINDING` (`Indicator` + `finding_subtype=detection_finding` + bounded metadata) + existing `EVIDENCE` nodes + existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges; no graph schema change in MVP. No new DetectionRule/DetectionFinding/FeatureEvidence node types in MVP.

## 7. Smallest useful corpus for MVP verification

- Existing deterministic synthetic fixtures/builders as starting material (e.g., `BinaryAnalysis` tests and `crates/similarity/src/synthetic.rs` `SyntheticPeSpec`/`build_pe`); need explicit small synthetic PE/ELF/Mach-O byte fixtures (constructed in future tests, no new parser) covering each rule: positive, negative, unknown/partial, boundary (entry point zero/section boundary, alignment zero/equal/greater, missing sections/truncated header), contradictory/duplicate feature cases; malformed/truncated/unsupported samples.
- Benign structural corpus: at least synthetic benign variants plus legally available local benign PE/ELF/Mach-O from toolchains/system fixtures; record source/hash/labels. Existing external corpus (83 samples in `D:\v031-corpus`) and similarity fuzz corpus were not labeled for detection rules; do not assume labels; treat as unlabeled resource until verified.
- Malicious ground truth: **NOT AVAILABLE** locally/verified; do not download malware; no malware precision/recall claim for MVP.
- Archive-derived binaries: unavailable for binary analysis today; synthetic archive members remain unparsed binary artifacts in MVP (layers/evidence still reported; detection does not claim child-binary findings).

## 8. Minimal CLI integration

- Integrate detection into future `layertrace scan` pipeline by default (once implemented) so the sealed report carries `detections`; existing `report --json` exposes it automatically.
- Human `scan`/`report` summary prints: detection evaluation status (`COMPLETE`/`PARTIAL`/`FAILED`), active rule set/engine versions, counts by status, list of findings with rule ID/version/name/status/severity/finding_class/evidence IDs/matched-unmatched-unknown condition counts; explicit statement “No findings = no active rule matched; not proof of safety”; partial/incomplete/unsupported/rule-error states clearly separated.
- Minimum CLI additions in Phase 5: rendering only + exit semantics for partial detection (proposed exit 2) / resource failure (6); no rule logic in CLI. A standalone `detect`/re-evaluation command can be added in Phase 5 if approved, writing only to a new output document/file, never modifying sealed historical reports. No CLI changes are made in this architecture phase.

## 9. Explicitly deferred / not needed

- **Deferred:** PE resources/TLS/debug/delay imports/.NET/Authenticode; ELF RELRO/NX/PIE/relocations/symbol versions; Mach-O symbols/imports/exports/code-signing/fat-all-slices; whole-file entropy structured feature; derived-layer binary analysis; similarity context; external TOML/JSON rules; regex; dedicated detection graph node types; calibrated suspicious/heuristic rules; ML/AI/sandbox/runtime/network.
- **Not needed:** distributed service, microservices, message broker, plugin framework, generic rule DSL, new evidence store, new signature system, percentage confidence score, malware verdict field, family attribution.

## 10. Open decisions before implementation (approval items)

1. Approve the **5 proposed MVP rule definitions/IDs/severities/finding classes** (or reduce/disable any); no rule activates without rule tests + benign FP review.
2. Approve proposed `EvidenceType::DetectionFeature` + optional `CaseReport.detections` placement (vs a separate versioned result document) and the graph reuse mapping.
3. Resolve/re-scope the **derived-layer binary-analysis gap**: keep MVP root-binary-only (recommended) and schedule child-binary feature pipeline separately; do not claim archive-child detection coverage.
4. Approve independent **parser-version provenance** approach (additive optional parser version metadata vs accept `TOOL_VERSION` + feature-model version with documented limitation for MVP).
5. Benchmark and freeze proposed `DetectionLimits` defaults and work-unit/memory accounting in Phase 6; do not treat proposed values as measured.
6. Define benign/anomaly evaluation corpus and label provenance; malicious ground truth remains NOT AVAILABLE until legally/trustworthily obtained.
