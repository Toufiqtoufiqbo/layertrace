# LayerTrace V0.4.0.1 — Architecture Decision Closure Report

Date: 2026-12-26
Repository: `D:\layertrace` (actual path verified; branch `feature/v0.2-evidence-graph`, HEAD `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`, main `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`)
Scope: freeze architectural decisions and final MVP specification for V0.4.0 Detection Engine. **Documentation only; no implementation/source/test/Cargo/CLI/evidence code changes.**

## 1. Final verdict

**`MVP SPECIFICATION FROZEN WITH LIMITATIONS`**

Addendum note: `artifacts/v0.4.0-architecture/decision-closure-r1/` already existed from the prior closure pass and was preserved unchanged (its manifest verified intact). Because the prompt requires a new addendum folder if the suggested path exists, this `decision-closure-r2` addendum re-freezes the same decisions/specification in a fresh evidence folder after confirming repository state unchanged; no prior documents were edited or overwritten.

All six decisions (plus resource/ground-truth decisions in the prompt) are resolved and the MVP specification is concrete enough to prepare the Phase 1 implementation prompt without re-design or uncontrolled expansion. Limitations are explicit and do not block Phase 1: malicious ground truth `NOT AVAILABLE`, resource defaults provisional/unbenchmarked, parser version not independently available (recorded honestly), derived-layer binary analysis deferred, and optional report/evidence compatibility proof must pass actual historical-file tests in future Phase 3 (with versioned fallback if not).

## 2. Resolution of the six architectural decisions

### Decision 1 — Placement — RESOLVED

`crates/detection/`, crate `layertrace-detection` (Proposed, not created). Owns Rule Model, Condition AST, validation, evaluation, Strong Kleene logic, Detection Findings/result construction, deterministic ordering, resource controls. Depends only on `layertrace-core`, `layertrace-binary-analysis`, `serde`, `thiserror`; no analyzer/CLI/graph/similarity/evidence dependency. Analyzer owns evidence/report/graph bridge; CLI presentation only; no circular deps/microservices/plugin framework.

### Decision 2 — Rule representation — RESOLVED

Static Declarative Rust `RuleSpec` constants + generic evaluator; no closures/dynamic code/external rule files/scripts/regex/shell/network/filesystem. Frozen bounded AST values/no floats; entropy etc. integer-scaled. **Conflict found and resolved:** prompt listed `Any` twice (logical `Any` and again after `SetContains`); resolved unique set = logical `Any`, `All`, `Not`, predicates including `SetContains` and **`SetContainsAny`** (collection any-of), `FeaturePresent`, `FeatureAbsent`, `Eq`, `Lt`, `Le`, `Gt`, `Ge`, `BetweenInclusive`, `InSet`, `CountAtLeast`, `CountAtMost`, `CountEquals`; no separate `Ne` (use `Not(Eq)`). All operations bounded; empty `All`/`Any` invalid.

### Decision 3 — Three-valued logic — RESOLVED

Strong Kleene `TRUE/FALSE/UNKNOWN`, truth tables frozen; UNKNOWN never false; `AbsentConfirmed` only with complete extraction proof; missing/truncated/unsupported produce UNKNOWN with explicit reason. Result statuses frozen: TRUE→MATCH, FALSE→NO_MATCH, UNKNOWN→INDETERMINATE, incompatible format/scope→NOT_APPLICABLE, internal failure→EVALUATION_FAILED, Work/Memory/Deadline/limit stop→PARTIAL (plus report-level PARTIAL/FAILED and not-evaluated disclosure). No short-circuit while budget permits; conditions/evidence recorded; budget stop identifies evaluated/unfinished rules and conditions. NO_MATCH not safe; INDETERMINATE not malicious; NOT_APPLICABLE not benign.

### Decision 4 — Evidence/Report/Graph integration — RESOLVED (conditional on Phase 3 compatibility tests)

Reuse existing `EvidenceLedger`; no parallel evidence store. Add only `EvidenceType::DetectionFeature` (`DETECTION_FEATURE`) in future Phase 3; existing enum variants/record fields/computed IDs/ledger verification unchanged for old records. Only evaluated feature observations needed for condition explanation produce/reuse evidence; exact existing evidence reused where semantically identical (`BINARY_FORMAT`, `encrypted_binary` PACKING_INDICATOR for MachO encrypted true); no unused-value/per-rule duplicate evidence; evidence capacity failure no MATCH without evidence.

`CaseReport.detections: Option<DetectionReport>` (Proposed future) after `graph` before `integrity`, `#[serde(default, skip_serializing_if="Option::is_none")]`; design analysis shows old reports parse None/omit/re-serialize identical, preserving SHA-256 seals; detached Ed25519 signature signs serialized report bytes, so omitted field preserves old canonical bytes/signatures. **No committed historical `report.sig.json` exists**; actual historical reports exist (`crates/analyzer/tests/fixtures/legacy_v011/case-011/report.json`, `audit/legacy-cases/case-011/report.json`, `case-012/report.json`). Phase 3 must pass actual-file seal/verify/canonical-bytes tests + frozen signed fixture from actual historical report bytes + fixed key + new detections signed/sealed/tamper tests; if any failure, use versioned separate detection document fallback rather than break old reports/signatures. `CaseReport.schema_version` remains `layertrace.report.v1` with optional field + independent detection schema version; `AnalysisLimits` untouched.

Graph stays `layertrace.graph.v1`, no new node/relationship types in MVP: feature evidence = existing `EVIDENCE`; detection finding = existing `BINARY_FINDING` (`finding_type=INDICATOR`, metadata `finding_subtype=detection_finding` + bounded summary fields) + existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY`; exact graph rebuild/verify/limits updated Phase 3; old detections None graph unchanged; graph v2 deferred.

### Decision 5 — MVP scope — RESOLVED

Root executables only: PE, ELF, Mach-O existing root `BinaryAnalysis` (current analyzer analyzes only root executables; extracted archive/derived layers have no BinaryAnalysis). No archive-child/derived-layer binary detection claim; derived-layer analysis deferred to independent future phase with byte access/tests/limits. No parser expansion in this design phase.

### Decision 6 — Parser provenance — RESOLVED

Do not equate `TOOL_VERSION` (`0.2.0` workspace) with parser version. Current `BinaryAnalysis`/`EvidenceRecord` have no independent parser version field/constant. MVP records `tool_version` (existing), `feature_model_version` (`layertrace.detection.features.v1`), parser module label (`pe`/`elf`/`macho`), and explicit `parser_version: null` + `parser_provenance_status: NOT_INDEPENDENTLY_VERSIONED` in `FeatureProvenance`/Findings/docs. No fake parser version. Future independent parser-version ADR/phase outside MVP unless direct necessity.

### Decision 7 — Resource limits — RESOLVED (provisional defaults pending benchmark)

Separate `DetectionLimits` inside detection payload; do not modify `AnalysisLimits`; separate deterministic work-unit counter (no similarity candidate-cap semantics); single-threaded, no background threads/network/filesystem evaluation. Provisional unbenchmarked table: max_rules 64/hard256, conditions/rule 64/256, eval depth 8/16, max_findings 20,000/100,000 (covers 2048 files × 5 rules = 10,240 + headroom), evidence refs/finding 64/256, work budget 10,000,000/100,000,000 units, memory 128 MiB/512 MiB accounted, deadline 60,000/600,000 ms, check interval 4,096/65,536 units, not-evaluated sample 256/4,096. Stop semantics: PARTIAL with stop reason/evaluated vs not-evaluated disclosure; no clean/safe; incomplete not NO_MATCH; explicit benchmark plan Phase 5 before numeric freeze. No arbitrary production defaults claimed.

### Decision 8 — Dataset/Ground Truth — RESOLVED with limitation

`Malicious Ground Truth = NOT AVAILABLE`. No malware detection accuracy/precision/recall/family claims; synthetic fixtures validate rule logic only; local benign controls only with known identity/provenance; existing external corpus (`D:\v031-corpus`, 83 files) and similarity fuzz/evaluation data are not assumed labeled benign/malicious; similarity scores never security verdicts; no malware downloads; threshold/heuristic rules deferred/disabled until independent calibrated data; metrics report counts/rates only when denominators/labels trusted else `NOT AVAILABLE`.

## 3. Initial rule set approval and feature support check

All 5 rules approved provisionally at version 1 in `layertrace.ruleset.v040.1`, status `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW` (not runtime active merely by approval). Full conditions/evidence/activation gates in `V040_APPROVED_RULE_SET.csv`, details in ADR-012/feature CSV.

- **`LT-INTEGRITY-0001`** (PE/ELF section raw-range out-of-bounds diagnostic; StructuralObservation; INFO): supported by existing stable parser codes `PE_SECTION_OUT_OF_BOUNDS`/`ELF_SECTION_OUT_OF_BOUNDS`; no invented diagnostic; header unparsed → diagnostic feature UNKNOWN → INDETERMINATE. **Supported, not deferred.**
- **`LT-INTEGRITY-0002`** (PE alignment relationship inconsistency; StructuralObservation; INFO): supported by existing `PeInfo.section_alignment`/`file_alignment`; derived feature only PRESENT(true/false) when PE parsed & both nonzero; true iff `file_alignment > section_alignment` OR (`section_alignment < 0x1000` && `file_alignment != section_alignment`); equal small alignment legitimate not flagged; zero/missing/truncated default → UNKNOWN not MATCH (`unwrap_or(0)` has no presence bit). **Supported with conservative availability; requires boundary/benign tests; can be downgraded/disabled if FP unresolved.**
- **`LT-STRUCT-0001`** (non-zero PE entry RVA outside fully parsed sections; StructuralObservation; INFO): supported by `PeInfo.entry_point_rva` + parsed `SectionInfo`; derived enum `NO_ENTRY_POINT`/`INSIDE`/`OUTSIDE` availability only when PE parsed & sections complete (`declared>0`, `parsed==declared`, no PE_SECTION_LIMIT/PE_TRUNCATED/PE_NO_SECTIONS), exact parser span `rva>=VA && rva<VA+max(vsize,fsize)`; incomplete sections → UNKNOWN (even zero entry); complete+outside→MATCH. **Supported.**
- **`LT-STRUCT-0002`** (PE/ELF writable+executable section; SecurityObservation; LOW): supported by existing PE/ELF `SectionInfo` flags; complete parse check; canonical bounded descriptors expose affected section names/offsets/sizes/permissions; empty complete set NO_MATCH; incomplete/absent section headers UNKNOWN; Mach-O excluded due mixed segment/section protection semantics; not SuspiciousIndicator. **Supported PE/ELF.**
- **`LT-STRUCT-0003`** (Mach-O encryption metadata present; StructuralObservation; INFO): supported by existing `MachOInfo.encrypted` (LC_ENCRYPTION_INFO/64 cryptid!=0) / `encrypted_binary` indicator; PRESENT(true) if observed (even later truncation; first slice scope noted); PRESENT(false) only if load-command scan complete & fat slices<=1; incomplete/multi-slice unobserved → UNKNOWN; no malware/packing inference. **Supported with slice/load-command limits.**

No rule is `DEFERRED — INSUFFICIENT FEATURE SUPPORT` at design time; activation gates may downgrade/defer any failing rule if tests show predicate unreliable; no parser features added to rescue a rule.

## 4. Feature contract review (actual source fields)

Complete table in `V040_FEATURE_CONTRACT.csv` (15 rows). Re-inspected source confirms:
- PE fields `section_alignment`, `file_alignment`, `entry_point_rva`, `number_of_sections`, `pe` Option; parser uses `unwrap_or(0)` for optional header fields (presence ambiguity handled by conservative availability); section span rule uses `virtual_size.max(raw_size)` in `pe.rs`; diagnostics `PE_SECTION_OUT_OF_BOUNDS`, `PE_SECTION_LIMIT`, `PE_TRUNCATED`, `PE_NO_SECTIONS` exist; `PE_BAD_OPTIONAL_HEADER` exists; `PE_SECTION_OUT_OF_BOUNDS` emitted in section parsing.
- ELF `ElfInfo.section_header_count`, parsed `sections` excludes index 0, section flags produce `SectionInfo.readable/writable/executable`; diagnostics `ELF_SECTION_LIMIT`, `ELF_TRUNCATED`, `ELF_SECTION_OUT_OF_BOUNDS` exist; some caps silent (dynamic entries/symbols) documented; no parser change.
- Mach-O `MachOInfo.encrypted`, `fat_architectures` (first slice only), `number_of_commands`, MAX_LOAD_COMMANDS=512; diagnostics `MACHO_LOAD_COMMAND_LIMIT`, `MACHO_TRUNCATED`, `MACHO_BAD_LOAD_COMMAND` etc.; `LC_SYMTAB` deferred/imports/exports empty; rule 5 availability accounts for first-slice/load-command completeness.
- Existing `artifact.format`/`BinaryAnalysis.format`; artifact SHA; no new feature fields invented; raw section range info only via existing diagnostic codes; no raw-range field/flag added.

Features deferred/not in MVP: overlay/data directories/imports/exports/section entropy/whole-file entropy/full Mach-O symbols/ELF hardening/derived-layer binaries etc.; no evidence for unused values.

## 5. Remaining checks / compatibility summary

- **Data ownership / deps:** detection pure; analyzer owns artifact/layer/evidence/report/graph; no circular deps; CLI presentation only; verified against existing crate dependency direction.
- **Schema/serialization:** deterministic canonical fields/no floats/timestamps/paths/random/machine data in Finding IDs; `FeatureObservation`≠`EvidenceReference`≠`RuleEvaluationResult`≠`DetectionFinding`≠`Rule Match`≠`AnalysisCompleteness`; frozen in `V040_SCHEMA_DECISIONS.md`.
- **Evidence:** single ledger, additive evidence type only, existing IDs/formula preserved by source inspection; duplicate-evidence avoidance policy/reuse; capacity failure no MATCH without evidence. `V040_EVIDENCE_COMPATIBILITY.md`.
- **Report/signature:** optional field design proof from serde/source inspection + actual historical fixtures test plan + frozen signed fixture plan; conditional pass; fallback versioned separate document if tests fail.
- **Graph v1:** sufficient for MVP via existing nodes/edges/metadata; no schema change; dedicated detection node types/graph v2 deferred; exact rebuild/limits obligations documented.
- **Missing data semantics / resource stop semantics / error handling:** frozen truth tables/availability/status/stop matrix; no safe/malicious inversion; PARTIAL explicit.
- **Format-specific features:** explicit PE/ELF/Mach-O columns and N/A/Unknown rules; no cross-format assumptions; no derived layers.

## 6. Documentation deliverables in this closure folder

All 16 required files exist (plus no source changes):
1. `V040_DECISION_CLOSURE_REPORT.md` (this file)
2. `V040_FINAL_MVP_SPECIFICATION.md`
3. `V040_APPROVED_RULE_SET.csv`
4. `V040_FEATURE_CONTRACT.csv`
5. `V040_SCHEMA_DECISIONS.md`
6. `V040_EVIDENCE_COMPATIBILITY.md`
7. `V040_LIMITS_AND_BENCHMARK_PLAN.md`
8. `V040_PHASE1_IMPLEMENTATION_PLAN.md`
9. `V040_OPEN_RISKS.csv`
10. `ADR-012-MVP-RULE-APPROVAL.md`
11. `ADR-013-REPORT-EVIDENCE-COMPATIBILITY.md`
12. `ADR-014-PARSER-PROVENANCE.md`
13. `ADR-015-MVP-GROUND-TRUTH.md`
14. `baseline-git-state.txt`
15. `final-git-state.txt`
16. `manifest.sha256`

## 7. Repository preservation

- Baseline/final Git state captured in folder; branch/HEAD/main unchanged; staged 0; tracked modified files 17 (pre-existing, unchanged list); status entries baseline 53 → final 53 and baseline/final state files identical (only new folder content under already-untracked `artifacts/`).
- No production/test source, Cargo configuration, graph/report/evidence schema, CLI command, fuzz target, seed, historical evidence, or previous docs were modified. No commit/push/merge/rebase/reset/clean/checkout/stash, no dependencies/tools/network, no files deleted, no Phase 1 started.
- Manifest covers all 15 files in `decision-closure-r2/` recursively except manifest itself; verified 0 mismatches. The prior `decision-closure-r1/` folder and its 15-entry manifest remain intact and unchanged.

## 8. Final answers required by the task

1. **Six decisions resolved?** Yes — Decisions 1–8 in the prompt (placement, rule representation, 3VL, evidence/report/graph integration, root-only scope, parser provenance, resource limits, ground truth) are frozen; duplicate operator `Any` resolved as `Any` + `SetContainsAny`; report/evidence design compatibility conditional on Phase 3 actual historical tests with fallback.
2. **Five approved rules?** `LT-INTEGRITY-0001` (StructuralObservation INFO), `LT-INTEGRITY-0002` (StructuralObservation INFO), `LT-STRUCT-0001` (StructuralObservation INFO), `LT-STRUCT-0002` (SecurityObservation LOW), `LT-STRUCT-0003` (StructuralObservation INFO), version 1 in `layertrace.ruleset.v040.1`, approval status pending Phase 2 tests/benign review; all predicates supported by existing parser fields/diagnostics with conservative UNKNOWN semantics.
3. **Features actually present?** artifact.format/sha; parser diagnostic codes; PE section_alignment/file_alignment/entry_point_rva/number_of_sections/sections flags/presence Options; ELF section_header_count/sections flags; Mach-O encrypted/fat_architectures/number_of_commands; existing diagnostics; details in feature CSV. Derived features are deterministic documented transformations of those fields, not parser additions.
4. **Features deferred?** overlay/data directories/imports/exports/entropy/whole-file entropy/PE resources/TLS/debug/.NET/Authenticode/ELF hardening/relocations/symbol versions/Mach-O symbols/imports/exports/code-signing/fat all slices/derived-layer binary analysis/similarity context/external rules/threshold heuristics etc.
5. **Evidence Integration compatible?** Design-level yes with conditions: reuse existing ledger; additive `DetectionFeature` variant only (no changes to old variants/fields/computed IDs); evidence only for evaluated observations; reuse exact existing records where semantically matching; capacity failure no MATCH without evidence; mandatory Phase 3 old-report evidence-ID/ledger tests.
6. **Optional report field preserves historical compatibility/signatures?** At design level yes: `CaseReport.detections: Option<...>` serde default/skip-none placed after graph before integrity; old reports omit field/re-serialize identical; seals canonical bytes unchanged; signatures canonical bytes unchanged; old binaries fail closed on new reports. Conditional on mandatory tests on actual historical reports (`legacy_v011/case-011`, `audit/legacy-cases/case-011`, `case-012`) and frozen signed fixture derived from actual historical report bytes (no committed historical signature file exists); if any fails, fallback versioned separate detection document; do not mutate old reports/signatures. No code changed now.
7. **Is Graph v1 sufficient?** Yes for MVP: reuse existing `EVIDENCE` nodes + `BINARY_FINDING` (`INDICATOR` + `finding_subtype=detection_finding` + bounded metadata) + existing edges; no new node/relationship types/schema bump; full condition details in report; graph rebuild/limits/verify update required Phase 3; dedicated detection types/graph v2 deferred.
8. **Parser provenance status?** `TOOL_VERSION` (currently `0.2.0`) is not Parser Version; no independent parser version exists in current `BinaryAnalysis`/`EvidenceRecord`. MVP records `tool_version` + independent `feature_model_version` + parser module label + explicit `parser_version: null` and `parser_provenance_status: NOT_INDEPENDENTLY_VERSIONED`; no fake parser version; future parser version ADR outside MVP.
9. **Resource limits needing measurement?** All provisional DetectionLimits defaults: max_rules, max_conditions_per_rule, max_evaluation_depth, max_findings (20,000), max_evidence_refs_per_finding, work_budget_units (10,000,000), memory_budget_bytes (128 MiB), deadline_ms (60,000), check_interval_units (4,096), max_not_evaluated_records; plus work-unit accounting precision, memory charge/release, deadline bounded gap, evidence/graph serialization sizes; benchmark plan Phase 5 before final freeze.
10. **First executable phase?** `V0.4.0 Phase 1 — Detection Rule Model & Validation Core` (plans in `V040_PHASE1_IMPLEMENTATION_PLAN.md`), not started.
11. **Files changing in Phase 1 (future only)?** `Cargo.toml` workspace member/dependency, new `crates/detection/Cargo.toml`, `crates/detection/src/{lib.rs,rule.rs,condition.rs,feature.rs,logic.rs,evaluate.rs,model.rs}`, crate tests, `Cargo.lock`; no analyzer/evidence/graph/report/CLI/parser/fuzz changes.
12. **Remaining risks?** Parser version gap (R-01), Rule2 FP/alignment semantics (R-02), Rule3 section completeness (R-03), Rule4 descriptor size/Mach-O exclusion (R-04), Rule5 Mach-O fat/load-command scope (R-05), Rule1 diagnostic drift (R-06), report/signature compatibility tests/fallback (R-07), old-binary fail-closed (R-08), derived-layer gap (R-09), malicious ground truth absent (R-10), unbenchmarked limits (R-11), graph v1 metadata/limits (R-12), operator duplicate resolved (R-13 closed), parser silent caps/defaults (R-14), scope creep (R-15). None block Phase 1; mitigations/gates in `V040_OPEN_RISKS.csv`.

**Final question — is the MVP clear and bounded enough to start building the first Detection Engine component without redesign or uncontrolled expansion?**

**Yes. The frozen MVP specification is clear, bounded, source-grounded, and ready for a Phase 1 prompt/implementation task limited to the pure Detection Rule Model & Validation Core; no redesign is needed, and all deferred features remain explicitly outside MVP. Phase 1 is not started here.**
