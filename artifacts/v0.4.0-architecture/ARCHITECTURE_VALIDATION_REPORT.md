# LayerTrace V0.4.0 — Architecture Validation Report

This validation checks the architecture specification against the repository and the task's acceptance criteria. It is a documentation/design phase: **no execution tests were added or run against detection code because no detection code exists or was allowed to be created.** Source inspection, deliverable completeness, schema consistency, and repository-state preservation were validated.

## 1. Repository and preservation validation

| Check | Result |
|---|---|
| Working directory | `D:\layertrace` |
| Branch | `feature/v0.2-evidence-graph` |
| HEAD | `fc97d1e32ee88b0691fb2b3da16050f8213c58a2` |
| main | `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2` |
| Staged changes | 0 |
| Tracked modified files | 17 pre-existing (unchanged list; no V0.4.0 source edits) |
| Status entries | Baseline 52 → final 53; only new status entry is `?? docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md`; all V0.4.0 evidence is inside new `artifacts/v0.4.0-architecture/` under existing untracked `artifacts/` |
| Production/test source, Cargo manifests, fuzz targets, seeds | **Not modified** |
| Historical evidence/manifests | **Not modified**; preserved manifest hashes still match earlier verified values: V0.3.3 `8abc1f87…63a4b82`, Revision 2 `66c0dda6…023947b`, Independent Review r1 `bd0066b0…0d7ed57`, V0.3.4.1 repair `6eb354cb…5eab45` |
| Git history operations | None (no commit/push/merge/rebase/reset/clean/checkout/stash/branch change) |
| Dependencies/tools/network | No additions, installs, or network downloads |
| New external file | `docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md` (byte-identical canonical copy of artifact `V040_DETECTION_ENGINE_ARCHITECTURE.md`; proposed path did not exist before creation) |
| Baseline/final state files | `baseline-git-state.txt` captured before evidence writes; `final-git-state.txt` captured after all documentation writes |

## 2. Source inspection evidence (actual repository facts used)

- Workspace members/dependencies: root `Cargo.toml` lists `core`, `evidence`, `file-intelligence`, `layer-engine`, `binary-analysis`, `investigation-graph`, `similarity`, `reporting`, `analyzer`, `layertrace-cli`; workspace version `0.2.0`; no detection crate exists.
- Parser fields/caps/diagnostics: `crates/binary-analysis/src/model.rs`, `pe.rs`, `elf.rs`, `macho.rs`, `strings.rs`, `entropy.rs` (PE imports/exports/sections; ELF needed libs/dynamic symbols/section flags; Mach-O first fat slice, dylibs, LC_MAIN/encryption, deferred LC_SYMTAB; fixed caps and diagnostics inspected).
- Analyzer root-only binary analysis and report schema: `crates/analyzer/src/scan.rs`, `inspect.rs`, `model.rs`, `evidence_bridge.rs`, `graph_bridge.rs`, `verify.rs`, `store.rs`, `walk.rs`, `case.rs`.
- Evidence ledger/IDs: `crates/evidence/src/record.rs`, `ledger.rs` (`EvidenceType` 13 variants, `computed_id`, ledger verification/idempotency/capacity).
- Graph schema/validation/integration: `crates/investigation-graph/src/model.rs`, `source.rs`, `build.rs`, `validate.rs`, `ids.rs`, `limits.rs`; similarity graph reuse in `crates/similarity/src/graph.rs`.
- Similarity engine/capabilities/budgets: `crates/similarity/src/lib.rs`, `fingerprint.rs`, `compare.rs`, `corpus.rs`, `snapshot.rs`, `limits.rs`, `memory.rs`.
- Reporting/signing: `crates/reporting/src/lib.rs`, `signing.rs`.
- CLI/commands/exit codes/limits/supervisor: `apps/layertrace-cli/src/main.rs`, `graph_cli.rs`, `similarity_cli.rs`, `render.rs`, `supervisor.rs`, `job_object.rs`.
- Core limits/types/version/time/hash: `crates/core/src/limits.rs`, `types.rs`, `version.rs`, `diagnostic.rs`, `time.rs`, `hash.rs`.
- File intelligence/layer extraction: `crates/file-intelligence/src/*`, `crates/layer-engine/src/*`.
- Existing docs: `docs/LIMITS.md`, `docs/EVIDENCE.md`, `docs/REPORT_SCHEMA.md`, `docs/ROADMAP.md`, similarity/V0.3.4.x docs.

## 3. Deliverable completeness check

All required deliverables exist in `artifacts/v0.4.0-architecture/` (plus additional ADRs 006–011 and the root docs copy):

1. `V040_DETECTION_ENGINE_ARCHITECTURE.md`
2. `CURRENT_COMPONENT_CAPABILITY_MAP.md`
3. `DETECTION_DATA_FLOW.md`
4. `DETECTION_RULE_MODEL.md`
5. `THREE_VALUED_LOGIC_SPEC.md`
6. `DETECTION_FINDING_SCHEMA.md`
7. `EVIDENCE_INTEGRATION_DESIGN.md`
8. `FORMAT_FEATURE_COMPATIBILITY_MATRIX.csv` — validated CSV: 6 columns, 52 data rows
9. `FALSE_POSITIVE_FALSE_NEGATIVE_STRATEGY.md`
10. `RESOURCE_LIMITS_DESIGN.md`
11. `DETERMINISM_AND_REPRODUCIBILITY.md`
12. `INITIAL_MVP_SCOPE.md`
13. `V040_IMPLEMENTATION_ROADMAP.md`
14. `ADR-001-DETECTION-PLACEMENT.md`
15. `ADR-002-RULE-REPRESENTATION.md`
16. `ADR-003-THREE-VALUED-LOGIC.md`
17. `ADR-004-EVIDENCE-INTEGRATION.md`
18. `ADR-005-RULE-VERSIONING.md`
19. `ARCHITECTURE_VALIDATION_REPORT.md` (this file)
20. `baseline-git-state.txt`
21. `final-git-state.txt`
22. `manifest.sha256` — covers all files in `artifacts/v0.4.0-architecture/` recursively except itself plus the canonical root docs copy; 28 entries, verified below
23. Additional ADRs covering all 12 required architecture decisions: `ADR-006-DETECTION-RESULT-SCHEMA.md`, `ADR-007-DETERMINISTIC-ORDERING.md`, `ADR-008-RESOURCE-BUDGETING.md`, `ADR-009-PARSER-FEATURE-OWNERSHIP.md`, `ADR-010-MVP-SCOPE.md`, `ADR-011-HISTORICAL-COMPATIBILITY.md`
24. Root documentation: `docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md` (byte-identical copy of the architecture spec)

## 4. Acceptance-criteria audit

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Current project capabilities reviewed from source | PASS | `CURRENT_COMPONENT_CAPABILITY_MAP.md`; Section 2 above |
| 2 | No assumed nonexistent features | PASS | Capability map gaps + compatibility matrix mark available/partial/unavailable/proposed; parser/Mach-O/ELF/PE gaps explicit |
| 3 | Detection placement clear | PASS | §3 architecture + ADR-001: new pure `layertrace-detection` crate consuming `BinaryAnalysis` |
| 4 | No circular dependencies | PASS | §3 dependency diagram + ADR-001: parsers/similarity never depend on detection; detection only core+binary-analysis; analyzer bridges |
| 5 | Data ownership defined | PASS | `DETECTION_DATA_FLOW.md` stage table + §3 ownership list (raw/parsed/features/evidence/similarity/findings/final) |
| 6 | Deterministic rule model defined | PASS | `DETECTION_RULE_MODEL.md` + ADR-002/007: static Rust `RuleSpec`+bounded AST; no code/regex/network |
| 7 | UNKNOWN handling defined | PASS | `THREE_VALUED_LOGIC_SPEC.md` + ADR-003: availability states/reasons, truth tables, unknown never false |
| 8 | NO_MATCH not proof of safety | PASS | Finding schema status semantics + three-valued doc + CLI design state explicitly |
| 9 | Every finding explainable | PASS | `DETECTION_FINDING_SCHEMA.md`: status/class/severity/evidence strength/completeness/condition results/provenance/versions |
| 10 | Every finding linked to evidence | PASS | `EVIDENCE_INTEGRATION_DESIGN.md` + ADR-004: existing ledger `DETECTION_FEATURE` evidence, condition evidence IDs, graph `EVIDENCE`/`SUPPORTED_BY` |
| 11 | Severity separated from confidence | PASS | Schema fields `severity`, `status`, `evidence_strength` (existing Confidence), `analysis_completeness`; no percentage confidence |
| 12 | Resource limits defined | PASS | `RESOURCE_LIMITS_DESIGN.md` + ADR-008: limits proposed/benchmark-pending, separate work/memory/deadline domains |
| 13 | Partial analysis handling defined | PASS | Resource/3VL/schema: `PARTIAL`, stop reasons, rule summaries/not-evaluated, no clean/safe conclusion; failure distinctions |
| 14 | PE/ELF/Mach-O compatibility evaluated | PASS | `FORMAT_FEATURE_COMPATIBILITY_MATRIX.csv` (52 rows) + §14; format-specific rules/features; gaps listed |
| 15 | FP/FN risks evaluated | PASS | `FALSE_POSITIVE_FALSE_NEGATIVE_STRATEGY.md`: legitimate categories, FP/FN sources, mitigations, data splits, metrics, ground-truth NOT AVAILABLE |
| 16 | MVP small and implementable | PASS | `INITIAL_MVP_SCOPE.md` + ADR-010: 10-feature subset, 5 exact rules, bounded operator set, existing ledger/graph reuse, minimal CLI |
| 17 | Tests and acceptance criteria prepared | PASS | Architecture §11 + roadmap phases: unit/rule/integration/regression/fuzz/determinism/resource/CLI tests and gates |
| 18 | No source/tests/Cargo modification | PASS | Git status: only new docs file; tracked modified list unchanged; artifact files only; no Cargo changes |
| 19 | Historical evidence unchanged | PASS | Preserved historical manifest hashes match earlier verified values; no historical paths written |
| 20 | No new dependencies | PASS | No Cargo files changed; architecture restricts detection to existing `serde`/`thiserror` workspace deps |
| 21 | No AI/ML/LLM/sandbox/network/execution in design | PASS | §1, rule model exclusions, FP/MVP docs explicitly forbid; sandbox recorded as far-future non-goal |
| 22 | Maintainability/non-expansion constraints | PASS | Single new pure crate, no microservices/brokers/plugins/DSL; deferred items explicit; proposed defaults marked unbenchmarked |

## 5. Consistency checks across documents

- Architecture/placement/dependency arrows agree across `V040_DETECTION_ENGINE_ARCHITECTURE.md`, `DETECTION_DATA_FLOW.md`, `CURRENT_COMPONENT_CAPABILITY_MAP.md`, and ADR-001/009.
- Rule fields/operators/statuses/versions agree across `DETECTION_RULE_MODEL.md`, `THREE_VALUED_LOGIC_SPEC.md`, `DETECTION_FINDING_SCHEMA.md`, `DETECTION_RULE_MODEL.md` constants table, ADR-002/003/005/006.
- Result/evidence/graph mapping agrees across `DETECTION_FINDING_SCHEMA.md`, `EVIDENCE_INTEGRATION_DESIGN.md`, ADR-004/006/011; graph schema remains `layertrace.graph.v1`; report optional detections preserves old seals.
- Feature availability/matrix rows agree with source-inspection capability map; format-specific gaps/limits are not hidden; derived-layer binary analysis is consistently marked unavailable/kernel gap.
- Resource/proposed defaults are consistently marked **Proposed/Unbenchmarked** across `RESOURCE_LIMITS_DESIGN.md`, ADR-008, main architecture, roadmap; no measured performance/accuracy figures claimed.
- MVP scope agrees across `INITIAL_MVP_SCOPE.md`, ADR-010, §9, and roadmap Phase 4; no suspicious threshold rules active; malicious ground truth is NOT AVAILABLE.
- Historical compatibility/re-evaluation statements agree across ADR-005/011, evidence/schema docs, and main architecture.

## 6. Manifest verification

`manifest.sha256` was generated over all deliverables (repo-root-relative paths; excludes itself) with 28 entries and independently verified by recomputing every SHA-256: **0 mismatches / 0 missing / 0 unreadable**. The canonical `docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md` is included in the manifest and is byte-identical to the artifact copy.

## 7. Open decisions carried to approval

1. Approve/revise the 5 proposed MVP rule IDs, predicates, severities, finding classes; no rule activates before rule tests + benign FP audit.
2. Approve additive `EvidenceType::DetectionFeature` + optional sealed `CaseReport.detections` placement and graph reuse mapping.
3. Confirm MVP root-binary-only scope; schedule derived-layer binary analysis separately (do not claim archive-child detection).
4. Approve parser-version provenance approach (additive parser metadata in future phase vs documented `TOOL_VERSION` + feature-model version limitation for MVP).
5. Benchmark/freeze proposed `DetectionLimits` defaults/work/memory accounting in Phase 6; current numbers are unbenchmarked proposals.
6. Define benign/anomaly evaluation corpus and label provenance; malicious ground truth remains NOT AVAILABLE; no guessed thresholds.

## 8. Verdict

**`ARCHITECTURE READY WITH OPEN DECISIONS`**

The architecture is complete, source-grounded, internally consistent, and preserves the repository and historical evidence. Implementation may begin only for the bounded MVP after the open decisions above are approved; heuristic/suspicious thresholds, derived-layer detection, external rules, similarity context, and dedicated graph schema changes remain deferred until their gaps are closed in separate approved phases.
