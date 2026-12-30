# LayerTrace V0.4.0 — Implementation Roadmap (Documentation/Planning Only)

No implementation phase is started in this architecture task. All paths/types below are **Proposed** future work unless explicitly marked Existing. Every phase must preserve historical evidence, report/graph schemas, and existing tests.

## Phase 0 — Architecture Approval (current phase)

- **Objective:** review and approve V0.4.0 architecture, rule model, three-valued logic, result/evidence integration, resource limits, MVP scope, ADRs, and open decisions.
- **Dependencies:** this document set in `artifacts/v0.4.0-architecture/` and `docs/V0.4.0_DETECTION_ENGINE_ARCHITECTURE.md`.
- **Files/Crates likely affected:** none (documentation only); no `Cargo.toml`, source, test, fuzz, or evidence changes.
- **Expected tests:** none executing; architecture validation report checks source inspection evidence, completeness of deliverables, Git state preserved, manifest hashes.
- **Acceptance criteria:** all required deliverables present; no source/test/Cargo modification; historical evidence untouched; final verdict recorded (`ARCHITECTURE READY WITH OPEN DECISIONS` for this proposal); open decisions explicitly listed for approval.
- **Risks:** over-scoping MVP, assumptions about parser data; mitigated by `CURRENT_COMPONENT_CAPABILITY_MAP.md` and compatibility matrix.
- **Exit conditions:** independent architecture approval/decision record; open decisions resolved or explicitly accepted as MVP constraints.

## Phase 1 — Rule Model and Validation (Proposed future work)

- **Objective:** create the new `layertrace-detection` crate with static declarative rule model, condition AST, rule IDs/versions/status/provenance, bounded validation, deterministic diagnostics, and 3-valued feature/value types; no evaluation of production rules yet beyond validation/tests.
- **Dependencies:** Phase 0 approval; existing `layertrace-core`, `layertrace-binary-analysis`; existing workspace deps `serde`, `thiserror` only. No new external dependency or network install.
- **Files/Crates likely affected (Proposed):**
  - `Cargo.toml` workspace members/dependencies add `layertrace-detection` (future phase).
  - New `crates/detection/Cargo.toml`, `crates/detection/src/lib.rs`, `src/rule.rs`, `src/model.rs`, `src/feature.rs`, `src/evaluate.rs`, `src/rules.rs` (names illustrative; minimal module split to be chosen during implementation); tests in-crate or `crates/detection/tests/`.
  - No edits to parser, fuzz targets, seeds, or existing crates in this phase except workspace manifest/dependency wiring.
- **Expected tests:** rule validation (duplicates, unknown feature, format-feature mismatch, empty All/Any, depth/condition caps, type mismatch, bounds, unsupported operator, incompatible engine/version), ID/version stability, canonical serialization, feature availability/value types, deterministic diagnostics.
- **Acceptance criteria:** invalid rules rejected with stable diagnostics; valid static rule set resolves deterministically; no network/fs/clock/random in detection crate; no public API requiring evidence/graph/analyzer; docs/tests updated; workspace builds/tests green.
- **Risks:** over-engineering AST/operators; keep operator set bounded and MVP-small; avoid adding regex/external rule parser.
- **Exit conditions:** independent review of validation/type/version tests + no dependency/reverse-dependency violations; static rule registry contains only validated specs (no active rules needed until Phase 4).

## Phase 2 — Deterministic Evaluation Core (Proposed future work)

- **Objective:** implement feature extraction from root `BinaryAnalysis` (MVP feature subset), three-valued truth tables, bounded AST evaluator, deterministic order/dedup/finding ID computation, work/memory/deadline cooperative controls and partial/error statuses; no evidence ledger or CLI integration yet.
- **Dependencies:** Phase 1; existing `BinaryAnalysis`/diagnostics/section/header fields; no parser changes required for MVP features.
- **Files/Crates likely affected (Proposed):** `crates/detection/src/feature.rs`, `src/evaluate.rs`, `src/model.rs` additions; `crates/detection/tests/*`; no analyzer/graph/evidence changes yet.
- **Expected tests:** complete truth tables (9 AND/OR combos, 3 NOT, operator×availability table), rule outcome mapping, missing/partial features/unknown reasons, boundaries (zero/equality/alignment/section range), contradictory inputs, deterministic ordering/dedup/finding IDs, work/memory budget stops and partial prefix, deadline check tests with fake clock/callback, no unknown-to-false coercion, serialization roundtrip.
- **Acceptance criteria:** all truth-table/boundary/partial tests pass; findings deterministic across repeated runs/paths (detection payload); `work_units <= work_budget`; no unbounded recursion/loop; feature extractor provenance includes source/format/raw-vs-derived/extractor version and current parser-version gap note; no evidence/graph semantics needed yet.
- **Risks:** partial/truncation feature semantics; bounded deadline gaps; IDs unintentionally including path/time/float; mitigate with compatibility matrix, integer quantization, determinism tests.
- **Exit conditions:** independent review of feature mappings/completeness rules and work/deadline tests; no runtime panics on malformed/partial inputs; no production rules activated yet if Phase 4 not complete.

## Phase 3 — Evidence and Graph Integration (Proposed future work)

- **Objective:** add `EvidenceType::DetectionFeature` (Proposed) and analyzer bridge to record canonical feature evidence; add optional `CaseReport.detections`; extend graph bridge/GraphBuilder neutral detection facts to map findings into existing `BINARY_FINDING`/`EVIDENCE` nodes and existing edges; extend `verify_case`/`verify_evidence_graph` to validate detection schema/IDs/evidence refs and rebuild equality; preserve old reports/evidence/graph byte-for-byte behavior.
- **Dependencies:** Phase 2; existing evidence ledger, analyzer model/evidence_bridge/graph_bridge/verify, investigation-graph; optional additive parser version metadata only if approved.
- **Files/Crates likely affected (Proposed):** `crates/evidence/src/record.rs` (new variant only; preserve old IDs); `crates/analyzer/src/model.rs` (optional `detections` field, serde default/skip none), `src/detection_bridge.rs` (new), `src/scan.rs`/`inspect.rs` wiring (root binaries MVP), `src/graph_bridge.rs`, `src/verify.rs`; `crates/investigation-graph/src/source.rs`/`build.rs`/`lib.rs` (neutral `DetectionFindingFact`/builder method; reuse existing node/edge types; graph schema v1 unchanged); `crates/detection` feature/evidence draft type as needed; tests.
- **Expected tests:** ledger IDs old records unchanged; new feature evidence deterministic/idempotent; evidence capacity failure no MATCH; graph build/validate/roundtrip; verify_case old reports unchanged; new report verify includes detections/graph equality; tampered detection condition/evidence fails; graph schema/historical tests; no duplicate evidence/nodes.
- **Acceptance criteria:** old reports/graphs verify identically; new sealed report includes detections and verifies; graph remains `layertrace.graph.v1` and validates; every evaluated condition has evidence ID/provenance; unsupported/not-applicable handling correct; no graph limit violation in bounded cases; documentation updates (evidence/report/schema docs).
- **Risks:** modifying old hashing/serialization; graph limits metadata; evidence ledger capacity; verify rebuild mismatch. Mitigate with strict additive fields/defaults, tests with historical fixtures, bounded metadata.
- **Exit conditions:** independent review of compatibility/integrity tests; old evidence/graph manifests still valid; detection graph facts fully reconstructible from sealed report.

## Phase 4 — Initial Rule Set (Proposed future work)

- **Objective:** implement and validate the small active MVP rule set from `INITIAL_MVP_SCOPE.md` (5 proposed exact structural/security rules), static registry/version `DETECTION_RULE_SET_VERSION`, rule tests and rule provenance/rationale; no suspicious/threshold rules.
- **Dependencies:** Phases 1–3; approved rule definitions/IDs; synthetic fixtures; evidence/graph integration.
- **Files/Crates likely affected (Proposed):** `crates/detection/src/rules.rs` (or `rules/` module); `crates/detection/tests/`/fixtures; `crates/detection` rule-set version constant; CLI/test fixtures only later Phase 5; maybe analyzer integration test data. No changes to parsing/similarity/filter v4/fingerprints.
- **Expected tests:** every rule has positive, negative, unknown-data, boundary, contradictory-input tests; evidence mapping tests; format-specific N/A tests; deterministic expected findings; benign synthetic variants; no rule matches on missing/truncated data as if complete.
- **Acceptance criteria:** all 5 rules documented/versioned/tested; rule review confirms no malware verdict wording; no guessed thresholds; active rules exact structural/security only; rule-set validation clean; every condition evidence ID present; unknown/partial cases produce INDETERMINATE/PARTIAL as required; no `SUSPICIOUS_INDICATOR` active.
- **Risks:** legitimate FP for alignment/entry/RWX (documented in FP strategy), rule wording implying maliciousness, evidence ledger growth; mitigate with benign review, conservative severity/class, evidence dedup.
- **Exit conditions:** independent rule review/tests + benign FP audit acceptable (or rules downgraded/disabled); rule set version frozen for MVP.

## Phase 5 — CLI and Reporting (Proposed future work)

- **Objective:** integrate detection output into `layertrace scan` sealed report and existing `report`/JSON views; render human-readable findings/status/unknown/partial warnings; map exit codes for partial/resource states; optionally add a standalone re-evaluation command writing a new output document (never modifying historical reports); update docs.
- **Dependencies:** Phases 3–4; analyzer/CLI existing code; no new external deps ideally (clap/serde already present).
- **Files/Crates likely affected (Proposed):** `apps/layertrace-cli/src/main.rs` (run_scan detection result summary/exit), `render.rs` (detection summary/finding display; explicit no-safe statement), possibly new `detection_cli.rs` for optional `detect` re-evaluation command; analyzer exports; CLI tests `apps/layertrace-cli/tests/*`; docs `REPORT_SCHEMA.md`/`EVIDENCE.md`/new detection doc (future phase, not now).
- **Expected tests:** CLI scan JSON contains sealed `detections`; human output shows counts/status/evidence IDs/rules; no findings ≠ safe; PARTIAL/FAILED/unsupported clearly distinguished; exit codes partial (proposed 2), resource error (6), unsupported (7); historical CLI v032/v033/graph tests pass; re-evaluation writes new file and does not touch case report/signature.
- **Acceptance criteria:** all CLI/historical compatibility tests pass; JSON/human output consistent with schema/determinism; no rule logic in CLI; no historical command behavior changed for old reports; explicit status messages verified.
- **Risks:** exit-code/CLI backward compatibility, stdout JSON purity, user misreading no-findings; mitigate with explicit wording, tests, unchanged old report outputs.
- **Exit conditions:** independent CLI/output/schema review; report/graph verification remains green.

## Phase 6 — Evaluation, Hardening, and Acceptance (Proposed future work)

- **Objective:** build independent corpus/evaluation harness; run unit/rule/integration/regression/fuzz/resource benchmarks; calibrate/approve or defer heuristic rules; harden deterministic IDs/ordering/partial behavior; finalize docs/limits and Windows x86-64 GNU scope claims.
- **Dependencies:** Phases 1–5; approved data/labels; fuzz tooling existing on Windows GNU; no network malware download.
- **Files/Crates likely affected (Proposed):** evaluation harness (e.g., `crates/detection/examples/evaluate_v040.rs` or dedicated test/bench harness), `crates/detection/tests/*`, fuzz targets/`fuzz/Cargo.toml` additions (`detection_evaluator`, `detection_result_validation`; rule parser fuzz only if external rules approved later), documentation in `docs/`, evidence artifacts in a new future folder; no edits to historical artifacts.
- **Expected tests/benchmarks:** unit/logic/rule/integration/regression suites; golden determinism; deterministic order/dedup; work/memory/deadline boundary/partial tests; fuzz smoke/campaign for evaluator/JSON validation (and rule parser if external); corpus evaluation metrics with explicit not-available gaps; historical report/graph verification; benchmark proposed DetectionLimits; release/workspace tests.
- **Acceptance criteria:** no HIGH/CRITICAL findings; all selected rules pass rule tests + benign FP review; no guessed production thresholds; partial/unknown/not-applicable/failed semantics proven; deterministic reproducible evidence; old reports/evidence/graphs intact; resource defaults benchmarked or explicitly proposed/approved; fuzz runs recorded with binary SHA/executions/issues; final evaluation report lists ground-truth limitations honestly; architecture updates/ADRs recorded.
- **Risks:** false confidence from synthetic/limited corpus; resource regressions; silent parser truncation; scope creep into sandbox/ML/plugin framework. Mitigate with independent validation/held-out data, strict MVP boundaries, explicit NOT AVAILABLE reporting, no threshold activation without calibration.
- **Exit conditions:** independent acceptance review of V0.4.0 MVP; limitations documented; future phases (derived-layer binary analysis, additional extractors, threshold rules, external rules, similarity context, dedicated graph v2) explicitly deferred and not hidden.
