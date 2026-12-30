# LayerTrace V0.4.0 — Deterministic Detection Engine Architecture & Technical Specification

Status: Architecture & Specification only. No detection engine, rules, source, tests, Cargo manifests, fuzz targets, or historical artifacts were modified in this phase.
Repository: `D:\layertrace` (Branch `feature/v0.2-evidence-graph`, HEAD `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`, main `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`).
Evidence folder: `artifacts/v0.4.0-architecture/`.

## 1. Executive summary and verdict

**Verdict: `ARCHITECTURE READY WITH OPEN DECISIONS`**

The architecture is complete enough for review and for a bounded MVP after the specific open decisions in Section 18 are approved. It is grounded in actual source inspection: LayerTrace already provides PE/ELF/Mach-O static parsing, bounded layer extraction, SHA-256 content identity, evidence ledger, provenance-first investigation graph, sealed/signed reports, CLI verification, similarity engine, memory/work/deadline controls, and historical compatibility mechanisms. Detection will be a new pure, deterministic `layertrace-detection` crate consuming existing parser output, with analyzer-owned evidence/graph integration; no AI/ML/LLM, no sandbox/runtime execution, no microservices/plugins/large DSL.

Open decisions/gaps that prevent unconditional “ready for approval” are explicit and non-fatal for a tightly scoped MVP: MVP rule set/severity/IDs approval, proposed evidence type/report placement approval, unbenchmarked `DetectionLimits` defaults, no independent parser version yet, no binary analysis for derived archive children, and no verified detection ground truth for suspicious thresholds (so heuristic/suspicious rules remain inactive).

## 2. Existing capabilities inspected (summary)

Full matrix: `CURRENT_COMPONENT_CAPABILITY_MAP.md`.

- **Existing parsers** (`layertrace-binary-analysis`): PE rich header/sections/imports/exports + heuristic indicators; ELF header/program headers/sections/needed libraries/dynamic symbols + indicators; Mach-O thin/fat header (first slice), segments/sections, dylibs, install name, LC_MAIN entry, encryption flag; Mach-O symbols/imports/exports deferred. All no-panic bounds-checked with diagnostics/fixed caps; some gaps/silent limits documented.
- **File intelligence / layer engine**: content-based `FileKind`/`FileTypeDetection`, extension cross-check; ZIP/TAR/GZIP extraction + Base64/hex decode + embedded signature scan; content-addressed store; bounded depth/entries/compression/live-memory/work; other containers recognized but not extracted. **Gap:** analyzer binary-analyzes only root executables, not extracted child executables.
- **Evidence ledger** (`layertrace-evidence`): append-only content-addressed records, reproducible IDs, ledger verification, capacity; closed 13-variant `EvidenceType`; mostly textual `description`/`detection_method`, no structured feature fields/parser version.
- **Analyzer/report** (`layertrace-analyzer`): sealed `CaseReport` (`layertrace.report.v1`) with optional `memory`/`graph`, evidence bridge, graph bridge, verification of seal/artifacts/ledger/layer graph/graph rebuild/signature/case layout; no detection integration.
- **Graph** (`layertrace-investigation-graph`): deterministic `layertrace.graph.v1`, 5 node types (`ARTIFACT`,`LAYER`,`OPERATION`,`EVIDENCE`,`BINARY_FINDING`), 7 `BinaryFindingType` values, 8 relationships, 5 `ProvenanceOrigin` values, content-derived `nd-`/`ed-` IDs, clamped `GraphLimits`; similarity already reuses `BINARY_FINDING`/`INDICATOR` + metadata `finding_subtype`.
- **Reporting/signing**: deterministic JSON, SHA-256 seal, detached Ed25519 signature/trust.
- **Similarity engine** (`layertrace-similarity`): fingerprint v2, weighted-jaccard comparison, corpus modes COMPLETE/INDEXED/BOUNDED, candidate filter v4, snapshots/cursors, separate memory budget/default 512 MiB, work budget/default 100,000,000 units, timeout/default 60,000 ms; similarity match is context, INDEXED approximate; no similarity→detection dependency.
- **CLI**: scan/inspect/report/verify/graph/similarity/trust/sign/keygen; supervised worker with 15-min default wall clock + Windows Job Object memory/CPU limits; exit codes 0/1/2/3/4/5/6/7; no detection command yet.
- **Historical compatibility**: optional fields absent in old reports re-serialize absent; evidence IDs/content hashes/graph ID schemes must remain intact; `AnalysisLimits` is serialized in old report seals.

## 3. Architecture and placement

Detailed: `DETECTION_DATA_FLOW.md`, `ADR-001-DETECTION-PLACEMENT.md`.

```mermaid
flowchart TB
    subgraph Existing["Existing Layers"]
      CORE["layertrace-core"]
      FI["layertrace-file-intelligence"]
      LE["layertrace-layer-engine"]
      BA["layertrace-binary-analysis"]
      EV["layertrace-evidence"]
      IG["layertrace-investigation-graph"]
      REP["layertrace-reporting"]
      SIM["layertrace-similarity"]
      ANA["layertrace-analyzer"]
      CLI["layertrace-cli"]
    end
    subgraph Proposed["Proposed V0.4.0 Components"]
      DET["layertrace-detection crate<br/>feature extraction + rule model + 3VL evaluator"]
      DB["analyzer::detection_bridge<br/>evidence drafts + finding refs"]
      DR["CaseReport.detections optional<br/>DetectionReport schema"]
      GF["investigation-graph DetectionFindingFact<br/>reuse existing nodes/edges"]
    end
    FI --> ANA
    LE --> ANA
    BA --> ANA
    EV --> ANA
    IG --> ANA
    REP --> ANA
    ANA --> CLI
    SIM --> IG
    ANA --> DET
    DET --> BA
    DET --> CORE
    DET --> DB
    DB --> EV
    DB --> DR
    DR --> ANA
    DR --> GF
    GF --> IG
    ANA --> REP
```

- **Placement:** new pure crate `layertrace-detection` (Proposed) depending only on `core` + `binary-analysis` (+ existing workspace `serde`/`thiserror`), consuming existing `BinaryAnalysis`. Analyzer owns case orchestration, evidence recording, report sealing, and graph embedding. CLI calls analyzer/library; no detection logic in CLI.
- **Dependency rules:** parsers never depend on detection/evidence/graph/analyzer; fingerprinting/similarity never depend on detection; detection never depends on analyzer/evidence/graph/reporting/similarity/CLI; no circular dependencies. New crate is justified by pure independent evaluation/testing/fuzzing and mirrors separate `similarity` engine; service/plugin/microservice rejected for solo maintainability.
- **Ownership/data contract:**
  - raw bytes → content-addressed sink / input; never in detection results;
  - parsed metadata → `BinaryAnalysis` (owned by binary-analysis);
  - normalized similarity features → `Fingerprint` (similarity);
  - detection normalized features → `FeatureObservation`/`FeatureKey` (detection crate, Proposed);
  - evidence → `EvidenceLedger` only;
  - detection findings → optional sealed `CaseReport.detections` (Proposed);
  - final investigation → sealed `CaseReport` + embedded `InvestigationGraph` + optional signature.
- Full flow and stage table: `DETECTION_DATA_FLOW.md`; stage diagram includes deferred derived-layer binary analysis and optional similarity context (not MVP).

## 4. Data flow (summary)

`Input bytes → file intelligence / layer extraction → root BinaryAnalysis → detection FeatureExtractor → RuleEvaluator (3-valued, bounded) → DetectionFeature evidence drafts recorded in existing EvidenceLedger → DetectionFinding/DetectionReport → optional sealed CaseReport.detections → graph_bridge maps findings into existing BINARY_FINDING/EVIDENCE nodes + existing edges → verify_case/graph validation → CLI JSON/human report`.

Critical distinctions preserved:
- Raw file data, parsed metadata, normalized features, evidence records, similarity results, detection findings, final investigation results have separate owners/types and do not leak across boundaries.
- Detection findings anchored by `artifact_sha256` (content identity), not path/timestamp; CLI maps digest to root/file/layer paths.
- MVP detection uses root binaries only (`CaseReport.binaries`, already deduped by digest); derived archive children remain layer/evidence artifacts without binary features until a future derived-layer pipeline is implemented.
- Similarity results are separate documents; no similarity score-only verdict; if context is later added, `INDEXED`/approximate/completeness fields must be surfaced and absence of an INDEXED match never proves no relation.

## 5. Detection rule model and representation

Detailed: `DETECTION_RULE_MODEL.md`, `ADR-002-RULE-REPRESENTATION.md`, `ADR-010-MVP-SCOPE.md`.

**Selected representation:** static declarative Rust `RuleSpec` constants + bounded condition AST interpreted by generic evaluator. No executable closures, dynamic loading, shell/network/filesystem, regex, or large DSL. TOML/JSON external rules deferred with reasons (need parser/validator/provenance/fuzz; no current dependency; mutable external rule set adds solo-maintenance risk).

Rule fields: `id` (stable immutable `LT-<CATEGORY>-<digits>`), `version` (u32), `name`, `description`, `category`, `supported_formats`, `required_features`, `condition` AST, `severity` (triage priority, not probability; INFO/LOW conservative MVP), `finding_class` (`STRUCTURAL_OBSERVATION`, `SECURITY_OBSERVATION`, `SUSPICIOUS_INDICATOR` reserved), `evidence_requirement` (all evaluated observations require evidence), `availability_policy` (no unknown→false), `provenance` (origin/rationale/review basis), `compatibility`, `status` (`ACTIVE`/`EXPERIMENTAL`/`DEPRECATED`/`DISABLED`).

Operators: `All`/`Any`/`Not`; `FeaturePresent`/`FeatureAbsent`; `Eq`/`Ne`; `Lt`/`Le`/`Gt`/`Ge`; `BetweenInclusive`; `InSet`; `SetContains`/`SetContainsAny`; `CountAtLeast/AtMost/Equals`; bounded typed values, no floats (entropy scaled integer). Empty `All`/`Any` invalid; AST node/depth/rule/finding/evidence-ref bounds validated; no regex/arbitrary expressions.

## 6. Rule evaluation semantics and three-valued logic

Detailed: `THREE_VALUED_LOGIC_SPEC.md`, `ADR-003-THREE-VALUED-LOGIC.md`.

- Strong Kleene `TRUE/FALSE/UNKNOWN`: NOT swaps T/F preserves U; AND FALSE dominates (T∧U=U; F∧anything=F; U∧U=U); OR TRUE dominates (F∨U=U; T∨anything=T; U∨U=U). Full truth tables in spec.
- Feature availability: `Present(value)`, `AbsentConfirmed` (only on provable complete extraction), `Unknown(reason)` with closed reasons (unsupported format, header unparsed, feature not implemented, parser truncated/limit/silent-cap partial, budget/deadline, evidence capacity, internal error). Missing/unknown never becomes FALSE; absence predicates require `AbsentConfirmed`.
- Partial/truncated data: aggregate/total predicates return UNKNOWN unless feature definition certifies an individual observed fact; conservative unknown default.
- Evaluation deterministic declaration order; no short-circuit until limits; every condition records result/evidence. Root TRUE→MATCH; FALSE→NO_MATCH; UNKNOWN→INDETERMINATE; format/scope out of range→NOT_APPLICABLE; evaluator/extractor/evidence error→EVALUATION_FAILED; budget/deadline/cap interruption→PARTIAL/not-evaluated, never MATCH/NO_MATCH/INDETERMINATE.
- `NO_MATCH` never means safe; `INDETERMINATE` never means malicious; `NOT_APPLICABLE` never means benign; `EVALUATION_FAILED` distinct from missing data; analysis completeness separate.
- Rule loading/validation: static rule set validated deterministically; invalid rules diagnosed (`rule_diagnostics`) and excluded without blocking valid rules; conflicting duplicate rules rejected; unsupported conditions caught by validator (static Rust compile-time + runtime validation); evaluation failure isolated per rule/artifact; no rule failure blocks others; deterministic ordering/dedup/evidence mapping.

## 7. Detection result and finding model

Detailed: `DETECTION_FINDING_SCHEMA.md`, `ADR-006-DETECTION-RESULT-SCHEMA.md`.

`DetectionReport` contains schema/engine/rule-set/feature-model versions, `DetectionLimits`, evaluation summary (completeness/stop reason/counts/work/memory/deadline), rule summaries, rule diagnostics, findings, bounded not-evaluated disclosure. `DetectionFinding` includes deterministic `finding_id` (`df-`+SHA-256 canonical fields), artifact SHA/format, rule ID/version/name/category, finding_class, severity, status, evidence_strength (existing `Confidence` enum, separate from severity), analysis_completeness, engine/rule-set versions, canonical condition results (path, feature, operator/expected, availability/reason, actual value, truth result, evidence ID, FeatureProvenance), counts matched/unmatched/unknown, evidence IDs, optional evaluation_error/limits_note.

Separations enforced: Severity (triage priority) ≠ Rule Match/status ≠ Evidence Strength (`Confidence`) ≠ Analysis Completeness. No percentage confidence, no malware/family/actor verdict, no safe boolean. Empty findings + COMPLETE means no active rule matched, not proof of safety. Findings dedup identity `(artifact_sha, rule_id, rule_version, rule_set_version, engine_version)`; order fixed; no merging across artifacts/evidence.

## 8. Evidence integration and provenance

Detailed: `EVIDENCE_INTEGRATION_DESIGN.md`, `ADR-004-EVIDENCE-INTEGRATION.md`.

- Reuse existing `EvidenceLedger`; add one additive `EvidenceType::DetectionFeature` (Proposed) for feature observations; existing old variants/IDs/fields unchanged.
- Feature evidence recorded once per artifact/feature key (idempotent, parent root/format evidence where available) before findings rely on it; canonical bounded description includes feature key, value/availability/reason, source format/parser/extractor version, raw/derived/transformation; no raw bytes/paths/timestamps/floats.
- Each evaluated condition result carries `evidence_id`; finding carries sorted unique evidence IDs; `FeatureProvenance` records source component/parser/format/parser_version (currently `TOOL_VERSION` with documented gap)/feature model/raw-or-derived/transformation/reproducibility. Missing/unknown observations have availability/reason evidence; NOT_APPLICABLE does not fabricate observations. Evidence capacity failure forbids MATCH without evidence and becomes EVALUATION_FAILED/PARTIAL.
- Graph: **no schema change in MVP** (`layertrace.graph.v1`). `EVIDENCE` nodes represent feature evidence; detection findings become existing `BINARY_FINDING` nodes (`finding_type=INDICATOR`, bounded metadata `finding_subtype=detection_finding` + rule/status/class/severity/versions/counts) with existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges; proposed neutral `DetectionFindingFact` + generalized GraphBuilder method in future code. Candidate new graph types: `FeatureEvidence` Not Needed (existing EVIDENCE), `DetectionFinding`/`DetectionRule`/new relationships Deferred to future graph v2 only if needed. Old reports/graphs unchanged; verification future extends to detect schema/evidence refs/exact graph rebuild.
- Provenance answers where/which artifact/parser/parser version/raw-or-normalized/transformations/reproducibility via `FeatureProvenance`, evidence record and condition result; structured facts live in sealed report, evidence solved by one store and ID.

## 9. Initial detection categories and MVP

Detailed: `INITIAL_MVP_SCOPE.md`, `ADR-010-MVP-SCOPE.md`, `FALSE_POSITIVE_FALSE_NEGATIVE_STRATEGY.md`, `FORMAT_FEATURE_COMPATIBILITY_MATRIX.csv`.

Category study:
- Structural anomaly: feasible PE (entry point/sections/alignment), partial ELF/Mach-O (sections, entry only partial Mach-O).
- Import/export: PE strong; ELF partial dynamic symbols/caps; Mach-O imports/exports not implemented → exclude from MVP.
- Entropy/content: section entropy available all; whole-file entropy only PE indicator text; thresholds uncalibrated → not active in MVP.
- Format integrity: parser diagnostics/out-of-bounds PE/ELF; malformed vs suspicious vs unsupported explicitly separated → exact observations feasible.
- Cross-evidence: needs calibration/ground truth → deferred/experimental only.
- Similarity-assisted: context only, never automatic verdict, INDEXED approximate → deferred outside MVP.

MVP: 10-feature subset and 5 proposed exact rules on root binaries:
1. `LT-INTEGRITY-0001` PE/ELF parser observed section raw-range out-of-bounds diagnostic (INFO, structural).
2. `LT-INTEGRITY-0002` PE alignment relation inconsistent (zero or `file_alignment > section_alignment`) (INFO, structural).
3. `LT-STRUCT-0001` PE non-zero entry RVA outside parsed complete sections (INFO, structural).
4. `LT-STRUCT-0002` PE/ELF writable+executable parsed section (LOW, security observation; Mach-O excluded due protection semantics).
5. `LT-STRUCT-0003` Mach-O encrypted flag true (INFO, security observation; legitimate DRM/protectors). 
No guessed thresholds; no SUSPICIOUS_INDICATOR active; IDs/rules provisional pending approval/tests/benign FP audit. Format coverage matrix exact sources/gaps is in CSV.

## 10. False positive / false negative strategy and evaluation methodology

Detailed: `FALSE_POSITIVE_FALSE_NEGATIVE_STRATEGY.md`.

- FP categories/legitimate alternatives documented (packed/protected, installers, compilers/linkers, drivers, updaters, security tools, compressed resources, unusual layouts, malformed files, resource-only/zero-entry). Mitigations: no malware verdict wording; finding_class/severity conservative; evidence discipline; exact predicates before thresholds; format-specific semantics; rule tests/review; thresholds quarantined as EXPERIMENTAL/disabled until calibrated.
- FN sources: changed features, compiler/build variants, packing, missing features (Mach-O symbols, PE resources, ELF hardening, derived layers), parser limits/silent caps, unsupported formats/containers, INDEXED similarity misses, static-only scope. Explicit UNKNOWN/N/A/UNAVAILABLE and roadmap extractors; no claim of detecting all malware.
- Data splits: rule development data vs validation vs frozen held-out evaluation; ground truth independent of rules; no same-data justification; document labels/dataset hashes; existing project corpora/samples are not assumed labeled; malicious ground truth **NOT AVAILABLE** locally, no downloading malware.
- Metrics: FP/FN counts/rates, precision, recall (only with trusted labels), rule coverage, unknown rate (by reason), incomplete analysis rate, evaluation failure rate, work units/memory/time/report cost; ratios require denominators, report `N/A` and counts; no accuracy numbers claimed now. For MVP metrics are about structural property presence + benign FP, not malware precision/recall.

## 11. Testing strategy

Detailed acceptance/testing plan across `V040_IMPLEMENTATION_ROADMAP.md`; no tests implemented now.

- **Unit tests:** all truth tables, operator×availability, boundaries (zero/equality/range bounds/set/count), missing/partial features/availability reasons, rule validation (duplicates/unknown feature/format mismatch/empty AST/depth/nodes/types/bounds/version compatibility), deterministic ordering/dedup/IDs, evidence mapping/capacity, work/memory/deadline partial tests, serialization roundtrip, no panics on malformed/partial inputs.
- **Rule tests:** every rule must own positive, negative, unknown-data, boundary, contradictory-input tests, evidence mapping, format N/A, benign FP review; no rule active without them.
- **Integration tests:** synthetic binary bytes → binary-analysis → feature extraction → evaluator → evidence ledger → sealed report → verify → graph rebuild/validate → CLI JSON/human output; historical reports/graphs/evidence verification stays green; evidence cap no MATCH; graph limits.
- **Regression tests:** v0.1/v0.2/v0.3/old reports/graphs verify; old evidence IDs unchanged; old rule versions retained; new report version fields; corrupted rule definitions rejected; incompatible engine/feature versions; deterministic golden fixtures.
- **Fuzzing (future; not added now):** evaluator/condition AST with arbitrary bounded valid/invalid structures and feature maps (no panic, no unknown→false, invariants); result/report JSON parse/validate/serialize; evidence graph bridge; rule parser/validator only if external rules later approved; deterministic seeds/corpus/SHA/execution counts recorded as in prior fuzz campaigns; Windows GNU `-s none` scope.
- **Determinism tests:** same inputs/versions/limits repeated across different paths/timestamps/case IDs identical detection payload/IDs; no HashMap/path/time/float leakage; deadline prefix partial validity; work/memory deterministic partial.
- **Resource tests:** budget/deadline/max findings/evidence refs/ledger capacity stops; partial/not-evaluated disclosure; no complete claim; benchmark proposed defaults before freeze.
- **CLI/historical tests:** scan/report JSON includes sealed detections; human wording explicit no-safe/partial/unsupported; exit codes; old commands unchanged; re-evaluation writes new output only.
- **Acceptance gates:** all R-01.. relevant quality gates; no HIGH/CRITICAL; rule tests + benign FP audit; historical compatibility; workspace/release tests; manifest of new evidence/architecture docs verified.

## 12. Resource and execution controls

Detailed: `RESOURCE_LIMITS_DESIGN.md`, `ADR-008-RESOURCE-BUDGETING.md`.

Separate domains: existing parsing/layer limits (`AnalysisLimits`, fixed parser caps, layer memory), CLI supervisor hard timeout/Job Object, similarity candidate work/memory/time budgets remain separate and untouched; detection gets proposed `DetectionLimits` inside detection payload (not `AnalysisLimits`, preserving old report seals) with max rules 64, conditions/rule 64, eval depth 8, max findings 10,000, evidence refs/finding 64, work budget 10,000,000 units, memory 128 MiB accounted, cooperative deadline 60,000 ms, check interval 4,096 units, not-evaluated sample 256 — all **Proposed/Unbenchmarked** pending Phase 6 measurements. Detection work units defined separately (applicability/leaf/finding/feature observation charges, checked_add, never > budget). Partial stops: PARTIAL with explicit stop reason (`WORK_BUDGET`/`DEADLINE`/`MEMORY_BUDGET`/`MAX_FINDINGS`/`MAX_EVIDENCE_REFS`/`EVIDENCE_LEDGER_CAPACITY`…), completed findings retained, rule/not-evaluated summaries exact/sample, never clean/safe; memory rejection explicit no silent omission; rule invalid vs N/A vs evaluation failed vs analysis incomplete distinct. CLI exit proposal partial 2, resource abort 6; supervisor remains hard OS boundary; no background threads/processes/network/filesystem writes in evaluation.

## 13. Determinism and reproducibility

Detailed: `DETERMINISM_AND_REPRODUCIBILITY.md`, `ADR-007-DETERMINISTIC-ORDERING.md`.

Same input bytes + engine/rule-set/feature-model versions + limits (without deadline expiry/OS kill) → byte-identical detection payload/findings/condition results/IDs/evidence refs/summary across runs/platform within tested scope. No HashMap iteration; BTreeMap/sets; fixed evaluation/sort order; content-derived IDs with length-prefixed canonical fields; no timestamps/paths/case IDs/elapsed/random/env/floats; entropy scaled integer; static rule registry; no parallel detection in MVP; deadline partial is fixed-order prefix and marked PARTIAL; report-level `generated_at`/case/timestamp/paths excluded from detection IDs/payload determinism; old evidence/graph ID schemes unchanged; round-trip/serialization/tamper/re-evaluation/historical tests specified. Work/memory partial deterministic; deadline timing-dependent but explicit.

## 14. Format coverage and parser/feature ownership

Detailed: `FORMAT_FEATURE_COMPATIBILITY_MATRIX.csv`, `ADR-009-PARSER-FEATURE-OWNERSHIP.md`.

- PE: rich header/sections/imports/exports/indicators available; no resources/TLS/debug/delay imports/.NET/Authenticode/Rich header/relocations/load config; explicit little-endian implied; overlay field exists but indicator only >1024.
- ELF: header/program headers subset/sections/needed libraries/soname/runpath/dynamic symbols/indicators; no RELRO/NX/PIE/BIND_NOW/relocations/symbol versions/build-id structured; executable-stack only indicator; some caps silent; section0 excluded; no dedicated executable_stack field.
- Mach-O: header/segments/sections/dylibs/install_name/LC_MAIN entry/encryption; only first fat slice parsed; no symbols/imports/exports/code signing/entitlements; dylib/fat caps silent.
- Binary-analysis owns byte parsing; detection owns pure feature extraction/availability/provenance; analyzer owns artifact/layer/evidence orchestration; similarity owns its separate normalized fingerprint. Parser version gap documented; current provenance uses `TOOL_VERSION` (`0.2.0` today) + feature-model version; no fabricated parser-version field. Derived-layer binary analysis gap documented; MVP root binaries only. Do not apply PE rule features to ELF/Mach-O without semantic proof; format-specific keys/rules explicit.

## 15. Historical compatibility and re-evaluation

Detailed: `ADR-005-RULE-VERSIONING.md`, `ADR-011-HISTORICAL-COMPATIBILITY.md`, `ADR-004-EVIDENCE-INTEGRATION.md`.

Old reports (`layertrace.report.v1`) without `detections` remain byte-identical/seal-valid; optional `detections` field follows `memory`/`graph` additive pattern; `AnalysisLimits` untouched; old evidence IDs/formula and graph v1 schema/IDs unchanged; new `DETECTION_FEATURE` variant only in new reports; old binaries fail closed on new payload. Engine/rule-set/rule/feature-model/result-schema versions embedded; old rule versions retained (deprecated/archived) for reproducibility; changed rule requires new version and different finding ID; re-evaluation verifies source sealed report and writes a new output document/case referencing source identity/hash/versions, never rewrites historical report/signature/artifacts. No migration implemented now.

## 16. CLI and reporting design (not implemented)

Potential future CLI surface (documented only; no current CLI changes):
- integrate detection into `layertrace scan` sealed report; `report --json` exposes `detections`; human summary prints evaluation status, versions, counts, findings with rule/status/severity/class/evidence IDs/condition breakdown and explicit “No findings does not prove safe”;
- distinguish No Findings / Findings Detected / Analysis Incomplete / Unsupported Input / Analysis Failed visually and in exit codes; partial detection report proposal exit 2, resource abort 6;
- optional standalone re-evaluation command (e.g. `detect --case … --out new-file.json`, proposed) reading verified sealed case and writing new result document, never modifying historical case. CLI owns no rule logic; `graph show/trace/export` already display binary findings and will include detection nodes via existing graph reuse.

## 17. Implementation roadmap (summary)

Detailed: `V040_IMPLEMENTATION_ROADMAP.md`.

- Phase 0 Architecture approval (current; docs only).
- Phase 1 Rule model/validation (`layertrace-detection` crate, static rules/AST/validator/limits).
- Phase 2 Deterministic evaluation core (features, 3VL, ordering/IDs, work/memory/deadline, partial/error).
- Phase 3 Evidence/graph/report integration (DetectionFeature variant, optional CaseReport.detections, analyzer detection_bridge/graph_bridge/verify, neutral detection graph facts, compatibility tests).
- Phase 4 Initial 5-rule MVP set + rule tests/benign review.
- Phase 5 CLI/report presentation + optional re-evaluation command; historical CLI tests.
- Phase 6 Evaluation/hardening (independent corpus/labels, benchmarks/fuzz, freeze limits, final acceptance). Each phase lists objective/dependencies/files/expected tests/acceptance/risks/exit conditions.

## 18. ADRs and open decisions

ADRs: `ADR-001` placement (§3), `ADR-002` representation (§5), `ADR-003` 3VL (§6), `ADR-004` evidence+graph (§8), `ADR-005` versioning (§15), `ADR-006` result schema (§7), `ADR-007` ordering/dedup (§13), `ADR-008` resource budgeting (§12), `ADR-009` parser/feature ownership (§14), `ADR-010` MVP scope (§9), `ADR-011` historical compatibility (§15).

Open decisions required before/during implementation:
1. Approve the 5 proposed MVP rule IDs/predicates/severities/classes (or disable any pending tests/benign FP audit). No activation without rule tests + benign review.
2. Approve additive `EvidenceType::DetectionFeature` and optional sealed `CaseReport.detections` placement (and graph BINARY_FINDING reuse) vs alternative result-document placement.
3. Resolve derived-layer binary-analysis scope: MVP root binaries only recommended; schedule child-binary parsing/features separately; do not claim archive-child detection yet.
4. Approve parser-version provenance approach: additive optional parser version metadata in future phase vs documented `TOOL_VERSION` + feature-model-version limitation for MVP.
5. Benchmark/freeze proposed `DetectionLimits` defaults/work/memory accounting in Phase 6; proposed values are not measured.
6. Build/approve benign and anomaly evaluation corpus + label provenance; malicious ground truth currently NOT AVAILABLE; no guessed thresholds.

## 19. Acceptance answers and final question

- Existing capabilities usable: static PE/ELF/Mach-O parsing with bounded diagnostics, content identity SHA-256, layer extraction (for layer/evidence context, not child binary analysis yet), evidence ledger, deterministic graph/report/signature/verification, CLI supervision/limits, similarity as separate context engine, historical compatibility mechanisms.
- Missing: detection crate/rules/results/evidence type/graph mapping/CLI; derived-layer binary analysis; independent parser version metadata; PE resources/TLS/debug/.NET/Authenticode; ELF hardening metadata/relocations; Mach-O symbols/imports/exports/code signing/all fat slices; verified ground truth for thresholds; structured evidence feature fields if future queries require.
- Engine lives in new pure `layertrace-detection` crate consuming `BinaryAnalysis`, invoked by analyzer; evidence/graph/report integration via analyzer bridges; CLI calls library only.
- Rules are static declarative Rust `RuleSpec` data with bounded 3-valued condition AST; no executable code/DSL/regex/external parser in MVP.
- Evaluation uses strong Kleene three-valued logic with explicit availability/unknown reasons; MATCH only on root TRUE with evidence; NO_MATCH not safe; INDETERMINATE not malicious; NOT_APPLICABLE/EVALUATION_FAILED/PARTIAL separate.
- Evidence maps every evaluated condition to existing ledger `EvidenceRecord` (`DETECTION_FEATURE`) and graph `EVIDENCE`/`BINARY_FINDING` reuse; provenance fields recorded; no parallel evidence store.
- FP/FN controls: exact observations, format-specific semantics, conservative severity/classes, rule tests/benign corpus, threshold quarantine/calibration with independent splits/held-out data, explicit limitations/UNKNOWN/partial.
- Determinism: content-derived IDs/order/BTree/no path/time/float, static rules, single-threaded evaluation, deterministic work/memory stops; deadline prefix explicit partial; tests.
- Smallest MVP: 5 exact structural/security rules on root PE/ELF/Mach-O `BinaryAnalysis` features, existing evidence/graph reuse, synthetic/benign evaluation, no malware verdicts or thresholds.
- Future MVP files/crates: new `crates/detection` + workspace Cargo; optional `EvidenceType` variant; analyzer model/scan/detection_bridge/graph_bridge/verify; investigation-graph neutral detection fact/builder; CLI scan/render + optional detect command; future tests/fuzz/docs — all unchanged now.
- MVP acceptance tests: rule positive/negative/unknown/boundary/contradictory + evidence; unit 3VL/operators/validation/order/IDs/limits/partial; integration synthetic→binary-analysis→feature→evidence→report→verify→graph; historical reports/graphs/evidence verification; CLI/output/exit; determinism/reproducibility; fuzz evaluator/result validation; benchmarks; no HIGH/CRITICAL/guessed thresholds.
- Maintainability risks: rule/feature/extractor proliferation, parser silent caps, false positives from structural observations, overlapping graph/evidence schema evolution, scope creep into broad EDR/DSL/plugin/external rule packs, unbenchmarked limits/ground truth gaps; mitigated by strict MVP/ADRs/phases/limits/tests and explicit deferred list.

**Final question — are we engineering-ready to start implementing the first deterministic detection engine, or are further core gaps required first?**

**We are ready to start a bounded MVP implementation after resolving the explicit open decisions above; no redesign of the existing core is required, but implementation must not start until the open decisions are approved. Before expanding beyond the root-binary structural MVP (archive-child detection, heuristic/suspicious rules, external rule files, similarity context), the core gaps — derived-layer binary analysis, independent parser-version provenance, benchmarked limits/evaluation data with independent ground truth and calibrated thresholds — must be closed in separate approved phases.** No implementation has been started in this architecture phase.
