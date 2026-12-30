# LayerTrace V0.4.0 — Detection Data Flow and Dependency Direction

This document separates raw data, parsed metadata, normalized features, evidence records, similarity results, detection findings, and final investigation results. Existing components are marked **Existing**; proposed detection components are marked **Proposed**; deferred integrations are marked **Deferred**.

## 1. End-to-end data flow (MVP)

```mermaid
flowchart TD
    IN["Input artifact bytes<br/>(file or directory entry)"] --> FI["layertrace-file-intelligence::detect<br/>FileTypeDetection (Existing)"]
    IN --> LE["layertrace-layer-engine::LayerAnalyzer<br/>LayerGraph + ArtifactSink (Existing)"]
    IN --> BA["layertrace-binary-analysis::analyze<br/>BinaryAnalysis (Existing; root executables only)"]

    FI --> REC["analyzer::evidence_bridge<br/>EvidenceRecorder (Existing)"]
    LE --> REC
    BA --> REC

    BA --> FE["layertrace-detection::FeatureExtractor (Proposed)<br/>FeatureObservation + availability/provenance"]
    FE --> EVAL["layertrace-detection::RuleEvaluator (Proposed)<br/>3-valued logic, work/deadline bounds"]
    EVAL --> FEV["analyzer::detection_bridge (Proposed)<br/>DetectionFeature evidence drafts + condition refs"]
    FEV --> REC
    REC --> LEDGER["EvidenceLedger (Existing)<br/>append-only, content IDs"]

    EVAL --> FIND["DetectionFinding / DetectionReport (Proposed)<br/>status, conditions, evidence refs"]
    FIND --> SEAL["CaseReport optional detections field (Proposed)<br/>sealed by layertrace-reporting (Existing)"]
    LEDGER --> SEAL

    SEAL --> GB["analyzer::graph_bridge + investigation-graph (Existing/Proposed adapter)<br/>reuse ARTIFACT/EVIDENCE/BINARY_FINDING nodes"]
    GB --> GRAPH["InvestigationGraph layertrace.graph.v1 (Existing)"]
    GRAPH --> VERIFY["verify_case / verify_evidence_graph<br/>(Existing; extended checks proposed)"]
    SEAL --> CLI["layertrace CLI scan/report/json (Existing; detection rendering proposed)"]
    GRAPH --> CLI
```

### Deferred branches (not MVP)

```mermaid
flowchart LR
    EXT["Extracted derived binaries<br/>(LayerNode kind PE/ELF/MACH_O)"] -. "Deferred: no BinaryAnalysis today" .-> BA2["binary-analysis on derived bytes<br/>(requires analyzer/layer bytes access)"]
    BA2 -. "Deferred" .-> FE
    SIM["Similarity comparison/corpus result<br/>(Existing, separate schema)"] -. "Deferred context only; INDEXED approximate; never score-only verdict" .-> CTX["SimilarityContext facts<br/>(Proposed, outside MVP)"]
    CTX -.-> EVAL
    OLD["Historical sealed CaseReport<br/>(reports before V0.4)"] -. "Re-evaluation creates new output document<br/>never rewrites historical report" .-> FE
```

## 2. Stage-by-stage data contract

| Stage | Owner | Exact data produced | Mutability / persistence | Boundary rules |
|---|---|---|---|---|
| Raw input | User / filesystem | file bytes; scan enumeration order sorted by filename (`walk.rs`, symlinks not followed) | external; read-only | never execute input; bounded by `AnalysisLimits.max_input_file_size`, `memory_budget_bytes`; content-addressed store uses SHA-256 name only |
| File identification | `layertrace-file-intelligence::detect` / `assess_extension` | `FileTypeDetection { kind, mime, signature, description, confidence, matched_offset }`; `ExtensionAssessment` | `FileRecord`/`RootArtifact` in report | unknown content is `FileKind::Unknown`, `Unverified`; extension never overrides content |
| Layer extraction | `layertrace-layer-engine` | `LayerGraph { layers: Vec<LayerNode>, embedded_signatures, diagnostics, stats, memory }`; `StoredArtifact { sha256, size }` | layer tree in report; artifact bytes in content-addressed sink | only ZIP/TAR/GZIP opened; recursive transforms bounded; extracted artifact identity is SHA-256; no execution |
| Static binary parsing | `layertrace-binary-analysis::analyze` | `BinaryAnalysis { artifact_sha256, format, summary, pe/elf/macho, sections, imports, exports, strings, indicators, diagnostics }` | `CaseReport.binaries` for root executables (dedup by artifact SHA) | never panics; format recognized from magic (MZ+PE signature, ELF magic, Mach-O magic); parser caps constants; diagnostics are observations, not findings |
| Detection feature extraction (**Proposed**) | `layertrace-detection::FeatureExtractor` | `FeatureObservation { artifact_sha256, key, value/availability, completeness, provenance }`; typed scalar/bounded-set values; no raw bytes retained | transient per artifact; feature evidence drafts handed to analyzer bridge; no independent persistent store | pure function of existing `BinaryAnalysis` + artifact layer metadata; format-specific feature keys; missing/truncated/unsupported becomes `UNKNOWN` with reason, never FALSE; no parser re-run in MVP |
| Similarity results (Existing, separate) | `layertrace-similarity` | `Fingerprint`, `PairwiseComparison`, `CorpusSearchResult` + `CorpusSearchEnvelope` | separate result documents/snapshots; optional graph via existing graph facts | not merged into `BinaryAnalysis`; `INDEXED` approximate, `COMPLETE` exhaustive; score never a verdict; deferred context |
| Deterministic rule evaluation (**Proposed**) | `layertrace-detection::RuleEvaluator` | `RuleEvaluation`/`DetectionFinding` with `FindingStatus`, condition results (`TRUE/FALSE/UNKNOWN`), rule/engine versions, evidence references, analysis completeness | transient; result becomes `DetectionReport` | bounded AST; no closures/external code/network/filesystem access; rules only read feature observations; unknown never coerced to false; root TRUE -> MATCH; partial stops never claim complete |
| Evidence integration (**Proposed**) | `layertrace-detection` + `analyzer::detection_bridge` | `EvidenceDraft` for `DetectionFeature` (existing ledger) + condition `evidence_id` references | appended to existing `CaseReport.evidence` before seal | feature evidence is recorded before a rule result that depends on it; existing EvidenceType/report additions must preserve historical evidence IDs for old records |
| Detection findings (**Proposed**) | `layertrace-analyzer` model extension | optional `CaseReport.detections: Option<DetectionReport>` with `DetectionReport { schema_version, engine_version, rule_set_version, limits, evaluation, rule_summaries, findings, not_evaluated }` | sealed inside `CaseReport` (covered by SHA-256 seal and optional Ed25519 signature) | deterministic order/IDs; no path/timestamp/elapsed fields in detection payload; absent on historical reports; never treated as “safe” when findings empty |
| Evidence graph | `layertrace-investigation-graph` + `analyzer::graph_bridge` | existing `InvestigationGraph` (`layertrace.graph.v1`) with existing node types; detection findings as `BINARY_FINDING` (`INDICATOR` finding type, metadata `finding_subtype=detection_finding`) plus existing `EVIDENCE` nodes/edges | embedded in `CaseReport.graph`, covered by seal; verified by exact rebuild | graph schema v1 unchanged for MVP; IDs remain content-derived (`nd-`/`ed-`); no duplicate evidence nodes; graph limits respected |
| Report/signature | `layertrace-reporting` | sealed `CaseReport` JSON (`integrity.value`); optional `report.sig.json` Ed25519 | case directory `report.json`, `artifacts/`, optional signature | new report includes detection payload; historical reports absent detections verify unchanged; old binaries must fail closed on new report content |
| CLI presentation | `layertrace-cli` | human-readable summary + JSON; exit codes | stdout/stderr; report already written by analyzer | CLI owns no detection logic; must print “No findings does not prove safe” and show partial/incomplete/unknown clearly |

## 3. Dependency direction (must remain acyclic)

```mermaid
flowchart BT
    CORE["layertrace-core (Existing)"]
    FI["layertrace-file-intelligence (Existing)"]
    BA["layertrace-binary-analysis (Existing)"]
    EV["layertrace-evidence (Existing)"]
    REP["layertrace-reporting (Existing)"]
    LE["layertrace-layer-engine (Existing)"]
    DET["layertrace-detection (Proposed)"]
    IG["layertrace-investigation-graph (Existing)"]
    ANA["layertrace-analyzer (Existing)"]
    SIM["layertrace-similarity (Existing)"]
    CLI["layertrace-cli (Existing)"]

    FI --> CORE
    BA --> CORE
    EV --> CORE
    REP --> CORE
    LE --> CORE
    LE --> FI
    DET --> CORE
    DET --> BA
    IG --> CORE
    SIM --> CORE
    SIM --> BA
    SIM --> IG
    ANA --> CORE
    ANA --> EV
    ANA --> FI
    ANA --> LE
    ANA --> BA
    ANA --> REP
    ANA --> IG
    ANA --> DET
    CLI --> CORE
    CLI --> ANA
    CLI --> REP
    CLI --> IG
    CLI --> SIM
```

Rules:

- Parsing (`file-intelligence`, `binary-analysis`) must never depend on detection, evidence, graph, analyzer, or CLI.
- Fingerprinting/similarity must never depend on detection.
- Detection (**Proposed**) depends only on `core` + `binary-analysis` (plus existing `serde`/`thiserror` workspace dependencies); it must **not** depend on `analyzer`, `evidence`, `investigation-graph`, `reporting`, `similarity`, or CLI.
- Evidence/graph/reporting remain neutral consumers; the analyzer bridges detection findings/features into evidence and graph facts; CLI calls analyzer/library and does not implement rule semantics.
- This preserves the current direction where `layertrace-graph` is independent of analyzer/report/parser crates, and where `layertrace-similarity` uses binary-analysis + graph as a peer engine.

## 4. Data ownership and “do not blur the layers” rules

1. **Raw file data** is owned by input/store (`DiskArtifactSink`/`MemoryArtifactSink`); only SHA-256/size and bounded metadata enter reports. Detection does not receive raw bytes in MVP except through existing `BinaryAnalysis` facts.
2. **Parsed metadata** is owned by `BinaryAnalysis` (`PeInfo`, `ElfInfo`, `MachOInfo`, `SectionInfo`, `ImportLibrary`, `ExportSymbol`, `Indicator`, `Diagnostic`). Detection must not mutate it or copy unbounded fields into results.
3. **Normalized features** are owned by:
   - similarity: `Fingerprint` (`normalized`, `raw`, `parser`, coverage) — Existing;
   - detection: `FeatureObservation` / `FeatureKey` — Proposed, derived deterministically from `BinaryAnalysis` and artifact metadata, versioned by `DETECTION_FEATURE_MODEL_VERSION`.
4. **Evidence records** are owned only by `EvidenceLedger`; detection condition results reference `evidence_id`s, never invent ad-hoc evidence arrays outside the ledger.
5. **Similarity results** stay in their versioned `layertrace.similarity.*` documents; they are not promoted to detection findings automatically. If context is added later, the detection finding must carry explicit `context_source`, `search_mode` (`COMPLETE`/`INDEXED`/`BOUNDED`), `complete_search`, and never claim absence of relation from an INDEXED miss.
6. **Detection findings** are owned by the proposed `DetectionReport` inside the sealed `CaseReport.detections` optional field. Findings are derived conclusions, not raw evidence, and must always reference evidence/feature provenance.
7. **Final investigation results** are the sealed `CaseReport` + embedded `InvestigationGraph` (+ optional signature); verification must be able to recompute detection-related graph facts deterministically from the sealed report.

## 5. Ordering and determinism of the flow

- Root input files are collected in sorted filename order (`walk.rs` sorts by file name; symlinks not followed).
- Layer tree IDs and order are generated deterministically by `LayerAnalyzer` (`L0001`, …); extracted artifacts are content-addressed.
- For detection evaluation, artifacts are ordered by `artifact_sha256` ascending (independent of filesystem order), rules by `(rule_id, rule_version)` ascending, condition leaves by declaration path, and findings by the canonical order defined in `DETECTION_FINDING_SCHEMA.md`. No `HashMap` iteration is allowed in detection outputs or IDs.
- Evidence IDs are content-derived by `EvidenceRecord::computed_id`; detection feature evidence descriptions are canonical bounded text so identical runs produce identical IDs.
- Report-level `generated_at`, case ID timestamp, and filesystem `modified_unix` exist in the current report but are **not** inputs to detection finding IDs or detection condition values.
