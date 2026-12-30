# LayerTrace V0.4.0 — Evidence Integration Design

This document defines how Detection Findings are linked to the existing Evidence Ledger and Investigation Graph without creating a parallel evidence system and without breaking historical evidence IDs or graph schema v1.

## 1. Principles

1. **One evidence store:** `layertrace-evidence::EvidenceLedger` remains the only append-only evidence ledger. No separate detection evidence file or detached evidence array is introduced.
2. **Evidence before conclusions:** a finding references feature evidence records that were already appended to the ledger; if evidence cannot be recorded (capacity/error), the rule evaluation cannot emit MATCH/NO_MATCH.
3. **No duplicate evidence:** identical feature observations for the same artifact reuse the same content-derived `evidence_id` through ledger idempotency; graph nodes use the existing `EVIDENCE` node type keyed by `evidence_id`.
4. **Provenance survives:** every evaluated condition records `FeatureProvenance` (source component/parser/format/version/raw-vs-derived/transformation), `evidence_id`, actual value, expected predicate, and artifact identity.
5. **Historical compatibility:** existing `EvidenceRecord` fields and `computed_id()` hash construction remain unchanged for old records; old reports/graphs verify byte-for-byte.

## 2. Evidence type addition (Proposed)

Add one additive evidence type variant to the existing enum (Proposed name):

```text
EvidenceType::DetectionFeature    // serialized: "DETECTION_FEATURE"
```

- Existing 13 variants and their IDs are untouched.
- New feature evidence uses `EvidenceRecord` fields that already exist:
  - `artifact_sha256`: affected artifact digest;
  - `evidence_type`: `DETECTION_FEATURE`;
  - `source_offset`: optional file offset when the feature maps to one (e.g., section raw offset if desired);
  - `description`: canonical bounded observation text containing feature key, actual value or availability, source format/extractor/version, raw-or-derived/transformation marker;
  - `detection_method`: stable extractor method, e.g. `"binary-analysis-feature:pe"` / `"derived-feature:pe-entry-point"`;
  - `confidence`: existing `Confidence` (`CONFIRMED` for directly parsed/measured deterministic value; `PROBABLE`/`UNVERIFIED` only if the feature is itself heuristic; UNKNOWN availability evidence uses `UNVERIFIED` with explicit reason);
  - `parent_evidence_id`: root file-type evidence ID when available (or binary format evidence / layer parent evidence as appropriate); append-only ordering guarantees parent already exists. If no parent evidence exists, parent is `None` and this is recorded in finding provenance/notes.
  - `tool_version`: current `TOOL_VERSION` (`0.2.0` from workspace today).
- No fields are added to `EvidenceRecord` in MVP; the structured value/predicate/provenance lives in the `DetectionFinding.condition_results` that reference `evidence_id`. If future querying requires structured evidence fields, introduce a new schema version or optional additive fields that preserve old computed IDs (never mutate the old hash formula); that is Deferred.

### 2.1 Canonical feature evidence description

To keep evidence IDs deterministic and bounded, the analyzer/detection bridge formats a canonical description with stable ordering and bounded strings, e.g.:

```text
detection feature pe.section_alignment availability=PRESENT value=4096 source=binary-analysis:pe extractor=layertrace.detection.features.v1 provenance=PARSED
```

For UNKNOWN/ABSENT:

```text
detection feature pe.resources availability=UNKNOWN reason=FEATURE_NOT_IMPLEMENTED source=binary-analysis:pe extractor=layertrace.detection.features.v1
```

No raw input bytes, no machine-specific absolute paths, no timestamps, no floats (entropy is scaled integer). The same feature observation yields the same record/ID; ledger `add` returns the existing ID if already present.

### 2.2 When feature evidence is recorded

- Detection feature extraction observes features deterministically; before a condition result can rely on a feature observation, the analyzer bridge records its `DETECTION_FEATURE` evidence draft (once per artifact/feature key; cached in a `BTreeMap`).
- Evidence is recorded for evaluated conditions including FALSE/no-match observations and UNKNOWN availability observations when the observation is part of the rule's evaluation; this is required so `NO_MATCH`/`INDETERMINATE` can be audited.
- `NOT_APPLICABLE` entries (format unsupported/rule out of scope) do not assert feature observations; they may reference no new feature evidence and carry a reason code. If the artifact has an existing root/format evidence record, the report/CLI can link to it separately; no fake feature observation is created.
- Evidence capacity (`LIMIT_EVIDENCE_RECORDS`): if `EvidenceLedger::add` returns `CapacityExceeded`, detection must stop relying on new evidence, mark evaluation `EVALUATION_FAILED` or `PARTIAL` (stop reason `EVIDENCE_LEDGER_CAPACITY`), and never emit a MATCH without its required evidence references.

## 3. Condition-to-evidence mapping

For each `ConditionResult` in `DetectionFinding.condition_results`:

| Required field | Source |
|---|---|
| Evidence ID | `EvidenceRecord.evidence_id` returned by `EvidenceLedger::add` for the feature observation |
| Feature Name | `FeatureKey` |
| Actual Value | present value canonical typed value, or availability state/reason |
| Expected Predicate | operator + canonical expected value from the static rule |
| Analysis Source | `FeatureProvenance.source_component`, `parser`, `source_format`, `raw_or_derived`, `transformation` |
| Parser Version | `provenance.parser_version` (currently `TOOL_VERSION` + documented gap until parser versioning exists) |
| Source Format | `provenance.source_format` |
| Relevant Artifact Identity | `artifact_sha256` (and `source_layer` = `ROOT_BINARY_ANALYSIS` in MVP; derived layer field future) |
| Reproducibility | `provenance.reproducible` + `feature_model_version` + engine/rule-set versions |

`DetectionFinding.evidence_ids` is the sorted unique list of condition `evidence_id`s. The CLI can trace finding → evidence → artifact/root/layer via existing graph/query support (`GraphQuery::evidence_for_artifact`, `binary_findings_for_artifact`, etc.) and report lookup.

## 4. Investigation Graph integration (MVP: no schema change)

### 4.1 Existing graph pieces reused

- `EVIDENCE` nodes (`EvidenceNode`) already materialize every ledger record with content-derived ID; detection feature evidence becomes normal evidence nodes automatically once recorded in the ledger.
- `BINARY_FINDING` nodes (`BinaryFindingNode`) support `finding_type: BinaryFindingType::Indicator` and bounded `metadata: BTreeMap<String,String>`; similarity already uses this exact pattern with `metadata["finding_subtype"] = "similarity_fingerprint"` / `"similarity_comparison"`.
- Existing relationships: `ANALYZED_BY` (artifact → finding), `LOCATED_IN` (finding → artifact, as used by `link_binary_finding`), `SUPPORTED_BY` (finding → evidence), `REFERENCES`/`EXTRACTED_FROM` etc. for layer/evidence provenance.

### 4.2 Proposed detection mapping

Add a neutral `DetectionFindingFact` (Proposed) in `layertrace-investigation-graph` (or equivalent neutral fact accepted by a new `GraphBuilder` method) and a `build_with_detection_facts`/generalized binary-finding builder API. Schema remains `layertrace.graph.v1`.

For each detection finding:
- Node: existing `BINARY_FINDING` payload with:
  - `finding_type = Indicator`;
  - `confidence = finding.evidence_strength` (weakest supporting evidence or explicit conservative mapping; never severity);
  - `metadata` bounded to ≤ `GraphLimits.max_metadata_entries` (default 64): `finding_subtype=detection_finding`, `rule_id`, `rule_version`, `rule_set_version`, `engine_version`, `finding_status`, `finding_class`, `severity`, `analysis_completeness`, `condition_count`, `matched_condition_count`, `unmatched_condition_count`, `unknown_condition_count`, optional `finding_status_reason`, `detection_schema_version`; no unbounded condition text/paths/raw bytes.
  - `evidence_id = first` (deterministic smallest) evidence ID if any; full set is carried by `SUPPORTED_BY` edges.
- Edges:
  - `ARTIFACT -[ANALYZED_BY]-> BINARY_FINDING` with provenance origin `BinaryAnalysis` (or a future `Detection` origin if added in schema v2; MVP can reuse existing origin and `creation_method="detection-finding-analysis"`), confidence = finding evidence_strength/appropriately minimal.
  - `BINARY_FINDING -[LOCATED_IN]-> ARTIFACT` (existing `link_binary_finding` behavior).
  - `BINARY_FINDING -[SUPPORTED_BY]-> EVIDENCE` for each condition evidence ID, with `supporting_evidence_ids` sorted unique, edge confidence = weakest supporting evidence confidence (existing validation enforces edge confidence cannot exceed supporting evidence or source node confidence).
- Deduplication: one graph finding node per finding ID; identical feature evidence produces one `EVIDENCE` node; no duplicate edges (existing builder deduplicates by computed ID and checks content conflicts).

### 4.3 Evaluation of proposed new node types

| Candidate type | Evaluation | Decision |
|---|---|---|
| `FeatureEvidence` as a new node type | Already represented by existing `EVIDENCE` node with content-derived `evidence_id`; new type would duplicate and break schema v1 | **Not Needed** (reuse `EVIDENCE`) |
| `DetectionFinding` as a new node type | Can be represented by existing `BINARY_FINDING` (`INDICATOR` + `finding_subtype=detection_finding` + metadata) like similarity findings, preserving v1 schema and verification | **Deferred** to a future `layertrace.graph.v2` only if typed query/validation needs dedicated fields; MVP reuses existing node |
| `DetectionRule` as a graph node | Rule ID/version/severity are embedded in each finding metadata and sealed report; a rule node would be duplicated/linked across findings and inflate graph; queries can group by metadata | **Deferred** (revisit only if rule-centric graph queries are required) |
| New relationship type (e.g., `MATCHED_RULE`) | Existing `SUPPORTED_BY`/`ANALYZED_BY`/`LOCATED_IN` express provenance; new enum variant breaks v1 | **Not Needed** for MVP |

### 4.4 Verification and compatibility obligations (future implementation)

- `analyzer::graph_bridge::source_from_report` must include detection facts when `report.detections` is present; `graph_limits_for_report` must count detection findings/nodes/edges (bounded by GraphLimits); `verify_case_with_trust_store` must check detection schema/IDs/evidence references and rebuild graph equality.
- Historical reports (`detections=None`) must produce exactly the same graph and pass existing checks; graph schema remains `layertrace.graph.v1`.
- Any future schema v2 with dedicated detection node/relationship types must bump `GRAPH_SCHEMA_VERSION`, preserve v1 parsing/verification, and never rewrite old graphs in place.

## 5. Provenance answers required for every finding/condition

| Question | Where recorded in design |
|---|---|
| Where was evidence extracted? | `source_layer`, `source_offset` when applicable, `transformation`, evidence description |
| From which artifact? | `artifact_sha256` on finding/condition/evidence; graph artifact node |
| By which parser? | `FeatureProvenance.parser` (`pe`/`elf`/`macho`) and `source_component` |
| Which parser version? | `parser_version` (currently `TOOL_VERSION`; dedicated parser version is a documented gap to add additively) |
| Raw or normalized? | `raw_or_derived` + `transformation`; evidence confidence |
| Was it transformed? | `transformation` (e.g., scaled entropy; derived boolean relation from parsed fields); raw source fields listed in rationale/feature mapping |
| Can it be reproduced? | `reproducible`, feature/extractor/engine/rule-set versions, content-addressed evidence IDs, deterministic ordering; no timestamps/paths in IDs |

## 6. Why not a separate evidence system

A parallel detection evidence list would break the project’s core contract (`docs/EVIDENCE.md`): every finding is an `EvidenceRecord` with a reproducible ID and ledger chain verification. Reusing the existing ledger gives:
- one verification path (`verify_case`, ledger verification, graph `EVIDENCE` nodes);
- one content-addressed evidence ID mechanism and parent chain;
- historical graph/signature/seal verification without migration.

The only extension is one additive `DetectionFeature` evidence type and bounded description/metadata conventions; structured feature facts live in the sealed detection report and are referenced by evidence ID, avoiding invasive changes to old evidence hashing.
