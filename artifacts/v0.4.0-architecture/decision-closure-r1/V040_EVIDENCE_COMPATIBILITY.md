# LayerTrace V0.4.0.1 — Evidence, Report, Signature, and Graph Compatibility Plan

Status: design freeze for MVP; **no source/schema/evidence code changed in this phase**. This document proves compatibility at design/source-inspection level and freezes the tests required in future Phase 3 before any optional field/evidence variant is enabled.

## 1. Existing evidence baseline (source inspection)

- `crates/evidence/src/record.rs` defines `EvidenceType` with exactly 13 variants serialized `SCREAMING_SNAKE_CASE`: `FILE_TYPE_DETECTED`, `FILE_TYPE_UNKNOWN`, `EXTENSION_MISMATCH`, `LAYER_EXTRACTED`, `LAYER_DECODED`, `EMBEDDED_SIGNATURE`, `BINARY_FORMAT`, `BINARY_SECTION`, `PACKING_INDICATOR`, `IMPORT_TABLE`, `EXPORT_TABLE`, `STRINGS_EXTRACTED`, `STRING_INDICATOR`.
- `EvidenceRecord` fields: `evidence_id`, `artifact_sha256`, `evidence_type`, `source_offset`, `description`, `detection_method`, `confidence`, `parent_evidence_id`, `tool_version`.
- `EvidenceRecord::computed_id()` computes `ev-<first 8 bytes SHA-256>` over domain `layertrace.evidence.v1` + length-prefixed fields (`artifact_sha256`, `evidence_type.as_str()`, optional offset marker, `description`, `detection_method`, `confidence.as_str()`, optional parent marker, `tool_version`). Existing IDs and ledger verification must not change.
- `EvidenceLedger::add` is idempotent for identical computed IDs, append-only, capacity-limited by `AnalysisLimits.max_evidence_records` default 100,000; parent must exist earlier.
- `crates/analyzer/src/evidence_bridge.rs` is the single mapping from analysis observations to evidence drafts; `graph_bridge.rs` recomputes deterministic evidence IDs for binary/indicator findings by recomputing the same drafts.
- Existing report schema: `CaseReport` in `crates/analyzer/src/model.rs`, `schema_version="layertrace.report.v1"`, fields in order through `memory: Option<MemoryBudgetRecord>`, `graph: Option<InvestigationGraph>`, `integrity`. Both optional fields use `#[serde(default, skip_serializing_if = "Option::is_none")]`.
- Seal: `CaseReport::seal()` sets `integrity.value=""`, serializes full `CaseReport` compactly via `serde_json`, SHA-256 over UTF-8. `integrity_valid()` clones, clears value, recomputes.
- Signature: `signing.rs` signs `signing_domain || canonical_report_bytes(&report)`, where canonical bytes = `serde_json::to_vec(&report)` including current `integrity.value`. `verify_report_signature` re-serializes parsed report and verifies. Reformatting pretty JSON does not break signature; changing any serialized content does.
- Existing actual historical report files found in repository (read-only, not to be modified):
  - `crates/analyzer/tests/fixtures/legacy_v011/case-011/report.json` — v0.1.1, fields end at `summary`, then `integrity`; no `memory`, no `graph`.
  - `audit/legacy-cases/case-011/report.json` and `audit/legacy-cases/case-012/report.json` (copies in `artifacts/v0.2.3-linux-validation-bundle/layertrace/audit/legacy-cases/...`) — v0.1.x historical fixtures; case-012 has `memory` and no `graph`.
  - Existing tests `crates/analyzer/tests/graph_integration.rs` and `memory_budget.rs` already assert legacy fixtures load, `integrity_valid()`, `verify_case` valid, `graph.is_none()`, `memory.is_none()` on case-011; `apps/layertrace-cli/tests/graph_cli_cases.rs` tests legacy read-only behavior.
  - **No committed historical `report.sig.json` exists in the repository** (search found none). Existing signing CLI tests generate fresh signed reports. Therefore historical signed compatibility must be proven in Phase 3 with a frozen signed fixture/test derived from the actual historical report files plus a fixed test key, not assumed.

## 2. `EvidenceType::DetectionFeature` compatibility analysis

### 2.1 Proposed addition

Add one variant (future Phase 3 code, not now):

```text
EvidenceType::DetectionFeature    // serde rename_all = SCREAMING_SNAKE_CASE -> "DETECTION_FEATURE"
```

Existing variants, their strings, `computed_id()` formula/domain/field order, `EvidenceRecord` fields, and ledger verification remain unchanged.

### 2.2 Proof obligations and test plan

1. **Old report parse/re-serialize:** load actual legacy fixtures (`legacy_v011/case-011`, `audit/legacy-cases/case-011`, `case-012`) into current `CaseReport`/`EvidenceLedger`; assert every old record's `id_is_reproducible()` true, all `evidence_type` old variants unchanged, `EvidenceLedger::verify().is_valid()` true, `report.integrity_valid()` true, raw `report.json` bytes unchanged, `verify_case` valid.
2. **Old report unknown variant fail-closed:** old binaries would fail to deserialize a new report containing `DETECTION_FEATURE` (closed enum), not silently drop evidence; this is acceptable fail-closed compatibility direction. New tool reads old and new.
3. **New evidence deterministic/idempotent:** identical `DetectionFeature` draft yields same `evidence_id` across repeated runs; adding same record twice returns existing ID; no duplicates across rules/conditions reusing same feature observation.
4. **Old evidence IDs unchanged:** snapshot/compute IDs from all actual legacy fixture evidence records before/after adding variant; must be byte-identical; no change to `EvidenceRecord::computed_id` code path for old variants.
5. **Ledger verification:** `verify_case` evidence-ledger check passes for old and new reports; parent references (root/format evidence) precede child; feature evidence only for evaluated observations; NOT_APPLICABLE creates no fake feature evidence; evidence capacity failure yields EVALUATION_FAILED/PARTIAL and never MATCH without evidence.

### 2.3 Feature evidence reuse policy (avoid duplicate evidence)

Existing evidence records are reused when they exactly represent the evaluated feature observation; otherwise one `DETECTION_FEATURE` record is created per unique `(artifact_sha256, feature_key, value/availability/provenance)` needed by evaluated conditions:

- `artifact.format`: reuse existing `BINARY_FORMAT` EvidenceRecord for the artifact.
- `macho.encrypted` when `PRESENT(true)`: reuse existing `PACKING_INDICATOR` EvidenceRecord generated by `evidence_bridge` for the `encrypted_binary` indicator (description states `cryptid != 0`; confidence Confirmed). If capacity/absence prevented that record, detection bridge creates `DETECTION_FEATURE` or fails evidence binding — deterministic policy documented in Phase 3.
- All other evaluated feature observations (diagnostic codes, derived PE alignment/entry/status, RWX descriptors, `macho.encrypted` false/unknown): one canonical `DETECTION_FEATURE` record per artifact/feature observation, reused by all rule conditions/findings.
- No evidence for source-only sub-values not directly evaluated (raw `pe.section_alignment`/`file_alignment`/entry RVA/declared counts are included in canonical derived feature evidence description/provenance, not separate records); no evidence for unused features; no evidence for NOT_APPLICABLE/no-observation entries.
- Evidence capacity/evidence-budget rejection stops detection with PARTIAL/EVALUATION_FAILED; never fabricate evidence ID or emit MATCH without bound evidence.

### 2.4 Canonical feature evidence content

Bounded deterministic description example (no paths/timestamps/floats/tool-specific absolute data):

```text
detection-feature v1 key=pe.alignment_relation_inconsistent value=true
availability=PRESENT source=binary-analysis parser=pe tool_version=0.2.0
feature_model_version=layertrace.detection.features.v1
raw_or_derived=DERIVED transformation=pe_alignment_relation_v1
section_alignment=4096 file_alignment=8192
```

`detection_method` stable (`detection-feature:binary-analysis:pe` / `detection-feature:derived:...`); `tool_version` = existing `TOOL_VERSION`; `artifact_sha256` = artifact; parent = deterministic root/file-type evidence ID when available (smallest ID if multiple roots share digest, matching graph_bridge policy), else None with note; `confidence` = Confirmed for direct parsed deterministic facts and deterministic derived relations from complete parser data; Unverified/Probable only as documented for heuristic/unknown observations. Parser version is not fabricated: evidence carries only `tool_version`; detection report condition provenance explicitly records `parser_version=null`, `parser_provenance_status=NOT_INDEPENDENTLY_VERSIONED`.

## 3. Optional `CaseReport.detections` compatibility analysis

### 3.1 Proposed field

```rust
// Frozen design, not added now:
pub detections: Option<DetectionReport>, // #[serde(default, skip_serializing_if = "Option::is_none")]
```

Field placement: after `graph`, before `integrity`. Old report struct fields/order unchanged when field is `None` because skipped; `integrity` remains last. A new report includes `detections` before `integrity` and the seal covers it.

### 3.2 Why this preserves old seals/signatures at design level

- Old report JSON has no `detections`; `serde(default)` gives `None`; `skip_serializing_if Option::is_none` omits it. All existing fields serialize with same names/order/serialization code; compact bytes used for seal/signature are identical to current serializer output for old data.
- `CaseReport::integrity_valid()` old report: parsed report clears `integrity.value`, recomputes using unchanged old fields; must match stored hash.
- Signature old report: verified by re-serializing parsed `CaseReport`; with `detections=None` omitted, canonical bytes identical, so Ed25519 verification passes. (Signing does not include struct memory layout/optional fields not serialized.)
- New report: `detections=Some(...)` serialized inside JSON; seal/signature cover it; tampering detections invalidates seal and signature.
- Old binaries reading new report fail closed (unknown field ignored by serde by default -> reseal omits detections -> seal mismatch; `DETECTION_FEATURE` enum unknown variant also deserialization failure). No claim that old binaries verify new detection reports.

### 3.3 Required actual-file compatibility tests (Phase 3 gate, before enabling field)

No source change is allowed to enable `detections` until all tests pass using actual historical files/fixtures:

1. Deserialize actual historical reports (`legacy_v011/case-011`, `audit/legacy-cases/case-011`, `audit/legacy-cases/case-012`) with new `CaseReport` type (detections omitted) and assert `detections.is_none()`, raw JSON has no detections, `integrity_valid()==true`, `verify_case` valid, original file bytes untouched.
2. Assert `serde_json::to_vec(&parsed)` / canonical bytes equal the pre-change canonical bytes for each actual historical report (seal/signature canonical form invariant); compare SHA-256 of serialized parsed old report before/after code change.
3. For signed compatibility: create a fixed test signed fixture from an actual historical report's original bytes and a fixed test Ed25519 key (since no historical signed fixture is committed), with signature recorded before adding the optional field; after adding the field, parse/verify signature remains `Valid`/`Trusted`; also verify old case with `detections=None` and re-signed old-style report. Do not modify historical files; fixture copies live in test fixtures/new files only after approval.
4. New report: scan/report with `detections=Some(...)` seals/signs/verifies; tamper detections -> seal and signature fail; missing/None detections on old reports -> no detection fields added.
5. Graph-bearing historical report: freeze a current pre-change graph-bearing report (since committed historical fixtures have `graph` absent) or test current graph rebuild equality unchanged; `graph_limits_for_report`/`verify_evidence_graph` old behavior identical when detections None.
6. If any actual-file test fails: **stop; do not add `detections` field**. Fallback is a separate versioned detection result document/sidecar (e.g., `detections-v1.json`) referencing the sealed report hash/schema/tool versions, covered by its own seal/signature; historical `CaseReport` remains untouched. Do not silently alter canonical serialization or re-sign old reports.

### 3.4 Report schema version

`CaseReport.schema_version` remains `layertrace.report.v1` for additive optional field plus independent `DETECTION_REPORT_SCHEMA_VERSION=layertrace.detection.report.v1` (same precedent as optional `memory`/`graph`). Any future breaking change requires new report schema version/ADR; no migration now.

## 4. Graph v1 compatibility

- `layertrace.graph.v1` model has 5 node types (`ARTIFACT`,`LAYER`,`OPERATION`,`EVIDENCE`,`BINARY_FINDING`), `BinaryFindingType` 7 variants, 8 relationships, 5 provenance origins; IDs content-derived `nd-`/`ed-`; validation/query/export. Similarity already maps to existing `BINARY_FINDING` (`INDICATOR` + metadata `finding_subtype`) without schema change.
- MVP detection mapping: feature evidence records become existing `EVIDENCE` nodes automatically; detection findings become existing `BINARY_FINDING` nodes with `finding_type=INDICATOR`, metadata `finding_subtype=detection_finding` + bounded rule/status/class/severity/version/count fields; existing `ANALYZED_BY`/`LOCATED_IN`/`SUPPORTED_BY` edges. No new node/relationship types; no graph schema bump.
- Graph metadata bounded by `GraphLimits.max_metadata_entries` default 64/hard 256, string 4096, nodes/edges/serialized limits. Full condition/evidence detail stays in sealed detection report; graph contains summary metadata and evidence links. `graph_limits_for_report` must include detection finding/evidence contribution in Phase 3.
- Verification: `CaseReport.graph` exact rebuild from report remains core invariant; `source_from_report`/`build_case_graph` future includes detection facts when detections present; old reports detections None produce identical graph and old checks. Typed detection queries in MVP use existing `binary_findings_for_artifact` + metadata; dedicated detection node types/relationship/schema v2 explicitly Deferred; no graph schema change now.

## 5. Compatibility verdict

Design-level compatibility is **conditional PASS** for adding `EvidenceType::DetectionFeature` and optional `CaseReport.detections`: old evidence IDs/seals/signatures and graph v1 remain unchanged by serialization/source inspection; concrete tests on actual historical files and frozen signed fixture are mandatory Phase 3 gates. If implementation proof fails, use the versioned separate-document fallback rather than breaking historical reports/signatures. No source/evidence/report/graph files are modified in this closure phase.
