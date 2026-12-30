# LayerTrace V0.4.0 — Determinism and Reproducibility Contract

## 1. Contract statement

For the same:

- input artifact bytes (SHA-256 identity),
- engine version (`DETECTION_ENGINE_VERSION`),
- rule set version (`DETECTION_RULE_SET_VERSION`) and rule versions,
- feature model version (`DETECTION_FEATURE_MODEL_VERSION`),
- detection limits/tool configuration,
- no wall-clock deadline expiry and no OS-supervisor termination,

the DetectionReport findings, condition results, IDs, ordering, evidence references, and evaluation summary must be byte-identical across runs/platforms within the tested scope (Windows x86-64 GNU).

If a wall-clock deadline expires, output may differ only as a valid deterministic prefix/partial evaluation with explicit `evaluation.status=PARTIAL` and stop reason; the evaluation order is fixed, so which prefix completed is timing-dependent but every emitted record is still deterministic and marked partial. Work/memory budget stops are deterministic.

## 2. Deterministic mechanisms (required/proposed)

1. **No HashMap iteration:** all maps/sets that influence output use `BTreeMap`/`BTreeSet` (existing project convention in evidence/reporting/graph/similarity). No `std::collections::HashMap` ordering may leak into rule registry, feature maps, condition results, or findings.
2. **Canonical ordering:**
   - declared rules evaluated in `(rule_id, rule_version)` ascending order;
   - artifacts evaluated in `artifact_sha256` ascending order (content identity, independent of filesystem enumeration);
   - condition leaves in deterministic declaration/depth-first path order (no short-circuit in normal evaluation);
   - findings sorted by `(artifact_sha256, rule_id, rule_version, status_rank, finding_id)`;
   - `rule_summaries` by `(rule_id, rule_version)`; `rule_diagnostics` by `(rule_id, rule_version, code, field_path)`;
   - `not_evaluated` sample in deterministic evaluation sequence; exact remaining counts in summary;
   - evidence drafts recorded in a fixed order and content-addressed by existing `EvidenceRecord::computed_id`.
3. **Content-derived IDs:** `finding_id = "df-" + SHA-256(canonical domain-separated fields)` using length-prefixed field encoding (same pattern as `CanonicalHasher` in investigation-graph). Canonical fields exclude `finding_id` itself and exclude all non-deterministic values (timestamps, paths, case IDs, elapsed time, environment). Evidence IDs remain `EvidenceRecord::computed_id`; graph node/edge IDs remain existing content-derived `nd-`/`ed-`.
4. **No wall-clock/random/environment inputs to findings:** rule evaluation must not read clocks/randomness/env/locale/filesystem/network; only feature observations/limits/rules. Deadline checks are control flow, not data fields. No elapsed_ms/created_at inside `DetectionReport` or finding IDs; if operational timing is later recorded, it must be outside the deterministic sealed payload or clearly marked non-deterministic and excluded from IDs.
5. **No floating point in predicates/IDs:** values use integers/bools/bounded strings/enums/bounded sets. Entropy is quantized to `entropy_scaled` integer (existing parser `round_entropy` uses 4 decimals; detection extractor converts to integer ×10,000), avoiding NaN/platform float formatting; if a future feature requires real numbers, define a canonical fixed-point representation and tests first. No `NaN`/`-0.0`/locale-dependent formatting.
6. **Static rule set:** Rust `const RuleSpec` registry; no runtime rule loader in MVP, no mutable external files; rule order fixed. Rule validation/diagnostics deterministic.
7. **Typed canonical values:** booleans/integers/enums/sets serialize in fixed JSON structure; sets sorted/unique; strings bounded; no arbitrary map ordering; no raw input bytes in reports.
8. **EXISTING report non-determinism isolated:** Current `CaseReport` has `generated_at` (wall clock), timestamp-based/path-hash case IDs (`generate_case_id`), filesystem `modified_unix`, and input paths. Detection report/finding IDs must **not** include these fields. Reproducibility tests:
   - compare detection payload normalized by excluding non-detection fields and/or re-evaluate same bytes in separate cases/different timestamps/paths;
   - compare `finding_id`, condition results, evidence IDs (evidence records may include artifact digest/description not path/timestamp; verify no paths leak into detection feature evidence descriptions);
   - full report byte equality is not required because existing `generated_at` differs; detection payload/finding determinism is required.
9. **Partial/error determinism:** rule validation errors, invalid rule diagnostics, budget/memory stop behavior deterministic; deadline stop explicitly timing-dependent but bounded/ordered/partial; no nondeterministic thread scheduling in MVP (single-threaded evaluation; no parallel detection until canonical merge/order is designed and tested).
10. **Serialization:** ordered structs + `BTreeMap`; serde_json pretty/compact behavior consistent with existing reporting; `CaseReport.seal()` covers detection payload; signing canonical bytes deterministic; existing evidence/graph IDs preserved.
11. **Feature extraction determinism:** pure function of `BinaryAnalysis` + artifact digest/layer metadata; no filesystem re-read in MVP; parser version gap documented; derived features documented formula; same parser output yields same `FeatureObservation`.
12. **Hash/version provenance:** detection report carries engine/rule-set/feature-model versions; rule summary carries rule versions; ordering/ID changes require version bumps and tests; no silent semantic change under same version.

## 3. Non-determinism boundaries and explicit exclusions

| Item | Current behavior | Detection contract |
|---|---|---|
| `CaseReport.generated_at` | wall-clock RFC3339 timestamp | outside detection payload/IDs; expected to differ |
| Case ID | timestamp + path hash (`generate_case_id`) | not used in finding/evidence IDs; CLI displays case |
| `FileRecord.modified_unix` / readonly | filesystem metadata | not detection feature inputs/IDs |
| Input root paths / layer virtual paths | filesystem/archive names | not used in finding IDs or feature evidence canonical text; CLI maps artifact digest to root/layer path |
| Wall-clock deadline expiry | machine/load dependent | may stop early; result explicitly `PARTIAL` with fixed-order prefix; never claimed complete |
| OS supervisor kill/timeout/memory | external | no report / timeout.json/failure.json as existing; not a deterministic detection output |
| Parallelism/threads | not used in detection MVP | forbidden until deterministic merge/order specified and tested |
| External rule files | not in MVP | deferred; if added, file hash/version must be recorded and parser/validator fuzzed |
| Platform/hardware | Windows x86-64 GNU tested scope | same semantics on other platforms not claimed; no OS-specific feature extraction in MVP |

## 4. Reproduction and verification checklist (future implementation)

- Run same artifact bytes twice in separate cases (different case IDs/timestamps/paths) → identical detection payload (excluding report-level case/timestamp fields), identical finding/condition/evidence IDs.
- Run same artifact through scan in different root directory order → identical detection findings/IDs (artifact sorted evaluation).
- Re-evaluate a sealed historical report with current rule set into a **new output document** → deterministic result referencing source report identity; historical report unchanged.
- Serialize/deserialize `DetectionReport` round-trip → byte-identical canonical JSON and identical IDs; tamper with condition/evidence/version → finding ID verification fails.
- Truth-table and rule fixtures repeated with fixed input → identical results; no HashMap/env/path/time in canonical bytes.
- Partial stops: work/memory caps produce identical PARTIAL output; deadline produces valid explicit PARTIAL prefix, never complete; unexecuted rules listed.
- Evidence ledger verification passes; graph rebuild from sealed report equals embedded graph exactly; historical graphs verify unchanged.
- Test no path/timestamp/float leakage in detection payload via grep/hash comparisons and synthetic fixture with spaces/Unicode paths (paths only in root/file records, not finding IDs).

## 5. Compatibility with existing deterministic subsystems

- Existing `EvidenceRecord::computed_id` remains content-derived; detection evidence uses existing fields only; old records/IDs intact.
- Existing graph IDs use canonical hasher; detection findings reuse existing node/edge computation; graph validation enforces sorted unique nodes/edges and recomputed IDs.
- Existing similarity determinism (filter v4, snapshots/cursors, work units) is untouched; detection does not reuse/mutate its counters or snapshots.
- Existing report seal/signature verification remains deterministic; additive optional `detections` field is covered for new reports and absent for old reports.
