# LayerTrace V0.4.0.1 — Detection Limits, Work/Memory Accounting, and Benchmark Plan

Status: Frozen MVP control model; **all limits below are provisional/uncalibrated proposals**, not production defaults. No benchmark has been run in this documentation phase; final numeric defaults are frozen only after Phase 5 measurements and approval.

## 1. Non-negotiable control principles

- Detection Engine must be bounded from first design: max rules, conditions/rule, evaluation depth, findings, evidence refs, work budget, memory budget, deadline.
- Do **not** reuse similarity candidate-cap semantics or its `work_units` counter; detection has its own deterministic counter and separate memory accounting. Existing parser/layer/similarity/analyzer limits remain untouched.
- do **not** add fields to `AnalysisLimits` (serialized in historical report seals). Detection limits live inside the sealed optional `CaseReport.detections` payload (or new result document if compatibility fallback chosen) under `DetectionLimits`.
- Single-threaded evaluation only in MVP; no parallel evaluation, no background threads/processes, no network/filesystem access during rule evaluation.
- Proposed limits are temporary; numeric defaults must be benchmarked before freeze. They are not thresholds and must never calibrate rule semantics.
- On budget/deadline/limit stop: `PARTIAL`; identify evaluated rules/artifacts and not-evaluated rules/artifacts; no Clean/Safe verdict; incomplete/unknown never converted to `NO_MATCH`; never-started evaluations not fabricated as findings.

## 2. Proposed provisional `DetectionLimits`

| Field | Provisional default | Provisional hard ceiling | Basis / status |
|---|---:|---:|---|
| `max_rules` | 64 | 256 | Approved MVP has 5 rules; headroom; **UNBENCHMARKED** |
| `max_conditions_per_rule` | 64 (AST nodes incl. logical) | 256 | Bounded AST; MVP rules small; **UNBENCHMARKED** |
| `max_evaluation_depth` | 8 | 16 | Framing depth/recursion limit; validator-enforced; **UNBENCHMARKED** |
| `max_findings` | 20,000 | 100,000 | Existing `max_files_per_scan` default 2048 × 5 approved rules = 10,240 worst-case pairs; 20k leaves headroom for current scan envelope; must benchmark; **UNBENCHMARKED** |
| `max_evidence_references_per_finding` | 64 | 256 | Matches graph metadata scale; condition leaves bounded; **UNBENCHMARKED** |
| `work_budget_units` | 10,000,000 | 100,000,000 | Ample for 2048 artifacts × 64 rules × 64 conditions (~8.4M leaf evaluations + overhead); must measure; **UNBENCHMARKED** |
| `memory_budget_bytes` | 128 MiB (`134_217_728`) | 512 MiB (`536_870_912`) | Accounted detection working memory (not OS Working Set); existing layer/analyzer budgets unchanged; **UNBENCHMARKED** |
| `deadline_ms` | 60,000 | 600,000 | Cooperative inner deadline; CLI supervisor remains hard outer bound; **UNBENCHMARKED** |
| `check_interval_units` | 4,096 | 65,536 | Work units between cooperative deadline checks; bounded gap must be measured; **UNBENCHMARKED** |
| `max_not_evaluated_records` | 256 | 4,096 | Bounded disclosure sample; exact totals remain in summaries; **UNBENCHMARKED** |

Chosen provisional `max_findings=20,000` supersedes the earlier illustrative 10,000 because 5 rules × 2048 root files exceeds 10,000; this is a sizing sanity check only, not a benchmarked production default.

## 3. Detection work-unit accounting (separate from similarity)

`work_units_used` is a deterministic counter of charged work actually performed, checked with `checked_add`, never exceeding `work_budget_units`:

- 1 unit per artifact/rule applicability check;
- 1 unit per feature observation materialized for an evaluated condition (cache per artifact/feature so repeated rules/conditions do not re-extract/recharge the same observation? Define cache lookup charge: first materialization costs 1; subsequent reuse inside same artifact evaluation costs 0 or 1? Freeze: first materialization of a `(artifact, feature_key)` observation charges 1 unit; each leaf predicate evaluation charges 1 unit including cache lookup; no double feature extraction);
- 1 unit per condition leaf predicate evaluation (including availability/comparison/set/count);
- 1 unit per finding/result record construction (including condition result assembly/summary update);
- Evidence binding/ledger append work is reported separately as `evidence_records_added`/not hidden in rule work units; memory for drafts/ledger accounting uses existing analyzer/evidence limits.

No separate "candidate generation" stage exists in detection; no similarity candidate cap/work semantics reused. Work units do not replace CPU/milliseconds/memory; deadline checks are control flow, not charged work units.

## 4. Memory accounting

`DetectionMemoryBudget` (Proposed internal helper) accounts conservative deterministic sizes for:

- per-artifact feature observation map (key strings + values/descriptor strings + provenance bounded);
- condition results and finding records (bounded by `max_findings`, `max_conditions_per_rule`, `max_evidence_references_per_finding`);
- rule summaries/diagnostics/not-evaluated sample;
- canonical serialization scratch buffers used for finding IDs (streaming preferred; charge/release if needed).

Charge before allocation/holding; reject without altering usage; release on completion/unwind. A rejected charge produces `MEMORY_BUDGET` stop: PARTIAL if a bounded result can still be produced; otherwise explicit fatal detection error/resource error (CLI supervisor failure path), never silent omission or `NO_MATCH`. Existing `AnalysisLimits.memory_budget_bytes` and CLI Job Object hard limits remain independent; detection budget does not bypass them.

## 5. Deadline/cancellation semantics

Cooperative checks at start, before each artifact, before/after rule applicability, every `check_interval_units` work units during evaluation, before/after finding construction/finalization. On deadline: report `evaluation.status=PARTIAL`, `stop_reason=DEADLINE`, preserve deterministic fixed-order prefix; current started finding gets `FindingStatus=PARTIAL` with `analysis_completeness=PARTIAL`, evaluated conditions preserved and unreached conditions counted/marked; unstarted pairs listed in not_evaluated/rule summaries; no MATCH/NO_MATCH for unfinished evaluation; never safe/complete claim. Bounded check gap documented/measured in Phase 5 (like V0.3.4.2 lessons). OS supervisor remains hard watchdog; timeout/failure files unchanged.

## 6. Stop/failure semantics matrix

| Event | Report evaluation status | Stop/finding status | Required disclosure |
|---|---|---|---|
| Work budget exhausted | `PARTIAL`, `WORK_BUDGET` | current/remaining started -> `PARTIAL`; never-started -> not_evaluated | evaluated vs not-evaluated rules/artifacts; evaluated condition count; no complete claim |
| Memory budget rejected | `PARTIAL` or fatal `FAILED` resource error | `PARTIAL`/`EVALUATION_FAILED` as applicable | stop reason/memory accounting; no silent omit; exit 6 if scan aborts |
| Deadline | `PARTIAL`, `DEADLINE` | started -> `PARTIAL`; unstarted -> not_evaluated | deterministic prefix disclosed; timing-dependent stop noted |
| Max findings / evidence refs / not-evaluated sample | `PARTIAL` with respective reason | retained completed findings; overflow not emitted as findings | exact counts/truncation flag; no clean/safe |
| Evidence ledger/budget capacity | `PARTIAL`/`EVALUATION_FAILED` | no MATCH without bound evidence; affected pair `EVALUATION_FAILED`/partial | evidence binding failure cause; no fabricated evidence ID |
| Internal evaluation/extractor/evidence conflict | `FAILED` or `PARTIAL` with `EVALUATION_ERROR` | `EVALUATION_FAILED` with code | error record; other rules may continue if isolated |
| Invalid rule | not in valid active set; `rule_diagnostics` | no finding for invalid rule | `rules_invalid>0`; valid rules still run; not analysis incomplete unless global stop |
| Format/scope incompatible | `COMPLETED` (for applicable scope) | `NOT_APPLICABLE` | not benign/safe; no condition evidence fabricated |
| No valid rules | `FAILED`, `NO_VALID_RULES` | no findings | never clean/safe |
| No binary artifacts in scope | `COMPLETED`/`NO_APPLICABLE_SCOPE` with zero binary evaluations | no findings/not applicable | unsupported/not analyzed clearly stated, never safe |

`PARTIAL` finding status is distinct from `INDETERMINATE` (missing data vs stopped evaluation), `NO_MATCH` (complete condition FALSE), `NOT_APPLICABLE` (scope), `EVALUATION_FAILED` (internal error), and report `analysis_completeness`.

## 7. Benchmark plan (Phase 5; must run before freezing final numeric defaults)

### 7.1 Targets

- Introduce a benchmark harness (Proposed future `crates/detection/examples/bench_detection.rs` or example/test binary; not created now) measuring:
  1. per-rule/per-artifact pure evaluation over synthetic `BinaryAnalysis` fixtures and real local benign fixtures (only if available with provenance);
  2. worst-case designed matrices: artifacts 1, 128, 1024, 2048 (current `max_files_per_scan` default); rules 5, 16, 64; conditions/rule 1..64; AST depth 1..8; findings up to 20,000; evidence refs 1..64;
  3. work-unit determinism: repeated runs identical `work_units_used`, ordering, IDs; checked cap behavior;
  4. memory accounting: peak accounted bytes vs theoretical bound; charge/release balance; rejection paths;
  5. deadline granularity: fake clock/deadline callback or bounded synthetic runs; measure max work between checks and worst delayed stop; ensure prefix valid/PARTIAL;
  6. serialization/evidence cost: report size, finding/evidence record bytes, graph node/edge/metadata sizes vs GraphLimits (metadata max 64 default/256 hard, serialized graph limits);
  7. OS measured peak Working Set/Private Bytes as observational comparison only (not equated with accounted memory), within Windows x86-64 GNU; document not measured on Linux/ASan/MSVC.

### 7.2 Benchmark exit criteria / default freezing

- Measured worst-case under existing `max_files_per_scan=2048`/approved 5 rules must stay within accounting budgets without PARTIAL by default; if proposed 10M work units/20k findings/128 MiB/60s are too tight or too loose, record measured values and revise proposed defaults in a new dated addendum/ADR before release.
- Deadline check interval measured bounded gap relative to default; if gap unacceptable, reduce interval or document bounded behavior with evidence (no claim exact preemption).
- Work-unit deterministic/checked_add/no overrun verified; memory charge/release balance and rejection unchanged verified.
- Existing analyzer `AnalysisLimits`/CLI supervisor limits unchanged; no default expansion of existing memory layer/similarity budgets.
- Any future higher rule count/default scan changes must re-run benchmark and update limits; no arbitrary production default accepted without measurement record.

## 8. Non-goals

No parallel evaluation in MVP; no candidate-cap reuse; no new OS sandbox/Job Object change; no parser expansion; no evidence parallel store; no unbounded rule/condition/regex recursion; no production thresholds derived from these limits.
