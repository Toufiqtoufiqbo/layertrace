# LayerTrace V0.4.0 — Detection Resource Limits and Partial-Result Design

This document defines bounded execution for the proposed detection engine. Defaults marked **Proposed / Unbenchmarked** are proposals to be measured in Phase 6 and are not claims of measured performance. Existing V0.3.4.x limits remain unchanged.

## 1. Separation of resource domains

Detection must keep these domains separate in behavior and reporting:

| Domain | Owner / existing control | Detection relationship |
|---|---|---|
| Parsing work & allocations | `layertrace-binary-analysis` fixed caps + `AnalysisLimits` (input size, depth, archive entries, total extracted, layer count, strings, evidence records, live memory); CLI supervisor wall-clock/Job Object | Detection consumes existing `BinaryAnalysis` in MVP; it does **not** re-parse in MVP and must not reset or expand parsing limits |
| Candidate-generation work | similarity `DEFAULT_CANDIDATE_WORK_BUDGET=100_000_000` (`work_units` charged work; filter v4) | separate; detection must not share/mix this counter; if similarity context is added later, its search-mode/completeness and budget remain separate fields |
| Detection rule evaluation work | proposed `DetectionLimits.work_budget_units` + `work_units_used` | bounded leaf applicability/predicate evaluation and finding construction; deterministic counter |
| Memory allocation | layer engine `MemoryAccounting` (`AnalysisLimits.memory_budget_bytes` runtime-only); similarity `MemoryBudget` (default 512 MiB, hard 2 GiB) | separate proposed `DetectionLimits.memory_budget_bytes` accounting for detection working set; no default change to existing budgets |
| Output serialization | report/graph limits (`GraphLimits`, report size implicitly bounded by content) | detection payload/finding/evidence counts bounded; graph metadata/findings bounded; no unbounded serialization |
| Deadline/cancellation | CLI supervisor hard timeout (15 min default) + Windows Job Object; analyzer library has no in-process deadline; similarity has `timeout_ms` | detection API takes explicit cooperative deadline; within CLI worker it must also respect supervisor hard deadline; no hidden background threads/processes |

### 1.1 Proposed `DetectionLimits` (Proposed / Unbenchmarked)

| Field | Proposed default | Proposed hard ceiling | Rationale / status |
|---|---:|---:|---|
| `max_rules` | 64 | 256 | MVP has 5 active rules; headroom for future review; validate before eval; **benchmark before freeze** |
| `max_conditions_per_rule` | 64 (AST nodes incl. logical) | 256 | bounds condition tree size/work; MVP rules tiny; **benchmark** |
| `max_evaluation_depth` | 8 | 16 | prevents deep recursion/stack issues; AST validated; **benchmark** |
| `max_findings` | 10,000 | 100,000 | report/evidence bound; exact count triggers PARTIAL `MAX_FINDINGS`; **benchmark** against real root-binary counts (max_files_per_scan default 2048) |
| `max_evidence_refs_per_finding` | 64 | 256 | matches GraphLimits default metadata scale; condition leaves bounded; **benchmark** |
| `work_budget_units` | 10,000,000 | 100,000,000 | separate detection work counter; ample for bounded rules; **must benchmark**; defined below |
| `memory_budget_bytes` | 128 MiB (134,217,728) | 512 MiB (536,870,912) | accounted detection working set (features/results/findings), not OS Working Set; **must benchmark**; default existing layer budget unchanged |
| `deadline_ms` | 60,000 | 600,000 | cooperative check deadline; similar scale to similarity default; CLI supervisor remains hard bound; **must benchmark**; no claim of real-time bound |
| `check_interval_units` | 4,096 | 65,536 | deadline/check granularity between condition unit charges; aligns with existing filter v4 interval idea; **must benchmark** |
| `max_not_evaluated_records` | 256 | 4,096 | bounded disclosure sample; exact remaining counts in summary; sample truncation flagged |

These numbers are **proposed defaults pending benchmark and independent approval**; do not present them as measured or calibrate rule thresholds from them.

## 2. Detection work-unit definition (separate from similarity work_units)

`work_units_used` is a deterministic counter of charged detection work actually performed (not CPU cycles/milliseconds/bytes, not a pre-reservation total):

- 1 unit per artifact/rule applicability check;
- 1 unit per leaf predicate evaluation (including feature observation lookup, availability handling, typed comparison/set/count evaluation);
- 1 unit per finding/result record construction (including evidence-reference assembly and summary update);
- 0 additional units for trivial skip of a `NOT_APPLICABLE` rule after applicability check (the applicability check itself costs 1);
- feature extraction work is bounded separately by `max_artifacts`? In MVP per-artifact features are lazily derived; charge 1 unit per feature observation materialized to make cost visible, in addition to leaf evaluations (define exact tally in implementation; tests freeze it).

`checked_add` must be used; `work_units_used` must never exceed `work_budget_units`. Budget exhaustion sets `evaluation.status=PARTIAL`, `stop_reason=WORK_BUDGET`, marks current and remaining rule/artifact pairs not evaluated, and never claims all rules ran. Work units do not reset between rules/artifacts in one report.

## 3. Memory accounting

The proposed detection memory budget charges conservative accounted bytes for:

- feature observation map per artifact (`BTreeMap<FeatureKey, FeatureObservation>`; string/set lengths bounded);
- condition result records and finding metadata (bounded by `max_findings`, `max_evidence_refs_per_finding`, `max_conditions_per_rule`);
- bounded `not_evaluated` records and rule summaries;
- temporary canonical serialization/buffers used to compute finding IDs (streaming preferred; if temporary buffers are needed, charge/release them).

Use `checked_add`/saturating bound estimates and release-on-drop/error; a rejected charge must leave budget unchanged (same callback discipline as similarity `MemoryBudget` / layer engine `MemoryAccounting`). A memory-budget rejection must be explicit: stop evaluation, report `MEMORY_BUDGET` stop reason and PARTIAL (if a report can safely be produced) or surface `DetectionError::MemoryBudgetExceeded` and fail the scan (exit code 6), never silently omit detection and never mark COMPLETE. Existing `AnalysisLimits.memory_budget_bytes` and OS Job Object limits remain in force and independent; detection does not assume it owns the whole process memory.

## 4. Deadline and cancellation handling

- `DetectionLimits.deadline_ms` is enforced cooperatively by checking `Instant` elapsed time at:
  - start of detection;
  - before each artifact;
  - before and after each rule applicability check;
  - every `check_interval_units` work units (at most 4,096 by default) during leaf evaluation;
  - before/after finding construction and before report finalization.
- Existing V0.3.4.2 lessons apply: measure bounded gaps rather than claiming exact preemption; no per-leaf syscall; document any bounded interval. If bounded gap is found too large during benchmark, reduce interval or adjust implementation before release.
- Cancellation: cooperative stop flag/deadline check yields `PARTIAL` with `stop_reason=DEADLINE`; already completed findings are retained in deterministic order and `not_evaluated`/rule summaries identify unprocessed pairs. No partial result may be presented as complete or exhaustive.
- CLI worker supervisor remains the hard wall-clock/Job Object boundary: if the worker is killed by OS timeout/memory/CPU, existing `timeout.json`/`failure.json` behavior applies (no trustworthy report); detection's cooperative deadline is an inner bound, not a replacement for OS supervision.
- No background threads, child processes, async tasks, or network/file/registry writes are allowed in detection evaluation; cancellation cannot leave partial filesystem writes because evaluation is in-memory and report persistence happens only after the analyzer finishes sealing.

## 5. Stop / failure differentiation and partial-report contract

| Condition | Detection report `evaluation.status` | `stop_reason` | Findings effect | CLI/exit proposal |
|---|---|---|---|---|
| All valid active rules evaluated for all considered artifacts | `COMPLETE` | null | all results recorded (empty findings allowed, not “safe”) | 0; human/JSON states no safety guarantee |
| Work budget exhausted | `PARTIAL` | `WORK_BUDGET` | completed findings retained; current/remaining pairs not evaluated | 2 (existing `EXIT_PARTIAL_RESULT` convention) |
| Deadline reached | `PARTIAL` | `DEADLINE` | completed findings retained in deterministic order; remaining not evaluated | 2 |
| Max findings / evidence refs / not-evaluated sample cap reached | `PARTIAL` | `MAX_FINDINGS` / `MAX_EVIDENCE_REFS` / `MAX_NOT_EVALUATED` | retain completed records; record truncation/stop; no complete claim | 2 |
| Evidence ledger capacity reached | `PARTIAL` or `FAILED` if report cannot be built | `EVIDENCE_LEDGER_CAPACITY` | affected rule evaluation `EVALUATION_FAILED`, no MATCH without evidence; completed findings retained | 2 or 6 if scan aborted |
| Memory budget rejected | `PARTIAL` if report can be produced; else scan fails with error | `MEMORY_BUDGET` | no further evaluation; completed findings retained; no complete claim | 2 if partial report; 6 if resource error aborts scan |
| Rule invalid | rule not in active valid set; `rule_diagnostics` record; valid rules still run | null unless global stop | invalid rule produces no finding; summary `rules_invalid>0`; CLI clearly displays invalid rules | 0/2 depending analysis completeness; human/JSON reports rule errors |
| Rule evaluation error (internal/extractor/evidence conflict) | per-finding `EVALUATION_FAILED`; report `PARTIAL` if failures unresolved | `EVALUATION_ERROR` (if global) | no logical MATCH/NO_MATCH for that pair; other rules continue | 2 if partial/failed? Do not return clean success; 6 if fatal |
| Unsupported input / no binary analysis | report may have no findings; artifacts not applicable/unsupported | null / `NO_ARTIFACTS`? use summary | `NOT_APPLICABLE`/no binary evaluations; CLI shows Unsupported Input distinctly | 7 for unsupported-only? Or 0 with explicit unsupported status; must not say safe |
| No active valid rules | `FAILED` (nothing evaluated) | `NO_VALID_RULES` | empty findings, rule diagnostics | nonzero/error; never safe |

**Hard rules:** on any `PARTIAL`/`FAILED` stop, no “all rules evaluated”, no “clean/no findings = safe”, no converting unexecuted/unknown to NO_MATCH; `not_evaluated` identifies what did not run; `rule_summaries` identify which rules were/weren't evaluated; partial findings remain traceable to evidence.

## 6. Interaction with existing evidence/graph limits

- Detection feature evidence consumes the case `EvidenceLedger` capacity (`AnalysisLimits.max_evidence_records`, default 100,000). Evaluate/serialize detection only after the analyzer has already recorded existing root/layer/binary evidence; available capacity may be less than the nominal limit. If evidence cannot be added, map to `EVALUATION_FAILED`/`PARTIAL` as above; do not create an unlinked finding.
- Detection findings added to the graph consume `GraphLimits` (`max_nodes`, `max_edges`, `max_serialized_bytes`, `max_metadata_entries` default 64, `max_string_length` default 4096). `graph_limits_for_report` must count detection findings and evidence nodes/edges in its node/edge estimate (future implementation); if graph limits are exceeded, `verify`/graph build fails closed or detection report is marked partial? Prefer bounding detection findings before seal so graph construction succeeds within report-derived limits; otherwise report an explicit graph-limit error, not truncated graph.
- Evidence description/condition values are bounded by `DetectionLimits.max_string_length` (proposed e.g., 4096, consistent with GraphLimits default) and `max_evidence_refs_per_finding`; no raw byte dumps.

## 7. Benchmark plan (Phase 6, before freezing defaults)

Benchmark on representative root-binary counts and synthetic/bounded corpora: measure detection × root binaries (up to existing `max_files_per_scan` 2048), rules 5 → 64, conditions 1 → 64, max findings, evidence ledger usage, peak accounted memory, wall time, report bytes, and line/block coverage of budget/deadline check intervals. Verify `work_units` deterministic, memory charge/release balanced, partial stop behavior, and no unbounded loops. Defaults/caps are revised with recorded measurements; no accuracy/resource claims before this benchmark.
