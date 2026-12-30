# Resource Controls Review

Scope: `crates/detection/src/limits.rs`, accounting/stop logic in `crates/detection/src/evaluate.rs`, `DetectionLimits` tests.
Independent evidence: `probe-results.json` section `resource_controls`; `probe/src/main.rs`; `test-results.log` (`resource_limit_tests` 17 passed; full detection 84 passed); source inspection.
Summary: **Work/max-findings/not-evaluated sample/clamping controls are effective and no budget overrun or false clean due to max findings was found; memory accounting is partial (R-11), deadline post-finalization edge/outcome stop metadata (R-10), and `deadline_ms` is config-only with injected hook (R-14). Fuzzing/benchmark are deferred (R-15) and acceptable only as Phase 1 deferral with concrete Phase 5 plan.**

## 1. Provisional limits and hard ceilings

`DetectionLimits::provisional_default()` (`limits.rs:41-54`) and `clamped()` (`limits.rs:59-83`) match the frozen numbers:

| Field | Provisional default | Hard ceiling | Source | Probe/static |
|---|---:|---:|---|---|
| max_rules | 64 | 256 | limits.rs | Probe 200 rules rejected under max_rules=1; 5 approved accepted; ceiling clamp test passed |
| max_conditions_per_rule | 64 | 256 | limits.rs | Probe node count issue at depth 100; validation code |
| max_evaluation_depth | 8 | 16 | limits.rs | Probe depth 8 accepted, 9 rejected |
| max_findings | 20,000 | 100,000 | limits.rs | Probe 0/1 behavior; 2-rule cap tests |
| max_evidence_refs_per_finding | 64 | 256 | limits.rs | Reserved; unused in Phase 1 (evidence binding deferred) |
| work_budget_units | 10,000,000 | 100,000,000 | limits.rs | Probe clamp to 100,000,000 |
| memory_budget_bytes | 128 MiB (134,217,728) | 512 MiB (536,870,912) | limits.rs | Probe clamp to 536,870,912 |
| deadline_ms | 60,000 | 600,000 | limits.rs | Config only; caller DeadlineCheck governs (R-14) |
| check_interval_units | 4,096 | 65,536 | limits.rs | Zero normalized to 1; interval-1 test passed |
| max_not_evaluated_records | 256 | 4,096 | limits.rs | Probe sample 2/0; exact total/truncated |

`DetectionLimits` is separate from similarity/AnalysisLimits; no existing limit type was modified. Effective limits are cloned/clamped at evaluator entry (`evaluate.rs:44`) and reported in outcome; probe `clamped_budget.work_budget_units=100000000`, `memory_budget_bytes=536870912`, outcome COMPLETED.

## 2. Work budget enforcement

**Defined charges** (documented and tested):
- 1 unit per active-rule applicability check (`evaluate.rs:273-279`).
- 1 unit per first feature-key materialization per artifact (`materialize_feature`, cached in `seen_features`; subsequent feature lookups free).
- 1 unit per evaluated leaf predicate (unreached/not-evaluated leaves cost 0).
- 1 unit per finalized result/finding construction when budget permits (`record_finalization_work`).
- All charges use `WorkAccount::charge` (`limits.rs:209-218`) with `checked_add`, reject unchanged if `next > limit`; `not_evaluated` total uses saturating add but registry max 256 rules; no overflow.

**Independent probe results**:
- Simple format rule normal: work_units_used=4 (applicability 1 + artifact.format materialization 1 + leaf 1 + finalization 1), outcome COMPLETED/MATCH.
- Two rules same format feature: work=7 (rule1 4 + rule2 applicability 1 + reused feature 0 + leaf 1 + finalization 1).
- Probe work sweep budgets 0..=5:
  - budget 0: work_used=0, outcome PARTIAL/WORK_BUDGET, findings 0, not_evaluated_total=1 WORK_BUDGET.
  - budget 1/2/3: work_used=budget, outcome PARTIAL/WORK_BUDGET, finding status PARTIAL/analysis_completeness PARTIAL, not_evaluated_total=0 (started rule emitted partial finding), condition results include NOT_EVALUATED entries as appropriate.
  - budget 4/5: work_used=4, outcome COMPLETED/MATCH, finding COMPLETE; no overcharge. Budget never exceeded in sweep (test suite also sweep 0..=20; independent probe 0..=5; source `checked_add`).
- Work exhaustion before rule start (budget 0) lists rule not_evaluated WorkBudget; mid-rule stop emits PARTIAL with retained evaluated conditions and NOT_EVALUATED unreached conditions; PREFIX partial leaves second rule not_evaluated WorkBudget. No unfinished rule yielded MATCH/NO_MATCH. Tests `resource_limit_tests` pass 17/17.
- **R-11 work accounting detail**: when finalization work cannot be charged (budget exactly consumed by earlier operations), `record_finalization_work` returns false and sets WORK_BUDGET, but evaluator still constructs and returns a PARTIAL finding/result (`evaluate.rs:496-550`). Probe budget=3: work_used=3, finding PARTIAL constructed even though the 4th (finalization) unit was not charged. This preserves partial disclosure and never exceeds budget, but `work_units_used` undercounts one performed construction operation; documented in implementation docs as "when the work budget permits" but note relative to strict "every relevant operation has defined cost/counted work". LOW/INFO in R-11.
- Work units are deterministic counters, not elapsed time; same inputs/limits produce same counts.

**Limits before expensive work**: evaluator checks rule applicability/feature materialization/leaf before predicate; however unbounded operand/context payloads are scanned inside one leaf/estimator/canonicalization for 1 work unit (R-04); memory/context validation not needed for small internal data. No per-element charging.

## 3. Memory budget enforcement

- `MemoryAccount` (`limits.rs:225-272`) charges with `checked_add`, rejects without changing `used`, tracks `peak`, release saturating_sub; unit tests cover rejection unchanged/overflow/release bounded. `charge_memory` (`evaluate.rs`) sets first stop MEMORY_BUDGET and `memory_rejected=true`; after rejection current rule's provisional `rule_memory_charged` is released; subsequent rules not evaluated MemoryBudget. Estimates are deterministic byte approximations (condition result ~160+ path/feature/operator+ expected/availability/provenance strings; finding ~256+IDs/name/versions/reason+conditions+availability reasons). Docs explicitly call estimate, not OS memory limit.
- Probe memory budget 0: outcome PARTIAL/MEMORY_BUDGET, findings 0, not_evaluated_total=1 MEMORY_BUDGET, peak=0, work=3 (applicability+format materialization+leaf evaluated before rejection).
- Probe memory budget 500 and 1024: condition result 257 bytes succeeds, finding estimate 1041 total exceeds budget (500/1024) -> finding charge rejected, rule provisional memory released, outcome PARTIAL/MEMORY_BUDGET, findings 0, not_evaluated_total=1, peak=257 (retained peak records attempted charge; used released), work=4. Normal default peak=1041; within 128 MiB. No silent omission; explicit not_evaluated + stop reason.
- Probe memory budget 0 with five approved pending/inactive rules: outcome COMPLETED, not_evaluated_total=5/len=5, memory_peak_accounted_bytes=0. **R-11**: not_evaluated records (and their `RuleId` strings) are allocated without memory accounting; condition/finding estimates only cover those objects, not registry storage, FeatureContext observations, seen-feature cache, not-evaluated sample, canonical encoder byte Vec scratch, or rule diagnostics. Also when memory rejection occurs at finding stage, the started rule's evaluated condition results are discarded and the rule becomes not_evaluated MemoryBudget rather than emitting a PARTIAL finding with retained conditions (evaluator review; docs section 14 acknowledges). This is a conservative rejection/no silent omission but incomplete accounting relative to frozen plan; classify LOW (bounded by max_rules/hard cap, but memory_budget=0 can still allocate bounded records).
- No double-release/unbalanced accounting observed in unit/probe; `retain_rule_memory` keeps rules' condition+first condition charge? Actually `finalize_rule` charges finding bytes (which include condition estimates) then retain both condition charge and finding charge; condition results are cloned into finding and retained in result, so accounting is conservative/duplicated, not undercounted (except uncharged elements above).

## 4. Max findings

Probe two active format rules:
- max_findings=0: outcome PARTIAL stop MAX_FINDINGS, findings=0, not_evaluated_total=2, both reason MAX_FINDINGS; work_used=0. No completed-clean impression; explicit stop and exact not-evaluated.
- max_findings=1: first finding MATCH retained, second rule not_evaluated_total=1 reason MAX_FINDINGS, outcome PARTIAL stop MAX_FINDINGS; ordering preserves first rule. Cap does not emit overflow findings and discloses omission; cannot create false clean when active rules remain.
- Exact cap with no remaining active rules yields Completed (correct).
- Note inactive rules are still listed RuleNotActive even after cap; inactive does not consume finding slots. Active remaining rules after cap get MaxFindings. Source check `evaluate.rs:112-121` before each active rule; finding construction precedes count check for next rule; at most `max_findings` findings emitted.
- Max findings zero with empty/inactive-only registry: Completed/0 findings is R-02 empty/zero-active status issue, not max-findings overflow.

## 5. Not-evaluated sample transparency

- `not_evaluated` is bounded by `max_not_evaluated_records` (`evaluate.rs:62-75`); `not_evaluated_total` counts every excluded/unstarted rule (inactive + stop/overflow), `not_evaluated_truncated = total > records.len()`.
- Probe 5 pending rules, max_not_evaluated_records=2: total=5, len=2, truncated=true, first two sorted rule IDs recorded, reason RULE_NOT_ACTIVE. Limit 0: total=5, len=0, truncated=true. Default 256 includes all 5 with truncated=false. Test suite also covers this; transparency satisfied. Exact per-rule summaries are deferred to report Phase 3, but outcome has total/flag so capped sample cannot be presented as complete if caller honors flag.

## 6. Deadline and cooperative clock

- `DeadlineCheck` trait (`limits.rs:276-289`): `is_expired(&mut self) -> bool`; `NeverDeadline` always false. Evaluator calls:
  - at start (`evaluate.rs:79`),
  - before each active rule (`evaluate.rs:101-102`),
  - after applicability/materialization (`evaluate.rs:286`),
  - every `check_interval_units` work units via `check_interval_deadline` (min interval 1, zero normalized),
  - before finalization (`evaluate.rs:475`),
  - after finalization (`evaluate.rs:550-552`).
- Deterministic fake-clock probe (CountingDeadline expires at call N):
  - expire 1: no work, outcome PARTIAL/DEADLINE, 0 findings, not_evaluated_total=2.
  - expire 2: no work, outcome PARTIAL/DEADLINE, 0 findings, not_evaluated_total=2.
  - expire 3/4: first rule PARTIAL/PARTIAL with not_evaluated second rule, outcome PARTIAL/DEADLINE.
  - expire 5/6 on two-rule run: first finding MATCH/COMPLETE, second not_evaluated, outcome PARTIAL/DEADLINE (fixed-order prefix; finding completed before expiry check).
  - interval=1 test with expiry call 3: PARTIAL/DEADLINE, checks >=3, used <= budget.
- **R-10 / R-14 details**: `deadline_ms` value is never read by evaluator; passing `NeverDeadline` or a badly configured hook ignores `deadline_ms` / expiry completely. This is the intended injectable hook design and docs acknowledge it, but no built-in real clock or fail-safe ties config to enforcement (INFO R-14). Single-rule post-finalization expiry at call 5 produces outcome PARTIAL/DEADLINE with complete MATCH finding, zero not_evaluated (probe evaluator); no unfinished finding mislabeled, but aggregate status has no incomplete work (LOW R-10). Deadline checks cooperative; bounded gap not benchmarked (Phase 5). No long real waits in tests; fake clock used.

## 7. Fuzzing and benchmark omission assessment + plan

Phase 1 explicitly deferred fuzzing/benchmarks; no fuzz targets/benchmark harness were added. On current evidence this omission is **acceptable for the narrow Phase 1 pure-core milestone** (existing unit/integration tests and independent probe cover truth tables, operators, availability, validation, limits, determinism), **but not sufficient before Phase 2 wide feature/fixture testing or Phase 3 integration/production**: R-04 unbounded operand/context payloads and R-10/R-11/R-12 accounting/validation gaps need stress/hardening evidence. No fuzz claim is made; do not treat omission as covered.

Concrete future hardening plan (Phase 5, no targets created in this review):

1. **Benchmark harness** (separate example/binary, deterministic synthetic contexts): measure 1/128/1024/2048 contexts × 5/16/64 rules × condition counts 1..64/depth 1..8, matches/findings up to max caps, evidence refs later; record work_units_used, memory_peak_accounted_bytes vs budget, serialized bytes, wall/CPU/OS working set observationally only; boundary/deadline gap with fake clock and small check intervals; verify no overrun, deterministic repeated results/IDs, strict charge balance; measure canonical/scratch memory vs estimates. Freeze/revise provisional limits via dated evidence/ADR before release; include default 2048×5 scenario must complete within default budgets without PARTIAL.
2. **Fuzzing targets** (bounded seeds/corpus, no external rule loader yet): (a) `Condition`/`RuleSpec` decoder+validator random bounded/invalid ASTs/operand lists (including over-limit/deep/empty/mixed numeric/duplicate values; check deterministic diagnostics, no panic/hang/OOM; reject invalid); (b) evaluator over generated `FeatureContext` maps (Present/Absent/Unknown reasons/Partial, strings/sets, wrong types, huge-but-bounded payloads) and limits (work/memory/max findings/zero/tiny budgets, fake deadline hooks; invariants: no panic, no UNKNOWN→FALSE, no unfinished MATCH/NO_MATCH, work/memory never exceed budget, deterministic ordering/IDs); (c) finding/outcome serialization round-trip/canonical ID/tamper deserialization (no floats/paths/timestamps; ID recompute; explicit validation after deserialization). Record binary SHA-256, seeds/corpus, executions, crashes/timeouts/OOM/artifacts, platform scope (Windows x86-64 GNU); no production accuracy claims.
3. **Hardening order before Phase 2/3**: enforce payload/value bounds (R-04), fix activation gating/empty-registry status (R-01/R-02), rule ID category/contradiction validation (R-03/R-06/R-07), context/provenance invariants (R-05/R-08), early validation bounds (R-12), then benchmark/fuzz and update docs/limits.

## 8. Conclusion

Work unit checked arithmetic/never-over-budget, exact tested charges, max findings stop/disclosure, ordered not-evaluated sample/truncation and injectable deadline boundary checks are implemented and pass independent probes; memory accounting is conservative on condition/findings but incomplete for auxiliary retained allocations (R-11). No resource control failed to disclose a stop or fabricated NO_MATCH for unevaluated work. Because of unbounded operand/context payload loops (R-04) and false-clean empty registry (R-02), resource/result safety is not yet sufficient for unrestricted Phase 2/3 integration without fixes.
