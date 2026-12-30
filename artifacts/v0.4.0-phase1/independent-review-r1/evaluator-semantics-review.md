# Evaluator Semantics Review

Scope: `crates/detection/src/evaluate.rs`, result models in `crates/detection/src/model.rs` (`FindingStatus`, `EvaluationStatus`, `StopReason`, `NotEvaluatedReason`, `ConditionResultValue`).
Independent evidence: `probe-results.json` sections `evaluator`, `resource_controls`, `registry_activation`, `deterministic_identity`; `probe/src/main.rs`; `test-results.log` exit 0.

## 1. Pipeline and six finding statuses

Evaluator pipeline in code: `evaluate(&RuleRegistry, &FeatureContext, &DetectionLimits, &mut dyn DeadlineCheck)` iterates sorted registry rules; non-Active records `RULE_NOT_ACTIVE`; active rules go through `evaluate_active_rule` (applicability gate -> format-specific status or condition evaluation -> RuleEvaluationResult -> DetectionFinding via `finalize_rule`). Findings/results preserve deterministic registry order. This matches the intended validated-active-rules -> feature-context -> condition evaluation -> rule result -> finding ordering flow, except the public API does not actually distinguish authorized Active rules from structurally valid pending rules flipped via `with_status` (separate R-01) and does not reject empty/zero-active registries (R-02).

Independent probe produced all six required finding statuses:

| Status | Probe scenario | Finding | Outcome / stop | Condition counts (matched/unmatched/unknown/not_evaluated) | Completeness | Evaluation error |
|---|---|---|---|---|---|---|
| `MATCH` | Bool feature Present(true), `Eq true` | MATCH | COMPLETED / null | 1/0/0/0 | COMPLETE | none |
| `NO_MATCH` | Bool feature Present(false), `Eq true` | NO_MATCH | COMPLETED / null | 0/1/0/0 | COMPLETE | none |
| `INDETERMINATE` | Bool feature Unknown(ParserTruncated), `Eq true` | INDETERMINATE | COMPLETED / null | 0/0/1/0 | COMPLETE | none; availability reason PARSER_TRUNCATED |
| `NOT_APPLICABLE` | PE rule, context ELF | NOT_APPLICABLE | COMPLETED / null | 0/0/0/0 | COMPLETE | none; status_reason FORMAT_NOT_SUPPORTED; condition_results empty |
| `EVALUATION_FAILED` | Valid Bool rule, context UInt(1) | EVALUATION_FAILED | **PARTIAL / stop_reason null** | 0/0/0/0 (result EVALUATION_FAILED) | PARTIAL | FEATURE_VALUE_TYPE_MISMATCH |
| `PARTIAL` | Two-leaf rule, work budget 3 | PARTIAL | PARTIAL / WORK_BUDGET | 0/0/0/2; condition results retained (NotEvaluated) | PARTIAL | none |

Status mapping matches the frozen meanings for finding-level statuses; `NOT_APPLICABLE` does not fabricate condition results; `EVALUATION_FAILED` is distinct from missing data/NO_MATCH; `PARTIAL` never reports MATCH/NO_MATCH for unfinished evaluation. Outcome-level `PARTIAL` with null stop_reason for `EVALUATION_FAILED` is noted under R-10.

## 2. No premature short-circuit and error propagation

- Probe `no_short_circuit_all_false_unknown_true`: condition `All(Eq(A,true), Eq(B,true), Eq(format,PE))` with A=False, B=Unknown(ParserTruncated), format=PE produced finding `NO_MATCH` with **3 condition results** in order: `root.0=FALSE`, `root.1=UNKNOWN`, `root.2=TRUE`. False did not hide remaining conditions; unknown was retained; Strong Kleene F∧U=F correctly yielded NO_MATCH. This is a complete condition evaluation, not an unfinished one.
- Probe `no_short_circuit_any_true_unknown_true`: `Any` with A=True, B=Unknown, format=PE produced finding `MATCH` with **3 condition results**: `root.0=TRUE`, `root.1=UNKNOWN`, `root.2=TRUE`; TRUE did not hide remaining conditions.
- Probe `evaluation_failure_not_false`: `All(Eq(A,true), Eq(B,true))` with A wrong context type UInt(1), B=True produced 2 condition results `root.0=EVALUATION_FAILED`, `root.1=TRUE`; finding EVALUATION_FAILED, evaluation_error FEATURE_VALUE_TYPE_MISMATCH. Error was not silently converted to FALSE; second leaf still evaluated (no truth short-circuit).
- Condition results always record evaluation declaration order and paths; stopped leaves record `NOT_EVALUATED` with stop reason.

## 3. Partial evaluation semantics

- **Individual rule level**: probe `partial_mid_rule` with work budget 4 on a 3-leaf rule produced finding `PARTIAL`, `analysis_completeness=PARTIAL`, stop_reason `WORK_BUDGET`, `work_units_used=4`; condition results `root.0=TRUE` (evaluated), `root.1=NOT_EVALUATED stop=WORK_BUDGET`, `root.2=NOT_EVALUATED stop=WORK_BUDGET`. Evaluated condition retained; unreached marked; no MATCH/NO_MATCH emitted.
- **Unresolved-format early stop**: budget=1 on simple format rule (applicability 1 unit, materialization cannot be charged) produces finding `PARTIAL`, condition_results one `NOT_EVALUATED` with stop WORK_BUDGET, analysis_completeness PARTIAL, outcome PARTIAL/WORK_BUDGET, work_used=1, not_evaluated_total=0 (probe work sweep budget=1). Good disclosure.
- **Rule summary/overall level**: probe `prefix_completed_plus_not_evaluated`: two identical active rules, work budget 4 -> first rule completes `MATCH`/COMPLETE (4 units), second rule is listed `not_evaluated_total=1` reason `WORK_BUDGET`, outcome `PARTIAL` stop `WORK_BUDGET`, findings len 1. Evaluated and unstarted rules are consistent and not silently omitted.
- **Max findings**: probe `max_findings=0` on two active rules -> outcome PARTIAL/MAX_FINDINGS, findings 0, not_evaluated_total 2 both MAX_FINDINGS; `max_findings=1` -> first finding retained MATCH, second not_evaluated_total 1 MAX_FINDINGS, outcome PARTIAL/MAX_FINDINGS. Cap cannot yield a completed false-clean with omitted findings; ordering stable prefix.
- **Deadline**: probe expiry at calls 1/2 -> PARTIAL/DEADLINE, 0 findings, not_evaluated_total 2; expiry at 3/4 -> PARTIAL/DEADLINE, one PARTIAL finding + one not_evaluated; expiry at 5/6 on two-rule run -> first finding complete MATCH, second not_evaluated; outcome PARTIAL/DEADLINE. No unfinished rule emitted MATCH/NO_MATCH.
- **Memory**: memory budget 0 / 500 / 1024 on simple rule -> outcome PARTIAL/MEMORY_BUDGET, findings 0, not_evaluated_total 1 reason MEMORY_BUDGET; condition results that were charged at 500 bytes (peak 257) are released/dropped; no partial finding retained for the rejected rule (documented limitation; see resource review R-11). No silent omission; explicit not_evaluated and stop reason.

## 4. Outcome-level status and stop-disclosure finding (R-02, R-10)

- **R-02 (HIGH)**: empty registry `RuleRegistry::new(vec![])` succeeded; `evaluate` returned `EvaluationStatus::Completed`, stop_reason null, results [], findings [], not_evaluated_total 0, work_units 0. The outcome JSON is indistinguishable from a successfully completed scan with no matches. Pending-only approved registry also returned `COMPLETED` with zero findings (not_evaluated_total=5 RuleNotActive disclosed). `EvaluationStatus` (`model.rs:65-70`) has only `Completed`/`Partial`, no `Failed`; `EvaluationOutcome` has no `rules_total`/`rules_valid`/`active_rules` field or no-valid-rules stop reason. This contradicts frozen acceptance "no valid rules -> FAILED, NO_VALID_RULES" and the review question about empty/malformed registry mistaken for successful detection run. Root cause `evaluate.rs:136-144` computes Completed solely from `!stop && !any_failed` without checking active rule count/empty registry.
- **R-10 (LOW)**: (a) `EVALUATION_FAILED` finding yields outcome `PARTIAL` but `stop_reason=None`; `EvaluationStatus` has no Failed state/EVALUATION_ERROR reason; finding-level error exists but aggregate outcome lacks reason. (b) Deadline post-finalization edge: single complete rule with fake deadline expiring on 5th call (after finalization check) produced outcome `PARTIAL`/stop_reason `DEADLINE`, finding status `MATCH`, `analysis_completeness=COMPLETE`, `not_evaluated_total=0`, work 4. No incomplete work exists, yet outcome says PARTIAL; converse concern: deadline check after finding construction (`evaluate.rs:550-552`) sets stop for future rules but does not alter completed current finding, which is acceptable for multi-rule prefix but produces misleading aggregate for single/last rule. Root cause `evaluate.rs:550-552` post-finalization check plus aggregate status model.

## 5. Other evaluator observations

- Format gate and availability semantics correct; see feature-availability review.
- `NOT_APPLICABLE` finding is included as a regular result/finding and consumes `max_findings` count; probe `NOT_APPLICABLE` outcome COMPLETED with one finding. This is consistent with finding record semantics (`max_findings` applies to finding records, not only MATCH), though callers must not equate findings presence with matches; status distinguishes.
- `EVALUATION_FAILED` outcome is marked PARTIAL even though no resource stop; `any_failed` computed from results at `evaluate.rs:137-139`. Internal error isolation per rule works; other rules can continue/evaluate (probe error rule had 2 condition results; not tested with multiple rules, but code loops all active rules unless stop; no stop set by EvaluationFailed, so isolated). Good.
- Finding-level `status_reason` for PARTIAL is stop reason string; EVALUATION_FAILED is `EVALUATION_FAILED`; format unavailable is `FORMAT_UNAVAILABLE:<reason>`; NOT_APPLICABLE `FORMAT_NOT_SUPPORTED`; MATCH/NO_MATCH/INDETERMINATE no reason (INDETERMINATE reason is per-condition/finding availability_reasons). Reasonable.
- Unstarted active rules due stop are listed in bounded `not_evaluated` using first stop reason; inactive rules always RuleNotActive. Exact total + truncation flags tested (resource review).

## 6. Conclusion

Evaluator finding-level semantics, Strong Kleene integration, no truth short-circuit, error propagation, resource-stop PARTIAL retention/disclosure, max-findings prefix handling and deterministic ordering are correct on the tested paths. Two significant result-status defects remain: empty/zero-active registries report COMPLETED false-clean with no disclosure (R-02, HIGH), and aggregate PARTIAL/error/deadline stop metadata has edge inconsistencies (R-10, LOW). Resource accounting gaps are detailed in `resource-controls-review.md` (R-11) and boundedness in `condition-ast-type-safety-review.md` (R-04, R-12). Activation boundary finding R-01 separately prevents safe production use.
