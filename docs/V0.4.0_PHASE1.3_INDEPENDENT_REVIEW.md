# LayerTrace V0.4.0 Phase 1.3 — Independent Adversarial Review of Detection Core

## Final verdict

**`REVIEW BLOCKED`**

Two HIGH confirmed defects block Phase 2 progression under the review gate:

1. **P13-01 HIGH — `EvaluationOutcome` verified deserialization accepts a `COMPLETED` outer state containing `PARTIAL`/resource-stopped nested results and findings.** Taking a genuine `PARTIAL` outcome and changing only top-level `status` to `COMPLETED` and `stop_reason` to `null` deserializes successfully with the original finding ID untouched (no hash recomputation). The result is a false successful evaluation state directly violating the gate criterion `no false successful evaluation state` and documented state/stop invariant claims.
2. **P13-02 HIGH — Standalone `OFFICIAL_BUILT_IN` `RuleEvaluationResult`/`DetectionFinding` deserialization accepts impossible official successful states and arbitrary official rule identities.** A standalone official result can claim `MATCH` for non-existent official rule identity `LT-INTEGRITY-9999` version 42 with no finding-ID mechanism, or `MATCH` with contradictory `stop_reason=WORK_BUDGET`; a standalone official finding for pending rule `LT-INTEGRITY-0001` accepts `MATCH` with zero condition results and recomputed self-consistent ID. The official registry is still pending-only/zero-active and official *outcome* deserialization enforces `FAILED`/`NO_VALID_RULES`, but standalone result/finding DTOs do not enforce the same official provenance/pending-only invariant.

Three MEDIUM gaps, one LOW gap and one INFO code-inspection observation are also recorded:

- **P13-03 MEDIUM:** Result/finding/condition deserialization accepts semantically contradictory status/completeness/stop/availability states; `evidence_strength_for_conditions` returns `Confirmed` vacuously for zero conditions.
- **P13-04 MEDIUM:** Outcome result/finding agreement omits `artifact_format`.
- **P13-05 MEDIUM:** Outcome rule identity uniqueness / `not_evaluated` disclosure not bound to unique rule identity, evaluated set, stop reason, or official catalog.
- **P13-06 LOW:** `MonotonicDeadline::from_limits` does not clamp `deadline_ms` to the hard ceiling.
- **P13-07 INFO:** Sequential resource failure can produce `not_evaluated` reason `MEMORY_BUDGET` while `outcome.stop_reason` preserves an earlier `WORK_BUDGET`/`DEADLINE` (code-inspection observation; not probe-reproduced).

**Gate result:** `no unresolved HIGH` = **FAIL**; `no critical trust-boundary bypass` = **FAIL** (official provenance/DTO state-validation boundary can be bypassed; no activation path found); `no false successful evaluation state` = **FAIL**; `remaining limitations bounded/documented` = **PASS**.

What is verified correct: official authorization boundary (immutable non-deserializable `RuleRegistry`, no official activation path; 5 pending rules, active count 0, official outcome `FAILED`/`NO_VALID_RULES`), Strong Kleene logic and UNKNOWN-never-FALSE semantics, partial/unknown observations never producing MATCH/NO_MATCH, format gate, all 14 operators/type validation, bounded DTO parsing/destruction (R-12), feature context/provenance validation and bounds, work/memory accounting without overshoot (R-11 conservative-estimate limitation documented), deterministic ordering/finding-ID recomputation, existing test suites green, and all historical/frozen manifests unchanged.

No production/test source, Cargo manifest/lock, rule definition/status, fuzz target/seed, or historical evidence was modified. No Phase 2 work or official rule activation was started. No Git commit/push/merge was performed.

## 1. Scope, baseline and reviewer context

- **Phase:** V0.4.0 Phase 1.3 — Independent Adversarial Review (review-only).
- **Repository:** `D:\layertrace`; branch `feature/v0.2-evidence-graph`; baseline HEAD = `main` = `origin/main` = `b6e6fc48ba1fd8470734d7f5dd8ddd4af95f67b7`.
- **Pre-review Git status:** completely clean (0 status entries, 0 staged, 0 tracked modified). Baseline captured in `baseline-git-state.txt` and 96-path `baseline-source-hashes.txt` before any review writes.
- **Review directory (new, unique):** `artifacts/v0.4.0-stage2-phase1.3-independent-review/`.
- **Toolchain/platform:** `rustc 1.100.1`, `cargo 1.100.1`, Windows x86-64 GNU, offline `CARGO_NET_OFFLINE=true`, existing cache `D:\layertrace-residual-cargo-target` (not cleaned).
- **Review method:** source audit of all `crates/detection/src` modules (`dto.rs`, `condition.rs`, `rule.rs`, `model.rs`, `evaluate.rs`, `feature.rs`, `limits.rs`, `logic.rs`, `error.rs`, `lib.rs`), audit of the existing test suites, independent offline rerun of all detection/similarity/workspace tests, and a new public-API-only probe crate under `probe/` (external target dir `D:\layertrace-phase13-probe-target`, no repo source edits) reproducing every confirmed candidate finding.
- **Reviewer-context disclosure (honest limitation):** This review was executed by the same orchestrating AI agent that performed earlier implementation stages, using **fresh-context read-only audit subagents** plus independent probe/test reruns to reduce shared-context bias. Two of three fresh-context subagents completed their audits (rule registry/authorization/DTO identity; evaluator semantics/logic/deadline/determinism). The third subagent (DTO bounds/destruction/memory accounting) failed due to a provider free-usage limit and its scope was completed by the orchestrating agent through direct source inspection of the remaining bounded DTO/memory/feature paths. This is an internal adversarial review supported by fresh-context audits, **not** an external human third-party audit. All reported defects were reproduced by the public-API probe or explicitly labeled code-inspection-only (P13-07).

## 2. Review gate criteria

| Criterion | Result | Basis |
|---|---|---|
| No unresolved HIGH finding | **FAIL** | P13-01 HIGH, P13-02 HIGH |
| No critical trust-boundary bypass | **FAIL** | Official provenance/state validation bypass on standalone public DTOs (P13-02); no registry activation path found |
| No false successful evaluation state | **FAIL** | P13-01 `COMPLETED` with nested `PARTIAL`/stopped finding (no ID recomputation); P13-02 official `MATCH` results/findings |
| Remaining limitations bounded/documented | **PASS** | R-11/R-12/R-15, non-signature finding ID, provisional limits, cooperative deadline, pending-only official rules documented |

## 3. Findings summary

Full structured details and reproduction steps: `findings.json`.

| ID | Severity | Classification | Summary | Blocks Phase 2? |
|---|---|---|---|---|
| P13-01 | HIGH | Confirmed defect | `EvaluationOutcome` deserialization accepts `COMPLETED` outer state with nested `PARTIAL`/stopped results/findings (false successful evaluation state) | **Yes** |
| P13-02 | HIGH | Confirmed defect | Standalone `OFFICIAL_BUILT_IN` result/finding deserialization accepts impossible official successful states and arbitrary official identities | **Yes** |
| P13-03 | MEDIUM | Confirmed defect | Result/finding/condition deserialization accepts contradictory status/completeness/stop/availability states; vacuous `Confirmed` evidence strength | No (fix before Phase 2 integration) |
| P13-04 | MEDIUM | Confirmed defect | Outcome result/finding agreement omits `artifact_format` | No (fix before Phase 2 integration) |
| P13-05 | MEDIUM | Confirmed defect | Outcome rule identity uniqueness and `not_evaluated` disclosure not validated/bound to official catalog/stop | No (fix before Phase 2 integration) |
| P13-06 | LOW | Confirmed defect | `MonotonicDeadline::from_limits` bypasses `deadline_ms` hard ceiling | No |
| P13-07 | INFO | Code inspection (not probe-reproduced) | Sequential resource stop can yield `not_evaluated` `MEMORY_BUDGET` while `outcome.stop_reason` is earlier `WORK_BUDGET`/`DEADLINE` | No |

## 4. Detailed confirmed findings

### P13-01 HIGH — `COMPLETED` outcome can contain `PARTIAL`/stopped nested findings

- **Locations:** `crates/detection/src/model.rs:1377-1415` (outer state check), `crates/detection/src/model.rs:1431-1462` (result/finding comparison only against each other).
- **Root cause:** `EvaluationStatus::Completed` requires outer `stop_reason=None`, active>0, active==evaluated, non-empty results, and no nested `EVALUATION_FAILED`. It does not require nested result/finding `status != PARTIAL`, `stop_reason=None`, `analysis_completeness=COMPLETE`, or consistency of outer resource disclosures with nested state.
- **Reproduced (probe CASE 1):** Evaluate one custom ACTIVE rule with `work_budget_units=2` -> genuine `PARTIAL` outcome (`findings[0].status=PARTIAL`, `stop_reason=WORK_BUDGET`, `work_units_unaccounted=1`). Serialize, set only `status="COMPLETED"` and `stop_reason=null`, deserialize as `EvaluationOutcome` -> **ACCEPTED** with `status=COMPLETED`, nested `status=PARTIAL`, nested `stop_reason=Some("WORK_BUDGET")`, `unaccounted=1`. Control tamper keeping `stop_reason` was rejected. No finding ID recomputation is needed because outer outcome fields are not part of the finding ID.
- **Impact:** Public verified deserialization reports a successful completed evaluation for an incomplete resource-stopped evaluation. Directly violates gate criterion `no false successful evaluation state` and documented state/stop invariant enforcement.
- **Recommended action (separate authorized stage):** In the `Completed` branch require every nested result/finding to be complete (`analysis_completeness=COMPLETE`, status not `PARTIAL`, `stop_reason=None`, status/error consistent) and enforce outcome resource/stop consistency; add negative regression tests for outer-vs-nested mismatches.

### P13-02 HIGH — Impossible official results/findings accepted by standalone deserialization

- **Locations:** `crates/detection/src/model.rs:510-574` (`RuleEvaluationResult::deserialize`), `crates/detection/src/model.rs:918-1046` (`DetectionFinding::deserialize`, metadata check 980-997), `crates/detection/src/rule.rs:687-698` (`is_valid_ruleset_identity`).
- **Root cause:** `RuleEvaluationResult::deserialize` checks ruleset identity string, artifact SHA, syntactic rule ID, `rule_version>0`, counts, provenance binding, and `evaluation_error`↔`EVALUATION_FAILED`, but never validates that `OFFICIAL_BUILT_IN` refers to the frozen five-rule catalog or to a permitted official state. `DetectionFinding::deserialize` validates exact built-in metadata but does not enforce the pending-only/zero-active invariant or reject evaluated statuses for pending official rules, and does not bind conditions to the official rule definition. Official `EvaluationOutcome` deserialization enforces the pending-only `FAILED`/`NO_VALID_RULES` branch (`model.rs:1416-1430`), but standalone DTOs do not.
- **Reproduced (probe):**
  - CASE 3a: `RuleEvaluationResult` with `OFFICIAL_BUILT_IN`, status `MATCH`, empty conditions/counts -> **ACCEPTED**.
  - CASE 3b: same with `stop_reason=WORK_BUDGET` -> **ACCEPTED**.
  - CASE 3d: same with non-existent official identity `LT-INTEGRITY-9999` version 42 -> **ACCEPTED**.
  - CASE 2: `DetectionFinding` for pending `LT-INTEGRITY-0001`, status `MATCH`, zero `condition_results`, `evidence_strength=CONFIRMED`, canonical matching recomputed `df-<sha256>` -> **ACCEPTED** (`strength=Confirmed`).
  - CASE 9: official registry baseline remains `active_rule_count=0`, 5 pending rules, official outcome `FAILED`/`NO_VALID_RULES`.
- **Impact:** Bypasses official provenance/pending-only validation on public standalone DTOs and creates false successful official evaluation states. The documented finding-ID non-signature limitation covers self-consistent ID recomputation, but not the complete absence of identity/state validation on `RuleEvaluationResult` or acceptance of semantically impossible official DTOs.
- **Recommended action (separate authorized stage):** Apply the official catalog/pending-only invariant consistently to standalone `RuleEvaluationResult` and `DetectionFinding` deserialization (or reject all `OFFICIAL_BUILT_IN` result/finding DTOs while official active count is 0); validate official rule identity/version against the trusted catalog in results and reject evaluated/contradictory official states; add negative tests.

### P13-03 MEDIUM — Contradictory result/finding/condition states and vacuous `Confirmed`

- **Locations:** `crates/detection/src/model.rs:215-233`, `510-574`, `623-645`, `918-1046`.
- **Root cause:** `ConditionResult::deserialize` has no cross-field validation. Result/finding validation does not enforce status↔stop_reason↔analysis_completeness↔status_reason semantics; `DetectionFinding` omits the `evaluation_error`↔`EVALUATION_FAILED` check present for results. `evidence_strength_for_conditions` uses `conditions.iter().all(...)`, vacuously true for zero conditions -> `Confidence::Confirmed`.
- **Reproduced (probe):** CASE 3c custom result `MATCH` with `stop_reason=WORK_BUDGET` ACCEPTED; CASE 7a result `PARTIAL` + `COMPLETE` + `stop_reason=null` ACCEPTED; CASE 7b result `MATCH` with condition `TRUE` and `availability=null` ACCEPTED; CASE 2 empty-condition `MATCH` finding accepted as `Confirmed`.
- **Impact:** Public verified deserialization yields internally contradictory result/finding DTOs, including a stopped result claiming `MATCH` and vacuous `Confirmed` strength; not all combinations are reachable from `evaluate`.
- **Recommended action:** Shared semantic validation for result/finding/condition DTOs and non-vacuous evidence strength; regression tests.

### P13-04 MEDIUM — Outcome result/finding agreement omits `artifact_format`

- **Location:** `crates/detection/src/model.rs:1431-1462`.
- **Root cause:** Pairing comparison omits `result.artifact_format == finding.artifact_format`; outcome carries no independent artifact format.
- **Reproduced (probe CASE 4):** Valid `COMPLETED` custom outcome (PE/PE), change only `results[0].artifact_format` to `ELF` -> outcome **ACCEPTED** with `result_format=Elf`, `finding_format=Pe`.
- **Impact:** Contradicts documented result/finding agreement/identity consistency; no direct false success.
- **Recommended action:** Compare `artifact_format` in the outcome pairing check and add a regression test.

### P13-05 MEDIUM — Outcome rule identity uniqueness and `not_evaluated` disclosure not enforced

- **Locations:** `crates/detection/src/model.rs:1053-1058`, `1328-1430`.
- **Root cause:** Outcome validation checks totals/syntax but not duplicate `(rule_id, rule_version)` results/findings, duplicate evaluated identities, duplicate `not_evaluated`, evaluated/not_evaluated overlap, `not_evaluated` reason vs status/stop consistency, or official catalog membership for `OFFICIAL_BUILT_IN` `not_evaluated` records.
- **Reproduced (probe):** CASE 5 duplicate single-rule result/finding with `rules_active=rules_evaluated=2` ACCEPTED; CASE 6a official failed outcome with `not_evaluated[0]` rewritten to `LT-CONTENT-9999` v42 ACCEPTED; CASE 6b `FAILED`/`NO_VALID_RULES` outcome with `not_evaluated[0].reason=WORK_BUDGET` ACCEPTED; CASE 6c duplicate `not_evaluated` records ACCEPTED.
- **Impact:** Undermines registry uniqueness/sorted-identity invariants and official disclosure integrity.
- **Recommended action:** Validate unique/sorted identities, disjointness, reason/stop consistency, and official catalog membership for official disclosure records; add negative tests.

### P13-06 LOW — `MonotonicDeadline::from_limits` bypasses hard deadline ceiling

- **Locations:** `crates/detection/src/limits.rs:75,104-136,409-429`; `crates/detection/src/evaluate.rs:164`.
- **Root cause:** `evaluate` clamps its local limits clone, but `MonotonicDeadline::from_limits` reads the unclamped `limits.deadline_ms()`.
- **Reproduced (probe CASE 8):** with `deadline_ms=u64::MAX`, `MonotonicDeadline::from_limits` reports `18446744073709551615` while `limits.clamped().deadline_ms()==600000` (`HARD_MAX_DEADLINE_MS`).
- **Impact:** Caller-configured cooperative deadline can exceed the documented hard ceiling; deadline remains cooperative and not an OS timeout.
- **Recommended action:** Clamp in `MonotonicDeadline::new/from_limits` (or document explicitly) and add boundary test.

### P13-07 INFO — Sequential resource stop reason mismatch (code inspection only)

- **Locations:** `crates/detection/src/evaluate.rs:250-258,399-413,485-487,564-572,583-587,652-655,698-701,783-786,820-834`.
- **Observation:** `EvalState::set_stop` preserves the first stop reason. If a rule first hits `WORK_BUDGET`/`DEADLINE` and a later memory charge fails, memory-rejection paths can return `NotEvaluated(MEMORY_BUDGET)` while `outcome.stop_reason` remains the earlier stop reason. Not independently probe-reproduced; no false `MATCH`/`NO_MATCH` results.
- **Recommended action:** Derive `not_evaluated` reason from the preserved stop or explicitly document/test the mixed-reason behavior.

## 5. Verified-safe areas

- **Authorization/registry boundary:** `RuleRegistry` immutable/non-deserializable; `approved` uses trusted internal five-rule catalog + frozen digest, requires all pending, active count 0; `custom` rejects official IDs, always tags `CUSTOM` with content-derived version; duplicate `(id,version)` and multiple active versions rejected; no public activation path for official pending rules. Probe CASE 9 and registry tests confirm baseline.
- **Official outcome branch:** `EvaluationOutcome` deserialization restricts `OFFICIAL_BUILT_IN` to `FAILED`/`NO_VALID_RULES` with zero active/evaluated results/findings (`model.rs:1416-1430`), though standalone result/finding and disclosure holes remain (P13-02/P13-05).
- **Strong Kleene logic:** `True`/`False`/`Unknown` NOT/AND/OR tables and n-ary folds; UNKNOWN never becomes FALSE; no truth short-circuit; error > not-evaluated > truth precedence.
- **Availability/partial semantics:** missing observations resolve to `Unknown(FeatureNotImplemented)`; `ObservationCompleteness::Partial` forced to `Unknown(SilentPartialCap)`; absence only on explicit `AbsentConfirmed`; format gate yields `NOT_APPLICABLE`/`INDETERMINATE`/`EVALUATION_FAILED` as documented and never converts incomplete format/type/unknown data to MATCH/NO_MATCH.
- **Operators/validation:** all 14 predicates and type/operand validation consistent between rule validation and evaluator; empty sets rejected; `BetweenInclusive` min<=max; runtime type mismatches produce `EVALUATION_FAILED`; direct contradiction check limited as documented.
- **Bounded DTO parsing/destruction (R-12):** `dto.rs` bounded strings/vectors; feature/condition/result/finding/outcome custom deserializers enforce depth/node/string/collection/payload/observation/API-count bounds and reject malformed/duplicate/reversed/unknown fields; `Condition` iterative drop; no unbounded public parsing bypass found in the remaining source audit.
- **Feature context/provenance:** canonical SHA/model validation, key-map consistency, observation/context payload bounds, provenance artifact binding, parser/format/transformation/reproducible invariants, `parser_version` null only.
- **Resource accounting/limits:** work/memory checked arithmetic no overshoot; rejected charge leaves account unchanged; provisional limits clamped in validation/evaluation; finalization unaccounted work disclosed; `not_evaluated` bounded sample/truncation exact. R-11 conservative-estimate limitation documented.
- **Determinism/identity:** ordered maps/sets, deterministic rule/condition order, no wall-clock/path/hostname/randomness/floats in IDs/findings; finding ID recomputed over canonical fields; no false `NO_MATCH`/safe verdict.
- **Tests:** independently rerun all offline tests, all exit 0 (see section 7); no tests removed/weakened/skipped.
- **Historical/frozen preservation:** all checked manifests/evidence unchanged (section 8).

## 6. Claims audit

`claims-audit.csv` contains 23 claims: VERIFIED or VERIFIED_WITH_LIMITATION for most core semantics, tests, authorization baseline, DTO bounds, accounting, determinism, and historical preservation. Contradicted/partially contradicted claims correspond to P13-01/P13-02/P13-03/P13-04/P13-05/P13-06: outcome state/stop and nested agreement enforcement, official provenance/standalone result-finding validation, vacuous `Confirmed`/cross-field validation, and `deadline_ms` clamping.

## 7. Independent test and probe results

Exact offline commands, exit codes and verbatim logs are in `test-results.log` (per-command logs linked from `README.md`; summary in `test-results-summary.txt`). Toolchain: `rustc 1.100.1`, `cargo 1.100.1`, Windows x86-64 GNU, `CARGO_NET_OFFLINE=true`, cache `D:\layertrace-residual-cargo-target`, no `cargo clean`.

| Command | Exit | Duration | Suites | Passed | Failed | Ignored |
|---|---:|---:|---:|---:|---:|---:|
| `cargo test -p layertrace-detection --locked` | 0 | 35.713s | 11 | 108 | 0 | 0 |
| `cargo test -p layertrace-detection --test stage1_residual_hardening --locked` | 0 | 7.123s | 1 | 6 | 0 | 0 |
| `cargo test -p layertrace-similarity --locked` | 0 | 57.741s | 11 | 82 | 0 | 0 |
| `cargo test --workspace --locked` | 0 | 207.505s | 61 | 531 | 0 | 3 |

Workspace 3 ignored tests are pre-existing/unrelated; no detection test ignored.

Independent probe: `probe/` (public APIs only, independent `[workspace]`, path deps to existing `crates/core`, `crates/binary-analysis`, `crates/detection`, `serde_json`), built/run offline with `CARGO_TARGET_DIR=D:\layertrace-phase13-probe-target` outside the repo. Raw output: `probe-run.log` (exit 0); structured summary: `probe-results.json`. Probe is not a fuzz/benchmark campaign and makes no such claim; Stage 1 fuzz/benchmark evidence remains historical and unchanged.

Independent lint: `cargo clippy -p layertrace-detection --all-targets --locked` exit 0 (`clippy.log`), with one pre-existing style warning (`int_plus_one` in the Stage 1 `stage1_residual_hardening` test); no new warnings treated as findings.

## 8. Repository/change-control and integrity confirmation

- **Baseline hash comparison:** 96 baseline paths; 0 changed, 0 missing; baseline equals final for all pre-existing source/test/docs/evidence/manifest paths.
- **Historical/frozen manifests verified (0 mismatches / 0 missing):** Stage 0 8/8, Stage 1 30/30, Phase 1 18/18, Phase 1.2 19/19, v0.4.0 architecture 28/28, decision-closure-r1 15/15, decision-closure-r2 15/15, Phase 1 independent-review-r1 27/27.
- **New files only:** all files under `artifacts/v0.4.0-stage2-phase1.3-independent-review/` plus `docs/V0.4.0_PHASE1.3_INDEPENDENT_REVIEW.md`. No source/test/Cargo/rule/fuzz/old-evidence file modified or deleted.
- **Git state:** branch `feature/v0.2-evidence-graph`; HEAD/main/origin/main unchanged `b6e6fc48ba1fd8470734d7f5dd8ddd4af95f67b7`; no commit/push/merge/rebase/reset/clean/checkout/stash/branch change; final status has only the new review directory and new review report as untracked.
- **Official rules unchanged:** all five remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW`; official active count 0; no Phase 2 started, no rule activation, no malware/safe verdict, no new dependency.
- **Final hashes/report/manifest:** `final-git-state.txt`, `final-source-hashes.txt`, `integrity-report.json`, `manifest.sha256`.

## 9. Next stage

**Phase 2 is not authorized.** The review gate fails on unresolved HIGH defects and false successful evaluation states. A separate authorized Phase 1.3 remediation/hardening stage should fix P13-01 and P13-02 first (and ideally P13-03 through P13-06), add regression tests, and then undergo a fresh review gate before Phase 2 begins. This review did not modify production/test source or begin remediation. Stop after this review report.
