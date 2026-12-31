# LayerTrace V0.4.0 Phase 1.3 Remediation — Detection Core Hardening

**Result: all Phase 1.3 independent-review findings repaired; regression-tested.**

The Phase 1.3 Independent Adversarial Review (`docs/V0.4.0_PHASE1.3_INDEPENDENT_REVIEW.md`, evidence in `artifacts/v0.4.0-stage2-phase1.3-independent-review/`) returned **`REVIEW BLOCKED`** with two HIGH defects (`P13-01`, `P13-02`) plus MEDIUM/LOW/INFO findings. This stage repairs every actionable finding in the existing V0.4.0 detection core and adds a dedicated regression suite. No Phase 2 work, no official rule activation, and no new dependencies were introduced. All five built-in rules remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW`; official active count is **0**.

## 1. Scope and non-goals

**In scope (completed):** `crates/detection/src/{model,limits,evaluate}.rs`, the Stage 1 test clippy fix, a new regression test target, and the implementation-doc corrections plus this report.

**Explicitly excluded and not started:** Phase 2 feature extraction / rule activation; real binary extraction; evidence/report/graph/CLI integration; external/dynamic rules; new dependencies; similarity/evidence-graph/report-schema changes; historical-evidence modification.

## 2. Finding-to-fix disposition

Machine-readable mapping: `artifacts/v0.4.0-stage3-phase1.3-remediation/findings-disposition.json`.

| ID | Severity | Disposition | Fix summary | Regression test |
|---|---|---|---|---|
| P13-01 | HIGH | **FIXED** | `EvaluationOutcome::deserialize` `Completed` branch now rejects any nested result that is `PARTIAL`, has `analysis_completeness != Complete`, or carries a `stop_reason`, so an unfinished evaluation can no longer deserialize as a false `COMPLETED` state. | `p13_01_completed_outcome_rejects_partial_nested_result` |
| P13-02 | HIGH | **FIXED** | Standalone `OFFICIAL_BUILT_IN` `RuleEvaluationResult`/`DetectionFinding` DTOs are rejected via `reject_impossible_official_dto`: the frozen official ruleset is pending-only with zero active rules, so the official evaluator cannot emit a result/finding and any such DTO is semantically impossible. Arbitrary official identities (e.g. `LT-INTEGRITY-9999` v42) are therefore also rejected. | `p13_02_official_result_and_finding_dtos_are_rejected` |
| P13-03 | MEDIUM | **FIXED** | Result/finding/condition semantic consistency enforced: terminal statuses require `COMPLETE` + no `stop_reason`; `PARTIAL`/`EVALUATION_FAILED` require `PARTIAL`; finding `evaluation_error` must match `EVALUATION_FAILED`; a condition result requires an availability for definite/unknown/failed results and a `stop_reason` only for `NOT_EVALUATED`; `Confirmed` evidence strength now requires ≥1 complete condition (no vacuous `Confirmed` for empty condition lists). | `p13_03_contradictory_result_and_finding_states_are_rejected` |
| P13-04 | MEDIUM | **FIXED** | Outcome result/finding pairing check now compares `artifact_format`, so a result and finding for one rule/artifact can no longer disagree on format. | `p13_04_outcome_result_finding_artifact_format_must_agree` |
| P13-05 | MEDIUM | **FIXED** | Outcome deserialization now rejects duplicate evaluated `(rule_id, rule_version)`, duplicate `not_evaluated` identities, evaluated/not-evaluated overlap, unsorted evaluated/`not_evaluated` identities (canonical ascending order), forged `OFFICIAL_BUILT_IN` `not_evaluated` identities (must be built-in), non-`RULE_NOT_ACTIVE` disclosure on a `FAILED`/`NO_VALID_RULES` or `COMPLETED` outcome, and `PARTIAL` `not_evaluated` reasons that contradict the outcome `stop_reason` (except documented sequential `MEMORY_BUDGET` after an earlier `WORK_BUDGET`/`DEADLINE` stop, P13-07). | `p13_05_duplicate_and_forged_rule_identities_are_rejected` |
| P13-06 | LOW | **FIXED** | `MonotonicDeadline::from_limits` clamps `deadline_ms` to `DetectionLimits::HARD_MAX_DEADLINE_MS` (600,000 ms), matching the ceiling the evaluator applies elsewhere. | `p13_06_monotonic_deadline_from_limits_is_clamped` |
| P13-07 | INFO | **DOCUMENTED** | Sequential resource-stop disclosure (`not_evaluated` reason `MEMORY_BUDGET` while `outcome.stop_reason` preserves an earlier `WORK_BUDGET`/`DEADLINE`) is intentional first-stop-preserving behavior; documented with a code comment in `EvalState::set_stop`. Not probe-reproduced; no false MATCH/NO_MATCH results. | n/a (documented) |

## 2b. Phase 1.3 re-review hardening (RT-01/RT-02)

After the initial remediation, a fresh three-reviewer re-review gate (fix verification, adversarial hunt, invariant/evidence integrity) confirmed the remediation is sound and the gate **PASSES**. The adversarial re-review confirmed **no false rejections** (all 13 evaluator outcome shapes round-trip), **no round-trip breakage**, and **no new DoS/resource issues**, and identified two LOW-severity semantic-consistency gaps in the newly added `ConditionResult` validation. These are incompleteness in new validation, not regressions (the pre-remediation code had no `ConditionResult` validation at all), and they cannot forge a `CONFIRMED`/successful detection because `DetectionFinding` still binds `evidence_strength` to status/observations and recomputes `finding_id`. Both were fixed on the same branch:

| ID | Severity | Gap | Fix | Regression test |
|---|---|---|---|---|
| RT-01 | LOW | A `NOT_EVALUATED` condition accepted an outcome-level `stop_reason` (`NO_VALID_RULES`/`EVALUATION_ERROR`), although the evaluator only writes resource stops onto conditions. | `NOT_EVALUATED` condition results now reject outcome-level stops; only `WORK_BUDGET`/`MEMORY_BUDGET`/`DEADLINE`/`MAX_FINDINGS` are allowed. | `p13_rereview_condition_result_semantic_consistency` |
| RT-02 | LOW | An `UNKNOWN` result accepted a `PRESENT` availability (a `Present` value never resolves to `Unknown`); likewise `EVALUATION_FAILED` with non-`Present` availability and `TRUE`/`FALSE` with `Unknown` availability were accepted. | Availability/result alignment now mirrors the evaluator truth table: `UNKNOWN` ⇒ not `Present`; `EVALUATION_FAILED` ⇒ `Present`; `TRUE`/`FALSE` ⇒ not `Unknown`. | `p13_rereview_condition_result_semantic_consistency` |

## 3. Behavior changes (deserialization contract)

The public verified-deserialization contract is now stricter. All changes are rejections of previously-accepted impossible/contradictory DTOs; valid evaluator-produced DTOs are unchanged and still round-trip byte-deterministically.

- **Official provenance:** a standalone `OFFICIAL_BUILT_IN` `RuleEvaluationResult` or `DetectionFinding` is rejected. Rationale: `RuleRegistry::approved` requires all five rules non-active and verifies the frozen ruleset digest, so the official evaluator has zero active rules and emits no result/finding. This is revisited only if official activation is approved in a later gated phase. `OFFICIAL_BUILT_IN` `EvaluationOutcome` remains restricted to `FAILED`/`NO_VALID_RULES` with zero active/evaluated rules.
- **Status/completeness/stop consistency:** `MATCH`/`NO_MATCH`/`INDETERMINATE`/`NOT_APPLICABLE` require `analysis_completeness = COMPLETE` and `stop_reason = None`; `PARTIAL`/`EVALUATION_FAILED` require `analysis_completeness = PARTIAL`. Finding `evaluation_error` is present iff status is `EVALUATION_FAILED`.
- **Condition results:** a definite/unknown/failed condition result requires an availability and no `stop_reason`; only `NOT_EVALUATED` carries no availability and must carry a `stop_reason`. Additionally (re-review RT-01/RT-02) a `NOT_EVALUATED` result rejects outcome-level stops, and availability/result alignment mirrors the evaluator truth table (`UNKNOWN` ⇒ not `Present`; `EVALUATION_FAILED` ⇒ `Present`; `TRUE`/`FALSE` ⇒ not `Unknown`).
- **Evidence strength:** `Confirmed` requires at least one condition with a complete observation; an empty condition list can never be `Confirmed`.
- **Outcome identity/disclosure:** evaluated rule identities are unique, sorted ascending, and disjoint from `not_evaluated` identities; `not_evaluated` samples are unique and sorted ascending; `OFFICIAL_BUILT_IN` `not_evaluated` records must be built-in rules; `FAILED`/`NO_VALID_RULES` and `COMPLETED` outcomes disclose only `RULE_NOT_ACTIVE`; `PARTIAL` reasons must match the outcome stop (with the documented sequential `MEMORY_BUDGET` exception after `WORK_BUDGET`/`DEADLINE`).
- **Result/finding agreement:** includes `artifact_format`.
- **Deadline:** `MonotonicDeadline::from_limits` clamps to the hard ceiling.

## 4. Verification

Toolchain: `rustc 1.100.1`, `cargo 1.100.1`, Windows x86-64 GNU, offline (`CARGO_NET_OFFLINE=true`), existing target cache `D:\layertrace-residual-cargo-target` (not cleaned). Full verbatim logs in `artifacts/v0.4.0-stage3-phase1.3-remediation/`.

| Command | Exit | Result |
|---|---:|---|
| `cargo test -p layertrace-detection --locked` | 0 | **116 passed, 0 failed, 0 ignored** (108 prior + 8 new `phase1_3_remediation`, incl. the RT-01/RT-02 test) |
| `cargo test -p layertrace-detection --test phase1_3_remediation --locked` | 0 | **8 passed, 0 failed** |
| `cargo test --workspace --locked` | 0 | **539 passed, 0 failed, 3 ignored** (62 suites; 3 ignored pre-existing/unrelated) |
| `cargo clippy -p layertrace-detection --all-targets --locked` | 0 | exit 0; the Stage 1 `int_plus_one`/`x-1` warning fixed; only pre-existing style warnings remain |
| Phase 1.3 probe (post-remediation + re-review hardening) | 0 | **14 `REJECTED`, 0 `ACCEPTED`**; `MonotonicDeadline` clamped; official registry still pending/zero-active |
| Phase 1.3 re-review gate (3 fresh reviewers) | — | fix-verification **PASS**, adversarial hunt **sound (RT-01/RT-02 fixed)**, invariant/evidence **PASS** |

No tests were removed, weakened, or skipped. The new regression target `crates/detection/tests/phase1_3_remediation.rs` pins each repaired defect through the public API and `serde_json`, plus positive round-trip controls.

## 5. Repository/change-control confirmation

- Baseline: branch `feature/v0.2-evidence-graph`, HEAD `b6e6fc48ba1fd8470734d7f5dd8ddd4af95f67b7` (the Phase 1.3 review baseline). Remediation was performed on a new branch `feature/v0.4.0-phase1.3-remediation`.
- Source files changed: `crates/detection/src/model.rs`, `crates/detection/src/limits.rs`, `crates/detection/src/evaluate.rs` (comment only), `crates/detection/tests/stage1_residual_hardening.rs` (clippy fix). New: `crates/detection/tests/phase1_3_remediation.rs`. No `Cargo.toml`/`Cargo.lock`, rule definition/status, fuzz target/seed, or historical evidence was changed.
- No prohibited Git operation was performed during the review/remediation analysis; the commit/push/PR for this branch is the authorized delivery step.
- Official rules unchanged: five pending, active count 0, frozen digest unchanged. No Phase 2 started, no malware/safe verdict, no new dependency.

## 6. Known limitations (unchanged / carried forward)

- R-11 memory accounting remains a conservative internal estimate, not OS-enforced memory.
- R-12 generic serde raw-transport byte cap remains caller responsibility; canonical map order required; clone/serialization of arbitrarily deep unvalidated programmatic trees is not claimed hardened.
- R-15 fuzz/benchmark scope remains bounded Windows GNU campaigns and a noisy single-host benchmark; provisional `DetectionLimits` remain unbenchmarked until Phase 5.
- Finding IDs remain deterministic self-consistency/tamper evidence, not cryptographic signatures; report sealing/signing is Phase 3.
- P13-07 mixed sequential-stop disclosure is documented, not changed.
- The stricter official-DTO rejection means official result/finding DTOs cannot be deserialized until official activation is approved in a later gated phase; this is intentional and revisited at that gate.

## 7. Next stage

Phase 1.3 remediation is complete and regression-tested. The review gate blockers (`P13-01`, `P13-02`) are resolved with dedicated tests, and the fresh three-reviewer re-review gate **passed** (fix verification, adversarial hunt, invariant/evidence integrity), with the two LOW re-review findings (RT-01/RT-02) fixed on the same branch. The project owner has authorized continuing the roadmap. **Phase 2 (real feature extraction from `BinaryAnalysis` per `V040_FEATURE_CONTRACT.csv`, full activation tests, and benign false-positive review for the five approved rules) is the next stage.** The five official rules remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW` (active count 0) and are activated only after the Phase 2 activation tests and benign review pass; no malware/safe verdict is emitted.
