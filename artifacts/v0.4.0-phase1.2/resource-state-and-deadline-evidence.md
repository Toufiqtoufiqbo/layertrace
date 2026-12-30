# Evaluation State, Resource Controls and Deadline Evidence

Scope: R-02 (HIGH), R-04 (MEDIUM), R-10/R-11/R-12 (LOW), R-14 (INFO). Source: `crates/detection/src/{evaluate,limits,rule,error,model}.rs`; tests: `tests/phase1_2_regression.rs`, `tests/resource_limit_tests.rs`, `tests/rule_model_validation.rs`, unit tests.

## 1. Evaluation state and stop model (R-02/R-10)

`EvaluationStatus::{Completed, Partial, Failed}` and `StopReason::{WorkBudget, MemoryBudget, Deadline, MaxFindings, NoValidRules, EvaluationError}`.

| Condition | Outcome | Finding/result | Disclosure |
|---|---|---|---|
| Empty or inactive/pending-only registry (0 active) | `FAILED` + `NO_VALID_RULES` | Zero results/findings | Inactive rules counted and listed `RULE_NOT_ACTIVE` (bounded/accounted) |
| Active rules complete with no resource stop and no evaluation failure | `COMPLETED` + no stop | One result/finding per active rule; `MATCH`/`NO_MATCH`/`NOT_APPLICABLE`/`INDETERMINATE` distinct; no safe/clean claim | `rules_total = rules_evaluated + not_evaluated_total` |
| Wrong type/invalid format/internal evaluation failure | `PARTIAL` + `EVALUATION_ERROR` if no earlier resource stop | `EVALUATION_FAILED` with structured error | Explicit stop; no false `COMPLETED` |
| Work/memory/deadline/max-findings stop | `PARTIAL` + corresponding resource stop | Started unfinished work `PARTIAL`/not-evaluated, never `MATCH`/`NO_MATCH`; unfinished rules not evaluated | Exact counts, bounded sample + truncation flag |
| Post-finalization deadline only after all work completed | Remains `COMPLETED` | Completed last rule stays completed | Post-finalization deadline check removed |

Invariants asserted by tests: `rules_total == rules_evaluated + not_evaluated_total`, `rules_evaluated == results.len() == findings.len()`, active ≤ total, work used ≤ budget, memory peak ≤ budget, `Completed` has no stop/active result, `Partial` has explicit stop, `Failed` has `NO_VALID_RULES` and zero active/results/findings. `EvaluationOutcome` deserialization enforces the same invariants.

Tests: `empty_inactive_and_all_evaluation_states_obey_invariants`, `official_registry_is_authoritative_pending_and_fails_no_valid_rules`, `resource_limit_tests.rs` (17 tests covering budgets, max findings, deadline boundaries, exact charges, clamping), `determinism_tests` sample caps.

## 2. Bounded strings, collections and payloads (R-04)

`DetectionLimits` defaults / hard ceilings (clamped in validation/evaluation):

| Limit | Default | Hard ceiling | Applies to |
|---|---:|---:|---|
| `max_string_bytes` | 4,096 | 16,384 | Rule name/description/provenance/compatibility, required feature keys, expected string/enum/set items; fixed `FeatureValue`/context bound `MAX_FEATURE_STRING_BYTES=4096` |
| `max_collection_items` | 256 | 1,024 | Supported formats, required features, expected `Values`/`Strings`/`StringSet`; fixed context set bound `MAX_FEATURE_COLLECTION_ITEMS=256` |
| `max_payload_bytes` | 65,536 | 262,144 | Accumulated rule condition operand payload; fixed context/observation/feature-value bound `MAX_FEATURE_PAYLOAD_BYTES=65536` |
| `max_diagnostics` | 64 | 256 | Validation issues |
| `max_diagnostic_bytes` | 16,384 | 65,536 | Validation report payload budget |

Boundary test coverage (`operand_literals_and_feature_context_payloads_are_bounded_and_work_scales`):

- Collection: 255 items valid, 256 valid, 257 rejected (`COLLECTION_SIZE_LIMIT_EXCEEDED`, truncated).
- String: 4,095 valid, 4,096 valid, 4,097 rejected (`STRING_LENGTH_LIMIT_EXCEEDED`).
- Total operand payload: 20 bytes valid, 21 bytes rejected at limit 20 (`PAYLOAD_SIZE_LIMIT_EXCEEDED`).
- Context: max string accepted; max+1 rejected; 257-item set rejected; total context payload stops before exceeding 65,536; error `PayloadLimitExceeded`.
- Duplicate/unknown/type/role checks remain enforced.

## 3. Work and memory accounting (R-04/R-11)

Deterministic work units (not CPU cycles/time):

- 1 per active-rule applicability check.
- 1 on first materialization of each feature key per artifact + payload/provenance inspection units (`WORK_UNIT_STRING_BYTES=256`: floor units per 256 string bytes; `StringSet` adds 1 per item; cached across rules; later lookups free).
- 1 base per evaluated leaf + expected operand payload units (one per `Values`/`Strings` element + string byte units) + actual present value payload units; unreached/not-evaluated leaves cost 0.
- 1 base per finalized result/finding construction + canonical payload/hash units (`WORK_UNIT_CANONICAL_BYTES=4096`: one per full 4096 payload bytes).
- Large charges are assessed before predicate scanning/canonical hashing; checked addition; account never exceeds budget. If finalization work is rejected, bounded PARTIAL construction for stop disclosure is still emitted and attempted units are explicitly reported in `work_units_unaccounted` rather than overrunning the budget.

Memory accounting (conservative internal estimate, not an OS hard limit):

- Charged: condition results, findings, feature observation cache (key+payload+provenance), canonicalization scratch (charged before construction, released immediately after; peak retained), not-evaluated sample disclosure records, retained findings across rules.
- Rejected charge leaves account unchanged; current rule provisional memory released, rule listed in bounded `not_evaluated` with `MEMORY_BUDGET` when disclosure fits; otherwise exact total + `not_evaluated_truncated=true`; outcome `PARTIAL`/`MEMORY_BUDGET`; completed earlier findings retained; never match/no-match.
- Tests: exact charges for format-only/bool/two-condition rules; budget sweep 0..20 never exceeds budget; zero memory omits disclosure sample transparently; 500-byte memory rejects finding, releases rule memory, never MATCH; new payload-proportional test shows cache memory >10,000 bytes higher for large set and tight budget stops large while small completes; canonical payload 256×200-byte set uses >250 more work units.

Residual limitations are recorded in `known-limitations.md` (conservative estimate; started rule on memory rejection is explicitly disclosed in `not_evaluated`, not retained as a partial finding; validation/input context storage not charged to evaluation accounts).

## 4. Validation traversal and diagnostics (R-12)

- Rule-set count over `max_rules` is rejected before duplicate scanning or per-rule validation; test 100 rules with `max_rules=1` yields one `RuleCountLimitExceeded` issue and truncated flag.
- `check_condition_limits` iterative traversal stops at depth/node ceiling; pending child count is bounded before pushing a wide child list, so a 20,000-child `All` is rejected without pushing the full stack.
- Condition structure/payload/string/collection/role checks stop on hard limits and mark `RuleValidationReport::truncated=true`; diagnostic collector truncates field paths/rule IDs to 256 bytes, messages to 512 bytes, total cost budget, and issue count; sorting/dedup deterministic.
- Tests: deep 2,000 `Not` chain (`EVALUATION_DEPTH_LIMIT_EXCEEDED`), wide 1,000 and 20,000 children (`CONDITION_COUNT_LIMIT_EXCEEDED`), max diagnostics 0/2, max diagnostic bytes 1, truncated flag serialization.

## 5. Deadline behavior (R-14)

- `MonotonicDeadline::new(ms)` / `from_limits(&DetectionLimits)` uses std monotonic `Instant`; `deadline_ms=0` immediately expired, future 60,000ms not expired; configured value clamped to hard ceiling in evaluation.
- `DeadlineCheck` trait remains injectable; deterministic fake clocks in `resource_limit_tests.rs` and `NeverDeadline` for intentional no-timeout tests preserved.
- Checks occur at evaluation start, before each active rule, after applicability/materialization, every normalized `check_interval_units` work units (min 1), and before finalization; on expiry stop is `PARTIAL`/`DEADLINE` with deterministic prefix and no unfinished match/no-match.
- Tests: `monotonic_deadline_and_strict_registry_semantics_are_explicit`, `limits::tests::monotonic_deadline_enforces_zero_and_future_deadlines_without_wall_clock`, 17 resource-limit tests including fake deadline call counts/intervals.

## 6. Exact test logs

`detection-full-tests.log`, `phase1_2-regression-tests.log`, `similarity-tests.log`, `workspace-tests.log`, combined `test-results.log`; final counts 102 / 13 / 82 / 525 passed with 0 failed (workspace 3 ignored pre-existing).
