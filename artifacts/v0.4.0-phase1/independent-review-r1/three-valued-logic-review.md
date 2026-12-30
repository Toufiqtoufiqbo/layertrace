# Strong Kleene Three-Valued Logic Review

Scope: `crates/detection/src/logic.rs`; logical AST handling in `crates/detection/src/evaluate.rs` (`eval_condition_node`); availability resolution in `feature.rs`/`evaluate.rs`.
Independent evidence: `probe-results.json` section `strong_kleene`, `condition_ast`, `feature_availability`; probe run exit 0; `test-results.log` exit 0.
Verdict: **Strong Kleene logic and UNKNOWN preservation are CORRECT** (no defects found in this scope).

## 1. Implementation inspection

- `TruthValue` (`logic.rs:8-12`) has exactly `True`, `False`, `Unknown`, serialized `TRUE`/`FALSE`/`UNKNOWN`.
- `not` (`logic.rs:32-38`): `T->F`, `F->T`, `U->U`.
- `and` (`logic.rs:41-47`): `FALSE` dominates; `T∧T=T`; otherwise UNKNOWN.
- `or` (`logic.rs:50-56`): `TRUE` dominates; `F∨F=F`; otherwise UNKNOWN.
- n-ary `all`/`any` (`logic.rs:59-80`) fold from identity `True`/`False`; empty `all` returns True and empty `any` returns False as pure logic helpers.
- Validation rejects empty `All`/`Any` conditions (`validate_condition_structure` `rule.rs:699-706`; probe `empty_all`/`empty_any` -> `EMPTY_CONDITION`), so empty-fold identities cannot be evaluated as a rule through the public registry path. `Not` is a unary enum variant (`Box<Condition>`) at the type level; invalid child counts cannot be represented in Rust without unsafe/altering type. Cyclic ASTs cannot be represented.
- Evaluator `eval_condition_node` (`evaluate.rs:669-725`; `eval_leaf` starts 726): evaluates children in declared order; folds `truth.and(value)` for `All` and `truth.or(value)` for `Any`; records every child outcome; never short-circuits on truth values; if any child is EvaluationFailed returns EvaluationFailed; else if any child NotEvaluated returns NotEvaluated; else returns accumulated TruthValue. `Not` maps child `TruthValue::not()`, propagates NotEvaluated/EvaluationFailed. Paths match `Condition::leaf_predicates`: `root`, `root.0`, `root.0.1`, `root.not`.
- Availability resolution (`resolve_effective_observation` `evaluate.rs:635-661`): missing key -> `Unknown(FeatureNotImplemented)`; `ObservationCompleteness::Partial` -> `Unknown(SilentPartialCap)` regardless of stored value; `Unknown(reason)` preserved; `AbsentConfirmed` only explicit; never defaults missing to false/absence.

## 2. Independent truth-table verification (implementation behavior, not only existing tests)

Probe `strong_kleene` constructed an actual `RuleSpec`/`RuleRegistry` and evaluated an `All`/`Any`/`Not` condition over two Boolean features with `Present(true)` = T, `Present(false)` = F, `Unknown(ParserTruncated)` = U. Summary: **`all_mismatches=0`, `any_mismatches=0`, `not_mismatches=0`**.

### AND (`All`)

| A | B | Expected | Probe actual |
|---|---|---|---|
| TRUE | TRUE | TRUE | MATCH/TRUE |
| TRUE | FALSE | FALSE | NO_MATCH/FALSE |
| TRUE | UNKNOWN | UNKNOWN | INDETERMINATE/UNKNOWN |
| FALSE | TRUE | FALSE | NO_MATCH/FALSE |
| FALSE | FALSE | FALSE | NO_MATCH/FALSE |
| FALSE | UNKNOWN | FALSE | NO_MATCH/FALSE |
| UNKNOWN | TRUE | UNKNOWN | INDETERMINATE/UNKNOWN |
| UNKNOWN | FALSE | FALSE | NO_MATCH/FALSE |
| UNKNOWN | UNKNOWN | UNKNOWN | INDETERMINATE/UNKNOWN |

All 9 rows matched; every case recorded 2 condition results (`root.0`, `root.1`), confirming no truth short-circuit on FALSE/UNKNOWN.

### OR (`Any`)

| A | B | Expected | Probe actual |
|---|---|---|---|
| TRUE | TRUE | TRUE | MATCH/TRUE |
| TRUE | FALSE | TRUE | MATCH/TRUE |
| TRUE | UNKNOWN | TRUE | MATCH/TRUE |
| FALSE | TRUE | TRUE | MATCH/TRUE |
| FALSE | FALSE | FALSE | NO_MATCH/FALSE |
| FALSE | UNKNOWN | UNKNOWN | INDETERMINATE/UNKNOWN |
| UNKNOWN | TRUE | TRUE | MATCH/TRUE |
| UNKNOWN | FALSE | UNKNOWN | INDETERMINATE/UNKNOWN |
| UNKNOWN | UNKNOWN | UNKNOWN | INDETERMINATE/UNKNOWN |

All 9 rows matched; every case recorded 2 condition results, confirming no truth short-circuit on TRUE/UNKNOWN.

### NOT (`Not`)

| Input | Expected | Probe actual |
|---|---|---|
| TRUE | FALSE | NO_MATCH/FALSE |
| FALSE | TRUE | MATCH/TRUE |
| UNKNOWN | UNKNOWN | INDETERMINATE/UNKNOWN |

All 3 rows matched; `root.not` path used; UNKNOWN reason `PARSER_TRUNCATED` remained in condition result and in finding `availability_reasons` (`["PARSER_TRUNCATED"]`).

## 3. Important edge cases

- **`All([])` / `Any([])`**: rejected before evaluation with `EMPTY_CONDITION` (probe); cannot reach `TruthValue::all`/`any` empty folds via registry. Unit helper behavior (`all([])=True`, `any([])=False`) is logically consistent identities but not an evaluation loophole.
- **`Not` invalid child count**: structurally impossible in safe Rust enum representation; no dynamic AST parser exists. Deserialization of a malformed externally crafted representation is not supported for `Condition::Not` other than its single Box payload.
- **Nested UNKNOWN**: condition `Any(All(Eq(A,true), Eq(B,true)), Not(Eq(A,true)))` over A=U, B=F: inner All(U,F)=F; Not(U)=U; Any(F,U)=U; probe outcome `INDETERMINATE`, condition paths `root.0.0`, `root.0.1`, `root.1.not` in deterministic order, availability reasons `PARSER_TRUNCATED`. Correct.
- **`FALSE AND UNKNOWN`**: `All(FalseLeaf, UnknownLeaf, TrueLeaf)` probe produced `NO_MATCH` while retaining all three condition results `root.0=FALSE`, `root.1=UNKNOWN`, `root.2=TRUE`; UNKNOWN condition was not dropped (no short-circuit).
- **`TRUE OR UNKNOWN`**: `Any(TrueLeaf, UnknownLeaf, TrueLeaf)` probe produced `MATCH` with all three condition results retained. Correct.
- **Nested combinations with all three states**: covered by 9 AND/9 OR + nested probe; confirmed against Strong Kleene tables.
- **Missing feature values / unsupported format / incomplete extraction**: missing parameter => `Unknown(FeatureNotImplemented)`; `ObservationCompleteness::Partial` => `Unknown(SilentPartialCap)`; explicit Unknown reasons preserved; format gate behavior documented in `feature-availability-review.md`. For unsupported format, rule is NOT_APPLICABLE (scope) without condition evaluation; other format unavailability forces INDETERMINATE even if condition itself is TRUE. No UNKNOWN becomes FALSE.
- **UNKNOWN reason preservation**: all nine reasons preserved end-to-end (`UNSUPPORTED_FORMAT`, `HEADER_UNPARSED`, `FEATURE_NOT_IMPLEMENTED`, `PARSER_TRUNCATED`, `PARSER_LIMIT_REACHED`, `SILENT_PARTIAL_CAP`, `BUDGET_OR_DEADLINE`, `EVIDENCE_CAPACITY`, `INTERNAL_ERROR`) in probe `availability_reasons_preserved`; finding availability_reasons sorted/deduped; condition result retains specific reason. Note: for `UnsupportedFormat` at the **format gate** (`artifact.format`), rule status is NOT_APPLICABLE with generic status_reason `FORMAT_NOT_SUPPORTED` and no condition results (no fabricated observations); when `UnsupportedFormat` appears on a condition feature, it is preserved with status INDETERMINATE. This is consistent with scope gating, not a logic defect.
- **UNKNOWN never false**: operator × availability matrix (14 × 5) had 0 unexpected definitive results; partial collections (3 observed items, Partial completeness) returned UNKNOWN/INDETERMINATE for CountAtLeast 1, CountAtMost 0, CountEquals 3, SetContains, SetContainsAny; actual_value None. No incomplete/unknown feature produced MATCH/NO_MATCH.

## 4. Three-valued logic conclusion

Truth tables, n-ary folds, NOT/AND/OR behavior, nested UNKNOWN, declaration-order evaluation, no truth short-circuiting, condition path/order determinism and availability reason preservation are correct. No findings in scope C. Remaining evaluator-level stop/status concerns are in `evaluator-semantics-review.md` (R-02/R-10) and are not Strong Kleene truth-table errors.
