# Condition AST and Type Safety Review

Scope: `crates/detection/src/condition.rs`, condition/type validation in `crates/detection/src/rule.rs`, AST evaluation and leaf type checks in `crates/detection/src/evaluate.rs`, values in `crates/detection/src/feature.rs`.
Independent evidence: `probe-results.json` sections `condition_ast`, `strong_kleene`, `feature_availability`; `probe/src/main.rs`; `test-results.log` exit 0.
Result summary: **operator set, type compatibility, numeric boundaries and AST logical structure are correct; operand/value payload bounds and some validation edge cases have findings (R-03, R-04, R-06, R-07, R-12).**

## 1. AST definition and operator uniqueness

`crates/detection/src/condition.rs:9-16` declares:

```rust
pub enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Predicate(Predicate),
}
```

`PredicateOperator` (`condition.rs:23-38`) contains exactly 14 leaf operators (probe `operator_count=14`):

- FeaturePresent, FeatureAbsent
- Eq, Lt, Le, Gt, Ge, BetweenInclusive
- InSet, SetContains, SetContainsAny
- CountAtLeast, CountAtMost, CountEquals

There is no `Ne` variant; `Not(Eq(...))` is the only inequality expression. No regex, float, arithmetic expression, closure, function pointer, file/network access or dynamic evaluator API exists. `ExpectedValue` (`condition.rs:65-72`) is `None | Scalar(FeatureValue) | Range { min, max } | Values(Vec<FeatureValue>) | Strings(Vec<String>) | Count(u64)`. `FeatureValue` (`feature.rs:74-83`) is `Bool | UInt(u64) | Int(i64) | Enum(String) | String(String) | StringSet(BTreeSet<String>)`; no floating-point type exists anywhere in the AST/value model.

Uniqueness observed: `All`/`Any`/`Not` are logical AST variants; collection “contains any” is `SetContainsAny`, distinct from logical `Any`. No aliases or duplicate discriminant names exist. Serialization derives use `SCREAMING_SNAKE_CASE`/tagged forms and reject unknown operators at deserialization (enum closed).

## 2. Complete operator coverage table

Legend: `Present` = typed value provided; `AbsentConfirmed` = proved complete absence; `Unknown` = `Unknown(reason)`; `Partial` = observation with completeness Partial (resolved to `Unknown(SilentPartialCap)`); `Missing` = context key absent (resolved to `Unknown(FeatureNotImplemented)`). “UNKNOWN behavior” verified by independent 14-operator × 5-availability probe matrix (`unexpected_definitive=0`).

| Operator | Valid Inputs (validator/evaluator) | Invalid Inputs (rejected or EVALUATION_FAILED) | Boundary Tests | UNKNOWN Behavior | Result |
|---|---|---|---|---|---|
| `All` (logical) | 1..=max nodes children, any nested Condition; evaluator folds Strong Kleene in declaration order | Empty `All([])` -> `EMPTY_CONDITION`; node count > max -> `CONDITION_COUNT_LIMIT_EXCEEDED`; depth > max -> `EVALUATION_DEPTH_LIMIT_EXCEEDED` | 9 AND rows probe (`all_mismatches=0`); empty rejected; nested paths `root.0.0`; max depth boundary 8 accepted / 9 rejected | Child UNKNOWN propagates Strong Kleene (`FALSE` dominates; otherwise `UNKNOWN`); stopped/unreached child -> node not-evaluated/PARTIAL; no truth short-circuit | PASS with structural validation; R-06/R-12 validator edge findings |
| `Any` (logical) | Same as `All` | Empty `Any([])` -> `EMPTY_CONDITION`; same count/depth limits | 9 OR rows probe (`any_mismatches=0`); `TRUE OR UNKNOWN = TRUE`; no short-circuit | `UNKNOWN` unless TRUE/FALSE dominates under Strong Kleene; stopped/unreached -> PARTIAL | PASS |
| `Not` (logical) | Exactly one child (`Box<Condition>` type-enforced) | Structurally impossible to have 0/2 children without a different Rust value; child validation errors propagate; depth limit counts each `Not` | 3 NOT rows probe (`not_mismatches=0`); path `root.not`; double-not path `root.not.not` deterministic | `NOT UNKNOWN = UNKNOWN`; reason `PARSER_TRUNCATED` preserved in condition result/finding | PASS |
| `FeaturePresent` | Any catalog value type; expected must be `None` | Non-`None` expected -> `INVALID_EXPECTED_VALUE` | Present -> `TRUE/MATCH`; AbsentConfirmed -> `FALSE/NO_MATCH`; Unknown/Partial/Missing -> `INDETERMINATE/UNKNOWN` | UNKNOWN; reason preserved; actual_value None for absent/unknown/partial | PASS |
| `FeatureAbsent` | Same; expected must be `None` | Non-`None` expected -> `INVALID_EXPECTED_VALUE` | AbsentConfirmed -> `TRUE/MATCH`; Present -> `FALSE/NO_MATCH`; Unknown/Partial/Missing -> `INDETERMINATE/UNKNOWN` | UNKNOWN never satisfies FeatureAbsent; only complete AbsentConfirmed returns TRUE | PASS |
| `Eq` | Scalar of exactly feature’s declared type; Bool/Int/UInt/Enum/String (Enum value must be in allowed list); `StringSet` disallowed | Wrong scalar type -> `TYPE_MISMATCH`; Range/Values/Strings/Count operand -> `INVALID_EXPECTED_VALUE`; disallowed enum -> `INVALID_EXPECTED_VALUE`; context wrong type -> `FEATURE_VALUE_TYPE_MISMATCH` EVALUATION_FAILED | Bool true/false; Enum `PE`/`ELF`; string equality; absent -> UNKNOWN; signed negatives via custom Int catalog; wrong context type -> EVALUATION_FAILED | Present only can decide; Absent/Unknown/Partial/Missing -> UNKNOWN (probe matrix) | PASS; type mismatch is not silently false |
| `Lt` | Numeric scalar same type as UInt/Int feature; no coercion | Non-numeric feature or type mismatch -> `TYPE_MISMATCH`; mixed UInt actual vs Int expected probe -> `TYPE_MISMATCH`; evaluator cross-type -> `FEATURE_VALUE_TYPE_MISMATCH` | UInt 9/10/11 vs expected 10; Int -6/-5/-4 vs -5; probe boundaries all correct; no arithmetic overflow | Unknown/absent/partial/missing -> UNKNOWN | PASS |
| `Le` | Same as Lt | Same as Lt | UInt 9/10/11 -> true/true/false; Int boundaries correct | UNKNOWN | PASS |
| `Gt` | Same as Lt | Same as Lt | UInt 9/10/11 vs 10 -> false/false/true; Int -5 > -4 true | Probe matrix present comparison can be false/true; unknown states UNKNOWN | PASS |
| `Ge` | Same as Lt | Same as Lt | UInt 9/10/11 vs 10 -> false/true/true; Int -5 >= -5 true | UNKNOWN | PASS |
| `BetweenInclusive` | Numeric `Range { min, max }` both same type as feature, `min <= max` | Non-numeric feature/wrong range/value types -> `TYPE_MISMATCH`; `min > max` -> `INVALID_RANGE` (probe); evaluator defense checks min<=max -> `INVALID_PREDICATE_OPERAND` | UInt/Int inclusive endpoints min/max MATCH, one below/above NO_MATCH; Int -5..5 probe; UInt max/i64 boundary not overflowing (cmp only) | Present range comparison; absent/unknown/partial/missing -> UNKNOWN | PASS |
| `InSet` | Non-empty `Values` all matching scalar feature type; Enum values allowed; no duplicate values | Empty -> `EMPTY_VALUE_SET`; duplicate -> `DUPLICATE_VALUE`; type mismatch -> `TYPE_MISMATCH`; empty evaluator defense error | UInt {5,6}; Bool {true,false}; Enum format {PE,ELF}; membership true/false; probe 2000 distinct UInt values accepted (R-04) | UNKNOWN; probe matrix | PASS semantics; **R-04 unbounded literal payload** |
| `SetContains` | `StringSet` feature + non-empty string scalar | Non-StringSet feature -> `TYPE_MISMATCH`; non-string/empty string -> `INVALID_EXPECTED_VALUE`; wrong context value -> EVALUATION_FAILED | Set {"a"} contains "a" true; missing false; complete empty set false (NO_MATCH); absent/unknown/partial -> UNKNOWN | UNKNOWN; partial collection resolved Unknown(SilentPartialCap), actual None | PASS |
| `SetContainsAny` | `StringSet` feature + non-empty unique `Strings` | Empty list -> `EMPTY_STRING_LIST`; duplicate string -> `DUPLICATE_STRING`; empty string -> `INVALID_EXPECTED_VALUE`; wrong feature type -> TYPE_MISMATCH | {"A"} vs ["A","B"] true; ["C"] false; complete empty set false; partial collection Unknown | UNKNOWN; partial collection never treated as empty complete | PASS; R-04 applies to unbounded Strings list |
| `CountAtLeast` | `StringSet` feature + `Count(u64)` | Non-StringSet feature -> TYPE_MISMATCH; non-Count operand -> INVALID_EXPECTED_VALUE | count 0/1/2/3 boundaries at thresholds 2: below false, equal true, above true; complete empty set count>=1 false | Partial 3-item observed collection with threshold 1 -> UNKNOWN/INDETERMINATE; unknown/absent -> UNKNOWN | PASS |
| `CountAtMost` | Same | Same | thresholds: count 1/2 <=2 true, 3 false; complete empty <=0 true | Partial collection with threshold 0 -> UNKNOWN (does not assume no more items) | PASS |
| `CountEquals` | Same | Same | count equal threshold true, below/above false; complete empty ==0 true | Partial collection ==3 with 3 observed -> UNKNOWN | PASS |

Additional type-safety evidence:
- Probe `validation_cases`: `empty_all=EMPTY_CONDITION`, `empty_any=EMPTY_CONDITION`, `duplicate_in_set=DUPLICATE_VALUE`, `empty_in_set=EMPTY_VALUE_SET`, `empty_set_contains_any=EMPTY_STRING_LIST`, `duplicate_set_contains_any=DUPLICATE_STRING`, `bool_lt_uint=TYPE_MISMATCH`, `between_min_gt_max=INVALID_RANGE`, `uint_vs_int_expected=TYPE_MISMATCH`.
- Context wrong type for valid `Eq` Bool rule (`FeatureValue::UInt(7)`) -> finding `EVALUATION_FAILED`, evaluation error `FEATURE_VALUE_TYPE_MISMATCH`, outcome `PARTIAL`; not silently `NO_MATCH` (probe `wrong_type_context_value`).
- Probe operator matrix all 14 operators × Present/AbsentConfirmed/Unknown/PartialPresent/Missing had 0 unexpected definitive results; full table in `feature-availability-review.md`.
- Probe partial collection (3 observed descriptors, `ObservationCompleteness::Partial`) under `CountAtLeast 1`, `CountAtMost 0`, `CountEquals 3`, `SetContains`, `SetContainsAny` all produced `INDETERMINATE/UNKNOWN`, availability `Unknown(SilentPartialCap)`, reason `SILENT_PARTIAL_CAP`, actual present false. No incomplete collection produced MATCH or NO_MATCH.
- Complete empty collection behaves separately and deterministically: SetContains/SetContainsAny/CountAtLeast 1 -> NO_MATCH; CountAtMost 0 / CountEquals 0 -> MATCH.

## 3. Integer/signed/unsigned and overflow

- `compare_numeric` (`evaluate.rs:1035-1048`) only compares `(UInt, UInt)` and `(Int, Int)` via `Ord::cmp`; mixed types return `EvaluationErrorInfo FEATURE_VALUE_TYPE_MISMATCH`. No integer coercion or floating conversion exists.
- `BetweenInclusive` compares `actual` to min and max via `cmp` and validates min<=max before comparing; it never computes arithmetic with bounds (no overflow/underflow). Validation checks `min <= max` via `numeric_range_valid` for same UInt or same Int variant.
- Probe tested signed negatives (`Int -6/-5/-4`, range `-5..=5`) and UInt boundaries `9/10/11` and `0..2000` InSet; no boundary mismatch was found. `i64::MIN`/`i64::MAX` and `u64::MAX` are representable and compared by Ord; validation/serialization not tested exhaustively but no arithmetic path can overflow.
- `FeatureValue::StringSet` is a `BTreeSet`; duplicates cannot exist in stored values. Duplicate literal values in `InSet`/`SetContainsAny` are rejected at validation; duplicate strings in a context `BTreeSet` are inherently deduplicated.

## 4. AST structure, traversal, depth/count bounds and paths

- Validation enforces non-empty `All`/`Any` (`validate_condition_structure`, `rule.rs:699-709`), node count <= effective `max_conditions_per_rule` (hard 256), depth <= effective `max_evaluation_depth` (hard 16) (`rule.rs:592-614`). Probe depth boundary: Not depth 6 -> AST depth 7 accepted; depth 7 -> AST depth 8 accepted (default max 8); depth 8 -> AST depth 9 rejected with `EVALUATION_DEPTH_LIMIT_EXCEEDED`; empty All/Any rejected.
- `Condition::stats()` and `Condition::leaf_predicates()` are iterative (`condition.rs`), no recursion in validation stats/path collection. Evaluator recursion depth is bounded by validated depth (<=16 hard) because only validated `RuleRegistry` can be passed to `evaluate`; `RuleRegistry` fields are private and not deserializable. No cyclic representation is possible for the owned `Condition` tree (no `Rc`/references/unsafe), so cycles cannot be constructed.
- Condition paths are deterministic depth-first left-to-right: probe paths `root.0`, `root.1`, `root.2`, `root.3`; `root.not`; nested `root.0.0`, `root.0.1`, `root.1.not`; evaluator and validator/leaf path generation agree (`root.not`, `root.not.not`, child indices). Existing test suite covers nested paths; probe independently confirmed.
- **Validation traversal finding R-12**: `validate_rule_spec` emits count/depth issues but still calls `validate_condition_structure` and `detect_direct_contradictions` (`rule.rs:592-617`), which build path strings at each level (`format!("{path}.not")` / `format!("{path}.{index}")`, lines 708/711/1085 etc). Probe timing for nested `Not` depth 100 / 1000 / 4000: ~196 µs / 2,939 µs / 16,250 µs (all returned `CONDITION_COUNT_LIMIT_EXCEEDED,EVALUATION_DEPTH_LIMIT_EXCEEDED`). This is avoidable quadratic path work after the limit is already exceeded; very large programmatically constructed or deserialized ASTs could consume significant CPU/memory during validation (and Rust’s recursive Drop of deeply nested Box-backed ASTs remains a general stack-risk if such values are created outside registry validation). External rule loading is deferred in MVP, and valid registry ASTs are depth-bounded, so this is not a current evaluation stack overflow path but is a validation boundedness gap.
- `RuleSpec` derives `Clone`, `PartialEq`, `Serialize`, `Deserialize`; recursive trait implementations on arbitrarily deep unvalidated values are a general caller hazard outside the validated-registry boundary; no public evaluation path accepts an unvalidated AST.

## 5. Contradiction validation finding (R-06)

Probe validation results:

- `All(Eq(x,true), Eq(x,false))` -> `CONTRADICTORY_DEFINITION` (correct).
- `All(FeaturePresent(x), FeatureAbsent(x))` -> `CONTRADICTORY_DEFINITION` (correct).
- `All(Eq(x,true), Not(Eq(x,true)))` -> `CONTRADICTORY_DEFINITION` (correct).
- `All(FeaturePresent(x), Not(FeaturePresent(x)))` -> **no issues** (defect; R-06).
- `All(FeatureAbsent(x), Not(FeatureAbsent(x)))` -> **no issues** (defect; R-06).

Root cause is `detect_direct_contradictions` (`rule.rs:1019-1083`): positive-vs-positive detects EQ conflict and PRESENT/ABSENT conflict; positive-vs-negative loop only checks `left.operator() == Eq && right.operator() == Eq && expected equal` (`rule.rs:1067-1075`), so presence predicates are omitted. The implementation document section 7 claims direct negation of `FeaturePresent`/`FeatureAbsent` is checked; that claim is contradicted. These rules are not unsafe (they can only be unsatisfiable/always-false or unknown) but should be rejected as invalid rules per simple contradiction invariant.

## 6. Unbounded literal/value payloads finding (R-04)

- Validation has no maximum for `ExpectedValue::Values` length, `ExpectedValue::Strings` length, individual expected string bytes, `FeatureValue::String` bytes, or `FeatureValue::StringSet` cardinality/element bytes.
- Probe created valid `InSet` with 2,000 distinct UInt values: `validate_rule_spec` returned `[]`, `RuleRegistry::new` succeeded, evaluation returned `MATCH`/`COMPLETED`, and `work_units_used=5` (same as single-literal rule; leaf charge is 1 regardless of list scan). `InSet` evaluator scans `values.iter().any(...)`; `SetContainsAny` scans strings; canonical finding ID encoder and memory estimators iterate StringSet/Values payloads; order/size are unbounded.
- FeatureLiteral value types `String(String)` / `StringSet(BTreeSet<String>)` are unbounded at context insertion; a malicious or accidentally huge `FeatureContext` can cause large estimation/serialization loops with constant work charges. Planned Phase 2 feature extractors are expected to bound descriptors, but the core validator/evaluator currently does not enforce the frozen “bounded values” requirement.
- Evidence: `probe-results.json` `condition_ast.unbounded_literal`; source `rule.rs` `validate_predicate` `InSet`/`SetContainsAny` cases (no length constants), `feature.rs:74-83`, `evaluate.rs` memory estimators/canonical encoder. Implementation docs section 14 acknowledges feature-value bounds are not centrally enforced; this review confirms literal payload bounds are also absent and work units do not scale with payload size.

## 7. Required table summary

All 14 predicate operators plus 3 logical operators are implemented with correct type checks and Strong Kleene/availability semantics on bounded ASTs. No incompatible type coercion, float evaluation, duplicate operator ambiguity, empty collection misclassification, or boundary comparison error was found. The confirmed condition-AST/validation issues are unbounded operand/value payloads (R-04), missing presence-negation contradiction detection and inaccurate doc claim (R-06), feature usage-role enforcement gap (R-07, see rule-validation/feature-catalog reviews), and non-early validation traversal/path cost (R-12).
