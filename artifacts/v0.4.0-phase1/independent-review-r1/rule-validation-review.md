# Rule Validation Correctness Review

Scope: `crates/detection/src/rule.rs` (`RuleSpec`, `validate_rule_spec`, `RuleRegistry::new`), `crates/detection/src/error.rs`.
Independent evidence: `probe-results.json` sections `registry_activation`, `condition_ast`, `approved_and_catalog`; `probe/src/main.rs`; `test-results.log` exit 0.
Result summary: **structural validation is deterministic and catches most malformed rules, but accepts invalid rule-ID category tokens/mismatched category (R-03), misses presence-negation contradictions (R-06), accepts context-only feature predicates (R-07), lacks payload bounds (R-04), does not early-bound over-limit validation traversal (R-12), and strict set construction rejects the whole set instead of excluding invalid rules (R-13).**

## 1. Fields and invariants validated

`RuleSpec::new` (`rule.rs:254-286`) stores:
`rule_id: RuleId`, `rule_version: u32`, `name`, `description`, `category: RuleCategory`, `supported_formats: Vec<BinaryFormat>`, `required_features: Vec<FeatureKey>`, `condition: Condition`, `severity: Severity`, `finding_class: FindingClass`, `evidence_requirements` fixed `AllEvaluatedConditions`, `availability_policy` fixed `ThreeValuedNoUnknownAsFalse`, `provenance: RuleProvenance`, `compatibility: RuleCompatibility`, `status: RuleStatus`.

`validate_rule_spec` returns sorted/deduped `RuleValidationIssue` values with stable codes. Confirmed checks (code + probe/static verification):

| Field / invariant | Implementation check | Probe/static result |
|---|---|---|
| Rule ID prefix/format | `is_valid_rule_id`: `LT-` + uppercase token + `-4 digits`, exactly 3 `-` parts (`rule.rs:668-689`) | `""`, `"LT-TEST-1"`, `"LT-TEST-00001"`, `"BAD-TEST-0001"`, `"lt-TEST-0001"`, `"LT-123-0001"` rejected as `INVALID_RULE_ID` in Phase 1 tests; **but `"LT-BOGUS-0001"` accepted** (R-03) |
| Rule ID category token matches allowed categories/category field | Not checked; token may be any `[A-Z][A-Z0-9_]*`; no link to `RuleCategory` | `LT-BOGUS-0001` validation issues `[]`; `LT-STRUCT-0002` with `RuleCategory::FormatIntegrity` issues `[]` (R-03) |
| Rule version > 0 | `rule_version == 0` -> `INVALID_RULE_VERSION` | Existing test passes; probe bad rule gives `INVALID_RULE_VERSION` |
| Name/description non-empty | `.trim().is_empty()` -> `EMPTY_NAME` / `EMPTY_DESCRIPTION` | Existing tests; probe bad rule gives both; 200 blank-name rules each yield `EMPTY_NAME` |
| Supported formats | Empty -> `EMPTY_SUPPORTED_FORMATS`; `BinaryFormat::None` -> `UNSUPPORTED_FORMAT`; duplicate -> `DUPLICATE_SUPPORTED_FORMAT` | Existing tests pass; unsupported format/format mismatch tested; feature-support check against spec formats |
| Required features | Empty -> `EMPTY_REQUIRED_FEATURES`; duplicate -> `DUPLICATE_REQUIRED_FEATURE`; unknown catalog key -> `UNKNOWN_FEATURE`; format unsupported by feature -> `FORMAT_FEATURE_MISMATCH`; condition leaf feature must appear in `required_features` and catalog | Existing tests pass; probe unregistered key in condition yields `UNKNOWN_FEATURE` twice; format-feature mismatch tested in test suite |
| Condition All/Any non-empty | Empty children -> `EMPTY_CONDITION` | Probe empty All/Any -> `EMPTY_CONDITION`; existing test |
| Condition count/depth | `stats()` node count > max -> `CONDITION_COUNT_LIMIT_EXCEEDED`; depth > max -> `EVALUATION_DEPTH_LIMIT_EXCEEDED` | Probe depth boundary 8 accepted / 9 rejected; deep 100/1000/4000 issue both codes; existing limits tests |
| Operator/operand typing | `validate_predicate` checks presence operand None, Eq scalar feature type/enum allowed, numeric comparisons numeric same type, BetweenInclusive numeric range min<=max, InSet nonempty scalar correct type/no dup/enum allowed, SetContains string on StringSet/nonempty, SetContainsAny nonempty unique strings on StringSet, Count* Count operand on StringSet | Probe validation cases all expected codes (see section 2); existing tests cover `Ne` absent by enum design |
| No floats | No floating-point variant exists in `FeatureValue`/`ExpectedValue`; no float operator | Static inspection; probe JSON no floats |
| Direct contradiction detection | `detect_direct_contradictions` checks positive vs positive Eq unequal / Present-vs-Absent in same All, and positive vs negative Eq with equal expected | Probe catches Eq true/false, Present/Absent, Eq/Not(Eq); **misses Present/Not(Present) and Absent/Not(Absent)** (R-06) |
| Provenance fields | origin/rationale/review_basis trim nonempty -> `EMPTY_PROVENANCE` | Existing test; probe bad rule has `EMPTY_PROVENANCE` |
| Compatibility engine/feature model | Must equal current `DETECTION_ENGINE_VERSION` and `DETECTION_FEATURE_MODEL_VERSION`; otherwise `INVALID_COMPATIBILITY` | Existing test; probe bad rule with wrong values yields `INVALID_COMPATIBILITY` |
| Rule count | `rules.len() > effective.max_rules()` -> `RULE_COUNT_LIMIT_EXCEEDED` | Existing limit test; probe with 200 rules and max_rules=1 reports rule-count issue **and still validates all 200 rules** (R-12) |
| Duplicate rule identity | Same `(rule_id, rule_version)` -> `DUPLICATE_RULE_ID`; multiple Active versions same ID -> `MULTIPLE_ACTIVE_RULE_VERSIONS`; historical distinct versions allowed | Probe verified; see registry review |
| Status/approval | Only checks enum membership (compile-time); does not validate transition/approval authorization | R-01 in registry/API review |

## 2. Adversarial validation probe results

Probe validation (independent rule constructions, `probe-results.json`):

| Case | Expected | Actual issue codes |
|---|---|---|
| Empty rule ID | reject | `INVALID_RULE_ID` (existing test; probe bad rule) |
| Invalid prefix / lowercase / wrong digits | reject | `INVALID_RULE_ID` |
| `LT-BOGUS-0001` category token | reject per frozen token list | **`[]` accepted** (R-03) |
| `LT-STRUCT-0002` with category `FormatIntegrity` | reject/mismatch | **`[]` accepted** (R-03) |
| Version 0 | reject | `INVALID_RULE_VERSION` |
| Empty name/description | reject | `EMPTY_NAME`, `EMPTY_DESCRIPTION` |
| Empty supported formats | reject | `EMPTY_SUPPORTED_FORMATS` (existing tests) |
| `BinaryFormat::None` | reject | `UNSUPPORTED_FORMAT` |
| Format not supported by feature (`PE` rule using `pe.*` under `ELF`) | reject | `FORMAT_FEATURE_MISMATCH` (existing tests; validation code static) |
| Unknown feature key in condition | reject | `UNKNOWN_FEATURE` (twice: not in required, not in catalog) |
| Wrong feature value type (`Bool` with `Lt`/`UInt` expected) | reject | `TYPE_MISMATCH` |
| Mixed UInt actual feature vs Int expected | reject | `TYPE_MISMATCH` |
| `BetweenInclusive` min > max | reject | `INVALID_RANGE` |
| Duplicate InSet values | reject | `DUPLICATE_VALUE` |
| Empty InSet | reject | `EMPTY_VALUE_SET` |
| Empty SetContainsAny | reject | `EMPTY_STRING_LIST` |
| Duplicate SetContainsAny strings | reject | `DUPLICATE_STRING` |
| Empty All / empty Any | reject | `EMPTY_CONDITION` |
| Excessive depth / node count | reject | `CONDITION_COUNT_LIMIT_EXCEEDED`, `EVALUATION_DEPTH_LIMIT_EXCEEDED` |
| All(Eq true, Eq false) | reject | `CONTRADICTORY_DEFINITION` |
| All(Present, Absent) | reject | `CONTRADICTORY_DEFINITION` |
| All(Eq true, Not(Eq true)) | reject | `CONTRADICTORY_DEFINITION` |
| All(Present, Not(Present)) | reject | **`[]` accepted** (R-06) |
| All(Absent, Not(Absent)) | reject | **`[]` accepted** (R-06) |
| InSet with 2000 values | bounded/reject or documented limit | **`[]` accepted, registry accepted** (R-04) |
| Context-only feature `artifact.sha256` in condition | reject per feature contract | **`[]` accepted, evaluates MATCH** (R-07) |
| Pending rule passed without status flip | not active | accepted as pending, evaluator skips; status mutation via `with_status` yields Active (R-01) |
| Empty/strict mixed registry | valid rules unaffected or explicit no-rules | empty Ok/Completed (R-02); mixed invalid+valid returns Err (R-13) |

## 3. Diagnostic determinism

Probe `diagnostic_determinism` repeated validation of a deliberately multi-invalid rule: `repeat_equal=true`, `serialized_equal=true`, `sorted=true`; serialized JSON included structured issue list. `RuleValidationReport::new` sorts and dedups; `validate_rule_spec` sorts/dedups. All issue codes stable strings from `RuleValidationCode::as_str`; no timestamps/paths/randomness/float. Deterministic diagnostics requirement is satisfied.

## 4. Validation boundedness / early-rejection evidence (R-12)

- `RuleRegistry::new` (`rule.rs:378-435`): when `rules.len() > max_rules`, it pushes `RuleCountLimitExceeded` but continues the O(n²) duplicate/active scan and calls `validate_rule_spec` for every rule. Probe with 200 rules each with empty name and max_rules=1 returned 201 issues: `RULE_COUNT_LIMIT_EXCEEDED` plus 200 `EMPTY_NAME`; time/proportional validation of all over-limit rules.
- `validate_rule_spec` (`rule.rs:592-617`): after detecting node count/depth limits, it still calls `validate_condition_structure` and `detect_direct_contradictions`, both of which traverse the entire AST and construct path strings recursively per node (`format!("{path}.not")`/`format!("{path}.{index}")`). Probe nested `Not` depths 100/1000/4000: all returned both limit issues; measured ~196 µs / 2,939 µs / 16,250 µs respectively, showing superlinear path work after rejection. For programmatically constructed or deserialized huge ASTs, this can consume significant CPU/memory; external rule loading is deferred, and Rust `Drop` for deeply nested `Box` ASTs is recursive general risk. No evaluation stack overflow through validated registry because depth hard cap 16.

## 5. Validation gaps and conclusions

- R-03 (MEDIUM): Rule ID validation does not enforce frozen category token set or category consistency. IDs are immutable identities and finding ID components; accepting invalid/ambiguous IDs undermines rule identity governance. Approved rules themselves use valid tokens, so no impact to the five approved definitions.
- R-04 (MEDIUM): operand/literal payloads have no size bounds; 2000-value `InSet` passes validation and work units stay constant while evaluation scans list; see condition/type review.
- R-06 (LOW): presence/negation contradictions not detected; implementation doc section 7 overstates coverage.
- R-07 (LOW): feature usage roles not enforced; `artifact.sha256` context-only feature accepted as predicate.
- R-12 (LOW): validation does not short-circuit on over-limit rule count/depth.
- R-13 (INFO): strict whole-set rejection `rule.rs:437-440` with no valid-subset partition API, despite frozen spec preference that invalid rules be excluded without blocking valid rules. Static Phase 1 approved set validates fully, so no current approved rule is blocked; report-level `rule_diagnostics` is deferred.

All five approved rules independently validate with zero issues under default provisional limits and their exact metadata/conditions match frozen CSV (see `approved-rules-review.csv`). Diagnostic determinism and the majority of structural/type checks are correct.
