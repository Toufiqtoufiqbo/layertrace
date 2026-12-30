# Tests Added and Existing Tests Updated

No existing test was deleted, disabled, ignored, or weakened to make the repair pass. All existing Phase 1 test targets remain present and passing. Tests that relied on removed API escape hatches or on now-invalid metadata/identity predicates were adapted to the intentional Phase 1.2 API while preserving their assertion intent.

## New adversarial regression target

File: `crates/detection/tests/phase1_2_regression.rs` — **13 integration tests** (all pass in `phase1_2-regression-tests.log` / `test-results.log`):

| Test | Findings covered | Key assertions |
|---|---|---|
| `official_registry_is_authoritative_pending_and_fails_no_valid_rules` | R-01, R-02, R-13 | Official constructor only, frozen digest, 5 pending rules / 0 active, no findings, `FAILED`/`NO_VALID_RULES`, exact inactive disclosure, official outcome roundtrip. |
| `custom_registry_cannot_impersonate_official_ruleset_or_activate_official_id` | R-01, R-03, R-09 | Custom official-ID rejection (constructed and deserialized active official rule), standalone validation rejects active official ID, custom provenance/version prefix, custom finding identity, no official version. |
| `empty_inactive_and_all_evaluation_states_obey_invariants` | R-02, R-10 | Empty/inactive-only `FAILED`/`NO_VALID_RULES`; `COMPLETED` for NO_MATCH/NOT_APPLICABLE; `PARTIAL` for `EVALUATION_ERROR`, work budget, max findings and deadline; rule-count/finding invariants. |
| `rule_id_category_tokens_and_mismatches_are_validated` | R-03 | All six typed tokens map to categories; unknown token rejected (`INVALID_CATEGORY`); mismatched token/category rejected (`CATEGORY_MISMATCH`). |
| `operand_literals_and_feature_context_payloads_are_bounded_and_work_scales` | R-04, R-11 | 255/256/257 collection boundary; 4095/4096/4097 string boundary; payload limit; context string/set/total-payload bounds; InSet work scales 100→200; work exhaustion produces `PARTIAL`; long-string work scales; insufficient budget stops without MATCH/NO_MATCH. |
| `artifact_sha_and_feature_model_version_are_strictly_validated` | R-05 | Lowercase 64-hex SHA accepted; empty/short/upper/prefix/garbage rejected; supported model catalog (+v99 rejected); context roundtrip; malformed context deserialization rejected; incompatible rule model rejected. |
| `direct_presence_contradictions_are_rejected_and_scope_is_explicit` | R-06 | Present/Not(Present), Absent/Not(Absent), Eq/Not(Eq), Present+Absent rejected; `Not(Present) AND Not(Absent)` remains valid (limited scope explicit). |
| `feature_roles_reject_identity_and_metadata_only_predicates` | R-07 | Role assignments for all 13 MVP features; identity/metadata-only predicate rejection; metadata-only still allowed as required input; official rules validate under role enforcement. |
| `provenance_invariants_are_enforced_and_parser_version_stays_null` | R-05, R-08, R-09 | Constructor validation of SHA/component/format/parser/version/layer/transformation/reproducible; parser_version serialized `null` and fabricated value rejected on deserialize; context provenance binding; finding condition provenance binding; propagation. |
| `finding_deserialization_rejects_tampered_or_malformed_identity` | R-01, R-09 | Valid roundtrips; tampered/modified/missing/malformed finding IDs, status, content, SHA, model, provenance/version rejected; outcome and result identity/count/state/stop/resource mutations rejected; nested tampering propagates. |
| `work_memory_accounting_and_diagnostic_limits_are_complete_and_bounded` | R-04, R-11, R-12 | Finalization unaccounted-work disclosure; payload-proportional canonical work; payload-proportional memory/cache stop; disclosure record accounting and zero-budget truncation; diagnostic count/byte truncation; deep 2,000-node, wide 1,000-node and very-wide 20,000-node early-stop; rule-count early rejection. |
| `monotonic_deadline_and_strict_registry_semantics_are_explicit` | R-13, R-14 | `MonotonicDeadline::new(0)` expires, future deadline does not; immediate deadline yields `PARTIAL`/`DEADLINE` with disclosure; production-like deadline completes; mixed invalid/valid custom rule set rejects all-or-nothing; valid set registers deterministically. |
| `partial_collections_remain_unknown_across_collection_operators` | regression preservation | Partial `StringSet` remains `UNKNOWN`/`INDETERMINATE` with `SILENT_PARTIAL_CAP` for count/membership operators. |

## Library unit tests added/expanded

- `crates/detection/src/limits.rs`: hard-ceiling clamping of new limits; provisional defaults; checked work/memory accounting; `MonotonicDeadline` zero/future behavior.
- `crates/detection/src/feature.rs`: catalog roles; SHA/duplicate/empty-key validation; bounded values/context; provenance invariants/null parser version; context deserialization rejection cases.
- `crates/detection/src/rule.rs`: frozen official ruleset digest matches `OFFICIAL_RULESET_SHA256`.

## Existing integration tests adapted (intent preserved)

| File | Adaptation |
|---|---|
| `tests/common/mod.rs` | `FeatureContext::new` Result usage; synthetic non-official predicate-eligible `test_catalog()`; rule clone helpers replace removed public mutators; no production backdoor added. |
| `tests/initial_rule_registry.rs` | Official metadata/pending assertions use `RuleRegistry::approved`; condition semantics use non-official custom copies with valid `LT-INTEGRITY-*`/`LT-STRUCT-*` IDs; official evaluation expects `FAILED`/`NO_VALID_RULES`. |
| `tests/determinism_tests.rs` | Custom registry provenance/version assertions; custom non-official test catalog; updated official pending outcome assertions. |
| `tests/resource_limit_tests.rs` | Uses custom test catalog/feature; `FeatureContext::new` Result; expected `memory_budget=0` truncation disclosure; deadline call boundary updated for payload/work accounting. |
| `tests/operator_tests.rs` | Uses synthetic predicate-eligible features (`test.uint`, `test.string`, etc.) because metadata/identity features are no longer valid predicates. |
| `tests/feature_availability_tests.rs` | Context Result constructor; validated provenance constructor; custom registry; bounded feature roles. |
| `tests/rule_model_validation.rs` | Valid category tokens, custom registry, role-correct test features, updated provenance/limits and strict registry expectations. |
| `tests/three_valued_logic.rs` | Context Result constructor and custom test catalog; truth-table assertions unchanged. |

Final detection test total: **102 passed, 0 failed** (10 suites); similarity **82 passed** (11 suites); workspace **525 passed, 0 failed, 3 ignored** (60 suites). Exact output is in `test-results.log`.

## Core test files added/changed

The new test file is alongside the existing `crates/detection/tests/*.rs`; Phase 1.2 adds no test-only production feature, no `cfg(test)` activation hook in the public API, and no new dependency.
