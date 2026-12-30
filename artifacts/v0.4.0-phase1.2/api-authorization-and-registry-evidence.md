# API Authorization, Registry Integrity and Serialization Evidence

Scope: R-01 (HIGH), R-03 (MEDIUM), R-05 identity aspects, R-09 (LOW), R-13 (INFO), plus non-official custom evaluation boundary. Source locations: `crates/detection/src/rule.rs`, `model.rs`, `feature.rs`, `evaluate.rs`, `lib.rs`; tests in `tests/phase1_2_regression.rs` and existing suites.

## 1. Public authorization boundary

| Surface | Guarantee | Enforcement |
|---|---|---|
| Immutable rule definition | `RuleSpec` fields private; public `with_status`/`with_condition`/`with_rule_version` removed; status/condition/version cannot be mutated in place. | Struct getters only; cloning creates a separate value that still must pass registry authorization. |
| Official registry | Only `RuleRegistry::approved(&limits)` produces `RuleSetProvenance::OfficialBuiltIn`. No caller rules or catalog parameter. | Builds internal five-rule catalog + `FeatureCatalog::mvp()`, validates all five, rejects any non-pending/active status, requires exact `APPROVED_RULE_IDS`, verifies SHA-256 digest of canonical ruleset including definitions/metadata/status and provenance. |
| Frozen official digest | `OFFICIAL_RULESET_SHA256 = 26f4d9b12fc1cb0475eafc0988922d932261e1ca4ea87ba8bddf74837ed51973`; `RuleRegistry::official_ruleset_sha256()` returns it. | `RuleRegistry::approved` returns `OfficialRuleSetIntegrity` on mismatch; `rule::tests::official_ruleset_digest_matches_frozen_constant` verifies actual built-in rules match constant. |
| Official active count | Always 0 in Phase 1.2; all five remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW`. | `approved` status check, digest, and tests (`official_registry_is_authoritative_pending_and_fails_no_valid_rules`, `approved_five_rules_are_defined_validated_and_not_active`, `approved_registry_has_zero_active_rules_and_emits_no_findings`). |
| Custom/external registry | `RuleRegistry::custom(rules, catalog, limits)` only produces `RuleSetProvenance::Custom` and content-derived `layertrace.custom.ruleset.<16hex>` version. Cannot claim official version or provenance. | Provenance private; digest over full sorted rules with `Custom`; no API to set provenance/version. Custom ACTIVE rules are explicitly tagged `CUSTOM`, never official/pending activation. |
| Official rule ID reservation | Custom registry rejects any rule using one of the five official IDs (`LT-INTEGRITY-0001/0002`, `LT-STRUCT-0001/0002/0003`), regardless of status/version or deserialization origin. | `OFFICIAL_RULE_ID_RESERVED`; tests constructed active official clone and deserialized modified official JSON both rejected. |
| Standalone validation | `validate_rule_spec` rejects an official ID marked `ACTIVE` in the current pending-only ruleset; official pending rules still validate with zero issues. | `official ID cannot be ACTIVE` diagnostic in `rule.rs`; direct validation assertion in `custom_registry_cannot_impersonate_official_ruleset_or_activate_official_id`. |
| RuleRegistry non-deserializable | `RuleRegistry` does not implement `Deserialize`; it has no public constructor accepting provenance/version/digest and no mutators. | Source inspection + compile-level API design; `#[derive(Debug, Clone, PartialEq, Eq)]` only. |
| Evaluator-only result/finding/outcome construction | `RuleEvaluationResult::new`, `DetectionFinding::from_evaluation`, `EvaluationOutcome::new` are `pub(crate)`. External code obtains findings/outcomes from `evaluate` or verified deserialization. | Removes public forging path for official provenance/version. `evaluate` stamps registry provenance/version, never hardcoded official. |
| No test-only production escape hatch | Existing tests use non-official custom IDs/registries for condition semantics; no `cfg(test)` activation API exported. | Test helper `common::test_catalog`/IDs live only in test code; no production changes for test backdoors. |
| Strict all-or-nothing registry (R-13) | Any invalid member rejects the whole set with bounded deterministic `RuleValidationReport`; no partial registry returned. | `validate_rule_set_internal` returns error before `RuleRegistry` construction; mixed invalid/valid test `monotonic_deadline_and_strict_registry_semantics_are_explicit`. Selective valid-subset partitioning remains deferred report-level feature (documented). |

### Registry behavior tests

- `official_registry_is_authoritative_pending_and_fails_no_valid_rules`: constructor identity/provenance/version/digest/length/active=0, all pending, all-match context yields no findings and `FAILED/NO_VALID_RULES`, official outcome serialization roundtrip.
- `custom_registry_cannot_impersonate_official_ruleset_or_activate_official_id`: official ID active construct rejected; deserialized official JSON with ACTIVE/tampered name rejected; standalone validation rejects official ACTIVE; official constructor unaffected/pending; custom same-condition rule tagged `CUSTOM` with custom version; custom finding serialization contains `CUSTOM`.
- `determinism_tests::registry_sorts_rules_and_outputs_deterministically_regardless_of_input_order`: custom registry sorting/determinism and custom version/provenance.
- `rule_model_validation.rs`: duplicates, multiple active versions, rule count early rejection, official five valid/pending, historical versions.
- Unit `rule::tests::official_ruleset_digest_matches_frozen_constant`.

## 2. Rule ID and category validation (R-03)

- `RuleCategory::token()` / `from_token()` implement exact tokens: `INTEGRITY`→`FORMAT_INTEGRITY`, `STRUCT`→`STRUCTURAL_ANOMALY`, `IMPORT`→`IMPORT_EXPORT`, `CONTENT`→`ENTROPY_CONTENT`, `CROSS`→`CROSS_EVIDENCE`, `SIM`→`SIMILARITY_CONTEXT`.
- `parse_rule_id` requires `LT-<TOKEN>-<4 digits>` with uppercase/digit/underscore token; validator emits `INVALID_RULE_ID` for bad syntax, `INVALID_CATEGORY` for unknown uppercase token, `CATEGORY_MISMATCH` when token and declared category disagree.
- `rule_id_category_tokens_and_mismatches_are_validated` covers all six tokens, `BOGUS` token, and `LT-STRUCT-*` with `FormatIntegrity`.
- Internal deserialization helpers `rule_id_has_valid_syntax`, `rule_id_matches_category`, `is_valid_ruleset_identity` validate finding/result/outcome rule identities and custom version suffix.

## 3. Deserialization integrity (R-01/R-09/R-05/R-08)

| Type | Custom Deserialize validation |
|---|---|
| `RuleSpec` | Derived DTO parsing still possible, but an official ID is rejected by `RuleRegistry::custom` (official IDs reserved) and official ACTIVE is rejected by standalone validation; pending modified rules cannot enter official registry because `RuleRegistry::approved` ignores caller input and verifies digest. |
| `FeatureProvenance` | Non-null `parser_version` rejected; validates canonical SHA, source component, format/parser congruence, supported model version, transformation/parsed-derived consistency, `reproducible=true`, string bounds. |
| `FeatureContext` | Validates artifact SHA, supported model version, map key/observation key consistency, every observation bounds/provenance and total payload bound. |
| `DetectionFinding` | Validates schema/engine versions, artifact SHA, supported feature model, official/custom identity and version format (official requires exact built-in rule metadata; official version = frozen constant; custom prefix + 16 lowercase hex), rule ID/category validity, derived condition counts, availability reasons, evidence strength, condition provenance artifact binding, and recomputed canonical `df-<sha256>` ID. |
| `RuleEvaluationResult` | Validates rule-set identity/version, artifact SHA, rule ID syntax/version, derived condition counts, condition-provenance binding, and status/evaluation-error consistency. |
| `EvaluationOutcome` | Validates schema/engine versions, artifact SHA, supported model, rule-set identity/version, rule-count invariants (`rules_total = rules_evaluated + not_evaluated_total`, `rules_evaluated = results.len = findings.len`, active/evaluated bounds), sample/truncation consistency, resource usage ≤ budgets, not-evaluated identity syntax, status/stop consistency (`COMPLETED` no stop/active complete/no failures; `PARTIAL` explicit stop/nonzero active; `FAILED` `NO_VALID_RULES`/zero active/results), official pending-only invariant (five rules/zero active/`FAILED`), nested result/finding agreement and cross-identity equality. |

### Tamper tests

`finding_deserialization_rejects_tampered_or_malformed_identity` serializes a valid custom finding/outcome and asserts rejection for:

- Finding: tampered ID (`df-000…`), modified status, modified rule name, missing ID, malformed ID, malformed artifact SHA, unsupported feature model, custom finding claiming official provenance, custom finding claiming official version.
- Outcome: all of the above nested finding mutations plus top-level official provenance/version claims, status without stop reason, `rules_evaluated` mismatch, `rules_total` mismatch, work beyond budget, result identity tampering, finding identity mismatch.

`provenance_invariants_are_enforced_and_parser_version_stays_null` additionally asserts rejection when a condition result provenance carries a different valid artifact SHA. `artifact_sha_and_feature_model_version_are_strictly_validated` asserts malformed context/model deserialization fails.

## 4. Evidence references

- Tests: `tests/phase1_2_regression.rs`, `tests/initial_rule_registry.rs`, `tests/determinism_tests.rs`, `tests/rule_model_validation.rs`, `tests/feature_availability_tests.rs`, `src/feature.rs` unit tests, `src/rule.rs` unit test.
- Logs: `detection-full-tests.log` (102 passed), `phase1_2-regression-tests.log` (13 passed), `similarity-tests.log` (82 passed), `workspace-tests.log` (525 passed, 3 ignored), combined `test-results.log`.
- Implementation details: `implementation-change-summary.md`, `finding-to-fix-mapping.csv`.
