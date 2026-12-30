# Deterministic Finding IDs and Serialization Review

Scope: `crates/detection/src/model.rs` (`DetectionFinding`, `computed_id`, `CanonicalEncoder`, serialization derives), `crates/detection/src/feature.rs` provenance/context identity, `crates/detection/src/evaluate.rs` finding construction.
Independent evidence: `probe-results.json` sections `deterministic_identity`, `provenance`, `registry_activation`, `feature_availability`; `probe/src/main.rs`; `test-results.log` exit 0.

## 1. Canonical finding ID procedure

`DetectionFinding::from_evaluation` (`model.rs:430-476`) builds all stable fields from rule + `RuleEvaluationResult`, sorts/dedups `availability_reasons`, computes `evidence_strength`, then calls `finding.computed_id()` and stores it in `finding_id` (`computed_id` body `model.rs:478-522`). The ID is `"df-" + sha256_hex(canonical bytes)` using `layertrace_core::sha256_hex` with domain prefix `"layertrace.detection.finding.v1"` (`DETECTION_FINDING_ID_DOMAIN`).

`CanonicalEncoder` (`model.rs:797-1002`):

- Starts with length-prefixed domain string.
- Uses little-endian u64 length prefixes for strings/bytes; big-endian 4/8-byte integers for u32/u64; single byte for bool/option presence; explicit `SOME`/`NONE` markers for options; explicit variant tags (`BOOL`, `UINT`, `INT`, `ENUM`, `STRING`, `STRING_SET`, `NONE`, `SCALAR`, `RANGE`, `VALUES`, `STRINGS`, `COUNT`, `PRESENT`, `ABSENT_CONFIRMED`, `UNKNOWN`, `CONDITION_RESULT`, etc.).
- `StringSet` is a `BTreeSet` iterated in sorted order; no `HashMap`/`HashSet` in crate.
- Inputs encoded in `computed_id` in fixed order:
  1. `result_schema_version` (`layertrace.detection.report.v1`)
  2. `engine_version` (`layertrace.detection.engine.v1`)
  3. `rule_set_version` (`layertrace.ruleset.v040.1`)
  4. `feature_model_version` (from `FeatureContext`)
  5. `artifact_sha256` (from `FeatureContext`)
  6. `artifact_format`
  7. `rule_id`, `rule_version`, `rule_name`
  8. `category`, `finding_class`, `severity`, `status`, `status_reason`
  9. `evidence_strength`, `analysis_completeness`
  10. condition result count, each condition result: path (`condition_path`), feature, operator, expected operand canonical value, availability optional (value/reason), result, availability_reason, stop_reason, provenance optional (all fields including parser_version option/null marker and reproducible)
  11. matched/unmatched/unknown/not_evaluated condition counts
  12. availability reason count + each sorted reason
  13. stop_reason option
  14. evaluation_error option (`SOME` + code + message, or `NONE`)
- `finding_id` itself is excluded; rule description and provenance rationale/compatibility are not included (schema §7 list likewise excludes description; rule version is included so semantic change requires version bump per ADR-005). `rule_set_version` is a hardcoded constant, not parameterized by registry (see R-01).

No floats, timestamps, elapsed durations, dictionaries/maps, file paths, current working directory, hostname, environment variables, random values, thread scheduling or machine-specific fields are encoded. `model.rs` does not read any of these; `probe` changed working directory and confirmed identical JSON.

## 2. Reproducibility checks (independent probe)

- Same evaluation twice on same registry/context/limits: `repeat_equal=true`, `serialized_bytes_equal=true`; finding ID identical on repeated runs.
- Finding ID shape: `df-38982a35...` length 67 (3 + 64), lowercase hex, prefix `df-`; `finding_id_recomputed_equal=true` (`computed_id()` matches stored ID).
- Reversing context insertion order (same observations, BTreeMap canonical): `reverse_context_insertion_equal=true`.
- Reversing rule registration order: `reverse_rule_registration_equal=true`; registry sorts by `(rule_id, rule_version)` and probe outputs equal findings in sorted order.
- Changing process working directory to temp dir and back: `cwd_change_equal=true`.
- Adding irrelevant extra context feature (not in condition): `extra_context_key_changes_outcome=false`, `extra_context_key_finding_id_same=true`.
- Changing artifact SHA or rule version: `artifact_sha_change_changes_id=true`, `rule_version_change_changes_id=true`.
- Serialization roundtrip: `roundtrip_equal=true` (`EvaluationOutcome` deserialized equals original); finding roundtrip equal.
- Probe scanned serialized outcome recursively for floats and forbidden keys (`timestamp`, `elapsed`, `hostname`, `cwd`, `malware_verdict`, `is_malware`, `safe`): hits `[]`.
- Probe condition result serialized fields: `availability`, `availability_reason`, `condition_path`, `expected`, `feature`, `operator`, `provenance`, `result`, `stop_reason`; actual value embedded in `availability: Present(...)` and accessible via `actual_value()` API; no `evidence_id`/`evidence_references` yet (Phase 1 pre-evidence binding; docs states deferred). No malformed/serialized field with timestamp/path/float.

## 3. Identity integrity findings

### R-01 (HIGH, activation/rule-set identity)
Findings/outcome always carry constant `rule_set_version=layertrace.ruleset.v040.1` regardless of registry contents. Probe registered active `LT-BOGUS-0001` (not in approved rules) and produced a MATCH finding stamped `layertrace.ruleset.v040.1`; active clone of pending `LT-INTEGRITY-0001` also stamped v040.1. Thus `rule_set_version` in deterministic ID does not bind to an approved static set; a custom/arbitrary active rule set can impersonate the frozen rule set identity. Root cause: `model.rs` uses global `DETECTION_RULE_SET_VERSION`; `RuleRegistry` has no rule-set identity/approved-set validation. This is part of R-01.

### R-05 (MEDIUM, feature-model version / artifact identity)
`FeatureContext::with_feature_model_version` (`feature.rs:612-615`) accepts any string and `evaluate` passes it into outcome (`evaluate.rs:146-149`) and finding (`evaluate.rs:562-565`, `model.rs` from_evaluation). Probe evaluated a rule validated for `layertrace.detection.features.v1` with context version `"layertrace.detection.features.v99"` -> outcome/finding `feature_model_version=v99`, finding status MATCH; no compatibility check. `FeatureContext::new("")` accepted empty artifact_sha256; finding had `artifact_sha256=""`, status MATCH. Both values feed the canonical finding ID and version identity with no validation against the frozen 64-hex artifact contract or rule compatibility. This can make findings claim unsupported feature-model versions/invalid artifact identity and breaks reproducibility governance if callers use these public APIs incorrectly. See R-05 in findings.

### R-08 (LOW, provenance identity)
`FeatureProvenance::new` accepts `parser_version=Some("fabricated-parser-9.9")` with `parser_provenance_status=NotIndependentlyVersioned`; probe finding MATCH serialized provenance contains the fabricated parser_version while status remains NOT_INDEPENDENTLY_VERSIONED. `reproducible=false` is accepted and still yields MATCH finding with `evidence_strength=CONFIRMED`; frozen schema says non-reproducible features must not support MATCH. `FeatureProvenance` also lacks `artifact_sha256` field specified by frozen schema §6 (finding carries artifact sha but condition provenance does not). No checks in evaluator/enum enforce consistency. The crate itself does not fabricate parser_version, and valid provenance with `parser_version:null` + `NOT_INDEPENDENTLY_VERSIONED` serializes correctly; issue is missing invariant enforcement/guardrails for callers.

- **R-09 (LOW, deserialization invariant)**: `DetectionFinding` derives `Deserialize` (`model.rs:398-399`) with no `finding_id` consistency validation. Probe serialized a valid finding, replaced JSON `finding_id` with `df-000...0`, deserialized successfully; `finding_id()` returned tampered value while `computed_id()` returned original valid ID (`finding_id_matches_computed=false`). There is no setter and normal evaluation always computes ID, but a consumer deserializing findings from untrusted/partially trusted data can read a forged ID without checking `computed_id()`. Report sealing/signature is future Phase 3; core model invariant could be enforced on deserialize or documented.

### R-10 (LOW, aggregate status identity)
Outcome JSON for EVALUATION_FAILED has status PARTIAL, stop_reason null; outcome JSON for post-finalization deadline edge has PARTIAL/DEADLINE with complete MATCH finding and zero not_evaluated. These do not alter finding IDs but make outcome status/stop identity ambiguous for deterministic report aggregation. See evaluator review.

## 4. Conclusion

For identical valid inputs, finding IDs, ordering, condition results, canonical payload and serialization bytes are deterministic and reproducible across repeated runs, insertion/registration orders and working-directory changes; no floats/paths/timestamps/randomness influence identity. Findings R-01/R-05/R-08/R-09 concern authorization/identity validation gaps rather than nondeterministic encoding: the canonical encoder itself is deterministic and injective on stable fields, but it can certify values (rule set version, feature model version, artifact sha, provenance parser_version) that were never validated against frozen scope. R-01 is blocking for Phase 2 foundation; R-05 should be addressed before feature-extraction integration.
