# Serialization, Provenance, Roles and Contradictions Evidence

Scope: R-03 (category/ID), R-05 (SHA/model identity), R-06 (contradiction scope), R-07 (feature roles), R-08 (provenance invariants), R-09 (finding ID verification), plus R-01 deserialization boundary. Source: `crates/detection/src/{feature,rule,model,evaluate}.rs`; tests: `tests/phase1_2_regression.rs`, `tests/feature_availability_tests.rs`, `tests/determinism_tests.rs`, `tests/rule_model_validation.rs`, library unit tests.

## 1. Artifact SHA and feature-model identity (R-05)

- `is_valid_sha256_hex`: exactly 64 lowercase ASCII hex chars; rejects empty, short, long, uppercase, `0x` prefix, whitespace, non-hex.
- `FeatureContext::new(artifact_sha256) -> Result<Self, DetectionError>` validates SHA (`InvalidArtifactSha256`); public arbitrary `with_feature_model_version` removed; context model version fixed to `DETECTION_FEATURE_MODEL_VERSION`.
- `SUPPORTED_FEATURE_MODEL_VERSIONS = [layertrace.detection.features.v1]`; `is_supported_feature_model_version`; `RuleCompatibility` validation requires supported/current model and current engine; `FeatureProvenance` validates supported model.
- `FeatureContext` custom `Deserialize` validates SHA, supported model, map-key/observation-key equality, observation bounds/provenance and total payload; malformed JSON fails.
- Tests: `artifact_sha_and_feature_model_version_are_strictly_validated`, `context_deserialization_rejects_invalid_sha_version_provenance_and_mismatch`, feature unit tests.

## 2. Feature roles (R-07)

`FeatureRole::{PredicateEligible, IdentityOnly, MetadataOnly}` is part of `FeatureSpec`; only `PredicateEligible` features may appear in condition predicates (`FEATURE_NOT_PREDICATE_ELIGIBLE`). MVP roles:

- `IdentityOnly`: `artifact.sha256`.
- `MetadataOnly` (source-only): `pe.section_alignment`, `pe.file_alignment`, `pe.entry_point_rva`, `pe.sections.parsed_complete`, `binary.sections.parse_complete`, `macho.load_commands_complete`.
- `PredicateEligible`: `artifact.format`, `binary.parser_diagnostic_codes`, `pe.alignment_relation_inconsistent`, `pe.entry_point_in_parsed_sections`, `binary.sections.rwx_descriptors`, `macho.encrypted`.

Metadata/identity features may still be listed as required extraction inputs. Tests `feature_roles_reject_identity_and_metadata_only_predicates` verify disallowed identity and metadata predicates, allowed metadata required-feature declaration, and all five official rules valid under role enforcement. `mvp_catalog_contains_all_frozen_mvp_features_and_roles` verifies all 13 features/roles.

## 3. Direct contradiction scope (R-06)

`detect_direct_contradictions` checks direct children of `All`:

- any direct predicate `P` plus direct `Not(P)` on same feature is rejected (`ContradictoryDefinition`), including `FeaturePresent`/`FeatureAbsent`, `Eq`, numeric, set/count;
- contradictory Eq scalar expected values and direct `FeaturePresent` + `FeatureAbsent` are rejected;
- explicit scope: limited direct syntactic check, not SAT/De Morgan/nested/tautology prover. `Not(FeaturePresent(x)) AND Not(FeatureAbsent(x))` is consistent and accepted.

Docs corrected in `docs/V0.4.0_PHASE1_IMPLEMENTATION.md` §7; tests `direct_presence_contradictions_are_rejected_and_scope_is_explicit` and existing `contradictory_definitions_are_rejected`.

## 4. Feature provenance invariants (R-08)

`FeatureProvenance` fields include `artifact_sha256`, `source_component`, `source_format`, `parser`, `tool_version`, `parser_version`, `parser_provenance_status`, `feature_model_version`, `source_layer`, `raw_or_derived`, `transformation`, `reproducible`.

Validation on constructor, context insertion, and custom Deserialize requires:

- `artifact_sha256` canonical lowercase 64-hex; context insertion requires equal to context SHA (`validate_for_artifact`); condition results in findings are validated against finding artifact SHA.
- `source_component == "layertrace-binary-analysis"`.
- `source_format` is PE/ELF/MACH_O; `parser` exactly matches `pe`/`elf`/`macho`.
- `feature_model_version` in supported catalog.
- `source_layer == ROOT_BINARY_ANALYSIS`.
- `PARSED` has no transformation; `DERIVED` has non-empty transformation.
- `reproducible == true`.
- `parser_version` is always `None` and `parser_provenance_status` is `NOT_INDEPENDENTLY_VERSIONED`; constructor has no parser-version parameter and deserialization rejects non-null `parser_version` (no fabricated parser version).
- bounded strings (`max_string_bytes`).

Non-reproducible/inconsistent/mismatched provenance rejected (`InvalidProvenance`); tests in `provenance_invariants_are_enforced_and_parser_version_stays_null`, `feature_availability_tests::context_rejects_duplicate_observation_and_preserves_provenance`, `determinism_tests` roundtrip, feature unit tests. Provenance remains optional on observations in Phase 1/1.2 caller contexts; Phase 2/3 extraction must populate valid provenance.

## 5. Finding/result/outcome serialization integrity (R-09/R-01)

- `DetectionFinding` serialization deterministic canonical fields; custom `Deserialize` validates schema/engine, SHA, supported feature model, ruleset identity/version (official exact built-in metadata/version; custom prefix+16 lowercase hex suffix), rule ID/category validity, condition counts, availability reasons, evidence strength, condition provenance artifact binding, and recomputed `df-<sha256>` ID.
- `RuleEvaluationResult` and `EvaluationOutcome` custom `Deserialize` enforce identity consistency, counts, budgets, state/stop semantics, result/finding agreement and official pending-only outcome invariant.
- Valid findings/outcomes round-trip deterministically (`determinism_tests`, regression tests); tampered/malformed/missing IDs, modified content, forged provenance/version, top-level outcome tampering and nested mismatch all rejected (`finding_deserialization_rejects_tampered_or_malformed_identity` and provenance test).
- Finding ID includes `rule_set_provenance` and condition provenance `artifact_sha256`; no timestamps/paths/hostnames/randomness/floats.
- Honest limitation: deterministic ID is integrity/self-consistency, not a signature; report sealing/signing is Phase 3 (see `known-limitations.md`).

## 6. Logs and evidence

- Tests: `phase1_2_regression.rs` names in `tests-added-and-updated.md`; `determinism_tests` 8 pass; `feature_availability_tests` 7 pass; `rule_model_validation` 17 pass; library units 16 pass.
- Logs: `detection-full-tests.log` (102/0), `similarity-tests.log` (82/0), `workspace-tests.log` (525/0/3 ignored), combined `test-results.log`.
