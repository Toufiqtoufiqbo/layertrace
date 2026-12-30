# Feature Availability, Format Gate, Collection and Provenance Review

Scope: `crates/detection/src/feature.rs`; availability resolution and format gate/predicate evaluation in `crates/detection/src/evaluate.rs`; finding evidence strength/provenance propagation in `crates/detection/src/model.rs`.
Independent evidence: `probe-results.json` sections `feature_availability`, `provenance`, `approved_and_catalog`; `feature-catalog-review.csv`; probe exit 0; `test-results.log` exit 0.

## 1. Three-state model and reasons

`FeatureAvailability` (`feature.rs:180-184`) has exactly:

- `Present(FeatureValue)`
- `AbsentConfirmed`
- `Unknown(AvailabilityReason)`

The closed nine-reason enum (`feature.rs:147-175`) matches the Phase 1 contract: `UnsupportedFormat`, `HeaderUnparsed`, `FeatureNotImplemented`, `ParserTruncated`, `ParserLimitReached`, `SilentPartialCap`, `BudgetOrDeadline`, `EvidenceCapacity`, `InternalError`.

Resolution logic (`evaluate.rs` `resolve_effective_observation`):

- Missing `FeatureContext` key -> `Unknown(FeatureNotImplemented)`, never `AbsentConfirmed`, never FALSE.
- `ObservationCompleteness::Partial` -> `Unknown(SilentPartialCap)` regardless of stored availability/value.
- `Present(value)` stays Present; `AbsentConfirmed` stays AbsentConfirmed (only explicitly supplied); `Unknown(reason)` stays Unknown with same reason.
- Provenance cloned if attached; absence of provenance yields `None`, not fabricated provenance.

All nine reasons were injected through a `FeaturePresent` rule: probe `availability_reasons_preserved` shows every input reason preserved in the condition result `availability_reason` and in the finding `availability_reasons` deduped list; finding status INDETERMINATE for every unknown state.

## 2. Critical questions answered

1. **Can a missing FeatureContext key become AbsentConfirmed automatically?** No. Missing resolves to `Unknown(FeatureNotImplemented)`; `FeatureAbsent` on missing is UNKNOWN/INDETERMINATE (probe matrix `Missing` column).
2. **Can a default Boolean false become a false assertion of absence?** No default is inserted. A missing Bool feature does not satisfy `FeatureAbsent`; only explicit `AbsentConfirmed` yields TRUE for `FeatureAbsent`; explicit `Present(false)` yields FALSE for `FeatureAbsent` and TRUE for `Eq(false)`/etc. No implicit default exists.
3. **Can numeric zero be mistaken for missing data?** No. `Present(UInt(0))` is a present value and comparisons use it; `Unknown`/missing/Partial are distinct. (Phase 2 extractor must not map parser `unwrap_or(0)` to Present, but Phase 1 evaluator does not invent defaults.)
4. **Can an incomplete collection be treated as a complete empty collection?** No. A collection with 3 observed descriptors marked `ObservationCompleteness::Partial` resolves to `Unknown(SilentPartialCap)` and all tested operations (`CountAtLeast 1`, `CountAtMost 0`, `CountEquals 3`, `SetContains`, `SetContainsAny`) return UNKNOWN/INDETERMINATE with `actual_value=None`. A complete empty set is `Present(StringSet({}))` and separately yields membership/CountAtLeast1 NO_MATCH, CountAtMost0/CountEquals0 MATCH.
5. **Can parser truncation result in a false NO_MATCH?** No. `ParserTruncated` on a feature yields UNKNOWN for all presence/value operations and INDETERMINATE; if `ObservationCompleteness::Partial`, conservative Unknown(SilentPartialCap). FeaturePresent/Absent on Unknown also UNKNOWN. Format-gate unknown reasons produce INDETERMINATE with `FORMAT_UNAVAILABLE:<reason>`.
6. **Can unsupported formats result in a false NO_MATCH?** No. Present recognized format outside rule supported list, `AbsentConfirmed` artifact.format, or `Unknown(UnsupportedFormat)` -> NOT_APPLICABLE (`FORMAT_NOT_SUPPORTED`) with zero condition results, never NO_MATCH. Unknown format with other reasons (`HeaderUnparsed`, `EvidenceCapacity`, missing) -> INDETERMINATE with format unavailable reason, even if the rule's only condition feature is Present(TRUE) (probe `unknown_header_unparsed`/`unknown_other_reason` completed condition result but finding status INDETERMINATE).
7. **Does FeatureNotImplemented become UNKNOWN?** Yes, missing context key resolves `Unknown(FeatureNotImplemented)` and finding INDETERMINATE; missing format yields status_reason `FORMAT_UNAVAILABLE:FEATURE_NOT_IMPLEMENTED`.
8. **Are availability reasons preserved in evaluation results?** Yes for condition features and format unavailable status_reason. All nine tested; condition result has availability/reason, finding availability_reasons sorted/deduped. Scope caveat: at the format gate for NOT_APPLICABLE, `Unknown(UnsupportedFormat)` is represented as generic `FORMAT_NOT_SUPPORTED` with no condition results (no observation/evidence fabricated), not as an availability_reasons entry; this is deliberate scope gating.
9. **Can malformed values bypass type checks?** Context accepts a value of the wrong type for a known key (`FeatureContext::insert_present` has no catalog/type parameter), but evaluator predicate evaluation detects `FEATURE_VALUE_TYPE_MISMATCH` -> finding EVALUATION_FAILED, outcome PARTIAL (probe wrong-type bool feature with UInt(7)); format gate detects wrong artifact.format type/enum -> INVALID_ARTIFACT_FORMAT EVALUATION_FAILED. It does not silently compare across types. However context identity/provenance fields lack validation -> R-05/R-08.
10. **Can an Unknown feature accidentally satisfy FeatureAbsent?** No. Probe FeatureAbsent: Present -> NO_MATCH, AbsentConfirmed -> MATCH, Unknown/Partial/Missing -> INDETERMINATE/UNKNOWN; 0 unexpected definitive results in 14×5 matrix.

## 3. Operator × Availability matrix (independent probe)

All 14 predicate operators were evaluated in a real `RuleRegistry` with `Present` valid value, `AbsentConfirmed`, `Unknown(ParserTruncated)`, `PartialPresent` (Present value + Partial completeness), and `Missing` (no observation). Result shows finding status / condition result; `unexpected_definitive=0`.

| Operator | Present | AbsentConfirmed | Unknown | PartialPresent | Missing |
|---|---|---|---|---|---|
| FEATURE_PRESENT | MATCH / TRUE | NO_MATCH / FALSE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| FEATURE_ABSENT | NO_MATCH / FALSE | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| EQ | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| LT | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| LE | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| GT | NO_MATCH / FALSE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| GE | NO_MATCH / FALSE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| BETWEEN_INCLUSIVE | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| IN_SET | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| SET_CONTAINS | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| SET_CONTAINS_ANY | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| COUNT_AT_LEAST | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| COUNT_AT_MOST | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |
| COUNT_EQUALS | MATCH / TRUE | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN | INDETERMINATE / UNKNOWN |

Probe present values: Bool true for presence/Eq/InSet; UInt 5 vs 10 for comparisons/range; string set {"a"} for set/count operators. For all non-Present/Partial/Unknown/Missing rows, `actual_value_present=False` (checked for partial collection); no `conditional result TRUE/FALSE` appeared on unknown/absent/partial value comparisons (only FeaturePresent Present and FeatureAbsent AbsentConfirmed legitimately produce TRUE; FeaturePresent AbsentConfirmed and FeatureAbsent Present legitimately produce FALSE because availability is confirmed, not UNKNOWN).

## 4. Format gate matrix (probe)

| Context `artifact.format` | Finding status | status_reason | condition_results_len | Notes |
|---|---|---|---:|---|
| Present PE / ELF / MACH_O supported | normal condition evaluation | none / format unavailable reason if unavailable | 1+ | PE rule on ELF/MACH_O outside list below |
| Present ELF for PE-only rule | NOT_APPLICABLE | FORMAT_NOT_SUPPORTED | 0 | scope incompatible, no conditions |
| Present MACH_O for PE-only rule | NOT_APPLICABLE | FORMAT_NOT_SUPPORTED | 0 | scope incompatible, no conditions |
| Missing | INDETERMINATE | FORMAT_UNAVAILABLE:FEATURE_NOT_IMPLEMENTED | 1 | condition leaf evaluated Unknown, finding forced INDETERMINATE |
| AbsentConfirmed | NOT_APPLICABLE | FORMAT_NOT_SUPPORTED | 0 | non-binary/unsupported scope |
| Unknown(UnsupportedFormat) | NOT_APPLICABLE | FORMAT_NOT_SUPPORTED | 0 | scope; reason collapsed to generic status reason |
| Unknown(HeaderUnparsed) | INDETERMINATE | FORMAT_UNAVAILABLE:HEADER_UNPARSED | 1 | condition TRUE did not turn finding into MATCH |
| Unknown(EvidenceCapacity) | INDETERMINATE | FORMAT_UNAVAILABLE:EVIDENCE_CAPACITY | 1 | condition TRUE, finding still INDETERMINATE |
| Present Enum("NOT_A_FORMAT") | EVALUATION_FAILED | EVALUATION_FAILED / INVALID_ARTIFACT_FORMAT | 0 | malformed context value |
| Present UInt(1) | EVALUATION_FAILED | EVALUATION_FAILED / INVALID_ARTIFACT_FORMAT | 0 | wrong context value type |

## 5. Partial collections, empty collections, context keys and types

- Probe `partial_collection` for 3-item Partial set: all five operations returned `INDETERMINATE`, condition result `UNKNOWN`, availability `Some(Unknown(SilentPartialCap))`, reason `SILENT_PARTIAL_CAP`, actual_value None. Correct conservative behavior; no false empty/no-match.
- Complete empty set: SetContains -> NO_MATCH; SetContainsAny -> NO_MATCH; CountAtLeast 1 -> NO_MATCH; CountAtMost 0 -> MATCH; CountEquals 0 -> MATCH. Correct.
- `FeatureContext` rejects duplicate observation keys and empty keys (probe `duplicate_context_observation_rejected=true`, `empty_context_key_rejected=true`); stores ordered `BTreeMap`.
- `FeatureContext` accepts arbitrary unregistered keys (probe `context_accepts_unregistered_key=true`). Rule validation against `FeatureCatalog::mvp()` rejects condition using unregistered key (`UNKNOWN_FEATURE` twice: required feature unknown + condition feature unknown), so arbitrary keys are ignored unless a caller supplies a custom catalog; extra unregistered context key did not change outcome/finding ID (`extra_context_key_changes_outcome=false`, `extra_context_key_finding_id_same=true`). This is safe-by-default for production `mvp()` catalog; custom catalog capability is intentional test/extensibility surface, though custom catalogs are unvalidated (see dependency/API review observations).
- `FeatureContext` accepts a wrong value type for a known key (e.g., UInt for Bool feature); evaluator does not silently compare; yields EVALUATION_FAILED as above. It also accepts arbitrary unregistered keys/sets/strings (R-04).

## 6. Provenance and identity validation findings

Valid provenance roundtrip verified: parser label `pe`, `tool_version=0.2.0`, `parser_version=null`, `parser_provenance_status=NOT_INDEPENDENTLY_VERSIONED`, `feature_model_version=layertrace.detection.features.v1`, `source_layer=ROOT_BINARY_ANALYSIS`, `raw_or_derived=DERIVED`, transformation label, reproducible true. The crate does not fabricate a parser version by itself and docs state `parser_version=null` is the Phase 1 policy.

However, public context/provenance construction does not enforce frozen invariants:

- **R-05 (MEDIUM)**: `FeatureContext::new(artifact_sha256)` accepts empty/non-hex/arbitrary artifact identity (`probe invalid_artifact_sha` context/finding sha `""`; finding status MATCH). `FeatureContext::with_feature_model_version` (`feature.rs:612-615`) accepts any string; evaluator passes it directly into outcome/finding (`evaluate.rs:146-149`, `562-565`), so rule validated against `layertrace.detection.features.v1` can produce `MATCH` finding/outcome claiming `layertrace.detection.features.v99`. No compatibility check between rule compatibility, context feature model version, or current constant. This breaks provenance/version identity guarantees and deterministic historical meaning.
- **R-08 (LOW)**: `FeatureProvenance::new` (`feature.rs:257-283`) accepts `parser_version=Some("fabricated-parser-9.9")` while `parser_provenance_status=NOT_INDEPENDENTLY_VERSIONED`; evaluator accepts it into a MATCH finding (probe). It also accepts `reproducible=false` and still yields finding status MATCH and `evidence_strength=CONFIRMED` (probe), whereas frozen schema says non-reproducible features must not support MATCH. `FeatureProvenance` also lacks the frozen schema's `artifact_sha256` field (finding carries artifact sha separately). This is caller-supplied metadata rather than fabrication by crate, but no invariant check prevents internally inconsistent provenance from reaching findings.
- **R-07 (LOW)**: Feature production scope roles are not represented: `artifact.sha256` is contract context-only but rule validator accepts it as a predicate (`Eq(artifact.sha256, ...)` validation issues `[]`, finding MATCH in probe); source-only features can similarly be direct condition leaves. FeatureSpec contains only key/type/formats/allowed enum values (`feature.rs:410-415`), no predicate-eligibility/role metadata.

## 7. Conclusion

Feature availability behavior is conservative and correct: missing/incomplete/partial/incomplete-collection/unknown features never become FALSE or NO_MATCH; unsupported formats are NOT_APPLICABLE; partial collections and unknown reasons are preserved; no operator produced unexpected definitive results. The gaps are context identity/provenance validation (R-05/R-08) and feature-contract usage-role enforcement (R-07), plus unbounded values (R-04) and inherited status/activation findings.
