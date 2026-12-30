# LayerTrace V0.4.0 — Detection Rule Model

Status: design specification (no rules or engine are implemented in this phase).

## 1. Representation options compared

| Option | Advantages | Risks / Costs | Fit for a solo-maintained security tool |
|---|---|---|---|
| Rules defined as executable Rust code (functions/closures) | maximum expressiveness; compile-time checks | arbitrary code in rules; hard to review; easy to create hidden I/O, unbounded loops, or non-deterministic behavior; impossible to validate uniformly | **Rejected** for rule bodies. The detector must evaluate declarative data, not arbitrary functions. |
| Static declarative rule structures in Rust (`const RuleSpec`, bounded condition enum) | compile-time checked types; no runtime parser/loader; no new dependency; deterministic; easy unit tests and review; rule set is part of the binary and versioned with it; bounded AST naturally enforced | changing rules requires rebuild; rule metadata lives in source; not user-editable at runtime | **Selected for V0.4.0 MVP** |
| TOML-based external rule files | readable/editable without rebuild; comments; good for future rule packs | needs TOML dependency/parser; validation/error handling; file identity/hash/versioning; rule parser fuzzing; external mutable rule set; more surface for a solo developer; no current dependency | **Deferred** until external rule authoring is a proven requirement; if adopted, use a strict schema, file SHA-256 provenance, parser/validator fuzzing, and offline-only loading. |
| JSON-based external rule files | `serde_json` already exists in workspace; language-neutral | verbose; no comments; still needs full validator/fuzz/provenance; mutable external rule set; easy to hand-craft malformed rules; not clearly better than Rust for MVP | **Deferred** for the same reasons as TOML. |

**Decision (ADR-002):** V0.4.0 rules are **static declarative Rust data** (`RuleSpec` constants) interpreted by a bounded generic evaluator. No rule DSL, no dynamic loading, no closures, no external scripts, no regex, no shell/network/filesystem APIs.

## 2. Proposed rule structure

The following are **Proposed** names/types in the proposed `layertrace-detection` crate. They are documented here as a specification, not added to source now.

```rust
// Illustrative specification — not executable code in this phase.
pub struct RuleSpec {
    pub id: RuleId,                       // stable immutable ID, e.g. "LT-STRUCT-0001"
    pub version: u32,                     // starts at 1; incremented on any semantic rule change
    pub name: &'static str,               // short human-readable name
    pub description: &'static str,        // bounded explanation of what is observed / not claimed
    pub category: RuleCategory,           // StructuralAnomaly | ImportExport | EntropyContent |
                                          // FormatIntegrity | CrossEvidence | SimilarityContext
    pub supported_formats: &'static [BinaryFormat], // PE | ELF | MACH_O; format scope is explicit
    pub required_features: &'static [FeatureKey],   // all leaf features referenced by condition
    pub condition: Condition,             // bounded three-valued predicate AST (root)
    pub severity: Severity,               // triage priority, not probability
    pub finding_class: FindingClass,      // StructuralObservation | SecurityObservation | SuspiciousIndicator
    pub evidence_requirement: EvidenceRequirement, // AllEvaluatedConditions (MVP) / explicit policy
    pub availability_policy: AvailabilityPolicy,   // ThreeValuedNoUnknownAsFalse (MVP fixed policy)
    pub provenance: RuleProvenance,       // origin/rationale/required review basis
    pub compatibility: RuleCompatibility, // min engine/schema compatibility metadata
    pub status: RuleStatus,               // Active | Experimental | Deprecated | Disabled
}
```

### 2.1 Field rationale

- **Rule ID (`RuleId`)**: stable, unique, uppercase ASCII identifier. Proposed format: `LT-<CATEGORY>-<4 digits>` with category tokens `STRUCT`, `IMPORT`, `CONTENT`, `INTEGRITY`, `CROSS`, `SIM`. An ID never changes meaning; behavioral changes require a new `version` under the same ID (or a new ID with rationale if the observable changes fundamentally). No random/UUID/timestamp IDs.
- **Rule Version (`version: u32`)**: starts at 1. Increment when any predicate, operator, expected value, severity, finding class, supported formats, required features, provenance rationale, or evidence policy changes. Historical versions remain resolvable in code/record for re-evaluation and tests; they are not silently rewritten.
- **Name / Description**: bounded strings; description must state the **observation** and explicitly what is **not** claimed (e.g., “structural observation, not a malware verdict”). Used by CLI and report; no raw input echoed.
- **Category**: one of the six categories requested for study; used for grouping/CLI, not as a probability.
- **Supported Formats**: explicit list of `BinaryFormat` values (`PE`, `ELF`, `MACH_O`). A rule never runs on a format outside its list; that evaluation is `NOT_APPLICABLE` (format-specific), not `NO_MATCH`. Format-specific features are only valid for formats that actually produce them; validation rejects mismatch.
- **Required Features / Data Availability**: every feature referenced anywhere in `condition` must appear in `required_features` (validator-enforced) and be documented with its supported formats and availability mapping. During evaluation, unavailable/unknown features are represented as `UNKNOWN` with a reason; there is no opt-in that turns missing data into `FALSE`. Rules cannot be marked MATCH unless the three-valued root evaluates `TRUE` from verified conditions.
- **Condition**: bounded declarative AST (section 3). No syntax outside the AST; no code execution.
- **Severity**: `INFO`, `LOW`, `MEDIUM`, `HIGH`. This is **investigative priority/impact if true**, not probability of maliciousness and not a statistical confidence. MVP default is conservative (`INFO`/`LOW`); assigning higher severity requires rule-set approval and evaluation evidence.
- **Finding Class**: explicitly distinguishes at least:
  - `STRUCTURAL_OBSERVATION` — exact structural anomaly/observation (out-of-bounds section range, inconsistent alignment relationship, entry point outside parsed sections);
  - `SECURITY_OBSERVATION` — static security-relevant property (writable+executable section, encrypted Mach-O flag);
  - `SUSPICIOUS_INDICATOR` — reserved for future calibrated multi-evidence rules; **none active in MVP**.
- **Evidence Requirements**: MVP policy is `ALL_EVALUATED_CONDITIONS`: every evaluated condition must record a feature-evidence reference when it is based on an observation; a result that asserts MATCH/NO_MATCH/INDETERMINATE without the required feature evidence is downgraded to `EVALUATION_FAILED`/partial, never emitted as MATCH. The evidence record is created in the existing `EvidenceLedger` (section in `EVIDENCE_INTEGRATION_DESIGN.md`).
- **Availability Policy**: fixed safe policy: UNKNOWN is never converted to FALSE; absence is only accepted when the feature extractor proves confirmed absence on complete data. There is no “ignore missing data” option in MVP.
- **Provenance**: `RuleProvenance { origin: &'static str, rationale: &'static str, review_basis: &'static str }` (Proposed). Rationale must explain why the structural condition is meaningful and why it is not a malware verdict. References may name local docs/fixtures/tests; no external/unverifiable claims. No timestamps in rule identity.
- **Compatibility**: `RuleCompatibility { min_engine_version: &'static str, min_feature_model_version: &'static str }` (or equivalent bounded metadata) so a rule cannot be evaluated by an engine/feature model that does not supply its required semantics. If incompatible, rule validation marks it invalid/disabled with a diagnostic rather than guessing.
- **Status**: `ACTIVE` (evaluated in normal runs), `EXPERIMENTAL` (not in default production set; only with explicit opt-in and labeled output), `DEPRECATED` (not used for new scans; retained for historical re-evaluation/version stability), `DISABLED` (explicitly excluded with stated reason). Invalid rules are not “disabled status”; they are rejected by validation and reported in rule diagnostics.

## 3. Condition AST and operators

```text
Condition =
    All([Condition, ...])        // logical AND, non-empty, bounded arity
  | Any([Condition, ...])        // logical OR, non-empty, bounded arity
  | Not(Condition)               // logical NOT, bounded depth
  | Predicate(FeaturePredicate)

FeaturePredicate = {
    feature: FeatureKey,
    operator: PredicateOperator,
    expected: ExpectedValue        // type must match feature's declared value type
}
```

`All([])` and `Any([])` are **invalid rules** (rejected by validation) to avoid accidental tautologies/contradictions.

### 3.1 Supported operators (bounded, deterministic)

| Operator family | Operators | Semantics | MVP need |
|---|---|---|---|
| Presence | `FeaturePresent`, `FeatureAbsent` | TRUE only on observed value / confirmed complete absence; UNKNOWN on unavailable | Required |
| Equality | `Eq`, `Ne` (scalar bool/int/enum/string) | exact typed equality; no coercion | Required (`Eq`; `Ne` validated as `Not(Eq)` equivalence) |
| Numeric comparison | `Lt`, `Le`, `Gt`, `Ge` | on integer/quantized values only; no floating-point predicates | Required (`Gt` for nonzero checks, alignment derived or direct) |
| Range | `BetweenInclusive(min, max)` | `min <= value <= max`; bounds finite integer, `min <= max` | Supported/validated; can be expressed as AND of comparisons |
| Set membership | `InSet([values...])` | scalar value in bounded literal set; deterministic order/dedup | Required (`format` sets) |
| Collection operations | `SetContains`, `SetContainsAny`, `CountAtLeast`, `CountAtMost`, `CountEquals` | on bounded string/int collections; counts bounded; truncated collection rules below | Required (`parser_diagnostic_codes` membership) |
| String equality | `Eq` on bounded strings | exact byte/UTF-8 equality; no regex in MVP | Not needed by first rules except enum-like identifiers |

### 3.2 Explicit exclusions

- No arbitrary code, closures, macros as rule logic, shell, libraries, file/network access, environment reads, clocks, randomness, or global variables.
- No unbounded recursion: AST depth is validated (`max_evaluation_depth` proposed 8); evaluation is depth-bounded or iterative with explicit depth parameter.
- No unbounded regular expressions; **regex is not supported in V0.4.0 MVP**. If considered later, use a bounded, linear-time engine (not user-controlled backtracking), cap input length and pattern length, and add fuzz/malicious-pattern tests; do not add regex by default.
- No unbounded string/set literals: expected values and feature string sets are bounded by validation/limits; no comparison against raw file bytes.
- No feature arithmetic/free-form expression language; derived features are named, versioned `FeatureObservation`s owned by the feature extractor, not arbitrary expressions in rules.

## 4. Rule set, loading, validation, and errors

### 4.1 Rule set

- A static `RuleSet` constant contains active rules and archived rule versions; `DETECTION_RULE_SET_VERSION` identifies the exact active set (e.g., `layertrace.ruleset.v040.1`, Proposed).
- Active conformance: at most one `ACTIVE` version per `RuleId`; duplicate `(id, version)` with different content is invalid; identical duplicate is deduplicated deterministically with a diagnostic (or rejected; recommendation: reject conflicting duplicates, dedup identical duplicates only during migration tests).
- Validation is deterministic and runs at load/build/startup (and in tests) before evaluation. Invalid rules are recorded in `DetectionReport.rule_diagnostics` with stable error codes (`DUPLICATE_RULE`, `UNKNOWN_FEATURE`, `FORMAT_FEATURE_MISMATCH`, `EMPTY_CONDITION`, `MAX_DEPTH_EXCEEDED`, `MAX_CONDITIONS_EXCEEDED`, `UNSUPPORTED_OPERATOR`, `TYPE_MISMATCH`, `INVALID_BOUNDS`, `INCOMPATIBLE_ENGINE`, etc. — Proposed). Invalid rules do not block valid rules; they are not evaluated.
- Unsupported conditions/operators in serialized rule input are only relevant if external rules are later added (Deferred); static Rust rules fail at compile time and runtime validator still re-checks bounds/invariants.

### 4.2 Evaluation behavior

- Rule applicability check: artifact has a recognized binary format and `format ∈ supported_formats`; if not, result is `NOT_APPLICABLE` (or no finding for non-binary artifacts? See schema; `NOT_APPLICABLE` is recorded/countable). If format parser failed (`pe/elf/macho` option absent), features become `UNKNOWN`; rule evaluation yields `INDETERMINATE`, not `NO_MATCH`.
- For applicable rules, evaluate all leaf predicates in canonical declaration order (no short-circuit unless a limit is hit) so condition results are complete and evidence can be collected; combine results with strong Kleene three-valued logic (`THREE_VALUED_LOGIC_SPEC.md`).
- Root TRUE → `MATCH` (with matched/unmatched/unknown condition breakdown); root FALSE → `NO_MATCH`; root UNKNOWN → `INDETERMINATE`. A rule failure (internal/evaluation/evidence error) is `EVALUATION_FAILED` (separate), and budget/deadline/cap interruption is `PARTIAL`/not-evaluated; none of these may be rendered as `NO_MATCH` or “safe”.
- No percentage confidence, probability, malware score, family attribution, or autonomous verdict.

## 5. Proposed minimum operator set for MVP

The evaluator implements the full bounded operator table above because the implementation cost is small and the semantics are testable, but the **initial active rules** only require:

`All`, `Any`, `Not`, `FeaturePresent`, `Eq`, `Gt`, `InSet`, `SetContainsAny`, and derived boolean feature comparisons. `Range`, `Between`, `SetContains`, `CountAtLeast/AtMost/Equals`, and string equality are covered by unit tests and available to rule authors without requiring new engine surface. No regex, arithmetic expressions, or free-form scripting.

## 6. Example rule shape (illustrative only; no production rule is activated here)

```text
Rule LT-EXAMPLE-0001 (illustrative; not part of production rule set)
category: FormatIntegrity
supported_formats: [PE, ELF]
required_features: [artifact.format, binary.parser_diagnostic_codes]
condition: Any(
  All(Eq(artifact.format, PE),  SetContains(binary.parser_diagnostic_codes, "PE_SECTION_OUT_OF_BOUNDS")),
  All(Eq(artifact.format, ELF), SetContains(binary.parser_diagnostic_codes, "ELF_SECTION_OUT_OF_BOUNDS"))
)
severity: INFO, finding_class: STRUCTURAL_OBSERVATION
```

This indicates an observed out-of-bounds section raw range by the existing parser; it explicitly does **not** assert malware, and the finding description must say the file may be malformed/truncated and that the observation is not a maliciousness verdict. Actual production IDs and exact rules are proposed in `INITIAL_MVP_SCOPE.md` and must pass rule tests/evaluation before activation.

## 7. Version and schema constants (Proposed)

| Constant | Value | Owner | Meaning |
|---|---|---|---|
| `DETECTION_ENGINE_VERSION` | `layertrace.detection.engine.v1` | detection crate | behavior/implementation version of rule evaluation/result production |
| `DETECTION_REPORT_SCHEMA_VERSION` | `layertrace.detection.report.v1` | detection crate | serialization/schema version of `DetectionReport` |
| `DETECTION_RULE_SET_VERSION` | e.g. `layertrace.ruleset.v040.1` | detection crate | exact active static rule set identity |
| `DETECTION_FEATURE_MODEL_VERSION` | `layertrace.detection.features.v1` | detection crate | feature keys/availability/provenance mapping version |
| `DETECTION_FINDING_DOMAIN` | `layertrace.detection.finding.v1` | detection crate | canonical hash domain for finding IDs |

Existing `layertrace.report.v1`, `layertrace.graph.v1`, `layertrace.similarity.*`, and `TOOL_VERSION` remain unchanged; `TOOL_VERSION` is currently `0.2.0` from workspace package version and is not a substitute for independent detection rule/engine versions. Per-parser version is a documented gap (see `ADR-009-PARSER-FEATURE-OWNERSHIP.md`).
