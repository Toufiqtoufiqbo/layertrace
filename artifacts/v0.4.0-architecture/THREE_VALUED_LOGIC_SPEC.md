# LayerTrace V0.4.0 — Three-Valued Logic Specification

This document defines how the proposed detection evaluator represents and combines available, absent, and unavailable data. It is a design contract; no evaluator code exists in this phase.

## 1. Why three-valued logic is mandatory

`BinaryAnalysis` fields are `Option`/truncated/limited by parser behavior. Examples from the current source:

- `BinaryAnalysis.pe` is `None` when the PE optional header is invalid or truncated, even though `format=PE` and diagnostics exist.
- `ElfInfo` may lack `needed_libraries` because no dynamic table/string table was found; that is not proof the library list is empty.
- `SectionInfo` lists are capped by parser constants (`PE_SECTION_LIMIT`, `ELF_SECTION_LIMIT`, `MACHO_LOAD_COMMAND_LIMIT`, etc.), and some limits are silent (e.g., ELF dynamic entries, symbol counts, Mach-O dylibs/fat slices).
- Mach-O `analysis.imports`/`exports` are **not implemented**; an empty Vec is not “confirmed no imports”.
- Detection MVP consumes root `BinaryAnalysis` only; derived layers are not parsed (a separate unknown/unsupported condition, never false).

Therefore a missing feature is **UNKNOWN**, never automatically `FALSE`. A rule may not match, and may not produce `NO_MATCH`, based on treating unknown data as false.

## 2. Feature observation model

A feature fetch returns a `FeatureObservation` (Proposed):

```text
FeatureObservation {
  artifact_sha256,
  key: FeatureKey,                // stable namespaced key, e.g. pe.section_alignment
  availability: Availability,
  value: Option<FeatureValue>,    // present only for Present
  completeness: COMPLETE | PARTIAL, // whether the underlying extraction is complete
  provenance: FeatureProvenance
}

Availability =
    Present(value)
  | AbsentConfirmed               // only when extractor proves the feature is genuinely absent under complete parsing
  | Unknown(reason)
```

### 2.1 Unknown reasons (closed enum, Proposed)

| Reason | Meaning |
|---|---|
| `UNSUPPORTED_FORMAT` | artifact is not a recognized PE/ELF/Mach-O or rule feature has no meaning for this format |
| `FORMAT_HEADER_UNPARSED` | magic recognized but parser could not parse the header (e.g., `pe=None`) |
| `FEATURE_NOT_IMPLEMENTED` | format/parser does not produce the feature today (e.g., Mach-O imports/exports; PE resources/TLS; ELF hardening fields) |
| `PARSER_TRUNCATED` | parser diagnostic indicates truncation/bad size preventing complete extraction |
| `PARSER_LIMIT_REACHED` | parser cap reached (`PE_SECTION_LIMIT`, `ELF_PROGRAM_HEADER_LIMIT`, `ELF_SECTION_LIMIT`, Mach-O load-command/fat limits, etc.) |
| `PARSER_CAP_SILENT_PARTIAL` | source inspection shows a silent cap relevant to this derived feature; extractor conservatively marks unknown/partial (e.g., ELF symbol list beyond cap, Mach-O dylibs beyond 64) |
| `ANALYSIS_BUDGET_OR_DEADLINE` | feature extraction/evaluation stopped because work, memory, or deadline budget ended |
| `EVIDENCE_CAPACITY` | required feature evidence could not be recorded due to evidence-ledger capacity |
| `INTERNAL_EXTRACTION_ERROR` | extractor invariant failed; must be reported as evaluation failure/partial, not false |

`Present` requires a typed value and extractor provenance. `AbsentConfirmed` is only legal when the extractor can prove totality for that feature (for example, a format-level fact where the parser completed the relevant structure without truncation/limits). The feature extractor is responsible for setting this; the evaluator never infers absence from a missing `Option`.

### 2.2 Value types (bounded)

- `Bool`
- `Integer(i64 or u64 unsigned range; no floats)`
- `Enum`/`BoundedString` (bounded UTF-8, max length from limits)
- `BoundedSet` of strings/integers (sorted, unique, length cap)
- Entropy and other real-valued measures are exposed as **scaled integers** (e.g., `entropy_scaled = round(entropy * 10_000)`), never raw `f64` predicates, so equality/range/IDs are platform-independent.

## 3. Truth values and operators

Truth domain: `TRUE`, `FALSE`, `UNKNOWN`. Logic is strong Kleene three-valued logic.

### 3.1 NOT

| A | NOT A |
|---|---|
| TRUE | FALSE |
| FALSE | TRUE |
| UNKNOWN | UNKNOWN |

### 3.2 AND (binary; n-ary `All` left/order-independent fold)

| AND | TRUE | FALSE | UNKNOWN |
|---|---|---|---|
| **TRUE** | TRUE | FALSE | UNKNOWN |
| **FALSE** | FALSE | FALSE | FALSE |
| **UNKNOWN** | UNKNOWN | FALSE | UNKNOWN |

`All` is associative/commutative for this table: FALSE dominates; TRUE is neutral; UNKNOWN is returned only when no operand is FALSE and at least one is UNKNOWN.

### 3.3 OR (binary; n-ary `Any` fold)

| OR | TRUE | FALSE | UNKNOWN |
|---|---|---|---|
| **TRUE** | TRUE | TRUE | TRUE |
| **FALSE** | TRUE | FALSE | UNKNOWN |
| **UNKNOWN** | TRUE | UNKNOWN | UNKNOWN |

`Any` is associative/commutative: TRUE dominates; FALSE is neutral; UNKNOWN is returned only when no operand is TRUE and at least one is UNKNOWN.

### 3.4 Derived operator truth rules

| Predicate | Present(value) | AbsentConfirmed | Unknown(reason) |
|---|---|---|---|
| `FeaturePresent` | TRUE | FALSE | UNKNOWN |
| `FeatureAbsent` | FALSE | TRUE | UNKNOWN |
| `Eq(expected)` | TRUE/FALSE by exact comparison | UNKNOWN | UNKNOWN |
| `Ne(expected)` | opposite of Eq | UNKNOWN | UNKNOWN |
| `Lt/Le/Gt/Ge` | TRUE/FALSE if type-compatible numeric value, else UNKNOWN | UNKNOWN | UNKNOWN |
| `BetweenInclusive` | TRUE/FALSE | UNKNOWN | UNKNOWN |
| `InSet` | TRUE/FALSE membership | UNKNOWN | UNKNOWN |
| `SetContains`, `SetContainsAny` | TRUE/FALSE on set | UNKNOWN | UNKNOWN |
| `CountAtLeast/AtMost/Equals` | TRUE/FALSE on bounded set | UNKNOWN | UNKNOWN |

Rules for partial/truncated extraction:

- If the feature observation has `completeness=PARTIAL`, predicates that depend on **totality** (absence, universal “none”, cardinality/max/min over all elements, equality of aggregate counts) return `UNKNOWN` with reason `PARSER_LIMIT_REACHED`/`PARSER_CAP_SILENT_PARTIAL` unless the feature definition explicitly states that the observation is a direct individual-item fact.
- Positive existence of an individual parsed section/indicator may be `TRUE` even if the overall parser was partial, because the observed item is directly present; this must be explicit in the feature definition and evidence.
- The safe default for any aggregate/derived feature is: if parser diagnostics/limits show the underlying collection may be incomplete, return `UNKNOWN` rather than constructing an aggregate that could be wrong. MVP rules rely only on features whose completeness semantics are defined in `FORMAT_FEATURE_COMPATIBILITY_MATRIX.csv`.

## 4. Condition evaluation and rule outcome

### 4.1 Evaluation order and limits

- Conditions are evaluated in deterministic declaration order (depth-first left-to-right); **no short-circuit** in normal evaluation so every condition has a recorded result and evidence (until work/deadline/evidence limits stop evaluation).
- Work units are charged per leaf/evaluation step per `RESOURCE_LIMITS_DESIGN.md`; if budget/deadline stops evaluation mid-rule, the rule is not assigned MATCH/NO_MATCH/INDETERMINATE from incomplete evaluation; it becomes not-evaluated/partial with `analysis_completeness=PARTIAL` and explicit stop reason.
- If a feature observation cannot be recorded as evidence due to ledger capacity, evaluation of that rule becomes `EVALUATION_FAILED`/partial and cannot emit MATCH.

### 4.2 Rule-level mapping

| Root condition value | Evaluation complete? | Rule result |
|---|---|---|
| TRUE | yes | `MATCH` |
| FALSE | yes | `NO_MATCH` |
| UNKNOWN | yes | `INDETERMINATE` |
| any | no — budget/deadline/ledger/limit interruption | not a MATCH/NO_MATCH/INDETERMINATE; report `PARTIAL` and list rule/artifact as not evaluated (or `EVALUATION_FAILED` if an internal error occurred before a logical result) |

Format/scope check happens before condition evaluation:

- artifact lacks a recognized binary format or format not in `supported_formats` → `NOT_APPLICABLE` (with reason), not `NO_MATCH`.
- format header unparsed / required features unknown → conditions evaluate with `UNKNOWN`, likely `INDETERMINATE` (or MATCH if a strong-Kleene TRUE branch exists from verified conditions; the TRUE branch is verifiable and the unknown branch is shown explicitly). Rules that must require all data should use `All(...)` so unknown propagates.

### 4.3 Important semantic distinctions

- `MATCH`: rule condition root evaluated TRUE with all required evidence attached. It means the rule's defined observation holds; it does **not** mean the file is malicious.
- `NO_MATCH`: rule condition root evaluated FALSE with complete evaluation of applicable conditions. It does **not** mean the file is safe or malicious-free.
- `INDETERMINATE`: evaluated with complete logical data flow but at least one relevant condition is UNKNOWN; it does **not** mean the file is malicious; it means this rule could not decide from available data.
- `NOT_APPLICABLE`: rule format/scope does not apply; not a negative or positive finding.
- `EVALUATION_FAILED`: evaluator/extractor/evidence error prevented a valid logical result; separate from missing data (`UNKNOWN`); reported with an error code; never converted to NO_MATCH.
- **Analysis incomplete (`PARTIAL`)**: evaluation stopped globally or for an artifact/rule due to work/memory/deadline/cap; unexecuted rules are listed as not evaluated; no clean/safe conclusion is permitted.

### 4.4 Contradictory or conflicting observations

- If two conditions reference features with contradictory values, the truth table is applied literally (e.g., `All(Eq(x,1), Eq(x,2))` evaluates FALSE on present x; if x is UNKNOWN, UNKNOWN). Evaluator must not panic or silently pick one observation.
- If a rule has duplicate leaf references, each canonical AST node is evaluated and recorded in deterministic path order; identical observations reuse the same feature evidence ID (idempotent), but findings list condition results by AST path.
- Evidence conflicts (same content/feature observed with conflicting values) are an extraction/evaluation error (`EVALUATION_FAILED`), never a MATCH.

## 5. Truth-table conformance tests (required in Phase 1/2)

- Unit tests must enumerate all 9 combinations for binary AND/OR and all 3 for NOT.
- Unit tests must enumerate the operator × availability table for each predicate (`TRUE/FALSE/UNKNOWN` expected), including confirmed absence vs unknown and partial collection behavior.
- Unit tests must verify:
  - `UNKNOWN AND FALSE = FALSE`; `UNKNOWN AND TRUE = UNKNOWN`; `UNKNOWN AND UNKNOWN = UNKNOWN`.
  - `UNKNOWN OR TRUE = TRUE`; `UNKNOWN OR FALSE = UNKNOWN`; `UNKNOWN OR UNKNOWN = UNKNOWN`.
  - `NOT UNKNOWN = UNKNOWN`.
  - root TRUE → MATCH; root FALSE → NO_MATCH; root UNKNOWN → INDETERMINATE.
  - budget/deadline stop mid-rule → no MATCH/NO_MATCH/INDETERMINATE; PARTIAL stop reason and not-evaluated count/list.
  - evidence capacity failure → EVALUATION_FAILED/partial, never MATCH.
- Property tests for determinism/associativity/commutativity (`All`/`Any`) and no unknown-to-false coercion are planned as specified in `V040_IMPLEMENTATION_ROADMAP.md`.
