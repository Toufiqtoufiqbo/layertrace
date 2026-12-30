# ADR-003 — Three-Valued Logic and Missing Data

**Status:** Proposed
**Decision area:** semantics for missing/partial parser data, rule matching, and unknown handling.

## Context

Existing parsers often cannot prove absence: `pe/elf/macho` may be `None` after malformed headers; parser caps (some silent) truncate sections/symbols/dylibs; Mach-O imports/exports are not implemented; derived archive layers are not binary-analyzed. Treating missing features as `FALSE` would create false `NO_MATCH` (and potential unsafe conclusions) or false MATCH depending on operator. Rules must never claim a match when essential conditions cannot be verified, and `NO_MATCH` must never imply file safety.

## Options considered

1. **Two-valued logic with defaults (missing=false)** — simple but unsound; cannot distinguish “parser doesn't support” from “property absent”; rejected.
2. **Four/five-valued ad-hoc statuses** — richer but more complex than needed for bounded static conditions; three-valued with explicit availability reasons suffices; rejected.
3. **Strong Kleene three-valued logic `TRUE/FALSE/UNKNOWN` with feature availability (`Present`, `AbsentConfirmed`, `Unknown(reason)`) + separate analysis completeness/error statuses** — selected; standard associative/commutative AND/OR, NOT UNKNOWN=UNKNOWN; UNKNOWN never coerced to FALSE; root decision MATCH/NO_MATCH/INDETERMINATE; `NOT_APPLICABLE`, `EVALUATION_FAILED`, and `PARTIAL` are separate. (Recommendation.)
4. **Rule-level “unknown => NO_MATCH” or “unknown => MATCH”** — rejected on safety and interpretability grounds.
5. **Probability/confidence scoring of unknown** — rejected (no AI/ML/probabilistic confidence; no meaningful calibrated probabilities).

## Selected option

**Strong Kleene three-valued logic** as specified in `THREE_VALUED_LOGIC_SPEC.md`:

- `NOT`: T↔F, U→U.
- `AND`: FALSE dominates; TRUE neutral; U otherwise (except no FALSE). `OR`: TRUE dominates; FALSE neutral; U otherwise (except no TRUE).
- Feature observation availability: `Present(value)`, `AbsentConfirmed` (only under provable complete extraction), `Unknown(reason)` (closed enum: unsupported format, unparsed header, feature not implemented, parser truncated/limit/silent cap, budget/deadline, evidence capacity, internal error).
- Predicates: presence/absence/equality/comparison/range/set/count return values per table; comparisons on absent/unknown return UNKNOWN; partial collection aggregates return UNKNOWN unless the feature definition explicitly certifies an individual-item direct fact.
- Rule root TRUE → MATCH; FALSE → NO_MATCH; UNKNOWN → INDETERMINATE; format/scope outside supported formats → NOT_APPLICABLE; internal/extractor/evidence error → EVALUATION_FAILED; budget/deadline/cap stop → PARTIAL/not-evaluated, never MATCH/NO_MATCH/INDETERMINATE.
- Conditions evaluated deterministically without short-circuit until a limit; all results/evidence recorded; unknown never hidden.

## Rejected alternatives and reasoning

- Missing=false is unsafe and obscures parser limitations.
- Treating all unknown as INDETERMINATE in a binary way loses operator composition; strong Kleene lets a verified TRUE branch in OR remain TRUE while exposing unknown branch.
- Adding probability/confidence weights contradicts no-AI/ML/no-arbitrary-confidence constraints.
- Short-circuit evaluation could omit evidence for unknown/matched branches; rejected in favor of bounded full evaluation (with budgets).

## Consequences

- Rule authors must use `All(...)` when all conditions are required; `Any(...)` with TRUE branch can match even if unrelated branch unknown under standard logic and reports that unknown condition explicitly.
- Reports always show matched/unmatched/unknown counts/conditions and evidence; NO_MATCH explicitly not safe; INDETERMINATE explicitly not malicious.
- More condition records in findings than short-circuit; bounded by `max_conditions_per_rule`, `max_findings`, evidence limits.
- Tests must exhaustively cover truth tables, availability types, partial features, and outcomes.

## Risks

- Subtle misuse of `Any` with unknown branches could match with less data than rule author expects; mitigate with rule tests (unknown-data test), clear docs/description, `required_features` inventory, and rule review.
- Feature extractor could incorrectly mark absent/complete; mitigate with compatibility matrix and parser diagnostic-derived completeness; default UNKNOWN when uncertain.
- Reporting volume grows with condition results; bound and deduplicate feature evidence.

## Revisit conditions

- Revisit if rule logic needs temporal/aggregate collection semantics not representable in Kleene logic (prefer explicit derived features with documented complete/unknown semantics rather than expanding truth domain).
- Revisit only with evidence that three-valued reporting is insufficient; do not introduce fuzzy/probabilistic values.
