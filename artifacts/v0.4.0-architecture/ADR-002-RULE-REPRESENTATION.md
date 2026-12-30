# ADR-002 — Rule Representation

**Status:** Proposed
**Decision area:** how detection rules are represented/loaded/evaluated.

## Context

LayerTrace is maintained by a single developer and must remain deterministic, bounded, inspectable, and dependency-light. Detection rules must not execute arbitrary code or add a large rule DSL/plugin framework. The MVP needs ~5 small exact structural/security rules; future rule authoring may grow slowly. Existing workspace already has `serde`/`serde_json` but no TOML dependency.

## Options considered

1. **Rust executable rule functions/closures** — expressive but arbitrary code inside rules, hard to validate/review, easy to add I/O/nondeterminism/unbounded work; rejected.
2. **Static declarative Rust `RuleSpec` constants + bounded condition AST** evaluated by generic interpreter — compile-time typing, no runtime parser/dependency, deterministic, testable, reviewable; rules change via rebuild/versioned rule set. **Selected for V0.4.0 MVP.**
3. **TOML-based external rules** — editable without rebuild/comments, but requires parser/dependency, schema validation, file provenance/hash/versioning, parser fuzzing, mutable rule packs, and more maintenance surface; deferred.
4. **JSON-based external rules** — uses existing serde_json, but verbose/no comments, still needs full schema validation/provenance/fuzz, and mutable external files; deferred (not clearly better than static Rust for MVP).
5. **Large generic rule DSL** — rejected as unnecessary abstraction and excess expressiveness/attack surface.

## Selected option

**Static declarative data in Rust** (`const RuleSpec` / static `RuleSet`) with the bounded condition AST and operator set defined in `DETECTION_RULE_MODEL.md`:

- rule bodies are data only (`RuleSpec`, `Condition`, `FeaturePredicate`), never closures/functions/macros-as-logic;
- no runtime rule parser, no dynamic loading, no shell/network/filesystem/regex;
- validator runs on the static rule set and rejects invalid rules with deterministic diagnostics;
- rule IDs/versions rule-set version are constants; historical rule versions remain in source/registry for compatibility/re-evaluation;
- active vs experimental/deprecated/disabled status is explicit.

## Rejected alternatives and reasoning

- Executable Rust functions: unacceptable arbitrary-code surface and weak uniform validation.
- TOML/JSON external files: valuable if non-developer rule authoring/updates are required, but that requirement is not established for V0.4.0; adding parser/provenance/fuzz now would expand scope beyond a maintainable solo MVP.
- Plugin framework/DSL: violates maintainability/non-expansion constraints.

## Consequences

- Changing rule predicate/severity/metadata requires code change + rebuild + version bump/review; acceptable for structured engine MVP.
- Rules are automatically covered by compiler/test suite and cannot perform I/O/network/arbitrary calls.
- Rule set identity is deterministic (`DETECTION_RULE_SET_VERSION`); no external mutable files to trust at runtime.
- Future external rule files (if ever approved) must add: strict schema/validator, file SHA-256 + rule-set version provenance, offline-only loading, parser/validator fuzzing, and compatibility rules; they must not silently alter existing rule IDs/versions.

## Risks

- Rule set changes are less agile without external files; mitigate by keeping rule definitions in clean static modules and tests.
- Bounded operator set may be insufficient for future rules; extend only with proven need + validation + tests, never via regex/free-form expressions by default.
- Rule provenance/review must be enforced by process/tests because Rust static data can still be inconsistently documented.

## Revisit conditions

- If externalized rule packs or user-authored rules become a real requirement, revisit with a separate ADR; do not add a plugin framework preemptively.
- If rule count/condition complexity grows beyond bounded static tables or needs non-developer editing, evaluate a minimal validated JSON/TOML schema with fuzzing/provenance.
