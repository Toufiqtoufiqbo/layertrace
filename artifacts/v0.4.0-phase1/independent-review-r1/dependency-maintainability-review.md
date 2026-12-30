# Dependencies and Maintainability Review

Scope: `crates/detection/Cargo.toml`, root `Cargo.toml`, `Cargo.lock`, imports/API in `crates/detection/src`, test layout/size, static analysis (`cargo tree`, `cargo clippy`, grep).
Evidence: read-only commands run offline with `CARGO_NET_OFFLINE=true`; `cargo tree` output; clippy output (exit 0, warnings listed below); `test-results.log`; baseline/final source hashes.

## 1. Dependency audit

`crates/detection/Cargo.toml`:

```toml
[dependencies]
layertrace-core = { workspace = true }
layertrace-binary-analysis = { workspace = true }
serde = { workspace = true }
thiserror = { workspace = true }

[dev-dependencies]
serde_json = { workspace = true }
```

- Matches frozen allowed dependency set: `layertrace-core`, `layertrace-binary-analysis`, `serde`, `thiserror`; `serde_json` is dev/test only (used for deterministic serialization/round-trip/no-float checks in tests; not linked into library public deps). No analyzer, CLI, evidence, investigation-graph, reporting, similarity, regex, external rule parser, async/runtime, network, filesystem, or random dependencies.
- `cargo tree -p layertrace-detection --edges normal` resolved only existing workspace packages and existing transitive crates (`serde`/`serde_core`/`serde_derive`, `sha2` + digest stack via `layertrace-core`, `thiserror` + proc macro stack via error derive, `layertrace-binary-analysis`/`layertrace-core`). No circular dependency: detection depends on core/binary-analysis; neither depends on detection; existing crates do not depend on detection.
- `cargo tree --edges dev` shows only `serde_json` additional for detection tests. `Cargo.lock` contains `layertrace-detection v0.2.0` with dependencies `layertrace-binary-analysis`, `layertrace-core`, `serde`, `serde_json`, `thiserror`; no new resolved third-party package/version was added relative to baseline. Baseline lock hash reconstruction: removing the `[[package]] name = "layertrace-detection"` block reproduces baseline `Cargo.lock` SHA-256 `4ae122a557cf491383d52f35084ec880fc3cb8c737aab2c12070f3daa5477763` (verified read-only), matching Phase 1 manifest claim.
- Root `Cargo.toml` adds `"crates/detection"` workspace member (`Cargo.toml:12`) and preserves prior similarity/reporting members; reconstruction removing only the detection line reproduces baseline SHA-256 `78af8c6988683c698802f12761168aa8aaa87948aa43af6ccb0efd76628fa7d7` (verified read-only). No `layertrace-detection` workspace dependency entry exists yet; no crate consumes it in Phase 1 (avoids unused workspace dependency warning). Phase 2/3 analyzer wiring will need the workspace dependency entry when consumed; not a Phase 1 defect.
- Existing `AnalysisLimits`/similarity/fingerprint/scoring/evidence/graph/report files were not modified by Phase 1 implementation (baseline/final source hashes unchanged; git tracked modified count stays 17). No source or test file changed in this review; only new review evidence/probe under `artifacts/v0.4.0-phase1/independent-review-r1/`.

## 2. Static safety / accidental functionality

- Grep `unsafe|std::fs|std::net|std::time|std::env|SystemTime|Instant|HashMap|HashSet|f32|f64|std::thread|std::process|TcpStream|rand::|serde_json` over `crates/detection/src` and crate Cargo.toml: only `serde_json` in dev-dependencies; **no forbidden/IO/time/network/thread/float/unsafe hits**. `cargo tree` confirms no dependency introducing those capabilities in library path.
- No build scripts (`build.rs`), no proc-macro, no FFI/unsafe; deterministic single-threaded library; no external rule loading/dynamic linking; serde_json only dev/test.
- `cargo clippy -p layertrace-detection --all-targets` exit 0 with minor warnings: `clippy::should_implement_trait` on `Condition::not` and `TruthValue::not` (naming convenience, not defect), `clippy::manual_contains` at `rule.rs:715` (`required.iter().any` vs contains, no correctness effect), and `too_many_arguments` on test helper `rule_model_validation.rs:21` (test-only). No dead-code/unused-dependency warnings from detection library/tests; no unsafe warnings. Static warnings are maintainability polish, not findings.

## 3. Maintainability assessment

- Code organization is clear and cohesive for one maintainer: 9 small modules (~1.9k total source lines excluding tests, plus ~1.2k test lines); pure data model separated from evaluator; limit/account helpers isolated; error codes centralized; comments explain determinism and limitations.
- Implementation is intentionally simple (no plugin framework, macro DSL, external rule parser, async/concurrency, or unnecessary abstraction). `RuleSpec` static declarative data plus bounded AST is appropriate for MVP; no closures/arbitrary execution.
- Some validation duplication/complexity is justified by safety: predicate type matrix in `rule.rs` is explicit; `validate_condition_structure`/`detect_direct_contradictions` traverse AST iteratively; canonical encoder explicit field list. Duplicated path-building logic between validation and evaluator is simple but static review shows paths agree (probe/test).
- Areas of complexity/risk to address (findings, not style): public mutable status builder/activation authorization missing (R-01), identity/provenance invariants missing (R-05/R-08), unbounded payloads (R-04), validation over-limit traversal (R-12), strict registry all-or-nothing (R-13). These are behavioral gaps, not framework over-engineering.
- Test layout is maintainable: unit tests in modules (`limits`, `logic`, `feature`) plus 7 integration targets by concern (`rule_model_validation`, `three_valued_logic`, `operator_tests`, `feature_availability_tests`, `determinism_tests`, `resource_limit_tests`, `initial_rule_registry`) and shared fixtures; 84 tests pass independently. Missing tests for the uncovered gaps (activation denial, empty registry, invalid category tokens, presence negation contradiction, unbounded payload, feature-model override/provenance invariants, multiple deadline edges) correspond directly to findings; adding them in fix phase is straightforward.
- Docs (`docs/V0.4.0_PHASE1_IMPLEMENTATION.md`) are mostly accurate and disclose many limitations, but one claim in section 7 (“direct negation” for FeaturePresent/FeatureAbsent) is not implemented (R-06), and docs overall present Phase 1 as passed; review findings should update docs after fixes. No doc changes made by review (frozen historical docs untouched; Phase 1 doc baseline hash preserved).

## 4. Conclusion

Dependencies match architecture, are minimal/unused-free, offline, no circular dependency; no unsafe/I/O/network/thread/float library code; maintainability is good for one developer. The only doc/maintainability issue is the R-06 overclaim and future test additions needed for the findings. Dependency scope is **acceptable**.

## 5. Future hardening / fuzz & benchmark plan summary

Detailed in `resource-controls-review.md` section 7: add bounded fuzz targets for validator/evaluator/finding serialization, benchmark matrix 1..2048 artifacts × 5..64 rules × conditions/depth/findings/evidence refs with work/memory/time/fake-clock gap/serialization, record execution counts/SHA/crashes/timeouts/OOM/platform, and freeze/revise provisional limits via dated ADR before release. No fuzz targets/benchmarks were created or run in this review.
