# V0.4.0 Phase 1.1 — Independent Adversarial Review of Detection Rule Model & Validation Core

## Final verdict

**`REVIEW BLOCKED`**

Two HIGH confirmed defects block Phase 2 progression under the review acceptance rule:

1. **R-01 HIGH — Activation authorization is not enforced at the public API boundary.** A pending approved rule can be cloned, changed to `ACTIVE` with public `RuleSpec::with_status`, registered via public `RuleRegistry::new`, and evaluated to a `MATCH` finding stamped `layertrace.ruleset.v040.1`. Arbitrary active rules (e.g., `LT-BOGUS-0001`) are also accepted and stamped with the frozen rule-set version. All 25 status transitions are unguarded; approval/activation separation and rule-set binding are missing.
2. **R-02 HIGH — Empty/zero-active registry returns `EvaluationStatus::Completed` with zero findings and no not-evaluated disclosure.** An empty registry yields `COMPLETED`, stop_reason null, zero results/findings/not_evaluated/work with no rule counts — indistinguishable from a successful clean detection run. The five-rule pending approved registry also yields `COMPLETED` with zero findings (not_evaluated 5 disclosed). This contradicts frozen no-valid-rules `FAILED` / `NO_VALID_RULES` semantics and creates a false-clean risk.

Three MEDIUM confirmed gaps should also be addressed before Phase 2 integration/hardening (non-exhaustive; see `findings.json`):

- **R-03 MEDIUM:** Rule ID validation accepts arbitrary category tokens (`LT-BOGUS-0001`) and category/ID mismatches.
- **R-04 MEDIUM:** Operand/literal and `FeatureValue` string/set payloads are unbounded; a 2,000-value `InSet` validates and evaluates for 5 work units while scanning the list; work/memory do not scale with payload size.
- **R-05 MEDIUM:** `FeatureContext` artifact SHA is unvalidated and public `with_feature_model_version` can stamp arbitrary feature-model versions into outcome/finding IDs without compatibility checks.

What **is** verified correct: Strong Kleene truth tables (9 AND, 9 OR, 3 NOT + nested), declaration-order no-short-circuit evaluation, all 14 predicate operator types/boundaries, UNKNOWN never becomes FALSE, partial collections conservative, unknown reasons preserved, all five approved rule definitions match frozen CSV/ADR-012 and remain pending in the approved registry, deterministic canonical finding encoding (stable across repeated runs/context-rule order/CWD, no floats/paths/timestamps), max-findings/not-evaluated transparency, work budget checked arithmetic/no overrun, dependency/minimality/static no-I/O constraints, frozen/historical manifests intact, all existing tests green.

The implementation is **not yet sufficiently activation-safe or result-status-safe to serve as the foundation for Phase 2**. Do not begin Phase 2 until R-01 and R-02 are fixed and re-reviewed; R-03/R-04/R-05 should be resolved before Phase 2 rule authoring/feature extraction integration. No source, test, Cargo, rule, fuzz, or historical evidence files were modified by this review; no Phase 2/integration work was started.

## Review environment / baseline

- Repository root: `D:\layertrace`
- Branch: `feature/v0.2-evidence-graph` (unchanged)
- HEAD: `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`
- Main: `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`
- Baseline status entries: 55 (17 tracked modified, 0 staged); same known baseline as Phase 1 final state.
- Toolchain: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`; Windows x86-64 GNU, offline (`CARGO_NET_OFFLINE=true`), existing target cache `D:\layertrace-residual-cargo-target` (not cleaned/deleted).
- Review dir created only after confirming absence: `artifacts/v0.4.0-phase1/independent-review-r1/`.
- Baseline hashes captured before review writes: `baseline-source-hashes.txt` (48 files: all `crates/detection/**`, Phase 1 implementation doc, architecture doc, all 19 existing `artifacts/v0.4.0-phase1/*` files, frozen/architecture/decision manifests and historical manifests). `baseline-git-state.txt` captured.
- Review-only probe crate created inside review dir (`probe/`, independent `[workspace]`, path deps to existing crates, serde_json dev-use for probe JSON); build target external under temp opencode path (not in repo). No production/test backdoor was added; probe uses only public APIs. Probe output: `probe-results.json`; source `probe/src/main.rs`; probe Cargo.lock inside review dir.

## Evidence deliverables index

| Deliverable | File |
|---|---|
| Review report | `V040_PHASE1_INDEPENDENT_REVIEW.md` |
| Baseline/final Git state | `baseline-git-state.txt`, `final-git-state.txt` |
| Baseline/final source hashes | `baseline-source-hashes.txt`, `final-source-hashes.txt` |
| Registry/activation review | `rule-registry-activation-review.md` |
| Condition AST/type safety review | `condition-ast-type-safety-review.md` |
| Three-valued logic review | `three-valued-logic-review.md` |
| Feature availability/provenance review | `feature-availability-review.md` |
| Rule validation review | `rule-validation-review.md` |
| Evaluator semantics review | `evaluator-semantics-review.md` |
| Deterministic identity review | `deterministic-identity-review.md` |
| Resource controls review | `resource-controls-review.md` |
| Approved rules comparison CSV | `approved-rules-review.csv` |
| Feature catalog comparison CSV | `feature-catalog-review.csv` |
| API boundary review | `api-boundary-review.md` |
| Dependency/maintainability review | `dependency-maintainability-review.md` |
| Independent test log | `test-results.log` |
| Claims audit CSV | `claims-audit.csv` |
| Findings JSON | `findings.json` |
| Integrity report | `integrity-report.json` |
| Evidence manifest | `manifest.sha256` |
| Extra probe evidence | `probe-results.json`, `probe/` source+Cargo manifests/lock, `probe-run.log` |

## Test reproducibility results

All tests independently rerun offline, no source/test edits, existing cache; full verbatim output in `test-results.log` with command/exit/duration headers:

| Command | Exit | Duration | Result |
|---|---:|---:|---|
| `cargo test -p layertrace-detection` | 0 | 12.361s | 84 passed, 0 failed, 0 ignored across 9 result suites (unit lib 11 + 7 integration targets + doc 0) |
| `cargo test -p layertrace-detection --test rule_model_validation` | 0 | 0.290s | 17 passed |
| `cargo test -p layertrace-detection --test three_valued_logic` | 0 | 0.280s | 8 passed |
| `cargo test -p layertrace-detection --test operator_tests` | 0 | 0.292s | 9 passed |
| `cargo test -p layertrace-detection --test feature_availability_tests` | 0 | 0.282s | 7 passed |
| `cargo test -p layertrace-detection --test determinism_tests` | 0 | 0.282s | 8 passed |
| `cargo test -p layertrace-detection --test resource_limit_tests` | 0 | 0.305s | 17 passed |
| `cargo test -p layertrace-detection --test initial_rule_registry` | 0 | 0.300s | 7 passed |
| `cargo test -p layertrace-similarity` | 0 | 36.706s | 82 passed, 0 failed, 0 ignored across 11 suites |
| `cargo test --workspace` | 0 | 117.407s | 507 passed, 0 failed, 3 ignored across 59 suites |

`cargo clippy -p layertrace-detection --all-targets` exit 0 with only minor style warnings (3 lib warnings: `not` trait-confusion on `Condition::not`/`TruthValue::not`, `manual_contains`; 1 test `too_many_arguments`). No detection compile warnings in test output; workspace warnings pre-existing in unrelated CLI/similarity tests/examples. Probe itself is not a fuzz/benchmark campaign; no fuzzing/benchmark claim.

## Claims audit summary

`claims-audit.csv` has 28 claims: 15 VERIFIED, 8 VERIFIED_WITH_LIMITATION, 4 CONTRADICTED (C-13 direct contradiction presence negation doc claim; C-14 bounded values; C-18 pending activation safety; C-19 empty registry no-valid-rules status), 1 NOT_TESTED_DEFERRED. Major contradictions are R-06 (doc claim), R-04 (bounded values), R-01 (activation safety), R-02 (no-valid-rules status). Previous Phase 1 report's numeric test/manifest claims are independently confirmed.

## Findings summary

Full structured details (location/root cause/expected/actual/reproduction/evidence/impact/blocking/action) in `findings.json`.

| ID | Severity | Type | Summary | Blocks Phase 2? |
|---|---|---|---|---|
| R-01 | HIGH | Confirmed defect | Public status mutation/registry accepts pending/arbitrary ACTIVE rules; findings stamped frozen v040.1 ruleset | **Yes** |
| R-02 | HIGH | Confirmed defect | Empty/zero-active registry returns COMPLETED with no findings/no disclosure (false clean) | **Yes** |
| R-03 | MEDIUM | Confirmed defect | Rule ID accepts arbitrary category tokens and category/ID mismatch | Before Phase 2 rule authoring |
| R-04 | MEDIUM | Confirmed defect | Operand/literal/FeatureValue payloads unbounded; work/memory constant per leaf | Before Phase 2 feature/rule hardening |
| R-05 | MEDIUM | Confirmed defect | Context artifact SHA/feature-model version unvalidated/overridable into finding identity | Before Phase 2 feature integration |
| R-06 | LOW | Confirmed defect | Contradiction validator misses Present/Not(Present), Absent/Not(Absent); docs overclaim | No |
| R-07 | LOW | Confirmed defect | Feature usage roles not enforced (`artifact.sha256` context-only accepted predicate) | No |
| R-08 | LOW | Confirmed defect | Provenance invariants unenforced (fake parser_version accepted with fixed status; reproducible=false MATCH/CONFIRMED; missing artifact_sha in provenance) | No |
| R-09 | LOW | Confirmed defect | Deserializing DetectionFinding accepts tampered `finding_id` inconsistent with computed ID | No |
| R-10 | LOW | Confirmed defect | Outcome PARTIAL/stop inconsistencies (EvaluationFailed stop null; post-final deadline PARTIAL with zero unfinished) | No |
| R-11 | LOW | Confirmed defect | Work finalization unit uncharged for constructed partial finding; memory omits not_evaluated/cache/scratch; memory stop drops started result to not_evaluated | No |
| R-12 | LOW | Confirmed defect | Validation continues O(n²)/full path traversal after rule-count/depth limit errors | No |
| R-13 | INFO | Design limitation | Strict RuleRegistry rejects whole mixed set; no valid-subset partition API | No |
| R-14 | INFO | Design limitation | deadline_ms config-only; caller must supply DeadlineCheck; NeverDeadline ignores timeout | No |
| R-15 | INFO | Deferred capability | No fuzzing/benchmarks yet; acceptable Phase 1 deferral with plan before production/external rules | No |

## Final report — answers to required questions

1. **Is the Rule Registry activation-safe?** **No.** The shipped `RuleRegistry::approved` has zero active rules and skips pending rules, but activation is not enforced at the public API: `with_status`/`RuleSpec::new`/`RuleRegistry::new` allow pending or arbitrary rules to be active (R-01). Registry structural validation, duplicate checks, ordering and no-partial-entry property are sound, but approval/activation/rule-set authorization boundary is missing.
2. **Can pending rules be evaluated through any public path?** **Yes.** Probe: clone pending `LT-INTEGRITY-0001`, `.with_status(RuleStatus::Active)`, construct `RuleRegistry::new`, evaluate with PE diagnostic context -> `COMPLETED` finding `MATCH` stamped `layertrace.ruleset.v040.1`. The pending-only convenience registry itself does not evaluate them.
3. **Are all AST operators type-safe?** **Yes for bounded valid operands/ASTs.** All 17 logical/predicate operators have correct typed validation/evaluation, no floats/coercion, signed/unsigned separation, inclusive bounds, empty/duplicate handling; validator rejects most type/operand mismatches and context type mismatches produce EVALUATION_FAILED. Gaps: operand/literal/context payload lengths unbounded (R-04), missing presence-negation contradiction detection (R-06), context-only feature predicate accepted (R-07).
4. **Are all Strong Kleene truth tables correct?** **Yes.** Independent evaluator probe matched all 9 AND, 9 OR, 3 NOT rows and nested UNKNOWN combinations; `FALSE AND UNKNOWN = FALSE`, `TRUE OR UNKNOWN = TRUE`, UNKNOWN∧/∨UNKNOWN = UNKNOWN; no truth short-circuit; declaration order/paths preserved.
5. **Can UNKNOWN ever become a false NO_MATCH?** **No in evaluated paths.** 14 operators × 5 availability states (Present/Absent/Unknown/Partial/Missing) had zero unexpected definitive results; missing->FeatureNotImplemented, partial->SilentPartialCap, Unknown reasons all preserved; unsupported/absent format -> NOT_APPLICABLE not NO_MATCH; other format unavailability forces INDETERMINATE even when condition is TRUE. Partial collections remain INDETERMINATE for all tested count/membership operations. Empty complete collections give legitimate FALSE/TRUE according to predicates, which is correct distinct behavior.
6. **Are partial collections handled conservatively?** **Yes.** 3 observed items + Partial completeness resolved to Unknown(SilentPartialCap), actual None; CountAtLeast1/CountAtMost0/CountEquals3/SetContains/SetContainsAny all UNKNOWN/INDETERMINATE; incomplete never mistaken for empty or complete.
7. **Can malformed rules bypass validation?** **Not into a RuleRegistry** — `RuleRegistry::new` validates all rules and returns Err on issues; invalid rules cannot partially enter; probe mixed invalid+valid returned Err; valid alone accepted. However validation itself misses some malformed/contract-violating rules: invalid category token/mismatch (R-03), presence negation contradiction (R-06), context-only/source-only role misuse (R-07), unbounded payloads (R-04). Also public status activation bypass is separate.
8. **Does PARTIAL accurately disclose incomplete evaluation?** **Mostly yes at finding level, with outcome-level gaps.** Work/memory/deadline/max-findings stops yield finding PARTIAL when started, preserve evaluated conditions, mark unreached NOT_EVALUATED with stop reason, never MATCH/NO_MATCH; unstarted rules listed in bounded not_evaluated with exact total/truncation. Gaps: empty registry COMPLETED false clean (R-02 HIGH); EVALUATION_FAILED outcome PARTIAL with null stop reason; post-finalization deadline single-rule outcome PARTIAL/DEADLINE with complete MATCH and zero unfinished (R-10 LOW); memory rejection drops started rule's conditions into not_evaluated (R-11).
9. **Are Finding IDs reproducible?** **Yes for stable fields.** `df-`+64 lowercase hex canonical length-prefixed SHA-256; recomputed matches; repeat runs byte-identical; context insertion order/reverse rule order/CWD changes no effect; extra context key no effect; artifact SHA/rule version changes ID; roundtrip equal; no floats/paths/timestamps forbidden keys. But rule-set version is hardcoded/not bound to registry (R-01), feature-model version/artifact SHA not validated (R-05), tampered finding_id accepted on deserialize (R-09).
10. **Are Work, Memory, and Deadline limits correctly enforced?** **Work and max-findings/sample controls enforced; memory/deadline partial with findings.** Work checked_add never > budget across sweep 0..20 and probe 0..5, exact charges verified, stops yield PARTIAL/not_evaluated; max_findings 0/1 stops Partial/MAX_FINDINGS, retains prefix, lists rest, no false clean; not-evaluated sample exact total+truncation verified. Memory rejection unchanged/release verified and no silent omission, but omits not_evaluated/cache/scratch and drops started rule conditions (R-11); deadline hook boundaries verified with fake clock, but deadline_ms not connected (R-14) and post-final edge R-10; finalization work unit uncharged for partial finding (R-11).
11. **Can Max Findings create a false clean result?** **No in tested active-rule paths.** max_findings=0 -> PARTIAL/MAX_FINDINGS with not_evaluated_total 2; max_findings=1 -> first finding retained, second not_evaluated MAX_FINDINGS, PARTIAL. Ordering stable. (Separate empty/inactive-only registry Completed zero findings issue R-02 is not caused by max findings.)
12. **Are all five rules consistent with the frozen specification?** **Yes for static definitions.** `approved-rules-review.csv` 5/5 MATCH on IDs, versions, rule-set constant, names, categories, finding classes, severities, supported formats, all direct+parenthetical source-only feature keys, required status, validation issues []; condition operator/feature/expected structures match CSV/ADR-012. Registered approved registry active count 0; findings 0, five RULE_NOT_ACTIVE on all-match context. They remain inactive in shipped data. Availability semantics/evaluator tested via test-only active clones (conditions behave per spec for MATCH/NO_MATCH/INDETERMINATE/NOT_APPLICABLE); real binary extraction/Phase 2 tests intentionally not done. No SUSPICIOUS_INDICATOR active; no malware/safe claims.
13. **Are public APIs appropriately restricted?** **Partially.** Private registry/finding fields, immutable slices/getters, no mutation API, no `RuleRegistry` Deserialize, no unsafe/I/O/network/time, unvalidated AST cannot be evaluated directly, no finding ID setter. **But** public status mutation/generic registry breaks activation authorization (R-01), context identity/version override (R-05), provenance constructor invariants (R-08), finding ID deserialization invariant (R-09). API boundary not sufficient for Phase 2 as-is.
14. **Are dependencies appropriate?** **Yes.** Only workspace `layertrace-core`, `layertrace-binary-analysis`, `serde`, `thiserror`; `serde_json` dev-only; no analyzer/CLI/evidence/graph/report/similarity/regex dependencies; cargo tree confirms no circular/new third-party versions; Cargo lock/toml reconstruct baseline hashes exactly; no unsafe/I/O/time/random library code; minor clippy style warnings only. Maintainability good for one developer; R-06 doc overclaim and future tests needed.
15. **What should be resolved before Phase 2?** **R-01 (activation authorization/rule-set binding) and R-02 (empty/zero-active registry false COMPLETED/no-valid-rules outcome) are blockers.** Strongly recommended before Phase 2 rule authoring/feature extraction: R-03 rule ID category validation; R-04 payload/value bounds + scaled accounting; R-05 context artifact/feature-model validation; plus LOW fixes R-06/R-07/R-08/R-09/R-10/R-11/R-12 and tests for each. Update docs claims (direct contradiction coverage, empty/no-rule semantics, API activation guarantees). Re-run independent review after fixes.
16. **What is explicitly deferred to later phases?** Real feature extraction from `BinaryAnalysis` and full rule activation/benign FP review (Phase 2); Evidence Ledger `EvidenceType::DetectionFeature` binding, `CaseReport.detections`, report sealing/signing, graph v1 bridge/historical compatibility tests (Phase 3); CLI/report presentation/exit codes/optional re-evaluation (Phase 4); fuzzing campaign, benchmark-driven limit freeze, corpus/ground truth hardening (Phase 5); external/dynamic rules, regex, AI/ML, sandbox/network/runtime, archive-child/derived-layer analysis, similarity detection verdicts, new graph/report schema (deferred/out of MVP). No Phase 2 work started.
17. **Were all source and test hashes preserved?** **Yes.** Baseline 48 hashed files (detection source/tests/Cargo, Phase 1 docs/evidence, frozen/historical manifests) all matched final hashes (48/48 unchanged, 0 missing); baseline/final Git state show only review artifacts added under `artifacts/v0.4.0-phase1/independent-review-r1/` (inside existing untracked `artifacts/`), tracked modified count still 17, staged 0, branch/HEAD/main unchanged; no old files deleted or overwritten; no Cargo/rule/status changes; no commit/push/merge/rebase/reset/clean/checkout/stash. Frozen V0.4.0 manifests verify 58/58; Phase 1 manifest 18/18; historical manifest hashes unchanged.

**Final question: Is `layertrace-detection` a sufficiently correct and stable Rule Model & Validation Core to begin Phase 2 — Feature Extraction and Rule Testing?**

**No. `REVIEW BLOCKED`.** The three-valued logic, operator/type core, availability/partial-collection behavior, approved rule definitions, deterministic encoding and most resource-stop semantics are sound, but activation authorization (R-01 HIGH) and empty/zero-active false-completed status (R-02 HIGH) violate safety-critical Phase 2 gate requirements; R-03/R-04/R-05 medium gaps should also be fixed before Phase 2 rule authoring and feature-context integration. Do not begin Phase 2 until blockers are repaired and re-reviewed. No repairs were performed in this review.

## Integrity summary

- Baseline/final source hashes: `baseline-source-hashes.txt` / `final-source-hashes.txt`; 48 entries, 0 changed, 0 missing.
- Existing Phase 1 evidence manifest 18 entries 0 mismatches (SHA-256 `ebd536d4639a2424fbbc5c5c2149baa74bde666811da99d508ba8abf0b769ccf`).
- Frozen docs: decision-closure-r2 15/15, decision-closure-r1 15/15, v0.4.0-architecture 28/28 (0 mismatches, 0 missing), manifest hashes unchanged.
- Historical manifest hashes unchanged (v033, revision2, review-r1, v0341-repair, residual-closure-r1, review-v0341-r1).
- Review manifest covers all review deliverables/probe evidence except itself and external temp build cache; see `integrity-report.json` and `manifest.sha256`.
