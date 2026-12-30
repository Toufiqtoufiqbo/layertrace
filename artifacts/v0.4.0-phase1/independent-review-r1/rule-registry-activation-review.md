# Rule Registry and Activation Safety Review

Scope: `crates/detection/src/rule.rs`, `crates/detection/src/evaluate.rs`, `crates/detection/src/model.rs`, public exports in `crates/detection/src/lib.rs`.
Independent evidence: `probe-results.json` section `registry_activation`; `probe/src/main.rs`; command in `test-results.log` (exit 0).
Verdict for this scope: **NOT ACTIVATION-SAFE AT THE PUBLIC API BOUNDARY** (findings R-01, R-02; R-13 informational).

## 1. Approved rules shipped state

`approved_rule_specs()` returns five `RuleSpec` values, all:

- Rule IDs: `LT-INTEGRITY-0001`, `LT-INTEGRITY-0002`, `LT-STRUCT-0001`, `LT-STRUCT-0002`, `LT-STRUCT-0003`
- Rule version: `1`
- Rule-set version constant: `layertrace.ruleset.v040.1`
- Status: `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW`
- Validation issues: `[]` for each rule (probe `approved_rules[*].validation_issues`)
- Approved registry (`RuleRegistry::approved`): `len=5`, `active_rule_count=0`, `active_rule_ids=[]`

Evaluating the approved registry against a `FeatureContext` with PE features that would satisfy several rules produced:

- `results_len=0`, `findings_len=0`
- `not_evaluated_total=5`, five entries with reason `RULE_NOT_ACTIVE`
- `work_units_used=0`
- outcome status `COMPLETED` (see R-02 for the status concern)

Thus the shipped pending-only constructor does not evaluate pending rules. However, it is not an enforced activation gate for the public API (R-01).

## 2. Separation of Definition / Validation / Approval / Activation / Evaluation

| Stage | Implemented mechanism | Enforced boundary? |
|---|---|---|
| Rule Definition | Public `RuleSpec::new`, public fields via getters/builders, public `Condition` enum, `RuleSpec` `Serialize`/`Deserialize` | Construction is unchecked; validation happens later |
| Rule Validation | `validate_rule_spec` and repeated validation inside `RuleRegistry::new` | Structural validation enforced on registry construction; no approval verdict returned as a separate capability |
| Rule Approval | `RuleStatus::ApprovedPendingTestsAndBenignReview` string and approved rule data | Approval is only a mutable enum field, not an immutable capability/attribute checked by activation |
| Rule Activation | `RuleSpec::with_status` (`rule.rs:288-291`), `RuleSpec::new(... status ...)`, arbitrary `RuleStatus::Active` accepted by `RuleRegistry::new` | **No gate**; any caller can set any status on any rule; no transition validation; no whitelist/approved-definition check |
| Rule Evaluation | `evaluate(&RuleRegistry, ...)`; only entries with `status().is_active()` are evaluated (`evaluate.rs:81-91`) | Evaluator trusts the registry's status; registry trusts caller-provided status |

A rule being structurally valid does not automatically get marked active by the code, but a caller can trivially mark it active; structural validity and activation authorization are not separately representable.

## 3. Status transition table (implementation behavior)

Statuses:
`P` = Proposed, `A` = ApprovedPendingTestsAndBenignReview, `Act` = Active, `D` = Disabled, `Dep` = Deprecated.

The only public status transition API is `RuleSpec::with_status(mut self, status) -> Self` (`rule.rs:288-291`), which unconditionally writes `self.status = status`. `RuleSpec::new` also accepts any initial status. `RuleRegistry::new` does not inspect transition history or approval basis. Therefore, at the API level, **every one of the 25 `from -> to` transitions is accepted** (20 distinct status changes; self-transitions no-op). No transition is rejected based on source/target status.

| From \ To | Proposed | Approved Pending | Active | Disabled | Deprecated |
|---|---|---|---|---|---|
| **Proposed** | accepted (no-op) | accepted, no gate | accepted, no gate | accepted, no gate | accepted, no gate |
| **Approved Pending** | accepted, no gate | accepted (no-op) | **accepted, no gate (probe confirmed)** | accepted, no gate | accepted, no gate |
| **Active** | accepted, no gate | accepted, no gate | accepted (no-op) | accepted, no gate | accepted, no gate |
| **Disabled** | accepted, no gate | accepted, no gate | **accepted, no gate** | accepted (no-op) | accepted, no gate |
| **Deprecated** | accepted, no gate | accepted, no gate | **accepted, no gate** | accepted, no gate | accepted (no-op) |

Policy expectation per frozen Phase 1/phases: approval and activation are explicit gates; only an authorized Active version may be evaluated; pending proposals must not become active merely by status assignment or generic registry construction. The implementation does not distinguish `Disabled -> Active`, `Deprecated -> Active`, or `Pending -> Active` from a no-op, and has no explicit activation API that checks approval/tests status.

Registry-level rules that *are* enforced (independent of status transitions):

- Duplicate `(rule_id, rule_version)` pair rejected with `DUPLICATE_RULE_ID` (probe: same id+version duplicate -> error).
- Multiple `ACTIVE` versions of the same rule ID rejected with `MULTIPLE_ACTIVE_RULE_VERSIONS` (probe: v1 Active + v2 Active -> error).
- Historical different versions allowed when at most one is Active; sorted deterministically by `(rule_id, rule_version)` (probe: Disabled v1 + Active v2 accepted/sorted).
- Invalid rule(s) cause the entire `RuleRegistry::new` call to return `Err(DetectionError::RuleValidation(report))`; probe with invalid + valid returned error and no registry; valid alone registered length 1. No partial registry object is returned or mutated.
- `RuleRegistry` fields are private; no insert/remove/merge/mutate API; `rules()` returns immutable slice; no deserialization impl for `RuleRegistry`.

## 4. Direct answers to Scope A questions

1. **Can a pending rule enter the production evaluation registry?** The shipped `RuleRegistry::approved` contains zero active rules and yields no findings. However, any pending `RuleSpec` can be cloned and `.with_status(RuleStatus::Active)` then passed to `RuleRegistry::new`; probe did exactly this for `LT-INTEGRITY-0001` and obtained `COMPLETED`, one `MATCH` finding, `rule_set_version=layertrace.ruleset.v040.1`. There is no production-only registry constructor enforcing approval. Confirmed path: **YES via public generic API; NO via pending-only convenience constructor.**
2. **Can a disabled rule be evaluated accidentally?** Shipped evaluator skips non-Active statuses (`evaluate.rs:82-91`), so a Disabled rule passed normally is not evaluated and is listed `RULE_NOT_ACTIVE`. It can be changed to Active via public `with_status` with no check (R-01).
3. **Can a deprecated rule be evaluated through another API?** Same as Disabled: directly skipped, but public `with_status(Active)` has no restriction; no separate deprecated evaluation API. Also arbitrary `RuleSpec::new` can use Deprecated ID with Active status.
4. **Can a caller bypass registry activation checks by directly constructing or validating a RuleSpec?** Yes. `validate_rule_spec` only returns diagnostics and does not set approval; `RuleSpec::new`/`with_status` accepts Active; `RuleRegistry::new` validates structure and accepts Active. No runtime check ties Active to an approval record.
5. **Does evaluator distinguish validated rules from active rules?** It distinguishes Active from non-Active status only. It does not know whether a rule was validated/approved outside the registry; every registry member was structurally validated at construction, but there is no separate "validated-but-not-approved" state.
6. **Does registry reject duplicate Rule IDs?** It rejects duplicate `(rule_id, rule_version)` pairs (`DUPLICATE_RULE_ID`) and multiple Active versions per ID (`MULTIPLE_ACTIVE_RULE_VERSIONS`). Same ID with distinct versions and at most one Active is allowed intentionally for historical reproducibility (ADR-005); not rejected.
7. **What happens when two rules share an ID but different versions?** Allowed if at most one is Active; sorted by `(rule_id, rule_version)`; two Active versions rejected; duplicate same version rejected. Verified by probe and code `rule.rs:392-435`.
8. **Can duplicate IDs enter through different registration paths?** There is no global registry/merge path; each `RuleRegistry::new`/`approved` call constructs a fresh private vector and applies the duplicate checks. No alternate public registration API was found.
9. **Is ordering stable?** Yes: sort by `(rule_id.as_str(), rule_version)` at `rule.rs:442-445`; probe reverse registration order produced equal outcomes and ordered findings `LT-TEST-1510`, `LT-TEST-1511`.
10. **Can an invalid rule partially enter the registry?** No. Validation collects issues before constructing `RuleRegistry`; on non-empty report returns `Err` (`rule.rs:437-440`). Probe mixed invalid+valid registry returned error; no partial state.
11. **Does a validation failure leave the registry unchanged?** `RuleRegistry::new` operates on an owned local `Vec<RuleSpec>` and returns `Err` before storing into `RuleRegistry`; no existing registry is mutated (no mutating APIs). Verified by construction design/probe.
12. **Can an empty or malformed registry be mistaken for a successful detection run?** **Yes.** `RuleRegistry::new(vec![])` succeeds; `evaluate` returns `status=COMPLETED`, `stop_reason=null`, `results=[]`, `findings=[]`, `not_evaluated_total=0`, `work_units_used=0` — indistinguishable from a completed clean result. Pending-only approved registry returns `COMPLETED` with zero findings (though `not_evaluated_total=5` discloses pending rules). This is finding R-02. Also any arbitrary active rule set (including `LT-BOGUS-0001`) is stamped `rule_set_version=layertrace.ruleset.v040.1` in findings/outcome because the constant is hardcoded in `model.rs`; registry has no rule-set identity binding (part of R-01).

## 5. Required status transition evidence and demonstrations

- Probe `public_activation_path`: input pending `LT-INTEGRITY-0001` status `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW`; after `.with_status(Active)` -> `ACTIVE`; registered; evaluated against PE context with `PE_SECTION_OUT_OF_BOUNDS`; outcome `COMPLETED`; finding `MATCH`; finding rule ID `LT-INTEGRITY-0001`; finding rule set version `layertrace.ruleset.v040.1`.
- Probe `approved_registry`: zero active IDs; all-match context => zero findings/results, five `RULE_NOT_ACTIVE` records; therefore shipped approved data remain inactive absent explicit public API mutation.
- Probe `empty_registry` / `inactive_only_registry`: statuses/empty findings documented above (R-02).
- Probe `historical_versions`: Disabled v1 + Active v2 accepted/sorted; Active v1 + Active v2 rejected; duplicate v1/v1 rejected.
- Probe `invalid_rule_partial_entry`: mixed registry rejected; valid alone accepted.
- Code evidence: `rule.rs:288-291` unguarded status builder; `rule.rs:371-447` registry constructor; `rule.rs:469-474` approved pending constructor; `evaluate.rs:81-91` non-active skip; `model.rs` stamps constant rule set/engine/feature versions; `lib.rs:48-51` exports all rule APIs publicly.

## 6. Assessment

The registry's structural validation, ordering, duplicate handling, strict all-or-nothing construction and shipped pending approval data are deterministic and behave as documented. However, **activation authorization is not enforced**: status is a freely mutable public field builder, generic registry construction accepts any Active rule without approval/definition binding, and arbitrary rule sets are reported under the frozen rule-set version. Combined with empty/zero-active registry returning `COMPLETED` with no findings, activation/result semantics do not satisfy the Phase 2 gate acceptance criteria until R-01 and R-02 are resolved. No statuses were changed during this review.
