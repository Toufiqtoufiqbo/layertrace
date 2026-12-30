# F-01 Deadline Responsiveness — Independent Review

Reviewed: `crates/similarity/src/corpus.rs` candidate generation and deadline
tests `corpus::v0341_tests::v4_deadline_is_checked_immediately_and_inside_expensive_loops`
(rerun: 3/3 passed in `tests/v0341_unit.log`).

## Loop-by-loop check

| Expensive phase | Deadline check mechanism | Max work between checks |
|---|---|---|
| Start of candidate generation | `work.check_deadline()` before consume | immediate |
| Initial count consume | periodic check when `since_check >= 4096` | ≤4096 units |
| Document-frequency scan | `consume(tokens.len())` per file + loop check every 4096 tokens | ≤4096 token iterations |
| Kept-token scan | `consume(tokens.len())` per file + loop check every 4096 tokens | ≤4096 token iterations |
| Rare-token index build | `consume(kept.len())` per file + loop check every 4096 kept tokens | ≤4096 token iterations |
| Rare-token pair loops | `consume(1)` per pair attempt; period check inside consume | ≤4096 pairs |
| Profile bucket pair loops | `consume(1)` per pair attempt | ≤4096 pairs |
| Incomplete-surface pair loops | `consume(1)` per pair attempt | ≤4096 pairs |
| Full token index build | `consume(tokens.len())` per file + loop check every 4096 tokens | ≤4096 token iterations |
| Row start / setup | `check_deadline()` at row start; `consume(token_units)` | per row |
| Row increment precomputation | loop check every 4096 tokens | ≤4096 tokens |
| Before row increments | `check_deadline()` after reservation check | immediate |
| Row increment loop | `ops_since_check` check every 4096 increments directly via `work.deadline_check` | ≤4096 increments |
| After row | check if `since_check >= 4096`; next row start always checks | ≤4096 units/row |
| Touched pair evaluation | **no check inside**; at most `count - i - 1` touched (≤4095 under hard max_files=4096), then next row/return checks | bounded by ≤4095 pair evaluations + sort_unstable(≤4095) |
| BTreeSet→Vec `candidate_outcome` conversion | no check inside; up to cap (≤500,000) elements; `check_deadline` immediately follows `build_candidate_basis` at execute_search_page line 1929 | bounded allocation/copy; actual timeout still returns `Timeout` if elapsed >= timeout |

## Fake-clock unit test verification

`v4_deadline_is_checked_immediately_and_inside_expensive_loops` uses a
deterministic counter closure (no real sleeping) on 5 PE files × 3,000 common
tokens:

- Immediate expiry: call count 1, `deadline_exceeded=true`, `work_units=0`,
  `work_budget_exhausted=false`, `candidate_cap_truncated=false`, pairs empty.
- Thresholds 2, 4, 7, 10, 11 expire in document-frequency/index build, kept-token
  / rare index phase, full token index, row setup, and inside Jaccard row
  increments respectively. Every case: `deadline_exceeded=true`, work budget
  and cap flags false, pairs empty (prior to any completed rows).
- Independent test rerun passed (`tests/v0341_unit.log`: 3 passed, 0 failed).

## Production timeout behavior

`build_candidate_basis` passes `|| deadline_reached(started, timeout_ms)` to the
v4 core. On `deadline_exceeded`, it releases the candidate work charge and
returns `SimilarityError::Timeout { elapsed_ms, limit_ms }`. There is no path
returning a result with `complete_search=true` after deadline expiry. Strict
INDEXED/COMPLETE return timeout error (CLI exit 6); this matches existing
deadline contract. `candidate_enumeration_truncated` is never set by deadline.

## Assessment

- All unbounded candidate-generation loops have deadline checks with a bounded
  interval (≤4096 work units/tokens or ≤4095 touched evaluations). No path can
  loop without a check.
- Bounded residual gaps (touched sort/eval ≤4095, final BTreeSet→Vec conversion
  ≤500k entries) cannot cause an unbounded overrun, and `check_deadline` after
  basis construction still converts an over-time operation into an explicit
  `Timeout`; recorded as INFO, not a blocking finding.
- No evidence that Timeout is converted into a complete result.
