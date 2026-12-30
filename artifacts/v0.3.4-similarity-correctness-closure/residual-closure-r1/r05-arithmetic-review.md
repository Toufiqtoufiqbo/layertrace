# R-05 — Checked Arithmetic Review

Scope: format-total estimator overflow in candidate-filter memory accounting. No memory-budget default or formula shape was changed.

## 1. Source and bound review

`estimate_candidate_filter_work` in `crates/similarity/src/corpus.rs` builds the candidate-filter memory estimate from:

- token/profile estimate (`token_total`, existing saturating accumulator);
- per-format map entry total (`format_total`, previously `formats.iter().map(|f| f.len() as u64 + 48).sum()` — unchecked);
- file count;
- same-format pair count.

`formats` comes from `indexed[i].entry.format`, which is populated from the bounded binary parser (currently `PE`, `ELF`, `MACH_O`, with legacy aliases; fixed short labels). Independently of parser labels, the engine hard envelope clamps `max_files` to `SimilarityLimits::HARD_MAX_FILES = 4096` (`crates/similarity/src/limits.rs:71`) and retained feature strings to `HARD_MAX_STRING_BYTES = 1024` (`limits.rs:75`). Even using the conservative 1024-byte bound per format:

`4096 × (1024 + 48) = 4,390,912` bytes-equivalent units,

which is far below `u64::MAX` (`18,446,744,073,709,551,615`). Therefore overflow is **not reachable in production** through the bounded parser/limits. It was still a defensive arithmetic gap for direct/helper callers and future format sources, so it was closed explicitly.

## 2. Correction implemented

`crates/similarity/src/corpus.rs:1793-1819` adds:

```rust
fn checked_format_total_entries<I>(lengths: I) -> Result<u64, SimilarityError>
where I: IntoIterator<Item = u64>
```

- each entry uses `length.checked_add(48)`;
- accumulation uses `total.checked_add(entry)`;
- either overflow returns `SimilarityError::LimitExceeded { what: "candidate_filter_format_estimate", .. }` (error code `LIMIT_EXCEEDED`);
- no saturating arithmetic hides the overflow;
- `estimate_candidate_filter_work` now returns `Result<u64, SimilarityError>` (`corpus.rs:1765-1791`) and its caller propagates the error at `corpus.rs:1882` before the candidate-filter memory charge and before candidate selection (`?` on `estimate_candidate_filter_work(formats, indexed)?`);
- the memory-budget default and the remaining conservative saturating bounds (`token_total`, pair-count bound) are unchanged.

## 3. Tests and results

`crates/similarity/src/corpus.rs:3651-3665` adds `r05_checked_format_total_rejects_overflow`:

- `[0, 0, 0] -> 3 × 48`;
- `[2, 3, 5] -> 50 + 51 + 53`;
- `[u64::MAX]` -> `LimitExceeded { what: "candidate_filter_format_estimate" }` (entry overflow);
- `[u64::MAX - 100, 100]` -> `LimitExceeded` (sum overflow after valid entries);
- empty input -> `0`.

Executed in `r01-engine-budget-regression.log`:

```
test corpus::v0342_tests::r05_checked_format_total_rejects_overflow ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 14 filtered out
```

No production format input can trigger the new error under the hard limits; the test is a hostile-caller/defense-in-depth regression. Default production behavior and results are unchanged.
