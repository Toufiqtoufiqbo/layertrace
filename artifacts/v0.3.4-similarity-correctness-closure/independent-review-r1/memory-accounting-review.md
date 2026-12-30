# Memory Accounting — Adversarial Review

Reviewed: `crates/similarity/src/memory.rs`, `crates/similarity/src/corpus.rs`
(`estimate_candidate_filter_work`, `build_candidate_basis`, snapshot/work
charges), `crates/similarity/src/snapshot.rs` (payload estimates), and
Revision 2 validation outputs.

## Layers (kept separate)

1. **Internal accounted `MemoryBudget` (L1):** per-operation deterministic
   charge/release for selected allocations; default 512 MiB, hard max 2 GiB,
   clamped `[1, 2 GiB]`; `charge` uses `checked_add`, rejects without partial
   reservation, increments `rejected_charges`; `release` uses saturating
   subtraction.
2. **Unaccounted in-process allocations (L2):** parser structures, serde_json
   parse temporaries beyond reserve, allocator capacity slack, stack, code,
   OS page cache, and any candidate structures not captured by the estimate.
3. **Process Working Set / Private Bytes (L3):** observed only externally by
   scripts sampling `WorkingSet64`/`PrivateMemorySize64`; **NOT TESTED** in
   V0.3.4 (no new external process benchmark was executed; V0.3.3 numbers are
   historical and cannot be attributed to v3 without re-measurement).
4. **OS memory limits:** not enforced by the engine; each operation/process
   needs separate OS/Job Object enforcement. No hard process-memory limit is
   claimed.

## Verified behavior

- `MemoryBudget::charge` checked_add and rejection-without-partial-charge are
  implemented correctly (memory.rs:87-116); overflow maps to
  `projected_bytes=u64::MAX`; `release` cannot underflow (line 119-121).
- Candidate-filter work is charged **before** the selection closure and
  released **after** the closure regardless of its `Result` (corpus.rs:1240-1267);
  the only code inside the closure is deterministic selector code returning
  `Ok`, so normal/error paths balance. A process abort (allocator OOM/panic
  unwind abort) cannot run release, which is standard and not a leak that
  outlives the process.
- Candidate pair basis is charged after `work_charge` release and before
  returning `CandidateBasis::Indexed` (lines 1269-1274); if that charge fails,
  the temporary pair vector is dropped and the operation errors.
- Snapshot load reserves payload/parsed/retained estimates before allocation/
  parse (`snapshot.rs` and corpus reuse paths); tests in `v033_snapshot` pass on
  rerun (8/8; combined snapshot+cursor 13/13 with 5/5 cursor).
- CLI low-memory evidence: `revision2-investigation/validation/memory_budget_1_rejected.stderr.log`
  shows exit 6 `MemoryBudgetExceeded` at `walk_corpus_entries` with 0 + 16021 >
  limit 1; accounted peaks in the v3 validation outputs:
  - create: `real_indexed_snapshot_create_v3.out.json` peak = 64,251,124 B
    (11.97% of 512 MiB).
  - reuse: `real_indexed_snapshot_reuse_v3.out.json` peak = 64,255,456 B
    (11.97% of 512 MiB).
  These numbers match the Revision 2 report.

## Finding

### F-03 (MEDIUM) — candidate pair-set estimate is not an upper bound; pair BTreeSet undercounted

`crates/similarity/src/corpus.rs:1188-1221`:

```rust
.saturating_add(
    (formats.len().min(SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS) as u64)
        .saturating_mul(64),
)
.saturating_add(overlap_pair_bound.saturating_mul(64))
```

The first term charges at most `formats.len() * 64` bytes for the candidate
`BTreeSet<(usize, usize)>`, even though the set can grow to `cap`
(500,000) pairs before truncation. The second term (added in V0.3.4) correctly
charges the overlap map up to `min(same_format_pairs, cap) * 64`, but the
candidate set itself remains underestimated. Example:

- n=1000 same-format files with 499,500 candidates: pair-set charge = 64,000 B,
  while the BTreeSet holds ~499,500 entries (order tens of MB; ~24 MB at 48 B/
  entry), so an operation with a tight budget could be accepted although L1
  accounted usage underestimates actual working memory by that amount.
- n=300, k=1000 stress probe produces 44,850 candidates: pair-set charge
  = 19,200 B vs ~2+ MB actual BTreeSet.
- `full_index`/`document_frequency`/`kept_tokens`/`profile_buckets` estimates
  are heuristic multiples (`token_total * 3`) of serialized token sizes; they
  are reasonable but not provably exact upper bounds (Vec capacity slack and
  BTreeMap node overhead vary by allocator).
- Work charge computation itself (`same_format_counts` BTreeMap) happens before
  `charge`, tiny/unbounded by estimate but bounded by format count.

This gap is **inherited from V0.3.3** (`formats.len()*64` existed for the
candidate pair set) and only partially addressed by V0.3.4. It is not a new
allocation bypass of the 512 MiB default on the tested 83-file corpus (actual
peak accounted 64 MB; candidate set 820 pairs), but it contradicts any claim
that L1 is a strict upper bound on candidate-generation memory for large caps.
The V0.3.4 report's wording ("accounted memory" / "conservative estimate") is
consistent only if read as estimate, not bound.

## Other observations

- Parser allocations and serde_json temporaries are explicitly unaccounted (L2)
  and bounded indirectly by `max_file_size`, parser limits and content chunk
  cap; this is documented in V0.3.3 memory engineering and remains true.
- `shared_counts` map in v3 is capped by `cap` before insertion
  (`corpus.rs:758-762`), so its node count is bounded (subject to F-02's
  semantics). `full_index` is allocated for all tokens before cap checks; its
  size is bounded by indexed files × tokens/file, not by candidate cap.
- No `unsafe` code was added in V0.3.4.
- No production default memory limits were raised; `limits.rs` matches the
  V0.3.3 manifest.

## Memory Verdict

- Budget arithmetic, explicit rejection, release paths and tested 64 MB peaks:
  **PASS** on tested scope.
- Accounting completeness as a strict upper bound for large candidate sets:
  **FAIL / LIMITATION (F-03, MEDIUM)**.
- External process Working Set/Private Bytes for v3: **NOT TESTED** (disclosed).
- Process-wide hard memory limit: **not claimed / not implemented**.
