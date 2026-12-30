# V0.2.6 Nondeterminism Investigation

Goal: separate instrumentation determinism, fuzzing mutation randomness, and
product execution determinism without assuming V0.2.5's conclusion; do not
modify product data structures or reorder logic.

## 1. Instrumentation determinism

- **Synthetic harness (`synthetic-harness/`):** fixed inputs, fixed binary,
  fixed environment, 3 repetitions each: all 42 single-input runs exit 0;
  every per-input cov/ft and every union/merge result identical; counters
  loaded 542/542 (post-trim), extra counters 32. Duplicate input adds no
  coverage. This isolates the hardened TracePC/extra-counter runtime from
  product nondeterminism and shows repeatable instrumentation.
- **Pure/range and memory tests:** deterministic pass statuses across runs
  (38 pure range, 28 child-process boundary, 33 pure extra, 12 linked extra
  variants, missing-marker link failures); no timing/ordering dependence in
  validation contract.
- **Loaded layout:** counter/PC counts and addresses are fixed per binary;
  padding proof is deterministic; no dynamic test state persists between
  cases (each negative/positive case is a fresh child process).

## 2. Fuzzing mutation randomness and scheduling

- libFuzzer `-seed=1` fixes PRNG initial state; `-shuffle=0` removes startup
  shuffle. However, time-limited runs (`-max_total_time`) stop at different
  execution counts because throughput and corpus initialization time vary;
  a longer prefix adds more corpus units and changes later mutation draws.
  This is expected mutation/scheduling variation, not evidence of unstable
  instrumentation.
- Smoke campaigns from large V0.2.5 deep corpora spent most/all of the 60 s
  timer in corpus initialization for layer-engine/report_parsing/graph
  (executions = corpus files + 1, new units = 0), while pe/elf/macho/zip
  performed mutation and added units. V0.2.5 60 s runs on the smaller V0.2.4
  corpora showed wide execution-range variation (e.g., pe 150,220–162,731;
  graph 44,608–67,973) with identical binary/instrumentation and per-target
  SHA-256; this is timing/throughput/corpus-growth variation.

## 3. Product execution determinism (logical output independent of libFuzzer counters)

Built an external Rust determinism checker outside production source:
`reproducibility/product-determinism/` (`v26-product-determinism.exe`, built
with stable rustc 1.100.1, target dir on D:). It invokes product library
functions on fixed inputs and prints deterministic hashes of logical output:

- **layer-engine:** `detect` + `MemoryArtifactSink::store` + `LayerAnalyzer`
  `add_root`/`finish`, JSON serialization of `LayerGraph`, FNV-1a hash +
  layer/embedded/diagnostic counts. Inputs: `fuzz/seeds/layer-engine/small-stored.zip`
  (145 B) and a fixed V0.2.5 deep-corpus sample
  `00067679498a6c08019b88b020308dc7dc608f13` (307 B).
- **graph build:** `serde_json::from_slice::<InvestigationGraph>` on
  `fuzz/seeds/graph/graph-build.json`, `validate(GraphLimits::default())`,
  `compute_id()`, `to_json_pretty` hash.
- **graph export:** `GraphExport::from_json` on
  `fuzz/seeds/graph/graph-export.json`, `revalidate(&GraphLimits::default())`,
  `to_json_pretty` hash.

Controlled runs: 10 separate processes per input set, fixed environment and
working directory, no shared files.

| Input set | Repetitions | Unique outputs | Output hash evidence |
|---|---:|---:|---|
| layer seed zip + graph build + graph export | 10 | 1 | `product-determinism-seed.log`: layer layers=2 bytes=1010 hash `1534bd34009b2026`; graph valid=true errors=0 id_hash `07226eaefa9a9391`, json_len 19898 hash `5fc9036c48abb1dd`; export valid=true errors=0 json_len 21392 hash `7fe29883e6164afe` |
| layer deep-corpus sample + graph build + graph export | 10 | 1 | `product-determinism-sample.log`: layer layers=3 embedded=1 diag=12 bytes=4853 hash `26056236b35cee6d`; graph/export same hashes as above |

**Result:** no product-level logical output nondeterminism was found in these
controlled inputs; no product change is proposed.

## 4. Source-path audit for feature variation

Production crates use ordered `BTreeMap`/`BTreeSet` for ordered outputs and
serialization (e.g., graph build/query/validate sorted structures, analyzer
bridges, reporting comment explicitly says deterministic field ordering).
Remaining standard `HashMap`/`HashSet` uses in production crates:

- `crates/analyzer/src/scan.rs`: `HashSet<String> analyzed_binary_shas`
  (membership/insert only; prevents duplicate binary analysis).
- `crates/analyzer/src/verify.rs`: `HashMap<&str, usize> index_by_id`
  (lookup by layer id for parent ordering checks).
- `crates/evidence/src/ledger.rs`: `HashMap<&str, usize> seen` (duplicate/
  parent ordering lookup in `verify`).
- `crates/investigation-graph/src/validate.rs`: `HashMap<&str, u8> color`
  (DFS color lookup in cycle detection).

These maps are not iterated to build output (ordered output uses BTreeMap), so
logical output stayed identical across processes in controlled tests. However,
Rust `HashMap` uses `RandomState`-seeded SipHash per process; hash
computation/bucket comparisons executed in instrumented monomorphized code can
produce different comparison operand values across processes. libFuzzer's
`ValueProfileMap` records features derived from comparison operands
(`HandleCmp`: Hamming/absolute distance and PC-based bitmap indexes), and
`CollectFeatures` also depends on retained active corpus features; therefore
value-profile feature counts (`ft`) and feature-driven seed retention can vary
while inline-counter PC coverage (`cov`) remains identical. Layer-engine's
observed init/ft variation (and small init PC variation in V0.2.5 60 s runs)
is consistent with randomized hashing in its dependency/std paths (not fully
enumerated) rather than counter instrumentation; no product output difference
was observed for the tested inputs.

## 5. Hardened-runtime replay probes

Fixed hardened binaries, separate fresh copies of V0.2.4 extended corpora,
`-runs=0 -seed=1 -shuffle=0 -rss_limit_mb=2048 -timeout=25`, 3 separate
processes/output dirs per target; all 15 runs exit 0, counters==PCs, extra 0
(`reproducibility/hardened-replay/replay-results.log/.json`):

| Target | Init cov (3 reps) | Init ft (3 reps) | Active corp files/bytes (3 reps) | Cov identical | Ft identical | Corp identical |
|---|---|---|---|---|---:|---|---|
| pe | 765, 765, 765 | 3624, 3624, 3624 | 860/572 ×3 | True | True | True |
| zip_consistency | 434, 434, 434 | 2051, 2051, 2051 | 332/298 ×3 | True | True | True |
| layer-engine | **2190, 2188, 2190** | **11592, 11587, 11590** | **1913/432, 1914/430, 1913/429** | False | False | False |
| report_parsing | 3530, 3530, 3530 | 6941, 6941, 6941 | **1911/987, 1912/986, 1906/986** | True | True | False |
| graph | 6520, 6520, 6520 | **19403, 19400, 19397** | **1961/10801, 1953/10688, 1957/10710** | True | False | False |

Interpretation: counter instrumentation PC coverage is stable for pe, zip,
report and graph; the 2-PC variation in layer-engine is product/dependency
behavior under fixed inputs (synthetic fixed-target coverage and other targets
are stable), not counter instability. Report/graph PC coverage stays fixed
while ft/active corpus retention varies (randomized hash/value-profile feature
behavior). Layer-engine product logical outputs were identical for the tested
seed/sample despite this PC variation; no product source was changed and no
product-level output determinism defect was proven.

## 6. Classification summary

| Source of variation | Observed? | Classification | Action |
|---|---|---|---|
| Instrumentation counter/PC loading or clearing | Synthetic/repeat tests deterministic; counters/PCs fixed; pe/zip/report/graph replay PC coverage stable | Instrumentation core deterministic | None needed |
| Layer-engine fixed-corpus PC variation | Init cov 2188–2190 across 3 processes with same corpus/binary; logical outputs identical for tested inputs | Product/dependency-side nondeterminism (not counter instrumentation) | Report separately; no product change (not a proven product output defect) |
| Mutation randomness / time-limited stopping | Different executions/new units across smoke/V0.2.5 60 s runs; fixed `-seed` cannot equalize time-budgeted stopping | Expected fuzzing/timing behavior | Report distinct from instrumentation |
| Corpus order / shared output | Separate copies, `-shuffle=0`, no shared output dirs; replay PC coverage stable (see section 5) | Controlled/stable for PC coverage | None needed |
| Product logical output | Identical hashes across 10 processes for layer-engine/graph seed and sample | Deterministic for tested product paths | No product change |
| Value-profile feature counting (`ft`) | V0.2.5 replay/run ft and corpus retention varied for layer-engine/graph; source has randomized HashMap hashing | Product/hashing-driven feature variation, not PC-counter instability | Document; do not reorder product logic |
| Dynamic feature counting / scheduling | Feature set includes compare-value profile; scheduling/throughput alters mutation counts | Mixed expected product-hash + fuzz-scheduling variation | Report limitation; not a product defect proven |
