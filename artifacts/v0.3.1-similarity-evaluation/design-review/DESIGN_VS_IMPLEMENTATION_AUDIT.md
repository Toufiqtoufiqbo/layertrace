# V0.3.0 Design vs Implementation Audit

Audited source: `crates/similarity/src/{lib,limits,error,normalize,fingerprint,
similarity,compare,corpus,graph,synthetic}.rs`, `crates/investigation-graph/
src/{build,lib,source}.rs`, `apps/layertrace-cli/src/similarity_cli.rs` against
`docs/V0.3.0_SIMILARITY_DESIGN.md`, `docs/V0.3.0_SIMILARITY_EVALUATION.md`,
`docs/V0.3.0_SIMILARITY_ENGINE.md`. Baseline source hashes:
`checksums/baseline-working-tree.sha256`.

| Area | Design claim | Implementation found | Status / finding |
|---|---|---|---|
| Exact identity | SHA-256 + size separate from structural tokens | `ExactIdentity` + `exact_identity` result; structural tokens never include whole-file hash | Matches design |
| Existing parsers only | No new binary parser | `fingerprint_bytes` calls `layertrace_binary_analysis::analyze`; extra ELF header-length guard | Matches design |
| Raw/normalized fingerprints | Both stored + normalizations + digests | `Fingerprint.raw`, `.normalized`, `normalizations`, raw/normalized SHA-256 digests; validation recomputes both | Matches design |
| Normalization rules | 16 documented rules with reasons | Static `normalization_records()` 16 records; implementation applies them in fingerprint builder | Matches; records are fixed rule documentation rather than dynamic per-field events |
| Section normalization | Lowercase name, permissions, size/relative buckets, v2r, entropy band, order token | Implemented in `fingerprint.rs` + `similarity.rs`; verified by ablation/important-change cases | Matches; entry point reduced to presence+section can hide entry offset changes within one section (documented limitation; raw diff retains it) |
| Import/export normalization | Basename + case-fold, no `_` stripping/demangling | `normalize_library` basename+lower; `normalize_name` trim+lower; exports ordinal/address raw-only | Matches |
| Content CDC | Gear, min 256/avg~1024/max 2048, SHA-256 128-bit, bottom-k deterministic | `make_gear`, mask `0x3FF`, `digest[..32]` (32 hex/128-bit), sorted/dedup/truncate; verified 19 content cases + determinism | Matches; 1 MiB sampling cap hides tail modifications (documented limitation); raw and normalized content chunk lists identical |
| Bottom-k selection | Lexicographically smallest hashes deterministic | `hashes.sort(); truncate(max_content_chunks)`; 245→64 subset verified | Matches |
| Weighted Jaccard | 4 components weights 0.20/0.35/0.20/0.25, unavailable excluded and renormalized | `COMPONENT_WEIGHTS_MICROS`; `evaluate` sums available weights; `effective_weight`; harness replay matches engine for 19 cases | Matches |
| Null vs 0 | Missing info not zero | `content` unavailable => `score:None`, excluded from overall; format mismatch overall `None`; verified JSON null vs 0.0 | Matches |
| Score comparability | Result must expose available composition | Existing fields `components[].available/effective_weight/unavailable_reason`, `unavailable_features`, parser notes; equal 1.0 scores with different signatures distinguished; no schema change added | Sufficient for consumers inspecting components; recommendation documented (derived availability signature; future optional `score_comparability` only if aggregators need it) |
| Limits | Sanitized/clamped, read capped via `take(limit+1)`, result/feature/pair caps, timeout | `SimilarityLimits::sanitized`; `read_bounded_bytes`; caps tested; timeout checked after walk and between files/pairs, not mid-file parsing/one comparison | Matches with documented timeout granularity; `max_total_bytes` clamp minimum = `max_file_size`; parsers cap PE/ELF sections at 256 and Mach-O at 512 below the crate's 1024 setting |
| Candidate filtering | Inverted index over section names/descriptors/import-export/content tokens, same-format, cap | `feature_tokens` + `candidate_tokens`; **excludes metadata/count tokens**; zero-section/no-import/no-content files had **empty token sets** | **Defect proven**: zero-section structurally identical pair missed (106/107 high-score recall); fixed post-baseline with empty-surface fallback + regression test. On real corpus standard section names make all 1,291 same-format pairs candidates (0% reduction) — limitation documented |
| Candidate cap | Cap + user-visible truncation | `pairs_truncated`/`matches_truncated` JSON + human note; verified; specific lost pairs not listed | Matches requirement; visibility improvement possible |
| Pairwise comparison | Format mismatch explicit non-comparable, no misleading score | `FORMAT_MISMATCH`, comparable false, overall None, all components unavailable; exit 0 CLI with explicit result | Matches |
| Determinism | Sorted maps, canonical comparison ID independent of path/argument order | BTree collections; canonical `comparison_id`; swapped comparison/graph equality verified; corpus path-order determinism verified | Matches |
| Serialization | Strict validation/tamper detection | `validate_fingerprint` recomputes digests; `validate_comparison` recomputes ID/ranges/consistency; corpus validation checks entries/matches/thresholds | Matches |
| Graph integration | Existing node/relationship types only; additive builder; exact Confirmed, similarity Unverified | `GraphBuilder::build_with_similarity_facts`, `SimilarityFindingFact`; uses `ARTIFACT`/`EVIDENCE`/`BINARY_FINDING` + existing 4 relationship types; no enum/schema change; `build()` identical with empty facts | Matches; V0.3.1 graph tests verify IDs, metadata, query, dedup by comparison_id, export revalidation |
| CLI | Existing style, JSON/human, bounds, exit codes, no source writes | New `similarity` subcommands; 26/26 V0.3.1 CLI checks passed including spaces/Unicode, permission error exit1, unsupported/malformed exit7, limit/timeout exit6, invalid report exit4, overwrite/corpus-write guards, caps | Matches |
| Compatibility | Old reports/graphs readable; schema versions unchanged | Prior tests pass (371 passed after fix; 3 existing ignored); legacy V0.1.1 verified in V0.3.0 evidence; no report/graph schema changes | Matches; V0.3.1 regression suite adds 2 tests |
| Dependencies | No new external crates without audit | No new external deps; Cargo.lock only internal crate; `cargo audit --no-fetch` exit 0 | Matches |

## Documentation discrepancies found

1. **Corpus denominator/display claim** in V0.3.0 evaluation/report:
   "195 candidate pairs from 630 possible pairs"; 630 is C(36,2) over all
   input files, while indexed comparable same-format pairs = 282 (C(24,2)+
   C(3,2)+C(3,2)=282; C(30,2)=435 includes cross-format pairs). V0.3.0
   artifact `matches_shown=20` came from explicit generator `limit=20`
   (default is 50). Correction table: `corpus/CORPUS_ARITHMETIC.md`. Prior
   V0.3.0 reports were preserved unmodified; correction recorded here.
2. **V0.3.0 candidate recall**: its high-score recall claim did not account
   for the empty-surface pair; baseline 106/107 (99.07%) high-score recall,
   missed zero-section pair at score 1.0. Fixed and regression-tested.
3. **Weight/threshold language**: V0.3.0 used 0.75 as a synthetic working
   threshold; real-data evaluation shows it is not calibrated (recall 0 on
   held-out variants at 0.75 with AUC still 0.959–1.0 and better separation
   at lower thresholds). Engine itself exposes no classifier threshold;
   CLI corpus `--min-score` default 0.5 remains unchanged and yields mixed
   precision/recall in real held-out test. Recommendation: report
   components and calibrate per deployment; no test-tuned weights adopted.
4. **V0.3.0 fuzz target coverage**: baseline target exercised fingerprint,
   normalization, comparisons, serialization, graph and limits, but not
   candidate filtering. V0.3.1 added pure `select_candidate_pairs`, fuzz
   coverage for same-format/cap/determinism invariants, and a regression
   seed (`pe-zero-sections.bin`).
