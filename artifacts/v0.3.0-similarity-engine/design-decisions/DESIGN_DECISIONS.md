# V0.3.0 Similarity Engine — Design Decisions Record

Companion to `docs/V0.3.0_SIMILARITY_DESIGN.md` (full design) and
`docs/V0.3.0_SIMILARITY_ENGINE.md` (implementation and verification).

## Scope boundary

- The engine produces interpretive structural similarity evidence only.
- It never executes samples, spawns processes, uses the network, uploads
  samples, writes to source inputs, or modifies reports/cases.
- No malware family detection, APT attribution, or "probability of same
  family" is implemented or claimed.
- Production Rust source outside the new similarity crate, the additive graph
  builder method, CLI wiring and fuzz target was not modified; prior tests,
  fixtures, fuzz targets/seeds/corpora, instrumentation tooling and reports
  were preserved.

## Core decisions

| Decision | Choice | Rejected alternatives / reason |
|---|---|---|
| Exact identity | SHA-256 + exact byte length, reported separately | Do not use whole-file SHA-256 as a structural feature; it cannot explain partial resemblance |
| Structural features | Metadata, sections, imports/exports, section-content CDC chunks from existing parsers | No new binary parser; no unproven fields (PE checksum, relocations, Mach-O symbol tables) |
| Raw vs normalized | Store both forms, deterministic digests, and a per-field `normalizations[]` reason list | Single opaque fingerprint would hide why raw fields differ; no blanket normalization that erases semantics |
| Normalization | Remove PE timestamp/image-base/absolute offsets/addresses/ordinals from normalized tokens; quantize sizes/entropy; case-fold and basename-normalize names only | No underscore stripping, no demangling, no relocation masking without proof |
| Content features | Section-bounded content-defined chunking (Gear hash, min 256, avg ~1024, max 2048), SHA-256 truncated to 128 bits, deterministic bottom-k cap | Whole-file hashing would depend on headers/timestamps; fixed-offset blocks would break under layout padding |
| Similarity algorithm | Weighted Jaccard over four independent token-set components: metadata 0.20, sections 0.35, imports_exports 0.20, content 0.25; unavailable components excluded and weights renormalized | MinHash/SimHash/ML add complexity without explainable per-component evidence; no probability language |
| Explanations | Per-component shared/different counts and bounded sorted lists, aggregate lists, unavailable features, raw-field difference list, versions, summary and limitations | Scores alone were explicitly rejected by the task |
| Cross-format pairs | Structured `FORMAT_MISMATCH`, `comparable=false`, `overall_score=null`, no component scores, exit 0 with explicit result | Never emit a misleading similarity score across different formats |
| Unsupported/malformed inputs | Rejected with stable `UNSUPPORTED_FORMAT` / `MALFORMED_BINARY` errors; corpus skips and counts them | No panic, no heuristic guessing |
| Corpus search | Bounded directory walk (symlinks skipped), inverted token index, same-format candidate pairs sharing a token, `max_candidate_pairs` cap, deterministic ranking holds only bounded top-k | No unbounded all-pairs scan; shared standard section names (e.g. `.text`, `.idata`) can still produce many candidates, so the hard cap is essential |
| Graph integration | Existing `ARTIFACT`, `EVIDENCE`, `BINARY_FINDING` nodes; existing `ANALYZED_BY`, `LOCATED_IN`, `SUPPORTED_BY`, `REFERENCES` edges; additive `GraphBuilder::build_with_similarity_facts` | No new node/relationship/enum variant/schema version. `OPERATION` rejected because validator invariants require layer input/output pairs; `BINARY_FINDING` keeps existing `INDICATOR` finding type plus `finding_subtype` metadata for schema compatibility |
| Graph confidence | `CONFIRMED` only for cryptographic exact byte identity; structural similarity evidence is `UNVERIFIED` (analytical lead) | Similarity alone must never become conclusive evidence |
| Determinism | Sorted BTree collections, canonical comparison IDs independent of argument order/paths, comparison graph invariant under A/B swap, sorted corpus entries/matches, deterministic tie-breaks by digests/paths | Filesystem order, HashMap iteration, path presence in IDs and floating-point tie-breaking avoided |
| Limits | `SimilarityLimits` sanitized/clamped; bounded reads via `take(limit+1)`; capped sections/symbols/strings/content chunks/features/results/pairs; corpus timeout | No unbounded allocation; adding no new external dependency |

## Version constants

- Fingerprint schema/version: `layertrace.similarity.fingerprint.v1` /
  `layertrace.fingerprint.v1`
- Algorithm: `layertrace.similarity.weighted-jaccard.v1`
- Comparison schema: `layertrace.similarity.comparison.v1`
- Corpus schema: `layertrace.similarity.corpus.v1`
- Graph schema: unchanged `layertrace.graph.v1`

## Evidence and reproducibility

- Synthetic fixture generator:
  `crates/similarity/examples/generate_artifacts.rs`
- Benchmark harness: `crates/similarity/examples/benchmark.rs`
- Fuzz target: `fuzz/fuzz_targets/similarity.rs`, seeds under
  `fuzz/seeds/similarity/`
- Generated evidence under `artifacts/v0.3.0-similarity-engine/` with
  manifests in `checksums/` and `corpus-manifests/`.
