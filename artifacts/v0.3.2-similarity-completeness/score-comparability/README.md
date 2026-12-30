# V0.3.2 Score Comparability

No new `score_comparability` schema field was added. Existing per-component
fields are sufficient when consumed as a set:

- `available`, `score` (`null` when unavailable, never coerced to `0.0`),
  `weight`, `effective_weight`, `shared_count`, `different_count`,
  `unavailable_reason`, `feature_lists_truncated`;
- comparison-level `unavailable_features` (including parser notes such as
  Mach-O import-function/export parsing gaps), `raw_field_differences`,
  `limitations`, and the additive `content_coverage` disclosure.

A derived helper `availability_signature(comparison)` returns
`component:available:eff=<effective_weight>` or
`component:unavailable:reason=<reason>` for all four components. It
intentionally excludes scores: equal numeric scores with different component
availability produce different signatures (and different effective weights),
while identical availability with different numeric scores keeps the same
signature. Consumers must also read the numeric `components` and
`content_coverage`/`unavailable_features`; signature equality alone does not
mean score equality.

Verified cases in `score-comparability-v032.json` (all 11 checks true):

1. Same overall score 1.0, all four components available vs content
   unavailable (zero-section pair) -> different signatures.
2. Same availability signature (all four components) with scores 1.0 vs <1.0
   (metadata-only vs content-patched pair) -> same signature, different score.
3. PE vs ELF format mismatch -> `overall_score=null`, all components
   unavailable, coverage `NOT_EVALUATED`.
4. Mach-O imports/exports unavailable notes visible in `unavailable_features`.
5. Truncated content (1 MiB budget on 1.5 MiB) -> `PARTIAL`,
   `fully_examined_content=false`, disclosure warning; `content_coverage`
   additive field explains scope.
6. Empty sections -> content `score:null`, coverage `NONE`; short differing
   sections -> content `0.0`, coverage `FULL`; null distinct from 0.0.
7. Missing metadata fields (ELF lacks PE timestamp/alignment) visible as
   `null` in raw fingerprint metadata and normalized `section_align=none`.
8. Normalization-excluded raw timestamp/image-base changes: normalized score
   1.0, `exact_identity=false`, raw differences listed and normalization rule
   documented.
9. Same-toolchain structural confounders / parser notes remain visible via
   component detail and unavailable features; no attribution/family claim.

Graph metadata carries the derived `availability_signature`,
`content_coverage_status`, `content_fully_examined`, `content_similarity_scope`,
`sampled_score_hides_byte_difference` and disclosure alongside existing
component scores.
