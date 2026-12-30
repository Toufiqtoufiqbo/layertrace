# V0.3.1 Ground Truth Definition

Ground truth is defined over **all 425 same-format sample pairs within each
split** (cross-format and cross-split pairs are never scored and are
counted separately: total unordered pairs over 83 files = 3,403; excluded
from ground-truth pair scoring = 2,978). Pair-level source:
`ground-truth/ground-truth.json`; per-pair comparison summaries:
`ground-truth/pair-comparisons.json`.

## Pair categories

| Relation | Count | Meaning | Role in metrics |
|---|---:|---|---|
| `same_origin_variant` | 36 | Same upstream project **and same tool/binary identity** (or controlled same source), differing release/package version, compiler environment, optimization/stripping/build flags; e.g. ripgrep 15.1.0 vs 16.0.0 same format, coreutils `ls` across Debian bookworm/bullseye/local Git, controlled O0/O2/stripped/gc variants | **Positive** for structural relatedness |
| `same_project_sibling` | 46 | Same upstream project/package but a different binary/tool (e.g. Debian coreutils `cat` vs `cp`, binutils `nm` vs `objdump`, local Git coreutils `ls` vs `cat`) | Reported separately; excluded from both variant positives and independent negatives (shared build ecosystem but not a same-source variant) |
| `similar_structure_same_toolchain` | 125 | Different upstream projects, same format and same compiler/runtime family (e.g. Rust musl ELF releases from different projects, Debian GNU ELF tools, MinGW PE tools) | Intentional confounder; negative for origin-relatedness and reported separately as structural-similarity confounder |
| `negative_different_toolchain` | 218 | Different upstream projects and different toolchain/runtime family | Negative |

Pair scores on the full dataset (all splits, baseline engine):

- `same_origin_variant`: min 0.4200, mean 0.6652, max 0.8134.
- `same_project_sibling`: min 0.4050, mean 0.5046, max 0.7131.
- `similar_structure_same_toolchain`: min 0.2232, mean 0.4191, max 0.6210.
- `negative_different_toolchain`: min 0.2221, mean 0.2758, max 0.4725.

The overlap between low-scoring same-origin variants and higher-scoring
different-origin same-toolchain confounders is a central evaluation result:
the engine ranks same-origin variants above negatives well (ROC-AUC near 1.0
within splits/formats) but **absolute scores are not an origin classifier**;
shared toolchain/runtime structure and build transformations (especially
optimization/stripping) can produce overlapping values. No attribution,
malware-family or origin proof is claimed.

## Metric schemes

1. `variant_vs_all_other_origin`: positive = `same_origin_variant`; negative
   = `similar_structure_same_toolchain` + `negative_different_toolchain`.
2. `variant_vs_different_toolchain`: positive = `same_origin_variant`;
   negative = `negative_different_toolchain` only (excludes same-toolchain
   confounders).

Metrics are computed **per split and per format**; no aggregate hides a
format's weakness. `same_project_sibling` and
`similar_structure_same_toolchain` are also summarized separately in
`metrics-real.json`. Threshold `0.75` is a fixed working threshold carried
over from the synthetic V0.3.0 evaluation, not a calibrated product
decision; threshold sweep is in `threshold-sweep.json`.

## Small-sample caution

Positive counts are small, especially in held-out test (PE 3, ELF 3, Mach-O
2; Mach-O calibration 2). Warnings: `insufficient_sample` flags groups with
fewer than 3 positives or negatives. Pairs are correlated within projects, so
raw counts and AUC are descriptive only; no naive pair-level confidence
interval is claimed and rates should not be generalized as population error
estimates.

## Exact identity

Exact identity is evaluated separately from structural similarity:
`exact-identity.json` copies `controlled_o2` to a different path containing
spaces and Unicode characters, confirms exact-identical status and score 1.0,
path-independent comparison ID, and Graph evidence confidence `CONFIRMED`.
Structural similarity remains `UNVERIFIED`.
