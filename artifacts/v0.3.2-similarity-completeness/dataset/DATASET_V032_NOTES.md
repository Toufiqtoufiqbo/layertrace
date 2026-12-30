# V0.3.2 Dataset Notes

The preserved V0.3.1 dataset is reused without modification:

- 83 real files, 218,378,108 bytes, 19 projects, PE 35 / ELF 36 / Mach-O 12;
  samples remain outside the repository at `D:\v031-corpus\samples`.
- Splits: development 34, calibration 22, held-out test 27; project-confined,
  no leakage/duplicates (reference hash of V0.3.1 split audit recorded in
  `targeted-cases-v032.json`).
- Ground Truth 425 same-split same-format pairs unchanged: 36 same-origin
  variants, 46 same-project siblings, 125 same-structure same-toolchain
  confounders, 218 different-toolchain negatives. `ground-truth-preservation.json`
  records V0.3.1 manifest/ground-truth hashes and recomputed label counts.
- All 83 files re-fingerprinted with v2: all 217,618,550 valid declared section
  bytes examined; 72 FULL / 11 SAMPLED / 0 PARTIAL; 11 files above 4,096 unique
  chunk hashes are bottom-k SAMPLED with disclosure. See
  `dataset-fingerprints-v032.json`.
- No files were moved between splits and no held-out threshold was selected.
- Targeted evaluation cases (`targeted-cases-v032.json`) include real
  controlled-build pairs for optimization flags, gc-sections and
  stripped/unstripped (`o2` vs `o0` 0.696353; `o2` vs `os` 0.810000; `o2` vs
  `o2_gc` 0.813384; `o2` vs `o2_stripped` 0.601077) plus synthetic metadata-only,
  similar-sections/different-content, shared-imports-independent-programs,
  empty-sections and large-tail-edit cases.
- Limitation: the preserved real dataset has **no authenticated same-source
  pair compiled by two different compiler families** (controlled builds all use
  GCC 16.2.0 WinLibs). A synthetic x86 vs x64 same-section-bytes proxy is
  included for illustration only and is labeled LIMITATION; it is not compiler
  provenance evidence. Real held-out positive counts are tiny (PE 3, ELF 3,
  Mach-O 2), so threshold/ranking metrics are descriptive, not population error
  rates.
