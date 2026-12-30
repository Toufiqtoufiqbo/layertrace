# V0.2.4 Corpus Quality and Management

## Preservation and manifests

- Original V0.2.3 corpus (`fuzz/corpus/<target>/`) was **not modified** and was
  never passed as the output directory to the extended fuzzer. Manifest:
  `original-manifest.sha256` (11,490 entries, 20,435,015 bytes). Re-hashing
  after the extended campaign found **0 mismatches / 0 missing**.
- Extended campaign used fresh copies under
  `artifacts/v0.2.4-fuzzing-integrity/fuzz/<target>/corpus/`. Manifest of all
  extended entries: `extended-manifest.sha256` (28,769 entries,
  40,813,898 bytes). New-entry manifest: `new-manifest.sha256` (17,279
  entries, 20,378,883 bytes).
- All 22 seeds under `fuzz/seeds/` match `checksums/seeds-before.sha256`;
  every seed's filename and SHA-256 are present in the extended corpus for its
  target (3+3+2+3+3+3+5 = 22/22).
- Original corpus per-target files/bytes: pe 2,026/1,094,716; elf
  1,712/346,989; macho 1,563/169,211; layer-engine 1,775/206,240;
  zip_consistency 534/400,664; report_parsing 1,911/1,508,892; graph
  1,969/16,708,303.

## Per-target quality comparison

| Target | Original files / bytes | Extended files / bytes | New entries / bytes | Missing original | Zero-length | Files <4 B | Duplicate SHA-256 groups (extra files) | Seeds present |
|---|---|---|---|---|---|---|---|---|
| pe | 2,026 / 1,094,716 | 4,158 / 2,120,155 | 2,132 / 1,025,439 | 0 | 0 | 6 | 0 (0) | 3/3 |
| elf | 1,712 / 346,989 | 4,136 / 857,542 | 2,424 / 510,553 | 0 | 0 | 11 | 0 (0) | 3/3 |
| macho | 1,563 / 169,211 | 3,588 / 527,090 | 2,025 / 357,879 | 0 | 0 | 14 | 0 (0) | 2/2 |
| layer-engine | 1,775 / 206,240 | 4,236 / 784,207 | 2,461 / 577,967 | 0 | 0 | 20 | 0 (0) | 3/3 |
| zip_consistency | 534 / 400,664 | 1,107 / 1,027,971 | 573 / 627,307 | 0 | 0 | 3 | 0 (0) | 3/3 |
| report_parsing | 1,911 / 1,508,892 | 6,003 / 3,287,847 | 4,092 / 1,778,955 | 0 | 0 | 53 | 0 (0) | 3/3 |
| graph | 1,969 / 16,708,303 | 5,541 / 32,209,086 | 3,572 / 15,500,783 | 0 | 0 | 65 | 0 (0) | 5/5 |
| **Total** | **11,490 / 20,435,015** | **28,769 / 40,813,898** | **17,279 / 20,378,883** | **0** | **0** | **172** | **0 (0)** | **22/22** |

Extension: `corpus-comparison.json`; duplicate detail per target (all zero):
`duplicates-<target>.txt`.

### Duplicate / malformed / redundant assessment

- **Exact duplicate content by SHA-256:** zero in the original V0.2.3 corpus
  (all 11,490 unique) and zero in the extended corpus (all 28,769 unique; new
  entries by name and by content hash are identical counts). No duplicate
  removal was needed or performed.
- **Malformed inputs:** mutated corpus entries are intentionally often
  malformed for parser error-path coverage (e.g., truncated headers, bad JSON,
  invalid ZIP structures); they are retained. No zero-byte files exist.
  Structurally degenerate tiny files (<4 bytes) are listed by count above
  (172 total) and retained; sizes range 1..max-seed-length per target.
- **New-coverage inputs:** all 17,279 new files were written by libFuzzer's
  corpus writer during the extended campaign (libFuzzer retains only units
  that add new features/coverage at the time they are found). They are kept
  separate from the original corpus under the V0.2.4 working copies.
- **Coverage-redundant inputs:** no exact duplicates exist, but merge-based
  minimization identifies many units that are not needed to preserve the
  observed feature set (see below). They were **not removed** from either the
  original or extended corpus.

## Corpus minimization test on copies

`cargo-fuzz 0.13.2` supports `cmin` (`cargo fuzz cmin --help` exits 0; output
saved in `../audit/cargo-fuzz-cmin-help.txt`; `minimize` is not a subcommand).
Direct `cargo fuzz cmin -s none zip_consistency <copy>` exited 0 but produced
an **empty minimised copy** because libFuzzer's merge child spawn splits paths
containing spaces in the project path (`C:\Users\Rahim\Documents\Default
Project\...`); evidence: `cmin-zip_consistency.log`
(`GetFileAttributesA() failed for "Project\layertrace\fuzz\artifacts\zip_consistency\"`).
The original and extended corpora were unaffected; only a disposable copy was
emptied. This is a cargo-fuzz/libFuzzer path-with-spaces tooling limitation on
this host.

Minimization was therefore performed on fresh copies with the equivalent
libFuzzer `-merge=1` operation using a no-space temporary copy of each built
target binary and relative paths (same underlying operation cargo-fuzz cmin
wraps). Each target has `input-copy` (copy of extended corpus) and `minimized`
output; merge logs are `minimization-<target>.log`. Failed path attempts from
the first invocation are preserved in `minimization-attempt1/` (not production
data). Results: `minimization-results.json`, `minimization-ranges.json`,
`minimization-ranges.log`, `minimization-summary.log`.

| Target | Merge exit | Before files / bytes | Minimized files / bytes | File ratio | Byte ratio | Coverage/features before (5-run range) | Coverage/features after minimized (5-run range) | Assessment |
|---|---|---|---|---|---|---|---|---|
| pe | 0 | 4,158 / 2,120,155 | 862 / 587,064 | 0.2073 | 0.2769 | cov 765, ft 3,624 (stable) | cov 765, ft 3,624 (stable) | retains exactly; smaller copy useful |
| elf | 0 | 4,136 / 857,542 | 777 / 243,455 | 0.1879 | 0.2839 | cov 645, ft 3,196 (stable) | cov 645, ft 3,196 (stable) | retains exactly; smaller copy useful |
| macho | 0 | 3,588 / 527,090 | 620 / 200,431 | 0.1728 | 0.3803 | cov 476, ft 2,129 (stable) | cov 476, ft 2,129 (stable) | retains exactly; smaller copy useful |
| layer-engine | 0 | 4,236 / 784,207 | 1,902 / 437,890 | 0.4490 | 0.5584 | cov 2,188-2,191, ft 11,584-11,594 | cov 2,187-2,190, ft 11,580-11,590 | jitter overlap, but minimized max 1 PC / several ft lower: **not proven equivalent; keep original** |
| zip_consistency | 0 | 1,107 / 1,027,971 | 334 / 305,760 | 0.3017 | 0.2974 | cov 434, ft 2,051 (stable) | cov 434, ft 2,051 (stable) | retains exactly; smaller copy useful |
| report_parsing | 0 | 6,003 / 3,287,847 | 1,904 / 987,445 | 0.3172 | 0.3003 | cov 3,530, ft 6,942-6,943 | cov 3,530, ft 6,940-6,942 | PC coverage exact; feature count 1-3 lower: **keep original pending longer validation** |
| graph | 0 | 5,541 / 32,209,086 | 1,952 / 10,957,071 | 0.3523 | 0.3402 | cov 6,520, ft 19,397-19,401 | cov 6,520, ft 19,389-19,394 | PC coverage exact; feature count 3-12 lower: **keep original pending longer validation** |

Reproducibility observation: single-input runs are stable and synthetic
harness results are identical across runs/rebuilds. For large multi-file
production corpora, libFuzzer's `INITED cov/ft` values show small process-to-
process variation (e.g., layer-engine cov 2,188-2,191, report_parsing ft
6,942-6,943, graph ft 19,397-19,401 for the same corpus), even with `-seed=1`
and `-shuffle=0`. The exact root cause was not isolated in this phase; it is
recorded as an observed limitation (possible target/hash-map iteration
nondeterminism or corpus-order effects). Minimized copies are retained only as
measurement artifacts and were **not** substituted for the original or
extended corpus.

No inputs were deleted because they looked redundant, and no production or
original corpus was overwritten.
