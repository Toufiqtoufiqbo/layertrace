# V0.2.5 Final Integrity Check

Captured: 2026-12-18T09:42:29.7803959-08:00

Overall: **VERIFIED** - mismatches=0 missing=0 malformed=0

| Scope | Manifest | Entries | Mismatches | Missing | Malformed |
|---|---|---:|---:|---:|---:|
| protected | artifacts\v0.2.5-coverage-verification\checksums\protected-before.sha256 | 12 | 0 | 0 | 0 |
| seeds | artifacts\v0.2.5-coverage-verification\checksums\seeds-before.sha256 | 22 | 0 | 0 | 0 |
| reports_v021_v024 | artifacts\v0.2.5-coverage-verification\checksums\reports-before.sha256 | 5 | 0 | 0 | 0 |
| fuzz_binaries | artifacts\v0.2.5-coverage-verification\checksums\fuzz-binaries-before.sha256 | 7 | 0 | 0 | 0 |
| v023_tools_and_patches | artifacts\v0.2.5-coverage-verification\checksums\v023-tools-before.sha256 | 92 | 0 | 0 | 0 |
| original_corpus_v023 | artifacts\v0.2.5-coverage-verification\corpus\manifests\original-v023.sha256 | 11490 | 0 | 0 | 0 |
| extended_corpus_v024 | artifacts\v0.2.5-coverage-verification\corpus\manifests\extended-v024.sha256 | 28769 | 0 | 0 | 0 |

| Git / staging check | Result |
|---|---|
| Branch unchanged (feature/v0.2-evidence-graph) | True |
| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | True |
| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | True |
| Tracked diff --stat unchanged from pre-state | True |
| New V0.2.5 report present | True |
| Original corpus disk files (11490) == manifest entries (11490) | True |
| Extended corpus disk files (28769) == manifest entries (28769) | True |

Pre-state artifacts: `git-state-before.txt`, `protected-before.sha256`, `seeds-before.sha256`, `reports-before.sha256`, `fuzz-binaries-before.sha256`, `v023-tools-before.sha256`, and the original/extended corpus manifests under `corpus/manifests/`.
