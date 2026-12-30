# V0.2.5 Corpus Minimization (on copies)

Fallback operation: libFuzzer `-merge=1` using a no-space copy of each target binary under `D:\v25work\bin\` and disposable corpus copies under `D:\v25work\minimization\<target>\` (`input-copy` = copy of `deep-fuzz/<target>/corpus`, `minimized` = merge output). Logs and manifests are under `corpus/minimization/`; the source deep-fuzz corpora and all original/V0.2.4 corpora were never modified or replaced.

| Target | Merge exit | Before files / bytes | Minimized files / bytes | File ratio | Byte ratio | Cov before (2 reps) | Cov after (2 reps) | Ft before (2 reps) | Ft after (2 reps) | PC exact | Source preserved | Input copy preserved |
|---|---:|---|---|---:|---:|---|---|---|---|---|---|---|
| pe | 0 | 5717 / 2964995 | 904 / 593197 | 0.1581 | 0.2001 | 773..773 | 773..773 | 3672..3672 | 3672..3672 | True | True | True |
| elf | 0 | 5804 / 1269165 | 808 / 246456 | 0.1392 | 0.1942 | 660..660 | 660..660 | 3262..3262 | 3262..3262 | True | True | True |
| macho | 0 | 4916 / 948333 | 649 / 201870 | 0.132 | 0.2129 | 487..487 | 487..487 | 2170..2170 | 2170..2170 | True | True | True |
| layer-engine | 0 | 8938 / 2161536 | 2177 / 529761 | 0.2436 | 0.2451 | 2281..2282 | 2280..2282 | 12395..12398 | 12388..12392 | False | True | True |
| zip_consistency | 0 | 1519 / 1465214 | 340 / 311694 | 0.2238 | 0.2127 | 435..435 | 435..435 | 2073..2073 | 2073..2073 | True | True | True |
| report_parsing | 0 | 15102 / 6537910 | 3337 / 1367368 | 0.221 | 0.2091 | 4280..4280 | 4280..4280 | 9384..9384 | 9382..9382 | True | True | True |
| graph | 0 | 12464 / 51130166 | 3052 / 12803605 | 0.2449 | 0.2504 | 7233..7233 | 7233..7233 | 22518..22520 | 22514..22515 | True | True | True |

Notes: `-runs=0 -seed=1 -shuffle=0` coverage/feature observations can vary slightly for large corpora; both before and after are reported as 2-rep ranges. `PC exact` means the entire observed PC-coverage range was unchanged; feature counts may differ within the observed jitter range. Minimized copies remain on `D:` as working artifacts and were not substituted for any corpus.
