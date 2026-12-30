# V0.3.2 Pre-Fix Baseline Reproduction

Captured on the unmodified V0.3.1/V0.3.0 engine before any V0.3.2 production
source change. See `git-state-before.txt` and the logs
`../logs/baseline-build.log`, `../logs/baseline-run.log`.

| Issue | Baseline result on unmodified engine | Evidence |
|---|---|---|
| A. Empty-surface fallback | 36 fixture inputs -> 30 indexed, 6 excluded; 196 candidate pairs (legacy cap-unbounded); high-score >= 0.75 pairs 107/107 recalled; zero-section pair candidate via bounded fallback tokens; max candidate-token count bounded | `A-empty-surface.json`, `A-fixture-search.json` |
| B. Real corpus candidate filtering | 83 files; 1,291 same-format comparable pairs; 1,291 candidates; candidate recall 100%; **reduction 0%**; 0 skipped pairs. Top document-frequency tokens are standard section names/descriptors (`name:.data` 71, `name:.text` 71, `desc:.bss...` 61, `name:.bss` 61) | `B-real-candidate-filtering.json`, `B-real-search-min0-limit1000.json` |
| C. Candidate cap 50 | 50 candidates/evaluated; `pairs_truncated=true`, `matches_truncated=true`; **1,241 pairs unexamined**, including **36/36 same-origin variants** and **4/4 high-score pairs**; only aggregate flags existed, no cursor or missing-pair identities | `C-cap-50.json`, `C-cap-50-search-result.json` |
| D. Content > 1 MiB | 1.5 MiB section; 128-byte edit at 1,200 KiB: `content_truncated=true`, `content_similarity=1.0`, `overall_score=1.0`, `exact_identical=false`; only 1,048,576 section bytes read/streamed | `D-content-tail.json`, `D-tail-comparison.json`, `D-inside-comparison.json` |

Additional pre-fix offline candidate-strategy simulation (using V0.3.1 engine
fingerprints/tokens before v2) is stored in
`candidate-strategy-simulation-pre-v2.json`: legacy token strategies give 0%
reduction; rare evidence tokens (within-format df <= max(3, ceil(25% of format
files))) + structural profile + incomplete-surface safety bucket gave 622
candidates (51.8% reduction) with 36/36 same-origin and 107/107 high-score
recall in that pre-v2 run. The shipped v2 filter is more conservative because
full/sampled-content coverage and updated content chunk distributions are
included in the incomplete-surface safety bucket; post-fix results are in
`../corpus-search/candidate-results/`.
