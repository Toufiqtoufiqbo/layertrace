# V0.3.2 Full-File Content Coverage

Fingerprint version advances from `layertrace.fingerprint.v1` to
`layertrace.fingerprint.v2`; Weighted Jaccard algorithm and weights
(`0.20/0.35/0.20/0.25`) are unchanged. Legacy v1 fingerprints are still
validated by their original digest semantics and old comparison/corpus
documents remain verifiable.

## Root cause of the 1 MiB blindness

`extract_content_chunks` consumed at most `max_content_bytes_per_file`
(default 1 MiB) in sorted-section order, decrementing a budget and stopping
once exhausted. Bytes after that budget never entered CDC, so only the first
1 MiB contributed chunk hashes. Two files identical in the first 1 MiB and
different in the tail produced identical 512-chunk sets, `content=1.0`,
`overall=1.0`, with only `content_truncated=true` as a hint.

## Chosen design: C — hybrid streaming + bounded chunk fingerprints

- Stream every valid declared section byte in **64 KiB blocks** through Gear
  CDC (min 256 / avg ~1024 / max 2048, SHA-256 truncated to 128 bits) up to
  `max_content_bytes_per_file` (default 64 MiB, hard 256 MiB, clamped to
  `max_file_size`).
- Retain deterministic bottom-k chunk hashes: default/hard
  `max_content_chunks = 4096`, O(k) memory via a bounded `BTreeSet` (no chunk
  vector proportional to file size).
- For each section, hash the examined bytes with SHA-256; sort the per-section
  digests and hash them into `examined_sections_sha256`. This detects a byte
  difference even when a sampled chunk-hash set happens to be identical.
- Explicit `content_coverage` on fingerprint raw+normalized and additive
  comparison `content_coverage`:
  - `status`: `FULL` (all section bytes + full chunk set), `SAMPLED` (all bytes
    examined, bottom-k chunk sample), `PARTIAL` (byte budget left unexamined
    ranges; `unexamined_ranges` sample bounded to 16 + total count), `NONE`
    (no valid section bytes; content unavailable, `score: null`), plus
    `NOT_EVALUATED` for format mismatch and legacy-v1-as-reported statuses when
    comparing legacy fingerprints.
  - bytes available/examined/unexamined + coverage micros, chunk occurrences /
    retained / retention status, sampling policy, examined-section digest.
  - comparison `fully_examined_content`, `content_similarity_scope`,
    `sampled_score_hides_byte_difference`, and deterministic `disclosure`
    (also appended to summary/limitations; CLI human output prints them).
- Content score `1.0` is never presented as full-content identity when coverage
  is `SAMPLED`/`PARTIAL`: if sampled chunks score 1.0 while examined digests
  differ, `sampled_score_hides_byte_difference=true` and disclosure contains a
  WARNING; if partial, the summary/limitations/disclosure state the score is
  limited to the examined prefix with unexamined ranges and is "not the full
  file". `null` (unavailable) remains distinct from `0.0` (measured zero
  overlap, e.g. short differing sections).

## Design comparison summary (`streaming-tests/design-comparison.json`)

| Design | Full-byte coverage | 8 MiB tail edit | Memory | Verdict |
|---|---|---|---|---|
| A streaming full-section chunking (retain all hashes) | yes | full Jaccard 0.999470 (detected) | 7,545 unique chunks; reported estimate 301,800 B hash set per file (scales O(bytes)) | more memory for large files |
| B deterministic distributed windows (start/mid/end 64 KiB) | no | **not detected** for edit at 1,200 KiB of 1.5 MiB (falls between windows) | constant ~192 KiB read | rejected: deterministic blind spots reproduce false completeness |
| C hybrid streaming + bounded bottom-k + byte digest + coverage | yes (up to explicit byte budget) | 1.5 MiB tail edit detected by content score 0.998572 FULL; 8 MiB tail edit content 0.999024 SAMPLED; byte digest catches any sampled 1.0 case | O(4096) hashes + 2 KiB chunk buffer + 64 KiB block; reported 8 MiB working estimate 231,424 B; parser still buffers file up to `max_file_size` | **chosen** |

Streaming block CDC matches a single-slice reference chunker exactly on the
1.5 MiB test (`cdc_streaming_blocks_equal_single_slice_custom_chunker=true`).
8 MiB fingerprint: ~288–307 ms (26.0–27.7 MiB/s) on this host.

## Ten critical regression cases (`tail-modification-tests/required-regression-cases.json`)

All are 1.5–3 MiB synthetic PE sections compared under default limits unless
noted. Every modified case is detected (content score < 1.0 for cases 1–8; all
are `FULL`, `fully_examined_content=true`, no false full claims).

| Case | Content score | Overall | Coverage | Notes |
|---|---:|---:|---|---|
| 01 edit first 1 KiB | 0.998572 | 0.999643 | FULL | 32 B flip at 512 |
| 02 edit before 1 MiB end | 0.998572 | 0.999643 | FULL | 256 B before 1 MiB |
| 03 edit just after 1 MiB | 0.998572 | 0.999643 | FULL | baseline-D region now detected |
| 04 edit middle of 3 MiB | 0.999293 | 0.999823 | FULL | 64 B at 1.5 MiB |
| 05 edit near end of 3 MiB | 0.999293 | 0.999823 | FULL | 64 B 256 B before end |
| 06 edit different section | 0.991632 | 0.997908 | FULL | `.rdata` edited, `.text` same |
| 07 insert 512 B middle | 0.997860 | 0.999465 | FULL | CDC resynchronizes locally |
| 08 delete 256 B middle | 0.998572 | 0.999643 | FULL | local resync |
| 09 large repetitive 2 MiB | 0.777778 | 0.944445 | FULL | 4 KiB block repeated, 64 B tail edit |
| 10 short sections 100 B different | 0.000000 | 0.750000 | FULL | one chunk each; `0.0` ≠ `null` |

Note: single small edits in large full-chunk sets produce scores close to 1.0
(e.g. one changed chunk among ~1,400) even though the edit is detected and
coverage is FULL. This is a property of set Jaccard over chunk hashes, not a
completeness gap; ranking/interpretation must use component detail and
coverage.

## Baseline D under an explicit 1 MiB budget

With `max_content_bytes_per_file = 1 MiB` on the 1.5 MiB tail-edit pair:
`content_score=1.0` (identical prefix chunks), but `status=PARTIAL`,
`fully_examined_content=false`, `bytes_examined=1,048,576`,
`bytes_unexamined=524,288`, one unexamined range of 524,288 bytes, and
disclosure states "only part ... unexamined byte ranges are listed ...
not the full file" plus "content score 1.0 is limited to the reported coverage
scope and is not a full-content identity claim." Summary contains
`content_coverage=PARTIAL (fully_examined_content=false ...)`.

## Large files (`large-file-tests/large-8mib-results.json`)

8 MiB section: all 8,388,608 section bytes examined; 7,545 chunk occurrences;
4,096 retained -> `SAMPLED`, `BOTTOM_K_SAMPLED`, `fully_examined_content=false`.
Head/middle/tail 64 B edits all produce content < 1.0 (0.999512 / 0.999512 /
0.999024) while remaining `SAMPLED`; if a future sampled case returned 1.0 the
examined-section digest difference would set `sampled_score_hides_byte_difference`
and the disclosure warning.

## Real dataset coverage (V0.3.1 83 files, 218,378,108 bytes)

All **217,618,550** valid declared section bytes were examined across all 83
files (default `max_content_bytes_per_file=64 MiB`): 72 `FULL`, 11 `SAMPLED`
(>4096 unique chunks), 0 `PARTIAL`; no file was skipped for size.
`dataset/dataset-fingerprints-v032.json` records per-file coverage. Overlay /
non-section bytes remain outside the declared-section content scope (existing
semantics, explicitly named `valid_declared_section_ranges`).

## Resource / compatibility notes

- Defaults changed in v2: `max_content_bytes_per_file` 1 MiB -> 64 MiB;
  `max_content_chunks` 512 -> 4096; elapsed real fingerprint load 8,333 ms
  (warm harness) vs V0.3.1 12,824 ms warm for its 1 MiB-limited v1 pipeline
  (different token volume; single-host comparison).
- Hard caps: content bytes 256 MiB, chunks 4096, file size 256 MiB. Content
  processing is bounded, but the existing binary parser still buffers each file
  up to `max_file_size`; this is documented as a limitation rather than claimed
  as whole-file streaming from disk.
- Every `unexamined_ranges` sample is bounded to 16 ranges plus exact count and
  truncation flag; full list is not stored to avoid unbounded memory.
