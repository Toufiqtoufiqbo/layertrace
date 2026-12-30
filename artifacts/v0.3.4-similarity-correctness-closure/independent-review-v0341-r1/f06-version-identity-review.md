# F-06 Filter v4 Identity and Historical Compatibility — Independent Review

Reviewed: `crates/similarity/src/corpus.rs` constants, `SearchMode::candidate_basis`,
query identity, `validate_corpus_result`, `snapshot.rs` version binding,
`apps/layertrace-cli/src/similarity_cli.rs`, and independent CLI runs in
`validation/` + `historical-compatibility-results.json`.

## Version and basis metadata

- Production constant `CANDIDATE_FILTER_VERSION = "layertrace.candidate-filter.v4"`.
- `SearchMode::Indexed | Bounded => candidate_basis = "INDEXED_V4_EVIDENCE_BLOCKS"`.
- Complete mode unchanged: `ALL_SAME_FORMAT_PAIRS` /
  `layertrace.candidate-filter.complete.v1`.
- Independent CLI v4 results:
  - real indexed: `mode=INDEXED`, `candidate_basis=INDEXED_V4_EVIDENCE_BLOCKS`,
    `candidate_filter_version=layertrace.candidate-filter.v4`,
    `complete_search=true`, `exhaustive_search=false`, 820 candidates / 820
    evaluated / 471 skipped, `candidate_work_units=780656`,
    `candidate_work_budget=100000000`, work exhausted=false.
  - real complete: `ALL_SAME_FORMAT_PAIRS`,
    `complete_search=true`, `exhaustive_search=true`, 1,291 pairs, work units 0.
- No v4 result carries the old `INDEXED_V2_EVIDENCE_BLOCKS` label.

## Historical result validation

`validate_corpus_result` accepts only valid (filter, basis) pairs:

- Indexed/Bounded v4 ↔ `INDEXED_V4_EVIDENCE_BLOCKS`;
- Indexed/Bounded v3 or v2 ↔ `INDEXED_V2_EVIDENCE_BLOCKS`;
- Complete ↔ `ALL_SAME_FORMAT_PAIRS` + complete enumeration version.

Any cross-pairing (e.g., v3 filter + V4 basis) is rejected; unit test
`f06_candidate_basis_filter_identity_and_exhaustive_metadata` verifies both
historical acceptance and mismatched rejection. Independent CLI report checks
on the archived V0.3.2 and V0.3.3 corpus result seeds returned exit 0
(`validation/report-corpus-v032-indexed-page.json.log`,
`validation/report-corpus-v033-indexed-snapshot-page1.json.log`); workspace
`similarity_cli_v032` 3/3, `similarity_cli_v033` 4/4 passed.

`exhaustive_search` is `Some(true)` only for fully evaluated COMPLETE,
`Some(false)` for INDEXED/BOUNDED and partial COMPLETE, and absent (`None`)
when deserializing historical documents; validation enforces consistency only
when present. `complete_search` retains declared-basis semantics (candidate
basis for INDEXED), clearly accompanied by `exhaustive_search` and skipped
counts; this resolves the prior naming ambiguity without breaking old reports.

## Query / Snapshot / Cursor identity

- Query identity includes `mode`, `candidate_basis`, `candidate_filter`
  (v4), `snapshot_id`, min_score, algorithm, fingerprint and limits.
- Snapshot payload validation requires exact current
  `CANDIDATE_FILTER_VERSION` v4; `INDEXED_V4` basis is not stored in payload but
  query identity binds it. Profile version remains v2 (unchanged profile key
  algorithm).
- Independent CLI evidence (`historical-compatibility-results.json`):
  1. New v4 snapshot on real corpus: CREATED exit 0 (116.27 s), REUSED exit 0
     (36.14 s), 15,545,916 B, payload filter version v4 verified.
  2. Old v2 snapshot: exit 4 `INVALID_SNAPSHOT ... version mismatch`;
     SHA-256 `13493b84…` before == after (preserved, not overwritten).
  3. Old v3 snapshot (hash `926bb740…`): exit 4 version mismatch; hash before ==
     after (preserved).
  4. Archived v3 cursor token replayed against v4 snapshot: exit 4
     `INVALID_CURSOR: cursor is bound to a different search mode, threshold,
     filter version or limits`; not converted to v4.
  5. Memory budget 1: exit 6 explicit.
- SHA-256 remains unkeyed, not a MAC/authentication; symlink CLI probe remains
  **NOT TESTED** (elevation); concurrent access unsupported/untested.

## Assessment

**PASS** for version/basis identity, operational cache isolation and historical
read compatibility. `exhaustive_search` reflects actual mode/search behavior;
no contradicting output found.
