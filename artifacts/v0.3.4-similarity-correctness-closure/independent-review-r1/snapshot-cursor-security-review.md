# Snapshot / Cursor Security Review

Scope: `crates/similarity/src/snapshot.rs`, `corpus.rs` cursor encoding/
decoding and query/snapshot identity, Revision 2 validation artifacts, and
existing snapshot/cursor tests. No snapshot/cursor code was modified during
this review.

## Version and identity binding

- Snapshot payload validation (`snapshot.rs:496-529`) requires exact match on
  `payload_schema_version`, `fingerprint_version`,
  `fingerprint_schema_version`, `normalization_version`, `algorithm_version`,
  `candidate_filter_version`, `candidate_filter_profile_version`,
  `content_coverage_model_version`, `content_sampling_policy`,
  `query_identity_contract`, `accounting_version`. Current
  `CANDIDATE_FILTER_VERSION` is v3, so a V0.3.3 v2 snapshot is rejected before
  reuse with `InvalidSnapshot`.
- Header validation (`snapshot.rs:300-390` region) validates canonical fixed
  header, decimal fields, payload length, payload SHA-256 and rejects traversal
  or empty path components in payload file records. Payload SHA-256 is verified
  before JSON deserialization; snapshot size limits are enforced before payload
  allocation. Reuse re-derives `tokens_v2`, `profile_key`,
  `incomplete_surface` from every cached fingerprint and compares to stored
  values (`snapshot.rs:476-488`).
- Query identity (`corpus.rs:1087-1110`) binds mode, candidate basis,
  candidate filter version, snapshot id, min_score micros, algorithm,
  fingerprint version and sanitized limits. Cursor decode compares snapshot id
  then query id (`corpus.rs:1017-1028`). Cursors with empty candidate basis,
  out-of-range offsets or non-canonical digests are rejected (lines 990-1056).
  `candidate_count` and `candidate_enumeration_truncated` are additionally
  compared against the recomputed current basis (`corpus.rs:1946-1952`).

## Verified Revision 2 evidence (independently re-checked)

- New v3 snapshot in `revision2-investigation/validation/snap-new/`:
  15,545,916 B, SHA-256
  `926BB740B98356EDE0C107193103913ECEEFDAB89C37076A06A677366F4B4A4D`;
  payload fields `candidate_filter_version=layertrace.candidate-filter.v3`,
  `candidate_filter_profile_version=layertrace.candidate-profile.v2`,
  `fingerprint_version=layertrace.fingerprint.v2`,
  `query_identity_contract=layertrace.similarity.cursor.query.v1`.
  Validation runs show `CREATED` then `REUSED` with 83 files verified and
  accounted peaks matching the report.
- Old v2 snapshot copied to `validation/snap-old-v2/` under the expected v3
  filename: SHA-256 equals the original V0.3.3 snapshot
  `13493B84EAEEF8629E571A7922063C92A3925F4812F9583BBFCBE32DA555673E`
  both before/after the rejected run; CLI exit 4 with
  `INVALID_SNAPSHOT ... version mismatch`; file was **not overwritten**.
- Archived V0.3.3 seed cursor replayed against the real corpus was rejected
  exit 4 (`STALE_CURSOR`, different corpus snapshot). This proves rejection of
  that archived cursor, but **does not isolate the v2→v3 query-identity
  mismatch** because the seed cursor also targets a different snapshot.
  Query-identity binding of `mode.candidate_filter_version()` is verified by
  code inspection (`corpus.rs:1103`) and by the mutated-version payload test
  `cursor_and_snapshot_reject_filter_and_fingerprint_version_mismatch`
  (which mutates version fields and checks snapshot rejection); direct replay
  of a same-snapshot V0.3.3 cursor token was not available because Revision 2
  artifacts persist only cursor hashes. Classified **VERIFIED WITH
  LIMITATIONS** (rejection path verified, not isolated token replay).
- Historical result documents: `similarity_cli_v033` (4/4) and
  `similarity_cli_v032` (3/3) passed on independent rerun; `validate_corpus_result`
  accepts v2 and v3 filter versions for saved results, while snapshot payload
  validation accepts only current v3. This preserves report compatibility
  without allowing old snapshots.

## Threat model and limitations

- Integrity digests (snapshot payload SHA-256, cursor checksum, identity
  digests) are unkeyed SHA-256, **not a MAC/signature or authentication**; a
  same-user attacker with write access can recompute self-consistent hashes.
  OS permissions/ACLs remain the authentication boundary. Not changed by this
  review.
- Snapshot path cannot be a symlink and symlink guards exist in code; the CLI
  symlink probe requires Administrator privileges and remains **NOT TESTED**
  in this environment. Standalone `cargo test` snapshot tests pass (8/8;
  cursor 5/5) but tests are not a substitute for a CLI symlink probe.
- Concurrent access to a snapshot directory is not supported/tested; no new
  locking claim is made.
- Temporary-file cleanup only removes old engine-owned regular temp names;
  hardlink/foreign file handling is covered by retained tests/evidence.
- `validate_corpus_result` accepts v2 and v3 with the same `candidate_basis`
  label `INDEXED_V2_EVIDENCE_BLOCKS`; see F-06. This is report-level labeling,
  not snapshot/cursor acceptance (snapshot validation is strict v3).
- Legacy V0.3.2 cursors without `corpus_key` remain accepted when
  snapshot/query identities match (documented compatibility caveat).

## Security Verdict

- Version binding, v2 snapshot rejection, non-overwrite, tamper/corruption
  validation and cursor identity checks: **PASS WITH LIMITATIONS** in tested
  Windows scope.
- Isolated same-snapshot old-cursor replay: **NOT TESTED** (no archived token;
  code/unit-test evidence only).
- Symlink CLI probe: **NOT TESTED** (requires elevation, disclosed).
- No claim of authenticated cache or process-level isolation.
