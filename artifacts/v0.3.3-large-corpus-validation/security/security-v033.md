# V0.3.3 Snapshot/Cache Security Evidence

Cases: **10** - passed **10**, failed **0** - all_passed=**True**

| Case | Passed | Exit | Expected | Error class |
|---|---|---:|---:|---|
| header_declared_payload_len_mismatch_rejected_before_allocation | True | 4 | 4 | INVALID_SNAPSHOT |
| header_noncanonical_integer_rejected | True | 4 | 4 | INVALID_SNAPSHOT |
| unsupported_header_and_payload_schema_versions_rejected | True | 4 | 4 | INVALID_SNAPSHOT |
| payload_hash_mismatch_trailing_bytes_rejected_and_not_overwritten | True | 4 | 4 | INVALID_SNAPSHOT |
| payload_path_traversal_label_rejected_no_file_escape | True | 4 | 4 | INVALID_SNAPSHOT |
| oversized_snapshot_rejected_before_payload_read | True | 6 | 6 | LIMIT_EXCEEDED |
| foreign_corpus_snapshot_under_expected_name_rejected_not_overwritten | True | 4 | 4 | OTHER |
| hardlinked_user_file_not_overwritten | True | 4 | 4 | OTHER |
| snapshot_location_inside_corpus_and_file_target_rejected | True | 4 | 4 | INVALID_SNAPSHOT |
| orphan_temp_cleanup_only_old_engine_owned_regular_files | True | 0 | 0 | OTHER |

## Residual Limitations

- Snapshot/cursor integrity uses unkeyed SHA-256 digests, not a keyed MAC/signature. An attacker with the same-user filesystem write permission could rewrite a snapshot with recomputed self-consistent hashes/digests; this would still be constrained by schema/semantic/corpus-key checks but is not cryptographically authenticated. OS-level file permissions/ACLs remain the authentication boundary.
- Symlink guard CLI probes require OS symlink-creation privilege; if unavailable they are recorded as skipped rather than fabricated. The code audit and pure validator/fuzz tests cover declared symlink/type checks.
- Snapshot files contain file paths, fingerprints and derived metadata, not executable file bytes; they are not encrypted and may disclose relative corpus paths/fingerprints to readers with file access.
- TOCTOU between directory listing, file hashing and later reads is mitigated by re-validating snapshot/file sizes and hashes on each operation but cannot be fully eliminated for a concurrently mutated corpus; post-snapshot changes are rejected as stale.
