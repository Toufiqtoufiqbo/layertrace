# V0.3.3 CLI Reliability Evidence

Cases: **26** - passed **26**, failed **0** - all_passed=**True**

| Case | Passed | Exit | Expected | Error class |
|---|---|---:|---:|---|
| snapshot_create_saved_cursor_full_pagination | True | 0 | 0 | OTHER |
| legacy_v032_cursor_without_corpus_key_resumes | True | 0 | 0 | OTHER |
| cross_root_cursor_binding_new_rejected_legacy_caveat | True | 0 | 4 | OTHER |
| repeat_page_deterministic_reused | True | 0 | 0 | OTHER |
| cursor_page_size_change_allowed | True | 0 | 0 | OTHER |
| cursor_wrong_mode_rejected | True | 4 | 4 | INVALID_CURSOR |
| cursor_changed_min_score_rejected | True | 4 | 4 | INVALID_CURSOR |
| cursor_tamper_empty_malformed_rejected | True | 4 | 4 | INVALID_CURSOR |
| changed_corpus_snapshot_stale_refresh_reused | True | 4 | 4 | STALE_SNAPSHOT |
| stale_cursor_after_corpus_change_exit_4 | True | 4 | 4 | STALE_CURSOR |
| added_or_deleted_file_makes_snapshot_stale | True | 4 | 4 | STALE_SNAPSHOT |
| corrupt_snapshot_rejected_never_overwritten | True | 4 | 4 | INVALID_SNAPSHOT |
| corrupt_header_and_truncated_snapshot_rejected | True | 4 | 4 | INVALID_SNAPSHOT |
| incompatible_snapshot_schema_rejected | True | 4 | 4 | INVALID_SNAPSHOT |
| snapshot_expiry_rejected_and_removed | True | 4 | 4 | SNAPSHOT_EXPIRED |
| snapshot_location_inside_corpus_and_file_rejected | True | 4 | 4 | INVALID_SNAPSHOT |
| low_memory_budget_rejected_and_releases | True | 6 | 6 | MEMORY_BUDGET_EXCEEDED |
| snapshot_max_bytes_limit_explicit | True | 6 | 6 | LIMIT_EXCEEDED |
| timeout_exit_6_explicit | True | 6 | 6 | TIMEOUT |
| partial_bounded_exit_2_with_continuation | True | 2 | 2 | OTHER |
| saved_partial_report_exit_2 | True | 2 | 2 | OTHER |
| display_truncation_complete_search_exit_0 | True | 0 | 0 | OTHER |
| unsupported_input_exit_7 | True | 7 | 7 | UNSUPPORTED_FORMAT |
| malformed_input_exit_7 | True | 7 | 7 | MALFORMED_BINARY |
| permissions_locked_input_exit_1 | True | 1 | 1 | IO_ERROR |
| permissions_locked_snapshot_exit_1 | True | 1 | 1 | IO_ERROR |

## Exit Code Policy

| Exit | Meaning |
|---|---|
| 0 | success: complete search (possibly display page of a complete search) |
| 1 | general/internal error, I/O or permission/sharing failure |
| 2 | valid partial search result/report with unexamined candidate pairs and explicit continuation |
| 3 | case not found (non-similarity commands) |
| 4 | verification failed: invalid/stale cursor, invalid/stale/expired snapshot, invalid saved result |
| 5 | analyzer analysis timeout (non-similarity command) |
| 6 | resource limit, accounted memory budget, snapshot size limit, or similarity wall-clock timeout |
| 7 | unsupported or malformed input |
