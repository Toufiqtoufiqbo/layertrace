# V0.3.2 Evidence Graph Provenance

`graph/graph-integration-v032.json` records 7 graph cases, all passed:

- Existing node types only (`ARTIFACT`, `EVIDENCE`, `BINARY_FINDING` with
  existing `INDICATOR` type + `finding_subtype`) and existing relationship
  types (`ANALYZED_BY`, `LOCATED_IN`, `SUPPORTED_BY`, `REFERENCES`) via the
  additive `GraphBuilder::build_with_similarity_facts`; no graph schema or enum
  changes.
- Exact byte identity (same SHA-256 + size) stays `CONFIRMED`; structural
  similarity evidence and comparison findings stay `UNVERIFIED`.
- No attribution or malware-family keys/claims; no sealed `CaseReport` schema or
  sealing change; similarity graphs are standalone documents not embedded in
  sealed reports.
- Comparison/finding/evidence provenance records include comparison id,
  algorithm and fingerprint versions, component scores, availability signature,
  content coverage status/scope/fully-examined flag/disclosure, and
  `sampled_score_hides_byte_difference`.
- Corpus graphs built from V0.3.2 results include per-comparison-finding
  metadata: `corpus_snapshot_id`, `corpus_query_id`, `corpus_search_mode`,
  `corpus_search_status` (`COMPLETE`/`PARTIAL`), `corpus_complete_search`,
  `corpus_candidate_basis`, `corpus_candidate_filter_version`,
  `corpus_pairs_unexamined`, `corpus_continuation_available`,
  `corpus_page_number`. The corpus result document remains the authoritative
  record for zero-match/partial pages (no extra graph nodes were added, to
  preserve existing node-count semantics).
- Determinism: repeated graph build equal; comparison id/graph equal under
  A/B argument swap; export roundtrip revalidates.
- Legacy V0.3.0 v1 comparison and corpus documents still parse, validate and
  build valid graphs; legacy records report unspecified coverage/accounting
  rather than implying completeness.
- Case id for new corpus graphs uses a v2 domain material including search
  identity/page; legacy documents keep the v1 case material.
