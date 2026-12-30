# ADR-007 — Deterministic Ordering, Identity, and Deduplication

**Status:** Proposed
**Decision area:** deterministic ordering/identity/dedup (decision 8).

## Context

Findings/evidence/graph must be reproducible; HashMap iteration, filesystem order, floats, timestamps, paths, and parallel scheduling can break determinism. Existing evidence IDs use content hashing; graph uses canonical domain-separated `nd-`/`ed-` SHA-256 IDs and sorted arrays; similarity uses BTreeMap/BTreeSet and deterministic sort.

## Options considered

1. Rely on insertion/input/scan order and HashMap — rejected; non-reproducible across filesystems/runs.
2. Sort only final report by rule/artifact while evidence/condition order remains unstable — rejected; IDs/evidence/DB/JSON still unstable.
3. Full canonical ordering + content-derived IDs + explicit dedup identity + BTree/data-only evaluation — **Selected**.

## Selected option

- Evaluate artifacts sorted by `artifact_sha256`; rules by `(rule_id, rule_version)`; condition leaves by deterministic declaration path; no short-circuit in normal evaluation; no parallel evaluation in MVP.
- Evidence drafts recorded in fixed order and deduplicated by content-derived `EvidenceRecord.evidence_id`; identical feature observation reuses same ID; no duplicate graph evidence nodes.
- Finding identity/dedup key `(artifact_sha256, rule_id, rule_version, rule_set_version, engine_version)`; `finding_id = df- + SHA-256(domain-separated canonical fields excluding finding_id)`; include condition results/evidence IDs/versions; exclude timestamps/paths/case IDs/elapsed/floats; status ordering fixed.
- Sorting: findings `(artifact_sha256, rule_id, rule_version, status_rank, finding_id)`; rule summaries `(rule_id, rule_version)`; diagnostics `(rule_id, rule_version, code, field_path)`; evidence IDs/condition evidence references sorted unique; `not_evaluated` deterministic sequence sample + exact counts.
- No merging findings across artifacts/evidence merely by rule ID; conflicting duplicate rules rejected; identical duplicate findings collapsed.
- Floats quantized to integers (entropy scaled ×10,000); canonical JSON ordered structs/BTreeMap; partial/deadline prefix deterministic in evaluation order; work/memory stops deterministic; wall-clock deadline timing-dependent but explicit PARTIAL/prefix.

## Rejected alternatives / consequences / risks

- Insertion-order/HashMap: non-deterministic; rejected.
- Parallel evaluation without canonical merge: rejected for MVP; future parallelization requires deterministic ordering/merge/evidence order and tests.
- Content-derived IDs cause changes when versions/conditions/evidence change; that is intended and versioned. Risk of accidental field inclusion (path/time/float) mitigated by canonical field whitelist/tests, and paths/time remain outside detection payload.

## Revisit conditions

- Revisit only if parallel evaluation/batching is introduced with a deterministic merge invariant and tests; never use nondeterministic ordering to improve performance.
