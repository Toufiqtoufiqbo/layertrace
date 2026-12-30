# ADR-001 — Detection Engine Placement

**Status:** Proposed (accepted for architecture review; implementation not started)
**Decision area:** where the deterministic detection engine lives in the workspace.

## Context

Current workspace crates are split by responsibility:

- `layertrace-core` shared primitives;
- `layertrace-file-intelligence` content classification;
- `layertrace-binary-analysis` PE/ELF/Mach-O static parsing;
- `layertrace-layer-engine` extraction/decoding;
- `layertrace-evidence` ledger;
- `layertrace-investigation-graph` neutral graph;
- `layertrace-reporting` serialization/signing;
- `layertrace-similarity` a separate deterministic engine that consumes `binary-analysis` and integrates with graph through neutral facts;
- `layertrace-analyzer` case orchestration and bridges;
- `layertrace-cli` user interface and process supervision.

The detection engine must consume existing parser outputs, stay deterministic/testable, not contaminate parsers, and not create circular dependencies. Detection needs no filesystem/case persistence; its inputs are `BinaryAnalysis` facts and rule specs; its outputs are `DetectionFinding`/`DetectionReport` structures. The analyzer owns evidence recording, case report sealing, and graph embedding.

## Options considered

1. **New crate `layertrace-detection` (Proposed)**, depending only on `layertrace-core` + `layertrace-binary-analysis` (+ existing workspace `serde`/`thiserror`), invoked by analyzer; analyzer bridges its results to evidence/graph/report. (Recommendation.)
2. New module inside `layertrace-analyzer`: no new crate, but mixes pure rule evaluation with filesystem/case orchestration, grows an already 2.7k-line crate, and makes rule/evaluator testing depend on analyzer context; also encourages detection->evidence/graph coupling.
3. New module inside `layertrace-binary-analysis`: violates “parsing must not depend on detection”; parser would own rule semantics/result schema and could be pulled into similarity/fingerprint dependencies.
4. Internal standalone service/microservice: unnecessary process boundary, IPC/state/serialization complexity for a solo maintainer; contradicts no-uncontrolled-expansion.
5. Module in `layertrace-similarity`: couples detection to similarity, conflates work budgets/results, and wrongly encourages similarity score as verdict.

## Selected option

**Option 1: new crate `layertrace-detection`** (package `layertrace-detection`, proposed directory `crates/detection/`).

Dependency direction:

```text
layertrace-core + layertrace-binary-analysis
                 ↓
        layertrace-detection (pure rule/feature/evaluator)
                 ↓
        layertrace-analyzer (bridges to evidence/graph/report)
```

`layertrace-detection` must not depend on `analyzer`, `evidence`, `investigation-graph`, `reporting`, `similarity`, or CLI. `layertrace-analyzer` adds it as a dependency in a future implementation phase (not now). CLI calls analyzer/library, never detection rule logic directly.

## Rejected alternatives and reasoning

- Module in analyzer/binary-analysis/similarity: rejected as above; the codebase already establishes separate engine crates (`similarity`) with neutral graph facts and analyzer bridges, and similar separation keeps parser/similarity engines independent.
- Service/microservice/plugin framework: rejected because there is no multi-process/streaming requirement, no external rule authoring need for MVP, and it would add operational failure modes a solo maintainer cannot justify.

## Consequences

- Future implementation must update workspace `Cargo.toml`, add `crates/detection`, and wire analyzer dependency; this does not happen in the architecture phase.
- Detection crate can be compiled/tested/fuzzed independently with deterministic pure inputs; analyzer owns evidence/graph/report integration.
- Feature extraction from `BinaryAnalysis` is owned by detection (`ADR-009`), while parsing stays in `binary-analysis`.
- Slight workspace crate proliferation is justified by clear dependency boundaries and independent engine testing; no external dependencies needed beyond existing workspace crates.

## Risks

- New crate could be seen as unnecessary if detection stays tiny; revisit if the complete engine fits in <300 lines and has no independent API/fuzz/test needs.
- Analyzer bridge could accidentally duplicate feature extraction/evidence logic; mitigate by making detection crate expose only pure feature/evaluation values and analyzer only translate to evidence/graph drafts, with unit/integration tests.

## Revisit conditions

- If future rules become external files/plugins, placement may need a rule-loading/validation module (still not a plugin framework/microservice).
- If detection is embedded inside a different engine or requires raw bytes/file I/O, re-evaluate ownership boundaries; do not silently add filesystem/network access to the pure detection crate.
