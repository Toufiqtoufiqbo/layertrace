# ADR-010 — Initial MVP Scope

**Status:** Proposed
**Decision area:** smallest useful first detection engine scope (decision 11).

## Context

Project constraints: solo maintainable, deterministic, explainable, bounded, no AI/ML/sandbox/full EDR imitation, and no guessed thresholds. Existing capabilities most reliable for detection: root PE/ELF/Mach-O `BinaryAnalysis` header/section/diagnostics/indicators; Mach-O/ELF/PE gaps documented. A broad rule set would create unmaintainable false positives; a too-empty engine would not exercise the pipeline.

## Options considered

1. Full category rule suite across all 6 categories immediately (imports, entropy, cross-evidence, similarity) — rejected: feature gaps, uncalibrated thresholds, false positives, complexity.
2. Minimal single demo rule only — rejected: insufficient proof of evidence/graph/unknown/partial/format-specific behaviors.
3. **Bounded 5-rule MVP** of exact structural/security observations on root binaries using 10-feature subset + full 3-valued evaluation/evidence/graph/schema/limits pipeline — **Selected**.
4. Add suspicious heuristic thresholds now — rejected: no verified ground truth; violates no-guessed-thresholds.
5. Include archive-derived binaries/similarity context now — rejected: missing derived-layer binary analysis and similarity context calibration; deferred explicitly.

## Selected option

MVP defined in `INITIAL_MVP_SCOPE.md`:

- 10-feature subset from existing `BinaryAnalysis` + artifact metadata (PE/ELF/Mach-O format, diagnostics set, PE entry/aligned/sections completeness, general sections completeness/RWX, Mach-O encrypted);
- 5 proposed exact rules (`LT-INTEGRITY-0001/0002`, `LT-STRUCT-0001/0002/0003`), conservative INFO/LOW, finding_class STRUCTURAL/SECURITY_OBSERVATION (no SUSPICIOUS_INDICATOR active);
- bounded operator set/evaluator with full 3-valued logic and evidence references;
- existing ledger + one additive `DetectionFeature` evidence type; existing graph schema v1 reuse; optional sealed `CaseReport.detections`; minimal CLI summary/JSON integration (no rule logic in CLI);
- synthetic + legally available benign/anomaly corpus plan; malware ground truth NOT AVAILABLE; no archive-child/similarity-context features in MVP.

## Rejected alternatives and reasoning

- Broad heuristics/similarity context would exceed evidence/calibration and risk FP; deferred.
- Single demo wouldn't validate format-specific/unknown/partial/evidence mapping; 5 bounded rules cover PE/ELF/Mach-O, positive/negative/unknown/partial, structural/security observations without thresholds.

## Consequences / risks

- MVP rules observe structural/security properties; they do not detect malware families and can match legitimate software (documented FP strategy).
- Some rules (PE alignment/entry/RWX, Mach-O encrypted) may have legitimate FPs; they must pass benign review/tests; can be downgraded/disabled if unresolved.
- No detection for archive members until derived-layer binary pipeline exists; no similarity-context rule until calibrated.
- Proposed rule IDs/severities/status require approval; no rule activated without tests/evidence/evaluation.

## Revisit conditions

- Expand categories only after extractors + independent evaluation data + calibration; never add guessed thresholds or score-only similarity verdicts.
- Revisit MVP scope if derived-layer analysis or external rules approved as separate phases.
