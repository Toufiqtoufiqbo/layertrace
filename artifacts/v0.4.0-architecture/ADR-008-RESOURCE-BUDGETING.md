# ADR-008 — Resource Budgeting and Partial Analysis

**Status:** Proposed
**Decision area:** detection limits/work/memory/deadline/cancellation and partial-result semantics (decision 9).

## Context

LayerTrace repeatedly learned that unbounded work/memory/time hides failures; V0.3.4.x added explicit parsing limits, layer memory accounting, similarity memory/work/deadline controls, and CLI supervisor limits. Detection rules must never run unbounded work or silently truncate; however detection must not reuse similarity work counters or modify `AnalysisLimits` serialized report fields. Proposed defaults are unbenchmarked and must not be presented as measured.

## Options considered

1. Rely only on CLI supervisor timeout/OS Job Object — insufficient for deterministic incremental stops/partial reporting/rule-level limits; rejected as sole control.
2. Reuse similarity `work_units`/memory budget directly — wrong owner/domain and mixes candidate-filter semantics with rule evaluation; rejected.
3. Add fields to existing `AnalysisLimits` — would change serialized `limits` object in old reports and break seals; rejected.
4. Separate `DetectionLimits` inside proposed `DetectionReport` with deterministic work counter, accounted memory budget, cooperative deadline, max rules/conditions/depth/findings/evidence refs, explicit stop reasons/partial disclosure; CLI supervisor remains hard outer bound — **Selected**.
5. No limits until benchmark — unacceptable for bounded engine; rejected.

## Selected option

`DetectionLimits` (Proposed/Unbenchmarked) with separate work-unit counter, memory accounting, cooperative deadline/check interval, bounded AST/findings/refs/not-evaluated sample; details in `RESOURCE_LIMITS_DESIGN.md`. Stop semantics:

- work/memory/deadline/max-findings/max-evidence-refs/not-evaluated cap → `PARTIAL` explicit stop reason; completed findings retained; unexecuted rules/artifacts counted + bounded not-evaluated records; never claim all rules ran.
- evidence ledger capacity / internal/extractor error → `EVALUATION_FAILED`/`PARTIAL` or `FAILED`; never MATCH without evidence; never NO_MATCH for unexecuted/unknown.
- rule invalid → deterministic rule diagnostic; valid rules still run; separate from analysis incomplete.
- memory rejection explicit; no silent omission of detection; CLI supervisor OS limits remain authoritative hard boundary.
- proposed CLI exit semantics: partial detection report → existing `EXIT_PARTIAL_RESULT=2`; fatal resource error aborting scan → `EXIT_RESOURCE_LIMIT=6`; not implemented now.

## Rejected alternatives and reasoning

- Sole supervisor control lacks deterministic rule-level partial outputs and library-call coverage.
- Merging budgets/counters loses semantics and historical guarantees.
- Mutating `AnalysisLimits` breaks old seals.

## Consequences / risks

- Another limits structure and work counter to test/maintain; justified by ownership/partial semantics; proposed defaults require Phase 6 benchmarks before freezing.
- Evidence ledger/graph limits interact with detection findings; bound before seal and update `graph_limits_for_report` in future phase.
- Deadline is cooperative with bounded gaps, not exact preemption; must measure check granularity and never claim hard real-time bound; CLI supervisor remains hard kill.

## Revisit conditions

- After benchmarks, revise proposed defaults and memory/work definitions with recorded measurements; if rule evaluation ever needs raw-byte extraction, add separate parsing work/memory accounting instead of hiding it inside detection work units.
