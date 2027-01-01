//! Independent detection resource limits and accounting helpers.
//!
//! The numeric defaults are **provisional and uncalibrated** proposals from the
//! frozen V0.4.0 MVP specification. They are not production defaults and must
//! be benchmarked before being frozen. This crate does not reuse similarity
//! candidate-cap or work-unit semantics.

use std::time::{Duration, Instant};

use crate::error::MemoryBudgetExceeded;
use serde::{Deserialize, Serialize};

/// Work accounting granularity for string/descriptor payload inspection.
/// One work unit is charged per full 256 bytes of inspected string payload
/// (short strings below 256 bytes cost zero *additional* payload units; the
/// base leaf/materialization work unit still applies). Work units are
/// accounting units, not CPU cycles or elapsed time.
pub const WORK_UNIT_STRING_BYTES: u64 = 256;
/// Work accounting granularity for canonicalization/finding hashing payloads.
/// One additional work unit is charged per full 4096 bytes of canonical
/// result/finding payload (small findings below this size pay only the base
/// construction unit). Work units are accounting units, not elapsed time.
pub const WORK_UNIT_CANONICAL_BYTES: u64 = 4096;

/// Maximum recursive Condition nesting depth accepted during DTO
/// deserialization (matches the hard evaluation-depth ceiling). Parsed values
/// above this limit are rejected during parsing, before validation.
pub const MAX_DTO_CONDITION_DEPTH: usize = DetectionLimits::HARD_MAX_EVALUATION_DEPTH;
/// Maximum Condition AST node count accepted during DTO deserialization
/// (matches the hard condition-count ceiling).
pub const MAX_DTO_CONDITION_NODES: usize = DetectionLimits::HARD_MAX_CONDITIONS_PER_RULE;
/// Maximum string byte length accepted for a bounded DTO text field.
pub const MAX_DTO_STRING_BYTES: usize = 4_096;
/// Maximum collection item count accepted for a bounded DTO collection.
pub const MAX_DTO_COLLECTION_ITEMS: usize = 256;
/// Maximum accumulated operand/context payload accepted during DTO parsing.
pub const MAX_DTO_PAYLOAD_BYTES: usize = 65_536;
/// Maximum number of feature observations retained in one FeatureContext.
pub const MAX_FEATURE_CONTEXT_OBSERVATIONS: usize = 1_024;

/// Provisional detection limits. All fields are bounded; no hard OS memory
/// limit is claimed by this structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionLimits {
    max_rules: usize,
    max_conditions_per_rule: usize,
    max_evaluation_depth: usize,
    max_findings: usize,
    max_evidence_refs_per_finding: usize,
    max_string_bytes: usize,
    max_collection_items: usize,
    max_payload_bytes: usize,
    max_diagnostics: usize,
    max_diagnostic_bytes: usize,
    work_budget_units: u64,
    memory_budget_bytes: u64,
    deadline_ms: u64,
    check_interval_units: u64,
    max_not_evaluated_records: usize,
}

impl DetectionLimits {
    pub const HARD_MAX_RULES: usize = 256;
    pub const HARD_MAX_CONDITIONS_PER_RULE: usize = 256;
    pub const HARD_MAX_EVALUATION_DEPTH: usize = 16;
    pub const HARD_MAX_FINDINGS: usize = 100_000;
    pub const HARD_MAX_EVIDENCE_REFS_PER_FINDING: usize = 256;
    pub const HARD_MAX_STRING_BYTES: usize = 16_384;
    pub const HARD_MAX_COLLECTION_ITEMS: usize = 1_024;
    pub const HARD_MAX_PAYLOAD_BYTES: usize = 262_144;
    pub const HARD_MAX_DIAGNOSTICS: usize = 256;
    pub const HARD_MAX_DIAGNOSTIC_BYTES: usize = 65_536;
    pub const HARD_MAX_WORK_BUDGET_UNITS: u64 = 100_000_000;
    pub const HARD_MAX_MEMORY_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
    pub const HARD_MAX_DEADLINE_MS: u64 = 600_000;
    pub const HARD_MAX_CHECK_INTERVAL_UNITS: u64 = 65_536;
    pub const HARD_MAX_NOT_EVALUATED_RECORDS: usize = 4_096;

    /// Provisional/uncalibrated defaults frozen by the architecture spec for
    /// Phase 1/1.2. Do not present these as production defaults.
    pub fn provisional_default() -> Self {
        Self {
            max_rules: 64,
            max_conditions_per_rule: 64,
            max_evaluation_depth: 8,
            max_findings: 20_000,
            max_evidence_refs_per_finding: 64,
            max_string_bytes: 4_096,
            max_collection_items: 256,
            max_payload_bytes: 65_536,
            max_diagnostics: 64,
            max_diagnostic_bytes: 16_384,
            work_budget_units: 10_000_000,
            memory_budget_bytes: 128 * 1024 * 1024,
            deadline_ms: 60_000,
            check_interval_units: 4_096,
            max_not_evaluated_records: 256,
        }
    }

    /// Clamp every field to the hard ceilings without changing the provisional
    /// defaults or pretending they are calibrated. Zero values are preserved
    /// for explicit resource-limit tests.
    pub fn clamped(mut self) -> Self {
        self.max_rules = self.max_rules.min(Self::HARD_MAX_RULES);
        self.max_conditions_per_rule = self
            .max_conditions_per_rule
            .min(Self::HARD_MAX_CONDITIONS_PER_RULE);
        self.max_evaluation_depth = self
            .max_evaluation_depth
            .min(Self::HARD_MAX_EVALUATION_DEPTH);
        self.max_findings = self.max_findings.min(Self::HARD_MAX_FINDINGS);
        self.max_evidence_refs_per_finding = self
            .max_evidence_refs_per_finding
            .min(Self::HARD_MAX_EVIDENCE_REFS_PER_FINDING);
        self.max_string_bytes = self.max_string_bytes.min(Self::HARD_MAX_STRING_BYTES);
        self.max_collection_items = self
            .max_collection_items
            .min(Self::HARD_MAX_COLLECTION_ITEMS);
        self.max_payload_bytes = self.max_payload_bytes.min(Self::HARD_MAX_PAYLOAD_BYTES);
        self.max_diagnostics = self.max_diagnostics.min(Self::HARD_MAX_DIAGNOSTICS);
        self.max_diagnostic_bytes = self
            .max_diagnostic_bytes
            .min(Self::HARD_MAX_DIAGNOSTIC_BYTES);
        self.work_budget_units = self.work_budget_units.min(Self::HARD_MAX_WORK_BUDGET_UNITS);
        self.memory_budget_bytes = self
            .memory_budget_bytes
            .min(Self::HARD_MAX_MEMORY_BUDGET_BYTES);
        self.deadline_ms = self.deadline_ms.min(Self::HARD_MAX_DEADLINE_MS);
        self.check_interval_units = self
            .check_interval_units
            .min(Self::HARD_MAX_CHECK_INTERVAL_UNITS);
        self.max_not_evaluated_records = self
            .max_not_evaluated_records
            .min(Self::HARD_MAX_NOT_EVALUATED_RECORDS);
        self
    }

    pub fn max_rules(&self) -> usize {
        self.max_rules
    }

    pub fn max_conditions_per_rule(&self) -> usize {
        self.max_conditions_per_rule
    }

    pub fn max_evaluation_depth(&self) -> usize {
        self.max_evaluation_depth
    }

    pub fn max_findings(&self) -> usize {
        self.max_findings
    }

    pub fn max_evidence_refs_per_finding(&self) -> usize {
        self.max_evidence_refs_per_finding
    }

    pub fn max_string_bytes(&self) -> usize {
        self.max_string_bytes
    }

    pub fn max_collection_items(&self) -> usize {
        self.max_collection_items
    }

    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    pub fn max_diagnostics(&self) -> usize {
        self.max_diagnostics
    }

    pub fn max_diagnostic_bytes(&self) -> usize {
        self.max_diagnostic_bytes
    }

    pub fn work_budget_units(&self) -> u64 {
        self.work_budget_units
    }

    pub fn memory_budget_bytes(&self) -> u64 {
        self.memory_budget_bytes
    }

    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    pub fn check_interval_units(&self) -> u64 {
        self.check_interval_units
    }

    pub fn max_not_evaluated_records(&self) -> usize {
        self.max_not_evaluated_records
    }

    pub fn with_max_rules(mut self, value: usize) -> Self {
        self.max_rules = value;
        self
    }

    pub fn with_max_conditions_per_rule(mut self, value: usize) -> Self {
        self.max_conditions_per_rule = value;
        self
    }

    pub fn with_max_evaluation_depth(mut self, value: usize) -> Self {
        self.max_evaluation_depth = value;
        self
    }

    pub fn with_max_findings(mut self, value: usize) -> Self {
        self.max_findings = value;
        self
    }

    pub fn with_max_evidence_refs_per_finding(mut self, value: usize) -> Self {
        self.max_evidence_refs_per_finding = value;
        self
    }

    pub fn with_max_string_bytes(mut self, value: usize) -> Self {
        self.max_string_bytes = value;
        self
    }

    pub fn with_max_collection_items(mut self, value: usize) -> Self {
        self.max_collection_items = value;
        self
    }

    pub fn with_max_payload_bytes(mut self, value: usize) -> Self {
        self.max_payload_bytes = value;
        self
    }

    pub fn with_max_diagnostics(mut self, value: usize) -> Self {
        self.max_diagnostics = value;
        self
    }

    pub fn with_max_diagnostic_bytes(mut self, value: usize) -> Self {
        self.max_diagnostic_bytes = value;
        self
    }

    pub fn with_work_budget_units(mut self, value: u64) -> Self {
        self.work_budget_units = value;
        self
    }

    pub fn with_memory_budget_bytes(mut self, value: u64) -> Self {
        self.memory_budget_bytes = value;
        self
    }

    pub fn with_deadline_ms(mut self, value: u64) -> Self {
        self.deadline_ms = value;
        self
    }

    pub fn with_check_interval_units(mut self, value: u64) -> Self {
        self.check_interval_units = value;
        self
    }

    pub fn with_max_not_evaluated_records(mut self, value: usize) -> Self {
        self.max_not_evaluated_records = value;
        self
    }
}

impl Default for DetectionLimits {
    fn default() -> Self {
        Self::provisional_default()
    }
}

/// Deterministic detection work counter. It counts operations actually
/// charged by the evaluator (not CPU cycles, milliseconds, or bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkAccount {
    used: u64,
    limit: u64,
}

impl WorkAccount {
    pub fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    /// Charge `units` using checked arithmetic. On failure the account is
    /// unchanged and `false` is returned.
    pub fn charge(&mut self, units: u64) -> bool {
        let Some(next) = self.used.checked_add(units) else {
            return false;
        };
        if next > self.limit {
            return false;
        }
        self.used = next;
        true
    }
}

/// Estimated/internal retained-output memory accounting. This is not a hard
/// process memory limit; actual process memory and OS limits are separate and
/// were not measured in Phase 1.2. Memory estimates are conservative internal
/// accounting units for the evaluator outputs and scratch buffers described in
/// the implementation documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAccount {
    used: u64,
    peak: u64,
    limit: u64,
}

impl MemoryAccount {
    pub fn new(limit: u64) -> Self {
        Self {
            used: 0,
            peak: 0,
            limit,
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.used
    }

    pub fn peak_bytes(&self) -> u64 {
        self.peak
    }

    pub fn limit_bytes(&self) -> u64 {
        self.limit
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.limit.saturating_sub(self.used)
    }

    /// Charge accounted bytes using checked arithmetic. Rejection leaves the
    /// account unchanged.
    pub fn charge(&mut self, what: &str, bytes: u64) -> Result<(), MemoryBudgetExceeded> {
        let Some(next) = self.used.checked_add(bytes) else {
            return Err(MemoryBudgetExceeded::new(
                what, self.used, bytes, self.limit,
            ));
        };
        if next > self.limit {
            return Err(MemoryBudgetExceeded::new(
                what, self.used, bytes, self.limit,
            ));
        }
        self.used = next;
        self.peak = self.peak.max(next);
        Ok(())
    }

    pub fn release(&mut self, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
    }
}

/// Injectable deadline check used for deterministic tests and production
/// monotonic clocks.
pub trait DeadlineCheck {
    /// Return true once the cooperative deadline has expired.
    fn is_expired(&mut self) -> bool;
}

/// Deadline implementation that never expires. Intended for deterministic tests
/// or callers that intentionally disable the cooperative inner deadline; it is
/// not a production deadline clock. Production callers should use
/// [`MonotonicDeadline`] with `DetectionLimits::deadline_ms` (or another
/// clock-backed implementation).
#[derive(Debug, Default)]
pub struct NeverDeadline;

impl DeadlineCheck for NeverDeadline {
    fn is_expired(&mut self) -> bool {
        false
    }
}

/// Production monotonic cooperative deadline based on `std::time::Instant`
/// (monotonic elapsed duration, not wall-clock time). It enforces the configured
/// `deadline_ms` when passed to [`crate::evaluate`]. The evaluator still checks
/// cooperatively at bounded intervals; this is not a hard OS timeout and the
/// external CLI supervisor remains the hard watchdog.
#[derive(Debug, Clone)]
pub struct MonotonicDeadline {
    started: Instant,
    deadline: Duration,
    deadline_ms: u64,
}

impl MonotonicDeadline {
    /// Start a monotonic deadline timer for `deadline_ms` milliseconds.
    /// `deadline_ms == 0` is expired immediately.
    pub fn new(deadline_ms: u64) -> Self {
        Self {
            started: Instant::now(),
            deadline: Duration::from_millis(deadline_ms),
            deadline_ms,
        }
    }

    /// Start a monotonic deadline using the configured `deadline_ms` from
    /// [`DetectionLimits`]. The configured value is clamped to
    /// [`DetectionLimits::HARD_MAX_DEADLINE_MS`] so a caller-supplied limit
    /// cannot silently exceed the hard ceiling the evaluator applies elsewhere.
    pub fn from_limits(limits: &DetectionLimits) -> Self {
        Self::new(
            limits
                .deadline_ms()
                .min(DetectionLimits::HARD_MAX_DEADLINE_MS),
        )
    }

    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }
}

impl DeadlineCheck for MonotonicDeadline {
    fn is_expired(&mut self) -> bool {
        self.started.elapsed() >= self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisional_defaults_clamp_to_hard_ceilings() {
        let high = DetectionLimits {
            max_rules: usize::MAX,
            max_conditions_per_rule: usize::MAX,
            max_evaluation_depth: usize::MAX,
            max_findings: usize::MAX,
            max_evidence_refs_per_finding: usize::MAX,
            max_string_bytes: usize::MAX,
            max_collection_items: usize::MAX,
            max_payload_bytes: usize::MAX,
            max_diagnostics: usize::MAX,
            max_diagnostic_bytes: usize::MAX,
            work_budget_units: u64::MAX,
            memory_budget_bytes: u64::MAX,
            deadline_ms: u64::MAX,
            check_interval_units: u64::MAX,
            max_not_evaluated_records: usize::MAX,
        }
        .clamped();
        assert_eq!(high.max_rules(), DetectionLimits::HARD_MAX_RULES);
        assert_eq!(
            high.max_conditions_per_rule(),
            DetectionLimits::HARD_MAX_CONDITIONS_PER_RULE
        );
        assert_eq!(
            high.max_evaluation_depth(),
            DetectionLimits::HARD_MAX_EVALUATION_DEPTH
        );
        assert_eq!(high.max_findings(), DetectionLimits::HARD_MAX_FINDINGS);
        assert_eq!(
            high.max_evidence_refs_per_finding(),
            DetectionLimits::HARD_MAX_EVIDENCE_REFS_PER_FINDING
        );
        assert_eq!(
            high.max_string_bytes(),
            DetectionLimits::HARD_MAX_STRING_BYTES
        );
        assert_eq!(
            high.max_collection_items(),
            DetectionLimits::HARD_MAX_COLLECTION_ITEMS
        );
        assert_eq!(
            high.max_payload_bytes(),
            DetectionLimits::HARD_MAX_PAYLOAD_BYTES
        );
        assert_eq!(
            high.max_diagnostics(),
            DetectionLimits::HARD_MAX_DIAGNOSTICS
        );
        assert_eq!(
            high.max_diagnostic_bytes(),
            DetectionLimits::HARD_MAX_DIAGNOSTIC_BYTES
        );
        assert_eq!(
            high.work_budget_units(),
            DetectionLimits::HARD_MAX_WORK_BUDGET_UNITS
        );
        assert_eq!(
            high.memory_budget_bytes(),
            DetectionLimits::HARD_MAX_MEMORY_BUDGET_BYTES
        );
        assert_eq!(high.deadline_ms(), DetectionLimits::HARD_MAX_DEADLINE_MS);
        assert_eq!(
            high.check_interval_units(),
            DetectionLimits::HARD_MAX_CHECK_INTERVAL_UNITS
        );
        assert_eq!(
            high.max_not_evaluated_records(),
            DetectionLimits::HARD_MAX_NOT_EVALUATED_RECORDS
        );
    }

    #[test]
    fn provisional_default_values_match_frozen_limits() {
        let limits = DetectionLimits::provisional_default();
        assert_eq!(limits.max_rules(), 64);
        assert_eq!(limits.max_conditions_per_rule(), 64);
        assert_eq!(limits.max_evaluation_depth(), 8);
        assert_eq!(limits.max_findings(), 20_000);
        assert_eq!(limits.max_evidence_refs_per_finding(), 64);
        assert_eq!(limits.max_string_bytes(), 4_096);
        assert_eq!(limits.max_collection_items(), 256);
        assert_eq!(limits.max_payload_bytes(), 65_536);
        assert_eq!(limits.max_diagnostics(), 64);
        assert_eq!(limits.max_diagnostic_bytes(), 16_384);
        assert_eq!(limits.work_budget_units(), 10_000_000);
        assert_eq!(limits.memory_budget_bytes(), 128 * 1024 * 1024);
        assert_eq!(limits.deadline_ms(), 60_000);
        assert_eq!(limits.check_interval_units(), 4_096);
        assert_eq!(limits.max_not_evaluated_records(), 256);
    }

    #[test]
    fn work_account_uses_checked_arithmetic_and_never_overshoots() {
        let mut account = WorkAccount::new(10);
        assert!(account.charge(4));
        assert_eq!(account.used(), 4);
        assert!(account.charge(6));
        assert_eq!(account.used(), 10);
        assert!(!account.charge(1));
        assert_eq!(account.used(), 10);

        let mut tiny = WorkAccount::new(0);
        assert!(!tiny.charge(1));
        assert_eq!(tiny.used(), 0);

        let mut huge = WorkAccount::new(u64::MAX);
        assert!(huge.charge(u64::MAX));
        assert!(!huge.charge(1));
        assert_eq!(huge.used(), u64::MAX);
    }

    #[test]
    fn memory_account_rejection_is_unchanged_and_release_is_bounded() {
        let mut account = MemoryAccount::new(100);
        account.charge("a", 40).expect("charge");
        let error = account.charge("b", 61).expect_err("must reject");
        assert_eq!(error.used_bytes(), 40);
        assert_eq!(error.requested_bytes(), 61);
        assert_eq!(error.limit_bytes(), 100);
        assert_eq!(account.used_bytes(), 40);
        assert_eq!(account.peak_bytes(), 40);
        account.release(40);
        assert_eq!(account.used_bytes(), 0);
        assert_eq!(account.peak_bytes(), 40);
        account.release(u64::MAX);
        assert_eq!(account.used_bytes(), 0);

        let mut overflow = MemoryAccount::new(u64::MAX);
        overflow.charge("max", u64::MAX).expect("max");
        assert!(overflow.charge("one-more", 1).is_err());
        assert_eq!(overflow.used_bytes(), u64::MAX);
    }

    #[test]
    fn monotonic_deadline_enforces_zero_and_future_deadlines_without_wall_clock() {
        let mut expired = MonotonicDeadline::new(0);
        assert!(expired.is_expired());
        assert_eq!(expired.deadline_ms(), 0);

        let limits = DetectionLimits::provisional_default().with_deadline_ms(60_000);
        let mut future = MonotonicDeadline::from_limits(&limits);
        assert!(!future.is_expired());
        assert_eq!(future.deadline_ms(), 60_000);
    }
}
