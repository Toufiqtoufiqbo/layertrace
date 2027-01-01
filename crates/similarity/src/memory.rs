//! Explicit, accounted operation memory budget for similarity search.
//!
//! The budget tracks major held allocations the engine can measure or bound
//! deterministically (input buffers before fingerprinting, cached/indexed
//! fingerprint representation estimates, candidate pair storage reservation
//! and retained match comparisons). Parser-internal allocations, allocator
//! overhead, stack usage, OS page cache and external process memory are not
//! exactly accounted here and are documented as separate layers. Every
//! operation owns its own budget; a failure releases all held reservations
//! when the operation unwinds. Callers that run operations concurrently or
//! spawn retries must enforce a separate process/system memory limit because
//! each operation's budget is independent by design.

use std::collections::BTreeSet;
use std::io::{self, Write};

use serde::Serialize;

use crate::error::SimilarityError;

/// Default per-operation accounted memory budget (512 MiB).
pub const DEFAULT_CORPUS_MEMORY_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
/// Hard ceiling for a single operation's accounted memory budget (2 GiB).
/// This is intentionally above the 1 GiB external validation stop limit and
/// is not raised by validation runs.
pub const HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Version of the accounting model described in the memory engineering doc.
pub const MEMORY_ACCOUNTING_MODEL_VERSION: &str = "layertrace.similarity.memory-accounting.v1";

/// Deterministic per-operation accounting budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryBudget {
    limit_bytes: u64,
    used_bytes: u64,
    peak_bytes: u64,
    rejected_charges: usize,
}

impl MemoryBudget {
    /// Create a budget, clamped to `[1, HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES]`.
    pub fn new(limit_bytes: u64) -> Self {
        let limit_bytes = limit_bytes.clamp(1, HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES);
        Self {
            limit_bytes,
            used_bytes: 0,
            peak_bytes: 0,
            rejected_charges: 0,
        }
    }

    /// Default corpus operation budget.
    pub fn default_corpus() -> Self {
        Self::new(DEFAULT_CORPUS_MEMORY_BUDGET_BYTES)
    }

    /// Resolve an optional requested budget into a sanitized budget.
    pub fn resolve(requested: Option<u64>) -> Self {
        requested
            .map(Self::new)
            .unwrap_or_else(Self::default_corpus)
    }

    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn peak_bytes(&self) -> u64 {
        self.peak_bytes
    }

    pub fn rejected_charges(&self) -> usize {
        self.rejected_charges
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.limit_bytes.saturating_sub(self.used_bytes)
    }

    /// Reserve `bytes` before/while holding an accounted allocation.
    ///
    /// Rejection is explicit and leaves the budget unchanged (no partial
    /// reservation), so callers can report and unwind deterministically.
    pub fn charge(&mut self, what: &str, bytes: u64) -> Result<(), SimilarityError> {
        let projected = self.used_bytes.checked_add(bytes);
        match projected {
            Some(projected) if projected <= self.limit_bytes => {
                self.used_bytes = projected;
                self.peak_bytes = self.peak_bytes.max(projected);
                Ok(())
            }
            Some(projected) => {
                self.rejected_charges = self.rejected_charges.saturating_add(1);
                Err(SimilarityError::MemoryBudgetExceeded {
                    what: what.to_string(),
                    used_bytes: self.used_bytes,
                    requested_bytes: bytes,
                    limit_bytes: self.limit_bytes,
                    projected_bytes: projected,
                })
            }
            None => {
                self.rejected_charges = self.rejected_charges.saturating_add(1);
                Err(SimilarityError::MemoryBudgetExceeded {
                    what: what.to_string(),
                    used_bytes: self.used_bytes,
                    requested_bytes: bytes,
                    limit_bytes: self.limit_bytes,
                    projected_bytes: u64::MAX,
                })
            }
        }
    }

    /// Release a previously charged reservation.
    pub fn release(&mut self, bytes: u64) {
        self.used_bytes = self.used_bytes.saturating_sub(bytes);
    }
}

/// A writer that only counts serialized bytes; used to estimate the retained
/// representation size of values without allocating a serialized copy.
struct CountingWriter {
    bytes: u64,
}

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Count the JSON serialized bytes of a value using a bounded fixed-memory
/// writer. This is a documentation-friendly proxy for retained heap size and
/// is deterministic for the same value.
pub fn serialized_size_bytes<T: Serialize + ?Sized>(value: &T) -> u64 {
    let mut writer = CountingWriter { bytes: 0 };
    if serde_json::to_writer(&mut writer, value).is_ok() {
        writer.bytes
    } else {
        u64::MAX
    }
}

/// Conservative accounted estimate for a set of token strings (string bytes
/// plus per-node tree bookkeeping).
pub fn token_set_estimate_bytes(tokens: &BTreeSet<String>) -> u64 {
    let mut total = 64u64;
    for token in tokens {
        total = total.saturating_add(token.len() as u64).saturating_add(64);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charge_and_release_are_exact_and_rejection_does_not_charge() {
        let mut budget = MemoryBudget::new(100);
        budget.charge("a", 40).unwrap();
        assert_eq!(budget.used_bytes(), 40);
        let error = budget.charge("b", 61).expect_err("must reject");
        assert!(matches!(
            error,
            SimilarityError::MemoryBudgetExceeded {
                projected_bytes: 101,
                limit_bytes: 100,
                ..
            }
        ));
        assert_eq!(
            budget.used_bytes(),
            40,
            "rejected charge must not alter usage"
        );
        assert_eq!(budget.peak_bytes(), 40);
        assert_eq!(budget.rejected_charges(), 1);
        budget.release(40);
        assert_eq!(budget.used_bytes(), 0);
        budget.charge("c", 100).unwrap();
        assert_eq!(budget.peak_bytes(), 100);
    }
}
