//! Live-memory accounting for one analysis.
//!
//! The budget counts every artifact buffer that is alive at the same time
//! (the whole recursion stack: parent archive bytes plus the child being
//! extracted or decoded). Reservations are taken before an allocation and
//! released when the buffer is dropped, so the peak is a real upper bound of
//! the payload buffers held by the layer engine.

/// Tracks live and peak reserved bytes against a fixed limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAccounting {
    limit: u64,
    live: u64,
    peak: u64,
}

impl MemoryAccounting {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            live: 0,
            peak: 0,
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn live(&self) -> u64 {
        self.live
    }

    pub fn peak(&self) -> u64 {
        self.peak
    }

    /// Bytes that can still be reserved without exceeding the limit.
    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.live)
    }

    /// Whether `bytes` more would fit (does not mutate).
    pub fn can_reserve(&self, bytes: u64) -> bool {
        self.live.saturating_add(bytes) <= self.limit
    }

    /// Reserve `bytes`; returns false when the budget would be exceeded.
    pub fn reserve(&mut self, bytes: u64) -> bool {
        if !self.can_reserve(bytes) {
            return false;
        }
        self.live = self.live.saturating_add(bytes);
        self.peak = self.peak.max(self.live);
        true
    }

    /// Release a previously reserved amount.
    pub fn release(&mut self, bytes: u64) {
        self.live = self.live.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserves_and_releases() {
        let mut memory = MemoryAccounting::new(100);
        assert!(memory.reserve(60));
        assert!(memory.reserve(40));
        assert_eq!(memory.live(), 100);
        assert_eq!(memory.peak(), 100);
        assert!(!memory.reserve(1));
        memory.release(50);
        assert_eq!(memory.live(), 50);
        assert!(memory.reserve(50));
        assert_eq!(memory.peak(), 100);
    }

    #[test]
    fn peak_tracks_simultaneous_parent_and_child() {
        let mut memory = MemoryAccounting::new(1000);
        memory.reserve(400); // parent
        memory.reserve(500); // child
        memory.release(500);
        memory.reserve(300); // sibling
        memory.release(300);
        memory.release(400);
        assert_eq!(memory.live(), 0);
        assert_eq!(memory.peak(), 900);
    }

    #[test]
    fn release_never_underflows() {
        let mut memory = MemoryAccounting::new(10);
        memory.release(5);
        assert_eq!(memory.live(), 0);
    }
}
