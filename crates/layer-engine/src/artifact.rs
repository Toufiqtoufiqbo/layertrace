use layertrace_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Identity of an artifact that has been persisted by a sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredArtifact {
    pub sha256: String,
    pub size: u64,
}

/// Persistent (or in-memory) storage for extracted artifacts.
///
/// Implementations must enforce the size and budget limits themselves: the
/// engine treats a failed store as a safety event, never as a retry hint.
pub trait ArtifactSink {
    fn store(&mut self, bytes: &[u8]) -> Result<StoredArtifact, ArtifactStoreError>;
    fn contains(&self, sha256: &str) -> bool;
    fn stats(&self) -> ArtifactStoreStats;
}

/// Errors raised when persisting an artifact.
#[derive(Debug, Error)]
pub enum ArtifactStoreError {
    #[error("artifact limit exceeded: {size} bytes is larger than the {limit} byte limit")]
    TooLarge { size: u64, limit: u64 },

    #[error(
        "artifact budget exceeded: storing {requested} bytes would exceed the {limit} byte budget"
    )]
    BudgetExceeded { requested: u64, limit: u64 },

    #[error("artifact I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Counters describing what a sink has stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactStoreStats {
    pub unique_artifacts: u64,
    pub total_bytes: u64,
    pub duplicates: u64,
}

/// In-memory sink used by tests and by `inspect`.
#[derive(Debug, Default)]
pub struct MemoryArtifactSink {
    artifacts: BTreeMap<String, Vec<u8>>,
    total_bytes: u64,
    duplicates: u64,
    max_total: u64,
    max_single: u64,
}

impl MemoryArtifactSink {
    pub fn new(max_total: u64, max_single: u64) -> Self {
        Self {
            artifacts: BTreeMap::new(),
            total_bytes: 0,
            duplicates: 0,
            max_total,
            max_single,
        }
    }

    pub fn get(&self, sha256: &str) -> Option<&[u8]> {
        self.artifacts.get(sha256).map(Vec::as_slice)
    }

    pub fn len(&self) -> usize {
        self.artifacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty()
    }
}

impl ArtifactSink for MemoryArtifactSink {
    fn store(&mut self, bytes: &[u8]) -> Result<StoredArtifact, ArtifactStoreError> {
        let size = bytes.len() as u64;
        if size > self.max_single {
            return Err(ArtifactStoreError::TooLarge {
                size,
                limit: self.max_single,
            });
        }
        let sha256 = sha256_hex(bytes);
        if self.artifacts.contains_key(&sha256) {
            self.duplicates += 1;
            return Ok(StoredArtifact { sha256, size });
        }
        let new_total = self.total_bytes.saturating_add(size);
        if new_total > self.max_total {
            return Err(ArtifactStoreError::BudgetExceeded {
                requested: size,
                limit: self.max_total,
            });
        }
        self.total_bytes = new_total;
        self.artifacts.insert(sha256.clone(), bytes.to_vec());
        Ok(StoredArtifact { sha256, size })
    }

    fn contains(&self, sha256: &str) -> bool {
        self.artifacts.contains_key(sha256)
    }

    fn stats(&self) -> ArtifactStoreStats {
        ArtifactStoreStats {
            unique_artifacts: self.artifacts.len() as u64,
            total_bytes: self.total_bytes,
            duplicates: self.duplicates,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_deduplicates() {
        let mut sink = MemoryArtifactSink::new(1024, 1024);
        let first = sink.store(b"hello").unwrap();
        let second = sink.store(b"hello").unwrap();
        assert_eq!(first.sha256, second.sha256);
        assert_eq!(sink.len(), 1);
        assert_eq!(sink.stats().duplicates, 1);
        assert_eq!(sink.stats().total_bytes, 5);
        assert!(sink.contains(&first.sha256));
        assert_eq!(sink.get(&first.sha256), Some(b"hello".as_slice()));
    }

    #[test]
    fn enforces_single_artifact_limit() {
        let mut sink = MemoryArtifactSink::new(1024, 4);
        let error = sink.store(b"12345").unwrap_err();
        assert!(matches!(
            error,
            ArtifactStoreError::TooLarge { size: 5, limit: 4 }
        ));
    }

    #[test]
    fn enforces_total_budget() {
        let mut sink = MemoryArtifactSink::new(8, 8);
        sink.store(b"1234").unwrap();
        let error = sink.store(b"56789").unwrap_err();
        assert!(matches!(
            error,
            ArtifactStoreError::BudgetExceeded {
                requested: 5,
                limit: 8
            }
        ));
        assert_eq!(sink.stats().total_bytes, 4);
    }
}
