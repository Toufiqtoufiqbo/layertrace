use layertrace_core::is_sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::record::{EvidenceDraft, EvidenceError, EvidenceRecord};

/// Ordered, append-only collection of evidence records for one case.
///
/// Order matters: a record may only reference a parent recorded before it,
/// which makes the ledger a verifiable chain rather than an unordered set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvidenceLedger {
    pub tool_version: String,
    pub records: Vec<EvidenceRecord>,
    /// Runtime-only capacity guard; never serialized.
    #[serde(skip)]
    capacity: Option<usize>,
}

impl EvidenceLedger {
    pub fn new(tool_version: impl Into<String>) -> Self {
        Self {
            tool_version: tool_version.into(),
            records: Vec::new(),
            capacity: None,
        }
    }

    /// Cap the number of records this ledger accepts.
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = Some(capacity);
        self
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Record a finding and return its evidence identifier.
    ///
    /// Adding an identical record twice is idempotent: the existing identifier
    /// is returned instead of creating a duplicate.
    pub fn add(&mut self, draft: EvidenceDraft) -> Result<String, EvidenceError> {
        let record = draft.into_record(&self.tool_version);
        if let Some(existing) = self
            .records
            .iter()
            .find(|candidate| candidate.evidence_id == record.evidence_id)
        {
            return Ok(existing.evidence_id.clone());
        }
        if let Some(capacity) = self.capacity {
            if self.records.len() >= capacity {
                return Err(EvidenceError::CapacityExceeded { capacity });
            }
        }
        let id = record.evidence_id.clone();
        self.records.push(record);
        Ok(id)
    }

    pub fn get(&self, evidence_id: &str) -> Option<&EvidenceRecord> {
        self.records
            .iter()
            .find(|record| record.evidence_id == evidence_id)
    }

    /// All artifact digests referenced by the ledger.
    pub fn artifact_sha256s(&self) -> std::collections::BTreeSet<&str> {
        self.records
            .iter()
            .map(|record| record.artifact_sha256.as_str())
            .collect()
    }

    /// Verify the ledger's internal consistency.
    ///
    /// Checks: unique identifiers, reproducible identifiers, well-formed
    /// artifact digests, consistent tool versions, non-empty descriptions and
    /// methods, and parent references that point backwards to a known record.
    pub fn verify(&self) -> LedgerVerification {
        let mut errors = Vec::new();
        let mut seen: HashMap<&str, usize> = HashMap::new();

        for (index, record) in self.records.iter().enumerate() {
            if record.evidence_id != record.computed_id() {
                errors.push(format!(
                    "record #{index} ({}): identifier does not match content",
                    record.evidence_id
                ));
            }
            if seen.insert(record.evidence_id.as_str(), index).is_some() {
                errors.push(format!(
                    "record #{index}: duplicate evidence identifier {}",
                    record.evidence_id
                ));
            }
            if !is_sha256_hex(&record.artifact_sha256) {
                errors.push(format!(
                    "record #{index} ({}): invalid artifact digest '{}'",
                    record.evidence_id, record.artifact_sha256
                ));
            }
            if record.tool_version != self.tool_version {
                errors.push(format!(
                    "record #{index} ({}): tool version '{}' differs from ledger version '{}'",
                    record.evidence_id, record.tool_version, self.tool_version
                ));
            }
            if record.description.trim().is_empty() {
                errors.push(format!(
                    "record #{index} ({}): empty description",
                    record.evidence_id
                ));
            }
            if record.detection_method.trim().is_empty() {
                errors.push(format!(
                    "record #{index} ({}): empty detection method",
                    record.evidence_id
                ));
            }
            if let Some(parent) = &record.parent_evidence_id {
                match seen.get(parent.as_str()) {
                    Some(parent_index) if *parent_index < index => {}
                    Some(_) => errors.push(format!(
                        "record #{index} ({}): parent '{}' is not recorded before the child",
                        record.evidence_id, parent
                    )),
                    None => errors.push(format!(
                        "record #{index} ({}): parent '{}' does not exist (or is recorded later)",
                        record.evidence_id, parent
                    )),
                }
            }
        }

        LedgerVerification {
            records_checked: self.records.len(),
            errors,
        }
    }
}

/// Outcome of verifying an evidence ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerification {
    pub records_checked: usize,
    pub errors: Vec<String>,
}

impl LedgerVerification {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::EvidenceType;
    use layertrace_core::Confidence;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn ledger() -> EvidenceLedger {
        EvidenceLedger::new("0.1.0")
    }

    fn draft(sha: &str, desc: &str) -> EvidenceDraft {
        EvidenceDraft::new(
            sha,
            EvidenceType::FileTypeDetected,
            desc,
            "magic-signature",
            Confidence::Confirmed,
        )
    }

    #[test]
    fn empty_ledger_is_valid() {
        let verification = ledger().verify();
        assert!(verification.is_valid());
        assert_eq!(verification.records_checked, 0);
    }

    #[test]
    fn parent_chain_is_valid() {
        let mut ledger = ledger();
        let root = ledger.add(draft(SHA_A, "root")).unwrap();
        let child = ledger
            .add(draft(SHA_B, "child").with_parent(&root))
            .unwrap();
        assert_ne!(root, child);
        assert_eq!(ledger.len(), 2);
        assert!(ledger.verify().is_valid());
    }

    #[test]
    fn duplicate_add_is_idempotent() {
        let mut ledger = ledger();
        let first = ledger.add(draft(SHA_A, "same")).unwrap();
        let second = ledger.add(draft(SHA_A, "same")).unwrap();
        assert_eq!(first, second);
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn tampered_record_fails_verification() {
        let mut ledger = ledger();
        ledger.add(draft(SHA_A, "original")).unwrap();
        ledger.records[0].description = "tampered".into();
        let verification = ledger.verify();
        assert!(!verification.is_valid());
        assert!(verification.errors.iter().any(|e| e.contains("identifier")));
    }

    #[test]
    fn missing_parent_fails_verification() {
        let mut ledger = ledger();
        ledger
            .add(draft(SHA_A, "child").with_parent("ev-does-not-exist"))
            .unwrap();
        let verification = ledger.verify();
        assert!(!verification.is_valid());
        assert!(
            verification
                .errors
                .iter()
                .any(|e| e.contains("does not exist"))
        );
    }

    #[test]
    fn forward_parent_fails_verification() {
        let mut ledger = ledger();
        let parent = ledger.add(draft(SHA_A, "parent")).unwrap();
        ledger
            .add(draft(SHA_B, "child").with_parent(&parent))
            .unwrap();
        // Reorder: child first, parent second.
        ledger.records.swap(0, 1);
        let verification = ledger.verify();
        assert!(!verification.is_valid());
        assert!(
            verification
                .errors
                .iter()
                .any(|e| e.contains("recorded later"))
        );
    }

    #[test]
    fn invalid_artifact_digest_fails_verification() {
        let mut ledger = ledger();
        ledger.add(draft("not-a-hash", "bad")).unwrap();
        assert!(!ledger.verify().is_valid());
    }

    #[test]
    fn capacity_is_enforced() {
        let mut ledger = ledger().with_capacity(1);
        ledger.add(draft(SHA_A, "one")).unwrap();
        let error = ledger.add(draft(SHA_B, "two")).unwrap_err();
        assert!(matches!(
            error,
            EvidenceError::CapacityExceeded { capacity: 1 }
        ));
    }

    #[test]
    fn ledger_roundtrips_through_json() {
        let mut ledger = ledger();
        let root = ledger.add(draft(SHA_A, "root")).unwrap();
        ledger.add(draft(SHA_B, "child").with_parent(root)).unwrap();
        let json = serde_json::to_string(&ledger).unwrap();
        let restored: EvidenceLedger = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.records.len(), 2);
        assert!(restored.verify().is_valid());
    }
}
