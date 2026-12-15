//! The LayerTrace evidence engine.
//!
//! Every finding is stored as an [`EvidenceRecord`] with a deterministic,
//! content-derived identifier. The [`EvidenceLedger`] can be verified offline:
//! identifiers are recomputed, parent links are checked and malformed records
//! are rejected. Evidence is never invented by this crate; it only records
//! what an analysis component observed.

pub mod ledger;
pub mod record;

pub use ledger::{EvidenceLedger, LedgerVerification};
pub use record::{EvidenceDraft, EvidenceError, EvidenceRecord, EvidenceType};
