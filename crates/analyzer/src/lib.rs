//! Case orchestration for LayerTrace: scan an input into a verifiable case,
//! inspect a single file without persistence, and re-verify stored cases.

pub mod case;
pub mod error;
pub mod evidence_bridge;
pub mod graph_bridge;
pub mod inspect;
pub mod model;
pub mod scan;
pub mod store;
pub mod verify;
pub mod walk;

pub use graph_bridge::{build_case_graph, graph_limits_for_report, source_from_report};

pub use case::{
    create_case_dir, existing_case_dir, failure_path, generate_case_id, load_case, read_failure,
    read_timeout, timeout_path, validate_case_id, write_failure, write_timeout,
};
pub use error::{AnalyzerError, AnalyzerResult};
pub use inspect::{Inspection, inspect};
pub use model::{
    ARTIFACTS_DIR, CaseReport, FAILURE_FILE, FailureRecord, FileRecord, InputDescriptor, InputKind,
    MemoryBudgetRecord, REPORT_FILE, RootArtifact, SIGNATURE_FILE, Summary, TIMEOUT_FILE,
    TimeoutRecord,
};
pub use scan::{PreparedScan, ScanOptions, ScanOutcome, prepare_scan, run_prepared_scan, scan};
pub use verify::{
    CaseVerification, VerificationCheck, verify_case, verify_case_with_trust,
    verify_case_with_trust_store,
};
