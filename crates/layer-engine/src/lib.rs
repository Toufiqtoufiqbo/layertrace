//! Layer analysis: recursively open supported containers, decode clearly
//! valid Base64/hex payloads and record every transformation as a layer edge.
//!
//! The engine never executes, installs or interprets extracted content. All
//! work is bounded by [`layertrace_core::AnalysisLimits`].

pub mod artifact;
pub mod decode;
pub mod embedded;
pub mod engine;
pub mod graph;
pub mod memory;
pub mod zip_consistency;

pub use artifact::{
    ArtifactSink, ArtifactStoreError, ArtifactStoreStats, MemoryArtifactSink, StoredArtifact,
};
pub use decode::{DecodeCandidate, DecodeEncoding, base64_candidate, hex_candidate};
pub use engine::{EntryNameCheck, LayerAnalyzer, sanitize_entry_name};
pub use graph::{
    EmbeddedSignature, LayerGraph, LayerNode, LayerOperation, LayerStats, MemoryReport,
    TransformKind,
};
pub use memory::MemoryAccounting;
