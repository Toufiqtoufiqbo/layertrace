//! Evidence Graph Intelligence for LayerTrace.
//!
//! This crate is a deterministic, provenance-first graph view over an existing
//! investigation record. It is independent of the analyzer, report and binary
//! parser crates: the analyzer maps its sealed `CaseReport` into the neutral
//! [`InvestigationSource`] facts defined here.
//!
//! Governing principle:
//!
//! > EVIDENCE BEFORE RELATIONSHIPS. PROVENANCE BEFORE CONCLUSIONS.
//! > DETERMINISM BEFORE SCALE.
//!
//! Every node and edge identifier is a domain-separated SHA-256 over a
//! canonical length-prefixed encoding, so identical investigations produce
//! identical graphs on every platform and traversal order.

pub mod build;
pub mod error;
pub mod export;
pub mod ids;
pub mod limits;
pub mod model;
pub mod query;
pub mod source;
pub mod validate;

pub use build::GraphBuilder;
pub use error::{GraphError, GraphResult};
pub use export::{GRAPH_EXPORT_SCHEMA_VERSION, GraphExport, GraphSourceRecord};
pub use ids::{is_edge_id, is_node_id};
pub use limits::GraphLimits;
pub use model::{
    ArtifactNode, ArtifactOrigin, BinaryFindingNode, BinaryFindingType, EvidenceNode,
    GRAPH_SCHEMA_VERSION, GraphEdge, GraphNode, InvestigationGraph, LayerNode, NodePayload,
    NodeType, OperationNode, OperationStatus, Provenance, ProvenanceOrigin, RelationshipType,
    check_schema_version, confidence_rank, from_json, to_json_pretty,
};
pub use query::{ComponentSummary, GraphQuery, InvalidElement, PathStep, QueryResult};
pub use source::{
    BinaryFact, EvidenceFact, ExportFact, FileFact, ImportFact, IndicatorFact, InvestigationSource,
    LayerFact, OperationFact, RootArtifactFact, SectionFact, SimilarityFindingFact,
    StringCategoryFact, StringsFact,
};
pub use validate::{ValidationIssue, ValidationReport, validate_graph};
