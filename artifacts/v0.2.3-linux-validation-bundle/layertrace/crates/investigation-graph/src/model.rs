//! Typed graph model: nodes, edges, provenance and the graph document.
//!
//! Node and edge identifiers are content-derived (see [`crate::ids`]); the
//! model stores them so an exported graph can be validated and round-tripped
//! without access to the original investigation.

use std::collections::BTreeMap;

use layertrace_core::{Confidence, ToolInfo};
use serde::{Deserialize, Serialize};

use crate::error::{GraphError, GraphResult};
use crate::ids::{
    CanonicalHasher, EDGE_DOMAIN, NODE_DOMAIN, OPERATION_DOMAIN, is_edge_id, is_node_id,
};

/// Version of the graph document schema.
pub const GRAPH_SCHEMA_VERSION: &str = "layertrace.graph.v1";

/// Node categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodeType {
    Artifact,
    Layer,
    Operation,
    Evidence,
    BinaryFinding,
}

impl NodeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Artifact => "ARTIFACT",
            Self::Layer => "LAYER",
            Self::Operation => "OPERATION",
            Self::Evidence => "EVIDENCE",
            Self::BinaryFinding => "BINARY_FINDING",
        }
    }
}

/// Whether an artifact was supplied as input or produced by a transformation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArtifactOrigin {
    /// Referenced by a root or file record: it entered the investigation as input.
    Original,
    /// Only produced by a layer operation or a derived record.
    Derived,
}

impl ArtifactOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Original => "ORIGINAL",
            Self::Derived => "DERIVED",
        }
    }
}

/// Processing status of a recorded operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationStatus {
    /// The operation completed and its output artifact was stored.
    Completed,
}

impl OperationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "COMPLETED",
        }
    }
}

/// One artifact referenced anywhere in the investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactNode {
    /// Content address (lowercase SHA-256 hex).
    pub artifact_sha256: String,
    /// File kind as recorded by content detection (serialized enum name).
    pub file_kind: String,
    /// Size in bytes.
    pub size: u64,
    /// Whether the artifact was an input or only a derived result.
    pub origin: ArtifactOrigin,
    /// Stable artifact reference (`sha256:<digest>`).
    pub artifact_id: String,
}

/// One layer occurrence in the investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerNode {
    /// Layer identifier assigned by the layer engine.
    pub layer_id: String,
    /// Artifact digest of the parent layer, when this layer was derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_sha256: Option<String>,
    /// Artifact digest held by this layer.
    pub artifact_sha256: String,
    /// Transformation label (`zip-entry`, `base64-decode`, ...), absent for roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transformation: Option<String>,
    /// Nesting depth (root = 0).
    pub depth: u32,
    /// Confidence of the layer detection or extraction that produced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_confidence: Option<Confidence>,
}

/// One extraction/decoding operation recorded by the layer engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationNode {
    /// Content-derived operation identifier (`op-` + SHA-256 hex).
    pub operation_id: String,
    /// Transformation label.
    pub operation_type: String,
    pub input_artifact_sha256: String,
    pub output_artifact_sha256: String,
    pub input_size: u64,
    pub output_size: u64,
    /// Confidence recorded for the operation.
    pub confidence: Confidence,
    /// Parent layer that was transformed.
    pub parent_layer_id: String,
    /// Resulting layer.
    pub layer_id: String,
    /// Version of the tool that recorded the operation.
    pub tool_version: String,
    pub status: OperationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_name: Option<String>,
}

impl OperationNode {
    /// Recompute the operation identifier from the operation fields.
    pub fn compute_operation_id(&self) -> String {
        let digest = CanonicalHasher::new(OPERATION_DOMAIN)
            .string("operation_type", &self.operation_type)
            .string("input", &self.input_artifact_sha256)
            .string("output", &self.output_artifact_sha256)
            .u64("input_size", self.input_size)
            .u64("output_size", self.output_size)
            .string("confidence", self.confidence.as_str())
            .string("parent_layer_id", &self.parent_layer_id)
            .string("layer_id", &self.layer_id)
            .optional_u64("source_offset", self.source_offset)
            .optional_string("entry_name", self.entry_name.as_deref())
            .finish_hex();
        format!("op-{digest}")
    }
}

/// One evidence record from the case ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceNode {
    pub evidence_id: String,
    /// Evidence category (serialized enum name, e.g. `LAYER_EXTRACTED`).
    pub evidence_type: String,
    /// Confidence recorded with the evidence.
    pub confidence: Confidence,
    pub description: String,
    /// Artifact the evidence is about.
    pub source_artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    pub detection_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_evidence_id: Option<String>,
}

/// Categories of binary findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BinaryFindingType {
    Format,
    Section,
    ImportLibrary,
    ExportSymbol,
    Indicator,
    Strings,
    StringCategory,
}

impl BinaryFindingType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Format => "FORMAT",
            Self::Section => "SECTION",
            Self::ImportLibrary => "IMPORT_LIBRARY",
            Self::ExportSymbol => "EXPORT_SYMBOL",
            Self::Indicator => "INDICATOR",
            Self::Strings => "STRINGS",
            Self::StringCategory => "STRING_CATEGORY",
        }
    }
}

/// One structured finding from a binary analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryFindingNode {
    /// Artifact that was analyzed.
    pub artifact_sha256: String,
    pub finding_type: BinaryFindingType,
    /// Confidence of this finding (mirrors the parser/evidence rating).
    pub confidence: Confidence,
    /// Bounded, deterministic key/value details.
    pub metadata: BTreeMap<String, String>,
    /// Section name when the finding is located in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_section: Option<String>,
    /// File offset when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    /// Matching evidence record, only when an exact record exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}

/// Typed node payload; the serde tag is `node_type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "node_type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodePayload {
    Artifact(ArtifactNode),
    Layer(LayerNode),
    Operation(OperationNode),
    Evidence(EvidenceNode),
    BinaryFinding(BinaryFindingNode),
}

impl NodePayload {
    pub fn node_type(&self) -> NodeType {
        match self {
            Self::Artifact(_) => NodeType::Artifact,
            Self::Layer(_) => NodeType::Layer,
            Self::Operation(_) => NodeType::Operation,
            Self::Evidence(_) => NodeType::Evidence,
            Self::BinaryFinding(_) => NodeType::BinaryFinding,
        }
    }

    /// Recompute the deterministic node identifier from the payload.
    pub fn compute_id(&self) -> String {
        let mut hasher =
            CanonicalHasher::new(NODE_DOMAIN).string("node_type", self.node_type().as_str());
        hasher = match self {
            Self::Artifact(node) => hasher
                .string("artifact_sha256", &node.artifact_sha256)
                .string("file_kind", &node.file_kind)
                .u64("size", node.size)
                .string("origin", node.origin.as_str())
                .string("artifact_id", &node.artifact_id),
            Self::Layer(node) => hasher
                .string("layer_id", &node.layer_id)
                .optional_string(
                    "parent_artifact_sha256",
                    node.parent_artifact_sha256.as_deref(),
                )
                .string("artifact_sha256", &node.artifact_sha256)
                .optional_string("transformation", node.transformation.as_deref())
                .u32("depth", node.depth)
                .optional_string(
                    "detection_confidence",
                    node.detection_confidence.map(Confidence::as_str),
                ),
            Self::Operation(node) => hasher
                .string("operation_id", &node.operation_id)
                .string("operation_type", &node.operation_type)
                .string("input_artifact_sha256", &node.input_artifact_sha256)
                .string("output_artifact_sha256", &node.output_artifact_sha256)
                .u64("input_size", node.input_size)
                .u64("output_size", node.output_size)
                .string("confidence", node.confidence.as_str())
                .string("parent_layer_id", &node.parent_layer_id)
                .string("layer_id", &node.layer_id)
                .string("tool_version", &node.tool_version)
                .string("status", node.status.as_str())
                .optional_u64("source_offset", node.source_offset)
                .optional_string("entry_name", node.entry_name.as_deref()),
            Self::Evidence(node) => hasher
                .string("evidence_id", &node.evidence_id)
                .string("evidence_type", &node.evidence_type)
                .string("confidence", node.confidence.as_str())
                .string("description", &node.description)
                .string("source_artifact_sha256", &node.source_artifact_sha256)
                .optional_u64("source_offset", node.source_offset)
                .string("detection_method", &node.detection_method)
                .optional_string("parent_evidence_id", node.parent_evidence_id.as_deref()),
            Self::BinaryFinding(node) => {
                let mut nested = hasher
                    .string("artifact_sha256", &node.artifact_sha256)
                    .string("finding_type", node.finding_type.as_str())
                    .string("confidence", node.confidence.as_str())
                    .optional_string("source_section", node.source_section.as_deref())
                    .optional_u64("source_offset", node.source_offset)
                    .optional_string("evidence_id", node.evidence_id.as_deref());
                for (key, value) in &node.metadata {
                    nested = nested.string(&format!("metadata.{key}"), value);
                }
                nested
            }
        };
        format!("nd-{}", hasher.finish_hex())
    }
}

/// A node together with its content-derived identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub node_id: String,
    #[serde(flatten)]
    pub payload: NodePayload,
}

impl GraphNode {
    /// Create a node, computing its identifier.
    pub fn new(payload: NodePayload) -> Self {
        let node_id = payload.compute_id();
        Self { node_id, payload }
    }

    pub fn node_type(&self) -> NodeType {
        self.payload.node_type()
    }
}

/// Edge relationship types. Direction is always `subject RELATION object`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelationshipType {
    /// A layer/artifact was produced from another layer/artifact.
    DerivedFrom,
    /// An artifact was extracted from a container.
    ExtractedFrom,
    /// An artifact was decoded from an encoded payload.
    DecodedFrom,
    /// An artifact was statically analyzed, yielding a finding.
    AnalyzedBy,
    /// An operation or layer produced another element.
    Produced,
    /// An element is supported by (for example) a parent evidence record.
    SupportedBy,
    /// An element is located inside another (offset or section).
    LocatedIn,
    /// A record references another record (evidence about an artifact).
    References,
}

impl RelationshipType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DerivedFrom => "DERIVED_FROM",
            Self::ExtractedFrom => "EXTRACTED_FROM",
            Self::DecodedFrom => "DECODED_FROM",
            Self::AnalyzedBy => "ANALYZED_BY",
            Self::Produced => "PRODUCED",
            Self::SupportedBy => "SUPPORTED_BY",
            Self::LocatedIn => "LOCATED_IN",
            Self::References => "REFERENCES",
        }
    }

    /// Whether the relationship participates in a provenance hierarchy.
    ///
    /// Only these relationships are required to be acyclic: references may
    /// legitimately form cycles.
    pub fn is_provenance(self) -> bool {
        matches!(
            self,
            Self::DerivedFrom
                | Self::ExtractedFrom
                | Self::DecodedFrom
                | Self::Produced
                | Self::SupportedBy
        )
    }
}

/// Where a provenance record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProvenanceOrigin {
    RootRecord,
    FileRecord,
    LayerOperation,
    EvidenceRecord,
    BinaryAnalysis,
}

impl ProvenanceOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RootRecord => "ROOT_RECORD",
            Self::FileRecord => "FILE_RECORD",
            Self::LayerOperation => "LAYER_OPERATION",
            Self::EvidenceRecord => "EVIDENCE_RECORD",
            Self::BinaryAnalysis => "BINARY_ANALYSIS",
        }
    }
}

/// Traceable origin of an edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub origin: ProvenanceOrigin,
    /// Identifier of the record that justifies the edge (layer, evidence,
    /// artifact digest, root ordinal).
    pub record_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    /// Deterministic human-readable detail; never a timestamp or path.
    pub detail: String,
}

/// A typed, provenance-carrying relationship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub edge_id: String,
    pub source_node_id: String,
    pub destination_node_id: String,
    pub relationship: RelationshipType,
    pub provenance: Provenance,
    /// Evidence node identifiers supporting the relationship (sorted, unique).
    pub supporting_evidence_ids: Vec<String>,
    pub confidence: Confidence,
    /// Stable description of how the edge was created.
    pub creation_method: String,
}

impl GraphEdge {
    /// Recompute the deterministic edge identifier.
    pub fn compute_id(&self) -> String {
        let mut hasher = CanonicalHasher::new(EDGE_DOMAIN)
            .string("relationship", self.relationship.as_str())
            .string("source", &self.source_node_id)
            .string("destination", &self.destination_node_id)
            .string("creation_method", &self.creation_method)
            .string("confidence", self.confidence.as_str())
            .string("provenance.origin", self.provenance.origin.as_str())
            .string("provenance.record_id", &self.provenance.record_id)
            .optional_u64("provenance.source_offset", self.provenance.source_offset)
            .string("provenance.detail", &self.provenance.detail);
        for evidence_id in &self.supporting_evidence_ids {
            hasher = hasher.string("supporting_evidence", evidence_id);
        }
        format!("ed-{}", hasher.finish_hex())
    }

    /// Fill `edge_id` from the content.
    pub fn with_computed_id(mut self) -> Self {
        self.edge_id = self.compute_id();
        self
    }
}

/// Complete investigation graph document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationGraph {
    pub schema_version: String,
    /// Case this graph was derived from.
    pub case_id: String,
    /// Report schema version of the source investigation.
    pub report_schema_version: String,
    /// Tool that produced the source investigation.
    pub tool: ToolInfo,
    /// Digest of the canonical graph body (sorted nodes and edges).
    pub graph_id: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl InvestigationGraph {
    /// Recompute `graph_id` from the canonical JSON of the graph body,
    /// streamed directly into SHA-256 without materializing a large buffer.
    pub fn compute_id(&self) -> GraphResult<String> {
        #[derive(Serialize)]
        struct Body<'a> {
            schema_version: &'a str,
            case_id: &'a str,
            report_schema_version: &'a str,
            tool: &'a ToolInfo,
            nodes: &'a [GraphNode],
            edges: &'a [GraphEdge],
        }

        struct HashWriter(sha2::Sha256);

        impl std::io::Write for HashWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                use sha2::Digest as _;
                self.0.update(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut writer = HashWriter(sha2::Sha256::new());
        serde_json::to_writer(
            &mut writer,
            &Body {
                schema_version: &self.schema_version,
                case_id: &self.case_id,
                report_schema_version: &self.report_schema_version,
                tool: &self.tool,
                nodes: &self.nodes,
                edges: &self.edges,
            },
        )?;
        use sha2::Digest as _;
        Ok(layertrace_core::to_hex(&writer.0.finalize()))
    }

    /// Fill `graph_id` from the content.
    pub fn with_computed_id(mut self) -> GraphResult<Self> {
        self.graph_id = self.compute_id()?;
        Ok(self)
    }

    pub fn node(&self, node_id: &str) -> Option<&GraphNode> {
        self.nodes.iter().find(|node| node.node_id == node_id)
    }

    /// Count nodes per category.
    pub fn node_counts(&self) -> BTreeMap<NodeType, usize> {
        let mut counts = BTreeMap::new();
        for node in &self.nodes {
            *counts.entry(node.node_type()).or_insert(0) += 1;
        }
        counts
    }

    /// Count edges per relationship.
    pub fn relationship_counts(&self) -> BTreeMap<RelationshipType, usize> {
        let mut counts = BTreeMap::new();
        for edge in &self.edges {
            *counts.entry(edge.relationship).or_insert(0) += 1;
        }
        counts
    }

    /// Validate every structural invariant; see [`crate::validate`].
    pub fn validate(
        &self,
        limits: &crate::limits::GraphLimits,
    ) -> crate::validate::ValidationReport {
        crate::validate::validate_graph(self, limits)
    }

    /// Build a bounded query index.
    pub fn query(&self, limits: &crate::limits::GraphLimits) -> crate::query::GraphQuery<'_> {
        crate::query::GraphQuery::new(self, limits)
    }
}

/// Whether a node id has the canonical shape.
pub fn node_id_is_canonical(value: &str) -> bool {
    is_node_id(value)
}

/// Whether an edge id has the canonical shape.
pub fn edge_id_is_canonical(value: &str) -> bool {
    is_edge_id(value)
}

/// Ranking of confidence levels: `UNVERIFIED < PROBABLE < CONFIRMED`.
pub fn confidence_rank(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::Unverified => 0,
        Confidence::Probable => 1,
        Confidence::Confirmed => 2,
    }
}

/// Serialize the graph as deterministic pretty JSON.
pub fn to_json_pretty(graph: &InvestigationGraph) -> GraphResult<String> {
    Ok(serde_json::to_string_pretty(graph)?)
}

/// Parse a graph document.
pub fn from_json(text: &str) -> GraphResult<InvestigationGraph> {
    Ok(serde_json::from_str(text)?)
}

/// Error helper used by callers that need to reject an unsupported schema.
pub fn check_schema_version(value: &str) -> GraphResult<()> {
    if value == GRAPH_SCHEMA_VERSION {
        Ok(())
    } else {
        Err(GraphError::InvalidSource(format!(
            "unsupported graph schema '{value}' (expected '{GRAPH_SCHEMA_VERSION}')"
        )))
    }
}
