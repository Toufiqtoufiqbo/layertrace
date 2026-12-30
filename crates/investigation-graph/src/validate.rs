//! Strict, bounded validation of investigation graphs.
//!
//! Validation returns structured diagnostics; it never panics on hostile
//! input. Issue collection is capped so a malicious graph cannot exhaust
//! memory through error messages.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use layertrace_core::is_sha256_hex;
use serde::{Deserialize, Serialize};

use crate::limits::GraphLimits;
use crate::model::{
    BinaryFindingType, GRAPH_SCHEMA_VERSION, GraphEdge, GraphNode, InvestigationGraph, LayerNode,
    NodePayload, ProvenanceOrigin, RelationshipType, confidence_rank, edge_id_is_canonical,
    node_id_is_canonical,
};

/// Maximum number of diagnostics retained per validation.
pub const MAX_VALIDATION_ISSUES: usize = 1_000;

/// Maximum bytes retained from one diagnostic code.
const MAX_DIAGNOSTIC_CODE_BYTES: usize = 64;
/// Maximum bytes retained from one diagnostic message.
const MAX_DIAGNOSTIC_MESSAGE_BYTES: usize = 512;
/// Maximum bytes retained from one diagnostic element identifier.
const MAX_DIAGNOSTIC_ELEMENT_BYTES: usize = 128;

fn truncate_diagnostic(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = String::with_capacity(end + 3);
    truncated.push_str(&value[..end]);
    truncated.push_str("...");
    truncated
}

/// One structured diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// Stable machine-readable code.
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
}

/// Outcome of validating one graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub nodes_checked: usize,
    pub edges_checked: usize,
    pub errors: Vec<ValidationIssue>,
    pub warnings: Vec<ValidationIssue>,
    /// True when more diagnostics existed than [`MAX_VALIDATION_ISSUES`].
    pub issues_truncated: bool,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Short human-readable summary.
    pub fn summary(&self) -> String {
        format!(
            "{} nodes, {} edges checked; {} error(s), {} warning(s){}",
            self.nodes_checked,
            self.edges_checked,
            self.errors.len(),
            self.warnings.len(),
            if self.issues_truncated {
                " (diagnostics truncated)"
            } else {
                ""
            }
        )
    }
}

#[derive(Default)]
struct Issues {
    errors: Vec<ValidationIssue>,
    warnings: Vec<ValidationIssue>,
    truncated: bool,
}

impl Issues {
    fn remaining(&self) -> bool {
        self.errors.len() + self.warnings.len() < MAX_VALIDATION_ISSUES
    }

    fn error(&mut self, code: &str, message: impl Into<String>, element: Option<&str>) {
        if !self.remaining() {
            self.truncated = true;
            return;
        }
        let message = message.into();
        self.errors.push(ValidationIssue {
            code: truncate_diagnostic(code, MAX_DIAGNOSTIC_CODE_BYTES),
            message: truncate_diagnostic(&message, MAX_DIAGNOSTIC_MESSAGE_BYTES),
            element_id: element.map(|id| truncate_diagnostic(id, MAX_DIAGNOSTIC_ELEMENT_BYTES)),
        });
    }

    fn warning(&mut self, code: &str, message: impl Into<String>, element: Option<&str>) {
        if !self.remaining() {
            self.truncated = true;
            return;
        }
        let message = message.into();
        self.warnings.push(ValidationIssue {
            code: truncate_diagnostic(code, MAX_DIAGNOSTIC_CODE_BYTES),
            message: truncate_diagnostic(&message, MAX_DIAGNOSTIC_MESSAGE_BYTES),
            element_id: element.map(|id| truncate_diagnostic(id, MAX_DIAGNOSTIC_ELEMENT_BYTES)),
        });
    }
}

/// Validate a graph against the structural invariants and resource limits.
pub fn validate_graph(graph: &InvestigationGraph, limits: &GraphLimits) -> ValidationReport {
    let limits = limits.clone().sanitized();
    let mut issues = Issues::default();

    if graph.schema_version != GRAPH_SCHEMA_VERSION {
        issues.error(
            "UNSUPPORTED_SCHEMA",
            format!(
                "graph schema '{}' is not '{GRAPH_SCHEMA_VERSION}'",
                graph.schema_version
            ),
            None,
        );
    }
    if graph.case_id.is_empty() {
        issues.error("INVALID_CASE_ID", "graph case id is empty", None);
    } else if graph.case_id.len() > limits.max_string_length {
        issues.error("INVALID_CASE_ID", "graph case id is too long", None);
    }
    if graph.tool.name.is_empty() || graph.tool.version.is_empty() {
        issues.warning(
            "MISSING_TOOL_INFO",
            "graph tool name or version is empty",
            None,
        );
    }
    if graph.tool.name.len() > limits.max_string_length {
        issues.error(
            "STRING_TOO_LONG",
            format!(
                "tool name is {} bytes, over the {} byte limit",
                graph.tool.name.len(),
                limits.max_string_length
            ),
            None,
        );
    }
    if graph.tool.version.len() > limits.max_string_length {
        issues.error(
            "STRING_TOO_LONG",
            format!(
                "tool version is {} bytes, over the {} byte limit",
                graph.tool.version.len(),
                limits.max_string_length
            ),
            None,
        );
    }
    if graph.report_schema_version.is_empty() {
        issues.error(
            "INVALID_REPORT_SCHEMA",
            "graph report schema version is empty",
            None,
        );
    } else if graph.report_schema_version.len() > limits.max_string_length {
        issues.error(
            "STRING_TOO_LONG",
            format!(
                "report schema version is {} bytes, over the {} byte limit",
                graph.report_schema_version.len(),
                limits.max_string_length
            ),
            None,
        );
    }
    if !graph
        .nodes
        .windows(2)
        .all(|pair| pair[0].node_id < pair[1].node_id)
    {
        issues.error(
            "NODE_ORDER_NOT_CANONICAL",
            "nodes are not sorted by strictly ascending node id",
            None,
        );
    }
    if !graph
        .edges
        .windows(2)
        .all(|pair| pair[0].edge_id < pair[1].edge_id)
    {
        issues.error(
            "EDGE_ORDER_NOT_CANONICAL",
            "edges are not sorted by strictly ascending edge id",
            None,
        );
    }
    if graph.nodes.len() > limits.max_nodes {
        issues.error(
            "LIMIT_NODES",
            format!(
                "{} nodes exceed the {} node limit",
                graph.nodes.len(),
                limits.max_nodes
            ),
            None,
        );
    }
    if graph.edges.len() > limits.max_edges {
        issues.error(
            "LIMIT_EDGES",
            format!(
                "{} edges exceed the {} edge limit",
                graph.edges.len(),
                limits.max_edges
            ),
            None,
        );
    }

    // ------------------------------------------------------------- nodes
    let mut node_by_id: BTreeMap<&str, &GraphNode> = BTreeMap::new();
    for node in &graph.nodes {
        if node_by_id.contains_key(node.node_id.as_str()) {
            issues.error(
                "DUPLICATE_NODE_ID",
                format!("node id '{}' appears more than once", node.node_id),
                Some(&node.node_id),
            );
            continue;
        }
        node_by_id.insert(node.node_id.as_str(), node);
    }
    // Lookup indexes so validation stays near-linear on large graphs. A second
    // node claiming a semantic key (digest, evidence/layer/operation id) with
    // different content is a conflict even though its content-derived node id
    // differs, so key collisions are reported explicitly.
    let mut artifact_nodes: BTreeMap<&str, &str> = BTreeMap::new();
    let mut artifact_sizes: BTreeMap<&str, u64> = BTreeMap::new();
    let mut evidence_nodes: BTreeMap<&str, &str> = BTreeMap::new();
    let mut layer_nodes: BTreeMap<&str, (&str, &LayerNode)> = BTreeMap::new();
    let mut operation_nodes: BTreeMap<&str, &str> = BTreeMap::new();
    let mut operation_links: BTreeMap<(&str, &str), Vec<RelationshipType>> = BTreeMap::new();
    for node in node_by_id.values() {
        match &node.payload {
            NodePayload::Artifact(artifact) => {
                if let Some(first) = artifact_nodes.get(artifact.artifact_sha256.as_str()) {
                    issues.error(
                        "DUPLICATE_ARTIFACT_DIGEST",
                        format!(
                            "artifact digest '{}' is claimed by more than one node (first '{}')",
                            artifact.artifact_sha256, first
                        ),
                        Some(&node.node_id),
                    );
                } else {
                    artifact_nodes.insert(artifact.artifact_sha256.as_str(), node.node_id.as_str());
                    artifact_sizes.insert(artifact.artifact_sha256.as_str(), artifact.size);
                }
            }
            NodePayload::Evidence(evidence) => {
                if let Some(first) = evidence_nodes.get(evidence.evidence_id.as_str()) {
                    issues.error(
                        "DUPLICATE_EVIDENCE_ID",
                        format!(
                            "evidence id '{}' is claimed by more than one node (first '{}')",
                            evidence.evidence_id, first
                        ),
                        Some(&node.node_id),
                    );
                } else {
                    evidence_nodes.insert(evidence.evidence_id.as_str(), node.node_id.as_str());
                }
            }
            NodePayload::Layer(layer) => {
                if let Some(first) = layer_nodes.get(layer.layer_id.as_str()) {
                    issues.error(
                        "DUPLICATE_LAYER_ID",
                        format!(
                            "layer id '{}' is claimed by more than one node (first '{}')",
                            layer.layer_id, first.0
                        ),
                        Some(&node.node_id),
                    );
                } else {
                    layer_nodes.insert(layer.layer_id.as_str(), (node.node_id.as_str(), layer));
                }
            }
            NodePayload::Operation(operation) => {
                if let Some(first) = operation_nodes.get(operation.operation_id.as_str()) {
                    issues.error(
                        "DUPLICATE_OPERATION_ID",
                        format!(
                            "operation id '{}' is claimed by more than one node (first '{}')",
                            operation.operation_id, first
                        ),
                        Some(&node.node_id),
                    );
                } else {
                    operation_nodes.insert(operation.operation_id.as_str(), node.node_id.as_str());
                }
                operation_links
                    .entry((
                        operation.input_artifact_sha256.as_str(),
                        operation.output_artifact_sha256.as_str(),
                    ))
                    .or_default()
                    .push(lineage_relationship(&operation.operation_type));
            }
            NodePayload::BinaryFinding(_) => {}
        }
    }
    for node in node_by_id.values() {
        validate_node(
            node,
            &limits,
            &artifact_nodes,
            &artifact_sizes,
            &evidence_nodes,
            &layer_nodes,
            &mut issues,
        );
    }

    // ------------------------------------------------------------- edges
    let mut edge_by_id: BTreeMap<&str, &GraphEdge> = BTreeMap::new();
    for edge in &graph.edges {
        if edge_by_id.contains_key(edge.edge_id.as_str()) {
            issues.error(
                "DUPLICATE_EDGE_ID",
                format!("edge id '{}' appears more than once", edge.edge_id),
                Some(&edge.edge_id),
            );
            continue;
        }
        edge_by_id.insert(edge.edge_id.as_str(), edge);
    }
    for edge in edge_by_id.values() {
        validate_edge(
            edge,
            &limits,
            &node_by_id,
            &evidence_nodes,
            &operation_links,
            &mut issues,
        );
    }

    // --------------------------------------------- cross-record provenance
    // Adjacency indexes keep the provenance cross-checks linear in the number
    // of edges rather than scanning every edge for every node.
    let mut outgoing: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    let mut incoming: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in edge_by_id.values() {
        if node_by_id.contains_key(edge.source_node_id.as_str())
            && node_by_id.contains_key(edge.destination_node_id.as_str())
        {
            outgoing
                .entry(edge.source_node_id.as_str())
                .or_default()
                .push(edge);
            incoming
                .entry(edge.destination_node_id.as_str())
                .or_default()
                .push(edge);
        }
    }
    validate_cross_references(&node_by_id, &outgoing, &incoming, &mut issues);

    // ------------------------------------------ provenance cycle detection
    detect_provenance_cycles(&node_by_id, &edge_by_id, &limits, &mut issues);

    // ------------------------------------------------------- serialized size
    // Count bytes through a sink instead of materializing the whole document,
    // so an over-sized hostile graph cannot force a large extra allocation.
    let mut counter = SerializedSizeCounter::default();
    match serde_json::to_writer(&mut counter, graph) {
        Ok(()) if counter.bytes > limits.max_serialized_bytes => issues.error(
            "LIMIT_SERIALIZED_SIZE",
            format!(
                "serialized graph is {} bytes, over the {} byte limit",
                counter.bytes, limits.max_serialized_bytes
            ),
            None,
        ),
        Ok(()) => {}
        Err(error) => issues.error(
            "SERIALIZATION_FAILED",
            format!("graph cannot be serialized: {error}"),
            None,
        ),
    }

    // ------------------------------------------------------------ graph id
    match graph.compute_id() {
        Ok(computed) if computed == graph.graph_id => {}
        Ok(computed) => issues.error(
            "GRAPH_ID_MISMATCH",
            format!(
                "stored graph id '{}' does not match the computed '{computed}'",
                graph.graph_id
            ),
            None,
        ),
        Err(error) => issues.error(
            "GRAPH_ID_UNVERIFIABLE",
            format!("graph id cannot be recomputed: {error}"),
            None,
        ),
    }

    if graph.nodes.is_empty() {
        issues.warning("EMPTY_GRAPH", "graph contains no nodes", None);
    }
    if !graph.nodes.is_empty() && graph.edges.is_empty() {
        issues.warning("NO_EDGES", "graph contains nodes but no edges", None);
    }

    ValidationReport {
        valid: issues.errors.is_empty(),
        nodes_checked: graph.nodes.len(),
        edges_checked: graph.edges.len(),
        errors: issues.errors,
        warnings: issues.warnings,
        issues_truncated: issues.truncated,
    }
}

fn validate_node(
    node: &GraphNode,
    limits: &GraphLimits,
    artifact_nodes: &BTreeMap<&str, &str>,
    artifact_sizes: &BTreeMap<&str, u64>,
    evidence_nodes: &BTreeMap<&str, &str>,
    layer_nodes: &BTreeMap<&str, (&str, &LayerNode)>,
    issues: &mut Issues,
) {
    if !node_id_is_canonical(&node.node_id) {
        issues.error(
            "INVALID_NODE_ID",
            format!("node id '{}' is not 'nd-' + SHA-256 hex", node.node_id),
            Some(&node.node_id),
        );
    }
    if node.payload.compute_id() != node.node_id {
        issues.error(
            "NODE_ID_MISMATCH",
            "node id does not match the node content",
            Some(&node.node_id),
        );
    }
    for (field, value) in node_text_fields(&node.payload) {
        check_text(issues, &node.node_id, field, value, limits);
    }
    match &node.payload {
        NodePayload::Artifact(artifact) => {
            check_digest(
                issues,
                &node.node_id,
                "artifact digest",
                &artifact.artifact_sha256,
            );
            if artifact.artifact_id != format!("sha256:{}", artifact.artifact_sha256) {
                issues.error(
                    "INVALID_ARTIFACT_ID",
                    "artifact id is not 'sha256:<digest>' of the artifact",
                    Some(&node.node_id),
                );
            }
            if artifact.file_kind.is_empty() {
                issues.warning(
                    "EMPTY_FILE_KIND",
                    "artifact has no file kind",
                    Some(&node.node_id),
                );
            }
        }
        NodePayload::Layer(layer) => {
            check_digest(
                issues,
                &node.node_id,
                "layer artifact digest",
                &layer.artifact_sha256,
            );
            if let Some(parent) = &layer.parent_artifact_sha256 {
                check_digest(issues, &node.node_id, "parent artifact digest", parent);
                if !artifact_nodes.contains_key(parent.as_str()) {
                    issues.error(
                        "INVALID_NODE_REFERENCE",
                        format!("layer parent artifact '{parent}' has no artifact node"),
                        Some(&node.node_id),
                    );
                }
                if layer.depth == 0 {
                    issues.error(
                        "INVALID_LAYER_DEPTH",
                        "a derived layer cannot have depth 0",
                        Some(&node.node_id),
                    );
                }
            } else if layer.depth != 0 {
                issues.error(
                    "INVALID_LAYER_DEPTH",
                    "a root layer must have depth 0",
                    Some(&node.node_id),
                );
            }
            if !artifact_nodes.contains_key(layer.artifact_sha256.as_str()) {
                issues.error(
                    "INVALID_NODE_REFERENCE",
                    format!(
                        "layer artifact '{}' has no artifact node",
                        layer.artifact_sha256
                    ),
                    Some(&node.node_id),
                );
            }
        }
        NodePayload::Operation(operation) => {
            if operation.operation_id != operation.compute_operation_id() {
                issues.error(
                    "OPERATION_ID_MISMATCH",
                    "operation id does not match the operation fields",
                    Some(&node.node_id),
                );
            }
            if !operation.operation_id.starts_with("op-")
                || !is_sha256_hex(operation.operation_id.trim_start_matches("op-"))
            {
                issues.error(
                    "INVALID_OPERATION_ID",
                    "operation id is not 'op-' + SHA-256 hex",
                    Some(&node.node_id),
                );
            }
            check_digest(
                issues,
                &node.node_id,
                "operation input",
                &operation.input_artifact_sha256,
            );
            check_digest(
                issues,
                &node.node_id,
                "operation output",
                &operation.output_artifact_sha256,
            );
            for digest in [
                &operation.input_artifact_sha256,
                &operation.output_artifact_sha256,
            ] {
                if !artifact_nodes.contains_key(digest.as_str()) {
                    issues.error(
                        "INVALID_NODE_REFERENCE",
                        format!("operation artifact '{digest}' has no artifact node"),
                        Some(&node.node_id),
                    );
                }
            }
            if let Some(expected) = artifact_sizes.get(operation.input_artifact_sha256.as_str()) {
                if *expected != operation.input_size {
                    issues.error(
                        "OPERATION_SIZE_MISMATCH",
                        format!(
                            "operation input size {} does not match its input artifact size {expected}",
                            operation.input_size
                        ),
                        Some(&node.node_id),
                    );
                }
            }
            if let Some(expected) = artifact_sizes.get(operation.output_artifact_sha256.as_str()) {
                if *expected != operation.output_size {
                    issues.error(
                        "OPERATION_SIZE_MISMATCH",
                        format!(
                            "operation output size {} does not match its output artifact size {expected}",
                            operation.output_size
                        ),
                        Some(&node.node_id),
                    );
                }
            }
            match layer_nodes.get(operation.parent_layer_id.as_str()).copied() {
                Some((_, parent_layer)) => {
                    if parent_layer.artifact_sha256 != operation.input_artifact_sha256 {
                        issues.error(
                            "INVALID_OPERATION",
                            "operation input artifact does not match its parent layer",
                            Some(&node.node_id),
                        );
                    }
                }
                None => issues.error(
                    "INVALID_NODE_REFERENCE",
                    format!(
                        "operation parent layer '{}' does not exist",
                        operation.parent_layer_id
                    ),
                    Some(&node.node_id),
                ),
            }
            match layer_nodes.get(operation.layer_id.as_str()).copied() {
                Some((_, output_layer)) => {
                    if output_layer.artifact_sha256 != operation.output_artifact_sha256 {
                        issues.error(
                            "INVALID_OPERATION",
                            "operation output artifact does not match its output layer",
                            Some(&node.node_id),
                        );
                    }
                    if output_layer.parent_artifact_sha256.as_deref()
                        != Some(operation.input_artifact_sha256.as_str())
                    {
                        issues.error(
                            "INVALID_OPERATION",
                            "operation output layer does not record the operation input as parent artifact",
                            Some(&node.node_id),
                        );
                    }
                    if let Some((_, parent_layer)) =
                        layer_nodes.get(operation.parent_layer_id.as_str()).copied()
                    {
                        if parent_layer.depth.checked_add(1) != Some(output_layer.depth) {
                            issues.error(
                                "INVALID_LAYER_DEPTH",
                                "operation output layer depth is not parent layer depth + 1",
                                Some(&node.node_id),
                            );
                        }
                    }
                }
                None => issues.error(
                    "INVALID_NODE_REFERENCE",
                    format!(
                        "operation output layer '{}' does not exist",
                        operation.layer_id
                    ),
                    Some(&node.node_id),
                ),
            }
        }
        NodePayload::Evidence(evidence) => {
            check_digest(
                issues,
                &node.node_id,
                "evidence artifact digest",
                &evidence.source_artifact_sha256,
            );
            if evidence.evidence_id.is_empty() {
                issues.error(
                    "INVALID_EVIDENCE_ID",
                    "evidence id is empty",
                    Some(&node.node_id),
                );
            }
            if let Some(parent) = &evidence.parent_evidence_id {
                if !evidence_nodes.contains_key(parent.as_str()) {
                    issues.error(
                        "MISSING_EVIDENCE_REFERENCE",
                        format!("parent evidence '{parent}' does not exist"),
                        Some(&node.node_id),
                    );
                }
            }
            if !artifact_nodes.contains_key(evidence.source_artifact_sha256.as_str()) {
                issues.error(
                    "INVALID_NODE_REFERENCE",
                    format!(
                        "evidence artifact '{}' has no artifact node",
                        evidence.source_artifact_sha256
                    ),
                    Some(&node.node_id),
                );
            }
        }
        NodePayload::BinaryFinding(finding) => {
            check_digest(
                issues,
                &node.node_id,
                "binary artifact digest",
                &finding.artifact_sha256,
            );
            if !artifact_nodes.contains_key(finding.artifact_sha256.as_str()) {
                issues.error(
                    "INVALID_NODE_REFERENCE",
                    format!(
                        "binary artifact '{}' has no artifact node",
                        finding.artifact_sha256
                    ),
                    Some(&node.node_id),
                );
            }
            if finding.metadata.len() > limits.max_metadata_entries {
                issues.error(
                    "METADATA_LIMIT_EXCEEDED",
                    format!(
                        "{} metadata entries exceed the {} entry limit",
                        finding.metadata.len(),
                        limits.max_metadata_entries
                    ),
                    Some(&node.node_id),
                );
            }
            for (key, value) in &finding.metadata {
                check_text(issues, &node.node_id, "metadata key", key, limits);
                check_text(issues, &node.node_id, "metadata value", value, limits);
            }
            if let Some(evidence_id) = &finding.evidence_id {
                if !evidence_nodes.contains_key(evidence_id.as_str()) {
                    issues.error(
                        "MISSING_EVIDENCE_REFERENCE",
                        format!("binary finding evidence '{evidence_id}' does not exist"),
                        Some(&node.node_id),
                    );
                }
            }
        }
    }
}

fn validate_edge(
    edge: &GraphEdge,
    limits: &GraphLimits,
    node_by_id: &BTreeMap<&str, &GraphNode>,
    evidence_nodes: &BTreeMap<&str, &str>,
    operation_links: &BTreeMap<(&str, &str), Vec<RelationshipType>>,
    issues: &mut Issues,
) {
    if !edge_id_is_canonical(&edge.edge_id) {
        issues.error(
            "INVALID_EDGE_ID",
            format!("edge id '{}' is not 'ed-' + SHA-256 hex", edge.edge_id),
            Some(&edge.edge_id),
        );
    }
    if edge.compute_id() != edge.edge_id {
        issues.error(
            "EDGE_ID_MISMATCH",
            "edge id does not match the edge content",
            Some(&edge.edge_id),
        );
    }
    let Some(source) = node_by_id.get(edge.source_node_id.as_str()) else {
        issues.error(
            "MISSING_ENDPOINT",
            format!("edge source '{}' does not exist", edge.source_node_id),
            Some(&edge.edge_id),
        );
        return;
    };
    let Some(destination) = node_by_id.get(edge.destination_node_id.as_str()) else {
        issues.error(
            "MISSING_ENDPOINT",
            format!(
                "edge destination '{}' does not exist",
                edge.destination_node_id
            ),
            Some(&edge.edge_id),
        );
        return;
    };
    if edge.provenance.record_id.is_empty() {
        issues.error(
            "INVALID_PROVENANCE",
            "edge provenance has an empty record id",
            Some(&edge.edge_id),
        );
    }
    check_text(
        issues,
        &edge.edge_id,
        "provenance record id",
        &edge.provenance.record_id,
        limits,
    );
    check_text(
        issues,
        &edge.edge_id,
        "provenance detail",
        &edge.provenance.detail,
        limits,
    );
    check_text(
        issues,
        &edge.edge_id,
        "creation method",
        &edge.creation_method,
        limits,
    );
    if edge.creation_method.is_empty() {
        issues.error(
            "INVALID_PROVENANCE",
            "edge has an empty creation method",
            Some(&edge.edge_id),
        );
    }

    // Supporting evidence: sorted, unique, existing, and never stronger than
    // the weakest supporting record.
    if !edge
        .supporting_evidence_ids
        .windows(2)
        .all(|pair| pair[0] < pair[1])
    {
        issues.error(
            "EDGE_NOT_CANONICAL",
            "supporting evidence ids are not sorted and unique",
            Some(&edge.edge_id),
        );
    }
    let mut weakest_support: Option<u8> = None;
    for evidence_id in &edge.supporting_evidence_ids {
        let Some(&evidence_node_id) = evidence_nodes.get(evidence_id.as_str()) else {
            issues.error(
                "MISSING_EVIDENCE_REFERENCE",
                format!("supporting evidence '{evidence_id}' does not exist"),
                Some(&edge.edge_id),
            );
            continue;
        };
        let Some(evidence_node) = node_by_id.get(evidence_node_id) else {
            continue;
        };
        if let NodePayload::Evidence(evidence) = &evidence_node.payload {
            let rank = confidence_rank(evidence.confidence);
            weakest_support = Some(weakest_support.map_or(rank, |current| current.min(rank)));
        }
    }
    if let Some(weakest) = weakest_support {
        if confidence_rank(edge.confidence) > weakest {
            issues.error(
                "CONFIDENCE_INCONSISTENT",
                "edge confidence is stronger than its supporting evidence",
                Some(&edge.edge_id),
            );
        }
    }
    for node in [source, destination] {
        if let Some(confidence) = node_confidence(node) {
            if confidence_rank(edge.confidence) > confidence_rank(confidence) {
                issues.error(
                    "CONFIDENCE_INCONSISTENT",
                    format!(
                        "edge confidence is stronger than the confidence of '{}'",
                        node.node_id
                    ),
                    Some(&edge.edge_id),
                );
            }
        }
    }

    // Relationship-specific provenance consistency.
    match edge.relationship {
        RelationshipType::DerivedFrom => match (&source.payload, &destination.payload) {
            (NodePayload::Layer(child), NodePayload::Layer(parent)) => {
                if child.parent_artifact_sha256.as_deref() != Some(parent.artifact_sha256.as_str())
                {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "layer DERIVED_FROM edge does not match the recorded parent artifact",
                        Some(&edge.edge_id),
                    );
                } else if parent.depth.checked_add(1) != Some(child.depth) {
                    issues.error(
                        "INVALID_LAYER_DEPTH",
                        "DERIVED_FROM layer depth is not parent depth + 1",
                        Some(&edge.edge_id),
                    );
                }
            }
            (NodePayload::Artifact(child), NodePayload::Artifact(parent)) => {
                if child.artifact_sha256 == parent.artifact_sha256 {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "artifact DERIVED_FROM edge is self-referential",
                        Some(&edge.edge_id),
                    );
                } else if !artifact_lineage_is_backed(
                    operation_links,
                    RelationshipType::DerivedFrom,
                    &child.artifact_sha256,
                    &parent.artifact_sha256,
                ) {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "artifact DERIVED_FROM edge has no matching recorded operation",
                        Some(&edge.edge_id),
                    );
                }
            }
            _ => issues.error(
                "INVALID_PROVENANCE_REFERENCE",
                "DERIVED_FROM edge must connect layer->layer or artifact->artifact",
                Some(&edge.edge_id),
            ),
        },
        RelationshipType::ExtractedFrom | RelationshipType::DecodedFrom => {
            match (&source.payload, &destination.payload) {
                (NodePayload::Artifact(child), NodePayload::Artifact(parent)) => {
                    if !artifact_lineage_is_backed(
                        operation_links,
                        edge.relationship,
                        &child.artifact_sha256,
                        &parent.artifact_sha256,
                    ) {
                        issues.error(
                            "INVALID_PROVENANCE_REFERENCE",
                            "artifact lineage edge has no matching recorded operation",
                            Some(&edge.edge_id),
                        );
                    }
                }
                _ => issues.error(
                    "INVALID_PROVENANCE_REFERENCE",
                    "lineage edge must connect artifact->artifact",
                    Some(&edge.edge_id),
                ),
            }
        }
        RelationshipType::Produced => match (&source.payload, &destination.payload) {
            (NodePayload::Operation(operation), NodePayload::Layer(layer)) => {
                if operation.layer_id != layer.layer_id
                    || operation.output_artifact_sha256 != layer.artifact_sha256
                {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "operation PRODUCED edge does not match the operation output layer",
                        Some(&edge.edge_id),
                    );
                }
            }
            (NodePayload::Layer(layer), NodePayload::Artifact(artifact)) => {
                if layer.artifact_sha256 != artifact.artifact_sha256 {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "layer PRODUCED edge does not match the layer artifact",
                        Some(&edge.edge_id),
                    );
                }
            }
            _ => issues.error(
                "INVALID_PROVENANCE_REFERENCE",
                "PRODUCED edge must connect operation->layer or layer->artifact",
                Some(&edge.edge_id),
            ),
        },
        RelationshipType::SupportedBy => match (&source.payload, &destination.payload) {
            (NodePayload::Evidence(child), NodePayload::Evidence(parent)) => {
                if child.parent_evidence_id.as_deref() != Some(parent.evidence_id.as_str()) {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "evidence SUPPORTED_BY edge does not match the recorded parent",
                        Some(&edge.edge_id),
                    );
                }
            }
            (NodePayload::BinaryFinding(finding), NodePayload::Evidence(evidence)) => {
                if finding.evidence_id.as_deref() != Some(evidence.evidence_id.as_str()) {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "binary finding SUPPORTED_BY edge does not match the recorded evidence",
                        Some(&edge.edge_id),
                    );
                }
            }
            _ => issues.error(
                "INVALID_PROVENANCE_REFERENCE",
                "SUPPORTED_BY edge must connect evidence->evidence or finding->evidence",
                Some(&edge.edge_id),
            ),
        },
        RelationshipType::AnalyzedBy => match (&source.payload, &destination.payload) {
            (NodePayload::Artifact(artifact), NodePayload::BinaryFinding(finding)) => {
                if artifact.artifact_sha256 != finding.artifact_sha256 {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "ANALYZED_BY edge does not connect matching artifact and finding",
                        Some(&edge.edge_id),
                    );
                }
            }
            _ => issues.error(
                "INVALID_PROVENANCE_REFERENCE",
                "ANALYZED_BY edge must connect artifact->binary finding",
                Some(&edge.edge_id),
            ),
        },
        RelationshipType::LocatedIn => match (&source.payload, &destination.payload) {
            (NodePayload::Evidence(evidence), NodePayload::Artifact(artifact)) => {
                if evidence.source_artifact_sha256 != artifact.artifact_sha256 {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "LOCATED_IN evidence edge does not match its source artifact",
                        Some(&edge.edge_id),
                    );
                }
            }
            (NodePayload::BinaryFinding(finding), NodePayload::Artifact(artifact)) => {
                if finding.artifact_sha256 != artifact.artifact_sha256 {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "LOCATED_IN finding edge does not match its analyzed artifact",
                        Some(&edge.edge_id),
                    );
                }
            }
            _ => issues.error(
                "INVALID_PROVENANCE_REFERENCE",
                "LOCATED_IN edge must connect evidence/finding->artifact",
                Some(&edge.edge_id),
            ),
        },
        RelationshipType::References => match (&source.payload, &destination.payload) {
            (NodePayload::Evidence(evidence), NodePayload::Artifact(artifact)) => {
                if evidence.source_artifact_sha256 != artifact.artifact_sha256 {
                    issues.error(
                        "INVALID_PROVENANCE_REFERENCE",
                        "REFERENCES edge does not match the evidence source artifact",
                        Some(&edge.edge_id),
                    );
                }
            }
            _ => issues.error(
                "INVALID_PROVENANCE_REFERENCE",
                "REFERENCES edge must connect evidence->artifact",
                Some(&edge.edge_id),
            ),
        },
    }
}

fn validate_cross_references(
    node_by_id: &BTreeMap<&str, &GraphNode>,
    outgoing: &BTreeMap<&str, Vec<&GraphEdge>>,
    incoming: &BTreeMap<&str, Vec<&GraphEdge>>,
    issues: &mut Issues,
) {
    for node in node_by_id.values() {
        let out_edges = outgoing
            .get(node.node_id.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let in_edges = incoming
            .get(node.node_id.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let has_out = |relationship: RelationshipType, predicate: &dyn Fn(&GraphNode) -> bool| {
            out_edges.iter().any(|edge| {
                edge.relationship == relationship
                    && node_by_id
                        .get(edge.destination_node_id.as_str())
                        .is_some_and(|destination| predicate(destination))
            })
        };
        let has_in = |relationship: RelationshipType, predicate: &dyn Fn(&GraphNode) -> bool| {
            in_edges.iter().any(|edge| {
                edge.relationship == relationship
                    && node_by_id
                        .get(edge.source_node_id.as_str())
                        .is_some_and(|source| predicate(source))
            })
        };
        match &node.payload {
            NodePayload::Layer(layer) => {
                let produced = has_out(RelationshipType::Produced, &|destination| {
                    matches!(
                        &destination.payload,
                        NodePayload::Artifact(artifact)
                            if artifact.artifact_sha256 == layer.artifact_sha256
                    )
                });
                if !produced {
                    issues.error(
                        "MISSING_PROVENANCE_EDGE",
                        format!(
                            "layer '{}' has no PRODUCED edge to its artifact",
                            layer.layer_id
                        ),
                        Some(&node.node_id),
                    );
                }
                if let Some(parent) = &layer.parent_artifact_sha256 {
                    let found = has_out(RelationshipType::DerivedFrom, &|destination| {
                        matches!(
                            &destination.payload,
                            NodePayload::Layer(parent_layer)
                                if &parent_layer.artifact_sha256 == parent
                        )
                    });
                    if !found {
                        issues.error(
                            "MISSING_PROVENANCE_EDGE",
                            format!(
                                "layer has parent artifact '{parent}' but no DERIVED_FROM edge"
                            ),
                            Some(&node.node_id),
                        );
                    }
                }
            }
            NodePayload::Operation(operation) => {
                let found = has_out(RelationshipType::Produced, &|destination| {
                    matches!(
                        &destination.payload,
                        NodePayload::Layer(layer)
                            if layer.layer_id == operation.layer_id
                                && layer.artifact_sha256 == operation.output_artifact_sha256
                    )
                });
                if !found {
                    issues.error(
                        "MISSING_PROVENANCE_EDGE",
                        "operation has no PRODUCED edge to its output layer",
                        Some(&node.node_id),
                    );
                }
            }
            NodePayload::Evidence(evidence) => {
                let is_linked_by = |relationship: RelationshipType| {
                    has_out(relationship, &|destination| {
                        matches!(
                            &destination.payload,
                            NodePayload::Artifact(artifact)
                                if artifact.artifact_sha256 == evidence.source_artifact_sha256
                        )
                    })
                };
                if !is_linked_by(RelationshipType::References) {
                    issues.error(
                        "MISSING_PROVENANCE_EDGE",
                        format!(
                            "evidence '{}' has no REFERENCES edge to its artifact",
                            evidence.evidence_id
                        ),
                        Some(&node.node_id),
                    );
                }
                if evidence.source_offset.is_some() && !is_linked_by(RelationshipType::LocatedIn) {
                    issues.error(
                        "MISSING_PROVENANCE_EDGE",
                        format!(
                            "evidence '{}' records an offset but no LOCATED_IN edge",
                            evidence.evidence_id
                        ),
                        Some(&node.node_id),
                    );
                }
                if let Some(parent) = &evidence.parent_evidence_id {
                    let found = has_out(RelationshipType::SupportedBy, &|destination| {
                        matches!(
                            &destination.payload,
                            NodePayload::Evidence(parent_evidence)
                                if &parent_evidence.evidence_id == parent
                        )
                    });
                    if !found {
                        issues.error(
                            "MISSING_PROVENANCE_EDGE",
                            format!("evidence parent '{parent}' has no SUPPORTED_BY edge"),
                            Some(&node.node_id),
                        );
                    }
                }
            }
            NodePayload::BinaryFinding(finding) => {
                let located_in = has_out(RelationshipType::LocatedIn, &|destination| {
                    matches!(
                        &destination.payload,
                        NodePayload::Artifact(artifact)
                            if artifact.artifact_sha256 == finding.artifact_sha256
                    )
                });
                if !located_in {
                    issues.error(
                        "MISSING_PROVENANCE_EDGE",
                        format!(
                            "binary finding has no LOCATED_IN edge to artifact '{}'",
                            finding.artifact_sha256
                        ),
                        Some(&node.node_id),
                    );
                }
                if finding.finding_type == BinaryFindingType::Format {
                    let analyzed = has_in(RelationshipType::AnalyzedBy, &|source| {
                        matches!(
                            &source.payload,
                            NodePayload::Artifact(artifact)
                                if artifact.artifact_sha256 == finding.artifact_sha256
                        )
                    });
                    if !analyzed {
                        issues.error(
                            "MISSING_PROVENANCE_EDGE",
                            "binary format finding has no ANALYZED_BY edge from its artifact",
                            Some(&node.node_id),
                        );
                    }
                }
                if let Some(evidence_id) = &finding.evidence_id {
                    let found = has_out(RelationshipType::SupportedBy, &|destination| {
                        matches!(
                            &destination.payload,
                            NodePayload::Evidence(evidence)
                                if &evidence.evidence_id == evidence_id
                        )
                    });
                    if !found {
                        issues.error(
                            "MISSING_PROVENANCE_EDGE",
                            format!("finding evidence '{evidence_id}' has no SUPPORTED_BY edge"),
                            Some(&node.node_id),
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// Detect cycles and over-long chains in the provenance hierarchy only.
///
/// Reference relationships may legitimately form cycles and are excluded.
fn detect_provenance_cycles(
    node_by_id: &BTreeMap<&str, &GraphNode>,
    edge_by_id: &BTreeMap<&str, &GraphEdge>,
    limits: &GraphLimits,
    issues: &mut Issues,
) {
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in edge_by_id.values() {
        if !edge.relationship.is_provenance() {
            continue;
        }
        if !node_by_id.contains_key(edge.source_node_id.as_str())
            || !node_by_id.contains_key(edge.destination_node_id.as_str())
        {
            continue;
        }
        adjacency
            .entry(edge.source_node_id.as_str())
            .or_default()
            .push(edge.destination_node_id.as_str());
    }
    for neighbors in adjacency.values_mut() {
        neighbors.sort_unstable();
        neighbors.dedup();
    }

    // Iterative DFS with three colors; no recursion, so a hostile depth
    // cannot overflow the stack.
    let mut color: HashMap<&str, u8> = HashMap::new();
    let mut cycle_found = false;
    for start in adjacency.keys().copied() {
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        color.insert(start, 1);
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        while let Some(&(node, index)) = stack.last() {
            let neighbors = adjacency.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if index < neighbors.len() {
                stack.last_mut().expect("stack is non-empty").1 += 1;
                let next = neighbors[index];
                match color.get(next).copied().unwrap_or(0) {
                    0 => {
                        color.insert(next, 1);
                        stack.push((next, 0));
                    }
                    1 => {
                        cycle_found = true;
                        issues.error(
                            "PROVENANCE_CYCLE",
                            format!("provenance hierarchy contains a cycle through '{next}'"),
                            Some(next),
                        );
                    }
                    _ => {}
                }
            } else {
                color.insert(node, 2);
                stack.pop();
            }
        }
    }
    if cycle_found {
        return;
    }

    // Longest provenance chain via Kahn topological order.
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    for node in adjacency.keys() {
        indegree.entry(node).or_insert(0);
    }
    for neighbors in adjacency.values() {
        for next in neighbors {
            *indegree.entry(next).or_insert(0) += 1;
        }
    }
    let mut queue: std::collections::VecDeque<&str> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(node, _)| *node)
        .collect();
    let mut order: Vec<&str> = Vec::new();
    let mut degrees = indegree.clone();
    while let Some(node) = queue.pop_front() {
        order.push(node);
        if let Some(neighbors) = adjacency.get(node) {
            for next in neighbors {
                if let Some(degree) = degrees.get_mut(next) {
                    *degree -= 1;
                    if *degree == 0 {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
    if order.len() != degrees.len() {
        return; // a cycle was already reported above
    }
    let mut longest: BTreeMap<&str, usize> = BTreeMap::new();
    for node in order.iter().rev() {
        let best = adjacency
            .get(node)
            .map(|neighbors| {
                neighbors
                    .iter()
                    .filter_map(|next| longest.get(next).copied())
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let length = best.saturating_add(1);
        if length > limits.max_provenance_chain {
            issues.error(
                "PROVENANCE_CHAIN_TOO_LONG",
                format!(
                    "provenance chain reaches {length} elements, over the {} limit",
                    limits.max_provenance_chain
                ),
                Some(node),
            );
        }
        longest.insert(node, length);
    }
}

fn node_confidence(node: &GraphNode) -> Option<layertrace_core::Confidence> {
    match &node.payload {
        NodePayload::Layer(layer) => layer.detection_confidence,
        NodePayload::Operation(operation) => Some(operation.confidence),
        NodePayload::Evidence(evidence) => Some(evidence.confidence),
        NodePayload::BinaryFinding(finding) => Some(finding.confidence),
        NodePayload::Artifact(_) => None,
    }
}

#[derive(Default)]
struct SerializedSizeCounter {
    bytes: usize,
}

impl std::io::Write for SerializedSizeCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Measure serialized graph JSON size without allocating the document.
pub(crate) fn serialized_size(graph: &InvestigationGraph) -> Result<usize, serde_json::Error> {
    let mut counter = SerializedSizeCounter::default();
    serde_json::to_writer(&mut counter, graph)?;
    Ok(counter.bytes)
}

fn lineage_relationship(transform: &str) -> RelationshipType {
    match transform {
        "base64-decode" | "hex-decode" => RelationshipType::DecodedFrom,
        "zip-entry" | "tar-entry" | "gzip-decompress" | "embedded-container" => {
            RelationshipType::ExtractedFrom
        }
        _ => RelationshipType::DerivedFrom,
    }
}

fn artifact_lineage_is_backed(
    operation_links: &BTreeMap<(&str, &str), Vec<RelationshipType>>,
    relationship: RelationshipType,
    child_artifact_sha256: &str,
    parent_artifact_sha256: &str,
) -> bool {
    operation_links
        .get(&(parent_artifact_sha256, child_artifact_sha256))
        .is_some_and(|relationships| relationships.contains(&relationship))
}

/// Longest provenance chain length, or `None` when the hierarchy has a cycle
/// or a dangling provenance endpoint. Used by the builder only when final
/// validation reports an over-long chain, to report the actual length.
pub(crate) fn max_provenance_chain_length(graph: &InvestigationGraph) -> Option<usize> {
    let node_ids: BTreeSet<&str> = graph
        .nodes
        .iter()
        .map(|node| node.node_id.as_str())
        .collect();
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in &graph.edges {
        if !edge.relationship.is_provenance() {
            continue;
        }
        if !node_ids.contains(edge.source_node_id.as_str())
            || !node_ids.contains(edge.destination_node_id.as_str())
        {
            continue;
        }
        adjacency
            .entry(edge.source_node_id.as_str())
            .or_default()
            .push(edge.destination_node_id.as_str());
    }
    for neighbors in adjacency.values_mut() {
        neighbors.sort_unstable();
        neighbors.dedup();
    }
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    for node in &node_ids {
        if adjacency.contains_key(node) {
            indegree.entry(node).or_insert(0);
        }
    }
    for neighbors in adjacency.values() {
        for next in neighbors {
            *indegree.entry(next).or_insert(0) += 1;
        }
    }
    let mut queue: std::collections::VecDeque<&str> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(node, _)| *node)
        .collect();
    let mut order: Vec<&str> = Vec::new();
    let mut degrees = indegree;
    while let Some(node) = queue.pop_front() {
        order.push(node);
        if let Some(neighbors) = adjacency.get(node) {
            for next in neighbors {
                if let Some(degree) = degrees.get_mut(next) {
                    *degree -= 1;
                    if *degree == 0 {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
    if order.len() != degrees.len() {
        return None;
    }
    let mut longest: BTreeMap<&str, usize> = BTreeMap::new();
    let mut max_length = 0usize;
    for node in order.iter().rev() {
        let best = adjacency
            .get(node)
            .map(|neighbors| {
                neighbors
                    .iter()
                    .filter_map(|next| longest.get(next).copied())
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let length = best.saturating_add(1);
        max_length = max_length.max(length);
        longest.insert(node, length);
    }
    Some(max_length)
}

fn check_digest(issues: &mut Issues, element: &str, what: &str, digest: &str) {
    if !is_sha256_hex(digest) {
        issues.error(
            "INVALID_ARTIFACT_DIGEST",
            format!("{what} '{digest}' is not canonical lowercase SHA-256"),
            Some(element),
        );
    }
}

fn check_text(issues: &mut Issues, element: &str, field: &str, value: &str, limits: &GraphLimits) {
    if value.len() > limits.max_string_length {
        issues.error(
            "STRING_TOO_LONG",
            format!(
                "{field} is {} bytes, over the {} byte limit",
                value.len(),
                limits.max_string_length
            ),
            Some(element),
        );
    }
}

/// First string or metadata limit violation in a graph, if any.
pub(crate) fn first_string_limit_violation(
    graph: &InvestigationGraph,
    limits: &GraphLimits,
) -> Option<(String, usize, usize)> {
    let check = |what: &str, value: &str| -> Option<(String, usize, usize)> {
        (value.len() > limits.max_string_length).then(|| {
            (
                format!("string length ({what})"),
                value.len(),
                limits.max_string_length,
            )
        })
    };
    for (what, value) in [
        ("case_id", graph.case_id.as_str()),
        (
            "report_schema_version",
            graph.report_schema_version.as_str(),
        ),
        ("tool.name", graph.tool.name.as_str()),
        ("tool.version", graph.tool.version.as_str()),
    ] {
        if let Some(violation) = check(what, value) {
            return Some(violation);
        }
    }
    for node in &graph.nodes {
        for (field, value) in node_text_fields(&node.payload) {
            if let Some(violation) = check(field, value) {
                return Some(violation);
            }
        }
        if let NodePayload::BinaryFinding(finding) = &node.payload {
            if finding.metadata.len() > limits.max_metadata_entries {
                return Some((
                    "metadata entries".to_string(),
                    finding.metadata.len(),
                    limits.max_metadata_entries,
                ));
            }
            for (key, value) in &finding.metadata {
                if let Some(violation) = check("metadata key", key) {
                    return Some(violation);
                }
                if let Some(violation) = check("metadata value", value) {
                    return Some(violation);
                }
            }
        }
    }
    for edge in &graph.edges {
        for (what, value) in [
            ("provenance.record_id", edge.provenance.record_id.as_str()),
            ("provenance.detail", edge.provenance.detail.as_str()),
            ("creation_method", edge.creation_method.as_str()),
        ] {
            if let Some(violation) = check(what, value) {
                return Some(violation);
            }
        }
        for evidence_id in &edge.supporting_evidence_ids {
            if let Some(violation) = check("supporting_evidence_ids", evidence_id) {
                return Some(violation);
            }
        }
    }
    None
}

/// Fixed textual fields of a node payload (metadata is checked separately).
pub(crate) fn node_text_fields(payload: &NodePayload) -> Vec<(&'static str, &str)> {
    match payload {
        NodePayload::Artifact(node) => vec![
            ("artifact_sha256", node.artifact_sha256.as_str()),
            ("file_kind", node.file_kind.as_str()),
            ("artifact_id", node.artifact_id.as_str()),
        ],
        NodePayload::Layer(node) => {
            let mut fields = vec![
                ("layer_id", node.layer_id.as_str()),
                ("artifact_sha256", node.artifact_sha256.as_str()),
            ];
            if let Some(parent) = &node.parent_artifact_sha256 {
                fields.push(("parent_artifact_sha256", parent.as_str()));
            }
            if let Some(transformation) = &node.transformation {
                fields.push(("transformation", transformation.as_str()));
            }
            fields
        }
        NodePayload::Operation(node) => {
            let mut fields = vec![
                ("operation_id", node.operation_id.as_str()),
                ("operation_type", node.operation_type.as_str()),
                ("input_artifact_sha256", node.input_artifact_sha256.as_str()),
                (
                    "output_artifact_sha256",
                    node.output_artifact_sha256.as_str(),
                ),
                ("parent_layer_id", node.parent_layer_id.as_str()),
                ("layer_id", node.layer_id.as_str()),
                ("tool_version", node.tool_version.as_str()),
            ];
            if let Some(entry_name) = &node.entry_name {
                fields.push(("entry_name", entry_name.as_str()));
            }
            fields
        }
        NodePayload::Evidence(node) => {
            let mut fields = vec![
                ("evidence_id", node.evidence_id.as_str()),
                ("evidence_type", node.evidence_type.as_str()),
                ("description", node.description.as_str()),
                (
                    "source_artifact_sha256",
                    node.source_artifact_sha256.as_str(),
                ),
                ("detection_method", node.detection_method.as_str()),
            ];
            if let Some(parent) = &node.parent_evidence_id {
                fields.push(("parent_evidence_id", parent.as_str()));
            }
            fields
        }
        NodePayload::BinaryFinding(node) => {
            let mut fields = vec![("artifact_sha256", node.artifact_sha256.as_str())];
            if let Some(section) = &node.source_section {
                fields.push(("source_section", section.as_str()));
            }
            if let Some(evidence_id) = &node.evidence_id {
                fields.push(("evidence_id", evidence_id.as_str()));
            }
            fields
        }
    }
}

/// Marker so callers can assert that a provenance origin round-trips.
pub fn provenance_origin_name(origin: ProvenanceOrigin) -> &'static str {
    origin.as_str()
}
