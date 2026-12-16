//! Bounded investigation queries over a graph.
//!
//! Every query has an explicit result cap and depth cap; all walks use
//! explicit queues with visited sets instead of recursion.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

use crate::limits::GraphLimits;
use crate::model::{
    ArtifactNode, BinaryFindingNode, EvidenceNode, GraphEdge, GraphNode, InvestigationGraph,
    NodePayload, OperationNode, RelationshipType,
};

/// Bounded query outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QueryResult<T> {
    pub items: Vec<T>,
    /// True when the result cap or depth cap cut the answer short.
    pub truncated: bool,
    /// Number of graph steps or candidates examined.
    pub visited: usize,
}

impl<T> QueryResult<T> {
    fn new(capacity: usize) -> Self {
        Self {
            items: Vec::with_capacity(capacity.min(64)),
            truncated: false,
            visited: 0,
        }
    }

    fn push(&mut self, item: T, cap: usize) {
        if self.items.len() < cap {
            self.items.push(item);
        } else {
            self.truncated = true;
        }
    }
}

/// One node reached during a bounded walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathStep {
    pub node_id: String,
    pub depth: u32,
    /// Edge that led to this node (absent for the start node).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_edge_id: Option<String>,
}

/// Summary of one disconnected component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComponentSummary {
    pub node_count: usize,
    pub edge_count: usize,
    /// First node ids in sorted order (bounded sample).
    pub sample_node_ids: Vec<String>,
}

/// An element that is unreferenced or whose identifier does not match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvalidElement {
    pub node_id: String,
    pub reason: String,
}

/// Query index over one graph.
pub struct GraphQuery<'a> {
    graph: &'a InvestigationGraph,
    limits: GraphLimits,
    node_by_id: BTreeMap<&'a str, &'a GraphNode>,
    artifact_by_digest: BTreeMap<&'a str, &'a str>,
    operations_by_artifact: BTreeMap<&'a str, Vec<&'a OperationNode>>,
    outgoing: BTreeMap<&'a str, Vec<&'a GraphEdge>>,
    incoming: BTreeMap<&'a str, Vec<&'a GraphEdge>>,
}

impl<'a> GraphQuery<'a> {
    /// Build the index. Edges with dangling endpoints are ignored.
    pub fn new(graph: &'a InvestigationGraph, limits: &GraphLimits) -> Self {
        let limits = limits.clone().sanitized();
        let mut node_by_id: BTreeMap<&str, &GraphNode> = BTreeMap::new();
        for node in &graph.nodes {
            node_by_id.entry(node.node_id.as_str()).or_insert(node);
        }
        let mut artifact_by_digest: BTreeMap<&str, &str> = BTreeMap::new();
        let mut operations_by_artifact: BTreeMap<&str, Vec<&OperationNode>> = BTreeMap::new();
        for node in node_by_id.values() {
            match &node.payload {
                NodePayload::Artifact(artifact) => {
                    artifact_by_digest
                        .entry(artifact.artifact_sha256.as_str())
                        .or_insert(node.node_id.as_str());
                }
                NodePayload::Operation(operation) => {
                    operations_by_artifact
                        .entry(operation.input_artifact_sha256.as_str())
                        .or_default()
                        .push(operation);
                    operations_by_artifact
                        .entry(operation.output_artifact_sha256.as_str())
                        .or_default()
                        .push(operation);
                }
                _ => {}
            }
        }
        let mut outgoing: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
        let mut incoming: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
        for edge in &graph.edges {
            if !node_by_id.contains_key(edge.source_node_id.as_str())
                || !node_by_id.contains_key(edge.destination_node_id.as_str())
            {
                continue;
            }
            outgoing
                .entry(edge.source_node_id.as_str())
                .or_default()
                .push(edge);
            incoming
                .entry(edge.destination_node_id.as_str())
                .or_default()
                .push(edge);
        }
        for edges in outgoing.values_mut().chain(incoming.values_mut()) {
            edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
        }
        Self {
            graph,
            limits,
            node_by_id,
            artifact_by_digest,
            operations_by_artifact,
            outgoing,
            incoming,
        }
    }

    /// Query result cap.
    pub fn max_results(&self) -> usize {
        self.limits.max_query_results
    }

    /// Query depth cap.
    pub fn max_depth(&self) -> u32 {
        self.limits.max_traversal_depth
    }

    /// All evidence about one artifact digest.
    pub fn evidence_for_artifact(&self, artifact_sha256: &str) -> QueryResult<EvidenceNode> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        for node in self.node_by_id.values() {
            result.visited += 1;
            if let NodePayload::Evidence(evidence) = &node.payload {
                if evidence.source_artifact_sha256 == artifact_sha256 {
                    result.push(evidence.clone(), self.limits.max_query_results);
                }
            }
        }
        result
    }

    /// All artifacts derived from one artifact digest.
    pub fn derived_artifacts(&self, artifact_sha256: &str) -> QueryResult<ArtifactNode> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        let Some(node_id) = self.artifact_by_digest.get(artifact_sha256).copied() else {
            return result;
        };
        let Some(edges) = self.incoming.get(node_id) else {
            return result;
        };
        for edge in edges {
            result.visited += 1;
            if !is_artifact_lineage(edge) {
                continue;
            }
            if let Some(source) = self.node_by_id.get(edge.source_node_id.as_str()) {
                if let NodePayload::Artifact(artifact) = &source.payload {
                    result.push(artifact.clone(), self.limits.max_query_results);
                }
            }
        }
        result
    }

    /// Operations that consumed or produced one artifact digest.
    pub fn operations_for_artifact(&self, artifact_sha256: &str) -> QueryResult<OperationNode> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        if let Some(operations) = self.operations_by_artifact.get(artifact_sha256) {
            for operation in operations {
                result.visited += 1;
                let operation: &OperationNode = operation;
                if seen.insert(operation.operation_id.as_str()) {
                    result.push(operation.clone(), self.limits.max_query_results);
                }
            }
        }
        result
    }

    /// Evidence supporting one binary-finding node.
    pub fn evidence_for_finding(&self, finding_node_id: &str) -> QueryResult<EvidenceNode> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        if let Some(edges) = self.outgoing.get(finding_node_id) {
            for edge in edges {
                result.visited += 1;
                if edge.relationship != RelationshipType::SupportedBy {
                    continue;
                }
                if let Some(target) = self.node_by_id.get(edge.destination_node_id.as_str()) {
                    if let NodePayload::Evidence(evidence) = &target.payload {
                        result.push(evidence.clone(), self.limits.max_query_results);
                    }
                }
            }
        }
        result
    }

    /// Trace one artifact back to its original ancestors.
    ///
    /// Each item is a path of artifact digests from the queried artifact to a
    /// terminal ancestor (or the depth limit). Paths are bounded in number and
    /// depth; cycles are cut.
    pub fn trace_artifact_origin(&self, artifact_sha256: &str) -> QueryResult<Vec<String>> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        let Some(start) = self.artifact_by_digest.get(artifact_sha256).copied() else {
            return result;
        };
        let mut queue: VecDeque<(String, Vec<String>, u32)> = VecDeque::new();
        queue.push_back((start.to_string(), vec![artifact_sha256.to_string()], 0));
        while let Some((node_id, path, depth)) = queue.pop_front() {
            result.visited += 1;
            let mut parents: Vec<&str> = Vec::new();
            if let Some(edges) = self.outgoing.get(node_id.as_str()) {
                for edge in edges {
                    if is_artifact_lineage(edge) {
                        parents.push(edge.destination_node_id.as_str());
                    }
                }
            }
            if parents.is_empty() || depth >= self.limits.max_traversal_depth {
                if depth >= self.limits.max_traversal_depth && !parents.is_empty() {
                    result.truncated = true;
                }
                result.push(path, self.limits.max_query_results);
                continue;
            }
            for parent in parents {
                if path.iter().any(|step| step == parent) {
                    continue; // cycle: cut this branch
                }
                if let Some(parent_node) = self.node_by_id.get(parent) {
                    if let NodePayload::Artifact(artifact) = &parent_node.payload {
                        let mut next = path.clone();
                        next.push(artifact.artifact_sha256.clone());
                        queue.push_back((parent.to_string(), next, depth + 1));
                    }
                }
            }
        }
        result.items.sort();
        result.items.dedup();
        result
    }

    /// Bounded ancestor walk (incoming edges), breadth first.
    pub fn ancestors(&self, node_id: &str, max_depth: u32) -> QueryResult<PathStep> {
        self.walk(node_id, max_depth, false)
    }

    /// Bounded descendant walk (outgoing edges), breadth first.
    pub fn descendants(&self, node_id: &str, max_depth: u32) -> QueryResult<PathStep> {
        self.walk(node_id, max_depth, true)
    }

    fn walk(&self, node_id: &str, max_depth: u32, forward: bool) -> QueryResult<PathStep> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        if !self.node_by_id.contains_key(node_id) {
            return result;
        }
        let depth_limit = max_depth.min(self.limits.max_traversal_depth);
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<(String, u32, Option<String>)> = VecDeque::new();
        visited.insert(node_id);
        queue.push_back((node_id.to_string(), 0, None));
        while let Some((current, depth, via)) = queue.pop_front() {
            result.visited += 1;
            if current != node_id {
                result.push(
                    PathStep {
                        node_id: current.clone(),
                        depth,
                        via_edge_id: via,
                    },
                    self.limits.max_query_results,
                );
            }
            if depth >= depth_limit {
                if depth == depth_limit {
                    // Only mark truncation when there is something beyond.
                    let edges = if forward {
                        self.outgoing.get(current.as_str())
                    } else {
                        self.incoming.get(current.as_str())
                    };
                    if edges.is_some_and(|edges| !edges.is_empty()) {
                        result.truncated = true;
                    }
                }
                continue;
            }
            let edges = if forward {
                self.outgoing.get(current.as_str())
            } else {
                self.incoming.get(current.as_str())
            };
            if let Some(edges) = edges {
                for edge in edges {
                    let next = if forward {
                        edge.destination_node_id.as_str()
                    } else {
                        edge.source_node_id.as_str()
                    };
                    if visited.insert(next) {
                        queue.push_back((next.to_string(), depth + 1, Some(edge.edge_id.clone())));
                    }
                }
            }
        }
        result
    }

    /// Weakly connected components of the whole graph.
    pub fn disconnected_components(&self) -> QueryResult<ComponentSummary> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for edge in &self.graph.edges {
            if !self.node_by_id.contains_key(edge.source_node_id.as_str())
                || !self
                    .node_by_id
                    .contains_key(edge.destination_node_id.as_str())
            {
                continue;
            }
            adjacency
                .entry(edge.source_node_id.as_str())
                .or_default()
                .insert(edge.destination_node_id.as_str());
            adjacency
                .entry(edge.destination_node_id.as_str())
                .or_default()
                .insert(edge.source_node_id.as_str());
        }
        for start in self.node_by_id.keys().copied() {
            if !visited.insert(start) {
                continue;
            }
            let mut queue: VecDeque<&str> = VecDeque::new();
            queue.push_back(start);
            let mut members: Vec<&str> = Vec::new();
            while let Some(current) = queue.pop_front() {
                result.visited += 1;
                members.push(current);
                if let Some(neighbors) = adjacency.get(current) {
                    for next in neighbors {
                        if visited.insert(next) {
                            queue.push_back(next);
                        }
                    }
                }
            }
            members.sort_unstable();
            let edge_count: usize = members
                .iter()
                .map(|node| adjacency.get(node).map(BTreeSet::len).unwrap_or(0))
                .sum::<usize>()
                / 2;
            let sample_node_ids: Vec<String> = members
                .iter()
                .take(8)
                .map(|node| (*node).to_string())
                .collect();
            result.push(
                ComponentSummary {
                    node_count: members.len(),
                    edge_count,
                    sample_node_ids,
                },
                self.limits.max_query_results,
            );
        }
        result
    }

    /// Nodes with no incident edge, and nodes whose id does not match content.
    pub fn invalid_or_unreferenced_nodes(&self) -> QueryResult<InvalidElement> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        for node in self.node_by_id.values() {
            result.visited += 1;
            let referenced = self.outgoing.contains_key(node.node_id.as_str())
                || self.incoming.contains_key(node.node_id.as_str());
            if !referenced {
                result.push(
                    InvalidElement {
                        node_id: node.node_id.clone(),
                        reason: "UNREFERENCED".to_string(),
                    },
                    self.limits.max_query_results,
                );
            }
            if node.payload.compute_id() != node.node_id {
                result.push(
                    InvalidElement {
                        node_id: node.node_id.clone(),
                        reason: "ID_MISMATCH".to_string(),
                    },
                    self.limits.max_query_results,
                );
            }
        }
        result
    }

    /// All binary findings attached to one artifact digest.
    pub fn binary_findings_for_artifact(
        &self,
        artifact_sha256: &str,
    ) -> QueryResult<BinaryFindingNode> {
        let mut result = QueryResult::new(self.limits.max_query_results);
        for node in self.node_by_id.values() {
            result.visited += 1;
            if let NodePayload::BinaryFinding(finding) = &node.payload {
                if finding.artifact_sha256 == artifact_sha256 {
                    result.push(finding.clone(), self.limits.max_query_results);
                }
            }
        }
        result
    }
}

fn is_artifact_lineage(edge: &GraphEdge) -> bool {
    matches!(
        edge.relationship,
        RelationshipType::DerivedFrom
            | RelationshipType::ExtractedFrom
            | RelationshipType::DecodedFrom
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::GraphLimits;

    #[test]
    fn empty_graph_queries_are_bounded_and_empty() {
        let graph = InvestigationGraph {
            schema_version: crate::model::GRAPH_SCHEMA_VERSION.to_string(),
            case_id: "case-test".to_string(),
            report_schema_version: "layertrace.report.v1".to_string(),
            tool: layertrace_core::ToolInfo {
                name: "LayerTrace".to_string(),
                version: "0.0.0".to_string(),
            },
            graph_id: String::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        let query = GraphQuery::new(&graph, &GraphLimits::tiny());
        assert!(
            query
                .evidence_for_artifact("0".repeat(64).as_str())
                .items
                .is_empty()
        );
        assert!(query.disconnected_components().items.is_empty());
        assert!(query.invalid_or_unreferenced_nodes().items.is_empty());
        assert!(query.ancestors("nd-missing", 4).items.is_empty());
    }
}
