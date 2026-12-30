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
        let Some(&start_node_id) = self.artifact_by_digest.get(artifact_sha256) else {
            return result;
        };
        let Some(start_node) = self.node_by_id.get(start_node_id) else {
            return result;
        };
        let NodePayload::Artifact(start_artifact) = &start_node.payload else {
            return result;
        };
        // Bound total expanded path states, not only emitted terminal paths:
        // a dense lineage DAG can otherwise generate exponentially many paths.
        // The absolute cap limits memory even when callers raise both limits.
        const MAX_TRACE_STATES: usize = 1_000_000;
        let max_work = self
            .limits
            .max_query_results
            .saturating_mul(self.limits.max_traversal_depth as usize + 1)
            .clamp(1, MAX_TRACE_STATES);
        // States share path prefixes through parent indexes instead of
        // cloning the whole path for every pending branch.
        struct PathEntry<'a> {
            node_id: &'a str,
            artifact_sha256: &'a str,
            parent: Option<usize>,
        }
        fn path_contains(arena: &[PathEntry<'_>], mut index: usize, node_id: &str) -> bool {
            loop {
                if arena[index].node_id == node_id {
                    return true;
                }
                match arena[index].parent {
                    Some(parent) => index = parent,
                    None => return false,
                }
            }
        }
        fn reconstruct_path(arena: &[PathEntry<'_>], mut index: usize) -> Vec<String> {
            let mut path = Vec::new();
            loop {
                path.push(arena[index].artifact_sha256.to_string());
                match arena[index].parent {
                    Some(parent) => index = parent,
                    None => break,
                }
            }
            path.reverse();
            path
        }

        let mut arena: Vec<PathEntry<'_>> = Vec::with_capacity(max_work.min(1024));
        arena.push(PathEntry {
            node_id: start_node_id,
            artifact_sha256: start_artifact.artifact_sha256.as_str(),
            parent: None,
        });
        let mut stack: Vec<(usize, u32)> = vec![(0, 0)];
        let mut lineage_cache: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        let mut work_truncated = false;
        while let Some((path_index, depth)) = stack.pop() {
            result.visited += 1;
            let current_node_id = arena[path_index].node_id;
            let parents = lineage_cache.entry(current_node_id).or_insert_with(|| {
                let mut parents = Vec::new();
                if let Some(edges) = self.outgoing.get(current_node_id) {
                    for edge in edges {
                        if !is_artifact_lineage(edge) {
                            continue;
                        }
                        if let Some(parent_node) =
                            self.node_by_id.get(edge.destination_node_id.as_str())
                        {
                            if let NodePayload::Artifact(artifact) = &parent_node.payload {
                                parents.push((
                                    parent_node.node_id.as_str(),
                                    artifact.artifact_sha256.as_str(),
                                ));
                            }
                        }
                    }
                }
                parents
            });
            if parents.is_empty() || depth >= self.limits.max_traversal_depth {
                if depth >= self.limits.max_traversal_depth && !parents.is_empty() {
                    work_truncated = true;
                }
                result.push(
                    reconstruct_path(&arena, path_index),
                    self.limits.max_query_results,
                );
                continue;
            }
            for &(parent_node_id, parent_artifact_sha256) in parents.iter().rev() {
                if path_contains(&arena, path_index, parent_node_id) {
                    continue; // cycle: cut this branch
                }
                if result.visited.saturating_add(stack.len()) >= max_work {
                    work_truncated = true;
                    break;
                }
                let next_index = arena.len();
                arena.push(PathEntry {
                    node_id: parent_node_id,
                    artifact_sha256: parent_artifact_sha256,
                    parent: Some(path_index),
                });
                stack.push((next_index, depth + 1));
            }
        }
        result.truncated |= work_truncated;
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
        let mut components: Vec<Vec<&str>> = Vec::new();
        let mut component_of: BTreeMap<&str, usize> = BTreeMap::new();
        for start in self.node_by_id.keys().copied() {
            if !visited.insert(start) {
                continue;
            }
            let component_index = components.len();
            let mut queue: VecDeque<&str> = VecDeque::new();
            queue.push_back(start);
            let mut members: Vec<&str> = Vec::new();
            while let Some(current) = queue.pop_front() {
                result.visited += 1;
                members.push(current);
                component_of.insert(current, component_index);
                if let Some(neighbors) = adjacency.get(current) {
                    for &next in neighbors {
                        if visited.insert(next) {
                            queue.push_back(next);
                        }
                    }
                }
            }
            components.push(members);
        }
        // Count actual edges (parallel edges included), not distinct
        // endpoint pairs, in each component.
        let mut edge_counts = vec![0usize; components.len()];
        for edge in &self.graph.edges {
            if let (Some(&source_component), Some(&destination_component)) = (
                component_of.get(edge.source_node_id.as_str()),
                component_of.get(edge.destination_node_id.as_str()),
            ) {
                if source_component == destination_component {
                    edge_counts[source_component] += 1;
                }
            }
        }
        for (members, edge_count) in components.into_iter().zip(edge_counts) {
            let mut members = members;
            members.sort_unstable();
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
