//! Explicit resource limits for graph construction, validation and queries.
//!
//! The graph engine processes untrusted or partially trusted investigation
//! data. Every limit is clamped by [`GraphLimits::sanitized`] so a hostile
//! configuration or exported document cannot request unbounded work.

use serde::{Deserialize, Serialize};

/// Resource envelope applied to every graph operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphLimits {
    /// Maximum number of nodes accepted into one graph.
    pub max_nodes: usize,
    /// Maximum number of edges accepted into one graph.
    pub max_edges: usize,
    /// Maximum depth of ancestor/descendant and provenance walks.
    pub max_traversal_depth: u32,
    /// Maximum number of items returned by one query.
    pub max_query_results: usize,
    /// Maximum serialized size of the graph in bytes.
    pub max_serialized_bytes: usize,
    /// Maximum length of a provenance hierarchy chain.
    pub max_provenance_chain: usize,
    /// Maximum metadata entries on one binary-finding node.
    pub max_metadata_entries: usize,
    /// Maximum length of one stored string field.
    pub max_string_length: usize,
}

impl Default for GraphLimits {
    fn default() -> Self {
        Self {
            max_nodes: 200_000,
            max_edges: 500_000,
            max_traversal_depth: 64,
            max_query_results: 1_000,
            max_serialized_bytes: 64 * 1024 * 1024,
            max_provenance_chain: 64,
            max_metadata_entries: 64,
            max_string_length: 4_096,
        }
    }
}

impl GraphLimits {
    /// Hard ceiling for nodes, independent of configuration.
    pub const HARD_MAX_NODES: usize = 2_000_000;
    /// Hard ceiling for edges.
    pub const HARD_MAX_EDGES: usize = 5_000_000;
    /// Hard ceiling for traversal depth.
    pub const HARD_MAX_DEPTH: u32 = 256;
    /// Hard ceiling for query results.
    pub const HARD_MAX_QUERY_RESULTS: usize = 100_000;
    /// Hard ceiling for serialized graph size (512 MiB).
    pub const HARD_MAX_SERIALIZED_BYTES: usize = 512 * 1024 * 1024;
    /// Hard ceiling for provenance chain length.
    pub const HARD_MAX_PROVENANCE_CHAIN: usize = 256;
    /// Hard ceiling for metadata entries per node.
    pub const HARD_MAX_METADATA_ENTRIES: usize = 256;
    /// Hard ceiling for one stored string.
    pub const HARD_MAX_STRING_LENGTH: usize = 64 * 1024;

    /// Clamp every field into the safe envelope.
    pub fn sanitized(mut self) -> Self {
        self.max_nodes = self.max_nodes.clamp(1, Self::HARD_MAX_NODES);
        self.max_edges = self.max_edges.clamp(1, Self::HARD_MAX_EDGES);
        self.max_traversal_depth = self.max_traversal_depth.clamp(1, Self::HARD_MAX_DEPTH);
        self.max_query_results = self
            .max_query_results
            .clamp(1, Self::HARD_MAX_QUERY_RESULTS);
        self.max_serialized_bytes = self
            .max_serialized_bytes
            .clamp(1, Self::HARD_MAX_SERIALIZED_BYTES);
        self.max_provenance_chain = self
            .max_provenance_chain
            .clamp(1, Self::HARD_MAX_PROVENANCE_CHAIN);
        self.max_metadata_entries = self
            .max_metadata_entries
            .clamp(1, Self::HARD_MAX_METADATA_ENTRIES);
        self.max_string_length = self
            .max_string_length
            .clamp(16, Self::HARD_MAX_STRING_LENGTH);
        self
    }

    /// Limits used by tests: small enough to exercise truncation quickly.
    pub fn tiny() -> Self {
        Self {
            max_nodes: 64,
            max_edges: 128,
            max_traversal_depth: 4,
            max_query_results: 8,
            max_serialized_bytes: 1024 * 1024,
            max_provenance_chain: 8,
            max_metadata_entries: 8,
            max_string_length: 256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_within_the_hard_envelope() {
        let limits = GraphLimits::default();
        assert_eq!(limits.clone().sanitized(), limits);
    }

    #[test]
    fn hostile_values_are_clamped() {
        let hostile = GraphLimits {
            max_nodes: usize::MAX,
            max_edges: usize::MAX,
            max_traversal_depth: u32::MAX,
            max_query_results: usize::MAX,
            max_serialized_bytes: usize::MAX,
            max_provenance_chain: usize::MAX,
            max_metadata_entries: usize::MAX,
            max_string_length: 0,
        }
        .sanitized();
        assert_eq!(hostile.max_nodes, GraphLimits::HARD_MAX_NODES);
        assert_eq!(hostile.max_edges, GraphLimits::HARD_MAX_EDGES);
        assert_eq!(hostile.max_traversal_depth, GraphLimits::HARD_MAX_DEPTH);
        assert_eq!(
            hostile.max_query_results,
            GraphLimits::HARD_MAX_QUERY_RESULTS
        );
        assert_eq!(
            hostile.max_serialized_bytes,
            GraphLimits::HARD_MAX_SERIALIZED_BYTES
        );
        assert_eq!(
            hostile.max_provenance_chain,
            GraphLimits::HARD_MAX_PROVENANCE_CHAIN
        );
        assert_eq!(
            hostile.max_metadata_entries,
            GraphLimits::HARD_MAX_METADATA_ENTRIES
        );
        assert_eq!(hostile.max_string_length, 16);
    }

    #[test]
    fn deserializes_with_missing_fields() {
        let limits: GraphLimits = serde_json::from_str(r#"{"max_nodes": 5}"#).unwrap();
        assert_eq!(limits.max_nodes, 5);
        assert_eq!(limits.max_edges, GraphLimits::default().max_edges);
    }
}
