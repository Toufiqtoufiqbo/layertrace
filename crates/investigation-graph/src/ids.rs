//! Canonical, domain-separated SHA-256 identity for graph elements.
//!
//! Every identifier is a SHA-256 digest over a structured encoding where each
//! field is prefixed by its name length, its name, its value length and its
//! value. Length prefixes make the encoding unambiguous even when field values
//! contain separators, newlines or the bytes of another field.

use sha2::{Digest, Sha256};

/// Domain tag for node identifiers.
pub const NODE_DOMAIN: &str = "layertrace.graph.node.v1";
/// Domain tag for edge identifiers.
pub const EDGE_DOMAIN: &str = "layertrace.graph.edge.v1";
/// Domain tag for operation identifiers stored inside operation nodes.
pub const OPERATION_DOMAIN: &str = "layertrace.graph.operation.v1";

/// Incremental canonical encoder.
#[derive(Debug, Clone)]
pub struct CanonicalHasher {
    hasher: Sha256,
}

impl CanonicalHasher {
    /// Start a hasher in the given domain.
    pub fn new(domain: &str) -> Self {
        let mut hasher = Sha256::new();
        push(&mut hasher, domain.as_bytes());
        Self { hasher }
    }

    /// Add a named field with raw bytes.
    pub fn field(mut self, name: &str, value: &[u8]) -> Self {
        push(&mut self.hasher, name.as_bytes());
        push(&mut self.hasher, value);
        self
    }

    /// Add a named string field.
    pub fn string(self, name: &str, value: &str) -> Self {
        self.field(name, value.as_bytes())
    }

    /// Add a named unsigned 64-bit field as fixed-width big-endian bytes.
    pub fn u64(self, name: &str, value: u64) -> Self {
        self.field(name, &value.to_be_bytes())
    }

    /// Add a named unsigned 32-bit field as fixed-width big-endian bytes.
    pub fn u32(self, name: &str, value: u32) -> Self {
        self.field(name, &value.to_be_bytes())
    }

    /// Add a named boolean field.
    pub fn bool(self, name: &str, value: bool) -> Self {
        self.field(name, &[u8::from(value)])
    }

    /// Add an optional string field with an explicit presence marker.
    pub fn optional_string(self, name: &str, value: Option<&str>) -> Self {
        match value {
            Some(value) => self.field(name, &[1]).field(name, value.as_bytes()),
            None => self.field(name, &[0]),
        }
    }

    /// Add an optional unsigned 64-bit field with an explicit presence marker.
    pub fn optional_u64(self, name: &str, value: Option<u64>) -> Self {
        match value {
            Some(value) => self.field(name, &[1]).field(name, &value.to_be_bytes()),
            None => self.field(name, &[0]),
        }
    }

    /// Finish and return the lowercase hexadecimal digest.
    pub fn finish_hex(self) -> String {
        layertrace_core::to_hex(&self.hasher.finalize())
    }
}

fn push(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

/// Whether `value` is a canonical graph node identifier (`nd-` + SHA-256 hex).
pub fn is_node_id(value: &str) -> bool {
    value
        .strip_prefix("nd-")
        .is_some_and(layertrace_core::is_sha256_hex)
}

/// Whether `value` is a canonical graph edge identifier (`ed-` + SHA-256 hex).
pub fn is_edge_id(value: &str) -> bool {
    value
        .strip_prefix("ed-")
        .is_some_and(layertrace_core::is_sha256_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        CanonicalHasher::new(NODE_DOMAIN)
            .string("kind", "ARTIFACT")
            .string("digest", "abc")
            .u64("size", 3)
            .finish_hex()
    }

    #[test]
    fn identical_inputs_identical_ids() {
        assert_eq!(sample(), sample());
        assert_eq!(sample().len(), 64);
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        let ab = CanonicalHasher::new(NODE_DOMAIN)
            .string("a", "ab")
            .string("b", "c")
            .finish_hex();
        let a_bc = CanonicalHasher::new(NODE_DOMAIN)
            .string("a", "a")
            .string("b", "bc")
            .finish_hex();
        assert_ne!(ab, a_bc);
    }

    #[test]
    fn domains_separate_identity() {
        let node = CanonicalHasher::new(NODE_DOMAIN)
            .string("x", "y")
            .finish_hex();
        let edge = CanonicalHasher::new(EDGE_DOMAIN)
            .string("x", "y")
            .finish_hex();
        assert_ne!(node, edge);
    }

    #[test]
    fn field_order_changes_identity() {
        let first = CanonicalHasher::new(NODE_DOMAIN)
            .string("a", "1")
            .string("b", "2")
            .finish_hex();
        let second = CanonicalHasher::new(NODE_DOMAIN)
            .string("b", "2")
            .string("a", "1")
            .finish_hex();
        assert_ne!(first, second);
    }

    #[test]
    fn optional_presence_is_encoded() {
        let empty = CanonicalHasher::new(NODE_DOMAIN)
            .optional_string("x", None)
            .finish_hex();
        let blank = CanonicalHasher::new(NODE_DOMAIN)
            .optional_string("x", Some(""))
            .finish_hex();
        assert_ne!(empty, blank);
    }

    #[test]
    fn identifier_shapes() {
        assert!(is_node_id(&format!("nd-{}", "a".repeat(64))));
        assert!(!is_node_id(&format!("nd-{}", "A".repeat(64))));
        assert!(!is_node_id("ed-xyz"));
        assert!(is_edge_id(&format!("ed-{}", "0".repeat(64))));
        assert!(!is_edge_id(&format!("nd-{}", "0".repeat(64))));
    }
}
