//! Property-based tests for the investigation graph.
//!
//! The fixtures are synthetic. Properties cover JSON and export round-trips,
//! identifier stability, input-order independence, bounded queries and the
//! rejection of invalid graph elements.

mod common;

use common::{chain_source, digest, permuted, sample_source};
use layertrace_core::Confidence;
use layertrace_investigation_graph::{
    FileFact, GraphBuilder, GraphError, GraphExport, GraphLimits, GraphSourceRecord,
    InvestigationGraph, InvestigationSource, NodePayload, RelationshipType, from_json,
    to_json_pretty, validate_graph,
};
use proptest::prelude::*;

fn build(source: &InvestigationSource) -> InvestigationGraph {
    GraphBuilder::new(GraphLimits::default())
        .build(source)
        .expect("well-formed synthetic source builds")
}

/// Deterministic Fisher-Yates shuffle driven by an arbitrary seed.
fn shuffle<T>(items: &mut [T], mut state: u64) {
    for index in (1..items.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let pick = ((state >> 33) as usize) % (index + 1);
        items.swap(index, pick);
    }
}

fn shuffled(mut source: InvestigationSource, seed: u64) -> InvestigationSource {
    shuffle(&mut source.roots, seed ^ 0x01);
    shuffle(&mut source.files, seed ^ 0x02);
    shuffle(&mut source.layers, seed ^ 0x03);
    shuffle(&mut source.evidence, seed ^ 0x04);
    shuffle(&mut source.binaries, seed ^ 0x05);
    for binary in &mut source.binaries {
        shuffle(&mut binary.sections, seed ^ 0x06);
        shuffle(&mut binary.imports, seed ^ 0x07);
        shuffle(&mut binary.exports, seed ^ 0x08);
        shuffle(&mut binary.indicators, seed ^ 0x09);
    }
    source
}

fn error_codes(report: &layertrace_investigation_graph::ValidationReport) -> Vec<String> {
    report
        .errors
        .iter()
        .map(|issue| issue.code.clone())
        .collect()
}

fn layer_node_id(graph: &InvestigationGraph, layer_id: &str) -> String {
    graph
        .nodes
        .iter()
        .find(
            |node| matches!(&node.payload, NodePayload::Layer(layer) if layer.layer_id == layer_id),
        )
        .expect("layer node")
        .node_id
        .clone()
}

fn export_roundtrip(graph: &InvestigationGraph, limits: &GraphLimits) {
    let source = GraphSourceRecord::from_case(
        graph.case_id.clone(),
        graph.report_schema_version.clone(),
        Some("ab".repeat(32)),
        true,
    );
    let export = GraphExport::new(graph.clone(), source, limits).expect("export validates");
    let text = export.to_json_pretty().expect("export serializes");
    let restored = GraphExport::from_json(&text).expect("export parses");
    assert_eq!(restored, export);
    assert_eq!(&restored.graph, graph);
    let validation = restored.revalidate(limits);
    assert!(validation.valid, "{:#?}", validation.errors);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn sample_graph_permutations_are_identical_and_roundtrip(seed in any::<u64>()) {
        let source = sample_source();
        let first = build(&source);
        let second = build(&source);
        let permuted = build(&shuffled(source.clone(), seed));

        prop_assert_eq!(&first, &second, "repeated construction is stable");
        prop_assert_eq!(&first, &permuted, "construction is order-independent");
        prop_assert_eq!(&first, &build(&source), "ID computation is deterministic");
        prop_assert_eq!(&first.graph_id, &permuted.graph_id);

        for node in &first.nodes {
            prop_assert_eq!(&node.node_id, &node.payload.compute_id(), "node id stable");
        }
        for edge in &first.edges {
            prop_assert_eq!(&edge.edge_id, &edge.compute_id(), "edge id stable");
        }
        let computed_graph_id = first.compute_id().expect("graph id computes");
        prop_assert_eq!(&computed_graph_id, &first.graph_id);

        let limits = GraphLimits::default();
        let validation = validate_graph(&first, &limits);
        prop_assert!(validation.valid, "{:?}", validation.errors);
        prop_assert!(validation.warnings.is_empty(), "{:?}", validation.warnings);

        let pretty = to_json_pretty(&first).expect("pretty JSON");
        let restored = from_json(&pretty).expect("pretty JSON parses");
        prop_assert_eq!(&restored, &first);
        prop_assert!(validate_graph(&restored, &limits).valid);
        let compact = serde_json::to_string(&first).expect("compact JSON");
        let restored_compact = from_json(&compact).expect("compact JSON parses");
        prop_assert_eq!(&restored_compact, &first);
        prop_assert_eq!(pretty, to_json_pretty(&permuted).expect("pretty JSON"));

        export_roundtrip(&first, &limits);
        export_roundtrip(&permuted, &limits);
    }

    #[test]
    fn chains_build_validate_and_roundtrip(length in 1usize..=12, seed in any::<u64>()) {
        let source = chain_source(length);
        let graph = build(&source);
        let permuted = build(&shuffled(source.clone(), seed));

        prop_assert_eq!(&graph, &permuted);
        prop_assert_eq!(&graph, &build(&source));
        prop_assert_eq!(
            graph.nodes.len(),
            length * 4 - 1,
            "artifacts, layers, operations and evidence records"
        );
        prop_assert_eq!(
            graph.edges.len(),
            length * 6 - 4,
            "layer/evidence anchoring, lineage, produced and parent edges"
        );

        let limits = GraphLimits::default();
        let validation = validate_graph(&graph, &limits);
        prop_assert!(validation.valid, "{:?}", validation.errors);
        prop_assert_eq!(validation.nodes_checked, graph.nodes.len());
        prop_assert_eq!(validation.edges_checked, graph.edges.len());

        // Every edge relationship is one of the recorded types.
        for edge in &graph.edges {
            prop_assert!(matches!(
                edge.relationship,
                RelationshipType::ExtractedFrom
                    | RelationshipType::DecodedFrom
                    | RelationshipType::DerivedFrom
                    | RelationshipType::Produced
                    | RelationshipType::References
                    | RelationshipType::SupportedBy
            ));
            prop_assert!(!edge.provenance.record_id.is_empty());
        }

        let pretty = to_json_pretty(&graph).expect("graph JSON");
        let restored = from_json(&pretty).expect("graph parses");
        prop_assert_eq!(&restored, &graph);
        let restored_id = restored.compute_id().expect("graph id");
        prop_assert_eq!(&restored_id, &graph.graph_id);
        export_roundtrip(&graph, &limits);
    }

    #[test]
    fn traversal_and_queries_are_bounded(
        length in 1usize..=18,
        depth in 0u32..=32,
        result_cap in 1usize..=8,
        seed in any::<u64>(),
    ) {
        let graph = build(&chain_source(length));
        let limits = GraphLimits {
            max_traversal_depth: depth,
            max_query_results: result_cap,
            ..GraphLimits::default()
        }
        .sanitized();
        let effective_depth = limits.max_traversal_depth;
        let query = graph.query(&limits);

        let root_layer = layer_node_id(&graph, "layer-0000");
        // The root layer only points at its artifact, so its descendant walk
        // reaches exactly that one node within the sanitized depth (>= 1).
        let descendants = query.descendants(&root_layer, u32::MAX);
        prop_assert!(result_cap >= 1 && effective_depth >= 1);
        prop_assert_eq!(descendants.items.len(), 1);
        prop_assert_eq!(descendants.items[0].depth, 1);
        prop_assert!(!descendants.truncated);
        prop_assert_eq!(descendants.visited, 2);
        prop_assert!(graph.node(&descendants.items[0].node_id).is_some());
        prop_assert!(descendants.items[0].via_edge_id.is_some());

        // Ancestor walk from the root layer reaches child layers and their
        // operations, capped by both the depth and the result limits.
        let ancestors = query.ancestors(&root_layer, u32::MAX);
        prop_assert!(ancestors.items.len() <= result_cap);
        prop_assert!(ancestors.items.len() < graph.nodes.len());
        prop_assert!(ancestors.visited <= graph.nodes.len());
        let mut seen = std::collections::BTreeSet::new();
        for step in &ancestors.items {
            prop_assert!(step.depth >= 1);
            prop_assert!(step.depth <= effective_depth, "step exceeds depth cap");
            prop_assert!(seen.insert(step.node_id.clone()), "walk visits each node once");
            prop_assert!(graph.node(&step.node_id).is_some());
            prop_assert!(step.via_edge_id.is_some());
        }
        if result_cap >= 2 * length && effective_depth >= length as u32 {
            prop_assert_eq!(ancestors.items.len(), 2 * length - 2);
            prop_assert_eq!(ancestors.visited, 2 * length - 1);
            prop_assert!(!ancestors.truncated);
        }

        // Ancestor walk on the deepest layer stays bounded.
        let leaf_layer = layer_node_id(&graph, &format!("layer-{:04}", length - 1));
        let leaf_ancestors = query.ancestors(&leaf_layer, effective_depth);
        prop_assert!(leaf_ancestors.items.len() <= result_cap);
        prop_assert!(leaf_ancestors.visited <= graph.nodes.len());
        for step in &leaf_ancestors.items {
            prop_assert!(step.depth <= effective_depth);
            prop_assert!(graph.node(&step.node_id).is_some());
        }

        // Artifact-scoped queries stay within the result cap.
        let middle = length / 2;
        let artifact = digest(middle as u8);
        let evidence = query.evidence_for_artifact(&artifact);
        prop_assert!(evidence.items.len() <= result_cap);
        prop_assert!(evidence.visited <= graph.nodes.len());
        for item in &evidence.items {
            prop_assert_eq!(&item.source_artifact_sha256, &artifact);
            prop_assert_eq!(&item.evidence_id, &format!("ev-{middle:04}"));
        }
        let operations = query.operations_for_artifact(&artifact);
        prop_assert!(operations.items.len() <= result_cap);
        for operation in &operations.items {
            prop_assert!(
                operation.input_artifact_sha256 == artifact
                    || operation.output_artifact_sha256 == artifact
            );
        }
        let lineages = query.trace_artifact_origin(&digest((length - 1) as u8));
        prop_assert!(lineages.items.len() <= result_cap);
        let leaf_artifact = digest((length - 1) as u8);
        let root_artifact = digest(0);
        for path in &lineages.items {
            prop_assert!(!path.is_empty());
            if length >= 2 {
                prop_assert!(path.len() >= 2);
            }
            prop_assert_eq!(path.first().map(String::as_str), Some(leaf_artifact.as_str()));
            if effective_depth >= (length - 1) as u32 {
                // The depth cap did not cut the single lineage path short.
                prop_assert_eq!(path.last().map(String::as_str), Some(root_artifact.as_str()));
            }
            prop_assert!(path.len() <= effective_depth as usize + 1);
        }
        let components = query.disconnected_components();
        prop_assert!(components.items.len() <= result_cap);
        prop_assert_eq!(components.items.len(), 1, "the chain is connected");
        let invalid = query.invalid_or_unreferenced_nodes();
        prop_assert!(invalid.items.len() <= result_cap);

        // Flipping or shuffling the source does not change the graph.
        let reordered = build(&shuffled(chain_source(length), seed));
        prop_assert_eq!(&graph, &reordered);
    }

    #[test]
    fn arbitrary_edge_endpoint_mutations_are_rejected(
        edge_index in any::<usize>(),
        mutate_source in any::<bool>(),
    ) {
        let graph = build(&sample_source());
        let mut broken = graph.clone();
        let missing = format!("nd-{}", "0".repeat(64));
        let edge_count = broken.edges.len();
        let edge = &mut broken.edges[edge_index % edge_count];
        if mutate_source {
            edge.source_node_id = missing;
        } else {
            edge.destination_node_id = missing;
        }
        edge.edge_id = edge.compute_id();
        broken.graph_id = broken.compute_id().expect("tampered graph id");

        let report = validate_graph(&broken, &GraphLimits::default());
        prop_assert!(!report.valid);
        let codes = error_codes(&report);
        prop_assert!(
            codes.iter().any(|code| code == "MISSING_ENDPOINT"),
            "expected MISSING_ENDPOINT, got {codes:?}"
        );

        // A dangling provenance reference must also be rejected by export.
        let source = GraphSourceRecord::from_case(
            broken.case_id.clone(),
            broken.report_schema_version.clone(),
            None,
            false,
        );
        let export = GraphExport::new(broken, source, &GraphLimits::default());
        prop_assert!(export.is_err());
    }

    #[test]
    fn arbitrary_edge_id_mutations_are_rejected(edge_index in any::<usize>()) {
        let graph = build(&sample_source());
        let mut broken = graph.clone();
        let edge_count = broken.edges.len();
        let edge = &mut broken.edges[edge_index % edge_count];
        edge.creation_method.push_str(" (tampered)");
        // The stored edge id no longer matches the mutated content.
        let report = validate_graph(&broken, &GraphLimits::default());
        prop_assert!(!report.valid);
        let codes = error_codes(&report);
        prop_assert!(
            codes.iter().any(|code| code == "EDGE_ID_MISMATCH"),
            "expected EDGE_ID_MISMATCH, got {codes:?}"
        );
    }

    #[test]
    fn evidence_payload_tampering_without_recomputing_id_is_rejected(
        index in any::<usize>(),
    ) {
        let graph = build(&sample_source());
        let mut broken = graph.clone();
        let evidence_nodes: Vec<usize> = broken
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(position, node)| {
                matches!(node.payload, NodePayload::Evidence(_)).then_some(position)
            })
            .collect();
        let position = evidence_nodes[index % evidence_nodes.len()];
        if let NodePayload::Evidence(evidence) = &mut broken.nodes[position].payload {
            evidence.description.push_str(" (tampered)");
        }
        let report = validate_graph(&broken, &GraphLimits::default());
        prop_assert!(!report.valid);
        let codes = error_codes(&report);
        prop_assert!(
            codes.iter().any(|code| code == "NODE_ID_MISMATCH"),
            "expected NODE_ID_MISMATCH, got {codes:?}"
        );
    }

    #[test]
    fn provenance_edge_removal_is_rejected(edge_index in any::<usize>()) {
        let graph = build(&sample_source());
        let provenance_positions: Vec<usize> = graph
            .edges
            .iter()
            .enumerate()
            .filter_map(|(position, edge)| {
                matches!(
                    edge.relationship,
                    RelationshipType::Produced | RelationshipType::SupportedBy
                )
                .then_some(position)
            })
            .collect();
        let mut broken = graph.clone();
        let position = provenance_positions[edge_index % provenance_positions.len()];
        broken.edges.remove(position);
        broken.graph_id = broken.compute_id().expect("graph id");
        let report = validate_graph(&broken, &GraphLimits::default());
        prop_assert!(!report.valid);
        let codes = error_codes(&report);
        prop_assert!(
            codes.iter().any(|code| code == "MISSING_PROVENANCE_EDGE"),
            "expected MISSING_PROVENANCE_EDGE, got {codes:?}"
        );
    }
}

// V0.2.1 adversarial property coverage: generated synthetic facts, tight
// limits, malformed documents and reproducible seeded replay. Kept as
// deterministic property tests with fixed case counts.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn generated_sources_are_deterministic_permutation_invariant_and_roundtrip(
        length in 1usize..=8,
        suffix in "[a-z0-9 _-]{0,24}",
        seed in any::<u64>(),
        duplicate in any::<bool>(),
    ) {
        let mut source = chain_source(length);
        source.case_id = format!("case-gen-{length}-{}", suffix.len());
        if let Some(evidence) = source.evidence.last_mut() {
            evidence.description.push_str(&suffix);
            evidence.description.push_str(" synthetic");
        }
        for index in 0..length {
            source.files.push(FileFact {
                artifact_sha256: digest(index as u8),
                layer_id: format!("layer-{index:04}"),
                size: 10,
                file_kind: "ZIP".to_string(),
                detection_confidence: Confidence::Confirmed,
            });
        }
        if duplicate {
            let layer = source.layers[0].clone();
            source.layers.push(layer);
            let evidence = source.evidence[0].clone();
            source.evidence.push(evidence);
            let file = source.files[0].clone();
            source.files.push(file);
        }

        let builder = GraphBuilder::new(GraphLimits::default());
        let graph = builder.build(&source).expect("generated source builds");
        let replay = builder.build(&source).expect("generated source rebuilds");
        prop_assert_eq!(&graph, &replay);
        let permuted_source = builder
            .build(&shuffled(source.clone(), seed))
            .expect("shuffled source builds");
        prop_assert_eq!(&graph, &permuted_source);
        let reversed = builder
            .build(&permuted(source.clone()))
            .expect("reversed source builds");
        prop_assert_eq!(&graph, &reversed);
        prop_assert_eq!(&graph.graph_id, &graph.compute_id().expect("graph id"));

        let limits = GraphLimits::default();
        let validation = validate_graph(&graph, &limits);
        prop_assert!(validation.valid, "{:?}", validation.errors);
        let pretty = to_json_pretty(&graph).expect("pretty JSON");
        let restored = from_json(&pretty).expect("pretty JSON parses");
        prop_assert_eq!(&restored, &graph);

        let record = GraphSourceRecord::from_case(
            graph.case_id.clone(),
            graph.report_schema_version.clone(),
            Some("cd".repeat(32)),
            true,
        );
        let export = GraphExport::new(graph.clone(), record, &limits).expect("export validates");
        let text = export.to_json_pretty().expect("export serializes");
        prop_assert_eq!(
            &text,
            &export.to_json_pretty().expect("export serialization is deterministic")
        );
        let parsed = GraphExport::from_json(&text).expect("export parses");
        prop_assert_eq!(&parsed, &export);
        prop_assert!(parsed.revalidate(&limits).valid);
    }

    #[test]
    fn tight_limits_reject_or_build_valid_bounded_graphs_without_panicking(
        length in 1usize..=10,
        max_nodes in 0usize..=40,
        max_edges in 0usize..=80,
        max_serialized_bytes in 0usize..=4096,
        max_provenance_chain in 0usize..=16,
        max_string_length in 0usize..=128,
        max_query_results in 0usize..=8,
        max_traversal_depth in 0u32..=8,
    ) {
        let limits = GraphLimits {
            max_nodes,
            max_edges,
            max_serialized_bytes,
            max_provenance_chain,
            max_string_length,
            max_query_results,
            max_traversal_depth,
            max_metadata_entries: 8,
        }
        .sanitized();
        let source = chain_source(length);
        let builder = GraphBuilder::new(limits.clone());
        let first = builder.build(&source);
        let first_debug = format!("{first:?}");
        let second = builder.build(&source);
        prop_assert_eq!(
            first_debug,
            format!("{second:?}"),
            "build result must be reproducible for the same source and limits"
        );

        match &first {
            Ok(graph) => {
                let validation = validate_graph(graph, &limits);
                prop_assert!(validation.valid, "{:?}", validation.errors);
                let query = graph.query(&limits);
                let trace = query.trace_artifact_origin(&digest((length - 1) as u8));
                prop_assert!(trace.items.len() <= limits.max_query_results);
                prop_assert!(
                    trace.visited
                        <= limits.max_query_results
                            * (limits.max_traversal_depth as usize + 1)
                );
                let components = query.disconnected_components();
                prop_assert!(components.items.len() <= limits.max_query_results);
                let unreferenced = query.invalid_or_unreferenced_nodes();
                prop_assert!(unreferenced.items.len() <= limits.max_query_results);
                let leaf = graph
                    .nodes
                    .iter()
                    .find(|node| {
                        matches!(
                            &node.payload,
                            NodePayload::Layer(layer)
                                if layer.layer_id == format!("layer-{:04}", length - 1)
                        )
                    })
                    .expect("leaf layer node")
                    .node_id
                    .clone();
                let ancestors = query.ancestors(&leaf, u32::MAX);
                prop_assert!(ancestors.items.len() <= limits.max_query_results);
                let descendants = query.descendants(&leaf, u32::MAX);
                prop_assert!(descendants.items.len() <= limits.max_query_results);
                for item in &ancestors.items {
                    prop_assert!(item.depth <= limits.max_traversal_depth);
                }
                for item in &descendants.items {
                    prop_assert!(item.depth <= limits.max_traversal_depth);
                }
            }
            Err(error) => {
                prop_assert!(
                    matches!(
                        error,
                        GraphError::LimitExceeded { .. } | GraphError::InvalidSource(_)
                    ),
                    "unexpected build error: {error:?}"
                );
            }
        }

        // A failed or successful tight-limit build never poisons later builds.
        let fresh = GraphBuilder::new(GraphLimits::default())
            .build(&chain_source(1))
            .expect("default builder remains usable");
        prop_assert!(validate_graph(&fresh, &GraphLimits::default()).valid);
    }

    #[test]
    fn malformed_documents_never_panic_when_parsed_validated_or_exported(
        bytes in proptest::collection::vec(any::<u8>(), 0..=512),
    ) {
        if let Ok(graph) = serde_json::from_slice::<InvestigationGraph>(&bytes) {
            let report = graph.validate(&GraphLimits::default());
            prop_assert_eq!(report.valid, report.errors.is_empty());
            if report.valid {
                let pretty = to_json_pretty(&graph).expect("valid graph serializes");
                let restored = from_json(&pretty).expect("valid graph parses");
                prop_assert_eq!(&restored, &graph);
            }
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Ok(export) = GraphExport::from_json(text) {
                let revalidation = export.revalidate(&GraphLimits::default());
                prop_assert_eq!(revalidation.valid, revalidation.errors.is_empty());
                let _ = export.to_json_pretty();
            }
        }
    }

    #[test]
    fn generated_tampering_is_always_rejected(
        mutation in 0u8..6,
        index in any::<usize>(),
        missing in "[a-z0-9]{1,24}",
    ) {
        let original = build(&sample_source());
        let mut broken = original.clone();
        match mutation {
            0 => {
                let edge_count = broken.edges.len();
                let edge = &mut broken.edges[index % edge_count];
                let salt = missing
                    .bytes()
                    .fold(0u64, |acc, byte| acc.wrapping_mul(131).wrapping_add(byte as u64));
                edge.destination_node_id = format!("nd-{:064x}", salt);
                edge.edge_id = edge.compute_id();
            }
            1 => {
                let mut clone = broken.nodes[index % broken.nodes.len()].clone();
                if let NodePayload::Evidence(evidence) = &mut clone.payload {
                    evidence.description.push_str(&missing);
                } else {
                    clone.node_id.push_str(&missing);
                }
                broken.nodes.push(clone);
            }
            2 => {
                if broken.edges.len() >= 2 {
                    let left = index % broken.edges.len();
                    let right = (left + 1) % broken.edges.len();
                    broken.edges.swap(left, right);
                }
            }
            3 => {
                if broken.nodes.len() >= 2 {
                    let left = index % broken.nodes.len();
                    let right = (left + 1) % broken.nodes.len();
                    broken.nodes.swap(left, right);
                }
            }
            4 => {
                let edge_count = broken.edges.len();
                let edge = &mut broken.edges[index % edge_count];
                edge.supporting_evidence_ids
                    .push(format!("ev-missing-{missing}"));
                edge.edge_id = edge.compute_id();
            }
            _ => {
                let node_count = broken.nodes.len();
                let node = &mut broken.nodes[index % node_count];
                node.node_id = format!("nd-{}", "f".repeat(64));
            }
        }
        broken.graph_id = broken.compute_id().expect("tampered graph id computes");

        let report = validate_graph(&broken, &GraphLimits::default());
        prop_assert!(!report.valid, "mutation {mutation} was accepted");
        let source = GraphSourceRecord::from_case(
            broken.case_id.clone(),
            broken.report_schema_version.clone(),
            Some("ef".repeat(32)),
            true,
        );
        prop_assert!(
            GraphExport::new(broken, source, &GraphLimits::default()).is_err(),
            "export accepted mutation {mutation}"
        );
    }

    #[test]
    fn seeded_replay_is_reproducible(seed in any::<u64>(), length in 1usize..=10) {
        let first_source = shuffled(chain_source(length), seed);
        let second_source = shuffled(chain_source(length), seed);
        prop_assert_eq!(&first_source, &second_source);
        let builder = GraphBuilder::new(GraphLimits::default());
        let first = builder.build(&first_source).expect("builds");
        let second = builder.build(&second_source).expect("builds");
        prop_assert_eq!(&first, &second);
        let unshuffled = builder.build(&chain_source(length)).expect("builds");
        prop_assert_eq!(&first, &unshuffled);
        prop_assert_eq!(&first.graph_id, &unshuffled.graph_id);
    }
}
