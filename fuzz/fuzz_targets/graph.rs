#![no_main]
//! Fuzz graph construction, validation, bounded queries, export assembly and
//! strict resource limits. All inputs are synthetic bytes; no file, network or
//! analyzed content is accessed.

use layertrace_core::{Confidence, ToolInfo};
use layertrace_investigation_graph::{
    EvidenceFact, FileFact, GraphBuilder, GraphExport, GraphLimits, GraphSourceRecord,
    InvestigationGraph, InvestigationSource, LayerFact, NodePayload, OperationFact,
    QueryResult, RootArtifactFact, validate_graph,
};
use libfuzzer_sys::fuzz_target;

fn pick_confidence(byte: u8) -> Confidence {
    match byte % 3 {
        0 => Confidence::Confirmed,
        1 => Confidence::Probable,
        _ => Confidence::Unverified,
    }
}

fn digest_for(byte: u8, salt: u8) -> String {
    format!("{:02x}", byte ^ salt).repeat(32)
}

/// Small, data-driven limits so every fuzz input stays cheap while still
/// exercising accepted builds, rejected limits and rejected content.
fn derived_limits(data: &[u8]) -> GraphLimits {
    let at = |index: usize| data.get(index).copied().unwrap_or(0xA5);
    let between = |index: usize, low: usize, high: usize| -> usize {
        low + (at(index) as usize * (high - low)) / 255
    };
    GraphLimits {
        max_nodes: between(0, 2, 48),
        max_edges: between(1, 2, 96),
        max_traversal_depth: between(2, 1, 12) as u32,
        max_query_results: between(3, 1, 16),
        max_serialized_bytes: between(4, 32, 64 * 1024),
        max_provenance_chain: between(5, 1, 16),
        max_metadata_entries: between(6, 1, 16),
        max_string_length: between(7, 16, 512),
    }
    .sanitized()
}

fn synthetic_source(data: &[u8], limits: &GraphLimits) -> InvestigationSource {
    let at = |index: usize| data.get(index).copied().unwrap_or(0);
    let flag = at(1);
    let count = 1 + (at(0) % 12) as usize;
    let mut source = InvestigationSource {
        case_id: format!("fuzz-case-{}", data.len()),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: ToolInfo {
            name: "LayerTrace".to_string(),
            version: "0.2.1-fuzz".to_string(),
        },
        ..Default::default()
    };

    for index in 0..count {
        let artifact = digest_for(at(2 + index), 0);
        let parent_artifact = if index == 0 {
            artifact.clone()
        } else {
            digest_for(at(2 + index - 1), 0)
        };
        let layer_id = format!("layer-{index:04}");
        let parent_layer_id = if index == 0 {
            None
        } else if flag & 0x40 != 0 {
            // Deliberately not the previous layer: dangling or cyclic parent.
            Some(format!("layer-{:04}", (index + 5) % (count + 2)))
        } else {
            Some(format!("layer-{:04}", index - 1))
        };
        let transform = match at(20 + index) % 5 {
            0 => "zip-entry",
            1 => "base64-decode",
            2 => "hex-decode",
            3 => "tar-entry",
            _ => "embedded-container",
        };
        let confidence = pick_confidence(at(40 + index));
        let operation = if index == 0 {
            None
        } else {
            Some(OperationFact {
                transform: transform.to_string(),
                input_sha256: if flag & 0x20 != 0 {
                    digest_for(at(60 + index), 0x11)
                } else {
                    parent_artifact
                },
                output_sha256: artifact.clone(),
                input_size: (at(80 + index) as u64) * 3,
                output_size: (at(90 + index) as u64) * 2,
                confidence,
                parent_layer_id: parent_layer_id
                    .clone()
                    .unwrap_or_else(|| "layer-0000".to_string()),
                layer_id: layer_id.clone(),
                source_offset: (flag & 0x10 != 0).then_some(at(100 + index) as u64),
                entry_name: (flag & 0x08 != 0).then(|| format!("entry-{}", at(110 + index))),
            })
        };
        let supporting_evidence_ids = if flag & 0x04 != 0 {
            vec![format!("ev-{:04}", at(120 + index) % 16)]
        } else {
            Vec::new()
        };
        source.layers.push(LayerFact {
            layer_id: layer_id.clone(),
            parent_layer_id,
            depth: if index == 0 {
                0
            } else if flag & 0x80 != 0 {
                (at(130 + index) % 5) as u32
            } else {
                index as u32
            },
            artifact_sha256: artifact.clone(),
            size: 10,
            file_kind: "ZIP".to_string(),
            operation,
            detection_confidence: Some(confidence),
            supporting_evidence_ids,
        });

        if index == 0 && flag & 0x02 != 0 {
            source.roots.push(RootArtifactFact {
                ordinal: 0,
                layer_id: layer_id.clone(),
                artifact_sha256: artifact.clone(),
                size: 10,
                file_kind: "ZIP".to_string(),
                evidence_id: format!("ev-root-{}", at(140)),
            });
            source.files.push(FileFact {
                artifact_sha256: artifact.clone(),
                layer_id,
                size: 10,
                file_kind: "ZIP".to_string(),
                detection_confidence: confidence,
            });
        }

        let parent_evidence_id = if flag & 0x01 != 0 && count >= 2 {
            // Adjacent cycle over evidence parent links.
            Some(format!("ev-{:04}", (index + 1) % count))
        } else if index == 0 {
            None
        } else {
            Some(format!("ev-{:04}", index - 1))
        };
        let description = if flag & 0x40 != 0 && index == 0 {
            "x".repeat(limits.max_string_length.saturating_add(16).min(4096))
        } else {
            format!("synthetic evidence {index}")
        };
        source.evidence.push(EvidenceFact {
            evidence_id: format!("ev-{index:04}"),
            artifact_sha256: if flag & 0x20 != 0 {
                digest_for(at(150 + index), 0x22)
            } else {
                artifact
            },
            evidence_type: "LAYER_EXTRACTED".to_string(),
            source_offset: None,
            description,
            detection_method: "synthetic".to_string(),
            confidence,
            parent_evidence_id,
        });
    }

    source
}

fn assert_bounded<T>(result: &QueryResult<T>, limits: &GraphLimits) {
    assert!(
        result.items.len() <= limits.max_query_results,
        "query returned {} items over cap {}",
        result.items.len(),
        limits.max_query_results
    );
}

fn exercise_queries(graph: &InvestigationGraph, limits: &GraphLimits) {
    let query = graph.query(limits);
    let artifact = graph.nodes.iter().find_map(|node| match &node.payload {
        NodePayload::Artifact(artifact) => Some(artifact.artifact_sha256.clone()),
        _ => None,
    });
    let first_node = graph.nodes.first().map(|node| node.node_id.clone());
    let finding = graph.nodes.iter().find_map(|node| {
        matches!(node.payload, NodePayload::BinaryFinding(_)).then(|| node.node_id.clone())
    });

    if let Some(node_id) = &first_node {
        let ancestors = query.ancestors(node_id, u32::MAX);
        assert_bounded(&ancestors, limits);
        let descendants = query.descendants(node_id, u32::MAX);
        assert_bounded(&descendants, limits);
    }
    if let Some(node_id) = &finding {
        let evidence = query.evidence_for_finding(node_id);
        assert_bounded(&evidence, limits);
    }
    if let Some(artifact) = &artifact {
        let evidence = query.evidence_for_artifact(artifact);
        assert_bounded(&evidence, limits);
        let derived = query.derived_artifacts(artifact);
        assert_bounded(&derived, limits);
        let operations = query.operations_for_artifact(artifact);
        assert_bounded(&operations, limits);
        let findings = query.binary_findings_for_artifact(artifact);
        assert_bounded(&findings, limits);
        let origins = query.trace_artifact_origin(artifact);
        assert_bounded(&origins, limits);
        let max_work = limits
            .max_query_results
            .saturating_mul(limits.max_traversal_depth as usize + 1)
            .max(1);
        assert!(
            origins.visited <= max_work,
            "origin trace visited {} states over budget {}",
            origins.visited,
            max_work
        );
    }
    let components = query.disconnected_components();
    assert_bounded(&components, limits);
    let unreferenced = query.invalid_or_unreferenced_nodes();
    assert_bounded(&unreferenced, limits);
}

fuzz_target!(|data: &[u8]| {
    // Bound the work for very large fuzzer inputs.
    if data.len() > 1024 * 1024 {
        return;
    }
    let limits = derived_limits(data);

    // 1. Construction from synthetic neutral facts under strict limits.
    let source = synthetic_source(data, &limits);
    if let Ok(graph) = GraphBuilder::new(limits.clone()).build(&source) {
        let validation = validate_graph(&graph, &limits);
        assert!(
            validation.valid,
            "builder returned an invalid graph: {:?}",
            validation.errors
        );
        assert_eq!(
            graph.graph_id,
            graph.compute_id().expect("built graph id computes"),
            "builder returned a mismatched graph id"
        );
        exercise_queries(&graph, &limits);
    }
    // Exercise the default limit envelope with the same synthetic facts.
    let _ = GraphBuilder::new(GraphLimits::default()).build(&source);

    // 2. Arbitrary bytes parsed as a graph document.
    if let Ok(graph) = serde_json::from_slice::<InvestigationGraph>(data) {
        let _ = graph.validate(&limits);
        if data.len() <= 256 * 1024 {
            let _ = graph.validate(&GraphLimits::default());
        }
        let _ = graph.compute_id();
        let _ = layertrace_investigation_graph::to_json_pretty(&graph);
        exercise_queries(&graph, &limits);

        let source = GraphSourceRecord::from_case(
            graph.case_id.clone(),
            graph.report_schema_version.clone(),
            None,
            false,
        );
        if let Ok(export) = GraphExport::new(graph.clone(), source, &limits) {
            if let Ok(text) = export.to_json_pretty() {
                if let Ok(parsed) = GraphExport::from_json(&text) {
                    let report = parsed.revalidate(&limits);
                    assert_eq!(report.valid, report.errors.is_empty());
                }
            }
        }
        let sealed = GraphSourceRecord::from_case(
            graph.case_id.clone(),
            graph.report_schema_version.clone(),
            Some("ab".repeat(32)),
            true,
        );
        if let Ok(export) = GraphExport::new(graph, sealed, &limits) {
            let report = export.revalidate(&limits);
            assert!(report.valid, "sealed export failed revalidation: {:?}", report.errors);
        }
    }

    // 3. Arbitrary bytes parsed as an export document.
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(export) = GraphExport::from_json(text) {
            let report = export.revalidate(&limits);
            assert_eq!(report.valid, report.errors.is_empty());
            let _ = export.to_json_pretty();
            exercise_queries(&export.graph, &limits);
        }
    }
});
