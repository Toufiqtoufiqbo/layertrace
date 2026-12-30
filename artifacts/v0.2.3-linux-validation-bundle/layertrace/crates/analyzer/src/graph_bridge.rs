//! Adapter from the sealed case report to the neutral investigation graph.
//!
//! The graph crate knows nothing about `CaseReport`; this module is the single
//! place where report records become graph facts. Every fact is read from the
//! report, and every binary-finding evidence link is recovered by recomputing
//! the content-derived evidence identifiers from the same shared drafts used
//! when the evidence ledger was recorded. Nothing is invented, and no value
//! depends on iteration order, time or randomness.

use std::collections::{BTreeMap, BTreeSet};

use layertrace_core::Confidence;
use layertrace_investigation_graph::{
    BinaryFact, EvidenceFact, ExportFact, FileFact, GraphBuilder, GraphError, GraphLimits,
    ImportFact, IndicatorFact, InvestigationGraph, InvestigationSource, LayerFact, OperationFact,
    RootArtifactFact, SectionFact, StringCategoryFact, StringsFact,
};
use layertrace_layer_engine::LayerNode;
use serde::Serialize;

use crate::evidence_bridge::{BinaryEvidenceSlot, binary_evidence_drafts, layer_evidence_draft};
use crate::model::CaseReport;

/// Serialized enum spelling (e.g. `PE`, `ZIP`, stored as `SCREAMING_SNAKE_CASE`).
fn enum_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "UNKNOWN".to_string(),
    }
}

/// Section entropy scaled by 10,000 as an exact integer.
fn entropy_scaled(entropy: f64) -> u64 {
    if entropy.is_finite() {
        (entropy.clamp(0.0, 8.0) * 10_000.0).round() as u64
    } else {
        0
    }
}

/// Graph limits sized from the report's own bounded content.
///
/// Normal investigations stay inside `GraphLimits::default()`. A report that
/// used a larger configured analysis envelope gets a proportionally larger
/// graph envelope, always clamped to the crate's hard ceilings.
pub fn graph_limits_for_report(report: &CaseReport) -> GraphLimits {
    let default = GraphLimits::default();
    let layers = report.layers.len() as u64;
    let evidence = report.evidence.records.len() as u64;
    let operations = report
        .layers
        .iter()
        .filter(|layer| layer.operation.is_some())
        .count() as u64;
    let artifacts = layers
        .saturating_add(evidence)
        .saturating_add(report.binaries.len() as u64)
        .saturating_add(report.roots.len() as u64)
        .saturating_add(report.files.len() as u64);
    let mut findings = 0u64;
    for binary in &report.binaries {
        findings = findings
            .saturating_add(1)
            .saturating_add(binary.sections.len() as u64)
            .saturating_add(binary.imports.len() as u64)
            .saturating_add(binary.exports.len() as u64)
            .saturating_add(binary.indicators.len() as u64)
            .saturating_add(binary.strings.categories.len() as u64);
        if binary
            .strings
            .ascii_count
            .saturating_add(binary.strings.utf16le_count)
            > 0
        {
            findings = findings.saturating_add(1);
        }
    }
    let nodes = artifacts
        .saturating_add(layers)
        .saturating_add(operations)
        .saturating_add(evidence)
        .saturating_add(findings);
    let edges = nodes.saturating_mul(8).saturating_add(16);
    let serialized = nodes
        .saturating_add(edges)
        .saturating_add(16)
        .saturating_mul(4_096);
    let chain = (report.limits.max_depth as u64).saturating_add(16);

    GraphLimits {
        max_nodes: default
            .max_nodes
            .max(nodes.min(GraphLimits::HARD_MAX_NODES as u64) as usize),
        max_edges: default
            .max_edges
            .max(edges.min(GraphLimits::HARD_MAX_EDGES as u64) as usize),
        max_serialized_bytes: default
            .max_serialized_bytes
            .max(serialized.min(GraphLimits::HARD_MAX_SERIALIZED_BYTES as u64) as usize),
        max_provenance_chain: default
            .max_provenance_chain
            .max(chain.min(GraphLimits::HARD_MAX_PROVENANCE_CHAIN as u64) as usize),
        ..default
    }
    .sanitized()
}

/// Recovered evidence identifiers for one binary analysis.
#[derive(Default)]
struct BinaryEvidenceIds {
    format: Option<String>,
    sections: Vec<Option<String>>,
    import: Option<String>,
    export: Option<String>,
    indicators: Vec<Option<String>>,
    strings: Option<String>,
    categories: BTreeMap<String, Option<String>>,
}

fn binary_evidence_ids(
    report: &CaseReport,
    binary: &layertrace_binary_analysis::BinaryAnalysis,
    parent_evidence_id: Option<&str>,
    known: &BTreeSet<&str>,
) -> BinaryEvidenceIds {
    let mut ids = BinaryEvidenceIds {
        sections: vec![None; binary.sections.len()],
        indicators: vec![None; binary.indicators.len()],
        ..Default::default()
    };
    for (slot, draft) in binary_evidence_drafts(binary, parent_evidence_id) {
        let evidence_id = draft.into_record(&report.evidence.tool_version).evidence_id;
        if !known.contains(evidence_id.as_str()) {
            continue;
        }
        match slot {
            BinaryEvidenceSlot::Format => ids.format = Some(evidence_id),
            BinaryEvidenceSlot::Section(index) => {
                if let Some(entry) = ids.sections.get_mut(index) {
                    *entry = Some(evidence_id);
                }
            }
            BinaryEvidenceSlot::Import => ids.import = Some(evidence_id),
            BinaryEvidenceSlot::Export => ids.export = Some(evidence_id),
            BinaryEvidenceSlot::Indicator(index) => {
                if let Some(entry) = ids.indicators.get_mut(index) {
                    *entry = Some(evidence_id);
                }
            }
            BinaryEvidenceSlot::Strings => ids.strings = Some(evidence_id),
            BinaryEvidenceSlot::Category(category) => {
                ids.categories.insert(category, Some(evidence_id));
            }
        }
    }
    ids
}

/// Convert one case report into neutral graph facts.
pub fn source_from_report(report: &CaseReport) -> InvestigationSource {
    let known: BTreeSet<&str> = report
        .evidence
        .records
        .iter()
        .map(|record| record.evidence_id.as_str())
        .collect();

    let mut source = InvestigationSource {
        case_id: report.case_id.clone(),
        report_schema_version: report.schema_version.clone(),
        tool: report.tool.clone(),
        ..Default::default()
    };

    // Root file-type evidence anchors root layers and their binary evidence.
    let mut root_evidence_by_artifact: BTreeMap<&str, &str> = BTreeMap::new();
    for root in &report.roots {
        if root.evidence_id.is_empty() {
            continue;
        }
        root_evidence_by_artifact
            .entry(root.artifact_sha256.as_str())
            .and_modify(|chosen| {
                if root.evidence_id.as_str() < *chosen {
                    *chosen = root.evidence_id.as_str();
                }
            })
            .or_insert(root.evidence_id.as_str());
    }

    for root in &report.roots {
        source.roots.push(RootArtifactFact {
            ordinal: root.ordinal,
            layer_id: root.layer_id.clone(),
            artifact_sha256: root.artifact_sha256.clone(),
            size: root.size,
            file_kind: enum_name(&root.kind),
            evidence_id: root.evidence_id.clone(),
        });
    }

    // File records contribute original-artifact classification and root-layer
    // confidence. If records ever disagree on confidence, keep the weakest
    // level deterministically.
    let mut file_confidence: BTreeMap<&str, Confidence> = BTreeMap::new();
    for file in &report.files {
        source.files.push(FileFact {
            artifact_sha256: file.artifact_sha256.clone(),
            layer_id: file.layer_id.clone(),
            size: file.size,
            file_kind: enum_name(&file.kind),
            detection_confidence: file.detection_confidence,
        });
        file_confidence
            .entry(file.layer_id.as_str())
            .and_modify(|current| {
                if confidence_rank(file.detection_confidence) < confidence_rank(*current) {
                    *current = file.detection_confidence;
                }
            })
            .or_insert(file.detection_confidence);
    }

    // Reconstruct the per-layer evidence chain exactly as `record_layers`
    // built it. Layers are processed parents-before-children (by depth, then
    // id) so the result does not depend on report array order.
    let mut layer_evidence: BTreeMap<String, String> = BTreeMap::new();
    for root in &report.roots {
        if !root.evidence_id.is_empty() {
            layer_evidence.insert(root.layer_id.clone(), root.evidence_id.clone());
        }
    }
    let mut ordered_layers: Vec<&LayerNode> = report.layers.iter().collect();
    ordered_layers.sort_by(|left, right| {
        (left.depth, left.layer_id.as_str()).cmp(&(right.depth, right.layer_id.as_str()))
    });
    for layer in &ordered_layers {
        let Some(operation) = &layer.operation else {
            continue;
        };
        let parent = layer_evidence.get(&operation.parent_layer_id).cloned();
        if let Some(draft) = layer_evidence_draft(layer, parent.as_deref()) {
            let evidence_id = draft.into_record(&report.evidence.tool_version).evidence_id;
            if known.contains(evidence_id.as_str()) {
                layer_evidence.insert(layer.layer_id.clone(), evidence_id);
            }
        }
    }

    for layer in &report.layers {
        let operation = layer.operation.as_ref().map(|operation| OperationFact {
            transform: operation.transform.label().to_string(),
            input_sha256: operation.input_sha256.clone(),
            output_sha256: operation.output_sha256.clone(),
            input_size: operation.input_size,
            output_size: operation.output_size,
            confidence: operation.confidence,
            parent_layer_id: operation.parent_layer_id.clone(),
            layer_id: operation.layer_id.clone(),
            source_offset: operation.source_offset,
            entry_name: operation.entry_name.clone(),
        });
        let supporting_evidence_ids = if layer.operation.is_some() {
            layer_evidence
                .get(&layer.layer_id)
                .cloned()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        let detection_confidence = if layer.operation.is_none() {
            file_confidence.get(layer.layer_id.as_str()).copied()
        } else {
            None
        };
        source.layers.push(LayerFact {
            layer_id: layer.layer_id.clone(),
            parent_layer_id: layer.parent_layer_id.clone(),
            depth: layer.depth,
            artifact_sha256: layer.artifact_sha256.clone(),
            size: layer.size,
            file_kind: enum_name(&layer.kind),
            operation,
            detection_confidence,
            supporting_evidence_ids,
        });
    }

    for record in &report.evidence.records {
        source.evidence.push(EvidenceFact {
            evidence_id: record.evidence_id.clone(),
            artifact_sha256: record.artifact_sha256.clone(),
            evidence_type: record.evidence_type.as_str().to_string(),
            source_offset: record.source_offset,
            description: record.description.clone(),
            detection_method: record.detection_method.clone(),
            confidence: record.confidence,
            parent_evidence_id: record.parent_evidence_id.clone(),
        });
    }

    for binary in &report.binaries {
        let parent = root_evidence_by_artifact
            .get(binary.artifact_sha256.as_str())
            .copied();
        let ids = binary_evidence_ids(report, binary, parent, &known);
        let total_strings = binary
            .strings
            .ascii_count
            .saturating_add(binary.strings.utf16le_count);
        source.binaries.push(BinaryFact {
            artifact_sha256: binary.artifact_sha256.clone(),
            format: enum_name(&binary.format),
            summary: binary.summary.clone(),
            format_evidence_id: ids.format,
            sections: binary
                .sections
                .iter()
                .enumerate()
                .map(|(index, section)| SectionFact {
                    name: section.name.clone(),
                    virtual_address: section.virtual_address,
                    virtual_size: section.virtual_size,
                    file_offset: section.file_offset,
                    file_size: section.file_size,
                    entropy_scaled: entropy_scaled(section.entropy),
                    executable: section.executable,
                    writable: section.writable,
                    readable: section.readable,
                    evidence_id: ids.sections.get(index).cloned().flatten(),
                })
                .collect(),
            imports: binary
                .imports
                .iter()
                .map(|import| ImportFact {
                    library: import.library.clone(),
                    function_count: import.functions.len() as u64,
                    truncated: import.truncated,
                    evidence_id: ids.import.clone(),
                })
                .collect(),
            exports: binary
                .exports
                .iter()
                .map(|export| ExportFact {
                    name: export.name.clone(),
                    ordinal: export.ordinal,
                    address: export.address,
                    evidence_id: ids.export.clone(),
                })
                .collect(),
            indicators: binary
                .indicators
                .iter()
                .enumerate()
                .map(|(index, indicator)| IndicatorFact {
                    code: indicator.code.clone(),
                    description: indicator.description.clone(),
                    confidence: indicator.confidence,
                    evidence_id: ids.indicators.get(index).cloned().flatten(),
                })
                .collect(),
            strings: if total_strings > 0 {
                let categories = binary
                    .strings
                    .categories
                    .iter()
                    .map(|(category, count)| {
                        (
                            category.clone(),
                            StringCategoryFact {
                                count: *count,
                                evidence_id: ids.categories.get(category).cloned().flatten(),
                            },
                        )
                    })
                    .collect();
                Some(StringsFact {
                    ascii_count: binary.strings.ascii_count,
                    utf16le_count: binary.strings.utf16le_count,
                    stored: binary.strings.stored.len() as u64,
                    truncated: binary.strings.truncated,
                    evidence_id: ids.strings,
                    categories,
                })
            } else {
                None
            },
        });
    }

    source
}

fn confidence_rank(confidence: Confidence) -> u8 {
    layertrace_investigation_graph::confidence_rank(confidence)
}

/// Build and validate the investigation graph derived from a case report.
pub fn build_case_graph(report: &CaseReport) -> Result<InvestigationGraph, GraphError> {
    let limits = graph_limits_for_report(report);
    let source = source_from_report(report);
    let graph = GraphBuilder::new(limits.clone()).build(&source)?;
    let validation = graph.validate(&limits);
    if !validation.valid {
        let codes: Vec<&str> = validation
            .errors
            .iter()
            .take(8)
            .map(|issue| issue.code.as_str())
            .collect();
        return Err(GraphError::InvalidSource(format!(
            "derived graph failed validation ({} error(s): {})",
            validation.errors.len(),
            codes.join(", ")
        )));
    }
    Ok(graph)
}
