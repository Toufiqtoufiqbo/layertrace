//! Shared synthetic investigation fixture for graph tests.
//!
//! Everything is synthetic: no analyzed file is executed and no path outside
//! the temporary directory is touched.

#![allow(dead_code)]

use std::collections::BTreeMap;

use layertrace_core::{Confidence, ToolInfo};
use layertrace_investigation_graph::{
    BinaryFact, EvidenceFact, ExportFact, FileFact, ImportFact, IndicatorFact, InvestigationSource,
    LayerFact, OperationFact, RootArtifactFact, SectionFact, StringCategoryFact, StringsFact,
};

pub fn digest(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

pub const ARTIFACT_A: u8 = 0xaa;
pub const ARTIFACT_B: u8 = 0xbb;
pub const ARTIFACT_C: u8 = 0xcc;

pub fn tool() -> ToolInfo {
    ToolInfo {
        name: "LayerTrace".to_string(),
        version: "0.2.0".to_string(),
    }
}

fn evidence(
    id: &str,
    artifact: &str,
    evidence_type: &str,
    confidence: Confidence,
    parent: Option<&str>,
) -> EvidenceFact {
    EvidenceFact {
        evidence_id: id.to_string(),
        artifact_sha256: artifact.to_string(),
        evidence_type: evidence_type.to_string(),
        source_offset: None,
        description: format!("synthetic {evidence_type} evidence"),
        detection_method: "synthetic-fixture".to_string(),
        confidence,
        parent_evidence_id: parent.map(str::to_string),
    }
}

/// One root archive that extracts a PE, which is then Base64-decoded into an
/// ELF-like payload, with a full binary analysis on the PE.
pub fn sample_source() -> InvestigationSource {
    let a = digest(ARTIFACT_A);
    let b = digest(ARTIFACT_B);
    let c = digest(ARTIFACT_C);
    let mut source = InvestigationSource {
        case_id: "case-graph".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        ..Default::default()
    };

    source.roots.push(RootArtifactFact {
        ordinal: 1,
        layer_id: "layer-0001".to_string(),
        artifact_sha256: a.clone(),
        size: 100,
        file_kind: "ZIP".to_string(),
        evidence_id: "ev-root".to_string(),
    });
    source.files.push(FileFact {
        artifact_sha256: a.clone(),
        layer_id: "layer-0001".to_string(),
        size: 100,
        file_kind: "ZIP".to_string(),
        detection_confidence: Confidence::Confirmed,
    });

    source.layers.push(LayerFact {
        layer_id: "layer-0001".to_string(),
        parent_layer_id: None,
        depth: 0,
        artifact_sha256: a.clone(),
        size: 100,
        file_kind: "ZIP".to_string(),
        operation: None,
        detection_confidence: Some(Confidence::Confirmed),
        supporting_evidence_ids: Vec::new(),
    });
    source.layers.push(LayerFact {
        layer_id: "layer-0002".to_string(),
        parent_layer_id: Some("layer-0001".to_string()),
        depth: 1,
        artifact_sha256: b.clone(),
        size: 50,
        file_kind: "PE".to_string(),
        operation: Some(OperationFact {
            transform: "zip-entry".to_string(),
            input_sha256: a.clone(),
            output_sha256: b.clone(),
            input_size: 100,
            output_size: 50,
            confidence: Confidence::Confirmed,
            parent_layer_id: "layer-0001".to_string(),
            layer_id: "layer-0002".to_string(),
            source_offset: Some(64),
            entry_name: Some("inner.exe".to_string()),
        }),
        detection_confidence: Some(Confidence::Confirmed),
        supporting_evidence_ids: vec!["ev-layer".to_string()],
    });
    source.layers.push(LayerFact {
        layer_id: "layer-0003".to_string(),
        parent_layer_id: Some("layer-0002".to_string()),
        depth: 2,
        artifact_sha256: c.clone(),
        size: 30,
        file_kind: "ELF".to_string(),
        operation: Some(OperationFact {
            transform: "base64-decode".to_string(),
            input_sha256: b.clone(),
            output_sha256: c.clone(),
            input_size: 50,
            output_size: 30,
            confidence: Confidence::Probable,
            parent_layer_id: "layer-0002".to_string(),
            layer_id: "layer-0003".to_string(),
            source_offset: None,
            entry_name: None,
        }),
        detection_confidence: Some(Confidence::Probable),
        supporting_evidence_ids: vec!["ev-decoded".to_string()],
    });

    let mut ev_root = evidence(
        "ev-root",
        &a,
        "FILE_TYPE_DETECTED",
        Confidence::Confirmed,
        None,
    );
    ev_root.source_offset = Some(0);
    source.evidence.push(ev_root);
    let mut ev_layer = evidence(
        "ev-layer",
        &b,
        "LAYER_EXTRACTED",
        Confidence::Confirmed,
        Some("ev-root"),
    );
    ev_layer.source_offset = Some(64);
    source.evidence.push(ev_layer);
    source.evidence.push(evidence(
        "ev-decoded",
        &c,
        "LAYER_DECODED",
        Confidence::Probable,
        Some("ev-layer"),
    ));
    source.evidence.push(evidence(
        "ev-bin",
        &b,
        "BINARY_FORMAT",
        Confidence::Confirmed,
        Some("ev-root"),
    ));
    source.evidence.push(evidence(
        "ev-section",
        &b,
        "BINARY_SECTION",
        Confidence::Confirmed,
        Some("ev-bin"),
    ));
    source.evidence.push(evidence(
        "ev-import",
        &b,
        "IMPORT_TABLE",
        Confidence::Confirmed,
        Some("ev-bin"),
    ));
    source.evidence.push(evidence(
        "ev-export",
        &b,
        "EXPORT_TABLE",
        Confidence::Confirmed,
        Some("ev-bin"),
    ));
    source.evidence.push(evidence(
        "ev-indicator",
        &b,
        "PACKING_INDICATOR",
        Confidence::Probable,
        Some("ev-bin"),
    ));
    source.evidence.push(evidence(
        "ev-strings",
        &b,
        "STRINGS_EXTRACTED",
        Confidence::Confirmed,
        Some("ev-bin"),
    ));
    source.evidence.push(evidence(
        "ev-category",
        &b,
        "STRING_INDICATOR",
        Confidence::Unverified,
        Some("ev-strings"),
    ));

    let mut categories = BTreeMap::new();
    categories.insert(
        "url".to_string(),
        StringCategoryFact {
            count: 2,
            evidence_id: Some("ev-category".to_string()),
        },
    );
    source.binaries.push(BinaryFact {
        artifact_sha256: b.clone(),
        format: "PE".to_string(),
        summary: "PE32 synthetic test binary".to_string(),
        format_evidence_id: Some("ev-bin".to_string()),
        sections: vec![SectionFact {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x200,
            file_offset: 0x200,
            file_size: 0x200,
            entropy_scaled: 75_000,
            executable: true,
            writable: false,
            readable: true,
            evidence_id: Some("ev-section".to_string()),
        }],
        imports: vec![ImportFact {
            library: "kernel32.dll".to_string(),
            function_count: 10,
            truncated: false,
            evidence_id: Some("ev-import".to_string()),
        }],
        exports: vec![ExportFact {
            name: "entry".to_string(),
            ordinal: 1,
            address: 0x1000,
            evidence_id: Some("ev-export".to_string()),
        }],
        indicators: vec![IndicatorFact {
            code: "HIGH_ENTROPY_SECTION".to_string(),
            description: "High entropy executable section".to_string(),
            confidence: Confidence::Probable,
            evidence_id: Some("ev-indicator".to_string()),
        }],
        strings: Some(StringsFact {
            ascii_count: 10,
            utf16le_count: 2,
            stored: 12,
            truncated: false,
            evidence_id: Some("ev-strings".to_string()),
            categories,
        }),
    });

    source
}

/// Reverse every vector in a source (a deterministic permutation).
pub fn permuted(mut source: InvestigationSource) -> InvestigationSource {
    source.roots.reverse();
    source.files.reverse();
    source.layers.reverse();
    source.evidence.reverse();
    source.binaries.reverse();
    source
}

/// A linear chain of `length` layers over distinct artifacts.
pub fn chain_source(length: usize) -> InvestigationSource {
    let mut source = InvestigationSource {
        case_id: "case-chain".to_string(),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        ..Default::default()
    };
    for index in 0..length {
        let artifact = digest(index as u8);
        let layer_id = format!("layer-{index:04}");
        let operation = if index == 0 {
            None
        } else {
            Some(OperationFact {
                transform: "zip-entry".to_string(),
                input_sha256: digest((index - 1) as u8),
                output_sha256: artifact.clone(),
                input_size: 10,
                output_size: 10,
                confidence: Confidence::Confirmed,
                parent_layer_id: format!("layer-{:04}", index - 1),
                layer_id: layer_id.clone(),
                source_offset: None,
                entry_name: None,
            })
        };
        source.layers.push(LayerFact {
            layer_id: layer_id.clone(),
            parent_layer_id: if index == 0 {
                None
            } else {
                Some(format!("layer-{:04}", index - 1))
            },
            depth: index as u32,
            artifact_sha256: artifact.clone(),
            size: 10,
            file_kind: "ZIP".to_string(),
            operation,
            detection_confidence: Some(Confidence::Confirmed),
            supporting_evidence_ids: Vec::new(),
        });
        let parent = if index == 0 {
            None
        } else {
            Some(format!("ev-{:04}", index - 1))
        };
        source.evidence.push(evidence(
            &format!("ev-{index:04}"),
            &artifact,
            "LAYER_EXTRACTED",
            Confidence::Confirmed,
            parent.as_deref(),
        ));
    }
    source
}
