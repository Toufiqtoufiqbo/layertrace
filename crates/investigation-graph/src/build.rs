//! Bounded graph construction from neutral investigation facts.
//!
//! Construction is deterministic: nodes and edges are deduplicated by
//! content-derived identifiers in ordered maps, so input order, filesystem
//! order and platform never influence the result.

use std::collections::BTreeMap;

use layertrace_core::{Confidence, is_sha256_hex};

use crate::error::{GraphError, GraphResult};
use crate::limits::GraphLimits;
use crate::model::{
    ArtifactNode, ArtifactOrigin, BinaryFindingNode, BinaryFindingType, EvidenceNode, GraphEdge,
    GraphNode, InvestigationGraph, LayerNode, NodePayload, OperationNode, OperationStatus,
    Provenance, ProvenanceOrigin, RelationshipType, confidence_rank,
};
use crate::source::{
    BinaryFact, EvidenceFact, InvestigationSource, LayerFact, OperationFact, SimilarityFindingFact,
};

/// Builds one [`InvestigationGraph`] under an explicit resource envelope.
#[derive(Debug, Clone)]
pub struct GraphBuilder {
    limits: GraphLimits,
}

impl GraphBuilder {
    pub fn new(limits: GraphLimits) -> Self {
        Self {
            limits: limits.sanitized(),
        }
    }

    /// Build a graph from the given facts.
    pub fn build(&self, source: &InvestigationSource) -> GraphResult<InvestigationGraph> {
        Builder::new(self.limits.clone()).run(source, &[])
    }

    /// Build a graph from the given facts plus similarity finding facts.
    ///
    /// The existing `build` behaviour is exactly preserved when `findings` is
    /// empty. Similarity findings become existing `BINARY_FINDING` nodes with
    /// the existing `INDICATOR` finding type plus `ANALYZED_BY`, `LOCATED_IN`
    /// and optional `SUPPORTED_BY` edges.
    pub fn build_with_similarity_facts(
        &self,
        source: &InvestigationSource,
        findings: &[SimilarityFindingFact],
    ) -> GraphResult<InvestigationGraph> {
        Builder::new(self.limits.clone()).run(source, findings)
    }
}

#[derive(Default)]
struct ArtifactMerge {
    size: Option<u64>,
    kind: Option<(u8, String)>,
    original: bool,
}

struct Builder {
    limits: GraphLimits,
    artifacts: BTreeMap<String, ArtifactMerge>,
    nodes: BTreeMap<String, GraphNode>,
    edges: BTreeMap<String, GraphEdge>,
    artifact_ids: BTreeMap<String, String>,
    layer_ids: BTreeMap<String, String>,
    operation_ids: BTreeMap<String, String>,
    evidence_ids: BTreeMap<String, String>,
}

impl Builder {
    fn new(limits: GraphLimits) -> Self {
        Self {
            limits,
            artifacts: BTreeMap::new(),
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            artifact_ids: BTreeMap::new(),
            layer_ids: BTreeMap::new(),
            operation_ids: BTreeMap::new(),
            evidence_ids: BTreeMap::new(),
        }
    }

    fn run(
        mut self,
        source: &InvestigationSource,
        similarity_findings: &[SimilarityFindingFact],
    ) -> GraphResult<InvestigationGraph> {
        if source.case_id.is_empty() {
            return Err(GraphError::InvalidSource("empty case id".into()));
        }
        self.collect_artifacts(source)?;

        // Canonical, deduplicated layer facts (owned so later mutation of the
        // builder cannot conflict with the borrow).
        let mut layer_facts: BTreeMap<String, LayerFact> = BTreeMap::new();
        for layer in &source.layers {
            if layer.layer_id.is_empty() {
                return Err(GraphError::InvalidSource("empty layer id".into()));
            }
            require_digest(&layer.artifact_sha256, "layer artifact")?;
            match layer_facts.get(&layer.layer_id) {
                Some(existing) if existing == layer => {}
                Some(_) => {
                    return Err(GraphError::ConflictingDuplicate {
                        what: "layer",
                        id: layer.layer_id.clone(),
                    });
                }
                None => {
                    layer_facts.insert(layer.layer_id.clone(), layer.clone());
                }
            }
        }

        // Canonical evidence facts.
        let mut evidence_facts: BTreeMap<String, EvidenceFact> = BTreeMap::new();
        for evidence in &source.evidence {
            if evidence.evidence_id.is_empty() {
                return Err(GraphError::InvalidSource("empty evidence id".into()));
            }
            require_digest(&evidence.artifact_sha256, "evidence artifact")?;
            match evidence_facts.get(&evidence.evidence_id) {
                Some(existing) if existing == evidence => {}
                Some(_) => {
                    return Err(GraphError::ConflictingDuplicate {
                        what: "evidence",
                        id: evidence.evidence_id.clone(),
                    });
                }
                None => {
                    evidence_facts.insert(evidence.evidence_id.clone(), evidence.clone());
                }
            }
        }

        // Canonical binary facts.
        let mut binary_facts: BTreeMap<String, BinaryFact> = BTreeMap::new();
        for binary in &source.binaries {
            require_digest(&binary.artifact_sha256, "binary artifact")?;
            match binary_facts.get(&binary.artifact_sha256) {
                Some(existing) if existing == binary => {}
                Some(_) => {
                    return Err(GraphError::ConflictingDuplicate {
                        what: "binary analysis",
                        id: binary.artifact_sha256.clone(),
                    });
                }
                None => {
                    binary_facts.insert(binary.artifact_sha256.clone(), binary.clone());
                }
            }
        }

        self.materialize_artifacts()?;
        self.materialize_layers(&layer_facts)?;
        self.materialize_operations(&layer_facts, &source.tool.version)?;
        self.materialize_evidence(&evidence_facts)?;
        self.materialize_binaries(&binary_facts)?;
        self.materialize_similarity_findings(similarity_findings)?;
        self.link_layers(&layer_facts)?;
        self.link_evidence(&evidence_facts)?;
        self.finish(source)
    }

    fn materialize_similarity_findings(
        &mut self,
        findings: &[SimilarityFindingFact],
    ) -> GraphResult<()> {
        for fact in findings {
            if fact.subtype.is_empty() {
                return Err(GraphError::InvalidSource(
                    "similarity finding has an empty subtype".into(),
                ));
            }
            self.check_text(&fact.subtype, "similarity finding subtype")?;
            let artifact_node = self.artifact_node(&fact.artifact_sha256)?.to_string();
            let mut metadata = fact.metadata.clone();
            if let Some(existing) = metadata.get("finding_subtype") {
                if existing != &fact.subtype {
                    return Err(GraphError::InvalidSource(
                        "similarity finding metadata contains a conflicting finding_subtype"
                            .into(),
                    ));
                }
            }
            metadata.insert("finding_subtype".to_string(), fact.subtype.clone());
            let payload = BinaryFindingNode {
                artifact_sha256: fact.artifact_sha256.clone(),
                finding_type: BinaryFindingType::Indicator,
                confidence: fact.confidence,
                metadata,
                source_section: None,
                source_offset: None,
                evidence_id: fact.evidence_id.clone(),
            };
            let finding_node = self.add_binary_finding(payload)?;
            self.insert_edge(
                RelationshipType::AnalyzedBy,
                &artifact_node,
                &finding_node,
                Provenance {
                    origin: ProvenanceOrigin::BinaryAnalysis,
                    record_id: fact.artifact_sha256.clone(),
                    source_offset: None,
                    detail: format!(
                        "artifact '{}' analyzed by similarity finding '{}'",
                        fact.artifact_sha256, fact.subtype
                    ),
                },
                Vec::new(),
                fact.confidence,
                "similarity-finding-analysis",
            )?;
            self.link_binary_finding(
                &artifact_node,
                &finding_node,
                fact.evidence_id.as_deref(),
                fact.confidence,
                "similarity-finding-analysis",
            )?;
        }
        Ok(())
    }

    // ----------------------------------------------------------- collection

    fn collect_artifacts(&mut self, source: &InvestigationSource) -> GraphResult<()> {
        for root in &source.roots {
            self.note_artifact(
                &root.artifact_sha256,
                Some(root.size),
                Some((&root.file_kind, 0)),
                true,
            )?;
        }
        for file in &source.files {
            self.note_artifact(
                &file.artifact_sha256,
                Some(file.size),
                Some((&file.file_kind, 0)),
                true,
            )?;
        }
        for layer in &source.layers {
            self.note_artifact(
                &layer.artifact_sha256,
                Some(layer.size),
                Some((&layer.file_kind, 1)),
                false,
            )?;
            if let Some(operation) = &layer.operation {
                self.note_artifact(
                    &operation.input_sha256,
                    Some(operation.input_size),
                    None,
                    false,
                )?;
                self.note_artifact(
                    &operation.output_sha256,
                    Some(operation.output_size),
                    None,
                    false,
                )?;
            }
        }
        for evidence in &source.evidence {
            self.note_artifact(&evidence.artifact_sha256, None, None, false)?;
        }
        for binary in &source.binaries {
            self.note_artifact(&binary.artifact_sha256, None, None, false)?;
        }
        Ok(())
    }

    fn note_artifact(
        &mut self,
        digest: &str,
        size: Option<u64>,
        kind: Option<(&str, u8)>,
        original: bool,
    ) -> GraphResult<()> {
        require_digest(digest, "artifact")?;
        let merge = self.artifacts.entry(digest.to_string()).or_default();
        if let Some(size) = size {
            match merge.size {
                Some(existing) if existing != size => {
                    return Err(GraphError::InvalidSource(format!(
                        "artifact '{digest}' recorded with conflicting sizes {existing} and {size}"
                    )));
                }
                Some(_) => {}
                None => merge.size = Some(size),
            }
        }
        if let Some((kind, priority)) = kind {
            let candidate = (priority, kind.to_string());
            match &merge.kind {
                Some(existing) if *existing <= candidate => {}
                _ => merge.kind = Some(candidate),
            }
        }
        merge.original |= original;
        Ok(())
    }

    // ---------------------------------------------------------- materialize

    fn materialize_artifacts(&mut self) -> GraphResult<()> {
        let artifacts = std::mem::take(&mut self.artifacts);
        for (digest, merge) in artifacts {
            let payload = NodePayload::Artifact(ArtifactNode {
                artifact_id: format!("sha256:{digest}"),
                artifact_sha256: digest.clone(),
                file_kind: merge
                    .kind
                    .map(|(_, kind)| kind)
                    .unwrap_or_else(|| "UNKNOWN".to_string()),
                size: merge.size.unwrap_or(0),
                origin: if merge.original {
                    ArtifactOrigin::Original
                } else {
                    ArtifactOrigin::Derived
                },
            });
            let node_id = self.insert_node(payload)?;
            self.artifact_ids.insert(digest, node_id);
        }
        Ok(())
    }

    fn materialize_layers(&mut self, layers: &BTreeMap<String, LayerFact>) -> GraphResult<()> {
        for (layer_id, layer) in layers {
            let parent_artifact = match &layer.parent_layer_id {
                Some(parent) => Some(
                    layers
                        .get(parent)
                        .map(|fact| fact.artifact_sha256.clone())
                        .ok_or_else(|| {
                            GraphError::InvalidSource(format!(
                                "layer '{layer_id}' references missing parent '{parent}'"
                            ))
                        })?,
                ),
                None => None,
            };
            let operation_confidence = layer
                .operation
                .as_ref()
                .map(|operation| operation.confidence);
            let payload = NodePayload::Layer(LayerNode {
                layer_id: layer_id.clone(),
                parent_artifact_sha256: parent_artifact,
                artifact_sha256: layer.artifact_sha256.clone(),
                transformation: layer
                    .operation
                    .as_ref()
                    .map(|operation| operation.transform.clone()),
                depth: layer.depth,
                detection_confidence: layer.detection_confidence.or(operation_confidence),
            });
            let node_id = self.insert_node(payload)?;
            self.layer_ids.insert(layer_id.clone(), node_id);
        }
        Ok(())
    }

    fn materialize_operations(
        &mut self,
        layers: &BTreeMap<String, LayerFact>,
        tool_version: &str,
    ) -> GraphResult<()> {
        for (layer_id, layer) in layers {
            let Some(operation) = &layer.operation else {
                continue;
            };
            let parent = layer
                .parent_layer_id
                .as_ref()
                .and_then(|parent| layers.get(parent));
            self.check_operation(layer_id, layer, operation, parent)?;
            let payload = NodePayload::Operation(OperationNode {
                operation_id: String::new(),
                operation_type: operation.transform.clone(),
                input_artifact_sha256: operation.input_sha256.clone(),
                output_artifact_sha256: operation.output_sha256.clone(),
                input_size: operation.input_size,
                output_size: operation.output_size,
                confidence: operation.confidence,
                parent_layer_id: operation.parent_layer_id.clone(),
                layer_id: operation.layer_id.clone(),
                tool_version: tool_version.to_string(),
                status: OperationStatus::Completed,
                source_offset: operation.source_offset,
                entry_name: operation.entry_name.clone(),
            });
            // Fill the derived fields before computing identifiers.
            let payload = match payload {
                NodePayload::Operation(mut node) => {
                    node.operation_id = node.compute_operation_id();
                    NodePayload::Operation(node)
                }
                other => other,
            };
            let node_id = self.insert_node(payload)?;
            self.operation_ids.insert(layer_id.clone(), node_id);
        }
        Ok(())
    }

    fn check_operation(
        &self,
        layer_id: &str,
        layer: &LayerFact,
        operation: &OperationFact,
        parent: Option<&LayerFact>,
    ) -> GraphResult<()> {
        require_digest(&operation.input_sha256, "operation input")?;
        require_digest(&operation.output_sha256, "operation output")?;
        if operation.layer_id != layer_id {
            return Err(GraphError::InvalidSource(format!(
                "operation for layer '{layer_id}' names output layer '{}'",
                operation.layer_id
            )));
        }
        if Some(operation.parent_layer_id.as_str()) != layer.parent_layer_id.as_deref() {
            return Err(GraphError::InvalidSource(format!(
                "operation for layer '{layer_id}' names parent '{}' but the layer has {:?}",
                operation.parent_layer_id, layer.parent_layer_id
            )));
        }
        let Some(parent) = parent else {
            return Err(GraphError::InvalidSource(format!(
                "operation for layer '{layer_id}' has no parent layer"
            )));
        };
        if operation.input_sha256 != parent.artifact_sha256 || operation.input_size != parent.size {
            return Err(GraphError::InvalidSource(format!(
                "operation for layer '{layer_id}' does not match its input artifact"
            )));
        }
        if operation.output_sha256 != layer.artifact_sha256 || operation.output_size != layer.size {
            return Err(GraphError::InvalidSource(format!(
                "operation for layer '{layer_id}' does not match its output artifact"
            )));
        }
        Ok(())
    }

    fn materialize_evidence(
        &mut self,
        evidence: &BTreeMap<String, EvidenceFact>,
    ) -> GraphResult<()> {
        for (evidence_id, fact) in evidence {
            let payload = NodePayload::Evidence(EvidenceNode {
                evidence_id: evidence_id.clone(),
                evidence_type: fact.evidence_type.clone(),
                confidence: fact.confidence,
                description: fact.description.clone(),
                source_artifact_sha256: fact.artifact_sha256.clone(),
                source_offset: fact.source_offset,
                detection_method: fact.detection_method.clone(),
                parent_evidence_id: fact.parent_evidence_id.clone(),
            });
            let node_id = self.insert_node(payload)?;
            self.evidence_ids.insert(evidence_id.clone(), node_id);
        }
        Ok(())
    }

    fn materialize_binaries(&mut self, binaries: &BTreeMap<String, BinaryFact>) -> GraphResult<()> {
        for (artifact_sha256, binary) in binaries {
            let artifact_node = self.artifact_node(artifact_sha256)?.to_string();

            // Format finding: always present, one per analyzed artifact.
            let mut metadata = BTreeMap::new();
            metadata.insert("format".to_string(), binary.format.clone());
            metadata.insert("summary".to_string(), binary.summary.clone());
            metadata.insert("sections".to_string(), binary.sections.len().to_string());
            metadata.insert("imports".to_string(), binary.imports.len().to_string());
            metadata.insert("exports".to_string(), binary.exports.len().to_string());
            metadata.insert(
                "indicators".to_string(),
                binary.indicators.len().to_string(),
            );
            let format_node = self.add_binary_finding(BinaryFindingNode {
                artifact_sha256: artifact_sha256.clone(),
                finding_type: BinaryFindingType::Format,
                confidence: Confidence::Confirmed,
                metadata,
                source_section: None,
                source_offset: None,
                evidence_id: binary.format_evidence_id.clone(),
            })?;
            self.insert_edge(
                RelationshipType::AnalyzedBy,
                &artifact_node,
                &format_node,
                Provenance {
                    origin: ProvenanceOrigin::BinaryAnalysis,
                    record_id: artifact_sha256.clone(),
                    source_offset: None,
                    detail: format!("artifact analyzed as {}", binary.format),
                },
                Vec::new(),
                Confidence::Confirmed,
                "binary-format-analysis",
            )?;
            self.link_binary_finding(
                &artifact_node,
                &format_node,
                binary.format_evidence_id.as_deref(),
                Confidence::Confirmed,
                "binary-format-evidence",
            )?;

            for section in &binary.sections {
                let mut metadata = BTreeMap::new();
                metadata.insert("name".to_string(), section.name.clone());
                metadata.insert(
                    "virtual_address".to_string(),
                    format!("0x{:x}", section.virtual_address),
                );
                metadata.insert("virtual_size".to_string(), section.virtual_size.to_string());
                metadata.insert(
                    "file_offset".to_string(),
                    format!("0x{:x}", section.file_offset),
                );
                metadata.insert("file_size".to_string(), section.file_size.to_string());
                metadata.insert(
                    "entropy".to_string(),
                    format!("{:.4}", section.entropy_scaled as f64 / 10_000.0),
                );
                metadata.insert(
                    "permissions".to_string(),
                    permission_triplet(section.readable, section.writable, section.executable),
                );
                let finding = self.add_binary_finding(BinaryFindingNode {
                    artifact_sha256: artifact_sha256.clone(),
                    finding_type: BinaryFindingType::Section,
                    confidence: Confidence::Confirmed,
                    metadata,
                    source_section: Some(section.name.clone()),
                    source_offset: Some(section.file_offset),
                    evidence_id: section.evidence_id.clone(),
                })?;
                self.link_binary_finding(
                    &artifact_node,
                    &finding,
                    section.evidence_id.as_deref(),
                    Confidence::Confirmed,
                    "binary-section-analysis",
                )?;
            }

            for import in &binary.imports {
                let mut metadata = BTreeMap::new();
                metadata.insert("library".to_string(), import.library.clone());
                metadata.insert(
                    "function_count".to_string(),
                    import.function_count.to_string(),
                );
                metadata.insert("truncated".to_string(), import.truncated.to_string());
                let finding = self.add_binary_finding(BinaryFindingNode {
                    artifact_sha256: artifact_sha256.clone(),
                    finding_type: BinaryFindingType::ImportLibrary,
                    confidence: Confidence::Confirmed,
                    metadata,
                    source_section: None,
                    source_offset: None,
                    evidence_id: import.evidence_id.clone(),
                })?;
                self.link_binary_finding(
                    &artifact_node,
                    &finding,
                    import.evidence_id.as_deref(),
                    Confidence::Confirmed,
                    "binary-import-analysis",
                )?;
            }

            for export in &binary.exports {
                let mut metadata = BTreeMap::new();
                metadata.insert("name".to_string(), export.name.clone());
                metadata.insert("ordinal".to_string(), export.ordinal.to_string());
                metadata.insert("address".to_string(), format!("0x{:x}", export.address));
                let finding = self.add_binary_finding(BinaryFindingNode {
                    artifact_sha256: artifact_sha256.clone(),
                    finding_type: BinaryFindingType::ExportSymbol,
                    confidence: Confidence::Confirmed,
                    metadata,
                    source_section: None,
                    source_offset: None,
                    evidence_id: export.evidence_id.clone(),
                })?;
                self.link_binary_finding(
                    &artifact_node,
                    &finding,
                    export.evidence_id.as_deref(),
                    Confidence::Confirmed,
                    "binary-export-analysis",
                )?;
            }

            for indicator in &binary.indicators {
                let mut metadata = BTreeMap::new();
                metadata.insert("code".to_string(), indicator.code.clone());
                metadata.insert("description".to_string(), indicator.description.clone());
                let finding = self.add_binary_finding(BinaryFindingNode {
                    artifact_sha256: artifact_sha256.clone(),
                    finding_type: BinaryFindingType::Indicator,
                    confidence: indicator.confidence,
                    metadata,
                    source_section: None,
                    source_offset: None,
                    evidence_id: indicator.evidence_id.clone(),
                })?;
                self.link_binary_finding(
                    &artifact_node,
                    &finding,
                    indicator.evidence_id.as_deref(),
                    indicator.confidence,
                    "binary-indicator-analysis",
                )?;
            }

            if let Some(strings) = &binary.strings {
                let mut metadata = BTreeMap::new();
                metadata.insert("ascii_count".to_string(), strings.ascii_count.to_string());
                metadata.insert(
                    "utf16le_count".to_string(),
                    strings.utf16le_count.to_string(),
                );
                metadata.insert("stored".to_string(), strings.stored.to_string());
                metadata.insert("truncated".to_string(), strings.truncated.to_string());
                let finding = self.add_binary_finding(BinaryFindingNode {
                    artifact_sha256: artifact_sha256.clone(),
                    finding_type: BinaryFindingType::Strings,
                    confidence: Confidence::Confirmed,
                    metadata,
                    source_section: None,
                    source_offset: None,
                    evidence_id: strings.evidence_id.clone(),
                })?;
                self.link_binary_finding(
                    &artifact_node,
                    &finding,
                    strings.evidence_id.as_deref(),
                    Confidence::Confirmed,
                    "binary-strings-analysis",
                )?;

                for (category, entry) in &strings.categories {
                    let mut metadata = BTreeMap::new();
                    metadata.insert("category".to_string(), category.clone());
                    metadata.insert("count".to_string(), entry.count.to_string());
                    let finding = self.add_binary_finding(BinaryFindingNode {
                        artifact_sha256: artifact_sha256.clone(),
                        finding_type: BinaryFindingType::StringCategory,
                        confidence: Confidence::Unverified,
                        metadata,
                        source_section: None,
                        source_offset: None,
                        evidence_id: entry.evidence_id.clone(),
                    })?;
                    self.link_binary_finding(
                        &artifact_node,
                        &finding,
                        entry.evidence_id.as_deref(),
                        Confidence::Unverified,
                        "binary-string-category-analysis",
                    )?;
                }
            }
        }
        Ok(())
    }

    fn add_binary_finding(&mut self, finding: BinaryFindingNode) -> GraphResult<String> {
        self.check_text_fields(&finding)?;
        self.insert_node(NodePayload::BinaryFinding(finding))
    }

    fn link_binary_finding(
        &mut self,
        artifact_node: &str,
        finding_node: &str,
        evidence_id: Option<&str>,
        confidence: Confidence,
        creation_method: &str,
    ) -> GraphResult<()> {
        self.insert_edge(
            RelationshipType::LocatedIn,
            finding_node,
            artifact_node,
            Provenance {
                origin: ProvenanceOrigin::BinaryAnalysis,
                record_id: artifact_node.to_string(),
                source_offset: None,
                detail: format!("binary finding '{finding_node}' located in '{artifact_node}'"),
            },
            Vec::new(),
            confidence,
            creation_method,
        )?;
        if let Some(evidence_id) = evidence_id {
            let evidence_node = self.evidence_node(evidence_id)?.to_string();
            let evidence_confidence = self
                .evidence_confidence(evidence_id)
                .unwrap_or(Confidence::Unverified);
            self.insert_edge(
                RelationshipType::SupportedBy,
                finding_node,
                &evidence_node,
                Provenance {
                    origin: ProvenanceOrigin::EvidenceRecord,
                    record_id: evidence_id.to_string(),
                    source_offset: None,
                    detail: format!(
                        "binary finding '{finding_node}' matches evidence '{evidence_id}'"
                    ),
                },
                vec![evidence_id.to_string()],
                weaker(confidence, evidence_confidence),
                "binary-finding-evidence-match",
            )?;
        }
        Ok(())
    }

    // --------------------------------------------------------------- edges

    fn link_layers(&mut self, layers: &BTreeMap<String, LayerFact>) -> GraphResult<()> {
        for (layer_id, layer) in layers {
            let layer_node = self.layer_node(layer_id)?.to_string();
            let layer_artifact = self.artifact_node(&layer.artifact_sha256)?.to_string();
            // Every layer record points at the artifact it holds, so the
            // layer/operation subgraph is connected to the artifact subgraph.
            let (origin, detail, confidence) = match &layer.operation {
                Some(operation) => (
                    ProvenanceOrigin::LayerOperation,
                    format!(
                        "layer '{layer_id}' holds the artifact produced by '{}'",
                        operation.transform
                    ),
                    operation.confidence,
                ),
                None => (
                    ProvenanceOrigin::RootRecord,
                    format!("root layer '{layer_id}' holds an input artifact"),
                    layer.detection_confidence.unwrap_or(Confidence::Unverified),
                ),
            };
            self.insert_edge(
                RelationshipType::Produced,
                &layer_node,
                &layer_artifact,
                Provenance {
                    origin,
                    record_id: layer_id.clone(),
                    source_offset: layer
                        .operation
                        .as_ref()
                        .and_then(|operation| operation.source_offset),
                    detail,
                },
                Vec::new(),
                confidence,
                "layer-produced-artifact",
            )?;
            let Some(operation) = &layer.operation else {
                continue;
            };
            let operation_node = self.operation_node(layer_id)?.to_string();
            let input_artifact = self.artifact_node(&operation.input_sha256)?.to_string();
            let output_artifact = self.artifact_node(&operation.output_sha256)?.to_string();
            let parent_layer = match &layer.parent_layer_id {
                Some(parent) => Some(self.layer_node(parent)?.to_string()),
                None => None,
            };
            let supporting: Vec<String> = layer
                .supporting_evidence_ids
                .iter()
                .filter(|id| self.evidence_ids.contains_key(id.as_str()))
                .cloned()
                .collect();
            if supporting.len() != layer.supporting_evidence_ids.len() {
                return Err(GraphError::InvalidSource(format!(
                    "layer '{layer_id}' references evidence that does not exist"
                )));
            }
            let confidence = self.weakest(&supporting, operation.confidence);
            let relationship = match operation.transform.as_str() {
                "base64-decode" | "hex-decode" => RelationshipType::DecodedFrom,
                "zip-entry" | "tar-entry" | "gzip-decompress" | "embedded-container" => {
                    RelationshipType::ExtractedFrom
                }
                _ => RelationshipType::DerivedFrom,
            };
            self.insert_edge(
                relationship,
                &output_artifact,
                &input_artifact,
                Provenance {
                    origin: ProvenanceOrigin::LayerOperation,
                    record_id: layer_id.clone(),
                    source_offset: operation.source_offset,
                    detail: format!(
                        "layer operation '{}' transformed {} into {}",
                        operation.transform, operation.input_sha256, operation.output_sha256
                    ),
                },
                supporting.clone(),
                confidence,
                "layer-operation-artifact-lineage",
            )?;
            if let Some(parent_layer) = &parent_layer {
                self.insert_edge(
                    RelationshipType::DerivedFrom,
                    &layer_node,
                    parent_layer,
                    Provenance {
                        origin: ProvenanceOrigin::LayerOperation,
                        record_id: layer_id.clone(),
                        source_offset: operation.source_offset,
                        detail: format!("layer '{layer_id}' was derived from its parent"),
                    },
                    supporting.clone(),
                    confidence,
                    "layer-operation-layer-lineage",
                )?;
            }
            self.insert_edge(
                RelationshipType::Produced,
                &operation_node,
                &layer_node,
                Provenance {
                    origin: ProvenanceOrigin::LayerOperation,
                    record_id: layer_id.clone(),
                    source_offset: operation.source_offset,
                    detail: format!(
                        "operation '{}' produced layer '{layer_id}'",
                        operation.transform
                    ),
                },
                supporting,
                confidence,
                "layer-operation-produced-layer",
            )?;
        }
        Ok(())
    }

    fn link_evidence(&mut self, evidence: &BTreeMap<String, EvidenceFact>) -> GraphResult<()> {
        for (evidence_id, fact) in evidence {
            let evidence_node = self.evidence_node(evidence_id)?.to_string();
            let artifact_node = self.artifact_node(&fact.artifact_sha256)?.to_string();
            self.insert_edge(
                RelationshipType::References,
                &evidence_node,
                &artifact_node,
                Provenance {
                    origin: ProvenanceOrigin::EvidenceRecord,
                    record_id: evidence_id.clone(),
                    source_offset: fact.source_offset,
                    detail: format!("evidence '{}' references an artifact", fact.evidence_type),
                },
                Vec::new(),
                fact.confidence,
                "evidence-artifact-reference",
            )?;
            if let Some(offset) = fact.source_offset {
                self.insert_edge(
                    RelationshipType::LocatedIn,
                    &evidence_node,
                    &artifact_node,
                    Provenance {
                        origin: ProvenanceOrigin::EvidenceRecord,
                        record_id: evidence_id.clone(),
                        source_offset: Some(offset),
                        detail: format!(
                            "evidence '{}' located at offset {offset}",
                            fact.evidence_type
                        ),
                    },
                    Vec::new(),
                    fact.confidence,
                    "evidence-artifact-offset",
                )?;
            }
            if let Some(parent) = &fact.parent_evidence_id {
                let parent_node = self
                    .evidence_node(parent)
                    .map_err(|_| {
                        GraphError::InvalidSource(format!(
                            "evidence '{evidence_id}' references missing parent '{parent}'"
                        ))
                    })?
                    .to_string();
                let parent_confidence = self
                    .evidence_confidence(parent)
                    .unwrap_or(Confidence::Unverified);
                self.insert_edge(
                    RelationshipType::SupportedBy,
                    &evidence_node,
                    &parent_node,
                    Provenance {
                        origin: ProvenanceOrigin::EvidenceRecord,
                        record_id: evidence_id.clone(),
                        source_offset: fact.source_offset,
                        detail: "evidence record references its parent record".to_string(),
                    },
                    vec![parent.clone()],
                    weaker(fact.confidence, parent_confidence),
                    "evidence-parent-reference",
                )?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ finalize

    fn finish(self, source: &InvestigationSource) -> GraphResult<InvestigationGraph> {
        // Every edge endpoint and support reference must resolve.
        for edge in self.edges.values() {
            if !self.nodes.contains_key(&edge.source_node_id)
                || !self.nodes.contains_key(&edge.destination_node_id)
            {
                return Err(GraphError::InvalidSource(format!(
                    "edge '{}' has a dangling endpoint",
                    edge.edge_id
                )));
            }
            for evidence_id in &edge.supporting_evidence_ids {
                if !self.evidence_ids.contains_key(evidence_id.as_str()) {
                    return Err(GraphError::InvalidSource(format!(
                        "edge '{}' references missing evidence '{evidence_id}'",
                        edge.edge_id
                    )));
                }
            }
        }
        for node in self.nodes.values() {
            if let NodePayload::Evidence(evidence) = &node.payload {
                if let Some(parent) = &evidence.parent_evidence_id {
                    if !self.evidence_ids.contains_key(parent.as_str()) {
                        return Err(GraphError::InvalidSource(format!(
                            "evidence '{}' references missing parent '{parent}'",
                            evidence.evidence_id
                        )));
                    }
                }
            }
            if let NodePayload::BinaryFinding(finding) = &node.payload {
                if let Some(evidence_id) = &finding.evidence_id {
                    if !self.evidence_ids.contains_key(evidence_id.as_str()) {
                        return Err(GraphError::InvalidSource(format!(
                            "binary finding references missing evidence '{evidence_id}'"
                        )));
                    }
                }
            }
        }

        let graph = InvestigationGraph {
            schema_version: crate::model::GRAPH_SCHEMA_VERSION.to_string(),
            case_id: source.case_id.clone(),
            report_schema_version: source.report_schema_version.clone(),
            tool: source.tool.clone(),
            graph_id: String::new(),
            nodes: self.nodes.into_values().collect(),
            edges: self.edges.into_values().collect(),
        };
        let graph = graph.with_computed_id()?;

        // Construction must never hand back a graph that later validation
        // rejects: check text/serialized limits first for accurate errors,
        // then run the full validator (provenance cycles and chain length).
        if let Some((what, actual, limit)) =
            crate::validate::first_string_limit_violation(&graph, &self.limits)
        {
            return Err(GraphError::LimitExceeded {
                what,
                actual: actual as u64,
                limit: limit as u64,
            });
        }
        let serialized = crate::validate::serialized_size(&graph).map_err(GraphError::Json)?;
        if serialized > self.limits.max_serialized_bytes {
            return Err(GraphError::LimitExceeded {
                what: "serialized graph size".into(),
                actual: serialized as u64,
                limit: self.limits.max_serialized_bytes as u64,
            });
        }
        let report = crate::validate::validate_graph(&graph, &self.limits);
        if !report.valid {
            if report
                .errors
                .iter()
                .any(|issue| issue.code == "PROVENANCE_CHAIN_TOO_LONG")
            {
                let actual =
                    crate::validate::max_provenance_chain_length(&graph).unwrap_or(0) as u64;
                return Err(GraphError::LimitExceeded {
                    what: "provenance chain".into(),
                    actual,
                    limit: self.limits.max_provenance_chain as u64,
                });
            }
            return Err(GraphError::InvalidSource(format!(
                "built graph failed validation: {}",
                report.summary()
            )));
        }
        Ok(graph)
    }

    // ------------------------------------------------------------- helpers

    fn insert_node(&mut self, payload: NodePayload) -> GraphResult<String> {
        let node = GraphNode::new(payload);
        if let Some(existing) = self.nodes.get(&node.node_id) {
            if existing == &node {
                return Ok(node.node_id);
            }
            return Err(GraphError::ConflictingDuplicate {
                what: "node",
                id: node.node_id,
            });
        }
        if self.nodes.len() >= self.limits.max_nodes {
            return Err(GraphError::LimitExceeded {
                what: "nodes".into(),
                actual: self.nodes.len() as u64 + 1,
                limit: self.limits.max_nodes as u64,
            });
        }
        let id = node.node_id.clone();
        self.nodes.insert(id.clone(), node);
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_edge(
        &mut self,
        relationship: RelationshipType,
        source_node_id: &str,
        destination_node_id: &str,
        provenance: Provenance,
        mut supporting_evidence_ids: Vec<String>,
        confidence: Confidence,
        creation_method: &str,
    ) -> GraphResult<()> {
        if !self.nodes.contains_key(source_node_id) {
            return Err(GraphError::InvalidSource(format!(
                "edge source '{source_node_id}' does not exist"
            )));
        }
        if !self.nodes.contains_key(destination_node_id) {
            return Err(GraphError::InvalidSource(format!(
                "edge destination '{destination_node_id}' does not exist"
            )));
        }
        if provenance.record_id.is_empty() {
            return Err(GraphError::InvalidSource(
                "edge provenance has an empty record id".into(),
            ));
        }
        self.check_text(provenance.record_id.as_str(), "provenance.record_id")?;
        self.check_text(provenance.detail.as_str(), "provenance.detail")?;
        supporting_evidence_ids.sort_unstable();
        supporting_evidence_ids.dedup();
        for evidence_id in &supporting_evidence_ids {
            if !self.evidence_ids.contains_key(evidence_id.as_str()) {
                return Err(GraphError::InvalidSource(format!(
                    "edge references missing evidence '{evidence_id}'"
                )));
            }
        }
        let edge = GraphEdge {
            edge_id: String::new(),
            source_node_id: source_node_id.to_string(),
            destination_node_id: destination_node_id.to_string(),
            relationship,
            provenance,
            supporting_evidence_ids,
            confidence,
            creation_method: creation_method.to_string(),
        }
        .with_computed_id();
        if let Some(existing) = self.edges.get(&edge.edge_id) {
            if existing == &edge {
                return Ok(());
            }
            return Err(GraphError::ConflictingDuplicate {
                what: "edge",
                id: edge.edge_id,
            });
        }
        if self.edges.len() >= self.limits.max_edges {
            return Err(GraphError::LimitExceeded {
                what: "edges".into(),
                actual: self.edges.len() as u64 + 1,
                limit: self.limits.max_edges as u64,
            });
        }
        self.edges.insert(edge.edge_id.clone(), edge);
        Ok(())
    }

    fn artifact_node(&self, digest: &str) -> GraphResult<&str> {
        self.artifact_ids
            .get(digest)
            .map(String::as_str)
            .ok_or_else(|| GraphError::InvalidSource(format!("unknown artifact '{digest}'")))
    }

    fn layer_node(&self, layer_id: &str) -> GraphResult<&str> {
        self.layer_ids
            .get(layer_id)
            .map(String::as_str)
            .ok_or_else(|| GraphError::InvalidSource(format!("unknown layer '{layer_id}'")))
    }

    fn operation_node(&self, layer_id: &str) -> GraphResult<&str> {
        self.operation_ids
            .get(layer_id)
            .map(String::as_str)
            .ok_or_else(|| {
                GraphError::InvalidSource(format!("no operation for layer '{layer_id}'"))
            })
    }

    fn evidence_node(&self, evidence_id: &str) -> GraphResult<&str> {
        self.evidence_ids
            .get(evidence_id)
            .map(String::as_str)
            .ok_or_else(|| GraphError::InvalidSource(format!("unknown evidence '{evidence_id}'")))
    }

    fn evidence_confidence(&self, evidence_id: &str) -> Option<Confidence> {
        self.evidence_ids.get(evidence_id).and_then(|node_id| {
            self.nodes
                .get(node_id)
                .and_then(|node| match &node.payload {
                    NodePayload::Evidence(evidence) => Some(evidence.confidence),
                    _ => None,
                })
        })
    }

    fn weakest(&self, supporting: &[String], base: Confidence) -> Confidence {
        supporting
            .iter()
            .filter_map(|id| self.evidence_confidence(id))
            .fold(base, weaker)
    }

    fn check_text(&self, value: &str, field: &str) -> GraphResult<()> {
        if value.len() > self.limits.max_string_length {
            return Err(GraphError::LimitExceeded {
                what: format!("string length ({field})"),
                actual: value.len() as u64,
                limit: self.limits.max_string_length as u64,
            });
        }
        Ok(())
    }

    fn check_text_fields(&self, finding: &BinaryFindingNode) -> GraphResult<()> {
        if finding.metadata.len() > self.limits.max_metadata_entries {
            return Err(GraphError::LimitExceeded {
                what: "metadata entries".into(),
                actual: finding.metadata.len() as u64,
                limit: self.limits.max_metadata_entries as u64,
            });
        }
        for (key, value) in &finding.metadata {
            self.check_text(key, "metadata key")?;
            self.check_text(value, "metadata value")?;
        }
        Ok(())
    }
}

fn require_digest(value: &str, what: &str) -> GraphResult<()> {
    if is_sha256_hex(value) {
        Ok(())
    } else {
        Err(GraphError::InvalidSource(format!(
            "{what} digest '{value}' is not canonical lowercase SHA-256"
        )))
    }
}

fn permission_triplet(readable: bool, writable: bool, executable: bool) -> String {
    format!(
        "{}{}{}",
        if readable { 'r' } else { '-' },
        if writable { 'w' } else { '-' },
        if executable { 'x' } else { '-' }
    )
}

fn weaker(left: Confidence, right: Confidence) -> Confidence {
    if confidence_rank(left) <= confidence_rank(right) {
        left
    } else {
        right
    }
}
