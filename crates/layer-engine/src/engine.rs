//! Bounded recursive layer walker.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use layertrace_core::{AnalysisLimits, Confidence, Diagnostic, DiagnosticSeverity};
use layertrace_file_intelligence::{FileKind, detect};

use crate::artifact::{ArtifactSink, ArtifactStoreError, StoredArtifact};
use crate::decode::{base64_candidate_limited, hex_candidate_limited, is_mostly_printable};
use crate::embedded::{find_embedded, is_pe_at};
use crate::graph::{EmbeddedSignature, LayerGraph, LayerNode, LayerOperation, TransformKind};
use crate::memory::MemoryAccounting;
use crate::zip_consistency::{
    ArchiveStructure, compare_with_library_view, parse_central_directory, read_local_header,
    validate_entry,
};

/// Result of validating an archive entry name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryNameCheck {
    /// False when the name is absolute, contains `..`, NUL/control bytes or a
    /// reserved Windows device name.
    pub safe: bool,
    /// Display-only path with dangerous components removed.
    pub sanitized: String,
    /// Why the name was judged unsafe.
    pub reason: Option<String>,
}

/// Validate an entry name without ever using it as a filesystem path.
///
/// LayerTrace stores artifacts content-addressed, so an archive entry name can
/// never escape the case directory. This check exists to keep reports honest
/// and to flag malicious archives.
pub fn sanitize_entry_name(raw: &str) -> EntryNameCheck {
    let normalized = raw.replace('\\', "/");
    let mut unsafe_reasons: Vec<String> = Vec::new();

    if normalized.is_empty() {
        unsafe_reasons.push("empty name".into());
    }
    if normalized.starts_with('/') {
        unsafe_reasons.push("absolute path".into());
    }
    if normalized.contains(':') {
        unsafe_reasons.push("colon (drive separator or alternate data stream)".into());
    }
    if normalized.contains('\0') {
        unsafe_reasons.push("NUL byte".into());
    }
    if normalized.chars().any(char::is_control) {
        unsafe_reasons.push("control character".into());
    }
    if normalized.chars().any(is_bidi_control) {
        unsafe_reasons.push("bidirectional text control".into());
    }

    let mut parts = Vec::new();
    for component in normalized.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            unsafe_reasons.push("parent-directory component".into());
            continue;
        }
        let trimmed = component.trim_end_matches([' ', '.']);
        if trimmed.is_empty() {
            unsafe_reasons.push("component becomes empty after trimming".into());
            continue;
        }
        // Display hardening: never render control or bidi-override characters.
        let display: String = trimmed
            .chars()
            .filter(|character| !character.is_control() && !is_bidi_control(*character))
            .collect();
        if display.is_empty() {
            unsafe_reasons.push("component has no displayable characters".into());
            continue;
        }
        let stem = display
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '.'])
            .to_ascii_uppercase();
        if is_reserved_windows_name(&stem) {
            unsafe_reasons.push(format!("reserved Windows device name '{display}'"));
        }
        parts.push(display);
    }

    let mut sanitized = parts.join("/");
    if sanitized.is_empty() {
        unsafe_reasons.push("no usable path components".into());
        sanitized = "unnamed-entry".into();
    }
    if sanitized.chars().count() > 256 {
        sanitized = sanitized.chars().take(256).collect();
    }
    unsafe_reasons.sort();
    unsafe_reasons.dedup();

    EntryNameCheck {
        safe: unsafe_reasons.is_empty(),
        sanitized,
        reason: if unsafe_reasons.is_empty() {
            None
        } else {
            Some(unsafe_reasons.join("; "))
        },
    }
}

fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_reserved_windows_name(stem: &str) -> bool {
    matches!(
        stem,
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Everything needed to record one child layer.
struct ChildSpec<'a> {
    child: &'a StoredArtifact,
    transform: TransformKind,
    confidence: Confidence,
    display_name: String,
    entry_name: Option<String>,
    source_offset: Option<u64>,
    bytes: &'a [u8],
}

/// Walks one case's artifacts, opening supported containers and decoding
/// clearly valid encodings. All artifacts are persisted through an
/// [`ArtifactSink`]; nothing is ever executed.
pub struct LayerAnalyzer<'a, S: ArtifactSink> {
    sink: &'a mut S,
    limits: AnalysisLimits,
    graph: LayerGraph,
    next_layer: u64,
    expanded: BTreeMap<String, u32>,
    layer_limit_noted: bool,
    work_bytes: u64,
    work_limit_noted: bool,
    memory: MemoryAccounting,
}

impl<'a, S: ArtifactSink> LayerAnalyzer<'a, S> {
    pub fn new(sink: &'a mut S, limits: AnalysisLimits) -> Self {
        let memory = MemoryAccounting::new(limits.memory_budget_bytes);
        Self {
            sink,
            limits,
            graph: LayerGraph::default(),
            next_layer: 1,
            expanded: BTreeMap::new(),
            layer_limit_noted: false,
            work_bytes: 0,
            work_limit_noted: false,
            memory,
        }
    }

    /// Register a root artifact and expand it. Returns its layer identifier.
    pub fn add_root(
        &mut self,
        artifact: StoredArtifact,
        bytes: &[u8],
        display_name: &str,
        kind: FileKind,
    ) -> String {
        let layer_id = self.new_layer_id();
        let node = LayerNode {
            layer_id: layer_id.clone(),
            parent_layer_id: None,
            depth: 0,
            artifact_sha256: artifact.sha256.clone(),
            size: artifact.size,
            display_name: display_name.to_string(),
            virtual_path: display_name.to_string(),
            kind,
            operation: None,
        };
        self.push_layer(node);
        self.expand(&artifact, bytes, 0, &layer_id, display_name.to_string());
        layer_id
    }

    /// Store and register a root artifact in one step.
    ///
    /// Returns `None` when the artifact sink refuses the input (size or total
    /// budget); a diagnostic is recorded in that case.
    pub fn add_root_bytes(
        &mut self,
        bytes: &[u8],
        display_name: &str,
        kind: FileKind,
    ) -> Option<(String, StoredArtifact)> {
        let stored = match self.sink.store(bytes) {
            Ok(stored) => stored,
            Err(error) => {
                let sha256 = layertrace_core::sha256_hex(bytes);
                self.note(
                    "ARTIFACT_STORE_ERROR",
                    DiagnosticSeverity::Warning,
                    format!("could not store root artifact '{display_name}': {error}"),
                    Some(&sha256),
                    None,
                );
                return None;
            }
        };
        let layer_id = self.add_root(stored.clone(), bytes, display_name, kind);
        Some((layer_id, stored))
    }

    /// Consume the analyzer and return the collected layer graph.
    pub fn finish(self) -> LayerGraph {
        let mut graph = self.graph;
        graph.memory = crate::graph::MemoryReport {
            limit_bytes: self.memory.limit(),
            peak_live_bytes: self.memory.peak(),
        };
        graph
    }

    fn new_layer_id(&mut self) -> String {
        let id = format!("L{:04}", self.next_layer);
        self.next_layer += 1;
        id
    }

    fn push_layer(&mut self, node: LayerNode) {
        self.graph.stats.max_depth_reached = self.graph.stats.max_depth_reached.max(node.depth);
        self.graph.layers.push(node);
    }

    fn note(
        &mut self,
        code: &str,
        severity: DiagnosticSeverity,
        message: String,
        artifact_sha256: Option<&str>,
        layer_id: Option<&str>,
    ) {
        let mut diagnostic = Diagnostic::new(code, severity, message);
        if let Some(sha) = artifact_sha256 {
            diagnostic = diagnostic.with_artifact(sha.to_string());
        }
        if let Some(id) = layer_id {
            diagnostic = diagnostic.with_layer(id.to_string());
        }
        self.graph.diagnostics.push(diagnostic);
    }

    fn layers_available(&mut self, artifact_sha256: &str, layer_id: &str) -> bool {
        if self.graph.layers.len() as u64 >= self.limits.max_layers_total {
            self.note_layer_limit(artifact_sha256, layer_id);
            return false;
        }
        true
    }

    /// Charge bytes of actual extraction/decoding work against the case-wide
    /// budget. Duplicate content counts: deduplication saves disk, not CPU.
    fn charge_work(&mut self, bytes: u64, artifact_sha256: &str, layer_id: &str) -> bool {
        let new_total = self.work_bytes.saturating_add(bytes);
        if new_total > self.limits.max_total_extracted {
            if !self.work_limit_noted {
                self.work_limit_noted = true;
                self.note(
                    "LIMIT_WORK_BUDGET",
                    DiagnosticSeverity::Warning,
                    format!(
                        "extraction work budget ({} bytes) exhausted; remaining content was not processed",
                        self.limits.max_total_extracted
                    ),
                    Some(artifact_sha256),
                    Some(layer_id),
                );
            }
            return false;
        }
        self.work_bytes = new_total;
        true
    }

    fn note_layer_limit(&mut self, artifact_sha256: &str, layer_id: &str) {
        if self.layer_limit_noted {
            return;
        }
        self.layer_limit_noted = true;
        self.note(
            "LIMIT_LAYERS_TOTAL",
            DiagnosticSeverity::Warning,
            format!(
                "layer count limit ({}) reached; remaining content was not expanded",
                self.limits.max_layers_total
            ),
            Some(artifact_sha256),
            Some(layer_id),
        );
    }

    /// Recursively inspect an artifact's content.
    ///
    /// The artifact buffer is reserved against the live-memory budget for the
    /// duration of the call, so a parent archive and every child buffer on the
    /// recursion stack are accounted simultaneously.
    fn expand(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: String,
    ) {
        let size = bytes.len() as u64;
        if !self.memory.reserve(size) {
            self.note(
                "LIMIT_MEMORY_BUDGET",
                DiagnosticSeverity::Warning,
                format!(
                    "live memory budget ({} bytes) exceeded: {} bytes already live, {size} more requested; content not expanded",
                    self.memory.limit(),
                    self.memory.live()
                ),
                Some(&artifact.sha256),
                Some(layer_id),
            );
            return;
        }
        self.expand_inner(artifact, bytes, depth, layer_id, virtual_path);
        self.memory.release(size);
    }

    fn expand_inner(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: String,
    ) {
        let kind = detect(bytes).kind;

        if depth >= self.limits.max_depth {
            if kind.is_archive() || kind.is_text() || kind.is_executable() {
                self.note(
                    "LIMIT_MAX_DEPTH",
                    DiagnosticSeverity::Warning,
                    format!(
                        "maximum nesting depth ({}) reached; {} content was not expanded",
                        self.limits.max_depth,
                        kind.label()
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
            }
            return;
        }

        if let Some(previous_depth) = self.expanded.get(&artifact.sha256) {
            if *previous_depth <= depth {
                return;
            }
        }
        self.expanded.insert(artifact.sha256.clone(), depth);

        match kind {
            FileKind::Zip => self.expand_zip(artifact, bytes, depth, layer_id, &virtual_path),
            FileKind::Tar => self.expand_tar(artifact, bytes, depth, layer_id, &virtual_path),
            FileKind::Gzip => self.expand_gzip(artifact, bytes, depth, layer_id, &virtual_path),
            FileKind::Utf8Text | FileKind::Utf16LeText => {
                self.try_decode_text(artifact, bytes, depth, layer_id, &virtual_path);
            }
            _ => {}
        }

        // Containers are already walked entry by entry; scanning inside them
        // would re-discover their own entries as "embedded" archives.
        if !kind.is_archive() {
            self.scan_embedded(artifact, bytes, depth, layer_id, &virtual_path);
        }
    }

    fn record_child(
        &mut self,
        parent: &StoredArtifact,
        depth: u32,
        parent_layer_id: &str,
        parent_virtual_path: &str,
        spec: ChildSpec<'_>,
    ) {
        let ChildSpec {
            child,
            transform,
            confidence,
            display_name,
            entry_name,
            source_offset,
            bytes: child_bytes,
        } = spec;
        if !self.layers_available(&parent.sha256, parent_layer_id) {
            return;
        }
        let layer_id = self.new_layer_id();
        let kind = detect(child_bytes).kind;
        let virtual_path = format!("{parent_virtual_path}!/{display_name}");
        let operation = LayerOperation {
            transform,
            input_sha256: parent.sha256.clone(),
            output_sha256: child.sha256.clone(),
            input_size: parent.size,
            output_size: child.size,
            confidence,
            parent_layer_id: parent_layer_id.to_string(),
            layer_id: layer_id.clone(),
            source_offset,
            entry_name,
        };
        let node = LayerNode {
            layer_id: layer_id.clone(),
            parent_layer_id: Some(parent_layer_id.to_string()),
            depth: depth + 1,
            artifact_sha256: child.sha256.clone(),
            size: child.size,
            display_name,
            virtual_path: virtual_path.clone(),
            kind,
            operation: Some(operation),
        };
        self.push_layer(node);
        self.graph.stats.entries_extracted += 1;
        self.expand(child, child_bytes, depth + 1, &layer_id, virtual_path);
    }

    // ---------------------------------------------------------------- ZIP ---

    fn expand_zip(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: &str,
    ) {
        let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
            Ok(archive) => archive,
            Err(error) => {
                self.note(
                    "PARSE_ERROR",
                    DiagnosticSeverity::Warning,
                    format!("could not open ZIP archive: {error}"),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                return;
            }
        };
        self.graph.stats.archives_opened += 1;
        if archive.is_empty() {
            self.note(
                "EMPTY_ARCHIVE",
                DiagnosticSeverity::Info,
                "ZIP archive contains no entries".into(),
                Some(&artifact.sha256),
                Some(layer_id),
            );
            return;
        }
        let structure = parse_central_directory(bytes, self.limits.max_archive_entries as usize);
        for issue in &structure.issues {
            self.note(
                "ZIP_STRUCTURE_ISSUE",
                DiagnosticSeverity::Warning,
                format!(
                    "ZIP field '{}': observed '{}' vs declared '{}'",
                    issue.field, issue.local, issue.central
                ),
                Some(&artifact.sha256),
                Some(layer_id),
            );
        }
        self.extract_zip_entries(
            &mut archive,
            bytes,
            &structure,
            artifact,
            depth,
            layer_id,
            virtual_path,
            TransformKind::ZipEntry,
            Confidence::Confirmed,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_zip_entries<R: Read + std::io::Seek>(
        &mut self,
        archive: &mut zip::ZipArchive<R>,
        raw_bytes: &[u8],
        structure: &ArchiveStructure,
        parent: &StoredArtifact,
        depth: u32,
        parent_layer_id: &str,
        parent_virtual_path: &str,
        transform: TransformKind,
        confidence: Confidence,
        source_offset: Option<u64>,
    ) {
        let total_entries = archive.len() as u64;
        let inspected = total_entries.min(self.limits.max_archive_entries);
        if total_entries > self.limits.max_archive_entries {
            self.note(
                "LIMIT_ENTRIES",
                DiagnosticSeverity::Warning,
                format!(
                    "archive has {total_entries} entries; only the first {} were inspected",
                    self.limits.max_archive_entries
                ),
                Some(&parent.sha256),
                Some(parent_layer_id),
            );
        }

        for index in 0..inspected as usize {
            self.graph.stats.entries_seen += 1;
            let mut entry = match archive.by_index(index) {
                Ok(entry) => entry,
                Err(error) => {
                    self.note(
                        "ENTRY_ERROR",
                        DiagnosticSeverity::Warning,
                        format!("could not read ZIP entry #{index}: {error}"),
                        Some(&parent.sha256),
                        Some(parent_layer_id),
                    );
                    continue;
                }
            };
            if entry.is_dir() {
                continue;
            }
            let raw_name = match entry.name() {
                Ok(name) => name.to_string(),
                Err(error) => {
                    self.note(
                        "ENTRY_NAME_ERROR",
                        DiagnosticSeverity::Warning,
                        format!("could not read the name of ZIP entry #{index}: {error}"),
                        Some(&parent.sha256),
                        Some(parent_layer_id),
                    );
                    continue;
                }
            };
            let name_check = sanitize_entry_name(&raw_name);
            if !name_check.safe {
                self.note(
                    "PATH_TRAVERSAL_BLOCKED",
                    DiagnosticSeverity::Warning,
                    format!(
                        "unsafe archive entry name {:?}: {}; artifact stored content-addressed",
                        raw_name,
                        name_check.reason.as_deref().unwrap_or("unsafe path")
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
            }
            let declared_size = entry.size();
            let compressed_size = entry.compressed_size();

            // Independent views: our central parser vs the library, and the
            // local header vs the central entry (including ZIP64 extras and
            // the optional data descriptor).
            let central_name_raw = entry.name_raw().to_vec();
            let central_compression = match entry.compression() {
                zip::CompressionMethod::Stored => Some(0),
                zip::CompressionMethod::Deflated => Some(8),
                // Methods not modeled here are not compared; the wire number
                // is a zip-format constant, not a crate API detail.
                _ => None,
            };
            let central_crc32 = entry.crc32();
            let header_start = entry.header_start();
            match structure.entries.get(index) {
                Some(central) => {
                    for issue in compare_with_library_view(
                        central,
                        &central_name_raw,
                        central_compression,
                        central_crc32,
                        compressed_size,
                        declared_size,
                        header_start,
                    ) {
                        self.note(
                            "ZIP_ENTRY_VIEW_MISMATCH",
                            DiagnosticSeverity::Warning,
                            format!(
                                "ZIP entry #{}: field '{}' is '{}' in the independent central parse but '{}' in the library view",
                                index + 1,
                                issue.field,
                                issue.local,
                                issue.central
                            ),
                            Some(&parent.sha256),
                            Some(parent_layer_id),
                        );
                    }
                    match read_local_header(raw_bytes, header_start) {
                        Some(local) => {
                            for issue in validate_entry(raw_bytes, central, &local) {
                                self.note(
                                    "ZIP_LOCAL_HEADER_MISMATCH",
                                    DiagnosticSeverity::Warning,
                                    format!(
                                        "ZIP entry '{}': local header field '{}' is '{}' but the central directory says '{}'",
                                        name_check.sanitized, issue.field, issue.local, issue.central
                                    ),
                                    Some(&parent.sha256),
                                    Some(parent_layer_id),
                                );
                            }
                        }
                        None => self.note(
                            "ZIP_LOCAL_HEADER_UNREADABLE",
                            DiagnosticSeverity::Warning,
                            format!(
                                "ZIP entry '{}': no valid local header at offset {}",
                                name_check.sanitized, header_start
                            ),
                            Some(&parent.sha256),
                            Some(parent_layer_id),
                        ),
                    }
                }
                None if !structure.truncated => self.note(
                    "ZIP_CENTRAL_ENTRY_MISSING",
                    DiagnosticSeverity::Warning,
                    format!(
                        "ZIP entry '{}' is not present in the independent central directory parse",
                        name_check.sanitized
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                ),
                None => {}
            }

            if declared_size > self.limits.max_single_artifact {
                self.note(
                    "LIMIT_ARTIFACT_SIZE",
                    DiagnosticSeverity::Warning,
                    format!(
                        "ZIP entry '{}' declares {declared_size} bytes, over the {} byte artifact limit; skipped",
                        name_check.sanitized, self.limits.max_single_artifact
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
                continue;
            }
            if compressed_size > 0
                && declared_size > compressed_size.saturating_mul(self.limits.max_compression_ratio)
            {
                self.note(
                    "ARCHIVE_BOMB_SUSPECTED",
                    DiagnosticSeverity::Warning,
                    format!(
                        "ZIP entry '{}' declares a {}-to-1 compression ratio (limit {}), skipped",
                        name_check.sanitized,
                        declared_size / compressed_size.max(1),
                        self.limits.max_compression_ratio
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
                continue;
            }

            if !self.memory.can_reserve(declared_size) {
                self.note(
                    "LIMIT_MEMORY_BUDGET",
                    DiagnosticSeverity::Warning,
                    format!(
                        "ZIP entry '{}' needs {declared_size} bytes but only {} of the live memory budget remain; skipped",
                        name_check.sanitized,
                        self.memory.remaining()
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
                continue;
            }
            let read_cap = self.limits.max_single_artifact.min(self.memory.remaining());
            let mut buffer = Vec::with_capacity(declared_size.min(1024 * 1024) as usize);
            let read_result = {
                let mut limited = (&mut entry).take(read_cap + 1);
                limited.read_to_end(&mut buffer)
            };
            if let Err(error) = read_result {
                self.note(
                    "ENTRY_READ_ERROR",
                    DiagnosticSeverity::Warning,
                    format!(
                        "failed to read ZIP entry '{}': {error}",
                        name_check.sanitized
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
                continue;
            }
            drop(entry);
            if buffer.len() as u64 > read_cap {
                let code = if read_cap < self.limits.max_single_artifact {
                    "LIMIT_MEMORY_BUDGET"
                } else {
                    "LIMIT_ARTIFACT_SIZE"
                };
                self.note(
                    code,
                    DiagnosticSeverity::Warning,
                    format!(
                        "ZIP entry '{}' exceeded the {read_cap} byte read cap (memory/artifact limit); skipped",
                        name_check.sanitized
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
                continue;
            }
            if buffer.len() as u64 != declared_size {
                self.note(
                    "ENTRY_SIZE_MISMATCH",
                    DiagnosticSeverity::Warning,
                    format!(
                        "ZIP entry '{}' declared {declared_size} bytes but yielded {}",
                        name_check.sanitized,
                        buffer.len()
                    ),
                    Some(&parent.sha256),
                    Some(parent_layer_id),
                );
            }

            if !self.charge_work(buffer.len() as u64, &parent.sha256, parent_layer_id) {
                break;
            }
            let stored = match self.sink.store(&buffer) {
                Ok(stored) => stored,
                Err(ArtifactStoreError::BudgetExceeded { requested, limit }) => {
                    self.note(
                        "LIMIT_TOTAL_SIZE",
                        DiagnosticSeverity::Warning,
                        format!(
                            "total artifact budget ({limit} bytes) reached while storing {requested} bytes; extraction stopped"
                        ),
                        Some(&parent.sha256),
                        Some(parent_layer_id),
                    );
                    break;
                }
                Err(error) => {
                    self.note(
                        "ARTIFACT_STORE_ERROR",
                        DiagnosticSeverity::Warning,
                        format!(
                            "could not store ZIP entry '{}': {error}",
                            name_check.sanitized
                        ),
                        Some(&parent.sha256),
                        Some(parent_layer_id),
                    );
                    continue;
                }
            };
            self.record_child(
                parent,
                depth,
                parent_layer_id,
                parent_virtual_path,
                ChildSpec {
                    child: &stored,
                    transform,
                    confidence,
                    display_name: name_check.sanitized.clone(),
                    entry_name: Some(name_check.sanitized),
                    source_offset,
                    bytes: &buffer,
                },
            );
            if self.graph.layers.len() as u64 >= self.limits.max_layers_total {
                self.note_layer_limit(&parent.sha256, parent_layer_id);
                break;
            }
        }
    }

    // ---------------------------------------------------------------- TAR ---

    fn expand_tar(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: &str,
    ) {
        let mut archive = tar::Archive::new(Cursor::new(bytes));
        let entries = match archive.entries() {
            Ok(entries) => entries,
            Err(error) => {
                self.note(
                    "PARSE_ERROR",
                    DiagnosticSeverity::Warning,
                    format!("could not open TAR archive: {error}"),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                return;
            }
        };
        self.graph.stats.archives_opened += 1;

        for (entry_index, entry) in entries.enumerate() {
            if entry_index as u64 >= self.limits.max_archive_entries {
                self.note(
                    "LIMIT_ENTRIES",
                    DiagnosticSeverity::Warning,
                    format!(
                        "TAR archive exceeds {} entries; remaining entries were not inspected",
                        self.limits.max_archive_entries
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                break;
            }
            self.graph.stats.entries_seen += 1;
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.note(
                        "ENTRY_ERROR",
                        DiagnosticSeverity::Warning,
                        format!("corrupt TAR entry: {error}"),
                        Some(&artifact.sha256),
                        Some(layer_id),
                    );
                    break;
                }
            };
            let (is_file, declared_size) = {
                let header = entry.header();
                (header.entry_type().is_file(), header.size().unwrap_or(0))
            };
            if !is_file {
                continue;
            }
            let raw_name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let name_check = sanitize_entry_name(&raw_name);
            if !name_check.safe {
                self.note(
                    "PATH_TRAVERSAL_BLOCKED",
                    DiagnosticSeverity::Warning,
                    format!(
                        "unsafe TAR entry name {:?}: {}; artifact stored content-addressed",
                        raw_name,
                        name_check.reason.as_deref().unwrap_or("unsafe path")
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
            }
            if declared_size > self.limits.max_single_artifact {
                self.note(
                    "LIMIT_ARTIFACT_SIZE",
                    DiagnosticSeverity::Warning,
                    format!(
                        "TAR entry '{}' declares {declared_size} bytes, over the {} byte artifact limit; skipped",
                        name_check.sanitized, self.limits.max_single_artifact
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                continue;
            }

            if !self.memory.can_reserve(declared_size) {
                self.note(
                    "LIMIT_MEMORY_BUDGET",
                    DiagnosticSeverity::Warning,
                    format!(
                        "TAR entry '{}' needs {declared_size} bytes but only {} of the live memory budget remain; skipped",
                        name_check.sanitized,
                        self.memory.remaining()
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                continue;
            }
            let read_cap = self.limits.max_single_artifact.min(self.memory.remaining());
            let mut buffer = Vec::with_capacity(declared_size.min(1024 * 1024) as usize);
            let mut limited = entry.take(read_cap + 1);
            if let Err(error) = limited.read_to_end(&mut buffer) {
                self.note(
                    "ENTRY_READ_ERROR",
                    DiagnosticSeverity::Warning,
                    format!(
                        "failed to read TAR entry '{}': {error}",
                        name_check.sanitized
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                continue;
            }
            if buffer.len() as u64 > read_cap {
                let code = if read_cap < self.limits.max_single_artifact {
                    "LIMIT_MEMORY_BUDGET"
                } else {
                    "LIMIT_ARTIFACT_SIZE"
                };
                self.note(
                    code,
                    DiagnosticSeverity::Warning,
                    format!(
                        "TAR entry '{}' exceeded the {read_cap} byte read cap (memory/artifact limit); skipped",
                        name_check.sanitized
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                continue;
            }
            if buffer.len() as u64 != declared_size {
                self.note(
                    "ENTRY_SIZE_MISMATCH",
                    DiagnosticSeverity::Warning,
                    format!(
                        "TAR entry '{}' declared {declared_size} bytes but yielded {}",
                        name_check.sanitized,
                        buffer.len()
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
            }

            if !self.charge_work(buffer.len() as u64, &artifact.sha256, layer_id) {
                break;
            }
            let stored = match self.sink.store(&buffer) {
                Ok(stored) => stored,
                Err(ArtifactStoreError::BudgetExceeded { requested, limit }) => {
                    self.note(
                        "LIMIT_TOTAL_SIZE",
                        DiagnosticSeverity::Warning,
                        format!(
                            "total artifact budget ({limit} bytes) reached while storing {requested} bytes; extraction stopped"
                        ),
                        Some(&artifact.sha256),
                        Some(layer_id),
                    );
                    break;
                }
                Err(error) => {
                    self.note(
                        "ARTIFACT_STORE_ERROR",
                        DiagnosticSeverity::Warning,
                        format!(
                            "could not store TAR entry '{}': {error}",
                            name_check.sanitized
                        ),
                        Some(&artifact.sha256),
                        Some(layer_id),
                    );
                    continue;
                }
            };
            self.record_child(
                artifact,
                depth,
                layer_id,
                virtual_path,
                ChildSpec {
                    child: &stored,
                    transform: TransformKind::TarEntry,
                    confidence: Confidence::Confirmed,
                    display_name: name_check.sanitized.clone(),
                    entry_name: Some(name_check.sanitized),
                    source_offset: None,
                    bytes: &buffer,
                },
            );
            if self.graph.layers.len() as u64 >= self.limits.max_layers_total {
                self.note_layer_limit(&artifact.sha256, layer_id);
                break;
            }
        }
    }

    // --------------------------------------------------------------- GZIP ---

    fn expand_gzip(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: &str,
    ) {
        self.graph.stats.archives_opened += 1;
        let Some(output) = self.inflate_gzip(bytes, &artifact.sha256, layer_id) else {
            return;
        };
        if !self.charge_work(output.len() as u64, &artifact.sha256, layer_id) {
            return;
        }
        let stored = match self.sink.store(&output) {
            Ok(stored) => stored,
            Err(error) => {
                self.note(
                    "ARTIFACT_STORE_ERROR",
                    DiagnosticSeverity::Warning,
                    format!("could not store GZIP payload: {error}"),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                return;
            }
        };
        self.record_child(
            artifact,
            depth,
            layer_id,
            virtual_path,
            ChildSpec {
                child: &stored,
                transform: TransformKind::GzipDecompress,
                confidence: Confidence::Confirmed,
                display_name: "gunzip".into(),
                entry_name: None,
                source_offset: None,
                bytes: &output,
            },
        );
    }

    /// Inflate a GZIP stream with both a size cap and a compression-ratio cap.
    fn inflate_gzip(
        &mut self,
        bytes: &[u8],
        artifact_sha256: &str,
        layer_id: &str,
    ) -> Option<Vec<u8>> {
        let input_len = bytes.len() as u64;
        let size_cap = self.limits.max_single_artifact;
        let ratio_cap = input_len
            .saturating_mul(self.limits.max_compression_ratio)
            .max(1024 * 1024);
        let configured_cap = ratio_cap.min(size_cap);
        let memory_cap = self.memory.remaining();
        if memory_cap == 0 {
            self.note(
                "LIMIT_MEMORY_BUDGET",
                DiagnosticSeverity::Warning,
                "no live memory budget remains for GZIP decompression".into(),
                Some(artifact_sha256),
                Some(layer_id),
            );
            return None;
        }
        let cap = configured_cap.min(memory_cap);
        let decoder = flate2::read::MultiGzDecoder::new(bytes);
        let mut output = Vec::new();
        if let Err(error) = decoder.take(cap + 1).read_to_end(&mut output) {
            self.note(
                "GZIP_READ_ERROR",
                DiagnosticSeverity::Warning,
                format!("failed to decompress GZIP data: {error}"),
                Some(artifact_sha256),
                Some(layer_id),
            );
            return None;
        }
        if output.len() as u64 > cap {
            let code = if memory_cap < configured_cap {
                "LIMIT_MEMORY_BUDGET"
            } else if cap >= size_cap {
                "LIMIT_ARTIFACT_SIZE"
            } else {
                "ARCHIVE_BOMB_SUSPECTED"
            };
            self.note(
                code,
                DiagnosticSeverity::Warning,
                format!(
                    "GZIP output exceeded the {cap} byte safety cap (ratio limit {}, memory remaining {memory_cap}), skipped",
                    self.limits.max_compression_ratio
                ),
                Some(artifact_sha256),
                Some(layer_id),
            );
            return None;
        }
        if output.is_empty() {
            self.note(
                "EMPTY_DECODE",
                DiagnosticSeverity::Info,
                "GZIP payload decompressed to zero bytes".into(),
                Some(artifact_sha256),
                Some(layer_id),
            );
            return None;
        }
        Some(output)
    }

    // ------------------------------------------------------------ DECODERS ---

    fn try_decode_text(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: &str,
    ) {
        self.graph.stats.decodes_attempted += 1;
        let cleaned_len = bytes
            .iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .count() as u64;
        let mut memory_blocked = false;
        let mut candidate = None;
        // Hex needs a cleaned copy plus its half-size decoded output.
        let hex_extra = cleaned_len.saturating_add(cleaned_len / 2);
        if self.memory.can_reserve(hex_extra) {
            candidate = hex_candidate_limited(bytes, self.limits.max_single_artifact);
        } else {
            memory_blocked = true;
        }
        if candidate.is_none() {
            // Base64 needs a cleaned copy plus at most 3/4 decoded output.
            let base64_extra = cleaned_len
                .saturating_add(cleaned_len / 4 * 3)
                .saturating_add(3);
            if self.memory.can_reserve(base64_extra) {
                candidate = base64_candidate_limited(bytes, self.limits.max_single_artifact);
            } else {
                memory_blocked = true;
            }
        }
        let Some(candidate) = candidate else {
            if memory_blocked {
                self.note(
                    "LIMIT_MEMORY_BUDGET",
                    DiagnosticSeverity::Warning,
                    format!(
                        "decoding this payload would exceed the live memory budget ({} bytes remaining); skipped",
                        self.memory.remaining()
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
            }
            return;
        };
        if !self.charge_work(candidate.decoded.len() as u64, &artifact.sha256, layer_id) {
            return;
        }
        if candidate.decoded.len() as u64 > self.limits.max_single_artifact {
            self.note(
                "LIMIT_ARTIFACT_SIZE",
                DiagnosticSeverity::Warning,
                format!(
                    "{} payload decoded to {} bytes, over the {} byte artifact limit; skipped",
                    candidate.encoding.label(),
                    candidate.decoded.len(),
                    self.limits.max_single_artifact
                ),
                Some(&artifact.sha256),
                Some(layer_id),
            );
            return;
        }
        let stored = match self.sink.store(&candidate.decoded) {
            Ok(stored) => stored,
            Err(error) => {
                self.note(
                    "ARTIFACT_STORE_ERROR",
                    DiagnosticSeverity::Warning,
                    format!(
                        "could not store {} payload: {error}",
                        candidate.encoding.label()
                    ),
                    Some(&artifact.sha256),
                    Some(layer_id),
                );
                return;
            }
        };
        let confidence = if crate::embedded::has_known_binary_signature(&candidate.decoded) {
            Confidence::Confirmed
        } else if is_mostly_printable(&candidate.decoded) {
            Confidence::Probable
        } else {
            Confidence::Unverified
        };
        self.graph.stats.decodes_accepted += 1;
        self.record_child(
            artifact,
            depth,
            layer_id,
            virtual_path,
            ChildSpec {
                child: &stored,
                transform: candidate.encoding.transform(),
                confidence,
                display_name: format!("{}-decoded", candidate.encoding.label()),
                entry_name: None,
                source_offset: None,
                bytes: &candidate.decoded,
            },
        );
    }

    // ------------------------------------------------------------- EMBEDDED ---

    fn scan_embedded(
        &mut self,
        artifact: &StoredArtifact,
        bytes: &[u8],
        depth: u32,
        layer_id: &str,
        virtual_path: &str,
    ) {
        if bytes.len() < 4 {
            return;
        }
        let limit = self.limits.max_embedded_candidates as usize;
        let mut candidates = find_embedded(bytes, limit.saturating_add(1));
        if candidates.len() > limit {
            candidates.truncate(limit);
            self.note(
                "LIMIT_EMBEDDED_CANDIDATES",
                DiagnosticSeverity::Warning,
                format!("more than {limit} embedded signature candidates; extras were ignored"),
                Some(&artifact.sha256),
                Some(layer_id),
            );
        }
        let parent_kind = detect(bytes).kind;

        for candidate in candidates {
            self.graph.stats.embedded_candidates += 1;
            let offset = candidate.offset as usize;
            match candidate.kind {
                FileKind::Zip => {
                    let mut handled = false;
                    let slice = &bytes[offset..];
                    if let Ok(archive) = zip::ZipArchive::new(Cursor::new(slice)) {
                        if !archive.is_empty() {
                            if let Ok(stored) = self.sink.store(slice) {
                                self.record_child(
                                    artifact,
                                    depth,
                                    layer_id,
                                    virtual_path,
                                    ChildSpec {
                                        child: &stored,
                                        transform: TransformKind::EmbeddedContainer,
                                        confidence: Confidence::Probable,
                                        display_name: format!("embedded-{offset}.zip"),
                                        entry_name: None,
                                        source_offset: Some(candidate.offset),
                                        bytes: slice,
                                    },
                                );
                                handled = true;
                            }
                        }
                    }
                    if !handled && parent_kind.is_executable() {
                        // Self-extracting archive: the ZIP directory is valid
                        // for the whole executable even though slicing at the
                        // local header is not.
                        if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
                            if !archive.is_empty() {
                                let structure = parse_central_directory(
                                    bytes,
                                    self.limits.max_archive_entries as usize,
                                );
                                self.extract_zip_entries(
                                    &mut archive,
                                    bytes,
                                    &structure,
                                    artifact,
                                    depth,
                                    layer_id,
                                    virtual_path,
                                    TransformKind::EmbeddedContainer,
                                    Confidence::Probable,
                                    Some(candidate.offset),
                                );
                                handled = true;
                            }
                        }
                    }
                    if !handled {
                        self.graph.embedded_signatures.push(EmbeddedSignature {
                            artifact_sha256: artifact.sha256.clone(),
                            layer_id: layer_id.to_string(),
                            source_offset: candidate.offset,
                            kind: FileKind::Zip,
                            signature: candidate.signature.to_string(),
                            description: "ZIP header found but the container could not be parsed"
                                .into(),
                            validated: false,
                        });
                    }
                }
                FileKind::Gzip => {
                    let mut handled = false;
                    if let Some(output) =
                        self.inflate_gzip(&bytes[offset..], &artifact.sha256, layer_id)
                    {
                        if !self.charge_work(output.len() as u64, &artifact.sha256, layer_id) {
                            break;
                        }
                        if let Ok(stored) = self.sink.store(&output) {
                            self.record_child(
                                artifact,
                                depth,
                                layer_id,
                                virtual_path,
                                ChildSpec {
                                    child: &stored,
                                    transform: TransformKind::EmbeddedContainer,
                                    confidence: Confidence::Probable,
                                    display_name: format!("embedded-{offset}.gunzip"),
                                    entry_name: None,
                                    source_offset: Some(candidate.offset),
                                    bytes: &output,
                                },
                            );
                            handled = true;
                        }
                    }
                    if !handled {
                        self.graph.embedded_signatures.push(EmbeddedSignature {
                            artifact_sha256: artifact.sha256.clone(),
                            layer_id: layer_id.to_string(),
                            source_offset: candidate.offset,
                            kind: FileKind::Gzip,
                            signature: candidate.signature.to_string(),
                            description: "GZIP header found but the stream could not be inflated"
                                .into(),
                            validated: false,
                        });
                    }
                }
                kind => {
                    let validated = match kind {
                        FileKind::Pe => is_pe_at(bytes, offset),
                        _ => true,
                    };
                    self.graph.embedded_signatures.push(EmbeddedSignature {
                        artifact_sha256: artifact.sha256.clone(),
                        layer_id: layer_id.to_string(),
                        source_offset: candidate.offset,
                        kind,
                        signature: candidate.signature.to_string(),
                        description: format!(
                            "{} signature at offset {} (not extracted)",
                            candidate.signature, candidate.offset
                        ),
                        validated,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_safe() {
        let check = sanitize_entry_name("docs/readme.txt");
        assert!(check.safe);
        assert_eq!(check.sanitized, "docs/readme.txt");
        assert!(check.reason.is_none());
    }

    #[test]
    fn traversal_is_flagged_and_stripped() {
        let check = sanitize_entry_name("../../etc/passwd");
        assert!(!check.safe);
        assert_eq!(check.sanitized, "etc/passwd");
        assert!(check.reason.unwrap().contains("parent-directory"));
    }

    #[test]
    fn windows_traversal_is_flagged() {
        let check = sanitize_entry_name("..\\..\\Windows\\System32\\evil.dll");
        assert!(!check.safe);
        assert_eq!(check.sanitized, "Windows/System32/evil.dll");
    }

    #[test]
    fn absolute_and_drive_paths_are_flagged() {
        assert!(!sanitize_entry_name("/etc/shadow").safe);
        assert!(!sanitize_entry_name("C:\\Windows\\evil.exe").safe);
        assert!(!sanitize_entry_name("\\\\server\\share\\file").safe);
    }

    #[test]
    fn reserved_names_and_control_bytes_are_flagged() {
        assert!(!sanitize_entry_name("CON.txt").safe);
        assert!(!sanitize_entry_name("dir/NUL").safe);
        assert!(!sanitize_entry_name("bad\u{0}name").safe);
        assert!(!sanitize_entry_name("bad\nname").safe);
    }

    #[test]
    fn alternate_data_streams_and_bidi_overrides_are_flagged() {
        let ads = sanitize_entry_name("file.txt:secret");
        assert!(!ads.safe);
        assert!(ads.reason.unwrap().contains("colon"));

        let bidi = sanitize_entry_name("invoice\u{202E}fdp.exe");
        assert!(!bidi.safe);
        assert!(bidi.reason.unwrap().contains("bidirectional"));
        assert!(!bidi.sanitized.contains('\u{202E}'));

        let reserved = sanitize_entry_name("CON .txt");
        assert!(!reserved.safe);
    }

    #[test]
    fn empty_name_is_flagged() {
        let check = sanitize_entry_name("");
        assert!(!check.safe);
        assert_eq!(check.sanitized, "unnamed-entry");
    }

    #[test]
    fn long_names_are_truncated() {
        let raw = "a/".repeat(400) + "file.txt";
        let check = sanitize_entry_name(&raw);
        assert!(check.safe);
        assert!(check.sanitized.chars().count() <= 256);
    }
}
