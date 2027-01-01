//! `layertrace similarity` subcommands: fingerprint, compare, corpus, report.
//!
//! The commands only read untrusted files as data. They never execute input,
//! never write to source files, never open a network connection and never
//! spawn a child process for sample inspection.

use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use layertrace_investigation_graph::GraphLimits;
use layertrace_similarity::{
    CorpusSearchOptions, CorpusSearchResult, PairwiseComparison, ResultDocument, SearchMode,
    SimilarityLimits, SnapshotOptions, availability_signature, build_comparison_graph,
    build_corpus_graph, build_result_graph, compare_files, fingerprint_file, format_score,
    parse_result_document, search_corpus_page, to_json_pretty, validate_fingerprint,
};

use crate::{CliError, EXIT_OK, EXIT_PARTIAL_RESULT};

/// Common bounded-limit overrides shared by similarity commands.
#[derive(Debug, Clone, Default, Args)]
pub struct LimitArgs {
    /// Maximum single-file size (e.g. 64MiB).
    #[arg(long, value_name = "BYTES", value_parser = crate::size::parse_size)]
    max_file_size: Option<u64>,

    /// Maximum cumulative bytes read by a corpus operation.
    #[arg(long, value_name = "BYTES", value_parser = crate::size::parse_size)]
    max_total_bytes: Option<u64>,

    /// Maximum section bytes streamed and content-defined chunked per file.
    #[arg(long, value_name = "BYTES", value_parser = crate::size::parse_size)]
    max_content_bytes: Option<u64>,

    /// Maximum retained content chunk fingerprints per file.
    #[arg(long, value_name = "N")]
    max_content_chunks: Option<usize>,

    /// Maximum shared/different features listed per list.
    #[arg(long, value_name = "N")]
    max_explanation_features: Option<usize>,

    /// Maximum corpus files indexed.
    #[arg(long, value_name = "N")]
    max_files: Option<usize>,

    /// Maximum candidate pairs evaluated by corpus search.
    #[arg(long, value_name = "N")]
    max_candidate_pairs: Option<usize>,

    /// Corpus wall-clock deadline in milliseconds.
    #[arg(long, value_name = "MS")]
    timeout_ms: Option<u64>,
}

impl LimitArgs {
    fn prepare(&self) -> SimilarityLimits {
        let mut limits = SimilarityLimits::default();
        if let Some(value) = self.max_file_size {
            limits.max_file_size = value;
        }
        if let Some(value) = self.max_total_bytes {
            limits.max_total_bytes = value;
        }
        if let Some(value) = self.max_content_bytes {
            limits.max_content_bytes_per_file = value;
        }
        if let Some(value) = self.max_content_chunks {
            limits.max_content_chunks = value;
        }
        if let Some(value) = self.max_explanation_features {
            limits.max_explanation_features = value;
        }
        if let Some(value) = self.max_files {
            limits.max_files = value;
        }
        if let Some(value) = self.max_candidate_pairs {
            limits.max_candidate_pairs = value;
        }
        if let Some(value) = self.timeout_ms {
            limits.timeout_ms = value;
        }
        limits.sanitized()
    }
}

/// Subcommands of `layertrace similarity`.
#[derive(Debug, Subcommand)]
pub enum SimilarityAction {
    /// Extract an exact-identity and structural fingerprint for one file.
    Fingerprint {
        /// File to fingerprint (read-only; never executed).
        file: PathBuf,

        /// Print the full JSON fingerprint.
        #[arg(long)]
        json: bool,

        /// Write output to this file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,

        #[command(flatten)]
        limits: LimitArgs,
    },

    /// Compare two files and explain structural similarity and exact identity.
    Compare {
        /// First file to compare (read-only; never executed).
        file_a: PathBuf,

        /// Second file to compare (read-only; never executed).
        file_b: PathBuf,

        /// Print the full JSON comparison result.
        #[arg(long)]
        json: bool,

        /// Write comparison result output to this file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,

        /// Write the deterministic Evidence Graph document to this file.
        #[arg(long, value_name = "FILE")]
        graph_out: Option<PathBuf>,

        #[command(flatten)]
        limits: LimitArgs,
    },

    /// Index a directory and rank candidate similar binaries.
    Corpus {
        /// Directory containing candidate files (read-only; never modified).
        directory: PathBuf,

        /// Print the full JSON corpus result.
        #[arg(long)]
        json: bool,

        /// Write corpus result output to this file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,

        /// Write the deterministic Evidence Graph document to this file.
        #[arg(long, value_name = "FILE")]
        graph_out: Option<PathBuf>,

        /// Minimum comparable structural score (0.0 to 1.0); this only filters
        /// the ranked list and never changes candidate membership or ordering.
        #[arg(long, default_value_t = 0.5, value_parser = parse_unit_score)]
        min_score: f64,

        /// Candidate mode: complete (exhaustive all same-format pairs, reference),
        /// indexed (heuristic approximate candidate-filter v4; may skip similar
        /// pairs, not an exhaustive guarantee), or bounded (indexed + graceful
        /// partial pages with cursor continuation).
        #[arg(long, default_value = "indexed", value_parser = parse_search_mode)]
        mode: SearchMode,

        /// Opaque continuation cursor returned by a previous page.
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,

        /// Maximum ranked matches reported per page (clamped to hard ceiling).
        #[arg(long, value_name = "N")]
        limit: Option<usize>,

        /// Enable an integrity-verified reusable snapshot/cache in this
        /// directory (must not be a symlink or inside the corpus root).
        #[arg(long, value_name = "DIR")]
        snapshot_dir: Option<PathBuf>,

        /// Maximum snapshot/cache age in milliseconds (default 24h; hard cap 30d).
        #[arg(long, value_name = "MS", requires = "snapshot_dir")]
        snapshot_max_age_ms: Option<u64>,

        /// Maximum snapshot/cache file size in bytes (default 128MiB; hard cap 256MiB).
        #[arg(long, value_name = "BYTES", value_parser = crate::size::parse_size, requires = "snapshot_dir")]
        snapshot_max_bytes: Option<u64>,

        /// Explicitly rebuild and atomically replace a validated stale snapshot.
        /// Corrupt or incompatible snapshots are still rejected and never overwritten.
        #[arg(long, requires = "snapshot_dir")]
        snapshot_refresh: bool,

        /// Accounted per-operation memory budget in bytes (default 512MiB;
        /// explicit values are bounded by the 2GiB hard envelope). Exceeding the
        /// budget fails explicitly with MEMORY_BUDGET_EXCEEDED.
        #[arg(long, value_name = "BYTES", value_parser = crate::size::parse_size)]
        memory_budget: Option<u64>,

        #[command(flatten)]
        limits: LimitArgs,
    },

    /// Render a saved comparison or corpus result as a human-readable report.
    Report {
        /// Saved JSON result produced by `similarity compare` or `corpus`.
        result: PathBuf,

        /// Print the validated result as normalized pretty JSON.
        #[arg(long)]
        json: bool,

        /// Write the deterministic Evidence Graph document to this file.
        #[arg(long, value_name = "FILE")]
        graph_out: Option<PathBuf>,
    },
}

fn parse_unit_score(text: &str) -> Result<f64, String> {
    let value: f64 = text
        .trim()
        .parse()
        .map_err(|_| format!("'{text}' is not a number"))?;
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err("score must be a finite number between 0.0 and 1.0".to_string());
    }
    Ok(value)
}

fn parse_search_mode(text: &str) -> Result<SearchMode, String> {
    SearchMode::parse(text)
        .ok_or_else(|| "mode must be one of: complete, indexed, bounded".to_string())
}

fn canonical_for_write(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_canonical = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    match path.file_name() {
        Some(name) => parent_canonical.join(name),
        None => path.to_path_buf(),
    }
}

fn ensure_output_path(
    out: &Path,
    inputs: &[&Path],
    reject_inside_directory: Option<&Path>,
) -> Result<(), CliError> {
    let out_canonical = canonical_for_write(out);
    for input in inputs {
        if let Ok(input_canonical) = fs::canonicalize(input) {
            if input_canonical == out_canonical {
                return Err(CliError::OutputOverwritesInput(out.to_path_buf()));
            }
        }
    }
    if let Some(directory) = reject_inside_directory {
        if let Ok(directory_canonical) = fs::canonicalize(directory) {
            if out_canonical.starts_with(&directory_canonical) {
                return Err(CliError::OutputOverwritesInput(out.to_path_buf()));
            }
        }
    }
    Ok(())
}

fn write_output(
    out: &Path,
    text: &str,
    inputs: &[&Path],
    reject_inside_directory: Option<&Path>,
) -> Result<(), CliError> {
    ensure_output_path(out, inputs, reject_inside_directory)?;
    fs::write(out, text.as_bytes())?;
    Ok(())
}

/// Run one similarity subcommand.
pub fn run(action: SimilarityAction) -> Result<u8, CliError> {
    match action {
        SimilarityAction::Fingerprint {
            file,
            json,
            out,
            limits,
        } => {
            let limits = limits.prepare();
            let fingerprint = fingerprint_file(&file, &limits)?;
            validate_fingerprint(&fingerprint)?;
            let text = if json {
                to_json_pretty(&fingerprint)?
            } else {
                render_fingerprint_human(&fingerprint)
            };
            match out {
                Some(path) => {
                    write_output(&path, &text, &[&file], None)?;
                    println!("fingerprint written to {}", path.display());
                }
                None => println!("{text}"),
            }
            Ok(EXIT_OK)
        }

        SimilarityAction::Compare {
            file_a,
            file_b,
            json,
            out,
            graph_out,
            limits,
        } => {
            let limits = limits.prepare();
            let comparison = compare_files(&file_a, &file_b, &limits)?;
            let text = if json {
                to_json_pretty(&comparison)?
            } else {
                render_comparison_human(&comparison)
            };
            match &out {
                Some(path) => {
                    write_output(path, &text, &[&file_a, &file_b], None)?;
                    println!("comparison written to {}", path.display());
                }
                None => println!("{text}"),
            }
            if let Some(graph_path) = graph_out {
                let graph = build_comparison_graph(&comparison, &GraphLimits::default())?;
                let graph_text = layertrace_investigation_graph::to_json_pretty(&graph)?;
                write_output(&graph_path, &graph_text, &[&file_a, &file_b], None)?;
                eprintln!("similarity graph written to {}", graph_path.display());
            }
            Ok(EXIT_OK)
        }

        SimilarityAction::Corpus {
            directory,
            json,
            out,
            graph_out,
            min_score,
            mode,
            cursor,
            limit,
            snapshot_dir,
            snapshot_max_age_ms,
            snapshot_max_bytes,
            snapshot_refresh,
            memory_budget,
            limits,
        } => {
            let limits = limits.prepare();
            let snapshot = snapshot_dir.map(|directory| {
                let mut snapshot = SnapshotOptions::new(directory);
                if let Some(max_age_ms) = snapshot_max_age_ms {
                    snapshot.max_age_ms = max_age_ms;
                }
                if let Some(max_bytes) = snapshot_max_bytes {
                    snapshot.max_bytes = max_bytes;
                }
                snapshot.refresh = snapshot_refresh;
                snapshot
            });
            let options = CorpusSearchOptions::new(mode, min_score, limit)
                .with_cursor(cursor)
                .with_snapshot(snapshot)
                .with_memory_budget(memory_budget);
            let result = search_corpus_page(&directory, &limits, &options)?;
            let partial = result
                .search
                .as_ref()
                .is_some_and(|search| !search.complete_search);
            if let Some(graph_path) = graph_out {
                let graph = build_corpus_graph(&result, &GraphLimits::default())?;
                let graph_text = layertrace_investigation_graph::to_json_pretty(&graph)?;
                write_output(&graph_path, &graph_text, &[&directory], Some(&directory))?;
                eprintln!("similarity graph written to {}", graph_path.display());
            }
            let text = if json {
                to_json_pretty(&result)?
            } else {
                render_corpus_human(&result)
            };
            match &out {
                Some(path) => {
                    write_output(path, &text, &[&directory], Some(&directory))?;
                    println!("corpus result written to {}", path.display());
                }
                None => println!("{text}"),
            }
            if partial {
                if let Some(search) = &result.search {
                    eprintln!(
                        "note: partial search ({}): unexamined_pairs={} continuation={} action={}",
                        search.search_truncation_reasons.join("+"),
                        search.pairs_unexamined,
                        search.continuation_available,
                        search.continuation_action
                    );
                    if let Some(token) = &search.pagination.next_cursor {
                        eprintln!("next_cursor: {token}");
                    }
                }
                Ok(EXIT_PARTIAL_RESULT)
            } else {
                Ok(EXIT_OK)
            }
        }

        SimilarityAction::Report {
            result,
            json,
            graph_out,
        } => {
            let bytes = layertrace_similarity::read_bounded_bytes(&result, 64 * 1024 * 1024)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                CliError::Similarity(layertrace_similarity::SimilarityError::InvalidResult(
                    "result file is not valid UTF-8".to_string(),
                ))
            })?;
            let document = parse_result_document(text)?;
            if let Some(graph_path) = graph_out {
                let graph = build_result_graph(&document, &GraphLimits::default())?;
                let graph_text = layertrace_investigation_graph::to_json_pretty(&graph)?;
                write_output(&graph_path, &graph_text, &[&result], None)?;
                eprintln!("similarity graph written to {}", graph_path.display());
            }
            if json {
                let normalized = match &document {
                    ResultDocument::Comparison(comparison) => to_json_pretty(comparison)?,
                    ResultDocument::Corpus(corpus) => to_json_pretty(corpus)?,
                };
                println!("{normalized}");
            } else {
                match &document {
                    ResultDocument::Comparison(comparison) => {
                        println!("{}", render_comparison_human(comparison));
                    }
                    ResultDocument::Corpus(corpus) => {
                        println!("{}", render_corpus_human(corpus));
                    }
                }
            }
            let partial = matches!(
                &document,
                ResultDocument::Corpus(corpus)
                    if corpus.search.as_ref().is_some_and(|search| !search.complete_search)
            );
            Ok(if partial {
                EXIT_PARTIAL_RESULT
            } else {
                EXIT_OK
            })
        }
    }
}

fn render_fingerprint_human(fingerprint: &layertrace_similarity::Fingerprint) -> String {
    let mut out = String::new();
    out.push_str(&format!("file: {}\n", fingerprint.input.path));
    out.push_str(&format!(
        "exact identity: sha256={} size={} bytes\n",
        fingerprint.exact_identity.sha256, fingerprint.exact_identity.size_bytes
    ));
    out.push_str(&format!(
        "format: {} architecture={} machine={} bits={} endian={}\n",
        fingerprint.parser.format,
        fingerprint.normalized.metadata.architecture,
        fingerprint.normalized.metadata.machine_type,
        fingerprint.normalized.metadata.bits,
        fingerprint.normalized.metadata.endianness
    ));
    out.push_str(&format!(
        "entry point: present={} section={} (raw value={:?}, kind={})\n",
        fingerprint.normalized.metadata.entry_point_present,
        fingerprint
            .normalized
            .metadata
            .entry_point_section
            .as_deref()
            .unwrap_or("none"),
        fingerprint.raw.file_metadata.entry_point,
        fingerprint.raw.file_metadata.entry_point_kind
    ));
    out.push_str(&format!(
        "fingerprint version: {} (schema {})\n",
        fingerprint.fingerprint_version, fingerprint.schema_version
    ));
    out.push_str(&format!(
        "raw fingerprint sha256: {}\nnormalized fingerprint sha256: {}\n",
        fingerprint.raw_fingerprint_sha256, fingerprint.normalized_fingerprint_sha256
    ));
    out.push_str(&format!(
        "sections: {} (shown up to 16)\n",
        fingerprint.raw.sections.len()
    ));
    for (index, section) in fingerprint.raw.sections.iter().take(16).enumerate() {
        let permissions = format!(
            "{}{}{}",
            if section.readable { 'r' } else { '-' },
            if section.writable { 'w' } else { '-' },
            if section.executable { 'x' } else { '-' }
        );
        out.push_str(&format!(
            "  [{index}] {} raw_size={} raw_vaddr=0x{:x} raw_offset=0x{:x} entropy={:.4} perms={}\n",
            section.name,
            section.file_size,
            section.virtual_address,
            section.file_offset,
            section.entropy_scaled as f64 / 10_000.0,
            permissions
        ));
    }
    if fingerprint.raw.sections.len() > 16 {
        out.push_str(&format!(
            "  ... {} more section(s)\n",
            fingerprint.raw.sections.len() - 16
        ));
    }
    out.push_str(&format!(
        "imports: {} libraries, {} function(s); exports: {}\n",
        fingerprint.raw.import_libraries.len(),
        fingerprint.raw.imported_functions.len(),
        fingerprint.raw.exports.len()
    ));
    out.push_str(&format!(
        "content chunks: retained={} total={} examined_bytes={} truncated={}\n",
        fingerprint.normalized.content_chunks.len(),
        fingerprint.normalized.content_chunks_total,
        fingerprint.normalized.content_bytes_sampled,
        fingerprint.normalized.content_truncated
    ));
    if let Some(coverage) = &fingerprint.normalized.content_coverage {
        out.push_str(&format!(
            "content coverage: status={} fully_examined={} bytes_examined={}/{} unexamined={} byte_fraction_micros={} chunk_retention={} policy={} unexamined_ranges={} ranges_truncated={}\n",
            coverage.status,
            coverage.fully_examined(),
            coverage.bytes_examined,
            coverage.bytes_available,
            coverage.bytes_unexamined,
            coverage.byte_coverage_micros,
            coverage.chunk_retention_status,
            coverage.chunk_sampling_policy,
            coverage.unexamined_ranges_count,
            coverage.unexamined_ranges_truncated
        ));
        for range in coverage.unexamined_ranges.iter().take(4) {
            out.push_str(&format!(
                "  unexamined range: file_offset={} length={}\n",
                range.file_offset, range.length
            ));
        }
        if !coverage.fully_examined() {
            out.push_str(
                "note: content coverage is not FULL; content chunk similarity alone is not a full-file identity claim\n",
            );
        }
    } else {
        out.push_str("content coverage: absent (legacy fingerprint v1; coverage unspecified)\n");
    }
    if !fingerprint.parser.diagnostic_codes.is_empty() {
        out.push_str(&format!(
            "parser diagnostics: count={} codes={}\n",
            fingerprint.parser.diagnostics_count,
            fingerprint.parser.diagnostic_codes.join(",")
        ));
    }
    if !fingerprint.parser.notes.is_empty() {
        out.push_str(&format!(
            "feature availability notes: {}\n",
            fingerprint.parser.notes.join(", ")
        ));
    }
    out.push_str(&format!(
        "normalizations documented: {} (use --json for full raw and normalized forms)\n",
        fingerprint.normalizations.len()
    ));
    out
}

fn render_comparison_human(comparison: &PairwiseComparison) -> String {
    let mut out = String::new();
    out.push_str("LayerTrace structural similarity comparison\n");
    out.push_str(&format!("comparison id: {}\n", comparison.comparison_id));
    out.push_str(&format!(
        "algorithm: {} (fingerprint {})\n",
        comparison.algorithm_version, comparison.fingerprint_version
    ));
    out.push_str(&format!(
        "artifact A: {} sha256={} size={} format={}\n",
        comparison.artifact_a.path,
        comparison.artifact_a.sha256,
        comparison.artifact_a.size_bytes,
        comparison.artifact_a.format
    ));
    out.push_str(&format!(
        "artifact B: {} sha256={} size={} format={}\n",
        comparison.artifact_b.path,
        comparison.artifact_b.sha256,
        comparison.artifact_b.size_bytes,
        comparison.artifact_b.format
    ));
    out.push_str(&format!(
        "status: {} (comparable={})\n",
        comparison.status.as_str(),
        comparison.comparable
    ));
    out.push_str(&format!(
        "exact identity: {} ({})\n",
        comparison.exact_identity.identical, comparison.exact_identity.explanation
    ));
    out.push_str(&format!(
        "overall structural similarity: {}\n",
        match comparison.overall_score {
            Some(score) => format!("{:.6}", score),
            None => "not produced (not comparable)".to_string(),
        }
    ));
    out.push_str(&format!(
        "availability signature: {}\n",
        availability_signature(comparison)
    ));
    out.push_str("components:\n");
    for component in &comparison.components {
        out.push_str(&format!(
            "  - {}: {} available={} weight={:.2} effective_weight={:.2} shared={} different={}{}\n",
            component.name,
            format_score(component.score),
            component.available,
            component.weight,
            component.effective_weight,
            component.shared_count,
            component.different_count,
            component
                .unavailable_reason
                .as_deref()
                .map(|reason| format!(" unavailable=({reason})"))
                .unwrap_or_default()
        ));
        if !component.shared_features.is_empty() {
            out.push_str(&format!(
                "      shared: {}\n",
                component.shared_features.join(", ")
            ));
        }
        if !component.different_features.is_empty() {
            out.push_str(&format!(
                "      different: {}\n",
                component.different_features.join(", ")
            ));
        }
    }
    if !comparison.unavailable_features.is_empty() {
        out.push_str("unavailable features:\n");
        for item in &comparison.unavailable_features {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    if !comparison.shared_features.is_empty() {
        out.push_str(&format!(
            "shared features (top {}): {}\n",
            comparison.shared_features.len(),
            comparison.shared_features.join(", ")
        ));
    }
    if !comparison.different_features.is_empty() {
        out.push_str(&format!(
            "different features (top {}): {}\n",
            comparison.different_features.len(),
            comparison.different_features.join(", ")
        ));
    }
    if comparison.feature_lists_truncated {
        out.push_str("note: feature lists were truncated to the configured bound\n");
    }
    if let Some(coverage) = &comparison.content_coverage {
        out.push_str(&format!(
            "content coverage: status={} fully_examined_content={} byte_coverage_complete={} chunk_set_complete={} scope={} hides_byte_difference={}\n",
            coverage.status,
            coverage.fully_examined_content,
            coverage.byte_coverage_complete,
            coverage.chunk_set_complete,
            coverage.content_similarity_scope,
            coverage.sampled_score_hides_byte_difference
        ));
        out.push_str(&format!(
            "content coverage disclosure: {}\n",
            coverage.disclosure
        ));
        for (label, side) in [("A", &coverage.a), ("B", &coverage.b)] {
            if let Some(side) = side {
                out.push_str(&format!(
                    "  coverage {label}: status={} bytes_examined={}/{} unexamined={} unexamined_ranges={} chunk_retention={} chunks_retained={} policy={}\n",
                    side.status,
                    side.bytes_examined,
                    side.bytes_available,
                    side.bytes_unexamined,
                    side.unexamined_ranges_count,
                    side.chunk_retention_status,
                    side.chunk_hashes_retained,
                    side.chunk_sampling_policy
                ));
            } else {
                out.push_str(&format!("  coverage {label}: absent (legacy v1)\n"));
            }
        }
    } else {
        out.push_str(
            "content coverage: absent (legacy comparison document; coverage unspecified)\n",
        );
    }
    if !comparison.raw_field_differences.is_empty() {
        out.push_str(&format!(
            "raw field differences ({} shown; truncated={}): {}\n",
            comparison.raw_field_differences.len(),
            comparison.raw_differences_truncated,
            comparison.raw_field_differences.join(", ")
        ));
    }
    out.push_str(&format!("summary: {}\n", comparison.summary));
    out.push_str("limitations:\n");
    for limitation in &comparison.limitations {
        out.push_str(&format!("  - {limitation}\n"));
    }
    out
}

fn render_corpus_human(result: &CorpusSearchResult) -> String {
    let mut out = String::new();
    out.push_str("LayerTrace corpus similarity search\n");
    out.push_str(&format!("root: {}\n", result.root));
    out.push_str(&format!(
        "algorithm: {} (fingerprint {})\n",
        result.algorithm_version, result.fingerprint_version
    ));
    out.push_str(&format!(
        "indexed={} skipped={} candidates={} evaluated={} pairs_truncated={} min_score={:.6} total_matches={} shown={} matches_truncated={}\n",
        result.entries.len(),
        result.skipped_count,
        result.candidate_pairs,
        result.pairs_evaluated,
        result.pairs_truncated,
        result.min_score,
        result.total_matches,
        result.matches.len(),
        result.matches_truncated
    ));
    if let Some(search) = &result.search {
        out.push_str(&format!(
            "search: mode={} candidate_basis={} candidate_filter_version={} search_status={} complete_search={} exhaustive_search={} candidate_work_budget_exhausted={} candidate_work_units={} candidate_work_budget={}\n",
            search.mode.as_str(),
            search.candidate_basis,
            search.candidate_filter_version,
            search.search_status,
            search.complete_search,
            search.exhaustive_search.map(|value| value.to_string()).unwrap_or_else(|| "legacy-unspecified".to_string()),
            search.candidate_work_budget_exhausted,
            search.candidate_work_units,
            search.candidate_work_budget
        ));
        out.push_str(&format!(
            "identity: snapshot_id={} query_id={} accounting_version={} cursor_version={}\n",
            search.snapshot_id, search.query_id, search.accounting_version, search.cursor_version
        ));
        out.push_str(&format!(
            "file_accounting: input_files={} indexed_files={} excluded_files={}\n",
            search.input_files, search.indexed_files, search.excluded_files
        ));
        out.push_str(&format!(
            "pair_accounting: total_pairs_all_input_files={} indexed_unordered_pairs={} possible_comparable_pairs={} candidate_pairs_available={} candidate_enumeration_truncated={} skipped_by_candidate_filter={:?} candidate_filter_reduction={:?}\n",
            search.total_pairs_all_input_files,
            search.indexed_unordered_pairs,
            search.possible_comparable_pairs,
            search.candidate_pairs_available,
            search.candidate_enumeration_truncated,
            search.pairs_skipped_by_candidate_filter,
            search.candidate_filter_reduction
        ));
        out.push_str(&format!(
            "evaluation_accounting: batch_start={} batch_planned_end={} batch_evaluated_end={} pairs_evaluated_in_batch={} pairs_unexamined_in_batch={} pairs_evaluated_in_session={} pairs_unexamined={} unexamined_reason={:?} search_truncation_reasons={:?}\n",
            search.batch_start_candidate,
            search.batch_planned_end_candidate,
            search.batch_end_candidate_exclusive,
            search.pairs_evaluated_in_batch,
            search.pairs_unexamined_in_batch,
            search.pairs_evaluated_in_session,
            search.pairs_unexamined,
            search.pairs_unexamined_reason,
            search.search_truncation_reasons
        ));
        out.push_str(&format!(
            "match_accounting: matching_pairs_in_evaluated_batch={} displayed_pairs={} remaining_matching_pairs_in_batch={} display_truncated={} display_truncation_reason={:?}\n",
            search.matching_pairs_in_evaluated_batch,
            search.displayed_pairs,
            search.remaining_matching_pairs_in_batch,
            search.display_truncated,
            search.display_truncation_reason
        ));
        out.push_str(&format!(
            "pagination: page_number={} page_size={} matches_emitted_before_page={} match_offset_in_batch={} batch_rank_start={} rank_scope={} continuation_available={} continuation_action={}\n",
            search.pagination.page_number,
            search.pagination.page_size,
            search.pagination.matches_emitted_before_page,
            search.pagination.match_offset_in_batch,
            search.pagination.batch_rank_start,
            search.pagination.rank_scope,
            search.continuation_available,
            search.continuation_action
        ));
        if let Some(cursor) = &search.pagination.next_cursor {
            out.push_str(&format!("next_cursor: {cursor}\n"));
        } else {
            out.push_str("next_cursor: none\n");
        }
        if let Some(pair) = &search.first_unexamined_pair {
            out.push_str(&format!(
                "first_unexamined_pair: ordinal={} format={} A={} ({}) B={} ({})\n",
                pair.candidate_ordinal,
                pair.format,
                pair.path_a,
                pair.sha256_a,
                pair.path_b,
                pair.sha256_b
            ));
        } else {
            out.push_str("first_unexamined_pair: none\n");
        }
        if let Some(pair) = &search.last_evaluated_pair {
            out.push_str(&format!(
                "last_evaluated_pair: ordinal={} format={} A={} B={}\n",
                pair.candidate_ordinal, pair.format, pair.path_a, pair.path_b
            ));
        }
        if !search.unexamined_pair_sample.is_empty() {
            out.push_str(&format!(
                "unexamined_pair_sample: showing={} truncated={} (deterministic continuation enumeration)\n",
                search.unexamined_pair_sample.len(),
                search.unexamined_pair_sample_truncated
            ));
            for pair in &search.unexamined_pair_sample {
                out.push_str(&format!(
                    "  - ordinal={} {} A={} B={}\n",
                    pair.candidate_ordinal, pair.format, pair.path_a, pair.path_b
                ));
            }
        }
        out.push_str(&format!(
            "candidate_enumeration_rule: {}\n",
            search.candidate_enumeration_rule
        ));
        if !search.complete_search {
            out.push_str(
                "search status: PARTIAL — not all candidate pairs were examined; this page is not an exhaustive search result. Use next_cursor to continue when continuation is available.\n",
            );
        } else {
            out.push_str("search status: COMPLETE for the declared candidate basis\n");
        }
    } else {
        out.push_str(
            "legacy result: no V0.3.2 search accounting envelope; search completeness is NOT asserted and candidate filtering/pagination details are unavailable.\n",
        );
    }
    if let Some(execution) = &result.execution {
        out.push_str(&format!(
            "execution: accounting_model={} snapshot_status={} snapshot_file={} snapshot_file_bytes={}\n",
            execution.accounting_model_version,
            execution.snapshot_status,
            execution.snapshot_file.as_deref().unwrap_or("none"),
            execution.snapshot_file_bytes
        ));
        out.push_str(&format!(
            "execution_verification: verified_files={} verification_sha256_files={} verification_bytes_read={} reused_indexed_files={}\n",
            execution.verified_files,
            execution.verification_sha256_files,
            execution.verification_bytes_read,
            execution.reused_indexed_files
        ));
        out.push_str(&format!(
            "execution_fingerprinting: attempts={} fingerprinted_files={} fingerprint_bytes_read={} candidate_tokens_computed_files={} candidate_filter_rebuilt={}\n",
            execution.fingerprint_attempts,
            execution.fingerprinted_files,
            execution.fingerprint_bytes_read,
            execution.candidate_tokens_computed_files,
            execution.candidate_filter_rebuilt
        ));
        out.push_str(&format!(
            "execution_memory: budget_bytes={} peak_accounted_bytes={}\n",
            execution.memory_budget_bytes, execution.memory_peak_accounted_bytes
        ));
    } else {
        out.push_str(
            "execution: no V0.3.3 snapshot/memory metadata (disabled or legacy document)\n",
        );
    }
    if !result.skipped_sample.is_empty() {
        out.push_str("skipped sample:\n");
        for skipped in &result.skipped_sample {
            out.push_str(&format!("  - {} ({})\n", skipped.path, skipped.reason));
        }
    }
    if result.matches.is_empty() {
        let partial = result
            .search
            .as_ref()
            .is_some_and(|search| !search.complete_search);
        if partial {
            out.push_str(
                "no matching pairs in the evaluated batch; unexamined candidate pairs remain (partial search, not an empty exhaustive result)\n",
            );
        } else {
            out.push_str("no candidate matches above the configured threshold\n");
        }
        return out;
    }
    for matched in &result.matches {
        let comparison = &matched.comparison;
        out.push_str(&format!(
            "#{} score={} exact={} status={} A={} ({}) B={} ({}) id={}\n",
            matched.rank,
            format_score(comparison.overall_score),
            comparison.exact_identity.identical,
            comparison.status.as_str(),
            comparison.artifact_a.path,
            comparison.artifact_a.sha256,
            comparison.artifact_b.path,
            comparison.artifact_b.sha256,
            comparison.comparison_id
        ));
        let components: Vec<String> = comparison
            .components
            .iter()
            .map(|component| {
                format!(
                    "{}={}(available={},eff={:.4})",
                    component.name,
                    format_score(component.score),
                    component.available,
                    component.effective_weight
                )
            })
            .collect();
        out.push_str(&format!("    components: {}\n", components.join(" ")));
        out.push_str(&format!(
            "    availability_signature: {}\n",
            availability_signature(comparison)
        ));
        if let Some(coverage) = &comparison.content_coverage {
            out.push_str(&format!(
                "    content_coverage: status={} fully_examined_content={} scope={} hides_byte_difference={} disclosure={}\n",
                coverage.status,
                coverage.fully_examined_content,
                coverage.content_similarity_scope,
                coverage.sampled_score_hides_byte_difference,
                coverage.disclosure
            ));
        } else {
            out.push_str("    content_coverage: legacy document (unspecified coverage)\n");
        }
        if !comparison.shared_features.is_empty() {
            let top: Vec<&str> = comparison
                .shared_features
                .iter()
                .take(8)
                .map(String::as_str)
                .collect();
            out.push_str(&format!("    shared: {}\n", top.join(", ")));
        }
        if !comparison.different_features.is_empty() {
            let top: Vec<&str> = comparison
                .different_features
                .iter()
                .take(8)
                .map(String::as_str)
                .collect();
            out.push_str(&format!("    different: {}\n", top.join(", ")));
        }
        if !comparison.unavailable_features.is_empty() {
            out.push_str(&format!(
                "    unavailable: {}\n",
                comparison.unavailable_features.join("; ")
            ));
        }
        out.push_str(&format!("    summary: {}\n", comparison.summary));
    }
    if result.matches_truncated || result.pairs_truncated {
        out.push_str(
            "note: this is not the complete match list; see search accounting, display_truncated and continuation fields above\n",
        );
    }
    out
}
