//! LayerTrace command-line interface.

#[cfg(windows)]
mod dpapi;
mod duration;
mod graph_cli;
#[cfg(windows)]
mod job_object;
mod key_storage;
mod render;
mod similarity_cli;
mod size;
mod supervisor;
mod trust_files;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};
use std::time::Duration;

use clap::{Parser, Subcommand};
use layertrace_analyzer::{
    ARTIFACTS_DIR, AnalyzerError, FAILURE_FILE, FailureRecord, PreparedScan, REPORT_FILE,
    ScanOptions, ScanOutcome, TIMEOUT_FILE, TimeoutRecord, existing_case_dir, inspect, load_case,
    prepare_scan, run_prepared_scan, verify_case_with_trust_store, write_failure, write_timeout,
};
use layertrace_core::{
    AnalysisLimits, REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION, UtcTimestamp,
};
use layertrace_reporting::signing::{self, TrustStatus};

use crate::supervisor::{OsResourceSnapshot, SupervisedOutcome, SupervisorLimits, run_supervised};

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
/// A search produced a valid partial/paginated result whose candidate budget
/// or time budget left pairs unexamined (explicitly reported, never silent).
const EXIT_PARTIAL_RESULT: u8 = 2;
const EXIT_CASE_NOT_FOUND: u8 = 3;
const EXIT_VERIFICATION_FAILED: u8 = 4;
const EXIT_TIMEOUT: u8 = 5;
const EXIT_RESOURCE_LIMIT: u8 = 6;
const EXIT_UNSUPPORTED_INPUT: u8 = 7;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Headroom for the worker's code, stacks, allocator and report metadata on
/// top of the in-process payload budget enforced by the layer engine.
const WORKER_MEMORY_OVERHEAD: u64 = 256 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "layertrace",
    version,
    about = "Static digital forensics and layer analysis engine",
    long_about = "LayerTrace analyzes files and directories statically: it identifies content by \
                  signature, hashes artifacts with SHA-256, walks bounded layers (archives, \
                  nested files, Base64/hex) and records every finding as verifiable evidence. \
                  It never executes analyzed content. Parsing runs in a supervised worker \
                  process with a wall-clock deadline."
)]
struct Cli {
    /// Directory where cases are stored.
    #[arg(
        long,
        global = true,
        default_value = "layertrace-cases",
        value_name = "DIR"
    )]
    cases_dir: PathBuf,

    /// Trust store used by `verify` and `trust` (JSON).
    #[arg(
        long,
        global = true,
        default_value = "layertrace-trust.json",
        value_name = "FILE"
    )]
    trust_store: PathBuf,

    #[command(subcommand)]
    command: Command,
}

// Clap derive owns the variant shapes; boxing fields would break the CLI
// surface, and the enum is parsed once per process.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a file or directory and create a verifiable case.
    Scan {
        /// File or directory to analyze.
        path: PathBuf,

        /// Explicit case id (must not already exist).
        #[arg(long, value_name = "ID")]
        case_id: Option<String>,

        /// Print the full JSON report to stdout.
        #[arg(long)]
        json: bool,

        /// Maximum nesting depth (root = 0).
        #[arg(long, value_name = "DEPTH")]
        max_depth: Option<u32>,

        /// Maximum size of a single input file (e.g. 64MiB).
        #[arg(long, value_name = "BYTES", value_parser = size::parse_size)]
        max_file_size: Option<u64>,

        /// Maximum total extracted bytes per case (e.g. 128MiB).
        #[arg(long, value_name = "BYTES", value_parser = size::parse_size)]
        max_total_extracted: Option<u64>,

        /// Live memory budget for the analysis (e.g. 256MiB).
        #[arg(long, value_name = "BYTES", value_parser = size::parse_size)]
        memory_budget: Option<u64>,

        /// Wall-clock deadline for the worker (e.g. 30s, 10m). Default: 15m.
        #[arg(long, value_name = "DURATION", value_parser = duration::parse_duration)]
        timeout: Option<Duration>,

        /// Do not print the human-readable summary.
        #[arg(long)]
        quiet: bool,
    },

    /// Analyze a single file without creating a case.
    Inspect {
        /// File to analyze.
        file: PathBuf,

        /// Print the result as JSON.
        #[arg(long)]
        json: bool,

        /// Maximum nesting depth (root = 0).
        #[arg(long, value_name = "DEPTH")]
        max_depth: Option<u32>,
    },

    /// Print or export a stored case report.
    Report {
        /// Case id.
        case_id: String,

        /// Write the JSON report to this file instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,

        /// Print a short human-readable summary instead of the full JSON.
        #[arg(long)]
        summary: bool,
    },

    /// Verify a case's report seal, artifacts and evidence ledger.
    Verify {
        /// Case id.
        case_id: String,

        /// Extra trusted public key file (hex), merged with the trust store.
        #[arg(long, value_name = "FILE")]
        trusted_key: Option<PathBuf>,

        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Build, validate, show, trace and export investigation graphs.
    Graph {
        #[command(subcommand)]
        action: graph_cli::GraphAction,
    },

    /// Fingerprint binaries, compare pairs, search corpora and render reports.
    Similarity {
        #[command(subcommand)]
        action: similarity_cli::SimilarityAction,
    },

    /// Manage the local trust store.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },

    /// Sign a finalized case report with an Ed25519 private key.
    Sign {
        /// Case id.
        case_id: String,

        /// Private key file (32-byte seed, hex). Never copied into the case.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,

        /// Replace an existing signature.
        #[arg(long)]
        force: bool,
    },

    /// Generate an Ed25519 key pair (hex seed and public key files).
    Keygen {
        /// Output directory (default: current directory).
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
    },

    /// Print version information.
    Version,

    /// Internal: supervised analysis worker.
    #[command(name = "__worker", hide = true)]
    Worker {
        /// Worker job description (JSON).
        #[arg(long)]
        job: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum TrustAction {
    /// Import a public key into the trust store.
    Import {
        /// File containing the public key (hex).
        public_key: PathBuf,

        /// Optional human-readable label.
        #[arg(long)]
        label: Option<String>,
    },

    /// List trusted and revoked keys.
    List,

    /// Revoke a trusted key by id.
    Revoke {
        /// Key id (SHA-256 of the public key, hex).
        key_id: String,
    },
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(transparent)]
    Analyzer(#[from] AnalyzerError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("case '{case_id}' has no artifact with digest {artifact_sha256}")]
    ArtifactNotFound {
        case_id: String,
        artifact_sha256: String,
    },

    #[error("case '{0}' failed report seal verification; refusing to derive a graph from it")]
    ReportSealInvalid(String),

    #[error("case '{0}': embedded graph does not match the graph derived from the report")]
    GraphMismatch(String),

    #[error("graph error: {0}")]
    Graph(#[from] layertrace_investigation_graph::GraphError),

    #[error("similarity error: {0}")]
    Similarity(#[from] layertrace_similarity::SimilarityError),

    #[error("refusing to overwrite a source input or write inside the scanned corpus: {0}")]
    OutputOverwritesInput(PathBuf),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("analysis worker failed (exit code {code:?}) after {elapsed_ms} ms: {stderr}")]
    WorkerFailed {
        code: Option<i32>,
        elapsed_ms: u64,
        stderr: String,
    },

    #[error("signature error: {0}")]
    Signature(#[from] layertrace_reporting::signing::SignatureError),

    #[error("could not obtain randomness for key generation: {0}")]
    Random(String),

    #[error("a signature already exists at {0}; use --force to replace it")]
    SignatureExists(PathBuf),

    #[error("key storage error: {0}")]
    KeyStorage(String),

    #[error("key protection error: {0}")]
    // Constructed only by the Windows DPAPI key-storage path.
    #[cfg_attr(not(windows), allow(dead_code))]
    KeyProtection(String),

    #[error("key file already exists: {0}")]
    KeyExists(PathBuf),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error}");
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            ExitCode::from(exit_code(&error))
        }
    }
}

fn exit_code(error: &CliError) -> u8 {
    match error {
        CliError::Analyzer(AnalyzerError::CaseNotFound(_)) => EXIT_CASE_NOT_FOUND,
        CliError::Analyzer(AnalyzerError::AnalysisTimedOut { .. }) => EXIT_TIMEOUT,
        CliError::Analyzer(AnalyzerError::AnalysisAborted { .. }) => EXIT_RESOURCE_LIMIT,
        CliError::Graph(layertrace_investigation_graph::GraphError::LimitExceeded { .. }) => {
            EXIT_RESOURCE_LIMIT
        }
        CliError::GraphMismatch(_) | CliError::ReportSealInvalid(_) => EXIT_VERIFICATION_FAILED,
        CliError::Similarity(error) => match error {
            layertrace_similarity::SimilarityError::UnsupportedFormat { .. }
            | layertrace_similarity::SimilarityError::MalformedBinary { .. } => {
                EXIT_UNSUPPORTED_INPUT
            }
            layertrace_similarity::SimilarityError::LimitExceeded { .. }
            | layertrace_similarity::SimilarityError::InputTooLarge { .. }
            | layertrace_similarity::SimilarityError::MemoryBudgetExceeded { .. }
            | layertrace_similarity::SimilarityError::Timeout { .. } => EXIT_RESOURCE_LIMIT,
            layertrace_similarity::SimilarityError::InvalidResult(_)
            | layertrace_similarity::SimilarityError::InvalidCursor(_)
            | layertrace_similarity::SimilarityError::StaleCursor(_)
            | layertrace_similarity::SimilarityError::InvalidSnapshot(_)
            | layertrace_similarity::SimilarityError::StaleSnapshot(_)
            | layertrace_similarity::SimilarityError::SnapshotExpired(_) => {
                EXIT_VERIFICATION_FAILED
            }
            _ => EXIT_ERROR,
        },
        CliError::OutputOverwritesInput(_) => EXIT_ERROR,
        _ => EXIT_ERROR,
    }
}

fn run(cli: Cli) -> Result<u8, CliError> {
    let Cli {
        cases_dir,
        trust_store,
        command,
    } = cli;
    match command {
        Command::Scan {
            path,
            case_id,
            json,
            max_depth,
            max_file_size,
            max_total_extracted,
            memory_budget,
            timeout,
            quiet,
        } => {
            let mut limits = AnalysisLimits::default();
            if let Some(depth) = max_depth {
                limits.max_depth = depth;
            }
            if let Some(size) = max_file_size {
                limits.max_input_file_size = size;
            }
            if let Some(size) = max_total_extracted {
                limits.max_total_extracted = size;
            }
            if let Some(budget) = memory_budget {
                limits.memory_budget_bytes = budget;
            }
            run_scan(
                path,
                cases_dir,
                case_id,
                limits,
                timeout.unwrap_or(DEFAULT_TIMEOUT),
                json,
                quiet,
            )
        }

        Command::Graph { action } => graph_cli::run(&cases_dir, action),

        Command::Similarity { action } => similarity_cli::run(action),

        Command::Inspect {
            file,
            json,
            max_depth,
        } => {
            let mut limits = AnalysisLimits::default();
            if let Some(depth) = max_depth {
                limits.max_depth = depth;
            }
            let inspection = inspect(&file, &limits)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&inspection)?);
            } else {
                render::print_inspection(&inspection);
            }
            Ok(EXIT_OK)
        }

        Command::Report {
            case_id,
            out,
            summary,
        } => {
            let report = load_case(&cases_dir, &case_id)?;
            if let Some(out) = out {
                let bytes = serde_json::to_vec_pretty(&report)?;
                fs::write(&out, bytes)?;
                println!("report written to {}", out.display());
            } else if summary {
                render::print_report_summary(&report);
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(EXIT_OK)
        }

        Command::Verify {
            case_id,
            trusted_key,
            json,
        } => {
            let mut trust = trust_files::load(&trust_store)?;
            if let Some(path) = trusted_key {
                let text = fs::read_to_string(&path)?;
                for key in signing::parse_trust_store(&text)? {
                    let id = signing::key_id(&key);
                    if trust.status(&id) == TrustStatus::Unknown {
                        trust.import(
                            key,
                            Some("--trusted-key".into()),
                            &UtcTimestamp::now().rfc3339(),
                        );
                    }
                }
            }
            let verification = verify_case_with_trust_store(&cases_dir, &case_id, &trust)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&verification)?);
            } else {
                render::print_verification(&verification);
            }
            Ok(if verification.valid {
                EXIT_OK
            } else {
                EXIT_VERIFICATION_FAILED
            })
        }

        Command::Trust { action } => match action {
            TrustAction::Import { public_key, label } => {
                let text = fs::read_to_string(&public_key)?;
                let key = signing::parse_verifying_key(&text)?;
                let mut store = trust_files::load(&trust_store)?;
                let status = store.import(key, label, &UtcTimestamp::now().rfc3339());
                trust_files::save(&trust_store, &store)?;
                match status {
                    TrustStatus::Trusted => println!(
                        "trusted key {} in {}",
                        signing::key_id(&key),
                        trust_store.display()
                    ),
                    TrustStatus::Revoked => println!(
                        "key {} is REVOKED; import did not un-revoke it",
                        signing::key_id(&key)
                    ),
                    TrustStatus::Unknown => println!("key {} was not added", signing::key_id(&key)),
                }
                Ok(EXIT_OK)
            }
            TrustAction::List => {
                let store = trust_files::load(&trust_store)?;
                if store.keys.is_empty() {
                    println!("trust store {} is empty", trust_store.display());
                } else {
                    println!("trust store: {}", trust_store.display());
                    for entry in &store.keys {
                        println!(
                            "  {}  {}  label={}  imported={}  revoked={}",
                            entry.key_id,
                            if entry.revoked_at.is_some() {
                                "REVOKED"
                            } else {
                                "trusted"
                            },
                            entry.label.as_deref().unwrap_or("-"),
                            entry.imported_at,
                            entry.revoked_at.as_deref().unwrap_or("-")
                        );
                    }
                }
                Ok(EXIT_OK)
            }
            TrustAction::Revoke { key_id } => {
                let mut store = trust_files::load(&trust_store)?;
                let changed = store.revoke(&key_id, &UtcTimestamp::now().rfc3339())?;
                trust_files::save(&trust_store, &store)?;
                println!(
                    "{} key {key_id}",
                    if changed {
                        "revoked"
                    } else {
                        "already revoked"
                    }
                );
                Ok(EXIT_OK)
            }
        },

        Command::Sign {
            case_id,
            key,
            force,
        } => {
            let directory = existing_case_dir(&cases_dir, &case_id)?;
            let signature_path = directory.join(layertrace_analyzer::SIGNATURE_FILE);
            if signature_path.exists() && !force {
                return Err(CliError::SignatureExists(signature_path));
            }
            let report = load_case(&cases_dir, &case_id)?;
            let signing_key = key_storage::load_signing_key(&key)?;
            let record = signing::sign_report(
                &report,
                &signing_key,
                &UtcTimestamp::now().rfc3339(),
                TOOL_VERSION,
            )?;
            fs::write(&signature_path, serde_json::to_vec_pretty(&record)?)?;
            println!(
                "signature written: {} (key id {})",
                signature_path.display(),
                record.key_id
            );
            Ok(EXIT_OK)
        }

        Command::Keygen { out } => {
            let directory = out.unwrap_or_else(|| PathBuf::from("."));
            let outcome = key_storage::generate_keypair(&directory)?;
            println!("key pair generated:");
            println!(
                "  private key (PROTECT THIS): {}",
                outcome.private_key_path.display()
            );
            println!(
                "  public key:                {}",
                outcome.public_key_path.display()
            );
            println!("  key id:                    {}", outcome.key_id);
            println!("  protection:                {}", outcome.protection);
            if outcome.protection == "none" {
                println!(
                    "  warning: DPAPI is only available on Windows; the key is stored as plaintext hex"
                );
            }
            Ok(EXIT_OK)
        }

        Command::Version => {
            println!("{TOOL_NAME} {TOOL_VERSION}");
            println!("report schema: {REPORT_SCHEMA_VERSION}");
            Ok(EXIT_OK)
        }

        Command::Worker { job } => {
            // Wait for the supervisor to configure the Job Object before
            // touching any untrusted content.
            let mut gate = [0u8; 1];
            std::io::stdin().read_exact(&mut gate)?;
            let prepared: PreparedScan = serde_json::from_slice(&fs::read(&job)?)?;
            match run_prepared_scan(prepared) {
                Ok(_) => Ok(EXIT_OK),
                Err(error) => {
                    eprintln!("worker: analysis failed: {error}");
                    Ok(EXIT_ERROR)
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scan(
    path: PathBuf,
    cases_dir: PathBuf,
    case_id: Option<String>,
    limits: AnalysisLimits,
    timeout: Duration,
    json: bool,
    quiet: bool,
) -> Result<u8, CliError> {
    let memory_budget_bytes = limits.memory_budget_bytes;
    let prepared = prepare_scan(&ScanOptions {
        input: path,
        cases_dir: cases_dir.clone(),
        case_id,
        limits,
    })?;
    let case_id = prepared.case_id.clone();
    let case_dir = prepared.case_dir.clone();

    let job_dir = tempfile::Builder::new()
        .prefix("layertrace-worker-")
        .tempdir()?;
    let job_path = job_dir.path().join("job.json");
    let stdout_path = job_dir.path().join("worker.stdout.log");
    let stderr_path = job_dir.path().join("worker.stderr.log");
    fs::write(&job_path, serde_json::to_vec(&prepared)?)?;

    let mut command = ProcessCommand::new(std::env::current_exe()?);
    command
        .arg("__worker")
        .arg("--job")
        .arg(&job_path)
        .stdout(Stdio::from(fs::File::create(&stdout_path)?))
        .stderr(Stdio::from(fs::File::create(&stderr_path)?));

    let memory_bytes = memory_budget_bytes.saturating_add(WORKER_MEMORY_OVERHEAD);
    let cpu_time_ms = timeout.as_millis() as u64;
    match run_supervised(
        command,
        SupervisorLimits {
            timeout,
            memory_bytes,
            active_process_limit: 1,
            cpu_time: Some(timeout),
        },
    )? {
        SupervisedOutcome::Completed {
            code: Some(0),
            elapsed,
        } => {
            let report = load_case(&cases_dir, &case_id)?;
            let outcome = ScanOutcome {
                case_id: case_id.clone(),
                case_dir: case_dir.clone(),
                report,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome.report)?);
            } else if !quiet {
                render::print_scan_summary(&outcome);
                println!("  analysis time: {:.2}s", elapsed.as_secs_f64());
            }
            Ok(EXIT_OK)
        }
        SupervisedOutcome::Completed { code, elapsed } => {
            let stderr = read_tail(&stderr_path, 4096);
            Err(CliError::WorkerFailed {
                code,
                elapsed_ms: elapsed.as_millis() as u64,
                stderr,
            })
        }
        SupervisedOutcome::TimedOut { elapsed, pid, os } => {
            let stderr_tail = read_tail(&stderr_path, 4096);
            let artifacts_preserved = count_files(&case_dir.join(ARTIFACTS_DIR));
            let record = TimeoutRecord {
                code: "ANALYSIS_TIMEOUT".into(),
                message: format!(
                    "analysis worker did not finish within {} ms and was terminated",
                    timeout.as_millis()
                ),
                case_id: case_id.clone(),
                timeout_ms: timeout.as_millis() as u64,
                elapsed_ms: elapsed.as_millis() as u64,
                worker_pid: pid,
                artifacts_preserved,
                worker_stderr_tail: stderr_tail,
                tool_version: TOOL_VERSION.into(),
                recorded_at: UtcTimestamp::now().rfc3339(),
                os_memory_limit_bytes: Some(memory_bytes),
                os_active_process_limit: Some(1),
                os_cpu_time_limit_ms: Some(cpu_time_ms),
                job_peak_process_memory: os.map(|snapshot| snapshot.peak_process_memory),
                job_peak_job_memory: os.map(|snapshot| snapshot.peak_job_memory),
                termination_reason: "WALL_CLOCK_TIMEOUT".into(),
            };
            write_timeout(&case_dir, &record)?;
            eprintln!(
                "error: analysis timed out after {} ms; worker {pid} was terminated",
                timeout.as_millis()
            );
            eprintln!(
                "  OS limits: memory {memory_bytes} bytes, active processes 1, CPU {cpu_time_ms} ms"
            );
            eprintln!(
                "  {artifacts_preserved} partial artifacts preserved in {}",
                case_dir.display()
            );
            eprintln!(
                "  timeout record: {}",
                case_dir.join(TIMEOUT_FILE).display()
            );
            Ok(EXIT_TIMEOUT)
        }
        SupervisedOutcome::MemoryLimit {
            elapsed,
            pid,
            exit_code,
            os,
        } => resource_failure(
            &case_id,
            &case_dir,
            "MEMORY_LIMIT",
            "the worker exceeded the operating-system memory limit and was terminated",
            exit_code,
            elapsed,
            pid,
            os,
        ),
        SupervisedOutcome::CpuTimeLimit {
            elapsed,
            pid,
            exit_code,
            os,
        } => resource_failure(
            &case_id,
            &case_dir,
            "CPU_TIME_LIMIT",
            "the worker exceeded the operating-system CPU-time limit and was terminated",
            exit_code,
            elapsed,
            pid,
            os,
        ),
    }
}

/// Record an OS-limit termination. A terminated worker must never leave a
/// valid-looking report behind: an existing report is renamed, not deleted.
#[allow(clippy::too_many_arguments)]
fn resource_failure(
    case_id: &str,
    case_dir: &Path,
    reason: &str,
    message: &str,
    exit_code: Option<i32>,
    elapsed: Duration,
    pid: u32,
    os: OsResourceSnapshot,
) -> Result<u8, CliError> {
    let report_path = case_dir.join(REPORT_FILE);
    if report_path.is_file() {
        fs::rename(&report_path, case_dir.join("report.partial.json"))?;
    }
    let artifacts_preserved = count_files(&case_dir.join(ARTIFACTS_DIR));
    let record = FailureRecord {
        code: "ANALYSIS_ABORTED".into(),
        reason: reason.into(),
        message: message.into(),
        case_id: case_id.into(),
        exit_code,
        elapsed_ms: elapsed.as_millis() as u64,
        worker_pid: pid,
        os_memory_limit_bytes: os.memory_limit_bytes,
        os_active_process_limit: os.active_process_limit,
        os_cpu_time_limit_ms: os.cpu_time_limit_100ns / 10_000,
        job_peak_process_memory: os.peak_process_memory,
        job_peak_job_memory: os.peak_job_memory,
        job_total_user_time_100ns: os.total_user_time_100ns,
        artifacts_preserved,
        tool_version: TOOL_VERSION.into(),
        recorded_at: UtcTimestamp::now().rfc3339(),
    };
    write_failure(case_dir, &record)?;
    eprintln!(
        "error: worker terminated by {reason} after {} ms (pid {pid}, exit code {exit_code:?})",
        elapsed.as_millis()
    );
    eprintln!(
        "  OS limits: memory {} bytes, active processes {}, CPU {} ms",
        os.memory_limit_bytes,
        os.active_process_limit,
        os.cpu_time_limit_100ns / 10_000
    );
    eprintln!(
        "  peak process memory: {} bytes; peak job memory: {} bytes",
        os.peak_process_memory, os.peak_job_memory
    );
    eprintln!(
        "  {artifacts_preserved} partial artifacts preserved in {}",
        case_dir.display()
    );
    eprintln!(
        "  failure record: {}",
        case_dir.join(FAILURE_FILE).display()
    );
    Ok(EXIT_RESOURCE_LIMIT)
}

fn read_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let mut data = Vec::new();
    if file.read_to_end(&mut data).is_err() {
        return String::new();
    }
    let start = data.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&data[start..]).into_owned()
}

fn count_files(directory: &Path) -> u64 {
    fs::read_dir(directory)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                .count() as u64
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_failure_never_leaves_a_valid_looking_report() {
        let cases = tempfile::tempdir().unwrap();
        let case_dir = cases.path().join("case-limit");
        fs::create_dir(&case_dir).unwrap();
        fs::write(case_dir.join(REPORT_FILE), b"{\"looks\":\"valid\"}").unwrap();

        let os = OsResourceSnapshot {
            memory_limit_bytes: 128 * 1024 * 1024,
            active_process_limit: 1,
            cpu_time_limit_100ns: 5_000_000,
            peak_process_memory: 127 * 1024 * 1024,
            peak_job_memory: 127 * 1024 * 1024,
            total_user_time_100ns: 4_000_000,
            active_processes: 0,
        };
        let code = resource_failure(
            "case-limit",
            &case_dir,
            "MEMORY_LIMIT",
            "synthetic limit breach",
            Some(3),
            Duration::from_millis(25),
            4242,
            os,
        )
        .unwrap();
        assert_eq!(code, EXIT_RESOURCE_LIMIT);

        // The report was renamed, never left in place.
        assert!(!case_dir.join(REPORT_FILE).exists());
        assert!(case_dir.join("report.partial.json").exists());

        let record: FailureRecord =
            serde_json::from_slice(&fs::read(case_dir.join(FAILURE_FILE)).unwrap()).unwrap();
        assert_eq!(record.reason, "MEMORY_LIMIT");
        assert_eq!(record.worker_pid, 4242);
        assert_eq!(record.job_peak_process_memory, 127 * 1024 * 1024);

        // Even though a report file existed, the case is refused.
        assert!(matches!(
            load_case(cases.path(), "case-limit"),
            Err(AnalyzerError::AnalysisAborted { .. })
        ));
        let verification = verify_case_with_trust_store(
            cases.path(),
            "case-limit",
            &layertrace_reporting::signing::TrustStore::empty(),
        )
        .unwrap();
        assert!(!verification.valid);
        assert_eq!(verification.checks[0].name, "analysis-failure");
    }
}
