//! V0.3.3 large-corpus validation and memory-engineering harness.
//!
//! Modes:
//!   baseline <samples-dir> <out-file>
//!   real <samples-dir> <artifacts-dir> <snapshot-work-dir>
//!   snapshots <samples-dir> <artifacts-dir> <work-dir>
//!   scaling <samples-dir> <work-dir> <artifacts-dir>
//!   filter <samples-dir> <artifacts-dir>
//!   determinism <samples-dir> <artifacts-dir> <work-dir>
//!   perf <samples-dir> <artifacts-dir> <work-dir>

mod evaluate_v033 {
    pub mod baseline_eval;
    pub mod common;
    pub mod determinism_eval;
    pub mod filter_eval;
    pub mod perf_eval;
    pub mod real_eval;
    pub mod scaling_eval;
    pub mod snapshot_eval;
    pub mod synth;
}

fn usage() -> ! {
    eprintln!(
        "usage: evaluate_v033 <baseline|real|snapshots|scaling|filter|determinism|perf> [args...]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let result = match args[1].as_str() {
        "baseline" => {
            if args.len() != 4 {
                usage();
            }
            evaluate_v033::baseline_eval::run(&args[2], &args[3])
        }
        "real" => {
            if args.len() != 5 {
                usage();
            }
            evaluate_v033::real_eval::run(&args[2], &args[3], &args[4])
        }
        "snapshots" => {
            if args.len() != 5 {
                usage();
            }
            evaluate_v033::snapshot_eval::run(&args[2], &args[3], &args[4])
        }
        "scaling" => {
            if args.len() != 5 {
                usage();
            }
            evaluate_v033::scaling_eval::run(&args[2], &args[3], &args[4])
        }
        "filter" => {
            if args.len() != 4 {
                usage();
            }
            evaluate_v033::filter_eval::run(&args[2], &args[3])
        }
        "determinism" => {
            if args.len() != 5 {
                usage();
            }
            evaluate_v033::determinism_eval::run(&args[2], &args[3], &args[4])
        }
        "perf" => {
            if args.len() != 5 {
                usage();
            }
            evaluate_v033::perf_eval::run(&args[2], &args[3], &args[4])
        }
        other => {
            eprintln!("unknown mode '{other}'");
            std::process::exit(2);
        }
    };
    if let Err(error) = result {
        eprintln!("evaluate_v033 failed: {error}");
        std::process::exit(1);
    }
}
