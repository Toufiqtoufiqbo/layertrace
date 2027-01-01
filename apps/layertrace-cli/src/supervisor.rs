//! Supervised analysis worker with OS-enforced resource limits.
//!
//! The worker is a separate process. On Windows it is attached to a Job Object
//! configured with memory, active-process and CPU-time limits plus
//! kill-on-close, *before* it is allowed to process untrusted input: the
//! worker blocks on a one-byte stdin gate until the parent has assigned the
//! job. On other platforms only the wall-clock deadline is enforced.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Limits applied to the worker process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorLimits {
    /// Hard wall-clock deadline.
    pub timeout: Duration,
    /// OS committed-memory ceiling (per process and per job).
    pub memory_bytes: u64,
    /// Maximum simultaneously active processes (1 forbids children).
    pub active_process_limit: u32,
    /// Optional CPU-time ceiling for the whole job.
    pub cpu_time: Option<Duration>,
}

/// OS-level counters captured when the worker terminates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsResourceSnapshot {
    pub memory_limit_bytes: u64,
    pub active_process_limit: u32,
    pub cpu_time_limit_100ns: u64,
    pub peak_process_memory: u64,
    pub peak_job_memory: u64,
    pub total_user_time_100ns: u64,
    pub active_processes: u32,
}

/// How a supervised child ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisedOutcome {
    Completed {
        code: Option<i32>,
        elapsed: Duration,
    },
    TimedOut {
        elapsed: Duration,
        pid: u32,
        os: Option<OsResourceSnapshot>,
    },
    MemoryLimit {
        elapsed: Duration,
        pid: u32,
        exit_code: Option<i32>,
        os: OsResourceSnapshot,
    },
    CpuTimeLimit {
        elapsed: Duration,
        pid: u32,
        exit_code: Option<i32>,
        os: OsResourceSnapshot,
    },
}

/// Run `command` under the given limits.
///
/// The Job Object is configured and assigned before the worker is released.
/// The function returns only after the child has been reaped, so no zombie is
/// left behind on the normal, timeout or limit-termination paths.
pub fn run_supervised(
    mut command: Command,
    limits: SupervisorLimits,
) -> std::io::Result<SupervisedOutcome> {
    let job = OsJob::configure(&limits)?;
    command.stdin(Stdio::piped());
    let mut child = command.spawn()?;
    let pid = child.id();

    if let Err(error) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }

    let started = Instant::now();
    // Release the worker only after the job is configured.
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(error) = stdin.write_all(b"go") {
            job.terminate(1);
            let _ = child.wait();
            return Err(error);
        }
    }

    loop {
        match child.try_wait()? {
            Some(status) => {
                let elapsed = started.elapsed();
                let snapshot = job.snapshot();
                return Ok(classify(status.code(), elapsed, pid, snapshot, &limits));
            }
            None => {
                let elapsed = started.elapsed();
                if elapsed >= limits.timeout {
                    // Terminate the whole job (worker and any descendants).
                    job.terminate(1);
                    let _ = child.kill();
                    let _ = child.wait();
                    let os = job.snapshot();
                    return Ok(SupervisedOutcome::TimedOut { elapsed, pid, os });
                }
                let remaining = limits.timeout - elapsed;
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
    }
}

fn classify(
    code: Option<i32>,
    elapsed: Duration,
    pid: u32,
    snapshot: Option<OsResourceSnapshot>,
    limits: &SupervisorLimits,
) -> SupervisedOutcome {
    if code == Some(0) {
        return SupervisedOutcome::Completed { code, elapsed };
    }
    if let Some(os) = snapshot {
        let memory_threshold = limits.memory_bytes / 10 * 9;
        if os.peak_process_memory >= memory_threshold || os.peak_job_memory >= memory_threshold {
            return SupervisedOutcome::MemoryLimit {
                elapsed,
                pid,
                exit_code: code,
                os,
            };
        }
        if let Some(cpu_time) = limits.cpu_time {
            let cpu_limit = (cpu_time.as_nanos() / 100) as u64;
            if os.total_user_time_100ns >= cpu_limit / 10 * 9 {
                return SupervisedOutcome::CpuTimeLimit {
                    elapsed,
                    pid,
                    exit_code: code,
                    os,
                };
            }
        }
    }
    SupervisedOutcome::Completed { code, elapsed }
}

#[cfg(windows)]
struct OsJob(crate::job_object::JobObject);

#[cfg(windows)]
impl OsJob {
    fn configure(limits: &SupervisorLimits) -> std::io::Result<Self> {
        use crate::job_object::{JobLimits, JobObject};
        Ok(Self(JobObject::create(JobLimits {
            memory_bytes: limits.memory_bytes,
            active_process_limit: limits.active_process_limit,
            cpu_time: limits.cpu_time,
        })?))
    }

    fn assign(&self, child: &std::process::Child) -> std::io::Result<()> {
        self.0.assign(child)
    }

    fn snapshot(&self) -> Option<OsResourceSnapshot> {
        self.0.snapshot().ok().map(|snapshot| OsResourceSnapshot {
            memory_limit_bytes: snapshot.process_memory_limit,
            active_process_limit: snapshot.active_process_limit,
            cpu_time_limit_100ns: snapshot.per_job_user_time_limit_100ns.max(0) as u64,
            peak_process_memory: snapshot.peak_process_memory,
            peak_job_memory: snapshot.peak_job_memory,
            total_user_time_100ns: snapshot.total_user_time_100ns,
            active_processes: snapshot.active_processes,
        })
    }

    fn terminate(&self, exit_code: u32) {
        let _ = self.0.terminate(exit_code);
    }
}

#[cfg(not(windows))]
struct OsJob;

#[cfg(not(windows))]
impl OsJob {
    fn configure(_limits: &SupervisorLimits) -> std::io::Result<Self> {
        Ok(Self)
    }

    fn assign(&self, _child: &std::process::Child) -> std::io::Result<()> {
        Ok(())
    }

    fn snapshot(&self) -> Option<OsResourceSnapshot> {
        None
    }

    fn terminate(&self, _exit_code: u32) {}
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::*;

    #[cfg(windows)]
    fn limits(timeout: Duration) -> SupervisorLimits {
        SupervisorLimits {
            timeout,
            memory_bytes: 512 * 1024 * 1024,
            active_process_limit: 4,
            cpu_time: None,
        }
    }

    #[cfg(windows)]
    #[test]
    fn completed_child_reports_its_exit_code() {
        let mut command = Command::new("cmd");
        command.args(["/c", "exit 3"]);
        let outcome = run_supervised(command, limits(Duration::from_secs(30))).unwrap();
        assert!(matches!(
            outcome,
            SupervisedOutcome::Completed { code: Some(3), .. }
        ));
    }

    #[cfg(windows)]
    #[test]
    fn timeout_terminates_the_child_and_reaps_it() {
        let mut command = Command::new("ping");
        command
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let started = Instant::now();
        let outcome = run_supervised(command, limits(Duration::from_millis(300))).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the supervisor waited for the child instead of killing it"
        );
        match outcome {
            SupervisedOutcome::TimedOut { pid, .. } => {
                assert!(pid > 0);
                let output = Command::new("tasklist")
                    .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                    .output()
                    .unwrap();
                let text = String::from_utf8_lossy(&output.stdout);
                let still_running = text
                    .split_whitespace()
                    .any(|token| token.trim_matches('"') == pid.to_string());
                assert!(!still_running, "worker {pid} is still running: {text}");
            }
            other => panic!("expected a timeout, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn timeout_preserves_work_already_written_by_the_child() {
        use std::os::windows::process::CommandExt;
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("committed.txt");
        let mut command = Command::new("cmd");
        command.arg("/c").raw_arg(format!(
            "echo committed> \"{}\" & ping -n 30 127.0.0.1 >nul",
            marker.display()
        ));
        let outcome = run_supervised(command, limits(Duration::from_millis(500))).unwrap();
        assert!(matches!(outcome, SupervisedOutcome::TimedOut { .. }));
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap().trim(),
            "committed",
            "work committed before the deadline must survive termination"
        );
    }

    #[cfg(windows)]
    #[test]
    fn memory_limit_is_distinguished_from_timeout() {
        let exe = std::env::current_exe().unwrap();
        let mut command = Command::new(exe);
        command
            .args(["--ignored", "--exact", "job_object::tests::memory_hog"])
            .env("LAYERTRACE_TEST_WORKLOAD", "memory_hog")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let outcome = run_supervised(
            command,
            SupervisorLimits {
                timeout: Duration::from_secs(60),
                memory_bytes: 128 * 1024 * 1024,
                active_process_limit: 4,
                cpu_time: None,
            },
        )
        .unwrap();
        match outcome {
            SupervisedOutcome::MemoryLimit { os, .. } => {
                assert!(os.peak_process_memory >= 100 * 1024 * 1024);
            }
            other => panic!("expected memory-limit termination, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn repeated_timed_out_jobs_leave_no_orphans() {
        for _ in 0..3 {
            let mut command = Command::new("ping");
            command
                .args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let outcome = run_supervised(command, limits(Duration::from_millis(150))).unwrap();
            let pid = match outcome {
                SupervisedOutcome::TimedOut { pid, .. } => pid,
                other => panic!("expected a timeout, got {other:?}"),
            };
            let output = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            let still_running = text
                .split_whitespace()
                .any(|token| token.trim_matches('"') == pid.to_string());
            assert!(!still_running, "worker {pid} survived the timeout: {text}");
        }
    }
}
