//! Minimal wrapper around Windows Job Objects.
//!
//! This module is the only place in LayerTrace that performs FFI. Each
//! `unsafe` block is justified locally: the `JobObject` owns its handle, the
//! info structs are plain-old-data initialized with `zeroed`, and every Win32
//! return value is checked. Everything outside these blocks is safe Rust.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::process::Child;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};

/// Operating-system limits applied to a worker process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLimits {
    /// Per-process and per-job committed-memory ceiling.
    pub memory_bytes: u64,
    /// Maximum number of simultaneously active processes (1 forbids children).
    pub active_process_limit: u32,
    /// Optional total user-mode CPU time for the whole job.
    pub cpu_time: Option<Duration>,
}

impl JobLimits {
    pub fn cpu_time_100ns(&self) -> Option<i64> {
        self.cpu_time
            .map(|duration| (duration.as_nanos() / 100) as i64)
    }
}

/// Read-back of the job's configuration and accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobSnapshot {
    pub limit_flags: u32,
    pub process_memory_limit: u64,
    pub job_memory_limit: u64,
    pub active_process_limit: u32,
    pub per_job_user_time_limit_100ns: i64,
    pub active_processes: u32,
    pub total_processes: u32,
    pub total_user_time_100ns: u64,
    pub peak_process_memory: u64,
    pub peak_job_memory: u64,
}

/// Owned Job Object handle (closed on drop; kill-on-close is set).
#[derive(Debug)]
pub struct JobObject {
    handle: HANDLE,
}

impl JobObject {
    /// Create an anonymous job with the requested limits already configured.
    pub fn create(limits: JobLimits) -> io::Result<Self> {
        // SAFETY: null attributes/name request an anonymous job; the returned
        // handle is checked before it is wrapped.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self { handle };

        // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a C POD struct; a
        // zeroed value is valid, and every field we rely on is set below and
        // gated by its LimitFlags bit.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.ProcessMemoryLimit = limits.memory_bytes as usize;
        info.JobMemoryLimit = limits.memory_bytes as usize;
        info.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit;
        if let Some(cpu_time) = limits.cpu_time_100ns() {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_TIME;
            info.BasicLimitInformation.PerJobUserTimeLimit = cpu_time;
        }

        // SAFETY: `info` is a valid POD of exactly the given size, alive for
        // the duration of the call.
        let ok = unsafe {
            SetInformationJobObject(
                job.handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    /// Put a spawned child (and everything it creates) into this job.
    pub fn assign(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are valid for the duration of the call; the
        // child handle is owned by `child`.
        let ok = unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle() as HANDLE) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Read the configured limits and current accounting back from the OS.
    pub fn snapshot(&self) -> io::Result<JobSnapshot> {
        // SAFETY: POD structs, correct sizes, and out-pointers valid.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectExtendedLimitInformation,
                &mut limits as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectBasicAccountingInformation,
                &mut accounting as *mut _ as *mut core::ffi::c_void,
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(JobSnapshot {
            limit_flags: limits.BasicLimitInformation.LimitFlags,
            process_memory_limit: limits.ProcessMemoryLimit as u64,
            job_memory_limit: limits.JobMemoryLimit as u64,
            active_process_limit: limits.BasicLimitInformation.ActiveProcessLimit,
            per_job_user_time_limit_100ns: limits.BasicLimitInformation.PerJobUserTimeLimit,
            active_processes: accounting.ActiveProcesses,
            total_processes: accounting.TotalProcesses,
            total_user_time_100ns: accounting.TotalUserTime.max(0) as u64,
            peak_process_memory: limits.PeakProcessMemoryUsed as u64,
            peak_job_memory: limits.PeakJobMemoryUsed as u64,
        })
    }

    /// Terminate every process in the job (the supervisor's last resort).
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: handle owned by self; TerminateJobObject validates it.
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        // SAFETY: this handle is owned exclusively by self and is closed once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    const TEST_MEMORY_LIMIT: u64 = 128 * 1024 * 1024;

    #[test]
    fn limits_are_read_back_from_the_os() {
        let job = JobObject::create(JobLimits {
            memory_bytes: TEST_MEMORY_LIMIT,
            active_process_limit: 1,
            cpu_time: Some(Duration::from_millis(750)),
        })
        .unwrap();
        let snapshot = job.snapshot().unwrap();
        assert_eq!(snapshot.process_memory_limit, TEST_MEMORY_LIMIT);
        assert_eq!(snapshot.job_memory_limit, TEST_MEMORY_LIMIT);
        assert_eq!(snapshot.active_process_limit, 1);
        assert_eq!(snapshot.per_job_user_time_limit_100ns, 7_500_000);
        let expected_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_TIME;
        assert_eq!(snapshot.limit_flags & expected_flags, expected_flags);
    }

    #[test]
    fn active_process_limit_blocks_child_creation() {
        use std::io::Write;
        let job = JobObject::create(JobLimits {
            memory_bytes: 512 * 1024 * 1024,
            active_process_limit: 1,
            cpu_time: None,
        })
        .unwrap();
        let mut child = spawn_self_workload("spawn_child");
        job.assign(&child).unwrap();
        // The helper waits for this gate, so the job is configured first.
        child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        let status = child.wait().unwrap();
        let snapshot = job.snapshot().unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "the helper exits 0 only when creating a child was denied"
        );
        assert_eq!(
            snapshot.total_processes, 1,
            "no child process may ever be created inside the job"
        );
    }

    #[test]
    fn memory_limit_terminates_a_hog() {
        let job = JobObject::create(JobLimits {
            memory_bytes: TEST_MEMORY_LIMIT,
            active_process_limit: 4,
            cpu_time: None,
        })
        .unwrap();
        let mut child = spawn_self_workload("memory_hog");
        job.assign(&child).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() > deadline {
                job.terminate(1).unwrap();
                let _ = child.wait();
                panic!("memory hog was not stopped by the job limit");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let snapshot = job.snapshot().unwrap();
        assert!(
            snapshot.peak_process_memory >= TEST_MEMORY_LIMIT * 9 / 10,
            "peak {} did not approach the limit",
            snapshot.peak_process_memory
        );
    }

    #[test]
    fn cpu_time_limit_terminates_a_spin() {
        let cpu_limit = Duration::from_millis(500);
        let job = JobObject::create(JobLimits {
            memory_bytes: 512 * 1024 * 1024,
            active_process_limit: 4,
            cpu_time: Some(cpu_limit),
        })
        .unwrap();
        let mut child = spawn_self_workload("cpu_spin");
        job.assign(&child).unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(30);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() > deadline {
                job.terminate(1).unwrap();
                let _ = child.wait();
                panic!("cpu spin was not stopped by the job CPU limit");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let elapsed = started.elapsed();
        let snapshot = job.snapshot().unwrap();
        assert!(
            snapshot.total_user_time_100ns >= (cpu_limit.as_nanos() / 100) as u64 * 8 / 10,
            "accounted CPU time {} is below the limit",
            snapshot.total_user_time_100ns
        );
        assert!(
            elapsed < Duration::from_secs(20),
            "spin ran {elapsed:?} despite a {cpu_limit:?} CPU limit"
        );
    }

    /// Spawn this test binary with an ignored helper workload.
    fn spawn_self_workload(name: &str) -> Child {
        let exe = std::env::current_exe().unwrap();
        Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                &format!("job_object::tests::{name}"),
            ])
            .env("LAYERTRACE_TEST_WORKLOAD", name)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    #[ignore = "helper workload spawned by the Job Object tests"]
    fn spawn_child() {
        if std::env::var("LAYERTRACE_TEST_WORKLOAD").as_deref() != Ok("spawn_child") {
            return;
        }
        let mut gate = String::new();
        std::io::stdin().read_line(&mut gate).unwrap();
        match Command::new("ping")
            .args(["-n", "5", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                let _ = child.wait();
                std::process::exit(10);
            }
            Err(_) => std::process::exit(0),
        }
    }

    #[test]
    #[ignore = "helper workload spawned by the Job Object tests"]
    fn memory_hog() {
        if std::env::var("LAYERTRACE_TEST_WORKLOAD").as_deref() != Ok("memory_hog") {
            return;
        }
        let mut keep: Vec<Vec<u8>> = Vec::new();
        loop {
            let mut chunk = vec![0u8; 8 * 1024 * 1024];
            for byte in chunk.iter_mut() {
                *byte = 1;
            }
            keep.push(chunk);
            std::hint::black_box(&keep);
        }
    }

    #[test]
    #[ignore = "helper workload spawned by the Job Object tests"]
    fn cpu_spin() {
        if std::env::var("LAYERTRACE_TEST_WORKLOAD").as_deref() != Ok("cpu_spin") {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut value = 0u64;
        while Instant::now() < deadline {
            for _ in 0..1_000_000 {
                value = value.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            std::hint::black_box(value);
        }
    }
}
