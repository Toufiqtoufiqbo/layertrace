# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Reporting a vulnerability

Please report security issues privately to the maintainers (open a private
advisory on the repository, or contact the maintainers listed in the project).
Do not attach live malware. A synthetic reproducer, a crashing input generated
locally, or a description is enough.

Include: LayerTrace version, command line, platform, the observed behavior and
whether the issue is a crash, a hang, unbounded resource use, a path escape or an
incorrect evidence claim.

## Threat model

LayerTrace processes **untrusted, potentially malicious files**. The security
goals are:

1. **No code execution.** Analyzed content is never executed, loaded, installed
   or passed to a shell. Parsing is data-only.
2. **No network I/O.** The analysis pipeline opens no sockets.
3. **Bounded resources.** Every extraction and decoding path is limited by size,
   count, depth, ratio and total budget. Archive bombs are detected by declared
   and actual size, and reads are capped with `Read::take`. On Windows the
   worker additionally runs inside a Job Object with hard memory, process-count
   and CPU-time limits.
4. **No path traversal.** Artifacts are stored by SHA-256 only. Entry names are
   sanitized for display and flagged, never used as paths.
5. **Crash resistance.** All binary parsing is bounds-checked. Malformed input
   produces diagnostics, not panics. Truncation and absurd offsets are covered
   by tests.
6. **Tamper evidence.** Reports are sealed with SHA-256 over their canonical
   JSON; artifacts are content-addressed; evidence IDs are content-derived.
   `layertrace verify` detects modification, deletion and injection.

## Non-goals

- LayerTrace is **not a sandbox**. It is a static parser; it relies on Rust's
  memory safety, not on OS isolation.
- It does **not** decide whether a file is malicious. It reports evidence with
  confidence classes; interpretation is the analyst's job.
- It does **not** protect against a malicious *configuration* or a malicious
  case directory supplied by an attacker; `verify` reports inconsistency but a
  forged case with a recomputed seal is only as trustworthy as its provenance.
- Third-party format parsers (zip, tar, flate2) are trusted as dependencies;
  they are kept current via `Cargo.lock`.

## Implementation notes

- Windows Job Object and DPAPI integration are the **only FFI** in the project:
  two small modules (`job_object.rs`, `dpapi.rs`) wrap `windows-sys` calls in
  safe APIs, with each `unsafe` block justified locally. All parsing code is
  safe Rust.
- CLI scans parse inside a separate worker process supervised with a wall-clock
  deadline. On Windows the worker is assigned to a Job Object configured with
  process/job memory limits, an active-process limit of 1 (no child processes)
  and a CPU-time limit, plus kill-on-close. A stdin gate releases the worker only
  after the job is configured.
- Private signing keys are DPAPI-protected for the current Windows user, written
  exclusively (never overwritten) through an atomic temporary file, and
  ACL-restricted to the current user. The seed is never printed, logged or stored
  in a report.
- Trust anchors live in a local trust store that is independent of the report
  being verified. Revoked keys fail verification even when the signature is
  cryptographically valid.
- Decompression output is capped both by absolute size and by compression ratio.
- A case-wide live-memory budget counts simultaneous parent and child buffers
  and is checked before allocations.
- Decoded-size estimates are checked *before* allocating a decoded buffer.
- Symbolic links are never followed during directory scans.
- Case IDs are validated against `[A-Za-z0-9._-]` before being joined to a path.
- Temporary artifacts and inspect workspaces use exclusive random names
  (`tempfile`), never predictable paths, and are renamed into place.
- Archive entry names are never used as filesystem paths. They are sanitized
  for display: traversal, absolute/UNC paths, colons (drive or alternate data
  stream), control characters, bidirectional overrides and reserved Windows
  device names are flagged and stripped.
- ZIP local headers are independently re-parsed and compared with the central
  directory (name, compression method, CRC, sizes) instead of trusting the
  library's view alone.
- A report seal is an **integrity** check, not **authenticity**: a case that is
  fully rewritten and re-sealed verifies by design. Ed25519 signatures plus an
  explicit trusted-key file provide authenticity when required; private keys
  are never stored in the case.
