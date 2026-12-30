# V0.2.4 Cargo Audit Output Interpretation

## Original V0.2.3 statement inspected

Original log: `artifacts/v0.2.3-windows-validation/cargo-audit.log` (unchanged).
Its complete relevant output is:

```text
Fetching advisory database from `https://github.com/RustSec/advisory-db.git`
Loaded 1654 security advisories (from C:\Users\Rahim\.cargo\advisory-db)
Updating crates.io index
Scanning Cargo.lock for vulnerabilities (130 crate dependencies)
cargo_audit_exit=0 duration_s=8.45
```

Therefore, in the V0.2.3 report statement "cargo audit: 1654 advisory, 130
dependency":

- **1,654** is the number of **security advisories loaded from the RustSec
  advisory database** by cargo-audit. It is **not** the number of findings,
  vulnerabilities, warnings, or project dependencies.
- **130** is the number of **crate dependency records scanned in
  `Cargo.lock`**.
- Exit code 0 alone was not used as proof of a clean tree in this phase.

## V0.2.4 machine-readable re-run

Tool: `cargo-audit-audit 0.23.0`.
Command: `cargo audit --json` (read-only; no dependency update).
Captured output: `cargo-audit-v024.json`; raw command log: `cargo-audit-v024.log`.
Exit code: 0; duration 8.05 s.

```json
{
  "database": {
    "advisory-count": 1659,
    "last-commit": "79da0be5562ad9d0ef2455b2ec0144c376375db4",
    "last-updated": "2026-12-17T06:23:43-07:00"
  },
  "lockfile": { "dependency-count": 130 },
  "settings": {
    "target_arch": [],
    "target_os": [],
    "severity": null,
    "ignore": [],
    "informational_warnings": ["unmaintained", "unsound", "notice"]
  },
  "vulnerabilities": { "found": false, "count": 0, "list": [] },
  "warnings": {}
}
```

The database count grew from 1,654 advisories at V0.2.3 time to **1,659** at
V0.2.4 re-run time because the advisories repository was refreshed (last commit
`79da0be...`, updated `2026-12-17T06:23:43-07:00`). The dependency count is
still **130**.

## Actual dependency findings

`vulnerabilities.list` is empty (`found:false`, `count:0`) and `warnings` is an
empty object under default settings (no `ignore` entries, no severity filter,
target filters empty, informational warnings `unmaintained`/`unsound`/`notice`
enabled). There are **zero applicable advisories to break down**:

| Advisory ID | Affected dependency | Installed version | Patched version | Severity | Applies to dependency tree | Ignored / unresolved |
|---|---|---|---|---|---|---|
| *(none)* | — | — | — | — | — | — |

No advisory is ignored, suppressed, or unresolved in the Cargo-audit JSON
result. `Cargo.lock` SHA-256 remains the protected value
`f9b0bd0114b5381697a30cce8608b60417b2c741a1c03b5f8aeb5ef30e0e4f`; production
dependencies were not updated.

## What this does and does not prove

Proven: cargo-audit's RustSec advisory matching (default settings, no ignores,
updated database) reports no vulnerability and no unmaintained/unsound/notice
warning for the 130 locked crate dependencies.

Not proven: absence of non-RustSec vulnerabilities, build-script or native
code issues, logic/security defects, or future advisories; `cargo audit` does
not replace the test, fuzz, static/security review, or ASan limitations
documented in the main report. The dependency tree is reported as having no
RustSec findings in this run, not as universally "clean".
