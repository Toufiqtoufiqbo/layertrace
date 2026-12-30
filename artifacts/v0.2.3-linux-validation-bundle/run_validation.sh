#!/usr/bin/env bash
# Full Linux validation for the LayerTrace V0.2.3 transfer bundle.
#
# Usage:
#   ./run_validation.sh                 # workspace gates + security suites + legacy CLI + 7 fuzz targets
#   CHECK_ONLY=1 ./run_validation.sh    # verify tools, toolchains and the SHA-256 manifest, run nothing
#   FUZZ_SECONDS=300 ./run_validation.sh
#
# Every stage writes its own log under logs/; the fuzz targets write to
# fuzz-logs/. The script never edits source files: it only writes generated
# output (target/, fuzz/corpus, fuzz/artifacts, logs/, fuzz-logs/).
set -uo pipefail

BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BUNDLE_DIR"

STABLE_TOOLCHAIN="${STABLE_TOOLCHAIN:-1.100.1}"
FUZZ_NIGHTLY="${FUZZ_NIGHTLY:-nightly-2026-12-13}"
CARGO_FUZZ_VERSION="${CARGO_FUZZ_VERSION:-0.13.2}"
CHECK_ONLY="${CHECK_ONLY:-0}"

LOG_DIR="$BUNDLE_DIR/logs"
mkdir -p "$LOG_DIR"
SUMMARY="$LOG_DIR/summary.txt"
: > "$SUMMARY"

failures=0
record() { echo "$*" | tee -a "$SUMMARY"; }

record "bundle: $BUNDLE_DIR"
record "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
record "uname: $(uname -a)"

record "--- tool versions ---"
rustc --version 2>&1 | tee -a "$SUMMARY"
cargo --version 2>&1 | tee -a "$SUMMARY"
rustup toolchain list 2>&1 | tee -a "$SUMMARY" || true
cargo fuzz --version 2>&1 | tee -a "$SUMMARY" || true
cargo audit --version 2>&1 | tee -a "$SUMMARY" || true
clang --version 2>&1 | head -1 | tee -a "$SUMMARY" || true
llvm-config --version 2>&1 | tee -a "$SUMMARY" || true

missing=0
for tool in cargo rustc sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { record "MISSING TOOL $tool"; missing=1; }
done
command -v cargo-fuzz >/dev/null 2>&1 || { record "MISSING TOOL cargo-fuzz (expected $CARGO_FUZZ_VERSION)"; missing=1; }
command -v cargo-audit >/dev/null 2>&1 || record "WARNING cargo-audit missing: the audit stage will fail"
command -v clang >/dev/null 2>&1 || record "WARNING clang missing: libFuzzer may fail to build"
rustup toolchain list 2>/dev/null | grep -q "$STABLE_TOOLCHAIN" || { record "MISSING TOOLCHAIN $STABLE_TOOLCHAIN"; missing=1; }
rustup toolchain list 2>/dev/null | grep -q "$FUZZ_NIGHTLY" || { record "MISSING TOOLCHAIN $FUZZ_NIGHTLY"; missing=1; }
if [ "$missing" -ne 0 ]; then
    record "TOOL CHECK FAILED"
    exit 3
fi
record "TOOL CHECK OK"

record "--- manifest ---"
sha256sum -c manifest.sha256 > "$LOG_DIR/manifest-check.log" 2>&1
manifest_status=$?
record "manifest check exit=$manifest_status (log: $LOG_DIR/manifest-check.log)"
if [ "$manifest_status" -ne 0 ]; then
    tail -5 "$LOG_DIR/manifest-check.log" | tee -a "$SUMMARY"
    exit 4
fi

if [ "$CHECK_ONLY" = "1" ]; then
    record "CHECK_ONLY=1: tools and manifest verified; no tests or fuzzing executed"
    exit 0
fi

run_stage() {
    local name="$1"
    shift
    local log="$LOG_DIR/$name.log"
    local start
    start=$(date +%s)
    "$@" > "$log" 2>&1
    local status=$?
    local duration=$(( $(date +%s) - start ))
    record "STAGE $name exit=$status duration=${duration}s log=$log"
    if [ "$status" -ne 0 ]; then
        failures=$(( failures + 1 ))
    fi
    return 0
}

record "--- workspace gates ---"
run_stage fmt cargo "+$STABLE_TOOLCHAIN" fmt --all -- --check
run_stage clippy cargo "+$STABLE_TOOLCHAIN" clippy --workspace --all-targets --all-features -- -D warnings
run_stage test-debug cargo "+$STABLE_TOOLCHAIN" test --workspace
run_stage test-graph-release cargo "+$STABLE_TOOLCHAIN" test -p layertrace-investigation-graph --release
run_stage release-build cargo "+$STABLE_TOOLCHAIN" build --workspace --release
run_stage audit cargo audit

record "--- graph security regressions ---"
run_stage security-v021 cargo "+$STABLE_TOOLCHAIN" test -p layertrace-investigation-graph --test security_audit_v021
run_stage security-reproof cargo "+$STABLE_TOOLCHAIN" test -p layertrace-investigation-graph --test independent_reproof_v022
run_stage properties cargo "+$STABLE_TOOLCHAIN" test -p layertrace-investigation-graph --test properties

record "--- legacy report compatibility ---"
BIN="$BUNDLE_DIR/target/release/layertrace"
if [ -x "$BIN" ]; then
    run_stage legacy-verify "$BIN" verify --cases-dir crates/analyzer/tests/fixtures/legacy_v011 --json case-011
    run_stage legacy-graph "$BIN" graph validate case-011 --cases-dir crates/analyzer/tests/fixtures/legacy_v011
    if [ -d "$BUNDLE_DIR/audit/legacy-cases" ]; then
        run_stage legacy-audit-v011-verify "$BIN" verify --cases-dir audit/legacy-cases --json case-011
        run_stage legacy-audit-v012-verify "$BIN" verify --cases-dir audit/legacy-cases --json case-012
        run_stage legacy-audit-v011-graph "$BIN" graph validate case-011 --cases-dir audit/legacy-cases
        run_stage legacy-audit-v012-graph "$BIN" graph validate case-012 --cases-dir audit/legacy-cases
    else
        record "SKIP audit fixtures: audit/legacy-cases not present"
    fi
else
    record "SKIP legacy CLI: $BIN not found"
    failures=$(( failures + 1 ))
fi

record "--- fuzzing ---"
FUZZ_SECONDS="${FUZZ_SECONDS:-60}" "$BUNDLE_DIR/run_fuzz.sh" || failures=$(( failures + 1 ))

record "TOTAL FAILURES $failures"
exit $(( failures > 0 ? 1 : 0 ))
