#!/usr/bin/env bash
# Run the seven LayerTrace fuzz targets sequentially with libFuzzer.
#
# Usage:
#   ./run_fuzz.sh                  # all seven targets, FUZZ_SECONDS each (default 60)
#   ./run_fuzz.sh graph            # one target
#   FUZZ_SECONDS=300 ./run_fuzz.sh graph   # longer run for one target
#
# Per-target logs and a machine-readable summary are written to fuzz-logs/.
# Crash/timeout/OOM artifacts stay in fuzz/artifacts/<target>/ and are never
# deleted by this script.
#
# Requirements: a Linux host, rustup with the pinned nightly toolchain,
# cargo-fuzz (0.13.2), clang and a C++ toolchain for libFuzzer.
set -uo pipefail

BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BUNDLE_DIR"

TARGETS=(pe elf macho layer-engine zip_consistency report_parsing graph)
FUZZ_SECONDS="${FUZZ_SECONDS:-60}"
FUZZ_NIGHTLY="${FUZZ_NIGHTLY:-nightly-2026-12-13}"
RSS_LIMIT_MB="${RSS_LIMIT_MB:-2048}"
FUZZ_TIMEOUT_S="${FUZZ_TIMEOUT_S:-$((FUZZ_SECONDS + 600))}"
SELECTED="${1:-all}"

if [ "$SELECTED" != "all" ]; then
    found=0
    for target in "${TARGETS[@]}"; do
        [ "$target" = "$SELECTED" ] && found=1
    done
    if [ "$found" -ne 1 ]; then
        echo "unknown target '$SELECTED'; expected one of: ${TARGETS[*]}" >&2
        exit 2
    fi
fi

LOG_DIR="$BUNDLE_DIR/fuzz-logs"
mkdir -p "$LOG_DIR"
SUMMARY="$LOG_DIR/summary.txt"
if [ "$SELECTED" = "all" ]; then
    : > "$SUMMARY"
fi

if ! command -v cargo-fuzz >/dev/null 2>&1; then
    echo "cargo-fuzz is not installed (expected 0.13.2): cargo +$FUZZ_NIGHTLY install cargo-fuzz --version 0.13.2 --locked" >&2
    exit 3
fi

timeout_cmd="$(command -v timeout || true)"
failures=0

for target in "${TARGETS[@]}"; do
    if [ "$SELECTED" != "all" ] && [ "$SELECTED" != "$target" ]; then
        continue
    fi

    seed_dir="$BUNDLE_DIR/fuzz/seeds/$target"
    corpus_dir="$BUNDLE_DIR/fuzz/corpus/$target"
    artifact_dir="$BUNDLE_DIR/fuzz/artifacts/$target"
    mkdir -p "$corpus_dir" "$artifact_dir"

    seeds=0
    if [ -d "$seed_dir" ]; then
        seeds=$(find "$seed_dir" -type f | wc -l)
        # Keep the tracked seeds in the corpus without overwriting evolved inputs.
        cp -n "$seed_dir"/* "$corpus_dir"/ 2>/dev/null || true
    fi
    corpus_files_before=$(find "$corpus_dir" -type f | wc -l)
    corpus_bytes_before=$(du -sb "$corpus_dir" | cut -f1)

    log="$LOG_DIR/$target.log"
    start=$(date +%s)
    if [ -n "$timeout_cmd" ]; then
        "$timeout_cmd" "$FUZZ_TIMEOUT_S" \
            cargo "+$FUZZ_NIGHTLY" fuzz run "$target" -- \
            -max_total_time="$FUZZ_SECONDS" -rss_limit_mb="$RSS_LIMIT_MB" -seed=1 -print_final_stats=1 \
            > "$log" 2>&1
    else
        cargo "+$FUZZ_NIGHTLY" fuzz run "$target" -- \
            -max_total_time="$FUZZ_SECONDS" -rss_limit_mb="$RSS_LIMIT_MB" -seed=1 -print_final_stats=1 \
            > "$log" 2>&1
    fi
    status=$?
    duration=$(( $(date +%s) - start ))

    corpus_files_after=$(find "$corpus_dir" -type f | wc -l)
    corpus_bytes_after=$(du -sb "$corpus_dir" | cut -f1)
    crashes=$(find "$artifact_dir" -type f -name 'crash-*' 2>/dev/null | wc -l)
    timeouts=$(find "$artifact_dir" -type f -name 'timeout-*' 2>/dev/null | wc -l)
    ooms=$(find "$artifact_dir" -type f \( -name 'oom-*' -o -name 'leak-*' \) 2>/dev/null | wc -l)

    execs=$(grep 'stat::number_of_executed_units' "$log" 2>/dev/null | tail -1 | tr -dc '0-9')
    rate=$(grep 'stat::average_exec_per_sec' "$log" 2>/dev/null | tail -1 | tr -dc '0-9')
    cov=$(grep -oE 'cov: [0-9]+' "$log" 2>/dev/null | tail -1 | tr -dc '0-9')
    line="target=$target status=$status duration_s=$duration seeds=$seeds corpus_before=${corpus_files_before}f/${corpus_bytes_before}B corpus_after=${corpus_files_after}f/${corpus_bytes_after}B execs=${execs:-0} exec_per_s=${rate:-0} cov=${cov:-n/a} crashes=$crashes timeouts=$timeouts oom_or_leak=$ooms log=$log"
    echo "$line" | tee -a "$SUMMARY"

    if [ "$status" -ne 0 ]; then
        failures=$(( failures + 1 ))
    fi
done

echo "fuzz failures: $failures" | tee -a "$SUMMARY"
exit $(( failures > 0 ? 1 : 0 ))
