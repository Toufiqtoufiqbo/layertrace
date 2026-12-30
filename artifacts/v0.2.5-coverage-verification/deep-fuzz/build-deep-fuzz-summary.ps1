param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$deepRoot = Join-Path $Root 'artifacts\v0.2.5-coverage-verification\deep-fuzz'
$data = Get-Content (Join-Path $deepRoot 'deep-fuzz-results.json') -Raw | ConvertFrom-Json
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Deep Fuzzing Results')
$md.Add('')
$md.Add('Conditions: sequential native Windows GNU/libFuzzer runs (`-s none`; ASan unavailable), four 5-minute targets (`pe`, `elf`, `macho`, `zip_consistency`) and three 15-minute targets (`layer-engine`, `report_parsing`, `graph`), each starting from a fresh copy of its V0.2.4 extended corpus in `deep-fuzz/<target>/corpus/` with `-rss_limit_mb=2048 -timeout=25`, external monitor working-set ceiling 1536 MB and watchdog duration+180 s. No target was modified; no target was run concurrently with another.')
$md.Add('')
$md.Add('| Target | Duration (s) | Executions | Exec/s | cov / ft | New entries | Corpus files before -> after | Corpus bytes before -> after | Crashes | Timeouts | OOM | Exit | Status |')
$md.Add('|---|---:|---:|---:|---|---:|---|---|---:|---:|---:|---:|---|')
foreach ($r in $data) {
    $md.Add("| $($r.target) | $($r.duration_s) | $($r.executions) | $($r.average_exec_per_sec) | $($r.coverage_final_cov) / $($r.coverage_final_ft) | $($r.new_corpus_entries) | $($r.corpus_before_files) -> $($r.corpus_after_files) | $($r.corpus_before_bytes) -> $($r.corpus_after_bytes) | $($r.crashes) | $($r.timeout_count) | $($r.oom_count) | $($r.exit_code) | $($r.status) |")
}
$totDur = [math]::Round((($data | Measure-Object duration_s -Sum).Sum), 2)
$totExec = ($data | Measure-Object executions -Sum).Sum
$totNew = ($data | Measure-Object new_corpus_entries -Sum).Sum
$totFilesAfter = ($data | Measure-Object corpus_after_files -Sum).Sum
$totBytesAfter = ($data | Measure-Object corpus_after_bytes -Sum).Sum
$totCrashes = ($data | Measure-Object crashes -Sum).Sum
$totTimeouts = ($data | Measure-Object timeout_count -Sum).Sum
$totOom = ($data | Measure-Object oom_count -Sum).Sum
$md.Add("| **Total** | **$totDur** | **$totExec** | - | - | **+$totNew** | - -> $totFilesAfter | - -> $totBytesAfter | **$totCrashes** | **$totTimeouts** | **$totOom** | all $((@($data | ForEach-Object { $_.exit_code } | Select-Object -Unique)) -join ',') | $(if (@($data | Where-Object { $_.status -ne 'EXECUTED AND PASSED' }).Count -eq 0) { 'all EXECUTED AND PASSED' } else { 'CHECK' }) |")
$md.Add('')
$md.Add('| Target | Binary SHA-256 | Binary bytes | Loaded inline counters / PCs | Seed | libFuzzer peak RSS (MB) | External peak WS (MB) | Peak CPU % (system) | Samples | Raw stdout bytes | Raw stderr bytes | Peak log bytes | Done line |')
$md.Add('|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|')
foreach ($r in $data) {
    $md.Add("| $($r.target) | $($r.binary_sha256) | $($r.binary_bytes) | $($r.inline_8bit_counters) / $($r.pc_table_pcs) | $($r.seed) | $($r.libfuzzer_peak_rss_mb) | $($r.peak_working_set_mb) | $($r.peak_cpu_pct_system) | $($r.samples) | $($r.raw_stdout_bytes) | $($r.raw_stderr_bytes) | $($r.peak_raw_log_bytes) | $($r.done_runs) runs / $($r.done_seconds) s |")
}
$md.Add('')
$md.Add('Evidence per target under `deep-fuzz/<target>/`: `run.log` (full libFuzzer output with header/trailer), `raw-stdout.log`, `raw-stderr.log`, `summary.json`, `resource-samples.csv`, `corpus-manifest.sha256`, and the grown working corpus directory. Any artifacts would be under `../crashes/`; see Crash Analysis.')
$md | Set-Content (Join-Path $deepRoot 'deep-fuzz-summary.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
