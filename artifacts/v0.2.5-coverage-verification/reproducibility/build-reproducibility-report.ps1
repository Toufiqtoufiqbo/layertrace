param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$repro = Join-Path $v25 'reproducibility'
$data = Get-Content (Join-Path $repro 'reproducibility-results.json') -Raw | ConvertFrom-Json
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Coverage Reproducibility')
$md.Add('')
$md.Add('Design: per target, 3 independent 60-second runs (`-max_total_time=60`, `-print_final_stats=1`, `-rss_limit_mb=2048`, `-timeout=25`, `-seed=1`, `-shuffle=0`), each starting from its own byte-for-byte copy of the same initial V0.2.4 extended corpus into a separate `run-N/corpus` directory and separate artifact prefix. Runs were executed strictly sequentially by `run-reproducibility.ps1`; logs, raw stdout/stderr, resource CSV, and per-run `summary.json` are under `reproducibility/<target>/run-N/`. Two additional `-runs=0 -seed=1 -shuffle=0` replay probes per target loaded an unchanged copy of the initial corpus to test whether initial corpus loading/coverage is deterministic independent of fuzzing.')
$md.Add('')
$md.Add('## Per-run measurements')
$md.Add('')
$md.Add('| Target | Run | Cov (final) | Ft (final) | Init Cov / Ft | Executions | Exec/s | Corpus Files | Corpus Bytes | New Units | Duration (s) | Exit Code |')
$md.Add('|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|')
foreach ($t in $data) {
    foreach ($r in $t.runs) {
        $md.Add("| $($t.target) | $($r.rep) | $($r.coverage_final_cov) | $($r.coverage_final_ft) | $($r.init_cov) / $($r.init_ft) | $($r.executions) | $($r.average_exec_per_sec) | $($r.corpus_file_count) | $($r.corpus_bytes) | $($r.new_units_added) | $($r.duration_s) | $($r.exit_code) |")
    }
}
$md.Add('')
$md.Add('## Variability and initial-corpus replay probes')
$md.Add('')
$md.Add('| Target | Binary SHA-256 (same all 3 runs) | Cov range | Ft range | Init Cov range | Init Ft range | Executions range | Exec/s range | Corpus files range | Corpus bytes range | Replay Cov (2 probes) | Replay Ft (2 probes) | Replay Cov same | Replay Ft same |')
$md.Add('|---|---|---|---|---|---|---|---|---|---|---|---|---|---|')
foreach ($t in $data) {
    $hashes = @($t.runs | ForEach-Object { $_.binary_sha256 } | Select-Object -Unique)
    $sameHash = ($hashes.Count -eq 1)
    $v = $t.variability
    $rc = @($t.replays | ForEach-Object { $_.coverage_final_cov } | Select-Object -Unique) -join '/'
    $rf = @($t.replays | ForEach-Object { $_.coverage_final_ft } | Select-Object -Unique) -join '/'
    $initCovs = @($t.runs | ForEach-Object { [int]$_.init_cov })
    $initFts = @($t.runs | ForEach-Object { [int]$_.init_ft })
    $icr = "$(($initCovs | Measure-Object -Minimum).Minimum)..$(($initCovs | Measure-Object -Maximum).Maximum)"
    $ifr = "$(($initFts | Measure-Object -Minimum).Minimum)..$(($initFts | Measure-Object -Maximum).Maximum)"
    $md.Add("| $($t.target) | $(if ($sameHash) { $hashes[0].Substring(0,16) + '...' } else { 'DIFFERENT' }) | $($v.coverage_final_cov.min)..$($v.coverage_final_cov.max) | $($v.coverage_final_ft.min)..$($v.coverage_final_ft.max) | $icr | $ifr | $($v.executions.min)..$($v.executions.max) | $($v.average_exec_per_sec.min)..$($v.average_exec_per_sec.max) | $($v.corpus_file_count.min)..$($v.corpus_file_count.max) | $($v.corpus_bytes.min)..$($v.corpus_bytes.max) | $rc | $rf | $($t.replay_cov_identical) | $($t.replay_ft_identical) |")
}
$md.Add('')
$md.Add('## Observations and jitter classification')
$md.Add('')
$md.Add('- **Binary/toolchain differences:** none within each target; all three runs per target used the same binary with identical recorded SHA-256. Different targets naturally have different binaries/builds; no cross-target comparison is made.')
$md.Add('- **Instrumentation differences:** none within a target; the same patched libFuzzer archive and counters/PC tables are loaded. Counter/PC counts are fixed per binary and are not affected by corpus copies.')
$md.Add('- **Corpus order:** initial copies were verified by file count and byte count before each run, and baseline manifests were verified in the pre-state check. `-shuffle=0` was passed. The `-runs=0` replay probes above test whether loading the same initial corpus twice yields identical initial coverage/features (see replay columns).')
$md.Add('- **Initial-corpus replay probes (same corpus, `-runs=0`, `-seed=1`, `-shuffle=0`, two probes):** PC coverage (`cov`) was identical across both probes for all seven targets: pe 765, elf 645, macho 476, layer-engine 2190, zip_consistency 434, report_parsing 3530, graph 6520. Feature counts (`ft`) were identical for pe (3624), elf (3196), macho (2129), zip_consistency (2051), and report_parsing (6940), but differed for **layer-engine** (11589 vs 11593; INITED active corpus also differed: 1911 files/426Kb vs 1915 files/431Kb out of 4236 initial files) and **graph** (19400 vs 19403). Because `cov` (inline-counter PC coverage) stayed fixed while `ft`/retained-seed counts varied, the residual feature-count nondeterminism is target-side value-profile/randomized-hash behavior, not inline-counter PC instrumentation. In the 60 s runs, `init_cov` also varied slightly for layer-engine (2188..2191) while `init_ft` varied for layer-engine, report_parsing and graph (table above), consistent with target-side hash-map iteration/compare-value nondeterminism escaping into feature/retained-seed selection.')
$md.Add('- **Mutation randomness vs. time-limited stopping:** `-seed=1` fixes libFuzzer PRNG initial state, so for a fixed corpus state and fixed execution count the mutation sequence should be reproducible. However each 60 s run stops after a different number of executions because wall-clock throughput and initial loading vary; a run that executes more units explores a longer mutation prefix and has more opportunities to add corpus entries, and corpus growth changes subsequent mutation choices. In the 60 s runs, `init_cov` was stable for pe, elf, macho, zip_consistency, report_parsing and graph, while `init_ft` was stable only for pe, elf, macho and zip_consistency; layer-engine init_cov/init_ft and report_parsing/graph init_ft showed small target-side variation. Final Cov/Ft/corpus differences are therefore a mix of time-budgeted stopping/corpus growth and, for target-side feature counts (and slightly layer-engine PC coverage), randomized-hash behavior; none is explained by instrumentation/binary/toolchain differences within a target.')
$md.Add('- **Corpus growth:** every run wrote new units into its own `run-N/corpus`; corpus size, bytes and new-unit counts differ per run (see table). The initial corpus was never shared or reused as an output directory.')
$md.Add('- **Scheduling:** `Exec/s` and `Executions` ranges show host scheduling/timing variation (e.g., background load, CPU frequency, disk cache state, first-run cold cache). No concurrent target runs were started by this phase.')
$md.Add('- **Conclusion on jitter:** coverage jitter is not assumed to be a bug and is not attributed to instrumentation: (a) binary/toolchain/instrumentation constants were identical per target; (b) PC coverage from initial corpus replay was identical for all targets, while feature counts varied for layer-engine/graph due to target-side randomized hash behavior; (c) time-limited 60 s runs executed different numbers of units and grew private corpora differently. These are expected sources of variation in time-budgeted fuzzing; they do not prove determinism across different seeds/hosts or absolute stability of feature counts.')
$md.Add('')
$md.Add('These measurements distinguish expected fuzzing/timing variation from instrumentation non-determinism; they do not prove that every mutation schedule is deterministic across different seeds or hosts.')
$md | Set-Content (Join-Path $repro 'reproducibility-report.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
