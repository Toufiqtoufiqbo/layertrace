param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$v33 = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation'
$outDir = Join-Path $v33 'regression'
$logDir = Join-Path $outDir 'logs'
$workDir = Join-Path $v33 'work\v033-regression'
foreach ($d in $outDir, $logDir, $workDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
if (!(Test-Path $Exe)) { throw "missing release CLI executable: $Exe" }
$env:CARGO_TARGET_DIR = 'D:\v30target'
$cargo = 'C:\Users\Rahim\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin\cargo.exe'

function Get-TestCounts([string[]]$Lines) {
    $passed = 0; $failed = 0; $ignored = 0; $suites = 0
    foreach ($line in $Lines) {
        $m = [regex]::Match($line, 'test result: (?:ok|FAILED)\.\s+(\d+) passed; (\d+) failed; (\d+) ignored;')
        if ($m.Success) {
            $suites++
            $passed += [int]$m.Groups[1].Value
            $failed += [int]$m.Groups[2].Value
            $ignored += [int]$m.Groups[3].Value
        }
    }
    return [pscustomobject]@{ passed = $passed; failed = $failed; ignored = $ignored; suites = $suites }
}

function Run-Cargo([string]$Name, [string[]]$CargoArgs, [string]$LogRel) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lines = @(& $cargo @CargoArgs 2>&1 | ForEach-Object { $_.ToString() })
    $code = $LASTEXITCODE
    $sw.Stop()
    $logAbs = Join-Path $v33 ($LogRel.Replace('/','\'))
    New-Item -ItemType Directory -Force -Path (Split-Path $logAbs -Parent) | Out-Null
    [IO.File]::WriteAllLines($logAbs, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))
    $counts = Get-TestCounts $lines
    $failedTests = @($lines | Where-Object { $_ -match '^test .* FAILED$' })
    $row = [ordered]@{
        name = $Name
        command = "cargo $($CargoArgs -join ' ')"
        exit_code = $code
        duration_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        suites = $counts.suites
        passed = $counts.passed
        failed = $counts.failed
        ignored = $counts.ignored
        failed_test_names = $failedTests
        log = $LogRel
    }
    Write-Output ("CARGO {0}: exit={1} passed={2} failed={3} ignored={4} suites={5} ms={6}" -f $Name, $code, $counts.passed, $counts.failed, $counts.ignored, $counts.suites, $row.duration_ms)
    return [pscustomobject]$row
}

$testRuns = New-Object System.Collections.Generic.List[object]
$testRuns.Add((Run-Cargo 'workspace' @('test','--workspace') 'regression/workspace-tests-v033.log')) | Out-Null
$testRuns.Add((Run-Cargo 'v033_snapshot' @('test','-p','layertrace-similarity','--test','v033_snapshot') 'regression/logs/test-v033-snapshot.log')) | Out-Null
$testRuns.Add((Run-Cargo 'v033_cursor_determinism' @('test','-p','layertrace-similarity','--test','v033_cursor_determinism') 'regression/logs/test-v033-cursor-determinism.log')) | Out-Null
$testRuns.Add((Run-Cargo 'similarity_cli_v033' @('test','-p','layertrace-cli','--test','similarity_cli_v033') 'regression/logs/test-cli-v033.log')) | Out-Null
$testRuns.Add((Run-Cargo 'similarity_cli_v032' @('test','-p','layertrace-cli','--test','similarity_cli_v032') 'regression/logs/test-cli-v032.log')) | Out-Null
$testRuns.Add((Run-Cargo 'legacy_v1_documents' @('test','-p','layertrace-similarity','--test','v032_regressions','legacy_v1_documents_remain_readable_verifiable_and_graphable','--','--exact') 'regression/logs/test-legacy-v1-documents.log')) | Out-Null
$testRuns.Add((Run-Cargo 'version_mismatch_rejection' @('test','-p','layertrace-similarity','--test','v033_cursor_determinism','cursor_and_snapshot_reject_filter_and_fingerprint_version_mismatch','--','--exact') 'regression/logs/test-version-mismatch.log')) | Out-Null

function Quote-Arg([string]$arg) {
    if ($arg -eq '') { return '""' }
    if ($arg -match '[\s"]') { return '"' + ($arg -replace '"','\"') + '"' }
    return $arg
}
function Invoke-Compat {
    param([string]$Name, [string[]]$CliArgs, [int]$ExpectedExit, [bool]$Json = $true, [string]$ExpectJsonField = $null, [string]$GraphOut = $null)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = (($CliArgs | ForEach-Object { Quote-Arg $_ }) -join ' ')
    $psi.WorkingDirectory = $Root
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $sw.Stop()
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    $code = $proc.ExitCode
    $outLog = Join-Path $logDir ("compat-{0}.stdout.log" -f $Name)
    $errLog = Join-Path $logDir ("compat-{0}.stderr.log" -f $Name)
    [IO.File]::WriteAllText($outLog, $stdout, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($errLog, $stderr, (New-Object System.Text.UTF8Encoding($false)))
    $jsonOk = $null
    $fieldOk = $null
    if ($Json) {
        try {
            $obj = $stdout | ConvertFrom-Json
            if ($obj -is [System.Management.Automation.PSCustomObject]) { $jsonOk = $true } else { $jsonOk = $true }
            if ($ExpectJsonField) {
                $fieldOk = ($stdout -match [regex]::Escape($ExpectJsonField))
            }
        } catch { $jsonOk = $false }
    }
    $graphOk = $null
    if ($GraphOut) {
        $graphOk = ((Test-Path $GraphOut) -and ((Get-Item $GraphOut).Length -gt 100))
    }
    $pass = ($code -eq $ExpectedExit) -and (($null -eq $jsonOk) -or $jsonOk) -and (($null -eq $fieldOk) -or $fieldOk) -and (($null -eq $graphOk) -or $graphOk)
    $row = [ordered]@{
        name = $Name
        command = "layertrace $($psi.Arguments)"
        exit_code = $code
        expected_exit = $ExpectedExit
        duration_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        stdout_bytes = [Text.Encoding]::UTF8.GetByteCount($stdout)
        stderr_bytes = [Text.Encoding]::UTF8.GetByteCount($stderr)
        json_parsed = $jsonOk
        expected_json_field_present = $fieldOk
        graph_out_written = $graphOk
        stdout_log = "regression/logs/compat-$Name.stdout.log"
        stderr_log = "regression/logs/compat-$Name.stderr.log"
        pass = $pass
    }
    Write-Output ("COMPAT {0}: exit={1} expected={2} json={3} field={4} graph={5} pass={6}" -f $Name, $code, $ExpectedExit, $jsonOk, $fieldOk, $graphOk, $pass)
    return [pscustomobject]$row
}

$compat = New-Object System.Collections.Generic.List[object]
$compat.Add((Invoke-Compat 'version' @('version') 0 $false)) | Out-Null
$compat.Add((Invoke-Compat 'v011-legacy-report-summary' @('report','case-011','--cases-dir','crates\analyzer\tests\fixtures\legacy_v011','--summary') 0 $false)) | Out-Null
$compat.Add((Invoke-Compat 'v011-legacy-verify-json' @('verify','case-011','--cases-dir','crates\analyzer\tests\fixtures\legacy_v011','--trust-store',(Join-Path $workDir 'absent-trust.json'),'--json') 0 $true '"valid": true')) | Out-Null

$graphElf = Join-Path $workDir 'v030-elf-similar.graph.json'
$compat.Add((Invoke-Compat 'v030-comparison-report-json' @('similarity','report','artifacts\v0.3.0-similarity-engine\comparison-results\elf-similar.json','--json') 0 $true '"layertrace.similarity.comparison.v1"')) | Out-Null
$compat.Add((Invoke-Compat 'v030-comparison-graph-out' @('similarity','report','artifacts\v0.3.0-similarity-engine\comparison-results\elf-similar.json','--graph-out',$graphElf) 0 $false $null $graphElf)) | Out-Null
$compat.Add((Invoke-Compat 'v030-identical-report-json' @('similarity','report','artifacts\v0.3.0-similarity-engine\comparison-results\identical.json','--json') 0 $true)) | Out-Null
$compat.Add((Invoke-Compat 'v030-cross-format-report-json' @('similarity','report','artifacts\v0.3.0-similarity-engine\comparison-results\pe-vs-elf.json','--json') 0 $true)) | Out-Null
$compat.Add((Invoke-Compat 'v030-corpus-report-json' @('similarity','report','artifacts\v0.3.0-similarity-engine\corpus-manifests\corpus-search-result.json','--json') 0 $true '"layertrace.similarity.corpus.v1"')) | Out-Null
$compat.Add((Invoke-Compat 'v031-comparison-result-json' @('similarity','report','artifacts\v0.3.1-similarity-evaluation\cli\compare-json.stdout.log','--json') 0 $true)) | Out-Null
$compat.Add((Invoke-Compat 'v032-indexed-page-seed-json' @('similarity','report','fuzz\seeds\similarity\corpus-v032-indexed-page.json','--json') 0 $true)) | Out-Null
$compat.Add((Invoke-Compat 'v032-comparison-partial-seed-json' @('similarity','report','fuzz\seeds\similarity\comparison-v032-partial-coverage.json','--json') 0 $true)) | Out-Null
$compat.Add((Invoke-Compat 'v032-bounded-partial-seed-json-exit2' @('similarity','report','fuzz\seeds\similarity\corpus-v032-bounded-partial.json','--json') 2 $true '"search_status": "PARTIAL"')) | Out-Null
$compat.Add((Invoke-Compat 'v033-snapshot-page-seed-json' @('similarity','report','fuzz\seeds\similarity\corpus-v033-indexed-snapshot-page1.json','--json') 0 $true '"snapshot_status": "CREATED"')) | Out-Null
$compat.Add((Invoke-Compat 'v033-bounded-partial-seed-json-exit2' @('similarity','report','fuzz\seeds\similarity\corpus-v033-bounded-partial-accounting.json','--json') 2 $true '"search_status": "PARTIAL"')) | Out-Null

$versionInfo = [ordered]@{
    relative_path = 'fuzz/seeds/similarity/fingerprint-tiny.json'
    fingerprint_version = ((Get-Content 'fuzz\seeds\similarity\fingerprint-tiny.json' -Raw | ConvertFrom-Json).fingerprint_version)
    note = 'Legacy v1 fingerprint validation, cached metadata and graph build are covered by the workspace test v032_regressions::legacy_v1_documents_remain_readable_verifiable_and_graphable and fuzz section 3.'
}
$semanticVersions = [ordered]@{
    fingerprint_v2 = 'layertrace.fingerprint.v2 (unchanged from V0.3.2; schema layertrace.similarity.fingerprint.v1)'
    fingerprint_v1 = 'legacy readable/verifiable, rejected for new snapshot binding'
    algorithm = 'layertrace.similarity.weighted-jaccard.v1 (unchanged; weights 0.20/0.35/0.20/0.25)'
    candidate_filter = 'layertrace.candidate-filter.v2 (unchanged)'
    complete_enumeration = 'layertrace.complete-enumeration.v1 (unchanged)'
    cursor = 'layertrace.similarity.cursor.v1 (optional corpus_key added; legacy cursors without corpus_key accepted)'
    snapshot_file = 'layertrace.similarity.snapshot-file.v1 (new in V0.3.3)'
    snapshot_payload = 'layertrace.similarity.snapshot-payload.v1 (new in V0.3.3)'
    memory_accounting = 'layertrace.similarity.memory-accounting.v1 (new in V0.3.3)'
    version_mismatch_tests = @(
        'v033_cursor_determinism::cursor_and_snapshot_reject_filter_and_fingerprint_version_mismatch',
        'v033_snapshot::snapshot_corruption_foreign_files_and_version_binding_are_rejected_without_overwrite'
    )
}

$cargoFailures = @($testRuns | Where-Object { $_.exit_code -ne 0 -or $_.failed -ne 0 })
$compatFailures = @($compat | Where-Object { -not $_.pass })
$workspace = $testRuns | Where-Object { $_.name -eq 'workspace' } | Select-Object -First 1
$ok = ($cargoFailures.Count -eq 0 -and $compatFailures.Count -eq 0)
$report = [ordered]@{
    schema_version = 'layertrace.v033.regression.v1'
    captured = (Get-Date).ToString('o')
    overall_pass = $ok
    executable = $Exe
    executable_sha256 = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    platform = 'Windows x86_64-pc-windows-gnu (GNU toolchain); no Linux/ASan/MSVC validation is claimed.'
    workspace = $workspace
    cargo_test_runs = $testRuns
    compatibility_cli_runs = $compat
    legacy_fingerprint = $versionInfo
    semantic_versions = $semanticVersions
    notes = @(
        'Workspace tests include all pre-existing tests (V0.1.x analyzer, V0.2.x graph, V0.3.0/V0.3.1/V0.3.2 similarity) plus additive V0.3.3 snapshot/cursor/CLI tests.',
        'Legacy V0.1.1 fixture report and verification run against the preserved crates/analyzer/tests/fixtures/legacy_v011/case-011 report.',
        'V0.3.0/V0.3.1 result documents, V0.3.2 seeds and new V0.3.3 seeds are validated by the same release CLI report path. Reporting a PARTIAL corpus result returns exit code 2 by design while still emitting validated JSON.',
        'Prior docs/artifacts/fixtures/seeds/corpora protection is proven separately by checksums/final-integrity-v033.{json,md}.'
    )
}
$report | ConvertTo-Json -Depth 12 | Set-Content -Path (Join-Path $outDir 'regression-v033.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.3 Regression and Compatibility Evidence')
$md.Add('')
$md.Add("Captured: $($report.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'PASSED' } else { 'FAILED' })**")
$md.Add('')
$md.Add("Release CLI SHA-256: ``$($report.executable_sha256)``")
$md.Add('')
$md.Add('## Cargo test runs')
$md.Add('')
$md.Add('| Run | Command | Exit | Suites | Passed | Failed | Ignored | Duration ms | Log |')
$md.Add('|---|---|---:|---:|---:|---:|---:|---:|---|')
foreach ($t in $testRuns) {
    $md.Add("| $($t.name) | ``$($t.command)`` | $($t.exit_code) | $($t.suites) | $($t.passed) | $($t.failed) | $($t.ignored) | $($t.duration_ms) | ``$($t.log)`` |")
}
$md.Add('')
$md.Add('## Compatibility CLI runs')
$md.Add('')
$md.Add('| Case | Exit | Expected | JSON parsed | Graph written | Pass | Command |')
$md.Add('|---|---:|---:|---|---|---|---|')
foreach ($c in $compat) {
    $md.Add("| $($c.name) | $($c.exit_code) | $($c.expected_exit) | $($c.json_parsed) | $($c.graph_out_written) | $($c.pass) | ``$($c.command)`` |")
}
$md.Add('')
$md.Add('## Version and migration notes')
$md.Add('')
foreach ($k in $semanticVersions.Keys) {
    $v = $semanticVersions[$k]
    if ($v -is [array]) { $v = $v -join '; ' }
    $md.Add("- **$k**: $v")
}
$md.Add('')
$md.Add('## Notes')
foreach ($n in $report.notes) { $md.Add("- $n") }
$md | Set-Content -Path (Join-Path $outDir 'regression-v033.md') -Encoding UTF8
Write-Output ("REGRESSION SUMMARY: overall_pass={0} cargo_failures={1} compat_failures={2}" -f $ok, $cargoFailures.Count, $compatFailures.Count)
if (-not $ok) { exit 2 }
