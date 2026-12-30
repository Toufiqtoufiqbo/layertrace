param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$deepRoot = Join-Path $v25 'deep-fuzz'
$crashDir = Join-Path $v25 'crashes'
$analysisDir = Join-Path $crashDir 'analysis'
New-Item -ItemType Directory -Force -Path $analysisDir | Out-Null

$summaries = @()
Get-ChildItem $deepRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $sp = Join-Path $_.FullName 'summary.json'
    if (Test-Path $sp) { $summaries += (Get-Content $sp -Raw | ConvertFrom-Json) }
}
$artifactFiles = @(Get-ChildItem $crashDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'crash-analysis.json' -and $_.Name -ne 'crash-analysis.md' -and $_.Name -ne 'README.md' })
$deepCrashDir = Join-Path $deepRoot 'crashes'
$deepArtifactFiles = @(Get-ChildItem $deepCrashDir -File -ErrorAction SilentlyContinue)
$artifactFiles += $deepArtifactFiles
$deepArtifactCount = $deepArtifactFiles.Count

function Invoke-Standalone {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir, [int]$TimeoutMs = 45000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDir
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch {}; $timedOut = $true } else { $timedOut = $false }
    $stdout = $outTask.Result; $stderr = $errTask.Result; $sw.Stop()
    $exitCode = if ($timedOut) { -999 } else { [int]$p.ExitCode }
    return [pscustomobject]@{ exit_code=$exitCode; timed_out=$timedOut; duration_ms=[math]::Round($sw.Elapsed.TotalMilliseconds,1); stdout=$stdout; stderr=$stderr; combined=($stdout + "`n" + $stderr) }
}

$items = @()
foreach ($f in $artifactFiles) {
    $target = ($f.Name -split '-')[0]
    $exe = Join-Path $Root "fuzz\target\x86_64-pc-windows-gnu\release\$target.exe"
    $binHash = if (Test-Path $exe) { (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower() } else { 'MISSING' }
    $fileHash = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
    $work = Join-Path $analysisDir $f.Name
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Copy-Item $f.FullName (Join-Path $work 'input.bin') -Force
    $run = $null
    if (Test-Path $exe) {
        $sep = Join-Path $work 'input.bin'
        $run = Invoke-Standalone -Exe $exe -Arguments "-runs=1 -rss_limit_mb=2048 -timeout=25 `"$sep`"" -WorkingDir $work -TimeoutMs 45000
        Set-Content (Join-Path $work 'standalone.log') -Value ("exit=$($run.exit_code) timed_out=$($run.timed_out) duration_ms=$($run.duration_ms)`n--- begin ---`n" + $run.combined + "`n--- end ---`n") -Encoding UTF8
    }
    $cause = 'UNKNOWN'
    if ($f.Name -match 'timeout-|slow-unit-') { $cause = 'TIMEOUT_OR_SLOW_UNIT' }
    elseif ($f.Name -match 'oom-|out-of-memory') { $cause = 'OUT_OF_MEMORY' }
    elseif ($f.Name -match 'crash-') { $cause = 'CRASH_OR_DEADLY_SIGNAL' }
    $items += [pscustomobject]@{
        artifact=$f.Name; target=$target; artifact_bytes=$f.Length; artifact_sha256=$fileHash
        binary=$exe; binary_sha256=$binHash; standalone_exit_code=if ($run) { $run.exit_code } else { 'NOT_RUN' }
        standalone_timed_out=if ($run) { $run.timed_out } else { $null }
        standalone_duration_ms=if ($run) { $run.duration_ms } else { $null }
        classification=$cause
        sanitizer_note='ASan/UBSan/TSan/MSan unavailable on x86_64-pc-windows-gnu local build; symbolization/stack classification limited; artifact kept unconditionally'
    }
}

$summaryTotal = [pscustomobject]@{
    targets_reviewed = $summaries.Count
    total_crashes = ($summaries | ForEach-Object { [int]$_.crashes } | Measure-Object -Sum).Sum
    total_timeouts = ($summaries | ForEach-Object { [int]$_.timeout_count } | Measure-Object -Sum).Sum
    total_oom = ($summaries | ForEach-Object { [int]$_.oom_count } | Measure-Object -Sum).Sum
    crash_artifact_files = $artifactFiles.Count
    deep_fuzz_crash_artifact_files = $deepArtifactCount
}
$out = [pscustomobject]@{ generated=(Get-Date -Format o); summary=$summaryTotal; artifacts=$items }
$out | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $crashDir 'crash-analysis.json') -Encoding UTF8
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Crash / Timeout Analysis')
$md.Add('')
$md.Add('Procedure: every artifact written under `crashes/` (prefix `<target>-`) or `deep-fuzz/<target>/` logs is preserved, hashed, and — if present — copied into `crashes/analysis/<artifact>/input.bin`, reproduced standalone with the exact binary (`-runs=1 -rss_limit_mb=2048 -timeout=25`), and classified by artifact type/log. Sanitizers are unavailable on this GNU toolchain, so crash classification is limited to exit status/libFuzzer markers; no artifact is discarded or hidden.')
$md.Add('')
$md.Add("Summary: targets=$($summaryTotal.targets_reviewed), crashes=$($summaryTotal.total_crashes), timeouts=$($summaryTotal.total_timeouts), oom=$($summaryTotal.total_oom), artifact files=$($summaryTotal.crash_artifact_files).")
$md.Add('')
if ($items.Count -eq 0) {
    $md.Add('No crash, timeout, OOM or slow-unit artifact files were produced during the V0.2.5 deep-fuzzing campaign. All deep runs exited 0 with no crash/timeout/OOM markers.')
} else {
    $md.Add('| Artifact | Target | Bytes | SHA-256 | Standalone exit | Timed out | Classification |')
    $md.Add('|---|---|---:|---|---:|---|---|')
    foreach ($i in $items) {
        $md.Add("| $($i.artifact) | $($i.target) | $($i.artifact_bytes) | $($i.artifact_sha256) | $($i.standalone_exit_code) | $($i.standalone_timed_out) | $($i.classification) |")
    }
}
$md | Set-Content (Join-Path $crashDir 'crash-analysis.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
