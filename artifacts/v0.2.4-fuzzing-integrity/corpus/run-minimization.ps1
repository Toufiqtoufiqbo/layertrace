param(
    [string]$Root = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'
$v24 = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity'
$minRoot = Join-Path $v24 'corpus\minimization'
$crashesDir = Join-Path $v24 'crashes'
$tmpRoot = 'C:\Users\Rahim\AppData\Local\Temp\opencode'
$targets = 'pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph'
New-Item -ItemType Directory -Force -Path $minRoot, $crashesDir, $tmpRoot | Out-Null

function Invoke-Native {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir, [int]$TimeoutMs = 300000)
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
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch {}; $timedOut = $true } else { $timedOut = $false }
    $stdout = $outTask.Result; $stderr = $errTask.Result
    $sw.Stop()
    return [pscustomobject]@{ exit_code = [int]$p.ExitCode; timed_out = $timedOut; duration_ms = [math]::Round($sw.Elapsed.TotalMilliseconds,1); stdout = $stdout; stderr = $stderr; combined = ($stdout + "`n" + $stderr) }
}

function Get-CoverageObs {
    param([string]$Combined)
    $r = [ordered]@{}
    if ($Combined -match '\((\d+) inline 8-bit counters\)') { $r.counters = [int]$Matches[1] }
    if ($Combined -match '\((\d+) PCs\)') { $r.pcs = [int]$Matches[1] }
    if ($Combined -match '#\d+\s+INITED cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)') { $r.cov = [int]$Matches[1]; $r.ft = [int]$Matches[2]; $r.corp = $Matches[3]; $r.corp_bytes = $Matches[4] }
    return [pscustomobject]$r
}

function Get-DirStats {
    param([string]$Dir)
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue)
    $bytes = ($files | Measure-Object Length -Sum).Sum
    if ($null -eq $bytes) { $bytes = 0 }
    return [pscustomobject]@{ files = $files.Count; bytes = [long]$bytes }
}

$results = @()
$logLines = New-Object System.Collections.Generic.List[string]
$logLines.Add('=== V0.2.4 Corpus Minimization on Copies (libFuzzer -merge=1 equivalent to cargo-fuzz cmin) ===')
$logLines.Add("captured=$(Get-Date -Format o)")
$logLines.Add('Note: cargo-fuzz 0.13.2 supports cmin; direct cargo-fuzz cmin on this workspace path failed due to spaces in generated temp/exe paths (see cmin-zip_consistency.log), so the same underlying libFuzzer -merge=1 operation was run on copies with a no-space temp copy of each already-built target binary and relative paths.')
$logLines.Add('')

foreach ($t in $targets) {
    $tbase = Join-Path $minRoot $t
    $copyDir = Join-Path $tbase 'input-copy'
    $minDir = Join-Path $tbase 'minimized'
    if (-not (Test-Path $copyDir)) {
        $src = Join-Path $v24 "fuzz\$t\corpus"
        $null = & robocopy.exe $src $copyDir /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
        if ($LASTEXITCODE -ge 8) { throw "robocopy copy failed for $t exit=$LASTEXITCODE" }
    }
    if (Test-Path $minDir) { throw "minimized dir already exists for $t; refusing to overwrite" }
    New-Item -ItemType Directory -Force -Path $minDir | Out-Null
    $exe = Join-Path $root "fuzz\target\x86_64-pc-windows-gnu\release\$t.exe"
    $tmpExe = Join-Path $tmpRoot "v24-min-$t.exe"
    Copy-Item $exe $tmpExe -Force
    $exeSha = (Get-FileHash $tmpExe -Algorithm SHA256).Hash.ToLower()

    $before = Get-DirStats $copyDir
    $mergeLog = Join-Path $v24 "corpus\minimization-$t.log"
    $artifactPrefix = "../../../crashes/$t-"
    $mergeArgs = "-merge=1 -rss_limit_mb=2048 -timeout=25 -artifact_prefix=$artifactPrefix minimized input-copy"
    $mrun = Invoke-Native -Exe $tmpExe -Arguments $mergeArgs -WorkingDir $tbase -TimeoutMs 300000
    $after = Get-DirStats $minDir
    Set-Content -Path $mergeLog -Value ("=== libFuzzer -merge=1 minimization target=$t exe_sha256=$exeSha before_files=$($before.files) before_bytes=$($before.bytes) after_files=$($after.files) after_bytes=$($after.bytes) exit=$($mrun.exit_code) duration_ms=$($mrun.duration_ms) ===" + "`n" + $mrun.combined) -Encoding UTF8

    # Coverage/feature union before and after, twice each for reproducibility.
    $beforeReps = @(); $afterReps = @()
    for ($r = 1; $r -le 2; $r++) {
        $runB = Invoke-Native -Exe $tmpExe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 input-copy" -WorkingDir $tbase -TimeoutMs 300000
        $beforeReps += [pscustomobject]@{ rep=$r; exit=$runB.exit_code; obs=(Get-CoverageObs -Combined $runB.combined); raw=$runB.combined }
        $runA = Invoke-Native -Exe $tmpExe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 minimized" -WorkingDir $tbase -TimeoutMs 300000
        $afterReps += [pscustomobject]@{ rep=$r; exit=$runA.exit_code; obs=(Get-CoverageObs -Combined $runA.combined); raw=$runA.combined }
    }
    $b0 = $beforeReps[0]; $a0 = $afterReps[0]
    $beforeIdentical = (@($beforeReps | ForEach-Object { "$($_.exit)|$($_.obs.cov)|$($_.obs.ft)" } | Select-Object -Unique)).Count -eq 1
    $afterIdentical = (@($afterReps | ForEach-Object { "$($_.exit)|$($_.obs.cov)|$($_.obs.ft)" } | Select-Object -Unique)).Count -eq 1
    $retains = ($a0.obs.cov -ge $b0.obs.cov -and $a0.obs.ft -ge $b0.obs.ft)
    $ratioFiles = if ($before.files -gt 0) { [math]::Round($after.files / $before.files, 4) } else { 0 }
    $ratioBytes = if ($before.bytes -gt 0) { [math]::Round($after.bytes / $before.bytes, 4) } else { 0 }

    $rec = [pscustomobject]@{
        target = $t
        exe_sha256 = $exeSha
        merge_exit_code = $mrun.exit_code
        merge_duration_ms = $mrun.duration_ms
        before_files = $before.files
        before_bytes = $before.bytes
        after_files = $after.files
        after_bytes = $after.bytes
        file_ratio = $ratioFiles
        byte_ratio = $ratioBytes
        before_cov = $b0.obs.cov
        before_ft = $b0.obs.ft
        after_cov = $a0.obs.cov
        after_ft = $a0.obs.ft
        before_reps_identical = $beforeIdentical
        after_reps_identical = $afterIdentical
        retains_coverage = $retains
        before_counters = $b0.obs.counters
        before_pcs = $b0.obs.pcs
        after_counters = $a0.obs.counters
        after_pcs = $a0.obs.pcs
    }
    $results += $rec
    $logLines.Add(("--- target=$t merge_exit=$($mrun.exit_code) duration_ms=$($mrun.duration_ms) before=$($before.files) files/$($before.bytes) B after=$($after.files) files/$($after.bytes) B before_cov=$($b0.obs.cov) before_ft=$($b0.obs.ft) after_cov=$($a0.obs.cov) after_ft=$($a0.obs.ft) retains=$retains reps_identical=$beforeIdentical/$afterIdentical ---"))
    $logLines.Add($mrun.combined.Trim())
    $logLines.Add("before_rep1_output_tail:")
    $logLines.Add(($b0.raw.Trim() -split "`n" | Select-String -Pattern 'INFO: Loaded|INITED|DONE|files found|seed corpus' | ForEach-Object { $_.Line } | Select-Object -First 8) -join "`n")
    $logLines.Add("after_rep1_output_tail:")
    $logLines.Add(($a0.raw.Trim() -split "`n" | Select-String -Pattern 'INFO: Loaded|INITED|DONE|files found|seed corpus' | ForEach-Object { $_.Line } | Select-Object -First 8) -join "`n")
    $logLines.Add('')
}

$results | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $v24 'corpus\minimization-results.json') -Encoding UTF8
Set-Content -Path (Join-Path $v24 'corpus\minimization-summary.log') -Value $logLines -Encoding UTF8
$results | Format-Table target,merge_exit_code,before_files,before_bytes,after_files,after_bytes,file_ratio,byte_ratio,before_cov,before_ft,after_cov,after_ft,retains_coverage,before_reps_identical,after_reps_identical -AutoSize