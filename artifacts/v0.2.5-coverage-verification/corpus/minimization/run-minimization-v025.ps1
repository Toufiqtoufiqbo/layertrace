param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string[]]$Targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph'),
    [string]$WorkRoot = 'D:\v25work\minimization'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$outDir = Join-Path $v25 'corpus\minimization'
$binDir = Join-Path (Split-Path -Parent $WorkRoot) 'bin'
New-Item -ItemType Directory -Force -Path $outDir, $WorkRoot, $binDir | Out-Null

function Invoke-Native {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir, [int]$TimeoutMs = 600000)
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
    $exitCode = if ($timedOut) { -999 } else { [int]$p.ExitCode }
    return [pscustomobject]@{ exit_code = $exitCode; timed_out = $timedOut; duration_ms = [math]::Round($sw.Elapsed.TotalMilliseconds,1); stdout = $stdout; stderr = $stderr; combined = ($stdout + "`n" + $stderr) }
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
$logLines.Add('=== V0.2.5 Corpus Minimization on Copies (libFuzzer -merge=1 fallback) ===')
$logLines.Add("captured=$(Get-Date -Format o)")
$logLines.Add('Fallback note: direct `cargo fuzz cmin` on this workspace path fails because libFuzzer merge child command lines are not quoted for paths with spaces (see `../cmin-shortpath-test/` for the short-path workspace validation). This script runs the same underlying libFuzzer `-merge=1` operation on disposable copies in a no-space work directory with a no-space copy of each built binary and relative paths.')
$logLines.Add('')

foreach ($t in $Targets) {
    $src = Join-Path $v25 "deep-fuzz\$t\corpus"
    if (-not (Test-Path $src)) { throw "Missing deep-fuzz corpus for ${t}: $src" }
    $tbase = Join-Path $WorkRoot $t
    if (Test-Path $tbase) { Remove-Item $tbase -Recurse -Force }
    $copyDir = Join-Path $tbase 'input-copy'
    $minDir = Join-Path $tbase 'minimized'
    $artDir = Join-Path $tbase 'artifacts'
    New-Item -ItemType Directory -Force -Path $copyDir, $minDir, $artDir | Out-Null
    $null = & robocopy.exe $src $copyDir /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
    if ($LASTEXITCODE -ge 8) { throw "robocopy copy failed for $t exit=$LASTEXITCODE" }
    $srcBefore = Get-DirStats $src
    $copyBefore = Get-DirStats $copyDir
    if ($srcBefore.files -ne $copyBefore.files -or $srcBefore.bytes -ne $copyBefore.bytes) {
        throw "Copy mismatch for ${t}: src=$($srcBefore.files)/$($srcBefore.bytes) copy=$($copyBefore.files)/$($copyBefore.bytes)"
    }
    $srcManifest = Join-Path $v25 "deep-fuzz\$t\corpus-manifest.sha256"
    $manifestHashBefore = if (Test-Path $srcManifest) { (Get-FileHash $srcManifest -Algorithm SHA256).Hash.ToLower() } else { 'NONE' }

    $exe = Join-Path $Root "fuzz\target\x86_64-pc-windows-gnu\release\$t.exe"
    $tmpExe = Join-Path $binDir "v25-min-$t.exe"
    Copy-Item $exe $tmpExe -Force
    $exeSha = (Get-FileHash $tmpExe -Algorithm SHA256).Hash.ToLower()

    $before = Get-DirStats $copyDir
    $mergeArgs = "-merge=1 -rss_limit_mb=2048 -timeout=25 -artifact_prefix=artifacts/$t- minimized input-copy"
    $mrun = Invoke-Native -Exe $tmpExe -Arguments $mergeArgs -WorkingDir $tbase -TimeoutMs 900000
    $after = Get-DirStats $minDir
    $mergeLog = Join-Path $outDir "merge-$t.log"
    Set-Content -Path $mergeLog -Value ("=== libFuzzer -merge=1 minimization target=$t exe_sha256=$exeSha workdir=$tbase before_files=$($before.files) before_bytes=$($before.bytes) after_files=$($after.files) after_bytes=$($after.bytes) exit=$($mrun.exit_code) timed_out=$($mrun.timed_out) duration_ms=$($mrun.duration_ms) ===" + "`n" + $mrun.combined) -Encoding UTF8

    # Manifest of minimized copy (evidence only; working copy remains on D:)
    $minLines = New-Object System.Collections.Generic.List[string]
    Get-ChildItem $minDir -File | Sort-Object Name | ForEach-Object {
        $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $minLines.Add("$h  $($_.Name)")
    }
    $minLines | Set-Content (Join-Path $outDir "minimized-$t.sha256") -Encoding ASCII

    # Coverage/feature union before and after, 2 reps each, same exe and relative paths
    $beforeReps = @(); $afterReps = @()
    $covLog = New-Object System.Collections.Generic.List[string]
    $covLog.Add("=== coverage retention target=$t exe_sha256=$exeSha ===")
    for ($r = 1; $r -le 2; $r++) {
        $runB = Invoke-Native -Exe $tmpExe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -shuffle=0 -print_final_stats=1 input-copy" -WorkingDir $tbase -TimeoutMs 900000
        $obsB = Get-CoverageObs -Combined $runB.combined
        $beforeReps += [pscustomobject]@{ rep=$r; exit=$runB.exit_code; timed_out=$runB.timed_out; duration_ms=$runB.duration_ms; obs=$obsB }
        $covLog.Add("--- before rep=$r exit=$($runB.exit_code) duration_ms=$($runB.duration_ms) cov=$($obsB.cov) ft=$($obsB.ft) counters=$($obsB.counters) pcs=$($obsB.pcs) ---")
        $covLog.Add($runB.combined.Trim())
        $runA = Invoke-Native -Exe $tmpExe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -shuffle=0 -print_final_stats=1 minimized" -WorkingDir $tbase -TimeoutMs 900000
        $obsA = Get-CoverageObs -Combined $runA.combined
        $afterReps += [pscustomobject]@{ rep=$r; exit=$runA.exit_code; timed_out=$runA.timed_out; duration_ms=$runA.duration_ms; obs=$obsA }
        $covLog.Add("--- after rep=$r exit=$($runA.exit_code) duration_ms=$($runA.duration_ms) cov=$($obsA.cov) ft=$($obsA.ft) counters=$($obsA.counters) pcs=$($obsA.pcs) ---")
        $covLog.Add($runA.combined.Trim())
    }
    Set-Content -Path (Join-Path $outDir "coverage-$t.log") -Value $covLog -Encoding UTF8

    $beforeCov = @($beforeReps | ForEach-Object { $_.obs.cov })
    $beforeFt = @($beforeReps | ForEach-Object { $_.obs.ft })
    $afterCov = @($afterReps | ForEach-Object { $_.obs.cov })
    $afterFt = @($afterReps | ForEach-Object { $_.obs.ft })
    $bCovMin = ($beforeCov | Measure-Object -Minimum).Minimum; $bCovMax = ($beforeCov | Measure-Object -Maximum).Maximum
    $bFtMin = ($beforeFt | Measure-Object -Minimum).Minimum; $bFtMax = ($beforeFt | Measure-Object -Maximum).Maximum
    $aCovMin = ($afterCov | Measure-Object -Minimum).Minimum; $aCovMax = ($afterCov | Measure-Object -Maximum).Maximum
    $aFtMin = ($afterFt | Measure-Object -Minimum).Minimum; $aFtMax = ($afterFt | Measure-Object -Maximum).Maximum
    $pcExact = ($aCovMin -eq $bCovMin -and $aCovMax -eq $bCovMax)
    $pcRetained = ($aCovMin -ge $bCovMin)
    $ftRetained = ($aFtMin -ge $bFtMin)
    $beforeIdentical = (@($beforeReps | ForEach-Object { "$($_.exit)|$($_.obs.cov)|$($_.obs.ft)" } | Select-Object -Unique)).Count -eq 1
    $afterIdentical = (@($afterReps | ForEach-Object { "$($_.exit)|$($_.obs.cov)|$($_.obs.ft)" } | Select-Object -Unique)).Count -eq 1
    $ratioFiles = if ($before.files -gt 0) { [math]::Round($after.files / $before.files, 4) } else { 0 }
    $ratioBytes = if ($before.bytes -gt 0) { [math]::Round($after.bytes / $before.bytes, 4) } else { 0 }

    $inputCopyAfter = Get-DirStats $copyDir
    $srcAfter = Get-DirStats $src
    $manifestHashAfter = if (Test-Path $srcManifest) { (Get-FileHash $srcManifest -Algorithm SHA256).Hash.ToLower() } else { 'NONE' }
    $preserved = ($srcBefore.files -eq $srcAfter.files -and $srcBefore.bytes -eq $srcAfter.bytes -and $manifestHashBefore -eq $manifestHashAfter)
    $copyPreserved = ($inputCopyAfter.files -eq $copyBefore.files -and $inputCopyAfter.bytes -eq $copyBefore.bytes)

    $rec = [pscustomobject]@{
        target = $t
        exe_sha256 = $exeSha
        workdir = $tbase
        merge_exit_code = $mrun.exit_code
        merge_timed_out = $mrun.timed_out
        merge_duration_ms = $mrun.duration_ms
        before_files = $before.files
        before_bytes = $before.bytes
        after_files = $after.files
        after_bytes = $after.bytes
        file_ratio = $ratioFiles
        byte_ratio = $ratioBytes
        before_cov_range = "$bCovMin..$bCovMax"
        before_ft_range = "$bFtMin..$bFtMax"
        after_cov_range = "$aCovMin..$aCovMax"
        after_ft_range = "$aFtMin..$aFtMax"
        before_cov_min = $bCovMin; before_cov_max = $bCovMax; after_cov_min = $aCovMin; after_cov_max = $aCovMax
        before_ft_min = $bFtMin; before_ft_max = $bFtMax; after_ft_min = $aFtMin; after_ft_max = $aFtMax
        before_reps_identical = $beforeIdentical
        after_reps_identical = $afterIdentical
        pc_coverage_exact = $pcExact
        pc_coverage_retained = $pcRetained
        feature_coverage_retained = $ftRetained
        before_counters = $beforeReps[0].obs.counters
        before_pcs = $beforeReps[0].obs.pcs
        after_counters = $afterReps[0].obs.counters
        after_pcs = $afterReps[0].obs.pcs
        source_deep_corpus_preserved = $preserved
        input_copy_preserved = $copyPreserved
    }
    $results += $rec
    $logLines.Add(("--- target=$t merge_exit=$($mrun.exit_code) timed_out=$($mrun.timed_out) duration_ms=$($mrun.duration_ms) before=$($before.files) files/$($before.bytes) B after=$($after.files) files/$($after.bytes) B before_cov=$bCovMin..$bCovMax before_ft=$bFtMin..$bFtMax after_cov=$aCovMin..$aCovMax after_ft=$aFtMin..$aFtMax pc_exact=$pcExact pc_retained=$pcRetained ft_retained=$ftRetained source_preserved=$preserved copy_preserved=$copyPreserved ---"))
    $logLines.Add($mrun.combined.Trim())
    $logLines.Add('')
    Write-Output "target=$t merge_exit=$($mrun.exit_code) dur=$($mrun.duration_ms)ms before=$($before.files)/$($before.bytes) after=$($after.files)/$($after.bytes) cov=[$bCovMin..$bCovMax]->[$aCovMin..$aCovMax] ft=[$bFtMin..$bFtMax]->[$aFtMin..$aFtMax] pc_exact=$pcExact source_preserved=$preserved"
}

$results | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $outDir 'minimization-results.json') -Encoding UTF8
Set-Content -Path (Join-Path $outDir 'minimization-summary.log') -Value $logLines -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Corpus Minimization (on copies)')
$md.Add('')
$md.Add('Fallback operation: libFuzzer `-merge=1` using a no-space copy of each target binary under `D:\v25work\bin\` and disposable corpus copies under `D:\v25work\minimization\<target>\` (`input-copy` = copy of `deep-fuzz/<target>/corpus`, `minimized` = merge output). Logs and manifests are under `corpus/minimization/`; the source deep-fuzz corpora and all original/V0.2.4 corpora were never modified or replaced.')
$md.Add('')
$md.Add('| Target | Merge exit | Before files / bytes | Minimized files / bytes | File ratio | Byte ratio | Cov before (2 reps) | Cov after (2 reps) | Ft before (2 reps) | Ft after (2 reps) | PC exact | Source preserved | Input copy preserved |')
$md.Add('|---|---:|---|---|---:|---:|---|---|---|---|---|---|---|')
foreach ($r in $results) {
    $md.Add("| $($r.target) | $($r.merge_exit_code) | $($r.before_files) / $($r.before_bytes) | $($r.after_files) / $($r.after_bytes) | $($r.file_ratio) | $($r.byte_ratio) | $($r.before_cov_range) | $($r.after_cov_range) | $($r.before_ft_range) | $($r.after_ft_range) | $($r.pc_coverage_exact) | $($r.source_deep_corpus_preserved) | $($r.input_copy_preserved) |")
}
$md.Add('')
$md.Add('Notes: `-runs=0 -seed=1 -shuffle=0` coverage/feature observations can vary slightly for large corpora; both before and after are reported as 2-rep ranges. `PC exact` means the entire observed PC-coverage range was unchanged; feature counts may differ within the observed jitter range. Minimized copies remain on `D:` as working artifacts and were not substituted for any corpus.')
$md | Set-Content (Join-Path $outDir 'minimization-summary.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
