param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$binDir = Join-Path $v26 'fuzz-regression\build-target\x86_64-pc-windows-gnu\release'
$outRoot = Join-Path $v26 'reproducibility\hardened-replay'
$targets = @('pe','zip_consistency','layer-engine','report_parsing','graph')
$v24 = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity'
$reps = 3
New-Item -ItemType Directory -Force -Path $outRoot | Out-Null
$results = @()
$log = New-Object System.Collections.Generic.List[string]
$log.Add('=== V0.2.6 Hardened Runtime / Target Replay Determinism Probes ===')
$log.Add("captured=$(Get-Date -Format o)")
$log.Add("method=fixed binary/V0.2.4 extended-corpus copy/environment, -runs=0 -seed=1 -shuffle=0, $reps separate processes and output dirs per target")
$log.Add('')
foreach ($t in $targets) {
  $exe = Join-Path $binDir "$t.exe"
  $src = Join-Path $v24 "fuzz\$t\corpus"
  $exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
  $runs = @()
  for ($rep = 1; $rep -le $reps; $rep++) {
    $rdir = Join-Path $outRoot "$t\rep-$rep"
    if (Test-Path $rdir) { throw "Refusing to reuse replay dir: $rdir" }
    $corpus = Join-Path $rdir 'corpus'
    New-Item -ItemType Directory -Force -Path $corpus | Out-Null
    $null = & robocopy.exe $src $corpus /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed $t rep $rep" }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = "-runs=0 -seed=1 -shuffle=0 -rss_limit_mb=2048 -timeout=25 -print_final_stats=1 `"$corpus`""
    $psi.WorkingDirectory = $rdir
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); [void]$p.Start(); $oTask=$p.StandardOutput.ReadToEndAsync(); $eTask=$p.StandardError.ReadToEndAsync()
    $timedOut = -not $p.WaitForExit(300000)
    if ($timedOut) { try { $p.Kill() } catch {} }
    $o=$oTask.Result; $e=$eTask.Result; $sw.Stop(); $ec = if ($timedOut) { -999 } else { [int]$p.ExitCode }
    $combined = $o + "`n" + $e
    Set-Content (Join-Path $rdir 'run.log') -Value $combined -Encoding UTF8
    $cov = ''; $ft = ''; $corp = ''
    if ($combined -match 'INITED cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)') { $cov=$Matches[1]; $ft=$Matches[2]; $corp="$($Matches[3])/$($Matches[4])" }
    $doneCov=''; $doneFt=''; if ($combined -match 'DONE\s+cov: (\d+) ft: (\d+)') { $doneCov=$Matches[1]; $doneFt=$Matches[2] }
    $counters=''; if ($combined -match '\((\d+) inline 8-bit counters\)') { $counters=$Matches[1] }
    $pcs=''; if ($combined -match '\((\d+) PCs\)') { $pcs=$Matches[1] }
    $extra='0'; if ($combined -match 'INFO:\s+(\d+) Extra Counters') { $extra=$Matches[1] }
    $runs += [pscustomobject]@{ rep=$rep; exit_code=$ec; timed_out=$timed_out; duration_s=[math]::Round($sw.Elapsed.TotalSeconds,2); init_cov=$cov; init_ft=$ft; init_corp=$corp; done_cov=$doneCov; done_ft=$doneFt; counters=$counters; pcs=$pcs; extra=$extra; binary_sha256=$exeHash; corpus_dir=$corpus }
    Write-Output "target=$t rep=$rep exit=$ec duration=$([math]::Round($sw.Elapsed.TotalSeconds,2))s cov=$cov ft=$ft corp=$corp counters=$counters pcs=$pcs extra=$extra"
  }
  $covSet = @($runs | ForEach-Object { $_.init_cov } | Select-Object -Unique)
  $ftSet = @($runs | ForEach-Object { $_.init_ft } | Select-Object -Unique)
  $corpSet = @($runs | ForEach-Object { $_.init_corp } | Select-Object -Unique)
  $rec = [pscustomobject]@{ target=$t; binary_sha256=$exeHash; reps=$reps; runs=$runs; init_cov_values=($covSet -join '/'); init_ft_values=($ftSet -join '/'); init_corp_values=($corpSet -join '/'); cov_identical=($covSet.Count -eq 1); ft_identical=($ftSet.Count -eq 1); corp_identical=($corpSet.Count -eq 1) }
  $results += $rec
  $rec | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $outRoot "$t-summary.json") -Encoding UTF8
  $log.Add("TARGET $t cov=[$($covSet -join '/')] ft=[$($ftSet -join '/')] corp=[$($corpSet -join '/')] cov_identical=$($rec.cov_identical) ft_identical=$($rec.ft_identical) corp_identical=$($rec.corp_identical)")
}
$results | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $outRoot 'replay-results.json') -Encoding UTF8
$log | Set-Content (Join-Path $outRoot 'replay-results.log') -Encoding UTF8
