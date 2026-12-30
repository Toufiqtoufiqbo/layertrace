param([string]$Root = (Get-Location).Path)
$ErrorActionPreference = 'Stop'
$v24 = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity'
$minRoot = Join-Path $v24 'corpus\minimization'
$tmpRoot = 'C:\Users\Rahim\AppData\Local\Temp\opencode'
$targets = 'pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph'
function Invoke-Native {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe; $psi.Arguments = $Arguments; $psi.WorkingDirectory = $WorkingDir
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    [void]$p.Start()
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    return [pscustomobject]@{ exit = [int]$p.ExitCode; combined = ($o.Result + "`n" + $e.Result) }
}
function Get-Obs([string]$txt) {
    $cov = $null; $ft = $null
    if ($txt -match '#\d+\s+INITED cov: (\d+) ft: (\d+)') { $cov = [int]$Matches[1]; $ft = [int]$Matches[2] }
    return [pscustomobject]@{ cov = $cov; ft = $ft }
}
$results = @()
foreach ($t in $targets) {
    $tmpExe = Join-Path $tmpRoot "v24-min-$t.exe"
    if (-not (Test-Path $tmpExe)) { throw "Missing $tmpExe" }
    $base = Join-Path $minRoot $t
    $rec = [ordered]@{ target = $t; reps = 5; before = @(); after = @() }
    foreach ($kind in 'input-copy','minimized') {
        for ($r = 1; $r -le 5; $r++) {
            $run = Invoke-Native -Exe $tmpExe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 $kind" -WorkingDir $base
            $obs = Get-Obs $run.combined
            $entry = [pscustomobject]@{ rep = $r; exit = $run.exit; cov = $obs.cov; ft = $obs.ft }
            if ($kind -eq 'input-copy') { $rec.before += $entry } else { $rec.after += $entry }
        }
    }
    $bc = @($rec.before | ForEach-Object { $_.cov }); $bf = @($rec.before | ForEach-Object { $_.ft })
    $ac = @($rec.after | ForEach-Object { $_.cov }); $af = @($rec.after | ForEach-Object { $_.ft })
    $rec.before_cov_min = ($bc | Measure-Object -Minimum).Minimum; $rec.before_cov_max = ($bc | Measure-Object -Maximum).Maximum
    $rec.before_ft_min = ($bf | Measure-Object -Minimum).Minimum; $rec.before_ft_max = ($bf | Measure-Object -Maximum).Maximum
    $rec.after_cov_min = ($ac | Measure-Object -Minimum).Minimum; $rec.after_cov_max = ($ac | Measure-Object -Maximum).Maximum
    $rec.after_ft_min = ($af | Measure-Object -Minimum).Minimum; $rec.after_ft_max = ($af | Measure-Object -Maximum).Maximum
    $rec.cov_ranges_overlap_or_after_higher = ($rec.after_cov_max -ge $rec.before_cov_max)
    $rec.ft_within_observed_jitter = (($rec.after_ft_max -ge $rec.before_ft_min) -and ($rec.after_ft_min -le $rec.before_ft_max))
    $results += [pscustomobject]$rec
}
$results | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $v24 'corpus\minimization-ranges.json') -Encoding UTF8
$lines = @('=== 5-repetition corpus coverage ranges (before input-copy vs after minimized copy) ===', "captured=$(Get-Date -Format o)")
foreach ($r in $results) {
    $lines += ("{0}: before cov {1}-{2} ft {3}-{4} | minimized cov {5}-{6} ft {7}-{8} | all_exit0={9}" -f $r.target, $r.before_cov_min, $r.before_cov_max, $r.before_ft_min, $r.before_ft_max, $r.after_cov_min, $r.after_cov_max, $r.after_ft_min, $r.after_ft_max, (@($r.before + $r.after | Where-Object { $_.exit -ne 0 }).Count -eq 0))
    $lines += ("  before_cov=[{0}] before_ft=[{1}] after_cov=[{2}] after_ft=[{3}]" -f (($r.before | ForEach-Object { $_.cov }) -join ','), (($r.before | ForEach-Object { $_.ft }) -join ','), (($r.after | ForEach-Object { $_.cov }) -join ','), (($r.after | ForEach-Object { $_.ft }) -join ','))
}
Set-Content -Path (Join-Path $v24 'corpus\minimization-ranges.log') -Value $lines -Encoding UTF8
Get-Content (Join-Path $v24 'corpus\minimization-ranges.log')