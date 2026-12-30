param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$deepRoot = Join-Path $Root 'artifacts\v0.2.5-coverage-verification\deep-fuzz'
$targets = @('pe','elf','macho','zip_consistency','layer-engine','report_parsing','graph')
$rows = @()
foreach ($t in $targets) {
    $log = Join-Path $deepRoot "$t\raw-stderr.log"
    if (-not (Test-Path $log)) { continue }
    $lines = Get-Content $log
    $doneExec = 0
    $initedCov = ''; $initedFt = ''; $doneCov = ''; $doneFt = ''
    $newLines = @()
    $warnings = @{}
    foreach ($line in $lines) {
        if ($line -match '#\d+\s+INITED cov: (\d+) ft: (\d+)') { $initedCov = $Matches[1]; $initedFt = $Matches[2] }
        if ($line -match '#(\d+)\s+DONE\s+cov: (\d+) ft: (\d+)') { $doneExec = [long]$Matches[1]; $doneCov = $Matches[2]; $doneFt = $Matches[3] }
        if ($line -match '^#(\d+)\s+NEW\s') { $newLines += [pscustomobject]@{ exec=[long]$Matches[1]; cov=if ($line -match 'cov: (\d+)') { $Matches[1] } else { '' }; ft=if ($line -match 'ft: (\d+)') { $Matches[1] } else { '' } } }
        if ($line -match '^WARNING: (.+)$') { $w = $Matches[1]; if (-not $warnings.ContainsKey($w)) { $warnings[$w] = 0 }; $warnings[$w]++ }
    }
    # quartile counts of NEW lines
    $q = @(0,0,0,0)
    $lastNewExec = 0
    foreach ($n in $newLines) {
        if ($n.exec -gt $lastNewExec) { $lastNewExec = $n.exec }
        if ($doneExec -gt 0) {
            $idx = [Math]::Min(3, [int](($n.exec / [double]$doneExec) * 4))
            $q[$idx]++
        }
    }
    $lastPct = if ($doneExec -gt 0) { [math]::Round(100.0 * $lastNewExec / $doneExec, 1) } else { 0 }
    $rows += [pscustomobject]@{
        target=$t; done_executions=$doneExec; inited_cov=$initedCov; inited_ft=$initedFt; done_cov=$doneCov; done_ft=$doneFt
        new_lines=$newLines.Count; new_lines_by_quartile=($q -join '/'); last_new_exec=$lastNewExec; last_new_pct_of_run=$lastPct
        warnings=($warnings.GetEnumerator() | ForEach-Object { "$($_.Key) x$($_.Value)" })
    }
    Write-Output "target=$t exec=$doneExec cov=$initedCov->$doneCov ft=$initedFt->$doneFt NEW_lines=$($newLines.Count) quartiles=$($q -join '/') last_new_at=$lastPct%"
}
$rows | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $deepRoot 'deep-fuzz-analysis.json') -Encoding UTF8
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Deep-Fuzz Log Analysis')
$md.Add('')
$md.Add('| Target | Executions | Init cov / ft | Final cov / ft | NEW lines | NEW lines by exec quartile (Q1/Q2/Q3/Q4) | Last NEW at % of run | Warnings |')
$md.Add('|---|---:|---|---|---:|---|---:|---|')
foreach ($r in $rows) {
    $md.Add("| $($r.target) | $($r.done_executions) | $($r.inited_cov) / $($r.inited_ft) | $($r.done_cov) / $($r.done_ft) | $($r.new_lines) | $($r.new_lines_by_quartile) | $($r.last_new_pct_of_run)% | $($r.warnings -join '; ') |")
}
$md | Set-Content (Join-Path $deepRoot 'deep-fuzz-analysis.md') -Encoding UTF8
