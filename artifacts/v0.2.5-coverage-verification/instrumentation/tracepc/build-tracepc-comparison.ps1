param(
    [string]$Here = (Split-Path -Parent $MyInvocation.MyCommand.Path)
)
$ErrorActionPreference = 'Stop'
Set-Location $Here
$patched = Get-Content (Join-Path $Here 'tracepc-results.json') -Raw | ConvertFrom-Json
$orig = Get-Content (Join-Path $Here 'original-results.json') -Raw | ConvertFrom-Json
$pMap = @{}; foreach ($x in $patched) { $pMap[$x.name] = $x }
$oMap = @{}; foreach ($x in $orig) { $oMap[$x.name] = $x }
$names = @($patched | ForEach-Object { $_.name })
$rows = @()
foreach ($n in $names) {
    $p = $pMap[$n]; $o = $oMap[$n]
    $sameExit = if ($o) { $p.exit_code -eq $o.exit_code } else { $null }
    $sameCov = if ($o) { "$($p.cov)" -eq "$($o.cov)" } else { $null }
    $sameFt = if ($o) { "$($p.ft)" -eq "$($o.ft)" } else { $null }
    $note = ''
    if ($p.name -like 'diff1_*' -or $p.name -like 'diff2_*' -or $p.name -like 'diff3_*') {
        $note = if ($p.name -like '*tail*') { 'patched trims tail; tail-only counters produce no coverage; original rejected (PC_TABLE_SIZE_MISMATCH)' }
                else { 'patched trims 1-3 tail bytes and runs; original rejected (PC_TABLE_SIZE_MISMATCH)' }
    } elseif ($p.name -eq 'diff4_all' -or $p.name -eq 'deficit1_all' -or $p.name -eq 'two_modules_excess1_all') {
        $note = 'both reject with PC_TABLE_SIZE_MISMATCH (exit 1); trimming limited to single module/table and excess 1-3'
    } elseif ($p.name -like 'page_split_excess3_safe*') {
        $note = 'patched trims 3 bytes from last region which still has >=3 bytes; safe'
    } elseif ($p.name -like 'page_split_excess3_underflow*') {
        $note = 'INVALID synthetic layout: excess 3 > last region size 1; trim moves last region Stop below Start; see observed result'
    } elseif ($p.name -eq 'invalid_range') {
        $note = 'both crash with access violation (Start > Stop via direct callback); not reachable via valid linker layout'
    } elseif ($p.name -like 'two_modules_one_table*' -or $p.name -like 'two_tables_one_module*') {
        $note = 'both assert at FuzzerTracePC.cpp:195 (exit 77 + libFuzzer deadly signal artifact); pre-existing invariant'
    } elseif ($p.name -eq 'two_modules_exact_all') {
        $note = '2 modules + 2 PC tables works; exact count'
    } elseif ($p.name -like 'two_modules_excess1*') {
        $note = 'multi-module excess is not trimmed; rejected'
    } elseif ($p.name -like 'unaligned*' -or $p.name -like 'page_split_all*' -or $p.name -like 'diff0*' -or $p.name -like 'pcs_only*' -or $p.name -like 'counters_only*' -or $p.name -like 'empty*') {
        $note = 'patched and original behavior equivalent (no trimming triggered / no counters)'
    }
    $rows += [pscustomobject]@{
        case=$n
        patched_exit=$p.exit_code; patched_cov=$p.cov; patched_ft=$p.ft; patched_error=$p.error
        original_exit=if ($o) { $o.exit_code } else { 'NOT_RUN' }
        original_cov=if ($o) { $o.cov } else { '' }
        original_ft=if ($o) { $o.ft } else { '' }
        original_error=if ($o) { $o.error } else { '' }
        same_exit=$sameExit; same_cov=$sameCov; same_ft=$sameFt
        note=$note
    }
}
$rows | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $Here 'tracepc-comparison.json') -Encoding UTF8
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 TracePC Original vs Patched Runtime Comparison')
$md.Add('')
$md.Add('Original: `FuzzerTracePC.cpp.orig` compiled from `FuzzerTracePC.cpp.orig` into a copied archive (original libFuzzer archive untouched). Patched: V0.2.3 local archive with 1-3-byte tail trim in `PrintModuleInfo`. Both linked against the same isolated harness; `-runs=1 -seed=1 -rss_limit_mb=2048`.')
$md.Add('')
$md.Add('| Case | Patched exit / cov / ft / error | Original exit / cov / ft / error | Same exit / cov / ft | Note |')
$md.Add('|---|---|---|---|---|')
foreach ($r in $rows) {
    $p = "$($r.patched_exit) / $($r.patched_cov) / $($r.patched_ft) / $($r.patched_error)"
    $o = "$($r.original_exit) / $($r.original_cov) / $($r.original_ft) / $($r.original_error)"
    $md.Add("| $($r.case) | $p | $o | $($r.same_exit) / $($r.same_cov) / $($r.same_ft) | $($r.note) |")
}
$md | Set-Content (Join-Path $Here 'tracepc-comparison.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }

