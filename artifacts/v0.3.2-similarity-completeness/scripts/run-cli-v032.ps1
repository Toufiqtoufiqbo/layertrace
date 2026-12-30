param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$artifactRoot = Join-Path $Root 'artifacts\v0.3.2-similarity-completeness\cli'
$logDir = Join-Path $artifactRoot 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$scratch = Join-Path $env:TEMP 'layertrace-v032-cli'
if (Test-Path $scratch) { Remove-Item -Recurse -Force $scratch }
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
$fixtures = Join-Path $Root 'artifacts\v0.3.0-similarity-engine\fingerprint-fixtures'
$cases = New-Object System.Collections.Generic.List[object]
$script:logCounter = 0

function Invoke-Cli {
    param([string[]]$CliArgs, [string]$Name)
    $stdoutLines = & $Exe @CliArgs 2> (Join-Path $logDir "$Name.stderr.txt")
    $code = $LASTEXITCODE
    $stdoutText = ($stdoutLines -join "`n")
    $stderrText = Get-Content (Join-Path $logDir "$Name.stderr.txt") -Raw -ErrorAction SilentlyContinue
    if ($null -eq $stderrText) { $stderrText = '' }
    [IO.File]::WriteAllText((Join-Path $logDir "$Name.stdout.txt"), $stdoutText, (New-Object System.Text.UTF8Encoding($false)))
    return [pscustomobject]@{ exit = $code; stdout = $stdoutText; stderr = $stderrText }
}

function Add-Case {
    param([string]$Name, [bool]$Passed, [int]$ExitCode, [int]$ExpectedExit, [string]$Note)
    $cases.Add([pscustomobject]@{
        name = $Name
        passed = $Passed
        exit_code = $ExitCode
        expected_exit_code = $ExpectedExit
        note = $Note
    }) | Out-Null
    Write-Output ("{0}: passed={1} exit={2} expected={3} {4}" -f $Name, $Passed, $ExitCode, $ExpectedExit, $Note)
}

function Copy-Subset {
    param([string]$Target, [string[]]$Names)
    if (Test-Path $Target) { Remove-Item -Recurse -Force $Target }
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    foreach ($n in $Names) { Copy-Item (Join-Path $fixtures $n) (Join-Path $Target $n) -Force }
}

$subsetNames = @(
    'different-sha-a.exe','different-sha-b.exe','identical-a.exe','identical-b.exe',
    'metadata-only-a.exe','metadata-only-b.exe','similar-sections-a.exe','similar-sections-b.exe'
)
$unicodeCorpus = Join-Path $scratch 'corpus with space & unicode-ملف'
Copy-Subset $unicodeCorpus $subsetNames
$staleCorpus = Join-Path $scratch 'stale-corpus'
Copy-Subset $staleCorpus $subsetNames
$deleteCorpus = Join-Path $scratch 'delete-corpus'
Copy-Subset $deleteCorpus $subsetNames
$emptyCorpus = Join-Path $scratch 'empty corpus'
New-Item -ItemType Directory -Force -Path $emptyCorpus | Out-Null

# 1. Fingerprint with spaces/Unicode path.
$unicodeFile = Join-Path $scratch 'copy with spaces & unicode-ملف.exe'
Copy-Item (Join-Path $fixtures 'identical-a.exe') $unicodeFile -Force
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$unicodeFile,'--json') -Name '01_fingerprint_unicode'
$fpOk = $false; $fpNote = ''
try {
    $fp = $r.stdout | ConvertFrom-Json
    $fpOk = ($r.exit -eq 0 -and $fp.fingerprint_version -eq 'layertrace.fingerprint.v2' -and $fp.normalized.content_coverage.status -in @('FULL','SAMPLED','PARTIAL','NONE'))
    $fpNote = "version=$($fp.fingerprint_version) coverage=$($fp.normalized.content_coverage.status)"
} catch { $fpNote = $_.Exception.Message }
Add-Case 'fingerprint_unicode_space_path_json' $fpOk $r.exit 0 $fpNote

# 2. Compare with output/explanation truncation flag.
$cmpFileA = Join-Path $unicodeCorpus 'metadata-only-a.exe'
$cmpFileB = Join-Path $unicodeCorpus 'metadata-only-b.exe'
$r = Invoke-Cli -CliArgs @('similarity','compare',$cmpFileA,$cmpFileB,'--json','--max-explanation-features','2') -Name '02_compare_truncation'
$cmpOk = $false; $cmpNote = ''
try {
    $cmp = $r.stdout | ConvertFrom-Json
    $cmpOk = ($r.exit -eq 0 -and $cmp.fingerprint_version -eq 'layertrace.fingerprint.v2' -and $cmp.overall_score -ne $null -and $null -ne $cmp.content_coverage -and $cmp.feature_lists_truncated -eq $true)
    $cmpNote = "score=$($cmp.overall_score) coverage=$($cmp.content_coverage.status) feature_lists_truncated=$($cmp.feature_lists_truncated)"
} catch { $cmpNote = $_.Exception.Message }
Add-Case 'compare_json_explanation_truncation' $cmpOk $r.exit 0 $cmpNote

# 3. Complete mode display pagination over Unicode/space corpus.
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2') -Name '03_corpus_complete_page1'
$p1 = $null; $completeOk = $false; $completeNote = ''
try {
    $p1 = $r.stdout | ConvertFrom-Json
    $completeOk = ($r.exit -eq 0 -and $p1.search.mode -eq 'COMPLETE' -and $p1.search.complete_search -eq $true -and $p1.search.candidate_pairs_available -eq 28 -and $p1.matches.Count -eq 2 -and $p1.search.display_truncated -eq $true -and $null -ne $p1.search.pagination.next_cursor)
    $completeNote = "candidates=$($p1.search.candidate_pairs_available) shown=$($p1.matches.Count) page=$($p1.search.pagination.page_number) action=$($p1.search.continuation_action)"
} catch { $completeNote = $_.Exception.Message }
Add-Case 'corpus_complete_page1_unicode_space' $completeOk $r.exit 0 $completeNote

# 4. Follow cursor pages until complete; verify 28 unique pairs and 14 pages.
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$pages = 0; $exitSequence = @(); $loopError = ''
if ($null -ne $p1) {
    $cursor = $p1.search.pagination.next_cursor
    $current = $p1
    while ($true) {
        $pages++
        $exitSequence += $r.exit
        foreach ($m in $current.matches) {
            $a = $m.comparison.artifact_a.path; $b = $m.comparison.artifact_b.path
            if ($a -le $b) { $key = "$a|$b" } else { $key = "$b|$a" }
            if (-not $seen.Add($key)) { $loopError = "duplicate $key" }
        }
        if (-not $cursor) { break }
        $r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2','--cursor',$cursor) -Name ("04_corpus_complete_page{0}" -f ($pages+1))
        $current = $r.stdout | ConvertFrom-Json
        $exitSequence += $r.exit
        $cursor = $current.search.pagination.next_cursor
        if ($pages -gt 30) { $loopError = 'page loop exceeded'; break }
    }
}
$pageLoopOk = ($seen.Count -eq 28 -and $pages -eq 14 -and $loopError -eq '')
Add-Case 'corpus_complete_cursor_all_pages' $pageLoopOk 0 0 "unique_pairs=$($seen.Count) pages=$pages err=$loopError"

# 5. Default indexed mode visibility.
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--json','--min-score','0.0','--limit','1000') -Name '05_corpus_indexed_default'
$idxOk = $false; $idxNote = ''
try {
    $idx = $r.stdout | ConvertFrom-Json
    $idxOk = ($r.exit -eq 0 -and $idx.search.mode -eq 'INDEXED' -and $idx.search.candidate_filter_version -eq 'layertrace.candidate-filter.v2' -and $idx.search.candidate_pairs_available -le $idx.search.possible_comparable_pairs -and $idx.search.candidate_filter_reduction -ge 0)
    $idxNote = "candidates=$($idx.search.candidate_pairs_available)/$($idx.search.possible_comparable_pairs) reduction=$($idx.search.candidate_filter_reduction) status=$($idx.search.search_status)"
} catch { $idxNote = $_.Exception.Message }
Add-Case 'corpus_default_indexed_accounting' $idxOk $r.exit 0 $idxNote

# 6. Bounded cap continuation: first pages exit 2, final exit 0, all 28 pairs recovered.
$boundedSeen = New-Object 'System.Collections.Generic.HashSet[string]'
$boundedCursor = $null; $boundedPages = 0; $boundedExits = @(); $boundedOk = $true; $boundedError = ''
while ($true) {
    $args = @('similarity','corpus',$unicodeCorpus,'--json','--mode','bounded','--min-score','0.0','--limit','1000','--max-candidate-pairs','10')
    if ($boundedCursor) { $args += @('--cursor',$boundedCursor) }
    $r = Invoke-Cli -CliArgs $args -Name ("06_corpus_bounded_page{0}" -f ($boundedPages+1))
    try { $page = $r.stdout | ConvertFrom-Json } catch { $boundedError = $_.Exception.Message; break }
    $boundedPages++
    $boundedExits += $r.exit
    foreach ($m in $page.matches) {
        $a = $m.comparison.artifact_a.path; $b = $m.comparison.artifact_b.path
        if ($a -le $b) { $key = "$a|$b" } else { $key = "$b|$a" }
        if (-not $boundedSeen.Add($key)) { $boundedOk = $false; $boundedError = "duplicate $key" }
    }
    $complete = $page.search.complete_search
    if (-not $complete -and $r.exit -ne 2) { $boundedOk = $false; $boundedError = "partial page exit $($r.exit)" }
    if ($complete -and $r.exit -ne 0) { $boundedOk = $false; $boundedError = "final page exit $($r.exit)" }
    if (-not $complete -and -not $page.search.first_unexamined_pair) { $boundedOk = $false; $boundedError = 'missing first_unexamined_pair' }
    if ($complete) { break }
    $boundedCursor = $page.search.pagination.next_cursor
    if (-not $boundedCursor) { $boundedOk = $false; $boundedError = 'missing continuation cursor'; break }
    if ($boundedPages -gt 10) { $boundedOk = $false; $boundedError = 'loop exceeded'; break }
}
$boundedOk = $boundedOk -and ($boundedSeen.Count -eq 28) -and ($boundedPages -eq 3) -and ($boundedExits[0] -eq 2) -and ($boundedExits[1] -eq 2) -and ($boundedExits[2] -eq 0)
Add-Case 'corpus_bounded_cap_continuation_exit_codes' $boundedOk 0 0 "pairs=$($boundedSeen.Count) pages=$boundedPages exits=$($boundedExits -join ',') err=$boundedError"

# 7. Human partial output shows partial/continuation/accounting.
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--mode','bounded','--min-score','0.0','--limit','2','--max-candidate-pairs','5') -Name '07_corpus_human_partial'
$humanOk = ($r.exit -eq 2 -and $r.stdout -match 'search: mode=BOUNDED' -and $r.stdout -match 'search status: PARTIAL' -and $r.stdout -match 'first_unexamined_pair:' -and $r.stdout -match 'next_cursor:' -and $r.stdout -match 'pair_accounting:')
Add-Case 'corpus_human_partial_visibility' $humanOk $r.exit 2 'human shows partial/accounting/first_unexamined_pair/next_cursor'

# 8. Invalid cursor and wrong-mode cursor -> exit 4.
$rPage = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2') -Name '08_cursor_source'
$validCursor = ($rPage.stdout | ConvertFrom-Json).search.pagination.next_cursor
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--mode','complete','--cursor','not-a-cursor') -Name '08_invalid_cursor'
Add-Case 'invalid_cursor_exit_4' ($r.exit -eq 4 -and $r.stderr -match 'invalid similarity cursor') $r.exit 4 $r.stderr.Trim()
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--mode','indexed','--min-score','0.0','--limit','2','--cursor',$validCursor) -Name '08_wrong_mode_cursor'
Add-Case 'cursor_wrong_mode_exit_4' ($r.exit -eq 4 -and $r.stderr -match 'invalid similarity cursor') $r.exit 4 $r.stderr.Trim()

# 9. Stale cursor after file modification and after file deletion.
$rPage = Invoke-Cli -CliArgs @('similarity','corpus',$staleCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2') -Name '09_stale_source'
$staleCursor = ($rPage.stdout | ConvertFrom-Json).search.pagination.next_cursor
[IO.File]::AppendAllText((Join-Path $staleCorpus 'metadata-only-a.exe'), 'X')
$r = Invoke-Cli -CliArgs @('similarity','corpus',$staleCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2','--cursor',$staleCursor) -Name '09_stale_modified'
Add-Case 'stale_cursor_after_modification_exit_4' ($r.exit -eq 4 -and $r.stderr -match 'stale similarity cursor') $r.exit 4 $r.stderr.Trim()

$rPage = Invoke-Cli -CliArgs @('similarity','corpus',$deleteCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2') -Name '09_delete_source'
$deleteCursor = ($rPage.stdout | ConvertFrom-Json).search.pagination.next_cursor
Remove-Item (Join-Path $deleteCorpus 'metadata-only-a.exe') -Force
$r = Invoke-Cli -CliArgs @('similarity','corpus',$deleteCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2','--cursor',$deleteCursor) -Name '09_stale_deleted'
Add-Case 'stale_cursor_after_deletion_exit_4' ($r.exit -eq 4 -and $r.stderr -match 'stale similarity cursor') $r.exit 4 $r.stderr.Trim()

# 10. Empty corpus.
$r = Invoke-Cli -CliArgs @('similarity','corpus',$emptyCorpus,'--json') -Name '10_empty_corpus'
$emptyOk = $false; $emptyNote = ''
try {
    $e = $r.stdout | ConvertFrom-Json
    $emptyOk = ($r.exit -eq 0 -and $e.entries.Count -eq 0 -and $e.search.complete_search -eq $true -and $e.search.search_status -eq 'COMPLETE' -and $e.matches.Count -eq 0)
    $emptyNote = "entries=$($e.entries.Count) status=$($e.search.search_status)"
} catch { $emptyNote = $_.Exception.Message }
Add-Case 'empty_corpus_complete_exit_0' $emptyOk $r.exit 0 $emptyNote

# 11. Unsupported / corrupt / oversized / max-files / timeout.
$textFile = Join-Path $scratch 'notes.txt'
[IO.File]::WriteAllText($textFile, 'plain text not a binary')
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$textFile) -Name '11_unsupported'
Add-Case 'unsupported_input_exit_7' ($r.exit -eq 7 -and $r.stderr -match 'unsupported input') $r.exit 7 $r.stderr.Trim()
$corruptFile = Join-Path $scratch 'corrupt.exe'
$validPeBytes = [IO.File]::ReadAllBytes((Join-Path $fixtures 'identical-a.exe'))
[IO.File]::WriteAllBytes($corruptFile, $validPeBytes[0..143])
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$corruptFile) -Name '11_corrupt'
Add-Case 'corrupt_input_exit_7' ($r.exit -eq 7 -and $r.stderr -match 'malformed') $r.exit 7 $r.stderr.Trim()
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',(Join-Path $fixtures 'identical-a.exe'),'--max-file-size','64') -Name '11_too_large'
Add-Case 'max_file_size_exit_6' ($r.exit -eq 6 -and $r.stderr -match 'over the 64\s+byte limit') $r.exit 6 $r.stderr.Trim()
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--max-files','1') -Name '11_max_files'
Add-Case 'corpus_max_files_exit_6' ($r.exit -eq 6 -and $r.stderr -match 'max_files') $r.exit 6 $r.stderr.Trim()
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--mode','indexed','--timeout-ms','1') -Name '11_timeout'
Add-Case 'corpus_timeout_exit_6' ($r.exit -eq 6 -and $r.stderr -match 'timed out') $r.exit 6 $r.stderr.Trim()

# 12. Locked input / insufficient access (FileShare.None sharing violation).
$lockPath = Join-Path $unicodeCorpus 'identical-a.exe'
$lockStream = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$lockPath) -Name '12_locked_input'
$lockStream.Close(); $lockStream.Dispose()
Add-Case 'locked_input_io_error_exit_1' ($r.exit -eq 1 -and $r.stderr -match 'I/O error') $r.exit 1 $r.stderr.Trim()

# 13. Report partial result exit 2; report legacy document exit 0 with note and graph.
$partialPath = Join-Path $scratch 'partial-result.json'
$r = Invoke-Cli -CliArgs @('similarity','corpus',$unicodeCorpus,'--json','--mode','bounded','--min-score','0.0','--limit','2','--max-candidate-pairs','5','--out',$partialPath) -Name '13_save_partial'
$r = Invoke-Cli -CliArgs @('similarity','report',$partialPath) -Name '13_report_partial'
Add-Case 'report_partial_exit_2' ($r.exit -eq 2 -and $r.stdout -match 'search status: PARTIAL' -and $r.stdout -match 'next_cursor:') $r.exit 2 'saved partial report preserves exit 2 and cursor visibility'
$legacy = Join-Path $Root 'artifacts\v0.3.0-similarity-engine\corpus-manifests\corpus-search-result.json'
$legacyGraph = Join-Path $scratch 'legacy-graph.json'
$r = Invoke-Cli -CliArgs @('similarity','report',$legacy,'--graph-out',$legacyGraph) -Name '13_report_legacy'
Add-Case 'legacy_v030_corpus_report_verifiable_exit_0' ($r.exit -eq 0 -and $r.stdout -match 'legacy result: no V0.3.2 search accounting envelope' -and (Test-Path $legacyGraph)) $r.exit 0 'legacy result readable; graph emitted'

# 14. Partial/full coverage disclosure using a real large sample (read-only).
$largeSample = 'D:\v031-corpus\samples\PE\github_delta_0_25_0_pe.exe'
if (Test-Path $largeSample) {
    $r = Invoke-Cli -CliArgs @('similarity','fingerprint',$largeSample,'--json','--max-content-bytes','1048576') -Name '14_real_large_partial_budget'
    $covOk = $false; $covNote = ''
    try {
        $fp = $r.stdout | ConvertFrom-Json
        $cov = $fp.normalized.content_coverage
        $covOk = ($r.exit -eq 0 -and $cov.status -eq 'PARTIAL' -and $cov.bytes_examined -eq 1048576 -and $cov.unexamined_ranges_count -ge 1 -and $fp.normalized.content_truncated -eq $true)
        $covNote = "status=$($cov.status) examined=$($cov.bytes_examined)/$($cov.bytes_available) unexamined_ranges=$($cov.unexamined_ranges_count)"
    } catch { $covNote = $_.Exception.Message }
    Add-Case 'real_large_file_partial_budget_cli_disclosure' $covOk $r.exit 0 $covNote
    $r = Invoke-Cli -CliArgs @('similarity','compare',$largeSample,$largeSample,'--json','--max-content-bytes','1048576') -Name '14_real_self_compare_partial'
    $cmpCovOk = $false; $cmpCovNote = ''
    try {
        $cmp = $r.stdout | ConvertFrom-Json
        $cmpCovOk = ($r.exit -eq 0 -and $cmp.content_coverage.status -eq 'PARTIAL' -and $cmp.content_coverage.fully_examined_content -eq $false -and $cmp.exact_identity.identical -eq $true)
        $cmpCovNote = "coverage=$($cmp.content_coverage.status) fully_examined=$($cmp.content_coverage.fully_examined_content) content_score=$($cmp.components[3].score)"
    } catch { $cmpCovNote = $_.Exception.Message }
    Add-Case 'real_large_self_compare_partial_coverage_not_full' $cmpCovOk $r.exit 0 $cmpCovNote
}

$allPassed = ($cases | Where-Object { -not $_.passed }).Count -eq 0
$result = [ordered]@{
    schema_version = 'layertrace.v032.cli-reliability.v1'
    executable = $Exe
    executable_sha256 = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    case_count = $cases.Count
    passed_count = ($cases | Where-Object { $_.passed }).Count
    failed_count = ($cases | Where-Object { -not $_.passed }).Count
    all_passed = $allPassed
    exit_code_policy = @{
        '0' = 'success (complete search or explicit display page of a complete search; user-requested display pagination has next_cursor)'
        '1' = 'general error / I/O / overwrite refusal'
        '2' = 'valid partial search result with unexamined candidate pairs or time budget; next_cursor or partial status always explicit'
        '4' = 'invalid or stale cursor / invalid saved result'
        '6' = 'resource limit or timeout error'
        '7' = 'unsupported or malformed input'
    }
    cases = $cases
}
$result | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $artifactRoot 'cli-reliability-v032.json') -Encoding UTF8
Write-Output ("CLI SUMMARY: cases={0} passed={1} failed={2} all_passed={3}" -f $cases.Count, $result.passed_count, $result.failed_count, $allPassed)
if (-not $allPassed) { exit 2 }
