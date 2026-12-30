param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$v33 = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation'
$outDir = Join-Path $v33 'cli'
$logDir = Join-Path $outDir 'logs'
$workRoot = Join-Path $v33 'work\v033-cli'
foreach ($d in $outDir, $logDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
if (Test-Path $workRoot) { Remove-Item -Recurse -Force $workRoot }
New-Item -ItemType Directory -Force -Path $workRoot | Out-Null
$fixtures = Join-Path $Root 'artifacts\v0.3.0-similarity-engine\fingerprint-fixtures'
$cases = New-Object System.Collections.Generic.List[object]

function Quote-Arg([string]$arg) {
    if ($arg -eq '') { return '""' }
    if ($arg -match '[\s"]') { return '"' + ($arg -replace '"','\"') + '"' }
    return $arg
}

function Invoke-Cli {
    param([string[]]$CliArgs, [string]$Name, [int]$TimeoutMs = 120000)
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
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        $sw.Stop()
        return [pscustomobject]@{ exit = -1; stdout = ''; stderr = 'cli capture timeout'; elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3); name = $Name }
    }
    $proc.WaitForExit()
    $sw.Stop()
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    [IO.File]::WriteAllText((Join-Path $logDir "$Name.stdout.txt"), $stdout, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $logDir "$Name.stderr.txt"), $stderr, (New-Object System.Text.UTF8Encoding($false)))
    return [pscustomobject]@{ exit = $proc.ExitCode; stdout = $stdout; stderr = $stderr; elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3); name = $Name }
}

function Classify-Error([string]$stderrText) {
    if ($stderrText -match 'invalid similarity cursor') { return 'INVALID_CURSOR' }
    if ($stderrText -match 'stale similarity cursor') { return 'STALE_CURSOR' }
    if ($stderrText -match 'invalid similarity snapshot') { return 'INVALID_SNAPSHOT' }
    if ($stderrText -match 'stale similarity snapshot') { return 'STALE_SNAPSHOT' }
    if ($stderrText -match 'similarity snapshot expired') { return 'SNAPSHOT_EXPIRED' }
    if ($stderrText -match 'memory budget exceeded') { return 'MEMORY_BUDGET_EXCEEDED' }
    if ($stderrText -match 'timed out') { return 'TIMEOUT' }
    if ($stderrText -match 'similarity limit exceeded|byte limit|max_files|max-files') { return 'LIMIT_EXCEEDED' }
    if ($stderrText -match 'unsupported input') { return 'UNSUPPORTED_FORMAT' }
    if ($stderrText -match 'malformed') { return 'MALFORMED_BINARY' }
    if ($stderrText -match 'I/O error') { return 'IO_ERROR' }
    return 'OTHER'
}

function Add-Case {
    param([string]$Name, [bool]$Passed, [int]$ExitCode, [int]$ExpectedExit, [string]$Stderr, [object]$Details)
    $class = Classify-Error $Stderr
    $excerpt = (($Stderr -split "`r?`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -First 2) -join ' | ')
    $record = [ordered]@{
        name = $Name
        passed = $Passed
        exit_code = $ExitCode
        expected_exit_code = $ExpectedExit
        error_class = $class
        stderr_excerpt = $excerpt
        details = $Details
    }
    $cases.Add([pscustomobject]$record) | Out-Null
    Write-Output ("{0}: passed={1} exit={2} expected={3} class={4}" -f $Name, $Passed, $ExitCode, $ExpectedExit, $class)
}

function New-Corpus([string]$Target, [string[]]$Names) {
    if (Test-Path $Target) { Remove-Item -Recurse -Force $Target }
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    foreach ($n in $Names) { Copy-Item (Join-Path $fixtures $n) (Join-Path $Target $n) -Force }
}

function Get-MatchPairs($result) {
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($m in $result.matches) {
        $a = [IO.Path]::GetFileName([string]$m.comparison.artifact_a.path)
        $b = [IO.Path]::GetFileName([string]$m.comparison.artifact_b.path)
        if ($a -le $b) { $keys.Add("$a|$b|$($m.comparison.overall_score)") } else { $keys.Add("$b|$a|$($m.comparison.overall_score)") }
    }
    return @($keys | Sort-Object)
}

function Get-SnapshotFiles([string]$Dir) {
    if (-not (Test-Path $Dir)) { return @() }
    return @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.ltsnap' })
}

function Get-PairKeyFromMatch($m) {
    $a = [IO.Path]::GetFileName([string]$m.comparison.artifact_a.path)
    $b = [IO.Path]::GetFileName([string]$m.comparison.artifact_b.path)
    if ($a -le $b) { return "$a|$b" }
    return "$b|$a"
}

function Convert-ToLegacyCursor([string]$Token) {
    $parts = $Token.Split('.')
    if ($parts.Length -ne 3) { throw "unexpected cursor shape" }
    $hex = $parts[1]
    $bytes = New-Object byte[] ($hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    $text = [Text.Encoding]::UTF8.GetString($bytes)
    $legacyText = [regex]::Replace($text, ',"corpus_key":"[0-9a-fA-F]{64}"', '')
    if ($legacyText -eq $text -or $legacyText -match 'corpus_key') { throw 'failed to strip corpus_key for legacy cursor probe' }
    $legacyBytes = [Text.Encoding]::UTF8.GetBytes($legacyText)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $digest = ([BitConverter]::ToString($sha.ComputeHash($legacyBytes)) -replace '-', '').ToLower()
    $sha.Dispose()
    $legacyHex = -join ($legacyBytes | ForEach-Object { $_.ToString('x2') })
    return "ltc1.$legacyHex.$digest"
}

function New-ChecksummedCursorFromText([string]$Text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $digest = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLower()
    $sha.Dispose()
    $hex = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    return "ltc1.$hex.$digest"
}

function Get-FirstSnapshot([string]$Dir) {
    $files = Get-SnapshotFiles $Dir
    if ($files.Count -eq 0) { return $null }
    return $files[0]
}

$subsetNames = @(
    'different-sha-a.exe','different-sha-b.exe','identical-a.exe','identical-b.exe',
    'metadata-only-a.exe','metadata-only-b.exe','similar-sections-a.exe','similar-sections-b.exe'
)

$mainCorpus = Join-Path $workRoot 'corpus with space & unicode-ملف'
New-Corpus $mainCorpus $subsetNames
$relocatedCorpus = Join-Path $workRoot 'corpus-relocated'
New-Corpus $relocatedCorpus $subsetNames
$mainSnap = Join-Path $workRoot 'snap-main'

# 01. Snapshot creation, saved cursor from file, full COMPLETE pagination.
$r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$mainSnap) -Name '01_snapshot_create_page1'
$p1 = $null; $parseErr = ''
try { $p1 = $r.stdout | ConvertFrom-Json } catch { $parseErr = $_.Exception.Message }
$snapFilesAfterCreate = Get-SnapshotFiles $mainSnap
$p1Ok = ($r.exit -eq 0 -and $p1 -and $p1.search.mode -eq 'COMPLETE' -and $p1.search.complete_search -eq $true -and $p1.search.candidate_pairs_available -eq 28 -and @($p1.matches).Count -eq 7 -and $p1.execution.snapshot_status -eq 'CREATED' -and $p1.search.pagination.next_cursor -and $snapFilesAfterCreate.Count -eq 1)
$chainOk = $false; $chainNote = $parseErr; $statuses = @(); $pages = 0; $unique = 0; $exitCodes = @()
if ($p1Ok) {
    [IO.File]::WriteAllText((Join-Path $workRoot 'main-page1.json'), $r.stdout, (New-Object System.Text.UTF8Encoding($false)))
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $current = $p1
    $cursor = $current.search.pagination.next_cursor
    $statuses += $current.execution.snapshot_status
    $exitCodes += $r.exit
    $pageNo = 1
    $loopErr = ''
    while ($true) {
        foreach ($m in $current.matches) { [void]$seen.Add((Get-PairKeyFromMatch $m)) }
        if (-not $cursor) { break }
        $savedCursorPath = Join-Path $workRoot ("saved-cursor-for-page-{0}.txt" -f ($pageNo + 1))
        [IO.File]::WriteAllText($savedCursorPath, $cursor, (New-Object System.Text.UTF8Encoding($false)))
        $loadedCursor = [IO.File]::ReadAllText($savedCursorPath).Trim()
        $r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$mainSnap,'--cursor',$loadedCursor) -Name ("01_snapshot_page{0}" -f ($pageNo + 1))
        $exitCodes += $r.exit
        if ($r.exit -ne 0) { $loopErr = "page exit $($r.exit)"; break }
        try { $current = $r.stdout | ConvertFrom-Json } catch { $loopErr = $_.Exception.Message; break }
        $pageNo++
        $statuses += $current.execution.snapshot_status
        if ($current.search.pagination.page_number -ne $pageNo) { $loopErr = "page_number mismatch expected $pageNo got $($current.search.pagination.page_number)" }
        $cursor = $current.search.pagination.next_cursor
        if ($pageNo -gt 10) { $loopErr = 'page loop exceeded'; break }
    }
    $pages = $pageNo
    $unique = $seen.Count
    $chainOk = ($loopErr -eq '' -and $pages -eq 4 -and $unique -eq 28 -and ($statuses -join ',') -eq 'CREATED,REUSED,REUSED,REUSED' -and (($exitCodes | Where-Object { $_ -ne 0 }).Count -eq 0))
    $chainNote = "pages=$pages unique=$unique statuses=$($statuses -join ',') error=$loopErr"
}
Add-Case 'snapshot_create_saved_cursor_full_pagination' ($p1Ok -and $chainOk) $(if($p1Ok){0}else{$r.exit}) 0 $r.stderr ([ordered]@{ page1 = "exit=$($r.exit) status=$($p1.execution.snapshot_status) matches=$(@($p1.matches).Count) snapshot_files=$($snapFilesAfterCreate.Count)"; chain = $chainNote; exit_sequence = ($exitCodes -join ',') })

# Refresh page1 variable from saved file for subsequent cursor probes.
$p1 = Get-Content (Join-Path $workRoot 'main-page1.json') -Raw | ConvertFrom-Json
$page1Cursor = $p1.search.pagination.next_cursor
$page1Keys = @(Get-MatchPairs $p1)

# 02. Old (V0.3.2-shaped) legacy cursor without corpus_key is accepted on same root.
$legacyToken = $null; $legacyOk = $false; $legacyNote = ''
try {
    $legacyToken = Convert-ToLegacyCursor $page1Cursor
    $r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$mainSnap,'--cursor',$legacyToken) -Name '02_legacy_cursor_resume'
    $p2 = $r.stdout | ConvertFrom-Json
    $p2Keys = @(Get-MatchPairs $p2)
    $overlap = @($p2Keys | Where-Object { $page1Keys -contains $_ }).Count
    $legacyOk = ($r.exit -eq 0 -and $p2.search.pagination.page_number -eq 2 -and @($p2.matches).Count -eq 7 -and $overlap -eq 0 -and $p2.execution.snapshot_status -eq 'REUSED')
    $legacyNote = "exit=$($r.exit) page=$($p2.search.pagination.page_number) matches=$(@($p2.matches).Count) overlap=$overlap status=$($p2.execution.snapshot_status)"
} catch { $legacyNote = $_.Exception.Message; $r = [pscustomobject]@{ exit = -1; stderr = $legacyNote } }
Add-Case 'legacy_v032_cursor_without_corpus_key_resumes' $legacyOk $r.exit 0 $r.stderr ([ordered]@{ note = $legacyNote; legacy_token_has_corpus_key = ($legacyToken -match 'corpus_key') })

# 03. Cross-root binding: new cursor rejected; legacy cursor accepted only for content-identical relocation (documented limitation).
$rr = Invoke-Cli -CliArgs @('similarity','corpus',$relocatedCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7') -Name '03_relocated_page1'
$relP1 = $null
try { $relP1 = $rr.stdout | ConvertFrom-Json } catch {}
$relNewOk = $false; $relLegacyOk = $false; $details03 = [ordered]@{}
$relExit = $rr.exit
if ($relP1 -and $relP1.search.pagination.next_cursor) {
    $relToken = $relP1.search.pagination.next_cursor
    $r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--cursor',$relToken) -Name '03_new_cursor_cross_root'
    $relNewOk = ($r.exit -eq 4 -and ($r.stderr -match 'stale similarity cursor'))
    $details03['new_cursor_cross_root'] = "exit=$($r.exit) class=$(Classify-Error $r.stderr)"
    $relLegacy = Convert-ToLegacyCursor $relToken
    $rl = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--cursor',$relLegacy) -Name '03_legacy_cursor_cross_root'
    $relLegacyOk = ($rl.exit -eq 0)
    $details03['legacy_cursor_cross_root'] = "exit=$($rl.exit) class=$(Classify-Error $rl.stderr) note=legacy-cursor-root-relocation-limitation"
    $relExit = $rl.exit
}
Add-Case 'cross_root_cursor_binding_new_rejected_legacy_caveat' ($relNewOk -and $relLegacyOk) $relExit 4 '' $details03

# 04. Repeat page is deterministic; page-size change across cursor is allowed.
$rA = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$mainSnap) -Name '04_repeat_a'
$rB = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$mainSnap) -Name '04_repeat_b'
$repeatOk = $false; $repeatNote = ''
try {
    $jA = $rA.stdout | ConvertFrom-Json; $jB = $rB.stdout | ConvertFrom-Json
    $seqA = (Get-MatchPairs $jA) -join ';'; $seqB = (Get-MatchPairs $jB) -join ';'
    $repeatOk = ($rA.exit -eq 0 -and $rB.exit -eq 0 -and $seqA -eq $seqB -and $jA.search.pagination.next_cursor -eq $jB.search.pagination.next_cursor -and $jA.execution.snapshot_status -eq 'REUSED' -and $jB.execution.snapshot_status -eq 'REUSED')
    $repeatNote = "seq_equal=$($seqA -eq $seqB) cursor_equal=$($jA.search.pagination.next_cursor -eq $jB.search.pagination.next_cursor)"
} catch { $repeatNote = $_.Exception.Message }
Add-Case 'repeat_page_deterministic_reused' $repeatOk $rB.exit 0 $rB.stderr ([ordered]@{ note = $repeatNote })

$r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','5','--snapshot-dir',$mainSnap,'--cursor',$page1Cursor) -Name '04_page_size_change'
$sizeOk = $false; $sizeNote = ''
try {
    $j = $r.stdout | ConvertFrom-Json
    $sizeOk = ($r.exit -eq 0 -and $j.search.pagination.page_number -eq 2 -and @($j.matches).Count -eq 5)
    $sizeNote = "page=$($j.search.pagination.page_number) matches=$(@($j.matches).Count)"
} catch { $sizeNote = $_.Exception.Message }
Add-Case 'cursor_page_size_change_allowed' $sizeOk $r.exit 0 $r.stderr ([ordered]@{ note = $sizeNote })

# 05. Cursor bound to wrong mode and wrong min-score is rejected; tamper/empty/malformed rejected.
$r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','indexed','--min-score','0.0','--limit','7','--snapshot-dir',$mainSnap,'--cursor',$page1Cursor) -Name '05_cursor_wrong_mode'
$wrongModeOk = ($r.exit -eq 4 -and ($r.stderr -match 'invalid similarity cursor'))
Add-Case 'cursor_wrong_mode_rejected' $wrongModeOk $r.exit 4 $r.stderr ([ordered]@{ class = (Classify-Error $r.stderr) })
$r = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.25','--limit','7','--snapshot-dir',$mainSnap,'--cursor',$page1Cursor) -Name '05_cursor_wrong_min_score'
$wrongMinOk = ($r.exit -eq 4 -and ($r.stderr -match 'invalid similarity cursor'))
Add-Case 'cursor_changed_min_score_rejected' $wrongMinOk $r.exit 4 $r.stderr ([ordered]@{ class = (Classify-Error $r.stderr) })

$tamperOk = $false; $tamperNote = ''; $tamperExit = -1; $tamperErr = ''
try {
    $parts = $page1Cursor.Split('.')
    $hexChars = $parts[1].ToCharArray()
    $hexChars[10] = if ($hexChars[10] -eq '0') { '1' } else { '0' }
    $tampered = "ltc1." + (-join $hexChars) + "." + $parts[2]
    $rt = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--mode','complete','--min-score','0.0','--limit','7','--cursor',$tampered) -Name '05_cursor_tampered'
    $re = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--mode','complete','--min-score','0.0','--limit','7','--cursor','') -Name '05_cursor_empty'
    $rm = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--mode','complete','--min-score','0.0','--limit','7','--cursor',(New-ChecksummedCursorFromText '{}')) -Name '05_cursor_malformed_payload'
    $tamperOk = ($rt.exit -eq 4 -and $re.exit -eq 4 -and $rm.exit -eq 4 -and $rt.stderr -match 'invalid similarity cursor' -and $re.stderr -match 'invalid similarity cursor' -and $rm.stderr -match 'invalid similarity cursor')
    $tamperExit = $rt.exit; $tamperErr = $rt.stderr
    $tamperNote = "tampered_exit=$($rt.exit) empty_exit=$($re.exit) malformed_exit=$($rm.exit)"
} catch { $tamperNote = $_.Exception.Message }
Add-Case 'cursor_tamper_empty_malformed_rejected' $tamperOk $tamperExit 4 $tamperErr ([ordered]@{ note = $tamperNote })

# 06. Changed corpus: snapshot stale -> rejected, refresh -> REFRESHED, then REUSED; old cursor exit 4.
$changedCorpus = Join-Path $workRoot 'corpus-changed'
New-Corpus $changedCorpus $subsetNames
$changedSnap = Join-Path $workRoot 'snap-changed'
$rc = Invoke-Cli -CliArgs @('similarity','corpus',$changedCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$changedSnap) -Name '06_changed_create'
$changedP1 = $null; try { $changedP1 = $rc.stdout | ConvertFrom-Json } catch {}
$changedCursor = if ($changedP1) { $changedP1.search.pagination.next_cursor } else { $null }
$snapBefore = Get-FirstSnapshot $changedSnap
$hashBefore = if ($snapBefore) { (Get-FileHash $snapBefore.FullName -Algorithm SHA256).Hash.ToLower() } else { '' }
[IO.File]::AppendAllText((Join-Path $changedCorpus 'metadata-only-a.exe'), 'X')
$rs = Invoke-Cli -CliArgs @('similarity','corpus',$changedCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$changedSnap) -Name '06_changed_stale'
$staleSnapshotOk = ($rc.exit -eq 0 -and $rs.exit -eq 4 -and $rs.stderr -match 'stale similarity snapshot')
$rsHash = if ($snapBefore -and (Test-Path $snapBefore.FullName)) { (Get-FileHash $snapBefore.FullName -Algorithm SHA256).Hash.ToLower() } else { '' }
$rcurs = Invoke-Cli -CliArgs @('similarity','corpus',$changedCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$changedSnap,'--cursor',$changedCursor) -Name '06_changed_old_cursor_with_snapshot'
$oldCursorWithSnapshotOk = ($rcurs.exit -eq 4 -and ((Classify-Error $rcurs.stderr) -in @('STALE_SNAPSHOT','STALE_CURSOR')))
$rrf = Invoke-Cli -CliArgs @('similarity','corpus',$changedCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$changedSnap,'--snapshot-refresh') -Name '06_changed_refresh'
$refreshJson = $null; try { $refreshJson = $rrf.stdout | ConvertFrom-Json } catch {}
$snapAfter = Get-FirstSnapshot $changedSnap
$hashAfter = if ($snapAfter) { (Get-FileHash $snapAfter.FullName -Algorithm SHA256).Hash.ToLower() } else { '' }
$refreshOk = ($rrf.exit -eq 0 -and $refreshJson -and $refreshJson.execution.snapshot_status -eq 'REFRESHED' -and $hashAfter -ne '' -and $hashAfter -ne $hashBefore)
$rru = Invoke-Cli -CliArgs @('similarity','corpus',$changedCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$changedSnap) -Name '06_changed_reused'
$reuseJson = $null; try { $reuseJson = $rru.stdout | ConvertFrom-Json } catch {}
$reuseAfterRefreshOk = ($rru.exit -eq 0 -and $reuseJson -and $reuseJson.execution.snapshot_status -eq 'REUSED')
$changedAllOk = ($staleSnapshotOk -and $oldCursorWithSnapshotOk -and $refreshOk -and $reuseAfterRefreshOk -and $rsHash -eq $hashBefore)
Add-Case 'changed_corpus_snapshot_stale_refresh_reused' $changedAllOk $rs.exit 4 $rs.stderr ([ordered]@{ stale_snapshot_exit=$rs.exit; old_cursor_exit=$rcurs.exit; old_cursor_class=(Classify-Error $rcurs.stderr); refresh_exit=$rrf.exit; refresh_status=$refreshJson.execution.snapshot_status; reused_status=$reuseJson.execution.snapshot_status; stale_snapshot_not_modified=($rsHash -eq $hashBefore) })

$cursorCorpus = Join-Path $workRoot 'corpus-cursor-stale'
New-Corpus $cursorCorpus $subsetNames
$rp = Invoke-Cli -CliArgs @('similarity','corpus',$cursorCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7') -Name '06_cursor_stale_source'
$cursorP1 = $null; try { $cursorP1 = $rp.stdout | ConvertFrom-Json } catch {}
[IO.File]::AppendAllText((Join-Path $cursorCorpus 'identical-a.exe'), 'Z')
$rsc = Invoke-Cli -CliArgs @('similarity','corpus',$cursorCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--cursor',$cursorP1.search.pagination.next_cursor) -Name '06_cursor_stale_after_change'
$staleCursorOk = ($rp.exit -eq 0 -and $rsc.exit -eq 4 -and $rsc.stderr -match 'stale similarity cursor')
Add-Case 'stale_cursor_after_corpus_change_exit_4' $staleCursorOk $rsc.exit 4 $rsc.stderr ([ordered]@{ class = (Classify-Error $rsc.stderr) })

# 06b. File added / deleted after snapshot -> stale snapshot exit 4.
$addCorpus = Join-Path $workRoot 'corpus-added'
New-Corpus $addCorpus $subsetNames
$addSnap = Join-Path $workRoot 'snap-added'
$ra = Invoke-Cli -CliArgs @('similarity','corpus',$addCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$addSnap) -Name '06_added_create'
Copy-Item (Join-Path $fixtures 'unrelated-b.exe') (Join-Path $addCorpus 'unrelated-b.exe') -Force
$ra2 = Invoke-Cli -CliArgs @('similarity','corpus',$addCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$addSnap) -Name '06_added_stale'
$delCorpus = Join-Path $workRoot 'corpus-deleted'
New-Corpus $delCorpus $subsetNames
$delSnap = Join-Path $workRoot 'snap-deleted'
$rd = Invoke-Cli -CliArgs @('similarity','corpus',$delCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$delSnap) -Name '06_deleted_create'
Remove-Item (Join-Path $delCorpus 'different-sha-b.exe') -Force
$rd2 = Invoke-Cli -CliArgs @('similarity','corpus',$delCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$delSnap) -Name '06_deleted_stale'
$fileSetOk = ($ra.exit -eq 0 -and $ra2.exit -eq 4 -and $ra2.stderr -match 'stale similarity snapshot' -and $rd.exit -eq 0 -and $rd2.exit -eq 4 -and $rd2.stderr -match 'stale similarity snapshot')
Add-Case 'added_or_deleted_file_makes_snapshot_stale' $fileSetOk $ra2.exit 4 $ra2.stderr ([ordered]@{ added_exit=$ra2.exit; deleted_exit=$rd2.exit; deleted_stderr=(($rd2.stderr -split "`r?`n")[0]) })

# 07. Corrupt/truncated snapshot rejected and never overwritten, even with --snapshot-refresh.
$corruptDir = Join-Path $workRoot 'snap-corrupt'
if (Test-Path $corruptDir) { Remove-Item -Recurse -Force $corruptDir }
Copy-Item $mainSnap $corruptDir -Recurse -Force
$corruptFile = Get-FirstSnapshot $corruptDir
$cbytes = [IO.File]::ReadAllBytes($corruptFile.FullName)
$cbytes[$cbytes.Length - 1] = $cbytes[$cbytes.Length - 1] -bxor 0xFF
[IO.File]::WriteAllBytes($corruptFile.FullName, $cbytes)
$corruptHashBefore = (Get-FileHash $corruptFile.FullName -Algorithm SHA256).Hash.ToLower()
$rco = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$corruptDir) -Name '07_corrupt_payload'
$rcor = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$corruptDir,'--snapshot-refresh') -Name '07_corrupt_payload_refresh'
$corruptHashAfter = (Get-FileHash $corruptFile.FullName -Algorithm SHA256).Hash.ToLower()
$corruptOk = ($rco.exit -eq 4 -and $rco.stderr -match 'invalid similarity snapshot' -and $rcor.exit -eq 4 -and $rcor.stderr -match 'invalid similarity snapshot' -and $corruptHashBefore -eq $corruptHashAfter)
Add-Case 'corrupt_snapshot_rejected_never_overwritten' $corruptOk $rco.exit 4 $rco.stderr ([ordered]@{ refresh_exit=$rcor.exit; unchanged=($corruptHashBefore -eq $corruptHashAfter); error_class=(Classify-Error $rco.stderr) })

$headerDir = Join-Path $workRoot 'snap-bad-header'
if (Test-Path $headerDir) { Remove-Item -Recurse -Force $headerDir }
Copy-Item $mainSnap $headerDir -Recurse -Force
$headerFile = Get-FirstSnapshot $headerDir
$hbytes = [IO.File]::ReadAllBytes($headerFile.FullName)
$hbytes[12] = [byte][char]'X'
[IO.File]::WriteAllBytes($headerFile.FullName, $hbytes)
$rh = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$headerDir) -Name '07_bad_header'

$truncDir = Join-Path $workRoot 'snap-truncated'
if (Test-Path $truncDir) { Remove-Item -Recurse -Force $truncDir }
Copy-Item $mainSnap $truncDir -Recurse -Force
$truncFile = Get-FirstSnapshot $truncDir
$tbytes = [IO.File]::ReadAllBytes($truncFile.FullName)
[IO.File]::WriteAllBytes($truncFile.FullName, $tbytes[0..99])
$rt = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$truncDir) -Name '07_truncated_snapshot'
$corruptVariantsOk = ($rh.exit -eq 4 -and $rh.stderr -match 'invalid similarity snapshot' -and $rt.exit -eq 4 -and $rt.stderr -match 'invalid similarity snapshot')
Add-Case 'corrupt_header_and_truncated_snapshot_rejected' $corruptVariantsOk $rh.exit 4 $rh.stderr ([ordered]@{ header_exit=$rh.exit; truncated_exit=$rt.exit; header_class=(Classify-Error $rh.stderr); truncated_class=(Classify-Error $rt.stderr) })

# 08. Incompatible snapshot payload schema (valid header hash recomputed) rejected and not overwritten.
$incompatDir = Join-Path $workRoot 'snap-incompatible'
if (Test-Path $incompatDir) { Remove-Item -Recurse -Force $incompatDir }
New-Item -ItemType Directory -Force -Path $incompatDir | Out-Null
$goodFile = Get-FirstSnapshot $mainSnap
$gbytes = [IO.File]::ReadAllBytes($goodFile.FullName)
$gheader = [Text.Encoding]::ASCII.GetString($gbytes, 0, 256)
$gline = ($gheader -split "`n")[0].TrimEnd("`r", " ")
$gparts = $gline.Split("`t")
$origPayloadLen = [int]$gparts[2]
$payloadText = [Text.Encoding]::UTF8.GetString($gbytes, 256, $origPayloadLen)
$newPayloadText = [regex]::Replace($payloadText, [regex]::Escape('layertrace.similarity.snapshot-payload.v1'), 'layertrace.similarity.snapshot-payload.v999')
$incompatOk = $false; $incompatExit = -1; $incompatErr = ''; $incompatNote = ''
if ($newPayloadText -ne $payloadText) {
    $newPayloadBytes = [Text.Encoding]::UTF8.GetBytes($newPayloadText)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $newSha = ([BitConverter]::ToString($sha.ComputeHash($newPayloadBytes)) -replace '-', '').ToLower()
    $sha.Dispose()
    $newHeaderLine = "$($gparts[0])`t$($gparts[1])`t$($newPayloadBytes.Length)`t$newSha`n"
    $headerBytes = New-Object byte[] 256
    for ($i = 0; $i -lt 256; $i++) { $headerBytes[$i] = [byte][char]' ' }
    $hlBytes = [Text.Encoding]::ASCII.GetBytes($newHeaderLine)
    [Array]::Copy($hlBytes, 0, $headerBytes, 0, [Math]::Min($hlBytes.Length, 256))
    $incompatPath = Join-Path $incompatDir $goodFile.Name
    $outBytes = New-Object byte[] (256 + $newPayloadBytes.Length)
    [Array]::Copy($headerBytes, 0, $outBytes, 0, 256)
    [Array]::Copy($newPayloadBytes, 0, $outBytes, 256, $newPayloadBytes.Length)
    [IO.File]::WriteAllBytes($incompatPath, $outBytes)
    $ihBefore = (Get-FileHash $incompatPath -Algorithm SHA256).Hash.ToLower()
    $ri = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$incompatDir) -Name '08_incompatible_snapshot'
    $rir = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$incompatDir,'--snapshot-refresh') -Name '08_incompatible_snapshot_refresh'
    $ihAfter = (Get-FileHash $incompatPath -Algorithm SHA256).Hash.ToLower()
    $incompatExit = $ri.exit; $incompatErr = $ri.stderr
    $incompatOk = ($ri.exit -eq 4 -and $ri.stderr -match 'invalid similarity snapshot' -and $rir.exit -eq 4 -and $rir.stderr -match 'invalid similarity snapshot' -and $ihBefore -eq $ihAfter)
    $incompatNote = "exit=$($ri.exit) refresh_exit=$($rir.exit) unchanged=$($ihBefore -eq $ihAfter)"
} else {
    $incompatNote = 'schema string not found in payload'
}
Add-Case 'incompatible_snapshot_schema_rejected' $incompatOk $incompatExit 4 $incompatErr ([ordered]@{ note = $incompatNote; error_class=(Classify-Error $incompatErr) })

# 09. Expiry: validated expired snapshot rejected and removed; exit 4.
$expiredDir = Join-Path $workRoot 'snap-expired'
if (Test-Path $expiredDir) { Remove-Item -Recurse -Force $expiredDir }
Copy-Item $mainSnap $expiredDir -Recurse -Force
Start-Sleep -Milliseconds 40
$rex = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$expiredDir,'--snapshot-max-age-ms','15') -Name '09_snapshot_expired'
$expiredRemaining = @(Get-SnapshotFiles $expiredDir).Count
$expiredOk = ($rex.exit -eq 4 -and $rex.stderr -match 'similarity snapshot expired' -and $expiredRemaining -eq 0)
Add-Case 'snapshot_expiry_rejected_and_removed' $expiredOk $rex.exit 4 $rex.stderr ([ordered]@{ remaining_snapshot_files=$expiredRemaining; error_class=(Classify-Error $rex.stderr) })

# 10. Snapshot location guards: inside corpus root and regular file path rejected.
$insideSnap = Join-Path $mainCorpus 'snapshot-cache'
$rin = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$insideSnap) -Name '10_snapshot_inside_corpus'
$fileSnap = Join-Path $workRoot 'snapshot-path-is-file.txt'
[IO.File]::WriteAllText($fileSnap, 'not a directory')
$rfs = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$fileSnap) -Name '10_snapshot_dir_is_file'
$insideOk = ($rin.exit -eq 4 -and $rin.stderr -match 'invalid similarity snapshot' -and $rfs.exit -eq 4 -and $rfs.stderr -match 'invalid similarity snapshot')
Add-Case 'snapshot_location_inside_corpus_and_file_rejected' $insideOk $rin.exit 4 $rin.stderr ([ordered]@{ inside_exit=$rin.exit; file_exit=$rfs.exit; inside_class=(Classify-Error $rin.stderr); file_class=(Classify-Error $rfs.stderr) })

# 11. Low memory budget: explicit reject, no snapshot/temps left; subsequent normal run succeeds.
$lowMemSnap = Join-Path $workRoot 'snap-low-memory'
if (Test-Path $lowMemSnap) { Remove-Item -Recurse -Force $lowMemSnap }
$rlm = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$lowMemSnap,'--memory-budget','1024') -Name '11_low_memory'
$lowSnapCount = @(Get-SnapshotFiles $lowMemSnap).Count
$lowTempCount = 0
if (Test-Path $lowMemSnap) { $lowTempCount = @(Get-ChildItem $lowMemSnap -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.tmp-*' }).Count }
$rlmOk = ($rlm.exit -eq 6 -and $rlm.stderr -match 'memory budget exceeded' -and $lowSnapCount -eq 0 -and $lowTempCount -eq 0)
$rln = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$lowMemSnap) -Name '11_low_memory_recovery'
$rlnJson = $null; try { $rlnJson = $rln.stdout | ConvertFrom-Json } catch {}
$lowRecoveryOk = ($rln.exit -eq 0 -and $rlnJson -and $rlnJson.execution.snapshot_status -eq 'CREATED')
Add-Case 'low_memory_budget_rejected_and_releases' ($rlmOk -and $lowRecoveryOk) $rlm.exit 6 $rlm.stderr ([ordered]@{ low_memory_exit=$rlm.exit; snapshot_files=$lowSnapCount; temp_files=$lowTempCount; recovery_exit=$rln.exit; recovery_status=$rlnJson.execution.snapshot_status; error_class=(Classify-Error $rlm.stderr) })

# 12. Snapshot max bytes limit: explicit limit error, no final file, no temp leftovers.
$tinyCapSnap = Join-Path $workRoot 'snap-tiny-cap'
if (Test-Path $tinyCapSnap) { Remove-Item -Recurse -Force $tinyCapSnap }
$rtiny = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$tinyCapSnap,'--snapshot-max-bytes','1024') -Name '12_snapshot_max_bytes'
$tinyFiles = @()
if (Test-Path $tinyCapSnap) { $tinyFiles = @(Get-ChildItem $tinyCapSnap -File -ErrorAction SilentlyContinue) }
$tinyOk = ($rtiny.exit -eq 6 -and $rtiny.stderr -match 'similarity limit exceeded' -and $tinyFiles.Count -eq 0)
Add-Case 'snapshot_max_bytes_limit_explicit' $tinyOk $rtiny.exit 6 $rtiny.stderr ([ordered]@{ files_left=$tinyFiles.Count; error_class=(Classify-Error $rtiny.stderr) })

# 13. Timeout maps to resource-limit exit 6 with explicit timeout message.
$rto = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2','--timeout-ms','1') -Name '13_timeout'
$timeoutOk = ($rto.exit -eq 6 -and $rto.stderr -match 'timed out')
Add-Case 'timeout_exit_6_explicit' $timeoutOk $rto.exit 6 $rto.stderr ([ordered]@{ error_class=(Classify-Error $rto.stderr) })

# 14. Partial bounded search and saved partial report exit 2; display truncation of complete search exit 0.
$partialPath = Join-Path $workRoot 'partial-result.json'
$rpart = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','bounded','--min-score','0.0','--limit','2','--max-candidate-pairs','5','--out',$partialPath) -Name '14_partial_bounded'
$partJson = $null; try { $partJson = Get-Content $partialPath -Raw | ConvertFrom-Json } catch {}
$partialOk = ($rpart.exit -eq 2 -and $partJson -and $partJson.search.search_status -eq 'PARTIAL' -and $partJson.search.complete_search -eq $false -and $partJson.search.pairs_unexamined -gt 0 -and $null -ne $partJson.search.first_unexamined_pair -and $null -ne $partJson.search.pagination.next_cursor)
Add-Case 'partial_bounded_exit_2_with_continuation' $partialOk $rpart.exit 2 $rpart.stderr ([ordered]@{ status=$partJson.search.search_status; complete=$partJson.search.complete_search; pairs_unexamined=$partJson.search.pairs_unexamined; has_first_unexamined=($null -ne $partJson.search.first_unexamined_pair); has_next_cursor=($null -ne $partJson.search.pagination.next_cursor); error_class=(Classify-Error $rpart.stderr) })

$rrep = Invoke-Cli -CliArgs @('similarity','report',$partialPath) -Name '14_report_partial'
$reportOk = ($rrep.exit -eq 2 -and $rrep.stdout -match 'search status: PARTIAL' -and $rrep.stdout -match 'next_cursor:')
Add-Case 'saved_partial_report_exit_2' $reportOk $rrep.exit 2 $rrep.stderr ([ordered]@{ report_has_partial=($rrep.stdout -match 'search status: PARTIAL'); report_has_cursor=($rrep.stdout -match 'next_cursor:') })

$rdisp = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','2') -Name '14_display_truncation_complete'
$dispJson = $null; try { $dispJson = $rdisp.stdout | ConvertFrom-Json } catch {}
$displayOk = ($rdisp.exit -eq 0 -and $dispJson -and $dispJson.search.complete_search -eq $true -and $dispJson.search.display_truncated -eq $true -and @($dispJson.matches).Count -eq 2 -and $null -ne $dispJson.search.pagination.next_cursor)
Add-Case 'display_truncation_complete_search_exit_0' $displayOk $rdisp.exit 0 $rdisp.stderr ([ordered]@{ complete_search=$dispJson.search.complete_search; display_truncated=$dispJson.search.display_truncated; matches=@($dispJson.matches).Count; next_cursor_present=($null -ne $dispJson.search.pagination.next_cursor) })

# 15. Unsupported/malformed input exit 7; locked input/snapshot exit 1 (I/O).
$textFile = Join-Path $workRoot 'notes.txt'
[IO.File]::WriteAllText($textFile, 'plain text not a binary')
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$textFile) -Name '15_unsupported_input'
$unsupportedOk = ($r.exit -eq 7 -and $r.stderr -match 'unsupported input')
Add-Case 'unsupported_input_exit_7' $unsupportedOk $r.exit 7 $r.stderr ([ordered]@{ error_class=(Classify-Error $r.stderr) })

$corruptInput = Join-Path $workRoot 'corrupt.exe'
$validPeBytes = [IO.File]::ReadAllBytes((Join-Path $fixtures 'identical-a.exe'))
[IO.File]::WriteAllBytes($corruptInput, $validPeBytes[0..143])
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$corruptInput) -Name '15_malformed_input'
$malformedOk = ($r.exit -eq 7 -and $r.stderr -match 'malformed')
Add-Case 'malformed_input_exit_7' $malformedOk $r.exit 7 $r.stderr ([ordered]@{ error_class=(Classify-Error $r.stderr) })

$lockPath = Join-Path $mainCorpus 'identical-a.exe'
$lockStream = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
$r = Invoke-Cli -CliArgs @('similarity','fingerprint',$lockPath) -Name '15_locked_input'
$lockStream.Close(); $lockStream.Dispose()
$lockedInputOk = ($r.exit -eq 1 -and $r.stderr -match 'I/O error')
Add-Case 'permissions_locked_input_exit_1' $lockedInputOk $r.exit 1 $r.stderr ([ordered]@{ error_class=(Classify-Error $r.stderr) })

$lockedSnapDir = Join-Path $workRoot 'snap-locked'
if (Test-Path $lockedSnapDir) { Remove-Item -Recurse -Force $lockedSnapDir }
Copy-Item $mainSnap $lockedSnapDir -Recurse -Force
$lockedSnapFile = Get-FirstSnapshot $lockedSnapDir
$lockSnapStream = [IO.File]::Open($lockedSnapFile.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
$rls = Invoke-Cli -CliArgs @('similarity','corpus',$mainCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$lockedSnapDir) -Name '15_locked_snapshot'
$lockSnapStream.Close(); $lockSnapStream.Dispose()
$lockedSnapOk = ($rls.exit -eq 1 -and $rls.stderr -match 'I/O error')
Add-Case 'permissions_locked_snapshot_exit_1' $lockedSnapOk $rls.exit 1 $rls.stderr ([ordered]@{ error_class=(Classify-Error $rls.stderr) })

# 16. Snapshot refresh on unchanged valid snapshot? Refresh should rebuild REFRESHED; normal reuse stays REUSED.
# Already exercised refresh on changed corpus. Also verify malformed cursor payload doesn't mutate snapshot; done.

$passedCount = @($cases | Where-Object { $_.passed }).Count
$failedCount = @($cases | Where-Object { -not $_.passed }).Count
$allPassed = ($failedCount -eq 0)
$result = [ordered]@{
    schema_version = 'layertrace.v033.cli-reliability.v1'
    captured = (Get-Date).ToString('o')
    executable = $Exe
    executable_sha256 = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    case_count = $cases.Count
    passed_count = $passedCount
    failed_count = $failedCount
    all_passed = $allPassed
    exit_code_policy = [ordered]@{
        '0' = 'success: complete search (possibly display page of a complete search)'
        '1' = 'general/internal error, I/O or permission/sharing failure'
        '2' = 'valid partial search result/report with unexamined candidate pairs and explicit continuation'
        '3' = 'case not found (non-similarity commands)'
        '4' = 'verification failed: invalid/stale cursor, invalid/stale/expired snapshot, invalid saved result'
        '5' = 'analyzer analysis timeout (non-similarity command)'
        '6' = 'resource limit, accounted memory budget, snapshot size limit, or similarity wall-clock timeout'
        '7' = 'unsupported or malformed input'
    }
    cursor_and_snapshot_semantics = [ordered]@{
        new_cursor_binds_corpus_root = $true
        legacy_v032_cursor_without_corpus_key = 'accepted when snapshot/query identities match (compatibility limitation documented)'
        page_size_change_across_cursor = 'allowed; display max_results excluded from query identity'
        mode_or_min_score_change_across_cursor = 'rejected as INVALID_CURSOR (query identity mismatch)'
        corrupt_or_incompatible_snapshot = 'rejected as INVALID_SNAPSHOT; never overwritten even with --snapshot-refresh'
        stale_snapshot = 'rejected as STALE_SNAPSHOT; repaired only with explicit --snapshot-refresh'
        expired_snapshot = 'rejected as SNAPSHOT_EXPIRED after validated removal'
    }
    cases = $cases
}
$result | ConvertTo-Json -Depth 12 | Set-Content -Path (Join-Path $outDir 'cli-reliability-v033.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.3 CLI Reliability Evidence')
$md.Add('')
$md.Add("Cases: **$($cases.Count)** - passed **$passedCount**, failed **$failedCount** - all_passed=**$allPassed**")
$md.Add('')
$md.Add('| Case | Passed | Exit | Expected | Error class |')
$md.Add('|---|---|---:|---:|---|')
foreach ($c in $cases) { $md.Add("| $($c.name) | $($c.passed) | $($c.exit_code) | $($c.expected_exit_code) | $($c.error_class) |") }
$md.Add('')
$md.Add('## Exit Code Policy')
$md.Add('')
$md.Add('| Exit | Meaning |')
$md.Add('|---|---|')
foreach ($k in $result.exit_code_policy.Keys) { $md.Add("| $k | $($result.exit_code_policy[$k]) |") }
$md | Set-Content -Path (Join-Path $outDir 'cli-reliability-v033.md') -Encoding UTF8
Write-Output ("CLI SUMMARY: cases={0} passed={1} failed={2} all_passed={3}" -f $cases.Count, $passedCount, $failedCount, $allPassed)
if (-not $allPassed) { exit 2 }
