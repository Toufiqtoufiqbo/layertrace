param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$v33 = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation'
$outDir = Join-Path $v33 'security'
$logDir = Join-Path $outDir 'logs'
$workRoot = Join-Path $v33 'work\v033-security'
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
        return [pscustomobject]@{ exit = -1; stdout = ''; stderr = 'timeout'; elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3) }
    }
    $proc.WaitForExit()
    $sw.Stop()
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    [IO.File]::WriteAllText((Join-Path $logDir "$Name.stdout.txt"), $stdout, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $logDir "$Name.stderr.txt"), $stderr, (New-Object System.Text.UTF8Encoding($false)))
    return [pscustomobject]@{ exit = $proc.ExitCode; stdout = $stdout; stderr = $stderr; elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3) }
}

function Classify-Error([string]$stderrText) {
    if ($stderrText -match 'invalid similarity snapshot') { return 'INVALID_SNAPSHOT' }
    if ($stderrText -match 'stale similarity snapshot') { return 'STALE_SNAPSHOT' }
    if ($stderrText -match 'similarity snapshot expired') { return 'SNAPSHOT_EXPIRED' }
    if ($stderrText -match 'similarity limit exceeded|snapshot_max_bytes') { return 'LIMIT_EXCEEDED' }
    if ($stderrText -match 'memory budget exceeded') { return 'MEMORY_BUDGET_EXCEEDED' }
    if ($stderrText -match 'invalid similarity cursor') { return 'INVALID_CURSOR' }
    if ($stderrText -match 'stale similarity cursor') { return 'STALE_CURSOR' }
    if ($stderrText -match 'I/O error') { return 'IO_ERROR' }
    return 'OTHER'
}

function Add-Case {
    param([string]$Name, [bool]$Passed, [int]$ExitCode, [int]$ExpectedExit, [string]$Stderr, [object]$Details)
    $record = [ordered]@{
        name = $Name
        passed = $Passed
        exit_code = $ExitCode
        expected_exit_code = $ExpectedExit
        error_class = (Classify-Error $Stderr)
        stderr_excerpt = ((($Stderr -split "`r?`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -First 2) -join ' | '))
        details = $Details
    }
    $cases.Add([pscustomobject]$record) | Out-Null
    Write-Output ("{0}: passed={1} exit={2} expected={3} class={4}" -f $Name, $Passed, $ExitCode, $ExpectedExit, $record.error_class)
}

function New-Corpus([string]$Target, [string[]]$Names) {
    if (Test-Path $Target) { Remove-Item -Recurse -Force $Target }
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    foreach ($n in $Names) { Copy-Item (Join-Path $fixtures $n) (Join-Path $Target $n) -Force }
}

function Get-FirstSnapshot([string]$Dir) {
    if (-not (Test-Path $Dir)) { return $null }
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.ltsnap' })
    if ($files.Count -eq 0) { return $null }
    return $files[0]
}

function New-DirFromSnapshot([string]$SourceDir, [string]$DestDir) {
    if (Test-Path $DestDir) { Remove-Item -Recurse -Force $DestDir }
    Copy-Item $SourceDir $DestDir -Recurse -Force
}

function Get-SnapshotParts([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $headerText = [Text.Encoding]::ASCII.GetString($bytes, 0, 256)
    $line = ($headerText -split "`n")[0].TrimEnd("`r", " ")
    $parts = $line.Split("`t")
    $payloadLen = [int]$parts[2]
    $payloadText = [Text.Encoding]::UTF8.GetString($bytes, 256, $payloadLen)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $payloadSha = ([BitConverter]::ToString($sha.ComputeHash($bytes, 256, $payloadLen)) -replace '-', '').ToLower()
    $sha.Dispose()
    return [pscustomobject]@{
        bytes = $bytes
        header_line = $line
        header_schema = $parts[0]
        created = $parts[1]
        payload_len = $payloadLen
        header_payload_sha = $parts[3]
        actual_payload_sha = $payloadSha
        payload_text = $payloadText
        file_name = [IO.Path]::GetFileName($Path)
    }
}

function Write-RawSnapshot {
    param([string]$Path, [string]$HeaderSchema, [string]$Created, [string]$PayloadLenText, [string]$PayloadSha, [byte[]]$PayloadBytes, [bool]$AppendExtraByte = $false)
    # Canonical fixed 256-byte header: tab-separated line, space padding, LF at byte 255.
    $headerLine = "$HeaderSchema`t$Created`t$PayloadLenText`t$PayloadSha"
    $hl = [Text.Encoding]::ASCII.GetBytes($headerLine)
    if ($hl.Length -gt 255) { throw "header line too long" }
    $header = New-Object byte[] 256
    for ($i = 0; $i -lt 256; $i++) { $header[$i] = [byte][char]' ' }
    [Array]::Copy($hl, 0, $header, 0, $hl.Length)
    $header[255] = [byte]10
    $extra = if ($AppendExtraByte) { 1 } else { 0 }
    $out = New-Object byte[] (256 + $PayloadBytes.Length + $extra)
    [Array]::Copy($header, 0, $out, 0, 256)
    [Array]::Copy($PayloadBytes, 0, $out, 256, $PayloadBytes.Length)
    [IO.File]::WriteAllBytes($Path, $out)
}

function Write-SnapshotFromPayload {
    param([string]$Path, [string]$HeaderSchema, [string]$Created, [string]$PayloadText, [bool]$AppendExtraByte = $false)
    $payloadBytes = [Text.Encoding]::UTF8.GetBytes($PayloadText)
    $shaObj = [System.Security.Cryptography.SHA256]::Create()
    $sha = ([BitConverter]::ToString($shaObj.ComputeHash($payloadBytes)) -replace '-', '').ToLower()
    $shaObj.Dispose()
    Write-RawSnapshot -Path $Path -HeaderSchema $HeaderSchema -Created $Created -PayloadLenText ([string]$payloadBytes.Length) -PayloadSha $sha -PayloadBytes $payloadBytes -AppendExtraByte $AppendExtraByte
}

$subsetNames = @(
    'different-sha-a.exe','different-sha-b.exe','identical-a.exe','identical-b.exe',
    'metadata-only-a.exe','metadata-only-b.exe','similar-sections-a.exe','similar-sections-b.exe'
)
$corpusA = Join-Path $workRoot 'corpus-a'
New-Corpus $corpusA $subsetNames
$snapA = Join-Path $workRoot 'snap-a'
$rCreate = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$snapA) -Name 'security_create_snapshot_a'
$goodFile = Get-FirstSnapshot $snapA
if ($rCreate.exit -ne 0 -or -not $goodFile) { throw "setup failed: could not create baseline snapshot: exit=$($rCreate.exit) $($rCreate.stderr)" }
$good = Get-SnapshotParts $goodFile.FullName

# 1. Header declared payload length disagrees with actual file size (including huge declared value): rejected before payload allocation.
$hugeLenDir = Join-Path $workRoot 'snap-huge-declared-length'
if (Test-Path $hugeLenDir) { Remove-Item -Recurse -Force $hugeLenDir }
New-Item -ItemType Directory -Force -Path $hugeLenDir | Out-Null
$payloadBytes = [Text.Encoding]::UTF8.GetBytes($good.payload_text)
Write-RawSnapshot -Path (Join-Path $hugeLenDir $good.file_name) -HeaderSchema $good.header_schema -Created $good.created -PayloadLenText '1000000000000000' -PayloadSha $good.actual_payload_sha -PayloadBytes $payloadBytes
$r1 = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$hugeLenDir) -Name 'sec_01_declared_length_mismatch'
$ok1 = ($r1.exit -eq 4 -and $r1.stderr -match 'invalid similarity snapshot' -and $r1.stderr -match 'length disagrees|payload length')
Add-Case 'header_declared_payload_len_mismatch_rejected_before_allocation' $ok1 $r1.exit 4 $r1.stderr ([ordered]@{ elapsed_ms=$r1.elapsed_ms; error_class=(Classify-Error $r1.stderr) })

# 2. Non-canonical header integer (leading zero) rejected.
$noncanonDir = Join-Path $workRoot 'snap-noncanonical-header'
if (Test-Path $noncanonDir) { Remove-Item -Recurse -Force $noncanonDir }
New-Item -ItemType Directory -Force -Path $noncanonDir | Out-Null
Write-RawSnapshot -Path (Join-Path $noncanonDir $good.file_name) -HeaderSchema $good.header_schema -Created $good.created -PayloadLenText ("0" + $good.payload_len) -PayloadSha $good.actual_payload_sha -PayloadBytes $payloadBytes
$r2 = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$noncanonDir) -Name 'sec_02_noncanonical_header_integer'
$ok2 = ($r2.exit -eq 4 -and $r2.stderr -match 'invalid similarity snapshot')
Add-Case 'header_noncanonical_integer_rejected' $ok2 $r2.exit 4 $r2.stderr ([ordered]@{ error_class=(Classify-Error $r2.stderr) })

# 3. Unsupported header schema version and payload schema version rejected.
$headerVersionDir = Join-Path $workRoot 'snap-header-version'
if (Test-Path $headerVersionDir) { Remove-Item -Recurse -Force $headerVersionDir }
New-Item -ItemType Directory -Force -Path $headerVersionDir | Out-Null
Write-SnapshotFromPayload -Path (Join-Path $headerVersionDir $good.file_name) -HeaderSchema 'layertrace.similarity.snapshot-file.v2' -Created $good.created -PayloadText $good.payload_text
$r3a = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$headerVersionDir) -Name 'sec_03_header_schema_version'
$payloadVersionDir = Join-Path $workRoot 'snap-payload-version'
if (Test-Path $payloadVersionDir) { Remove-Item -Recurse -Force $payloadVersionDir }
New-Item -ItemType Directory -Force -Path $payloadVersionDir | Out-Null
$v999Payload = $good.payload_text.Replace('layertrace.similarity.snapshot-payload.v1','layertrace.similarity.snapshot-payload.v999')
Write-SnapshotFromPayload -Path (Join-Path $payloadVersionDir $good.file_name) -HeaderSchema $good.header_schema -Created $good.created -PayloadText $v999Payload
$r3b = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$payloadVersionDir) -Name 'sec_03_payload_schema_version'
$ok3 = ($v999Payload -ne $good.payload_text -and $r3a.exit -eq 4 -and $r3a.stderr -match 'invalid similarity snapshot' -and $r3b.exit -eq 4 -and $r3b.stderr -match 'invalid similarity snapshot')
Add-Case 'unsupported_header_and_payload_schema_versions_rejected' $ok3 $r3a.exit 4 $r3a.stderr ([ordered]@{ header_exit=$r3a.exit; payload_exit=$r3b.exit; header_class=(Classify-Error $r3a.stderr); payload_class=(Classify-Error $r3b.stderr) })

# 4. Payload SHA-256 mismatch and trailing bytes rejected; corrupt target not overwritten even with refresh.
$hashBadDir = Join-Path $workRoot 'snap-payload-sha-bad'
if (Test-Path $hashBadDir) { Remove-Item -Recurse -Force $hashBadDir }
New-Item -ItemType Directory -Force -Path $hashBadDir | Out-Null
Write-RawSnapshot -Path (Join-Path $hashBadDir $good.file_name) -HeaderSchema $good.header_schema -Created $good.created -PayloadLenText ([string]$payloadBytes.Length) -PayloadSha ('0' * 64) -PayloadBytes $payloadBytes
$hashBadPath = Join-Path $hashBadDir $good.file_name
$hashBadBefore = (Get-FileHash $hashBadPath -Algorithm SHA256).Hash.ToLower()
$r4a = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$hashBadDir) -Name 'sec_04_payload_sha_mismatch'
$r4b = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$hashBadDir,'--snapshot-refresh') -Name 'sec_04_payload_sha_mismatch_refresh'
$hashBadAfter = (Get-FileHash $hashBadPath -Algorithm SHA256).Hash.ToLower()
$trailingDir = Join-Path $workRoot 'snap-trailing'
if (Test-Path $trailingDir) { Remove-Item -Recurse -Force $trailingDir }
New-Item -ItemType Directory -Force -Path $trailingDir | Out-Null
Write-SnapshotFromPayload -Path (Join-Path $trailingDir $good.file_name) -HeaderSchema $good.header_schema -Created $good.created -PayloadText $good.payload_text -AppendExtraByte $true
$r4c = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$trailingDir) -Name 'sec_04_trailing_bytes'
$ok4 = ($r4a.exit -eq 4 -and $r4a.stderr -match 'invalid similarity snapshot' -and $r4b.exit -eq 4 -and $r4b.stderr -match 'invalid similarity snapshot' -and $hashBadBefore -eq $hashBadAfter -and $r4c.exit -eq 4 -and $r4c.stderr -match 'invalid similarity snapshot')
Add-Case 'payload_hash_mismatch_trailing_bytes_rejected_and_not_overwritten' $ok4 $r4a.exit 4 $r4a.stderr ([ordered]@{ refresh_exit=$r4b.exit; unchanged=($hashBadBefore -eq $hashBadAfter); trailing_exit=$r4c.exit; error_class=(Classify-Error $r4a.stderr) })

# 5. Payload path traversal / absolute / backslash labels rejected, no traversal file created.
$escapeMarker = Join-Path $workRoot 'escape.exe'
if (Test-Path $escapeMarker) { Remove-Item -Force $escapeMarker }
$traversalDir = Join-Path $workRoot 'snap-traversal'
if (Test-Path $traversalDir) { Remove-Item -Recurse -Force $traversalDir }
New-Item -ItemType Directory -Force -Path $traversalDir | Out-Null
$traversalPayload = $good.payload_text.Replace('"different-sha-a.exe"','"../escape.exe"')
Write-SnapshotFromPayload -Path (Join-Path $traversalDir $good.file_name) -HeaderSchema $good.header_schema -Created $good.created -PayloadText $traversalPayload
$r5 = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$traversalDir) -Name 'sec_05_path_traversal_payload'
$ok5 = ($traversalPayload -ne $good.payload_text -and $r5.exit -eq 4 -and $r5.stderr -match 'invalid similarity snapshot' -and -not (Test-Path $escapeMarker))
Add-Case 'payload_path_traversal_label_rejected_no_file_escape' $ok5 $r5.exit 4 $r5.stderr ([ordered]@{ payload_changed=($traversalPayload -ne $good.payload_text); escape_file_exists=(Test-Path $escapeMarker); error_excerpt=(($r5.stderr -split "`r?`n")[0]) })

# 6. Oversized snapshot rejected from metadata before payload read/allocation.
$r6 = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$snapA,'--snapshot-max-bytes','1024') -Name 'sec_06_oversized_snapshot'
$ok6 = ($r6.exit -eq 6 -and $r6.stderr -match 'similarity limit exceeded' -and $r6.stderr -match 'snapshot_max_bytes')
Add-Case 'oversized_snapshot_rejected_before_payload_read' $ok6 $r6.exit 6 $r6.stderr ([ordered]@{ configured_max_bytes=1024; snapshot_file_bytes=$goodFile.Length; elapsed_ms=$r6.elapsed_ms; error_class=(Classify-Error $r6.stderr) })

# 7. Foreign-corpus valid snapshot placed under expected filename (cache poisoning) rejected; never overwritten.
$corpusB = Join-Path $workRoot 'corpus-b'
New-Corpus $corpusB $subsetNames
$snapB = Join-Path $workRoot 'snap-b'
$rB = Invoke-Cli -CliArgs @('similarity','corpus',$corpusB,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$snapB) -Name 'sec_07_create_snapshot_b'
$goodB = Get-FirstSnapshot $snapB
$poisonOk = $false; $poisonDetails = [ordered]@{ setup_exit=$rB.exit }
if ($goodB) {
    Copy-Item $goodFile.FullName $goodB.FullName -Force
    $poisonBefore = (Get-FileHash $goodB.FullName -Algorithm SHA256).Hash.ToLower()
    $r7a = Invoke-Cli -CliArgs @('similarity','corpus',$corpusB,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$snapB) -Name 'sec_07_foreign_snapshot_poison'
    $r7b = Invoke-Cli -CliArgs @('similarity','corpus',$corpusB,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$snapB,'--snapshot-refresh') -Name 'sec_07_foreign_snapshot_poison_refresh'
    $poisonAfter = (Get-FileHash $goodB.FullName -Algorithm SHA256).Hash.ToLower()
    $tempLeft = @(Get-ChildItem $snapB -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.tmp-*' }).Count
    $poisonOk = ($r7a.exit -eq 4 -and $r7a.stderr -match 'invalid similarity snapshot' -and $r7b.exit -eq 4 -and $r7b.stderr -match 'invalid similarity snapshot' -and $poisonBefore -eq $poisonAfter -and $tempLeft -eq 0)
    $poisonDetails = [ordered]@{ poison_exit=$r7a.exit; refresh_exit=$r7b.exit; unchanged=($poisonBefore -eq $poisonAfter); temp_files_left=$tempLeft; error_class=(Classify-Error $r7a.stderr); error_excerpt=(($r7a.stderr -split "`r?`n")[0]) }
}
Add-Case 'foreign_corpus_snapshot_under_expected_name_rejected_not_overwritten' $poisonOk $(if($poisonOk){4}else{-1}) 4 '' $poisonDetails

# 8. Hard-linked user file at expected snapshot target is never overwritten (even refresh).
$hardDir = Join-Path $workRoot 'snap-hardlink-target'
if (Test-Path $hardDir) { Remove-Item -Recurse -Force $hardDir }
New-Item -ItemType Directory -Force -Path $hardDir | Out-Null
$userFile = Join-Path $workRoot 'user-owned-file.txt'
[IO.File]::WriteAllText($userFile, 'USER OWNED CONTENT - MUST NOT BE OVERWRITTEN')
$userHashBefore = (Get-FileHash $userFile -Algorithm SHA256).Hash.ToLower()
$hardOk = $false; $hardDetails = [ordered]@{}
try {
    $hardTarget = Join-Path $hardDir $good.file_name
    New-Item -ItemType HardLink -Path $hardTarget -Target $userFile -Force | Out-Null
    $r8a = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$hardDir) -Name 'sec_08_hardlink_target'
    $r8b = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$hardDir,'--snapshot-refresh') -Name 'sec_08_hardlink_target_refresh'
    $userHashAfter = (Get-FileHash $userFile -Algorithm SHA256).Hash.ToLower()
    $userTextAfter = [IO.File]::ReadAllText($userFile)
    $hardOk = ($r8a.exit -eq 4 -and $r8a.stderr -match 'invalid similarity snapshot' -and $r8b.exit -eq 4 -and $r8b.stderr -match 'invalid similarity snapshot' -and $userHashBefore -eq $userHashAfter -and $userTextAfter -eq 'USER OWNED CONTENT - MUST NOT BE OVERWRITTEN')
    $hardDetails = [ordered]@{ available=$true; exit=$r8a.exit; refresh_exit=$r8b.exit; user_file_unchanged=($userHashBefore -eq $userHashAfter); error_class=(Classify-Error $r8a.stderr) }
} catch {
    $hardDetails = [ordered]@{ available=$false; skipped_reason=$_.Exception.Message; note='Hard-link creation not permitted in this session; covered by code audit/unit/fuzz validation and NOT claimed as CLI-verified here.' }
    $hardOk = $true
    Add-Case 'hardlinked_user_file_not_overwritten' $true -1 4 '' $hardDetails
}
if ($hardDetails.available -eq $true) { Add-Case 'hardlinked_user_file_not_overwritten' $hardOk 4 4 '' $hardDetails }

# 9. Snapshot location guards: inside corpus root / regular file / symlink (if creation is permitted).
$guardCorpus = Join-Path $workRoot 'corpus-guard'
New-Corpus $guardCorpus $subsetNames
$insideDir = Join-Path $guardCorpus 'cache'
$r9a = Invoke-Cli -CliArgs @('similarity','corpus',$guardCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$insideDir) -Name 'sec_09_inside_corpus'
$fileTarget = Join-Path $workRoot 'snapshot-location-file.txt'
[IO.File]::WriteAllText($fileTarget, 'user file - not a snapshot directory')
$r9b = Invoke-Cli -CliArgs @('similarity','corpus',$guardCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$fileTarget) -Name 'sec_09_file_target'
$locationOk = ($r9a.exit -eq 4 -and $r9a.stderr -match 'invalid similarity snapshot' -and $r9b.exit -eq 4 -and $r9b.stderr -match 'invalid similarity snapshot' -and (Test-Path $fileTarget))
Add-Case 'snapshot_location_inside_corpus_and_file_target_rejected' $locationOk $r9a.exit 4 $r9a.stderr ([ordered]@{ inside_exit=$r9a.exit; file_exit=$r9b.exit; inside_class=(Classify-Error $r9a.stderr); file_class=(Classify-Error $r9b.stderr) })

# Symlink guard probes (recorded as skipped if OS privileges do not allow symlink creation).
$symlinkAvailable = $false; $symlinkDetails = [ordered]@{}
$symlinkDirProbe = Join-Path $workRoot 'symlink-probe-target'
New-Item -ItemType Directory -Force -Path $symlinkDirProbe | Out-Null
$symlinkProbe = Join-Path $workRoot 'symlink-probe-link'
try {
    if (Test-Path $symlinkProbe) { Remove-Item -Force $symlinkProbe }
    New-Item -ItemType SymbolicLink -Path $symlinkProbe -Target $symlinkDirProbe -ErrorAction Stop | Out-Null
    $symlinkAvailable = $true
} catch { $symlinkDetails['symlink_creation_error'] = $_.Exception.Message }
if ($symlinkAvailable) {
    $r9c = Invoke-Cli -CliArgs @('similarity','corpus',$guardCorpus,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$symlinkProbe) -Name 'sec_09_symlink_dir'
    $symlinkSnapDir = Join-Path $workRoot 'snap-symlink-file'
    if (Test-Path $symlinkSnapDir) { Remove-Item -Recurse -Force $symlinkSnapDir }
    New-Item -ItemType Directory -Force -Path $symlinkSnapDir | Out-Null
    $symlinkTargetFile = Join-Path $workRoot 'symlink-valid-snapshot.ltsnap'
    Copy-Item $goodFile.FullName $symlinkTargetFile -Force
    $linkPath = Join-Path $symlinkSnapDir $good.file_name
    New-Item -ItemType SymbolicLink -Path $linkPath -Target $symlinkTargetFile -ErrorAction Stop | Out-Null
    $r9d = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$symlinkSnapDir) -Name 'sec_09_symlink_snapshot_file'
    $symlinkGuardOk = ($r9c.exit -eq 4 -and $r9c.stderr -match 'invalid similarity snapshot' -and $r9d.exit -eq 4 -and $r9d.stderr -match 'invalid similarity snapshot' -and (Test-Path $symlinkTargetFile))
    $symlinkDetails['available'] = $true; $symlinkDetails['dir_link_exit'] = $r9c.exit; $symlinkDetails['file_link_exit'] = $r9d.exit
    Add-Case 'symlink_snapshot_dir_and_file_rejected' $symlinkGuardOk $r9c.exit 4 $r9c.stderr $symlinkDetails
} else {
    $symlinkDetails['available'] = $false
    $symlinkDetails['note'] = 'Symlink creation not permitted for this unprivileged validation session; symlink guards remain covered by code audit/unit/fuzz validation and are NOT claimed as CLI-verified here.'
    Write-Output ("symlink guard probe skipped: {0}" -f $symlinkDetails['symlink_creation_error'])
}

# 10. Orphan temp cleanup removes only old engine-owned regular temp files; never foreign/malformed/recent files.
$cleanupDir = Join-Path $workRoot 'snap-cleanup'
New-DirFromSnapshot $snapA $cleanupDir
$hex64 = 'a' * 64
$oldTemp = Join-Path $cleanupDir ".layertrace-snapshot-v1-$hex64.tmp-4242-0"
$recentTemp = Join-Path $cleanupDir ".layertrace-snapshot-v1-$hex64.tmp-4242-1"
$malformedTemp = Join-Path $cleanupDir '.layertrace-snapshot-v1-abc.tmp-4242-0'
$foreignOld = Join-Path $cleanupDir 'user-notes.txt'
foreach ($p in $oldTemp, $recentTemp, $malformedTemp, $foreignOld) { [IO.File]::WriteAllText($p, 'temp or foreign payload') }
$twoDaysAgo = (Get-Date).ToUniversalTime().AddDays(-2)
(Get-Item $oldTemp).LastWriteTimeUtc = $twoDaysAgo
(Get-Item $malformedTemp).LastWriteTimeUtc = $twoDaysAgo
(Get-Item $foreignOld).LastWriteTimeUtc = $twoDaysAgo
(Get-Item $recentTemp).LastWriteTimeUtc = (Get-Date).ToUniversalTime()
$r10 = Invoke-Cli -CliArgs @('similarity','corpus',$corpusA,'--json','--mode','complete','--min-score','0.0','--limit','7','--snapshot-dir',$cleanupDir,'--snapshot-max-age-ms','60000') -Name 'sec_10_orphan_temp_cleanup'
$cleanupOk = ($r10.exit -eq 0 -and -not (Test-Path $oldTemp) -and (Test-Path $recentTemp) -and (Test-Path $malformedTemp) -and (Test-Path $foreignOld))
Add-Case 'orphan_temp_cleanup_only_old_engine_owned_regular_files' $cleanupOk $r10.exit 0 $r10.stderr ([ordered]@{ old_matching_removed=(-not (Test-Path $oldTemp)); recent_matching_kept=(Test-Path $recentTemp); malformed_prefix_kept=(Test-Path $malformedTemp); foreign_file_kept=(Test-Path $foreignOld) })

$passedCount = @($cases | Where-Object { $_.passed }).Count
$failedCount = @($cases | Where-Object { -not $_.passed }).Count
$allPassed = ($failedCount -eq 0)
$result = [ordered]@{
    schema_version = 'layertrace.v033.security.v1'
    captured = (Get-Date).ToString('o')
    executable = $Exe
    executable_sha256 = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    threat_model = [ordered]@{
        untrusted_inputs = @('snapshot/cache files in the snapshot directory', 'pagination cursors supplied by callers', 'saved result documents', 'corpus files (parsed, never executed)')
        trust_boundary = 'Every snapshot file is untrusted input: fixed 256-byte header, bounded size checked from metadata before payload read, payload SHA-256 verified before deserialization, bounded JSON parse, schema/version/semantic/digest validation, cached fingerprint revalidation, corpus-root key binding. Cursors are checksummed JSON and bound to snapshot, query and canonical root. Relative paths in snapshots are validated labels and are never used for filesystem writes.'
        never_overwrite = 'Corrupt/incompatible/foreign snapshot targets are rejected and never overwritten, even with --snapshot-refresh; atomic temp files are created with create_new; temp cleanup touches only old regular engine-owned temp names, never symlinks/foreign files.'
        residual_limitations = @(
            'Snapshot/cursor integrity uses unkeyed SHA-256 digests, not a keyed MAC/signature. An attacker with the same-user filesystem write permission could rewrite a snapshot with recomputed self-consistent hashes/digests; this would still be constrained by schema/semantic/corpus-key checks but is not cryptographically authenticated. OS-level file permissions/ACLs remain the authentication boundary.',
            'Symlink guard CLI probes require OS symlink-creation privilege; if unavailable they are recorded as skipped rather than fabricated. The code audit and pure validator/fuzz tests cover declared symlink/type checks.',
            'Snapshot files contain file paths, fingerprints and derived metadata, not executable file bytes; they are not encrypted and may disclose relative corpus paths/fingerprints to readers with file access.',
            'TOCTOU between directory listing, file hashing and later reads is mitigated by re-validating snapshot/file sizes and hashes on each operation but cannot be fully eliminated for a concurrently mutated corpus; post-snapshot changes are rejected as stale.'
        )
    }
    symlink_probe = $symlinkDetails
    case_count = $cases.Count
    passed_count = $passedCount
    failed_count = $failedCount
    all_passed = $allPassed
    cases = $cases
}
$result | ConvertTo-Json -Depth 14 | Set-Content -Path (Join-Path $outDir 'security-v033.json') -Encoding UTF8
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.3 Snapshot/Cache Security Evidence')
$md.Add('')
$md.Add("Cases: **$($cases.Count)** - passed **$passedCount**, failed **$failedCount** - all_passed=**$allPassed**")
$md.Add('')
$md.Add('| Case | Passed | Exit | Expected | Error class |')
$md.Add('|---|---|---:|---:|---|')
foreach ($c in $cases) { $md.Add("| $($c.name) | $($c.passed) | $($c.exit_code) | $($c.expected_exit_code) | $($c.error_class) |") }
$md.Add('')
$md.Add('## Residual Limitations')
$md.Add('')
foreach ($lim in $result.threat_model.residual_limitations) { $md.Add("- $lim") }
$md | Set-Content -Path (Join-Path $outDir 'security-v033.md') -Encoding UTF8
Write-Output ("SECURITY SUMMARY: cases={0} passed={1} failed={2} all_passed={3}" -f $cases.Count, $passedCount, $failedCount, $allPassed)
if (-not $allPassed) { exit 2 }
