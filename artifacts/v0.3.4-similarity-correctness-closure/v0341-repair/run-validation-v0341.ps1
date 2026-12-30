$ErrorActionPreference = 'Continue'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$rep = 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair'
$val = Join-Path $rep 'validation'
New-Item -ItemType Directory -Force -Path $val | Out-Null
$exe = 'target\debug\layertrace.exe'
$results = New-Object System.Collections.Generic.List[object]

function Invoke-Clone {
    param([string]$Name, [string[]]$CliArgs)
    $out = Join-Path $val ($Name + '.out.json')
    $err = Join-Path $val ($Name + '.stderr.log')
    $pre = $CliArgs[0..($CliArgs.Length - 2)]
    $dir = $CliArgs[-1]
    $before = Get-Date
    & $exe @pre --out $out $dir 2> $err | Out-Null
    $ec = $LASTEXITCODE
    $elapsed = [Math]::Round(((Get-Date) - $before).TotalSeconds, 2)
    $errText = ''
    if (Test-Path $err) {
        $raw = Get-Content $err -Raw -ErrorAction SilentlyContinue
        if ($null -ne $raw) { $errText = ([string]$raw).Trim() }
    }
    $script:results.Add([pscustomobject]@{ case = $Name; exit_code = $ec; duration_s = $elapsed; stdout_out = $out; stderr_log = $err; stderr_excerpt = $errText })
    Write-Output ("{0}: exit={1} duration_s={2}" -f $Name, $ec, $elapsed)
    return $ec
}

$null = Invoke-Clone 'real_indexed_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '1000', '--timeout-ms', '300000', '--json', 'D:\v031-corpus\samples')
$null = Invoke-Clone 'real_complete_v4' @('similarity', 'corpus', '--mode', 'complete', '--min-score', '0.0', '--limit', '1000', '--timeout-ms', '300000', '--json', 'D:\v031-corpus\samples')
$null = Invoke-Clone 'compiler_indexed_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '1000', '--timeout-ms', '120000', '--json', 'artifacts\v0.3.3-large-corpus-validation\compiler-diversity\binaries')
$null = Invoke-Clone 'compiler_complete_v4' @('similarity', 'corpus', '--mode', 'complete', '--min-score', '0.0', '--limit', '1000', '--timeout-ms', '120000', '--json', 'artifacts\v0.3.3-large-corpus-validation\compiler-diversity\binaries')

$snapDir = Join-Path $val 'snap-v4'
if (Test-Path $snapDir) { Remove-Item -Recurse -Force $snapDir }
New-Item -ItemType Directory -Force -Path $snapDir | Out-Null
$null = Invoke-Clone 'real_indexed_snapshot_create_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '50', '--timeout-ms', '300000', '--snapshot-dir', $snapDir, '--json', 'D:\v031-corpus\samples')
$snapFile = Get-ChildItem $snapDir -Filter *.ltsnap | Select-Object -First 1
if ($null -eq $snapFile) { throw 'v4 snapshot was not created' }
$null = Invoke-Clone 'real_indexed_snapshot_reuse_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '50', '--timeout-ms', '300000', '--snapshot-dir', $snapDir, '--json', 'D:\v031-corpus\samples')

$oldV2Dir = Join-Path $val 'snap-old-v2'
$oldV3Dir = Join-Path $val 'snap-old-v3'
if (Test-Path $oldV2Dir) { Remove-Item -Recurse -Force $oldV2Dir }
if (Test-Path $oldV3Dir) { Remove-Item -Recurse -Force $oldV3Dir }
New-Item -ItemType Directory -Force -Path $oldV2Dir, $oldV3Dir | Out-Null
Copy-Item 'artifacts\v0.3.3-large-corpus-validation\snapshots\real-derived-snapshot.ltsnap' (Join-Path $oldV2Dir $snapFile.Name) -Force
$oldV3Source = Get-ChildItem 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\validation\snap-new' -Filter *.ltsnap | Select-Object -First 1
Copy-Item $oldV3Source.FullName (Join-Path $oldV3Dir $snapFile.Name) -Force
$oldV2 = Join-Path $oldV2Dir $snapFile.Name
$oldV3 = Join-Path $oldV3Dir $snapFile.Name
$oldV2HashBefore = (Get-FileHash $oldV2 -Algorithm SHA256).Hash.ToLower()
$oldV3HashBefore = (Get-FileHash $oldV3 -Algorithm SHA256).Hash.ToLower()
$null = Invoke-Clone 'old_v2_snapshot_rejected_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '50', '--timeout-ms', '300000', '--snapshot-dir', $oldV2Dir, '--json', 'D:\v031-corpus\samples')
$null = Invoke-Clone 'old_v3_snapshot_rejected_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '50', '--timeout-ms', '300000', '--snapshot-dir', $oldV3Dir, '--json', 'D:\v031-corpus\samples')
$oldV2HashAfter = (Get-FileHash $oldV2 -Algorithm SHA256).Hash.ToLower()
$oldV3HashAfter = (Get-FileHash $oldV3 -Algorithm SHA256).Hash.ToLower()

# Replay the archived v3 cursor token (if present) against the v4 snapshot.
$v3Create = 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\validation\real_indexed_snapshot_create_v3.out.json'
$oldCursor = ''
if (Test-Path $v3Create) {
    $oldJson = Get-Content $v3Create -Raw | ConvertFrom-Json
    if ($oldJson.search.pagination.next_cursor) { $oldCursor = [string]$oldJson.search.pagination.next_cursor }
}
if ($oldCursor -ne '') {
    Set-Content -Path (Join-Path $val 'old-v3-cursor.txt') -Value $oldCursor -Encoding ASCII
    $null = Invoke-Clone 'old_v3_cursor_rejected_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '50', '--timeout-ms', '300000', '--snapshot-dir', $snapDir, '--cursor', $oldCursor, '--json', 'D:\v031-corpus\samples')
}

$null = Invoke-Clone 'memory_budget_1_rejected_v4' @('similarity', 'corpus', '--mode', 'indexed', '--min-score', '0.0', '--limit', '50', '--timeout-ms', '300000', '--memory-budget', '1', '--json', 'D:\v031-corpus\samples')

$summary = [ordered]@{
    schema_version = 'layertrace.v0341.snapshot-cursor-command-evidence.v1'
    captured = (Get-Date).ToString('o')
    snapshot_file_name = $snapFile.Name
    snapshot_size = $snapFile.Length
    snapshot_v4_sha256 = (Get-FileHash $snapFile.FullName -Algorithm SHA256).Hash.ToLower()
    old_v2_sha256_before = $oldV2HashBefore
    old_v2_sha256_after = $oldV2HashAfter
    old_v2_preserved = ($oldV2HashBefore -eq $oldV2HashAfter)
    old_v3_sha256_before = $oldV3HashBefore
    old_v3_sha256_after = $oldV3HashAfter
    old_v3_preserved = ($oldV3HashBefore -eq $oldV3HashAfter)
    old_cursor_present = ($oldCursor -ne '')
    cases = $results
}
$summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $rep 'snapshot-cursor-compatibility.json') -Encoding UTF8
