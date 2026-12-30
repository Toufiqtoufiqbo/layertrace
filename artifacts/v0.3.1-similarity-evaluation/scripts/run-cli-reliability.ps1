$ErrorActionPreference = 'Continue'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$cli = 'D:\v30target\debug\layertrace.exe'
if (!(Test-Path $cli)) { throw "missing CLI $cli; build layertrace-cli first" }
$art = 'artifacts\v0.3.1-similarity-evaluation\cli'
New-Item -ItemType Directory -Force -Path $art | Out-Null
$work = 'D:\v031-corpus\cli tests'
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$fix = 'artifacts\v0.3.0-similarity-engine\fingerprint-fixtures'
$checks = New-Object System.Collections.Generic.List[object]

function Invoke-Cli([string[]]$cliArgs, [string]$label) {
    $stdout = Join-Path $art "$label.stdout.log"
    $stderr = Join-Path $art "$label.stderr.log"
    $quoted = $cliArgs | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }
    $p = Start-Process -FilePath $cli -ArgumentList ($quoted -join ' ') -NoNewWindow -Wait -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    return [pscustomobject]@{ exit=$p.ExitCode; stdout=(Get-Content $stdout -Raw -ErrorAction SilentlyContinue); stderr=(Get-Content $stderr -Raw -ErrorAction SilentlyContinue) }
}
function Add-Check([string]$name, [bool]$passed, [string]$detail) {
    $checks.Add([pscustomobject][ordered]@{ name=$name; passed=$passed; detail=$detail })
    Write-Output ("CHECK {0} passed={1} {2}" -f $name,$passed,$detail)
}

$unicodeName = ([char]0x0645)+([char]0x0644)+([char]0x0641)+' '+([char]0x0627)+([char]0x062e)+([char]0x062a)+([char]0x0628)+([char]0x0627)+([char]0x0631)+'.exe'
$fileSpace = Join-Path $work 'sample with spaces.exe'
$fileUnicode = Join-Path $work $unicodeName
Copy-Item (Join-Path $fix 'identical-a.exe') $fileSpace -Force
Copy-Item (Join-Path $fix 'identical-a.exe') $fileUnicode -Force
$otherUnicode = Join-Path $work (([char]0x0645)+([char]0x0644)+([char]0x0641)+' 2.exe')
Copy-Item (Join-Path $fix 'metadata-only-b.exe') $otherUnicode -Force
$hashBefore = (Get-FileHash $fileSpace -Algorithm SHA256).Hash.ToLower()

# 1. fingerprint paths with spaces/Unicode, JSON + human.
$r = Invoke-Cli @('similarity','fingerprint',$fileSpace,'--json') 'fp-space-json'
$fp = $r.stdout | ConvertFrom-Json
Add-Check 'fingerprint_space_json' ($r.exit -eq 0 -and $fp.parser.format -eq 'PE' -and $fp.exact_identity.sha256 -eq $hashBefore) "exit=$($r.exit) format=$($fp.parser.format)"
$r = Invoke-Cli @('similarity','fingerprint',$fileUnicode,'--json') 'fp-unicode-json'
$fpu = $r.stdout | ConvertFrom-Json
Add-Check 'fingerprint_unicode_json' ($r.exit -eq 0 -and $fpu.exact_identity.sha256 -eq $hashBefore) "exit=$($r.exit) path=$($fpu.input.path)"
$r = Invoke-Cli @('similarity','fingerprint',$fileSpace) 'fp-human'
Add-Check 'fingerprint_human_explanation' ($r.exit -eq 0 -and $r.stdout -match 'exact identity: sha256=' -and $r.stdout -match 'raw fingerprint sha256:' -and $r.stdout -match 'normalized fingerprint sha256:') "exit=$($r.exit)"

# 2. compare JSON/human unicode, identical vs metadata, source unchanged.
$r = Invoke-Cli @('similarity','compare',$fileSpace,$otherUnicode,'--json') 'compare-json'
$cmp = $r.stdout | ConvertFrom-Json
Add-Check 'compare_unicode_json' ($r.exit -eq 0 -and $cmp.comparable -eq $true -and $cmp.exact_identity.identical -eq $false -and $cmp.overall_score -eq 1.0 -and $cmp.components.Count -eq 4) "exit=$($r.exit) score=$($cmp.overall_score) rawdiff=$($cmp.raw_field_differences.Count)"
$r = Invoke-Cli @('similarity','compare',$fileSpace,$otherUnicode) 'compare-human'
Add-Check 'compare_human_explains_components' ($r.exit -eq 0 -and $r.stdout -match 'overall structural similarity: 1.000000' -and $r.stdout -match 'components:' -and $r.stdout -match 'metadata:' -and $r.stdout -match 'raw field differences' -and $r.stdout -match 'limitations:') "exit=$($r.exit)"
$hashAfter = (Get-FileHash $fileSpace -Algorithm SHA256).Hash.ToLower()
Add-Check 'source_files_not_modified' ($hashBefore -eq $hashAfter) "hash_same=$($hashBefore -eq $hashAfter)"

# 3. Cross-format and empty-content explicit explanations.
$elf = Join-Path $work 'sample elf.elf'
Copy-Item (Join-Path $fix 'cross-elf.elf') $elf -Force
$r = Invoke-Cli @('similarity','compare',$fileSpace,$elf,'--json') 'compare-cross-format-json'
$cross = $r.stdout | ConvertFrom-Json
Add-Check 'cross_format_explicit_null' ($r.exit -eq 0 -and $cross.comparable -eq $false -and $null -eq $cross.overall_score -and $cross.status -eq 'FORMAT_MISMATCH' -and @($cross.components | Where-Object { $_.available }).Count -eq 0) "exit=$($r.exit) status=$($cross.status)"
$r = Invoke-Cli @('similarity','compare',$fileSpace,$elf) 'compare-cross-format-human'
Add-Check 'cross_format_human_explicit' ($r.exit -eq 0 -and $r.stdout -match 'not produced \(not comparable\)' -and $r.stdout -match 'format mismatch') "exit=$($r.exit)"
$zeroA = Join-Path $work 'zero a.exe'; $zeroB = Join-Path $work 'zero b.exe'
Copy-Item (Join-Path $fix 'zero-sections-a.exe') $zeroA -Force
Copy-Item (Join-Path $fix 'zero-sections-b.exe') $zeroB -Force
$r = Invoke-Cli @('similarity','compare',$zeroA,$zeroB,'--json') 'compare-empty-content-json'
$zeroCmp = $r.stdout | ConvertFrom-Json
$contentComp = $zeroCmp.components | Where-Object { $_.name -eq 'content' }
Add-Check 'empty_content_is_null_not_zero' ($r.exit -eq 0 -and $contentComp.available -eq $false -and $null -eq $contentComp.score -and $zeroCmp.overall_score -eq 1.0) "content_available=$($contentComp.available) score_null=$($null -eq $contentComp.score)"
$r = Invoke-Cli @('similarity','compare',$zeroA,$zeroB) 'compare-empty-content-human'
Add-Check 'empty_content_human_unavailable' ($r.exit -eq 0 -and $r.stdout -match 'content: not_comparable' -and $r.stdout -match 'unavailable=') "exit=$($r.exit)"

# 4. Unsupported / corrupt / large / restricted permissions.
$txt = Join-Path $work 'notes.txt'; Set-Content -Path $txt -Value 'plain text' -Encoding ASCII
$r = Invoke-Cli @('similarity','fingerprint',$txt) 'fp-unsupported'
Add-Check 'unsupported_exit_7' ($r.exit -eq 7 -and $r.stderr -match 'unsupported input') "exit=$($r.exit) stderr=$($r.stderr.Trim())"
$corrupt = Join-Path $work 'corrupt.exe'
$bytes = [System.IO.File]::ReadAllBytes((Join-Path $fix 'identical-a.exe'))
[System.IO.File]::WriteAllBytes($corrupt, $bytes[0..0x8F])
$r = Invoke-Cli @('similarity','fingerprint',$corrupt) 'fp-corrupt'
Add-Check 'corrupt_exit_7' ($r.exit -eq 7 -and $r.stderr -match 'malformed PE input') "exit=$($r.exit)"
$large = 'D:\v031-corpus\samples\PE\github_delta_0_25_0_pe.exe'
$r = Invoke-Cli @('similarity','fingerprint',$large,'--max-file-size','1KiB') 'fp-large-limit'
Add-Check 'large_file_limit_exit_6' ($r.exit -eq 6 -and $r.stderr -match 'over the 1024 byte limit') "exit=$($r.exit)"
$denied = Join-Path $work 'denied unreadable.exe'
Copy-Item $fileSpace $denied -Force
& icacls $denied /deny "$($env:USERNAME):(R)" *> $null
$r = Invoke-Cli @('similarity','fingerprint',$denied,'--json') 'fp-denied'
& icacls $denied /remove:d "$($env:USERNAME)" *> $null
$permissionDetail = "exit=$($r.exit) stderr=$($r.stderr.Trim())"
Add-Check 'insufficient_permissions_controlled_error' ($r.exit -ne 0 -and $r.exit -ne 7 -and ($r.stderr -match 'I/O error reading|Permission denied|Access is denied|os error 5')) $permissionDetail

# 5. Empty corpus dir, corpus JSON/human, truncation flags.
$emptyDir = Join-Path $work 'empty dir'
New-Item -ItemType Directory -Force -Path $emptyDir | Out-Null
$r = Invoke-Cli @('similarity','corpus',$emptyDir,'--json') 'corpus-empty-json'
$emptyResult = $r.stdout | ConvertFrom-Json
Add-Check 'empty_corpus_clean' ($r.exit -eq 0 -and $emptyResult.entries.Count -eq 0 -and $emptyResult.matches.Count -eq 0 -and $emptyResult.total_matches -eq 0) "exit=$($r.exit)"

$corpusDir = Join-Path $work 'corpus set'
New-Item -ItemType Directory -Force -Path $corpusDir | Out-Null
foreach ($pair in @(@('identical-a.exe','a.exe'),@('metadata-only-b.exe','b.exe'),@('zero-sections-a.exe','z1.exe'),@('zero-sections-b.exe','z2.exe'),@('cross-elf.elf','e.elf'),@('cross-macho.macho','m.macho'))) {
    Copy-Item (Join-Path $fix $pair[0]) (Join-Path $corpusDir $pair[1]) -Force
}
Set-Content -Path (Join-Path $corpusDir 'note.txt') -Value 'note' -Encoding ASCII
$corpusOut = Join-Path $work 'corpus-out.json'
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--json','--min-score','0.5','--limit','2','--out',$corpusOut) 'corpus-json'
$cRes = Get-Content $corpusOut -Raw | ConvertFrom-Json
Add-Check 'corpus_json_and_skipped_sample' ($r.exit -eq 0 -and $cRes.entries.Count -eq 6 -and $cRes.skipped_count -eq 1 -and $cRes.matches.Count -eq 2 -and $cRes.matches_truncated -eq $false -and $cRes.total_matches -eq 2) "entries=$($cRes.entries.Count) skipped=$($cRes.skipped_count) total=$($cRes.total_matches) shown=$($cRes.matches.Count) matches_truncated=$($cRes.matches_truncated)"
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--min-score','0.5','--limit','2') 'corpus-human'
Add-Check 'corpus_human_shows_rank_and_skip' ($r.exit -eq 0 -and $r.stdout -match '#1 score=' -and $r.stdout -match '#2 score=' -and $r.stdout -match 'skipped sample:' -and $r.stdout -match 'components:') "exit=$($r.exit)"
# Deterministic bytes across repeated run.
$corpusOut2 = Join-Path $work 'corpus-out-2.json'
$r2 = Invoke-Cli @('similarity','corpus',$corpusDir,'--json','--min-score','0.5','--limit','2','--out',$corpusOut2) 'corpus-json-repeat'
Add-Check 'corpus_json_deterministic_bytes' ($r2.exit -eq 0 -and ((Get-FileHash $corpusOut -Algorithm SHA256).Hash -eq (Get-FileHash $corpusOut2 -Algorithm SHA256).Hash)) "same=$((Get-FileHash $corpusOut -Algorithm SHA256).Hash -eq (Get-FileHash $corpusOut2 -Algorithm SHA256).Hash)"

# 6. Report rendering, invalid report exit 4, overwrite guards, pair cap flag.
$r = Invoke-Cli @('similarity','report',$corpusOut) 'report-corpus-human'
Add-Check 'report_corpus_human' ($r.exit -eq 0 -and $r.stdout -match 'LayerTrace corpus similarity search' -and $r.stdout -match '#1 score=') "exit=$($r.exit)"
$invalid = Join-Path $work 'invalid.json'; Set-Content -Path $invalid -Value '{"schema_version":"bad"}' -Encoding ASCII
$r = Invoke-Cli @('similarity','report',$invalid) 'report-invalid'
Add-Check 'invalid_report_exit_4' ($r.exit -eq 4 -and $r.stderr -match 'invalid similarity result') "exit=$($r.exit)"
$r = Invoke-Cli @('similarity','compare',$fileSpace,$fileUnicode,'--out',$fileSpace) 'overwrite-guard'
Add-Check 'overwrite_source_refused' ($r.exit -eq 1 -and $r.stderr -match 'refusing to overwrite') "exit=$($r.exit)"
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--out',(Join-Path $corpusDir 'inside.json')) 'corpus-output-inside'
Add-Check 'corpus_output_inside_refused' ($r.exit -eq 1 -and $r.stderr -match 'refusing to overwrite' -and !(Test-Path (Join-Path $corpusDir 'inside.json'))) "exit=$($r.exit)"
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--json','--min-score','0.0','--limit','1') 'corpus-limit-truncation'
$limitRes = $r.stdout | ConvertFrom-Json
Add-Check 'cli_results_limit_truncation_flag' ($r.exit -eq 0 -and $limitRes.matches.Count -eq 1 -and $limitRes.total_matches -gt 1 -and $limitRes.matches_truncated -eq $true) "exit=$($r.exit) total=$($limitRes.total_matches) shown=$($limitRes.matches.Count) matches_truncated=$($limitRes.matches_truncated)"
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--json','--max-candidate-pairs','1','--limit','3','--min-score','0.0') 'corpus-pair-cap'
$capRes = $r.stdout | ConvertFrom-Json
Add-Check 'cli_pair_cap_flag_visible' ($r.exit -eq 0 -and $capRes.pairs_truncated -eq $true -and $capRes.candidate_pairs -eq 1 -and $capRes.pairs_evaluated -eq 1) "exit=$($r.exit) pairs_truncated=$($capRes.pairs_truncated) candidate=$($capRes.candidate_pairs)"
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--min-score','0.0','--max-candidate-pairs','1','--limit','3') 'corpus-pair-cap-human'
Add-Check 'cli_pair_cap_human_note' ($r.exit -eq 0 -and $r.stdout -match 'pairs_truncated=true' -and $r.stdout -match 'truncated by configured limits') "exit=$($r.exit)"
$r = Invoke-Cli @('similarity','corpus',$corpusDir,'--json','--timeout-ms','1') 'corpus-timeout'
Add-Check 'cli_timeout_exit_6' ($r.exit -eq 6 -and $r.stderr -match 'timed out') "exit=$($r.exit)"

$passed = @($checks | Where-Object { $_.passed }).Count
$summary = [ordered]@{
    schema_version = 'layertrace.v031.cli-reliability.v1'
    total_checks = $checks.Count
    passed_checks = $passed
    failed_checks = $checks.Count - $passed
    status = if ($passed -eq $checks.Count) { 'PASSED' } else { 'FAILED' }
    checks = $checks
}
$summary | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $art 'cli-reliability-results.json') -Encoding UTF8
Write-Output ("CLI_RESULT passed={0}/{1} status={2}" -f $passed,$checks.Count,$summary.status)
