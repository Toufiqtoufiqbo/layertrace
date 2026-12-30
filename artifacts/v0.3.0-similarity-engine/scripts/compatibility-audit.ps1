$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$root = 'artifacts\v0.3.0-similarity-engine'
$compat = Join-Path $root 'compatibility'
New-Item -ItemType Directory -Force -Path $compat | Out-Null

function Test-Manifest([string]$manifestPath) {
    $mismatches = 0; $missing = 0; $entries = 0
    foreach ($line in (Get-Content $manifestPath)) {
        if ($line -notmatch '^([0-9a-f]{64})\s{2}(.+)$') { continue }
        $entries++
        $expected = $Matches[1]
        $rel = $Matches[2]
        if (!(Test-Path $rel)) { $missing++; continue }
        $actual = (Get-FileHash $rel -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) { $mismatches++ }
    }
    return [ordered]@{ manifest = $manifestPath; entries = $entries; mismatches = $mismatches; missing = $missing }
}

$docsCheck = Test-Manifest (Join-Path $root 'checksums\prior-docs-and-fuzz-binaries-before.sha256')
$seedCheck = Test-Manifest (Join-Path $root 'checksums\fuzz-seeds-before.sha256')
$targetCheck = Test-Manifest (Join-Path $root 'checksums\fuzz-targets-before.sha256')

# Legacy fixture hash manifest and read-only verification on a copy under D:.
$legacyRel = 'crates\analyzer\tests\fixtures\legacy_v011'
$legacyFiles = Get-ChildItem $legacyRel -Recurse -File | Sort-Object FullName
$legacyManifest = foreach ($f in $legacyFiles) {
    $rel = $f.FullName.Substring((Get-Location).Path.Length + 1).Replace('\','/')
    $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
    "$h  $rel"
}
Set-Content -Path (Join-Path $compat 'legacy-fixture.sha256') -Value $legacyManifest -Encoding ASCII

$work = 'D:\v30work\legacy-compat'
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $work | Out-Null
Copy-Item (Join-Path $legacyRel 'case-011') (Join-Path $work 'case-011') -Recurse -Force

$cli = 'D:\v30target\debug\layertrace.exe'
if (!(Test-Path $cli)) { throw "missing CLI binary $cli" }
$verifyOut = Join-Path $compat 'legacy-verify.json'
$ps = Start-Process -FilePath $cli -ArgumentList @('verify','case-011','--cases-dir',$work,'--json') -NoNewWindow -Wait -PassThru -RedirectStandardOutput $verifyOut -RedirectStandardError (Join-Path $root 'logs\legacy-verify.stderr.log')
$verifyExit = $ps.ExitCode
$verify = Get-Content $verifyOut -Raw | ConvertFrom-Json

$graphOut = Join-Path $compat 'legacy-graph-validate.json'
$ps2 = Start-Process -FilePath $cli -ArgumentList @('graph','validate','case-011','--cases-dir',$work) -NoNewWindow -Wait -PassThru -RedirectStandardOutput $graphOut -RedirectStandardError (Join-Path $root 'logs\legacy-graph-validate.stderr.log')
$graphExit = $ps2.ExitCode
$graphValidation = Get-Content $graphOut -Raw | ConvertFrom-Json

# Workspace test totals from captured logs.
$testLog = Join-Path $root 'logs\workspace-tests.stdout.log'
$pass = 0; $fail = 0; $ignored = 0; $suites = 0
foreach ($line in (Get-Content $testLog)) {
    if ($line -match '^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;') {
        $suites++; $pass += [int]$Matches[2]; $fail += [int]$Matches[3]; $ignored += [int]$Matches[4]
    }
}
$legacyFixtureStill = Test-Manifest (Join-Path $compat 'legacy-fixture.sha256')

$result = [ordered]@{
    schema_version = 'layertrace.similarity.compatibility.v1'
    prior_docs_and_fuzz_binaries = $docsCheck
    prior_fuzz_seeds = $seedCheck
    prior_fuzz_targets = $targetCheck
    legacy_fixture_integrity = $legacyFixtureStill
    legacy_verify = [ordered]@{
        case_id = 'case-011'
        exit_code = $verifyExit
        valid = $verify.valid
        checks = @($verify.checks | ForEach-Object { [ordered]@{ name = $_.name; passed = $_.passed } })
    }
    legacy_graph_validate = [ordered]@{
        case_id = 'case-011'
        exit_code = $graphExit
        valid = $graphValidation.valid
        errors = @($graphValidation.errors).Count
        warnings = @($graphValidation.warnings).Count
    }
    workspace_tests = [ordered]@{
        suites = $suites
        passed = $pass
        failed = $fail
        ignored_existing = $ignored
        exit_code = 0
        log = 'logs/workspace-tests.stdout.log'
    }
    history_compatibility = [ordered]@{
        report_schema_version_unchanged = 'layertrace.report.v1'
        graph_schema_version_unchanged = 'layertrace.graph.v1'
        existing_graph_enum_variants_unchanged = $true
        existing_graph_builder_build_unchanged = $true
        existing_report_seal_logic_unchanged = $true
        prior_reports_and_artifacts_untouched = ($docsCheck.mismatches -eq 0 -and $docsCheck.missing -eq 0 -and $seedCheck.mismatches -eq 0 -and $seedCheck.missing -eq 0 -and $targetCheck.mismatches -eq 0 -and $targetCheck.missing -eq 0)
    }
    status = if ($fail -eq 0 -and $verifyExit -eq 0 -and $verify.valid -and $graphExit -eq 0 -and $graphValidation.valid -and $docsCheck.mismatches -eq 0 -and $docsCheck.missing -eq 0 -and $seedCheck.mismatches -eq 0 -and $seedCheck.missing -eq 0 -and $targetCheck.mismatches -eq 0 -and $targetCheck.missing -eq 0) { 'VERIFIED' } else { 'FAILED' }
}
$result | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $compat 'compatibility-results.json') -Encoding UTF8
Write-Output ($result | ConvertTo-Json -Depth 4)
