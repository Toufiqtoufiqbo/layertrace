$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$root = 'artifacts\v0.3.0-similarity-engine'
$benchDir = Join-Path $root 'benchmarks'
New-Item -ItemType Directory -Force -Path $benchDir | Out-Null
$workRoot = 'D:\v30work'
$tmp = Join-Path $workRoot 'bench-tmp'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:CARGO_TARGET_DIR = 'D:\v30target'
$env:TEMP = $tmp
$env:TMP = $tmp
$raw = Join-Path $benchDir 'benchmark-raw.json'
$summary = Join-Path $benchDir 'benchmark-results.json'
$log = Join-Path $root 'logs\benchmark-build.log'

Write-Output 'Building release benchmark example...'
$buildOut = Join-Path $root 'logs\benchmark-build.stdout.log'
$buildErr = Join-Path $root 'logs\benchmark-build.stderr.log'
$buildProc = Start-Process -FilePath 'cargo.exe' -ArgumentList @('build','--release','-p','layertrace-similarity','--example','benchmark') -NoNewWindow -Wait -PassThru -RedirectStandardOutput $buildOut -RedirectStandardError $buildErr
if ($buildProc.ExitCode -ne 0) { throw "benchmark build failed ($($buildProc.ExitCode)); see $buildErr" }
$exe = 'D:\v30target\release\examples\benchmark.exe'
if (!(Test-Path $exe)) { throw "missing $exe" }

Write-Output 'Running benchmark with periodic peak working set sampling...'
$started = Get-Date
$proc = Start-Process -FilePath $exe -ArgumentList @("`"$raw`"") -PassThru -WindowStyle Hidden
$peak = [int64]0
$samples = 0
while (-not $proc.HasExited) {
    try {
        $p = Get-Process -Id $proc.Id -ErrorAction Stop
        $ws = [int64]$p.WorkingSet64
        if ($ws -gt $peak) { $peak = $ws }
        $samples++
    } catch { }
    Start-Sleep -Milliseconds 20
}
$proc.WaitForExit()
$elapsed = ((Get-Date) - $started).TotalSeconds
if ($proc.ExitCode -ne 0) { throw "benchmark exited with $($proc.ExitCode)" }
if (!(Test-Path $raw)) { throw 'benchmark raw JSON missing' }
$data = Get-Content $raw -Raw | ConvertFrom-Json
$merged = [ordered]@{
    schema_version = $data.schema_version
    algorithm_version = $data.algorithm_version
    fingerprint_version = $data.fingerprint_version
    platform = $data.platform
    measurement_environment = [ordered]@{
        process_peak_working_set_bytes = $peak
        process_peak_working_set_mib = [math]::Round($peak / 1MB, 3)
        sampling_interval_ms = 20
        samples = $samples
        wall_seconds = [math]::Round($elapsed, 3)
        build_profile = 'release'
        tool = 'artifacts/v0.3.0-similarity-engine/scripts/run-benchmarks.ps1'
    }
    fingerprinting = $data.fingerprinting
    pairwise_comparison = $data.pairwise_comparison
    corpus_scaling = $data.corpus_scaling
    serialization = $data.serialization
    complexity_notes = $data.complexity_notes
}
$merged | ConvertTo-Json -Depth 12 | Set-Content -Path $summary -Encoding UTF8
Write-Output "benchmark summary=$summary elapsed=$([math]::Round($elapsed,2))s peak_ws_mib=$([math]::Round($peak / 1MB,3)) samples=$samples"
