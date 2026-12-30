$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$exe = 'D:\v30target\release\examples\evaluate_v031.exe'
$manifest = 'artifacts\v0.3.1-similarity-evaluation\dataset\dataset-manifest.json'
$corpus = 'D:\v031-corpus'
$art = 'artifacts\v0.3.1-similarity-evaluation'
$resultPath = Join-Path $art 'benchmarks\benchmark-results.json'
$stdout = Join-Path $art 'logs\bench-v031.stdout.log'
$stderr = Join-Path $art 'logs\bench-v031.stderr.log'
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.Arguments = "bench `"$((Join-Path (Get-Location) $manifest))`" `"$corpus`" `"$((Join-Path (Get-Location) $art))`""
$psi.WorkingDirectory = (Get-Location).Path
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$started = Get-Date
$proc = [System.Diagnostics.Process]::Start($psi)
$outTask = $proc.StandardOutput.ReadToEndAsync()
$errTask = $proc.StandardError.ReadToEndAsync()
$peakWs = [int64]0
$samples = 0
while (-not $proc.HasExited) {
    try {
        $proc.Refresh()
        $ws = [int64]$proc.WorkingSet64
        if ($ws -gt $peakWs) { $peakWs = $ws }
        $samples++
    } catch { }
    Start-Sleep -Milliseconds 20
}
$proc.WaitForExit()
$exitCode = $proc.ExitCode
$elapsed = ((Get-Date) - $started).TotalSeconds
Set-Content -Path $stdout -Value $outTask.Result -Encoding UTF8
Set-Content -Path $stderr -Value $errTask.Result -Encoding UTF8
if ($exitCode -ne 0) { throw "bench failed exit=$exitCode; see $stderr" }
if (!(Test-Path $resultPath)) { throw "missing $resultPath" }
$data = Get-Content $resultPath -Raw | ConvertFrom-Json
$merged = [ordered]@{}
foreach ($prop in $data.PSObject.Properties) { $merged[$prop.Name] = $prop.Value }
$merged['measurement_environment'] = [ordered]@{
    process_peak_working_set_bytes = $peakWs
    process_peak_working_set_mib = [math]::Round($peakWs / 1MB, 3)
    sampling_interval_ms = 20
    samples = $samples
    wall_seconds = [math]::Round($elapsed, 3)
    build_profile = 'release'
    note = 'External working-set sampling for the whole bench harness process; corpus files are stored on D: and temporary hardlinked subset directories are removed by the harness.'
    run_script = 'artifacts/v0.3.1-similarity-evaluation/scripts/run-bench-v031.ps1'
}
$merged | ConvertTo-Json -Depth 15 | Set-Content -Path $resultPath -Encoding UTF8
Write-Output "bench_exit=$exitCode elapsed_s=$([math]::Round($elapsed,2)) peak_ws_mib=$([math]::Round($peakWs / 1MB,3)) samples=$samples"
