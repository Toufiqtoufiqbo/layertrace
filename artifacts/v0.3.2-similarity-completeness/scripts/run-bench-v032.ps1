param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$outDir = Join-Path $Root 'artifacts\v0.3.2-similarity-completeness\performance'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Quote-Arg([string]$arg) {
    if ($arg -match '[\s"]') { return '"' + ($arg -replace '"','\"') + '"' }
    return $arg
}

function Measure-Cli {
    param([string]$Name, [string[]]$CliArgs, [int]$TimeoutSeconds = 300)
    $argString = ($CliArgs | ForEach-Object { Quote-Arg $_ }) -join ' '
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $argString
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $started = Get-Date
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $peakWs = [int64]0
    $peakPrivate = [int64]0
    $samples = 0
    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            $ws = [int64]$proc.WorkingSet64
            if ($ws -gt $peakWs) { $peakWs = $ws }
            try { $priv = [int64]$proc.PrivateMemorySize64; if ($priv -gt $peakPrivate) { $peakPrivate = $priv } } catch {}
            $samples++
        } catch { }
        Start-Sleep -Milliseconds 50
    }
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    $elapsed = ((Get-Date) - $started).TotalMilliseconds
    $stdoutText = $stdoutTask.Result
    $stderrText = $stderrTask.Result
    $stdoutBytes = [Text.Encoding]::UTF8.GetByteCount($stdoutText)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stdoutHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($stdoutText))) -replace '-','').ToLower()
    $sha.Dispose()
    $logPath = Join-Path $outDir ("memory-{0}.stderr.txt" -f $Name)
    [IO.File]::WriteAllText($logPath, $stderrText, (New-Object System.Text.UTF8Encoding($false)))
    $timedOut = $false
    Write-Output ("{0}: exit={1} elapsed_ms={2} peak_ws_mib={3} peak_private_mib={4} stdout_bytes={5} samples={6}" -f $Name, $exitCode, [math]::Round($elapsed,1), [math]::Round($peakWs/1MB,3), [math]::Round($peakPrivate/1MB,3), $stdoutBytes, $samples)
    return [ordered]@{
        name = $Name
        exit_code = $exitCode
        elapsed_ms = [math]::Round($elapsed,1)
        peak_working_set_bytes = $peakWs
        peak_working_set_mib = [math]::Round($peakWs/1MB,3)
        peak_private_bytes = $peakPrivate
        peak_private_mib = [math]::Round($peakPrivate/1MB,3)
        samples = $samples
        stdout_bytes = $stdoutBytes
        stdout_sha256 = $stdoutHash
        timed_out_or_truncated = $timedOut
        stderr_log = "performance/memory-$Name.stderr.txt"
    }
}

$results = New-Object System.Collections.Generic.List[object]
$samplesDir = 'D:\v031-corpus\samples'
$largeSample = Join-Path $samplesDir 'PE\github_delta_0_25_0_pe.exe'
$results.Add((Measure-Cli 'real_indexed_search_min0' @('similarity','corpus',$samplesDir,'--json','--mode','indexed','--min-score','0.0','--limit','1000','--timeout-ms','300000')))
$results.Add((Measure-Cli 'real_complete_search_page1' @('similarity','corpus',$samplesDir,'--json','--mode','complete','--min-score','0.0','--limit','1000','--timeout-ms','300000')))
$results.Add((Measure-Cli 'real_bounded_cap50_page1' @('similarity','corpus',$samplesDir,'--json','--mode','bounded','--min-score','0.0','--limit','1000','--max-candidate-pairs','50','--timeout-ms','300000')))
if (Test-Path $largeSample) {
    $results.Add((Measure-Cli 'real_large_file_fingerprint' @('similarity','fingerprint',$largeSample,'--json','--timeout-ms','300000')))
}

$report = [ordered]@{
    schema_version = 'layertrace.v032.memory-results.v1'
    method = 'External polling of the release CLI process WorkingSet64/PrivateMemorySize64 every 50 ms on Windows; values are sampled peaks, not an in-process allocator peak. Host/cache state affects timings; memory values are descriptive for this single host.'
    host = @{
        computer = $env:COMPUTERNAME
        os = [System.Environment]::OSVersion.VersionString
        processor_count = [System.Environment]::ProcessorCount
    }
    executable = $Exe
    executable_sha256 = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    commands = $results
    v031_harness_peak_working_set_mib = 61.672
    comparison_note = 'V0.3.1 peak 61.672 MiB was measured for the evaluation harness holding all 83 fingerprints plus corpus search result; V0.3.2 rows are release CLI process peaks for single commands (Complete search returns up to 1000 detailed matches; Indexed 820; Bounded 50 evaluated/displayed). Compare within-method, not across methods.'
    bounded_structure_limits = @{
        max_content_chunks_hard = 4096
        max_sections_hard = 1024
        max_symbols_hard = 16384
        max_results_hard = 1000
        max_candidate_pairs_hard = 500000
    }
}
$report | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $outDir 'memory-results-v032.json') -Encoding UTF8
Write-Output 'memory results written'
